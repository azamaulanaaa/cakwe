//! Build the immutable disk and store it.

use std::io::Read;
use std::path::{Path, PathBuf};

use cakwe_progress::Progress;
use cakwe_store::{Digest, Store};

use crate::error::{Error, Result};
use crate::ext4::Ext4Disk;
use crate::oci::OciLayers;
use crate::qcow2::{QcowImage, convert_with_progress};
use crate::store::StoredDisk;

/// The mode that builds an immutable disk from layers.
///
/// Pass this type only when you write an explicit [`DiskBuilder`] type.
pub struct FromLayers {
    store: Store,
    layers: OciLayers,
    workdir: Option<PathBuf>,
    size: Option<u64>,
    min_size: Option<u64>,
    progress: Progress,
}

/// Builds and stores the immutable disk.
///
/// The builder composes separate parts:
///
/// - [`OciLayers`] resolves the layers and measures them
/// - [`Ext4Disk`] writes the raw ext4 image
/// - [`crate::qcow2::convert`] writes the qcow2 artifact
/// - [`StoredDisk::store`] stores the artifact
///
/// It does not know about registries, image manifests, or image metadata.
///
/// ```no_run
/// use std::io::Cursor;
///
/// use cakwe_disk::DiskBuilder;
/// use cakwe_store::{Digest, Store};
///
/// # async fn example(store: Store, bytes: Vec<u8>, digest: Digest)
/// # -> Result<(), cakwe_disk::Error> {
/// let disk = DiskBuilder::new(store)
///     .layer(Cursor::new(bytes), digest)
///     .build()
///     .await?;
/// println!("{}", disk.digest());
/// # Ok(())
/// # }
/// ```
pub struct DiskBuilder<M> {
    pub(crate) mode: M,
}

impl DiskBuilder<FromLayers> {
    /// Create a builder that stores the immutable disk in `store`.
    pub fn new(store: Store) -> Self {
        Self {
            mode: FromLayers {
                layers: OciLayers::new(store.clone()),
                store,
                workdir: None,
                size: None,
                min_size: None,
                progress: Progress::noop(),
            },
        }
    }

    /// Add one layer from bytes.
    ///
    /// The builder reads the bytes once, checks them against `digest`, and
    /// stores them when the store does not have the digest. Add the layers in
    /// application order, from the base layer to the top layer.
    pub fn layer(mut self, bytes: impl Read + Send + 'static, digest: Digest) -> Self {
        self.mode.layers = self.mode.layers.layer(bytes, digest);
        self
    }

    /// Add one layer that is already in the store.
    pub fn stored_layer(mut self, digest: Digest) -> Self {
        self.mode.layers = self.mode.layers.stored_layer(digest);
        self
    }

    /// Add several layers that are already in the store.
    ///
    /// The function adds the layers in the order of the iterator.
    pub fn stored_layers(mut self, digests: impl IntoIterator<Item = Digest>) -> Self {
        self.mode.layers = self.mode.layers.stored_layers(digests);
        self
    }

    /// Write the temporary files into `path`.
    ///
    /// The builder uses a temporary directory when this method is not called.
    pub fn workdir(mut self, path: impl Into<PathBuf>) -> Self {
        self.mode.workdir = Some(path.into());
        self
    }

    /// Set the disk size in bytes.
    ///
    /// The value is the guest's hard disk limit. Choose this value when you
    /// build the disk, not for each job.
    ///
    /// The value must be a multiple of one ext4 block group (128 MiB) and at
    /// least the planned size for the layers. When this method is not called,
    /// the builder uses the planned size.
    pub fn size(mut self, bytes: u64) -> Self {
        self.mode.size = Some(bytes);
        self
    }

    /// Set the minimum disk size in bytes.
    ///
    /// The effective size is the larger of the planned size, an explicit
    /// [`size`](Self::size), and this minimum. Use this for a per-job
    /// minimum (for example from a `disk_mib` resource) where the planned
    /// size varies with the image layers.
    pub fn min_size(mut self, bytes: u64) -> Self {
        self.mode.min_size = Some(bytes);
        self
    }

    /// Set the progress sink. The default sink drops each event.
    pub fn progress(mut self, progress: Progress) -> Self {
        self.mode.progress = progress;
        self
    }

    /// Build the disk and store the artifact.
    ///
    /// The function blocks the async thread while it writes files. Use a
    /// multi-thread runtime, or call the function from a blocking task.
    /// # Errors
    ///
    /// Returns [`crate::Error::SizeTooSmall`] when the requested size is smaller than the planned size.
    /// Returns [`crate::Error::InvalidSize`] when the size is not a multiple of one block group.
    /// Returns [`crate::Error::LayerDigest`] when layer bytes do not match a digest.
    /// Returns [`crate::Error::Store`] when a store operation fails.
    /// Returns [`crate::Error::Io`] when a file operation fails.
    /// Returns [`crate::Error::Format`] when the ext4 formatter fails.
    /// Returns [`crate::Error::Zstd`] when a zstd layer is not valid.
    pub async fn build(self) -> Result<StoredDisk> {
        let FromLayers {
            store,
            layers,
            workdir,
            size,
            min_size,
            progress,
        } = self.mode;

        let (directory, _temporary) = match workdir {
            Some(path) => (path, None),
            None => {
                let temporary = tempfile::tempdir()?;
                (temporary.path().to_owned(), Some(temporary))
            }
        };

        let image = build_image(layers, &directory, size, min_size, &progress).await?;
        StoredDisk::store_with_progress(store, &image, directory.as_path(), &progress).await
    }
}

/// Build a qcow2 image from `layers` in `directory`.
///
/// The function writes the ext4 image and converts it to qcow2. The caller owns
/// `directory` and must keep it until the image is no longer needed.
pub(crate) async fn build_image(
    layers: OciLayers,
    directory: &Path,
    size: Option<u64>,
    min_size: Option<u64>,
    progress: &Progress,
) -> Result<QcowImage> {
    let prepared = layers
        .progress(progress.clone())
        .workdir(directory.to_owned())
        .prepare()
        .await?;
    let planned = prepared.plan().planned_size();
    let mut size = match size {
        Some(size) => {
            if size < planned {
                return Err(Error::SizeTooSmall {
                    planned,
                    requested: size,
                });
            }
            size
        }
        None => planned,
    };
    if let Some(minimum) = min_size {
        size = size.max(minimum);
    }

    let disk_path = directory.join("base.ext4");
    let mut disk = Ext4Disk::create(&disk_path, size, prepared.plan().seed())?;
    prepared.inject(&mut disk)?;
    let image = disk.finish()?;

    let qcow_path = directory.join("base.qcow2");
    convert_with_progress(image.path(), &qcow_path, progress)
}
