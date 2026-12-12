//! Build the immutable disk and store it.

use std::io::Read;
use std::path::{Path, PathBuf};

use cakwe_progress::Progress;
use cakwe_store::{Digest, Store};

use crate::ext4::Ext4Disk;
use crate::oci::OciLayers;
use crate::qcow2::{Qcow2Error, QcowImage, convert_with_progress};
use crate::store::StoredDisk;

use crate::export::ExportError;
use crate::ext4::Ext4Error;
use crate::oci::OciError;
use crate::root::RootError;
use crate::size::SizeError;
use crate::snapshot::SnapshotError;

/// A result with [`DiskError`] as the error type.
pub type Result<T> = std::result::Result<T, DiskError>;

/// An error from the disk build.
///
/// The composing error wraps one error enum per module. The `code`
/// method delegates each wrapped variant to the inner code.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DiskError {
    /// The object store returned an error.
    #[error("the object store returned an error: {0}")]
    Store(#[from] cakwe_store::StoreError),

    /// A digest operation returned an error.
    #[error("the object store returned an error: {0}")]
    Digest(#[from] cakwe_store::DigestError),

    /// A file read or write failed.
    #[error("the disk builder could not read or write a file: {0}")]
    Io(#[from] std::io::Error),

    /// The stored disk is not in the store.
    #[error("the stored disk `{0}` is not in the object store")]
    DiskNotFound(Digest),

    /// A path is not valid UTF-8.
    #[error("the path is not valid UTF-8: `{0}`")]
    InvalidPath(PathBuf),

    /// The ext4 stage returned an error.
    #[error(transparent)]
    Ext4(#[from] Ext4Error),

    /// The OCI layer stage returned an error.
    #[error(transparent)]
    Oci(#[from] OciError),

    /// The snapshot stage returned an error.
    #[error(transparent)]
    Snapshot(#[from] SnapshotError),

    /// The export stage returned an error.
    #[error(transparent)]
    Export(#[from] ExportError),

    /// The root disk stage returned an error.
    #[error(transparent)]
    Root(#[from] RootError),

    /// The size stage returned an error.
    #[error(transparent)]
    Size(#[from] SizeError),
}

impl DiskError {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Store(_) => "disk.store",
            Self::Digest(_) => "disk.digest",
            Self::Io(_) => "disk.io",
            Self::DiskNotFound(_) => "disk.not_found",
            Self::InvalidPath(_) => "disk.invalid_path",
            Self::Ext4(error) => error.code(),
            Self::Oci(error) => error.code(),
            Self::Snapshot(error) => error.code(),
            Self::Export(error) => error.code(),
            Self::Root(error) => error.code(),
            Self::Size(error) => error.code(),
        }
    }
}

impl From<Qcow2Error> for DiskError {
    fn from(error: Qcow2Error) -> Self {
        match error {
            Qcow2Error::Io(io) => Self::Io(io),
        }
    }
}

/// Builds and stores the immutable disk.
///
/// The builder composes separate parts:
///
/// - [`OciLayers`] resolves the layers and measures them
/// - [`Ext4Disk`] writes the raw ext4 image
/// - [`crate::convert`] writes the qcow2 artifact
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
/// # -> Result<(), cakwe_disk::DiskError> {
/// let mut builder = DiskBuilder::new(store);
/// builder.layer(Cursor::new(bytes), digest);
/// let disk = builder.build().await?;
/// println!("{}", disk.digest());
/// # Ok(())
/// # }
/// ```
pub struct DiskBuilder {
    store: Store,
    layers: OciLayers,
    workdir: Option<PathBuf>,
    size: Option<u64>,
    min_size: Option<u64>,
    progress: Progress,
}

impl std::fmt::Debug for DiskBuilder {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DiskBuilder")
            .finish_non_exhaustive()
    }
}

impl DiskBuilder {
    /// Create a builder that stores the immutable disk in `store`.
    pub fn new(store: Store) -> Self {
        Self {
            layers: OciLayers::new(store.clone()),
            store,
            workdir: None,
            size: None,
            min_size: None,
            progress: Progress::noop(),
        }
    }

    /// Add one layer from bytes.
    ///
    /// The builder reads the bytes once, checks them against `digest`, and
    /// stores them when the store does not have the digest. Add the layers in
    /// application order, from the base layer to the top layer.
    pub fn layer(&mut self, bytes: impl Read + Send + 'static, digest: Digest) -> &mut Self {
        self.layers.layer(bytes, digest);
        self
    }

    /// Add one layer that is already in the store.
    pub fn stored_layer(&mut self, digest: Digest) -> &mut Self {
        self.layers.stored_layer(digest);
        self
    }

    /// Add several layers that are already in the store.
    ///
    /// The function adds the layers in the order of the iterator.
    pub fn stored_layers(&mut self, digests: impl IntoIterator<Item = Digest>) -> &mut Self {
        self.layers.stored_layers(digests);
        self
    }

    /// Write the temporary files into `path`.
    ///
    /// The builder uses a temporary directory when this method is not called.
    pub fn workdir(&mut self, path: impl Into<PathBuf>) -> &mut Self {
        self.workdir = Some(path.into());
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
    pub fn size(&mut self, bytes: u64) -> &mut Self {
        self.size = Some(bytes);
        self
    }

    /// Set the minimum disk size in bytes.
    ///
    /// The effective size is the larger of the planned size, an explicit
    /// [`size`](Self::size), and this minimum. Use this for a per-job
    /// minimum (for example from a `disk_mib` resource) where the planned
    /// size varies with the image layers.
    pub fn min_size(&mut self, bytes: u64) -> &mut Self {
        self.min_size = Some(bytes);
        self
    }

    /// Set the progress sink. The default sink drops each event.
    pub fn progress(&mut self, progress: Progress) -> &mut Self {
        self.progress = progress;
        self
    }

    /// Build the disk and store the artifact.
    ///
    /// The method consumes the builder. Layer preparation moves the
    /// owned layer readers into the materialized files.
    /// The function blocks the async thread while it writes files. Use a
    /// multi-thread runtime, or call the function from a blocking task.
    /// # Errors
    ///
    /// Returns [`crate::SizeError::SizeTooSmall`] when the requested size is smaller than the planned size.
    /// Returns [`crate::SizeError::InvalidSize`] when the size is not a multiple of one block group.
    /// Returns [`crate::OciError::LayerDigest`] when layer bytes do not match a digest.
    /// Returns [`DiskError::Store`] when a store operation fails.
    /// Returns [`DiskError::Io`] when a file operation fails.
    /// Returns [`crate::Ext4Error::Format`] when the ext4 formatter fails.
    /// Returns [`crate::OciError::Zstd`] when a zstd layer is not valid.
    pub async fn build(self) -> Result<StoredDisk> {
        let DiskBuilder {
            store,
            layers,
            workdir,
            size,
            min_size,
            progress,
        } = self;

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
    let mut layers = layers;
    layers.progress(progress.clone());
    layers.workdir(directory.to_owned());
    let prepared = layers.prepare().await?;
    let planned = prepared.plan().planned_size();
    let mut size = match size {
        Some(size) => {
            if size < planned {
                return Err(SizeError::SizeTooSmall {
                    planned,
                    requested: size,
                }
                .into());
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
    Ok(convert_with_progress(image.path(), &qcow_path, progress)?)
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    const fn assert_send<T: Send + 'static + ?Sized>() {}
    assert_send_sync::<DiskError>();
    // DiskBuilder owns OciLayers with boxed readers. The readers are Send
    // but not Sync.
    assert_send::<super::DiskBuilder>();
};
#[cfg(test)]
mod error_tests {
    // The two-sentence domain messages keep their trailing periods. See the
    // documented exception in the crate docs in lib.rs.
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use cakwe_store::Digest;

    use super::DiskError;
    use crate::export::ExportError;
    use crate::ext4::Ext4Error;
    use crate::oci::OciError;
    use crate::root::RootError;
    use crate::size::SizeError;
    use crate::snapshot::SnapshotError;

    fn all_errors() -> std::result::Result<Vec<DiskError>, Box<dyn std::error::Error>> {
        let store = Digest::parse("bad")
            .err()
            .ok_or("the digest parse must fail")?;
        Ok(vec![
            DiskError::Store(cakwe_store::StoreError::NotFound {
                key: "key".to_owned(),
            }),
            DiskError::Digest(store),
            DiskError::Io(std::io::Error::other("test failure")),
            DiskError::DiskNotFound(Digest::hash_bytes(b"disk")),
            DiskError::InvalidPath(PathBuf::from("path")),
            DiskError::Ext4(Ext4Error::SymlinkWithoutTarget("link".to_owned())),
            DiskError::Oci(OciError::EmptyLayer),
            DiskError::Snapshot(SnapshotError::InvalidSnapshotDir(PathBuf::from("missing"))),
            DiskError::Export(ExportError::InvalidExportEntry("../evil".to_owned())),
            DiskError::Root(RootError::RootDiskMissing(PathBuf::from("missing.qcow2"))),
            DiskError::Size(SizeError::InvalidSize(1)),
        ])
    }

    #[test]
    fn codes_are_unique() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let errors = all_errors()?;
        assert_eq!(errors.len(), 11);
        let codes: BTreeSet<_> = errors.iter().map(DiskError::code).collect();
        assert_eq!(codes.len(), errors.len());
        Ok(())
    }

    #[test]
    fn messages_have_no_semicolon() -> std::result::Result<(), Box<dyn std::error::Error>> {
        for error in all_errors()? {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_path_states_the_problem() {
        assert_eq!(
            DiskError::InvalidPath(PathBuf::from("path")).to_string(),
            "the path is not valid UTF-8: `path`"
        );
        assert_eq!(
            DiskError::InvalidPath(PathBuf::from("path")).code(),
            "disk.invalid_path"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn setters_overwrite_before_build() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        use object_store::memory::InMemory;

        use super::DiskBuilder;

        let planned = crate::plan_size(0);
        let store = cakwe_store::Store::new(InMemory::new());
        let mut builder = DiskBuilder::new(store);
        builder.size(1);
        builder.size(planned);
        let disk = builder.build().await?;
        assert_eq!(disk.size(), planned);
        Ok(())
    }
}
