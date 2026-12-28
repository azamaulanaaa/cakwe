//! Build the immutable disk and store it.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::store::{Digest, Store};
use cakwe_progress::Progress;

use crate::disk::ext4::Ext4Disk;
use crate::disk::oci::OciLayers;
use crate::disk::qcow2::{Qcow2Error, QcowImage, convert_with_progress};
use crate::disk::store::StoredDisk;

use crate::disk::export::ExportError;
use crate::disk::ext4::Ext4Error;
use crate::disk::oci::OciError;
use crate::disk::root::RootError;
use crate::disk::size::SizeError;
use crate::disk::snapshot::SnapshotError;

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
    Store(#[from] crate::store::StoreError),

    /// A digest operation returned an error.
    #[error("the object store returned an error: {0}")]
    Digest(#[from] crate::store::DigestError),

    /// A file read or write failed.
    #[error("the disk builder could not read or write a file: {0}")]
    Io(#[from] std::io::Error),

    /// The filesystem has no space for a disk write.
    #[error(
        "the disk write to `{path}` failed while {operation}: {source}. Free space at `{path}`."
    )]
    OutOfSpace {
        /// The full path the write needed. The value is the parent
        /// directory when the write failed while creating the
        /// temporary directory.
        path: PathBuf,
        /// The operation that the write served.
        operation: &'static str,
        /// The io error.
        #[source]
        source: std::io::Error,
    },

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

    /// The caller cancelled the operation.
    #[error("the disk operation was cancelled")]
    Cancelled,
}

impl DiskError {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Store(_) => "disk.store",
            Self::Digest(_) => "disk.digest",
            Self::Io(_) => "disk.io",
            Self::OutOfSpace { .. } => "disk.out_of_space",
            Self::DiskNotFound(_) => "disk.not_found",
            Self::InvalidPath(_) => "disk.invalid_path",
            Self::Ext4(error) => error.code(),
            Self::Oci(error) => error.code(),
            Self::Snapshot(error) => error.code(),
            Self::Export(error) => error.code(),
            Self::Root(error) => error.code(),
            Self::Size(error) => error.code(),
            Self::Cancelled => "disk.cancelled",
        }
    }
}

/// Map one io failure to a disk error with path context.
///
/// An out-of-space failure reads as [`DiskError::OutOfSpace`] with
/// the full `path` and the `operation` text. Each other failure
/// keeps [`DiskError::Io`].
pub(crate) fn write_error(
    error: std::io::Error,
    path: &Path,
    operation: &'static str,
) -> DiskError {
    if error.kind() == std::io::ErrorKind::StorageFull {
        DiskError::OutOfSpace {
            path: path.to_path_buf(),
            operation,
            source: error,
        }
    } else {
        DiskError::Io(error)
    }
}

/// Return the parent directory of `path`, or the current directory.
///
/// A path with no parent component has the current directory as the
/// parent. The return value is never empty.
pub(crate) fn parent_or_current(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

impl From<Qcow2Error> for DiskError {
    fn from(error: Qcow2Error) -> Self {
        match error {
            Qcow2Error::Io(io) => Self::Io(io),
        }
    }
}

/// One pending layer in call order.
enum PendingLayer {
    /// Layer bytes and the digest.
    Buffered {
        /// The layer bytes reader.
        bytes: Box<dyn Read + Send + 'static>,
        /// The layer digest.
        digest: Digest,
    },
    /// One stored layer digest.
    Stored(Digest),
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
/// The `new` value holds no layers.
/// The build method takes the store.
/// A builder cannot build twice.
///
/// It does not know about registries, image manifests, or image metadata.
///
/// ```no_run
/// use std::io::Cursor;
///
/// use cakwe_core::{Digest, DiskBuilder, Store};
///
/// # async fn example(store: Store, bytes: Vec<u8>, digest: Digest)
/// # -> Result<(), cakwe_core::DiskError> {
/// let mut builder = DiskBuilder::new();
/// builder = builder.layer(Cursor::new(bytes), digest);
/// let disk = builder.build(store).await?;
/// println!("{}", disk.digest());
/// # Ok(())
/// # }
/// ```
pub struct DiskBuilder {
    layers: Vec<PendingLayer>,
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
    /// Create a builder with no layers.
    #[must_use]
    pub fn new() -> Self {
        Self {
            layers: Vec::new(),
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
    /// Calls accumulate in call order.
    pub fn layer(mut self, bytes: impl Read + Send + 'static, digest: Digest) -> Self {
        self.layers.push(PendingLayer::Buffered {
            bytes: Box::new(bytes),
            digest,
        });
        self
    }

    /// Add one layer that is already in the store.
    ///
    /// Calls accumulate in call order.
    pub fn stored_layer(mut self, digest: Digest) -> Self {
        self.layers.push(PendingLayer::Stored(digest));
        self
    }

    /// Add several layers that are already in the store.
    ///
    /// The function adds the layers in the order of the iterator.
    /// Calls accumulate in call order.
    pub fn stored_layers(mut self, digests: impl IntoIterator<Item = Digest>) -> Self {
        self.layers
            .extend(digests.into_iter().map(PendingLayer::Stored));
        self
    }

    /// Write the temporary files into `path`.
    ///
    /// The builder uses a temporary directory when this method is not called.
    /// The last call wins.
    pub fn workdir(mut self, path: impl Into<PathBuf>) -> Self {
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
    /// the builder uses the planned size. The last call wins.
    pub fn size(mut self, bytes: u64) -> Self {
        self.size = Some(bytes);
        self
    }

    /// Set the minimum disk size in bytes.
    ///
    /// The effective size is the larger of the planned size, an explicit
    /// [`size`](Self::size), and this minimum. Use this for a per-job
    /// minimum (for example from a `disk_mib` resource) where the planned
    /// size varies with the image layers.
    /// The default sets no minimum. The last call wins.
    pub fn min_size(mut self, bytes: u64) -> Self {
        self.min_size = Some(bytes);
        self
    }

    /// Set the progress sink. The default sink drops each event. The last call wins.
    pub fn progress(mut self, progress: Progress) -> Self {
        self.progress = progress;
        self
    }

    /// Build the disk and store the artifact.
    ///
    /// The method takes the store.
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
    pub async fn build(self, store: Store) -> Result<StoredDisk> {
        let Self {
            layers: pending_layers,
            workdir,
            size,
            min_size,
            progress,
        } = self;
        let mut layers = OciLayers::new(store.clone());
        for pending in pending_layers {
            layers = match pending {
                PendingLayer::Buffered { bytes, digest } => layers.layer(bytes, digest),
                PendingLayer::Stored(digest) => layers.stored_layer(digest),
            };
        }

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

impl Default for DiskBuilder {
    fn default() -> Self {
        Self::new()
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
    let layers = layers
        .progress(progress.clone())
        .workdir(directory.to_owned());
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
    // documented exception in the module docs in mod.rs.
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use crate::store::Digest;

    use super::DiskError;
    use crate::disk::export::ExportError;
    use crate::disk::ext4::Ext4Error;
    use crate::disk::oci::OciError;
    use crate::disk::root::RootError;
    use crate::disk::size::SizeError;
    use crate::disk::snapshot::SnapshotError;

    fn all_errors() -> std::result::Result<Vec<DiskError>, Box<dyn std::error::Error>> {
        let store = Digest::parse("bad")
            .err()
            .ok_or("the digest parse must fail")?;
        Ok(vec![
            DiskError::Store(crate::store::StoreError::NotFound {
                key: "key".to_owned(),
            }),
            DiskError::Digest(store),
            DiskError::Io(std::io::Error::other("test failure")),
            DiskError::OutOfSpace {
                path: PathBuf::from("/cache/volumes/disk.qcow2.zst"),
                operation: "compressing the volume archive",
                source: std::io::Error::from(std::io::ErrorKind::StorageFull),
            },
            DiskError::DiskNotFound(Digest::hash_bytes(b"disk")),
            DiskError::InvalidPath(PathBuf::from("path")),
            DiskError::Ext4(Ext4Error::SymlinkWithoutTarget("link".to_owned())),
            DiskError::Oci(OciError::EmptyLayer),
            DiskError::Snapshot(SnapshotError::InvalidSnapshotDir(PathBuf::from("missing"))),
            DiskError::Export(ExportError::InvalidExportEntry("../evil".to_owned())),
            DiskError::Root(RootError::RootDiskMissing(PathBuf::from("missing.qcow2"))),
            DiskError::Size(SizeError::InvalidSize(1)),
            DiskError::Cancelled,
        ])
    }

    #[test]
    fn codes_are_unique() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let errors = all_errors()?;
        assert_eq!(errors.len(), 13);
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
    fn a_full_filesystem_reads_as_out_of_space_with_the_path() {
        let mapped = super::write_error(
            std::io::Error::other("no space left on device"),
            std::path::Path::new("/cache/volumes/disk.qcow2.zst"),
            "compressing the volume archive",
        );
        // `other` has no StorageFull kind. Build the kind case too.
        let full = super::write_error(
            std::io::Error::from(std::io::ErrorKind::StorageFull),
            std::path::Path::new("/cache/volumes/disk.qcow2.zst"),
            "compressing the volume archive",
        );

        assert_eq!(mapped.code(), "disk.io", "each other failure keeps disk.io");
        assert_eq!(full.code(), "disk.out_of_space");
        assert_eq!(
            full.to_string(),
            "the disk write to `/cache/volumes/disk.qcow2.zst` failed while \
             compressing the volume archive: no storage space. \
             Free space at `/cache/volumes/disk.qcow2.zst`."
        );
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

        let planned = crate::disk::size::plan_size(0);
        let store = crate::store::Store::new(InMemory::new());
        let builder = DiskBuilder::new().size(1).size(planned);
        let disk = builder.build(store).await?;
        assert_eq!(disk.size(), planned);
        Ok(())
    }

    #[test]
    fn pending_layers_keep_call_order() {
        use std::io::Cursor;

        use super::{DiskBuilder, PendingLayer};

        let first = Digest::hash_bytes(b"first");
        let second = Digest::hash_bytes(b"second");
        let third = Digest::hash_bytes(b"third");
        let builder = DiskBuilder::new()
            .stored_layer(first.clone())
            .layer(Cursor::new(b"second bytes"), second.clone())
            .stored_layers([third.clone()]);
        let digests: Vec<Digest> = builder
            .layers
            .iter()
            .map(|layer| match layer {
                PendingLayer::Buffered { digest, .. } => digest.clone(),
                PendingLayer::Stored(digest) => digest.clone(),
            })
            .collect();
        assert_eq!(digests, [first, second, third]);
    }

    #[test]
    fn the_last_workdir_call_wins() {
        use super::DiskBuilder;

        let builder = DiskBuilder::new().workdir("/first").workdir("/second");
        assert_eq!(builder.workdir, Some(PathBuf::from("/second")));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_builder_builds_the_planned_size()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use object_store::memory::InMemory;

        use super::DiskBuilder;

        let planned = crate::disk::size::plan_size(0);
        let store = crate::store::Store::new(InMemory::new());
        let disk = DiskBuilder::new().build(store).await?;
        assert_eq!(disk.size(), planned);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_last_min_size_call_wins() -> std::result::Result<(), Box<dyn std::error::Error>> {
        use object_store::memory::InMemory;

        use super::DiskBuilder;

        let planned = crate::disk::size::plan_size(0);
        let minimum = planned + crate::GROUP_ALIGN;
        let store = crate::store::Store::new(InMemory::new());
        let builder = DiskBuilder::new().min_size(planned).min_size(minimum);
        let disk = builder.build(store).await?;
        assert_eq!(disk.size(), minimum);
        Ok(())
    }

    #[test]
    fn the_last_progress_call_wins() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use super::DiskBuilder;

        let first_reports = Arc::new(AtomicUsize::new(0));
        let second_reports = Arc::new(AtomicUsize::new(0));
        let first_sink = {
            let count = first_reports.clone();
            cakwe_progress::Progress::from_closure(move |_event| {
                count.fetch_add(1, Ordering::SeqCst);
            })
        };
        let second_sink = {
            let count = second_reports.clone();
            cakwe_progress::Progress::from_closure(move |_event| {
                count.fetch_add(1, Ordering::SeqCst);
            })
        };
        let builder = DiskBuilder::new()
            .progress(first_sink)
            .progress(second_sink);
        builder
            .progress
            .report(&cakwe_progress::ProgressEvent::PullStarted {
                reference: "test".to_owned(),
            });
        assert_eq!(
            first_reports.load(Ordering::SeqCst),
            0,
            "the first progress sink loses"
        );
        assert_eq!(
            second_reports.load(Ordering::SeqCst),
            1,
            "the last progress sink wins"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_builder_rejects_a_size_below_the_plan()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use object_store::memory::InMemory;

        use super::{DiskBuilder, DiskError};

        let store = crate::store::Store::new(InMemory::new());
        let result = DiskBuilder::new().size(1).build(store).await;
        assert!(
            matches!(
                result,
                Err(DiskError::Size(crate::SizeError::SizeTooSmall { .. }))
            ),
            "a size below the plan must fail: {result:?}"
        );
        Ok(())
    }
}
