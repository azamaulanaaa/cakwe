//! OCI layer resolution and injection.
//!
//! The module knows about stores, digests, and layers. It does not know how an
//! ext4 image is laid out. It hands tar streams to an [`Ext4Disk`].

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Instant;

use cakwe_progress::{Progress, ProgressEvent};
use cakwe_store::{Digest, Store};
use tar::Archive;

use crate::ext4::Ext4Disk;
use crate::size::{BLOCK_SIZE, file_footprint, plan_size};
use crate::tar::decompressed;

/// A result with [`OciError`] as the error type.
pub(crate) type Result<T> = std::result::Result<T, OciError>;

/// An error from OCI layer resolution.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OciError {
    /// A zstd layer is not valid.
    #[error("the zstd decoder stopped with an error: {0}")]
    Zstd(#[from] ruzstd::decoding::errors::FrameDecoderError),

    /// The object store returned an error.
    #[error("the object store returned an error: {0}")]
    Store(#[from] cakwe_store::StoreError),

    /// A digest operation returned an error.
    #[error("the object store returned an error: {0}")]
    Digest(#[from] cakwe_store::DigestError),

    /// A file read or write failed.
    #[error("the disk builder could not read or write a file: {0}")]
    Io(#[from] std::io::Error),

    /// A layer has no files.
    #[error("the layer has no files. Add at least one file to the layer.")]
    EmptyLayer,

    /// The layer bytes do not match the layer digest.
    #[error("the layer with digest `{expected}` has different bytes: actual digest is `{actual}`")]
    LayerDigest {
        /// The digest that the caller supplied.
        expected: Digest,
        /// The digest of the bytes.
        actual: Digest,
    },

    /// A layer path is not absolute.
    #[error("the layer path must be absolute: `{0}`")]
    InvalidLayerPath(PathBuf),
}

impl OciError {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Zstd(_) => "disk.zstd",
            Self::Store(_) => "disk.store",
            Self::Digest(_) => "disk.digest",
            Self::Io(_) => "disk.io",
            Self::EmptyLayer => "disk.empty_layer",
            Self::LayerDigest { .. } => "disk.layer_digest",
            Self::InvalidLayerPath(_) => "disk.invalid_layer_path",
        }
    }
}

impl From<crate::tar::DecompressError> for OciError {
    fn from(error: crate::tar::DecompressError) -> Self {
        match error {
            crate::tar::DecompressError::Io(error) => Self::Io(error),
            crate::tar::DecompressError::Zstd(error) => Self::Zstd(error),
        }
    }
}

/// Layers for one disk, in application order.
///
/// Each layer is bytes and a digest, or a digest that is already in the store.
/// [`prepare`](Self::prepare) materializes the layers and measures them.
///
/// ```no_run
/// use cakwe_disk::{Ext4Disk, OciLayers};
/// use cakwe_store::{Digest, Store};
///
/// # async fn example(store: Store, digest: Digest) -> Result<(), cakwe_disk::DiskError> {
/// let mut layers = OciLayers::new(store);
/// layers.stored_layer(digest);
/// let prepared = layers.prepare().await?;
///
/// let mut disk = Ext4Disk::create(
///     std::path::Path::new("/tmp/image.ext4"),
///     prepared.plan().planned_size(),
///     prepared.plan().seed(),
/// )?;
/// prepared.inject(&mut disk)?;
/// let image = disk.finish()?;
/// # let _ = image;
/// # Ok(())
/// # }
/// ```
pub struct OciLayers {
    store: Store,
    layers: Vec<LayerInput>,
    workdir: Option<PathBuf>,
    progress: Progress,
}

/// One layer of the build.
enum LayerInput {
    /// Bytes that the builder stores before it uses them.
    Bytes {
        digest: Digest,
        data: Box<dyn Read + Send>,
    },
    /// A layer that is already in the store.
    Stored(Digest),
}

/// The measured size and seed for a layer set.
#[derive(Debug)]
pub struct LayerPlan {
    planned: u64,
    seed: Vec<u8>,
}

impl LayerPlan {
    /// Return the planned disk size in bytes.
    #[must_use]
    pub fn planned_size(&self) -> u64 {
        self.planned
    }

    /// Return the filesystem UUID seed.
    #[must_use]
    pub fn seed(&self) -> &[u8] {
        &self.seed
    }
}

/// Layers that are materialized and measured.
///
/// The value keeps the temporary files until it is dropped.
#[derive(Debug)]
pub struct PreparedLayers {
    files: Vec<PathBuf>,
    digests: Vec<Digest>,
    progress: Progress,
    plan: LayerPlan,
    _temporary: Option<tempfile::TempDir>,
}

impl PreparedLayers {
    /// Return the measured plan.
    #[must_use]
    pub fn plan(&self) -> &LayerPlan {
        &self.plan
    }

    /// Apply every layer to `disk`.
    ///
    /// Add the layers in the order that the caller supplied them.
    /// # Errors
    ///
    /// Returns [`crate::Ext4Error::Io`] when a layer file cannot be opened or read.
    /// Returns [`crate::Ext4Error::Format`] when the formatter rejects a layer.
    /// Returns [`crate::Ext4Error::Zstd`] when a zstd layer is not valid.
    pub fn inject(&self, disk: &mut Ext4Disk) -> crate::ext4::Result<()> {
        let total = self.files.len();
        for (index, (path, digest)) in self.files.iter().zip(&self.digests).enumerate() {
            let digest_text = digest.to_string();
            self.progress.report(&ProgressEvent::LayerExtractStarted {
                index,
                total,
                digest: digest_text.clone(),
            });
            let started = Instant::now();
            let file = File::open(path)?;
            let total_bytes = file.metadata()?.len();
            let reader = CountingRead::new(
                file,
                self.progress.clone(),
                index,
                total,
                digest_text.clone(),
                total_bytes,
            );
            disk.add_tar(reader)?;
            self.progress.report(&ProgressEvent::LayerExtracted {
                index,
                total,
                digest: digest_text,
                elapsed: started.elapsed(),
            });
        }
        Ok(())
    }
}

impl std::fmt::Debug for OciLayers {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("OciLayers").finish_non_exhaustive()
    }
}

impl OciLayers {
    /// Create a layer set that reads from `store`.
    pub fn new(store: Store) -> Self {
        Self {
            store,
            layers: Vec::new(),
            workdir: None,
            progress: Progress::noop(),
        }
    }

    /// Add one layer from bytes.
    ///
    /// The builder reads the bytes once, checks them against `digest`, and
    /// stores them when the store does not have the digest.
    pub fn layer(&mut self, bytes: impl Read + Send + 'static, digest: Digest) -> &mut Self {
        self.layers.push(LayerInput::Bytes {
            digest,
            data: Box::new(bytes),
        });
        self
    }

    /// Add one layer that is already in the store.
    pub fn stored_layer(&mut self, digest: Digest) -> &mut Self {
        self.layers.push(LayerInput::Stored(digest));
        self
    }

    /// Add several layers that are already in the store.
    pub fn stored_layers(&mut self, digests: impl IntoIterator<Item = Digest>) -> &mut Self {
        for digest in digests {
            self.stored_layer(digest);
        }
        self
    }

    /// Write the temporary files into `path`.
    ///
    /// The layers use a temporary directory when this method is not called.
    pub fn workdir(&mut self, path: impl Into<PathBuf>) -> &mut Self {
        self.workdir = Some(path.into());
        self
    }

    /// Set the progress sink. The default sink drops each event.
    pub fn progress(&mut self, progress: Progress) -> &mut Self {
        self.progress = progress;
        self
    }

    /// Materialize and measure the layers.
    ///
    /// The method consumes the layer set. Each byte layer owns its reader.
    /// Preparation moves each reader into the materialized file.
    /// # Errors
    ///
    /// Returns [`OciError::LayerDigest`] when layer bytes do not match a digest.
    /// Returns [`OciError::Store`] when a store operation fails.
    /// Returns [`OciError::Io`] when a file operation fails.
    /// Returns [`OciError::Zstd`] when a zstd layer is not valid.
    pub async fn prepare(self) -> Result<PreparedLayers> {
        let Self {
            store,
            layers: inputs,
            workdir,
            progress,
        } = self;

        let (directory, temporary) = match workdir {
            Some(path) => (path, None),
            None => {
                let temporary = tempfile::tempdir()?;
                (temporary.path().to_owned(), Some(temporary))
            }
        };

        let mut files = Vec::with_capacity(inputs.len());
        let mut digests = Vec::with_capacity(inputs.len());
        let mut measured = 0_u64;
        let mut seed = Vec::new();

        for (index, input) in inputs.into_iter().enumerate() {
            let path = directory.join(format!("layer-{index}"));
            let digest = match input {
                LayerInput::Bytes { digest, mut data } => {
                    let mut file = File::create(&path)?;
                    std::io::copy(&mut data, &mut file)?;
                    file.sync_all()?;

                    let actual = Digest::hash_reader(std::fs::File::open(&path)?)?;
                    if actual != digest {
                        return Err(OciError::LayerDigest {
                            expected: digest.clone(),
                            actual,
                        });
                    }

                    if !store.has(&digest).await? {
                        let file = tokio::fs::File::open(&path).await?;
                        store.put(&digest, file).await?;
                    }

                    digest
                }
                LayerInput::Stored(digest) => {
                    let mut file = tokio::fs::File::create(&path).await?;
                    store.get(&digest, &mut file).await?;
                    file.sync_all().await?;
                    drop(file);

                    digest
                }
            };

            measured = measured.saturating_add(measure_file(&path)?);
            seed.extend_from_slice(digest.to_string().as_bytes());
            seed.push(0);
            files.push(path);
            digests.push(digest);
        }

        Ok(PreparedLayers {
            files,
            digests,
            progress,
            plan: LayerPlan {
                planned: plan_size(measured),
                seed,
            },
            _temporary: temporary,
        })
    }
}

/// Build one tar layer that contains one file.
///
/// The layer stores `bytes` at `path` with `mode`, owner `0:0`, and time 0.
/// The digest is the sha256 of the tar bytes, so the same input always yields
/// the same layer and the same base-disk key.
///
/// `path` must be absolute. The path must not contain parent or current
/// segments. The tar entry drops the leading slash.
/// # Errors
///
/// Returns [`OciError::InvalidLayerPath`] when the path is not absolute.
/// Returns [`OciError::InvalidLayerPath`] when the path has parent or current segments.
/// Returns [`OciError::Io`] when a tar write fails.
pub fn file_layer(path: &str, mode: u32, bytes: &[u8]) -> Result<(Digest, Vec<u8>)> {
    files_layer(&[LayerFile::new(path, mode, bytes)])
}

/// One regular file in an injected layer.
#[derive(Clone, Copy, Debug)]
pub struct LayerFile<'a> {
    path: &'a str,
    mode: u32,
    bytes: &'a [u8],
}

impl<'a> LayerFile<'a> {
    /// Create one layer file.
    ///
    /// The path must be absolute and must not contain `.` or `..` segments.
    /// The mode is the Unix permission bits. The layer keeps the bytes until
    /// [`files_layer`] returns.
    pub fn new(path: &'a str, mode: u32, bytes: &'a [u8]) -> Self {
        Self { path, mode, bytes }
    }
}

/// Build one tar layer that holds several regular files.
///
/// Each path must be absolute and must not contain `.` or `..` segments. The
/// files are written in the order given, with fixed owner and time values, so
/// the same input always produces the same digest. The caller can use this
/// function to put the agent and the qemu-user binary in one injected layer.
/// # Errors
///
/// Returns [`OciError::EmptyLayer`] when the list is empty.
/// Returns [`OciError::InvalidLayerPath`] when a path is not safe.
/// Returns [`OciError::Io`] when a tar write fails.
pub fn files_layer(files: &[LayerFile<'_>]) -> Result<(Digest, Vec<u8>)> {
    if files.is_empty() {
        return Err(OciError::EmptyLayer);
    }

    let mut archive = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut archive);
        for file in files {
            let path = file.path;
            if !path.starts_with('/') || path.len() < 2 {
                return Err(OciError::InvalidLayerPath(PathBuf::from(path)));
            }
            // Reject parent and current segments. The component iterator hides
            // a current segment after the root. The segment scan catches that
            // case.
            let has_dot_segment = path
                .split('/')
                .any(|segment| segment == ".." || segment == ".");
            let has_dot_component = Path::new(path).components().any(|component| {
                matches!(
                    component,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            });
            if has_dot_segment || has_dot_component {
                return Err(OciError::InvalidLayerPath(PathBuf::from(path)));
            }

            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(file.bytes.len() as u64);
            header.set_mode(file.mode);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            header.set_cksum();
            builder.append_data(&mut header, path.trim_start_matches('/'), file.bytes)?;
        }
        builder.finish()?;
    }

    let digest = Digest::hash_reader(archive.as_slice())?;
    Ok((digest, archive))
}

/// The byte count between two extract progress events.
const REPORT_STEP_BYTES: u64 = 1024 * 1024;

/// A reader that reports each accepted byte count.
///
/// The wrapper counts bytes only. It does not change the bytes.
/// It reports at most one event per [`REPORT_STEP_BYTES`] chunk.
/// It always reports the chunk that reaches the file size.
struct CountingRead<R> {
    inner: R,
    progress: Progress,
    index: usize,
    total: usize,
    digest: String,
    total_bytes: u64,
    done_bytes: u64,
    last_reported: u64,
}

impl<R> CountingRead<R> {
    /// Create a counting reader for one layer file.
    fn new(
        inner: R,
        progress: Progress,
        index: usize,
        total: usize,
        digest: String,
        total_bytes: u64,
    ) -> Self {
        Self {
            inner,
            progress,
            index,
            total,
            digest,
            total_bytes,
            done_bytes: 0,
            last_reported: 0,
        }
    }

    /// Report progress when the byte step or the end is reached.
    fn report_if_due(&mut self) {
        let due = self.done_bytes.saturating_sub(self.last_reported) >= REPORT_STEP_BYTES
            || (self.total_bytes > 0 && self.done_bytes >= self.total_bytes);
        if !due {
            return;
        }
        self.last_reported = self.done_bytes;
        self.progress.report(&ProgressEvent::LayerExtractProgress {
            index: self.index,
            total: self.total,
            digest: self.digest.clone(),
            done_bytes: self.done_bytes,
            total_bytes: self.total_bytes,
        });
    }
}

impl<R> Read for CountingRead<R>
where
    R: Read,
{
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.done_bytes = self.done_bytes.saturating_add(count as u64);
        if count > 0 {
            self.report_if_due();
        }
        Ok(count)
    }
}

/// Return the bytes that one tar file needs in an image.
///
/// The function counts the footprint of each entry. The function also
/// counts one block for each directory entry.
pub(crate) fn measure_file(path: &Path) -> Result<u64> {
    let file = File::open(path)?;
    let mut archive = Archive::new(decompressed(file)?);
    let mut total = 0_u64;

    for entry in archive.entries()? {
        let entry = entry?;
        total = total.saturating_add(file_footprint(entry.size()));
        if entry.header().entry_type().is_dir() {
            total = total.saturating_add(BLOCK_SIZE as u64);
        }
    }

    Ok(total)
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    const fn assert_send<T: Send + 'static + ?Sized>() {}
    assert_send_sync::<OciError>();
    assert_send_sync::<PreparedLayers>();
    // OciLayers owns boxed readers. The readers are Send but not Sync.
    assert_send::<OciLayers>();
};
#[cfg(test)]
mod tests {
    use std::path::Path;

    use tar::Archive;

    use super::{LayerFile, file_layer, files_layer};
    use super::{OciError, Result};
    use cakwe_store::Digest;

    #[test]
    fn the_file_layer_is_stable() -> Result<()> {
        let first = file_layer("/.cakwe/agent", 0o755, b"binary")?;
        let second = file_layer("/.cakwe/agent", 0o755, b"binary")?;

        assert_eq!(first.0, second.0);
        assert_eq!(first.1, second.1);
        assert_eq!(first.0, Digest::hash_reader(first.1.as_slice())?);
        Ok(())
    }

    #[test]
    fn the_file_layer_keeps_the_path_mode_and_bytes() -> Result<()> {
        let (_, bytes) = file_layer("/.cakwe/agent", 0o755, b"binary")?;
        let mut archive = Archive::new(bytes.as_slice());
        let mut entries = archive.entries()?;
        let entry = entries
            .next()
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))??;

        assert_eq!(entry.path()?.as_ref(), Path::new(".cakwe/agent"));
        assert_eq!(entry.header().mode()?, 0o755);
        assert_eq!(entry.header().uid()?, 0);
        assert_eq!(entry.header().mtime()?, 0);
        Ok(())
    }

    #[test]
    fn a_multi_file_layer_keeps_every_entry() -> Result<()> {
        let first = files_layer(&[
            LayerFile::new("/.cakwe/agent", 0o755, b"agent"),
            LayerFile::new("/.cakwe/qemu-aarch64-static", 0o755, b"qemu"),
        ])?;
        let second = files_layer(&[
            LayerFile::new("/.cakwe/agent", 0o755, b"agent"),
            LayerFile::new("/.cakwe/qemu-aarch64-static", 0o755, b"qemu"),
        ])?;
        assert_eq!(first, second);

        let mut archive = Archive::new(first.1.as_slice());
        let mut entries = Vec::new();
        for entry in archive.entries()? {
            entries.push(entry?.path()?.into_owned());
        }
        assert_eq!(
            entries,
            [
                Path::new(".cakwe/agent").to_path_buf(),
                Path::new(".cakwe/qemu-aarch64-static").to_path_buf(),
            ]
        );
        Ok(())
    }

    #[test]
    fn an_empty_layer_is_rejected() {
        assert!(matches!(files_layer(&[]), Err(OciError::EmptyLayer)));
    }

    #[test]
    fn a_relative_layer_path_is_rejected() {
        assert!(matches!(
            file_layer("relative", 0o755, b""),
            Err(OciError::InvalidLayerPath(_))
        ));
    }

    #[test]
    fn parent_and_current_segments_are_rejected() {
        for path in ["/../escape", "/a/../../escape", "/a/./b", "/./escape"] {
            assert!(
                matches!(
                    file_layer(path, 0o755, b""),
                    Err(OciError::InvalidLayerPath(_))
                ),
                "path {path} must fail"
            );
        }
    }
}

#[cfg(test)]
mod error_tests {
    // The two-sentence domain messages keep their trailing periods. See the
    // documented exception in the crate docs in lib.rs.
    use std::collections::BTreeSet;

    use cakwe_store::Digest;

    use super::OciError;

    fn all_errors() -> std::result::Result<Vec<OciError>, Box<dyn std::error::Error>> {
        let store = Digest::parse("bad")
            .err()
            .ok_or("the digest parse must fail")?;
        Ok(vec![
            OciError::Zstd(ruzstd::decoding::errors::FrameDecoderError::NotYetInitialized),
            OciError::Store(cakwe_store::StoreError::NotFound {
                key: "key".to_owned(),
            }),
            OciError::Digest(store),
            OciError::Io(std::io::Error::other("test failure")),
            OciError::EmptyLayer,
            OciError::LayerDigest {
                expected: Digest::hash_bytes(b"expected"),
                actual: Digest::hash_bytes(b"actual"),
            },
            OciError::InvalidLayerPath(std::path::PathBuf::from("path")),
        ])
    }

    #[test]
    fn codes_are_unique() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let errors = all_errors()?;
        assert_eq!(errors.len(), 7);
        let codes: BTreeSet<_> = errors.iter().map(OciError::code).collect();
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
    fn messages_state_the_fix() {
        assert_eq!(
            OciError::EmptyLayer.to_string(),
            "the layer has no files. Add at least one file to the layer."
        );
    }

    #[test]
    fn digest_mismatch_names_the_expected_digest_first() {
        let expected = Digest::hash_bytes(b"expected");
        let actual = Digest::hash_bytes(b"actual");
        let error = OciError::LayerDigest {
            expected: expected.clone(),
            actual: actual.clone(),
        };

        assert_eq!(
            error.to_string(),
            format!(
                "the layer with digest `{expected}` has different bytes: actual digest is `{actual}`"
            )
        );
        assert_eq!(error.code(), "disk.layer_digest");
    }
}
