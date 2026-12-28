//! OCI layer resolution and injection.
//!
//! The module knows about stores, digests, and layers. It does not know how an
//! ext4 image is laid out. It hands tar streams to an [`Ext4Disk`].

use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::store::{Digest, Store};
use cakwe_progress::{Progress, ProgressEvent, ProgressThrottle};
use sha2::Digest as _;
use tar::Archive;
use tokio::task::JoinSet;

use crate::disk::ext4::Ext4Disk;
use crate::disk::size::{BLOCK_SIZE, file_footprint, plan_size};
use crate::disk::tar::decompressed;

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
    Store(#[from] crate::store::StoreError),

    /// A digest operation returned an error.
    #[error("the object store returned an error: {0}")]
    Digest(#[from] crate::store::DigestError),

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

impl From<crate::disk::tar::DecompressError> for OciError {
    fn from(error: crate::disk::tar::DecompressError) -> Self {
        match error {
            crate::disk::tar::DecompressError::Io(error) => Self::Io(error),
            crate::disk::tar::DecompressError::Zstd(error) => Self::Zstd(error),
        }
    }
}

/// Layers for one disk, in application order.
///
/// Each layer is bytes and a digest, or a digest that is already in the store.
/// [`prepare`](Self::prepare) materializes the layers and measures them.
///
/// ```no_run
/// use cakwe_core::{Digest, Ext4Disk, OciLayers, Store};
///
/// # async fn example(store: Store, digest: Digest) -> Result<(), cakwe_core::DiskError> {
/// let mut layers = OciLayers::new(store);
/// layers = layers.stored_layer(digest);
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
    pub fn inject(&self, disk: &mut Ext4Disk) -> crate::disk::ext4::Result<()> {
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
    pub fn layer(mut self, bytes: impl Read + Send + 'static, digest: Digest) -> Self {
        self.layers.push(LayerInput::Bytes {
            digest,
            data: Box::new(bytes),
        });
        self
    }

    /// Add one layer that is already in the store.
    pub fn stored_layer(mut self, digest: Digest) -> Self {
        self.layers.push(LayerInput::Stored(digest));
        self
    }

    /// Add several layers that are already in the store.
    pub fn stored_layers(mut self, digests: impl IntoIterator<Item = Digest>) -> Self {
        for digest in digests {
            self = self.stored_layer(digest);
        }
        self
    }

    /// Write the temporary files into `path`.
    ///
    /// The layers use a temporary directory when this method is not called.
    pub fn workdir(mut self, path: impl Into<PathBuf>) -> Self {
        self.workdir = Some(path.into());
        self
    }

    /// Set the progress sink. The default sink drops each event.
    pub fn progress(mut self, progress: Progress) -> Self {
        self.progress = progress;
        self
    }

    /// Materialize and measure the layers.
    ///
    /// The method consumes the layer set. Each byte layer owns its reader.
    /// Preparation moves each reader into the materialized file. The
    /// function prepares independent layers with a small bounded number of
    /// concurrent tasks and returns them in input order. The function hashes
    /// byte layers while it writes the file. The function returns the first
    /// failure in input order.
    /// # Errors
    ///
    /// Returns [`OciError::LayerDigest`] when layer bytes do not match a digest.
    /// Returns [`OciError::Store`] when a store operation fails.
    /// Returns [`OciError::Io`] when a file operation fails.
    /// Returns [`OciError::Zstd`] when a zstd layer is not valid.
    pub async fn prepare(self) -> Result<PreparedLayers> {
        self.prepare_with(None, None).await
    }

    /// Materialize and measure the layers with optional test scheduling hooks.
    ///
    /// The function uses `concurrency_override` instead of the production
    /// bound when it holds a value. The function sends each joined layer
    /// index to `joined_probe` when it holds a sender.
    async fn prepare_with(
        self,
        concurrency_override: Option<usize>,
        joined_probe: Option<tokio::sync::mpsc::UnboundedSender<usize>>,
    ) -> Result<PreparedLayers> {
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

        let total = inputs.len();
        let concurrency = concurrency_override
            .unwrap_or_else(|| layer_prep_concurrency(total))
            .max(1);
        let mut pending: VecDeque<(usize, LayerInput)> = inputs.into_iter().enumerate().collect();
        let mut results: Vec<Option<Result<PreparedLayer>>> = (0..total).map(|_| None).collect();
        let mut tasks = JoinSet::new();
        let mut first_error: Option<(usize, OciError)> = None;

        while !pending.is_empty() || !tasks.is_empty() {
            while first_error.is_none() && tasks.len() < concurrency {
                let Some((index, input)) = pending.pop_front() else {
                    break;
                };
                let task_store = store.clone();
                let task_directory = directory.clone();
                tasks.spawn(async move {
                    let prepared = prepare_layer(task_store, task_directory, index, input).await;
                    (index, prepared)
                });
            }
            let Some(joined) = tasks.join_next().await else {
                break;
            };
            let joined_index = match joined {
                Ok((index, Ok(prepared))) => {
                    results[index] = Some(Ok(prepared));
                    Some(index)
                }
                Ok((index, Err(error))) => {
                    if first_error.as_ref().is_none_or(|(first, _)| index < *first) {
                        first_error = Some((index, error));
                    }
                    Some(index)
                }
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some((usize::MAX, join_error(error)));
                    }
                    None
                }
            };
            if let (Some(probe), Some(index)) = (&joined_probe, joined_index) {
                let _ = probe.send(index);
            }
        }
        if let Some((_, error)) = first_error {
            return Err(error);
        }

        let mut files = Vec::with_capacity(total);
        let mut digests = Vec::with_capacity(total);
        let mut measured = 0_u64;
        let mut seed = Vec::new();
        for (index, result) in results.into_iter().enumerate() {
            let Some(result) = result else {
                return Err(OciError::Io(std::io::Error::other(format!(
                    "the layer `{index}` produced no result"
                ))));
            };
            let prepared = result?;
            measured = measured.saturating_add(prepared.bytes);
            seed.extend_from_slice(prepared.digest.to_string().as_bytes());
            seed.push(0);
            files.push(directory.join(format!("layer-{index}")));
            digests.push(prepared.digest);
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

/// The maximum number of layer preparation tasks at one time.
const MAX_LAYER_PREP_CONCURRENCY: usize = 4;

/// Return the bounded concurrency for `count` layers.
fn layer_prep_concurrency(count: usize) -> usize {
    if count == 0 {
        return 1;
    }
    let parallelism = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    parallelism.clamp(1, MAX_LAYER_PREP_CONCURRENCY).min(count)
}

/// Map a blocking task failure to an OCI error.
fn join_error(error: tokio::task::JoinError) -> OciError {
    OciError::Io(std::io::Error::other(error))
}

/// One prepared layer file.
struct PreparedLayer {
    /// The layer digest.
    digest: Digest,
    /// The measured byte total from [`measure_file`].
    bytes: u64,
}

/// Materialize, verify, store, and measure one layer.
async fn prepare_layer(
    store: Store,
    directory: PathBuf,
    index: usize,
    input: LayerInput,
) -> Result<PreparedLayer> {
    let path = directory.join(format!("layer-{index}"));
    match input {
        LayerInput::Bytes { digest, data } => {
            let task_path = path.clone();
            let expected = digest.clone();
            tokio::task::spawn_blocking(move || -> Result<()> {
                let mut data = data;
                let file = File::create(&task_path)?;
                let mut writer = HashingWriter::new(file);
                std::io::copy(&mut data, &mut writer)?;
                let (file, actual) = writer.finish()?;
                drop(file);
                if actual != expected {
                    return Err(OciError::LayerDigest { expected, actual });
                }
                Ok(())
            })
            .await
            .map_err(join_error)??;

            if !store.has(&digest).await? {
                let file = tokio::fs::File::open(&path).await?;
                store.put(&digest, file).await?;
            }

            let task_path = path.clone();
            let bytes =
                tokio::task::spawn_blocking(move || measure_file(&task_path).map(|m| m.bytes))
                    .await
                    .map_err(join_error)??;
            Ok(PreparedLayer { digest, bytes })
        }
        LayerInput::Stored(digest) => {
            let mut file = tokio::fs::File::create(&path).await?;
            store.get(&digest, &mut file).await?;
            drop(file);

            let task_path = path.clone();
            let bytes =
                tokio::task::spawn_blocking(move || measure_file(&task_path).map(|m| m.bytes))
                    .await
                    .map_err(join_error)??;
            Ok(PreparedLayer { digest, bytes })
        }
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

/// A reader that reports byte progress through a throttle.
///
/// The wrapper counts bytes only. It does not change the bytes.
/// It reports progress through a [`ProgressThrottle`] with the default
/// 16 MiB byte step and one second time step. It reports one final
/// event at the file size. A zero-byte file reports the final event
/// when a read reaches end of input. It reports no event after the
/// final event. The reported values increase strictly.
struct CountingRead<R> {
    inner: R,
    progress: Progress,
    index: usize,
    total: usize,
    digest: String,
    total_bytes: u64,
    done_bytes: u64,
    last_reported: u64,
    final_reported: bool,
    throttle: ProgressThrottle,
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
        Self::with_throttle(
            inner,
            progress,
            index,
            total,
            digest,
            total_bytes,
            ProgressThrottle::new(),
        )
    }

    /// Create a counting reader with one progress throttle.
    fn with_throttle(
        inner: R,
        progress: Progress,
        index: usize,
        total: usize,
        digest: String,
        total_bytes: u64,
        throttle: ProgressThrottle,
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
            final_reported: false,
            throttle,
        }
    }

    /// Report progress when the throttle is due or the end is reached.
    fn report_if_due(&mut self) {
        if self.final_reported {
            return;
        }
        if self.total_bytes > 0 && self.done_bytes >= self.total_bytes {
            self.report_final(self.total_bytes);
            return;
        }
        if self.done_bytes <= self.last_reported {
            return;
        }
        if !self.throttle.should_report(self.done_bytes) {
            return;
        }
        self.last_reported = self.done_bytes;
        self.report_event(self.done_bytes);
    }

    /// Report the final event at most one time.
    fn report_final(&mut self, done_bytes: u64) {
        if self.final_reported {
            return;
        }
        self.final_reported = true;
        let done_bytes = done_bytes.max(self.last_reported);
        self.last_reported = done_bytes;
        self.report_event(done_bytes);
    }

    /// Send one progress event at `done_bytes`.
    fn report_event(&self, done_bytes: u64) {
        self.progress.report(&ProgressEvent::LayerExtractProgress {
            index: self.index,
            total: self.total,
            digest: self.digest.clone(),
            done_bytes,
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
        if buffer.is_empty() {
            return Ok(count);
        }
        self.done_bytes = self.done_bytes.saturating_add(count as u64);
        if count == 0 {
            if self.total_bytes == 0 {
                self.report_final(0);
            }
        } else if self.total_bytes > 0 {
            self.report_if_due();
        }
        Ok(count)
    }
}

/// The measured footprint of one tar file.
///
/// The byte total keeps the footprint rule for each entry. The
/// count fields hold one inode per entry. The directory bytes hold
/// the directory entry space per directory, rounded up to blocks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TarMeasure {
    /// The byte footprint of all entries. One block per directory
    /// entry is part of the byte total.
    pub(crate) bytes: u64,
    /// The count of entries that are not directories. Each such
    /// entry needs one inode.
    pub(crate) files: u64,
    /// The count of directories. The count includes the root
    /// directory. Each directory needs one inode.
    pub(crate) directories: u64,
    /// The directory entry bytes. The value sums one block run per
    /// directory. Each run covers the entries in that directory.
    /// The value is a lower-bound estimate. Indexed directory blocks
    /// are not part of the value.
    pub(crate) directory_bytes: u64,
}

/// A reader that hashes every byte it returns.
struct HashingReader<R> {
    inner: R,
    hasher: sha2::Sha256,
}

impl<R> HashingReader<R> {
    /// Create a reader that wraps `inner`.
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: sha2::Sha256::new(),
        }
    }

    /// Return the digest of every byte that the wrapper returned.
    fn finish(self) -> Digest {
        let Self { hasher, .. } = self;
        Digest::from_sha256(&hasher.finalize().into())
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buffer)?;
        if read > 0 {
            self.hasher.update(&buffer[..read]);
        }
        Ok(read)
    }
}

/// A writer that hashes every byte it accepts.
struct HashingWriter<W> {
    inner: W,
    hasher: sha2::Sha256,
}

impl<W> HashingWriter<W> {
    /// Create a writer that wraps `inner`.
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: sha2::Sha256::new(),
        }
    }
}

impl<W: Write> HashingWriter<W> {
    /// Flush the inner writer and return it with the accepted bytes digest.
    fn finish(mut self) -> std::io::Result<(W, Digest)> {
        self.inner.flush()?;
        let Self { inner, hasher } = self;
        let digest = Digest::from_sha256(&hasher.finalize().into());
        Ok((inner, digest))
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(buffer)?;
        if written > 0 {
            self.hasher.update(&buffer[..written]);
        }
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Return the measured footprint of the tar file at `path`.
///
/// The function counts the footprint of each entry. The function also
/// counts one block for each directory entry in the byte total. The
/// function counts files and directories for the inode plan. The
/// function sums directory entry bytes per directory. One entry
/// record takes eight bytes plus the name length. The record rounds
/// up to four bytes. Each directory takes at least one block. The
/// dot records take space in each directory. The root directory
/// also holds the `lost+found` record.
///
/// # Errors
///
/// Returns [`OciError::Io`] when a file operation fails.
/// Returns [`OciError::Zstd`] when a zstd stream is not valid.
pub(crate) fn measure_file(path: &Path) -> Result<TarMeasure> {
    let file = File::open(path)?;
    measure_reader(file)
}

/// Measure the tar file at `path` and hash its bytes in one pass.
///
/// The function returns the same measurement as [`measure_file`] and the
/// digest of every byte of the file.
///
/// # Errors
///
/// Returns [`OciError::Io`] when a file operation fails.
/// Returns [`OciError::Zstd`] when a zstd stream is not valid.
pub(crate) fn measure_and_digest_file(path: &Path) -> Result<(TarMeasure, Digest)> {
    let file = File::open(path)?;
    measure_and_digest_reader(file)
}

/// Measure one tar reader and hash every byte in one pass.
///
/// The function returns the same measurement as [`measure_reader`] and the
/// digest of every byte that the reader returns. It reads any bytes after
/// the tar end marker before it returns.
fn measure_and_digest_reader(reader: impl Read) -> Result<(TarMeasure, Digest)> {
    let mut hashing = HashingReader::new(reader);
    let measure = measure_reader(&mut hashing)?;
    std::io::copy(&mut hashing, &mut std::io::sink())?;
    Ok((measure, hashing.finish()))
}

/// Return the measured footprint of one tar reader.
fn measure_reader(reader: impl Read) -> Result<TarMeasure> {
    let mut archive = Archive::new(decompressed(reader)?);
    let mut measure = TarMeasure::default();
    let mut entry_bytes: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut directory_paths: std::collections::HashSet<String> = std::collections::HashSet::new();

    for entry in archive.entries()? {
        let entry = entry?;
        measure.bytes = measure.bytes.saturating_add(file_footprint(entry.size()));
        let entry_path = entry.path()?;
        let is_dir = entry.header().entry_type().is_dir();
        if is_dir {
            measure.bytes = measure.bytes.saturating_add(BLOCK_SIZE as u64);
            measure.directories = measure.directories.saturating_add(1);
            directory_paths.insert(
                entry_path
                    .to_string_lossy()
                    .trim_end_matches('/')
                    .to_owned(),
            );
        } else {
            measure.files = measure.files.saturating_add(1);
        }
        let parent = entry_path
            .parent()
            .map(|parent| parent.to_string_lossy().into_owned())
            .unwrap_or_default();
        let name_len = entry_path
            .file_name()
            .map(|name| name.to_string_lossy().len() as u64)
            .unwrap_or(0);
        let record = name_len.saturating_add(8).div_ceil(4).saturating_mul(4);
        let sum = entry_bytes.entry(parent).or_default();
        *sum = sum.saturating_add(record);
    }

    measure.directories = measure.directories.saturating_add(1);
    let mut parents: std::collections::HashSet<String> = entry_bytes.keys().cloned().collect();
    parents.extend(directory_paths);
    parents.insert(String::new());
    let block = BLOCK_SIZE as u64;
    for parent in parents {
        // The dot records take 24 bytes in each directory. The root
        // directory also holds the `lost+found` record of 20 bytes.
        let mut grouped = entry_bytes
            .get(&parent)
            .copied()
            .unwrap_or(0)
            .saturating_add(24);
        if parent.is_empty() {
            grouped = grouped.saturating_add(20);
        }
        let grouped = grouped.div_ceil(block).saturating_mul(block);
        measure.directory_bytes = measure.directory_bytes.saturating_add(grouped.max(block));
    }

    Ok(measure)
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
    use std::io::{Cursor, Read, Write};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use crate::store::{Digest, Store};
    use object_store::memory::InMemory;
    use tar::Archive;

    use super::{LayerFile, file_layer, files_layer};
    use super::{
        OciError, OciLayers, Result, layer_prep_concurrency, measure_and_digest_file,
        measure_and_digest_reader, measure_file, measure_reader, plan_size,
    };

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
    fn layer_extract_progress_throttles_and_keeps_the_final_total() -> Result<()> {
        use std::sync::{Arc, Mutex};

        use cakwe_progress::Progress;

        let events = Arc::new(Mutex::new(Vec::new()));
        let recorded = events.clone();
        let progress = Progress::from_closure(move |event| {
            if let Ok(mut list) = recorded.lock() {
                list.push(event.clone());
            }
        });
        let total = 20 * 1024 * 1024_u64;
        let mut reader = super::CountingRead::with_throttle(
            Cursor::new(vec![0_u8; 20 * 1024 * 1024]),
            progress,
            0,
            1,
            "sha256:test".to_owned(),
            total,
            cakwe_progress::ProgressThrottle::with_steps(
                cakwe_progress::PROGRESS_STEP_BYTES,
                Duration::from_secs(3600),
            ),
        );
        let mut sink = Vec::new();
        std::io::copy(&mut reader, &mut sink)?;

        let events = events
            .lock()
            .map_err(|_| OciError::Io(std::io::Error::other("test lock poisoned")))?;
        let done: Vec<u64> = events
            .iter()
            .filter_map(|event| match event {
                cakwe_progress::ProgressEvent::LayerExtractProgress { done_bytes, .. } => {
                    Some(*done_bytes)
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            done,
            [16 * 1024 * 1024, total],
            "20 MiB must report at the 16 MiB step and at the total"
        );
        Ok(())
    }

    #[test]
    fn layer_extract_progress_reports_one_final_event_for_over_total_and_zero_total() -> Result<()>
    {
        use cakwe_progress::{Progress, ProgressEvent, ProgressThrottle};

        let collect = |data: Vec<u8>, total: u64| -> Result<Vec<(u64, u64)>> {
            let events = Arc::new(Mutex::new(Vec::new()));
            let recorded = events.clone();
            let progress = Progress::from_closure(move |event| {
                if let Ok(mut list) = recorded.lock() {
                    list.push(event.clone());
                }
            });
            let mut reader = super::CountingRead::with_throttle(
                Cursor::new(data),
                progress,
                0,
                1,
                "sha256:test".to_owned(),
                total,
                ProgressThrottle::with_steps(4, Duration::from_secs(3600)),
            );
            let mut buffer = [0_u8; 2];
            loop {
                let count = reader.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
            }
            let events = events
                .lock()
                .map_err(|_| OciError::Io(std::io::Error::other("test lock poisoned")))?;
            Ok(events
                .iter()
                .filter_map(|event| match event {
                    ProgressEvent::LayerExtractProgress {
                        done_bytes,
                        total_bytes,
                        ..
                    } => Some((*done_bytes, *total_bytes)),
                    _ => None,
                })
                .collect())
        };

        let over = collect(vec![0_u8; 13], 10)?;
        assert_eq!(
            over,
            [(4, 10), (8, 10), (10, 10)],
            "over-total data must report the declared total one time"
        );
        let zero = collect(Vec::new(), 0)?;
        assert_eq!(
            zero,
            [(0, 0)],
            "a zero-byte layer must report one final event at zero"
        );
        Ok(())
    }

    #[test]
    fn layer_extract_progress_reports_zero_total_final_event_only_at_eof() -> Result<()> {
        use cakwe_progress::{Progress, ProgressEvent, ProgressThrottle};

        let events = Arc::new(Mutex::new(Vec::new()));
        let recorded = events.clone();
        let progress = Progress::from_closure(move |event| {
            if let Ok(mut list) = recorded.lock() {
                list.push(event.clone());
            }
        });
        let mut reader = super::CountingRead::with_throttle(
            Cursor::new(Vec::new()),
            progress,
            0,
            1,
            "sha256:test".to_owned(),
            0,
            ProgressThrottle::with_steps(4, Duration::from_secs(3600)),
        );
        {
            let events = events
                .lock()
                .map_err(|_| OciError::Io(std::io::Error::other("test lock poisoned")))?;
            assert!(
                events.is_empty(),
                "the constructor must not emit a zero-total final event"
            );
        }
        assert_eq!(
            reader.read(&mut [])?,
            0,
            "an empty buffer must not report an EOF event"
        );
        {
            let events = events
                .lock()
                .map_err(|_| OciError::Io(std::io::Error::other("test lock poisoned")))?;
            assert!(
                events.is_empty(),
                "an empty read buffer must not emit the zero-total final event"
            );
        }
        let mut buffer = [0_u8; 2];
        assert_eq!(reader.read(&mut buffer)?, 0, "empty input must reach EOF");
        assert_eq!(reader.read(&mut buffer)?, 0, "EOF must repeat without data");
        let events = events
            .lock()
            .map_err(|_| OciError::Io(std::io::Error::other("test lock poisoned")))?;
        let done: Vec<(u64, u64)> = events
            .iter()
            .filter_map(|event| match event {
                ProgressEvent::LayerExtractProgress {
                    done_bytes,
                    total_bytes,
                    ..
                } => Some((*done_bytes, *total_bytes)),
                _ => None,
            })
            .collect();
        assert_eq!(
            done,
            [(0, 0)],
            "a zero-byte layer must report its final event one time at EOF"
        );
        Ok(())
    }

    #[test]
    fn layer_extract_progress_omits_the_zero_total_final_event_on_read_failure() -> Result<()> {
        use cakwe_progress::{Progress, ProgressThrottle};

        let events = Arc::new(Mutex::new(Vec::new()));
        let recorded = events.clone();
        let progress = Progress::from_closure(move |event| {
            if let Ok(mut list) = recorded.lock() {
                list.push(event.clone());
            }
        });
        let mut reader = super::CountingRead::with_throttle(
            FailingReader::new(Vec::new(), 0, std::io::ErrorKind::PermissionDenied),
            progress,
            0,
            1,
            "sha256:test".to_owned(),
            0,
            ProgressThrottle::with_steps(4, Duration::from_secs(3600)),
        );
        {
            let events = events
                .lock()
                .map_err(|_| OciError::Io(std::io::Error::other("test lock poisoned")))?;
            assert!(
                events.is_empty(),
                "the constructor must not emit a zero-total final event"
            );
        }
        let mut buffer = [0_u8; 2];
        assert!(
            reader.read(&mut buffer).is_err(),
            "the injected read failure must propagate"
        );
        let events = events
            .lock()
            .map_err(|_| OciError::Io(std::io::Error::other("test lock poisoned")))?;
        assert!(
            events.is_empty(),
            "a read failure must not emit a zero-total final event: {events:?}"
        );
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

    /// Write one tar file with `entries` and return its path.
    fn tar_with_entries(
        directory: &Path,
        entries: &[(&str, tar::EntryType, &[u8])],
    ) -> Result<PathBuf> {
        let path = directory.join("measure.tar");
        let file = std::fs::File::create(&path)?;
        let mut builder = tar::Builder::new(file);
        for (name, kind, bytes) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_entry_type(*kind);
            builder.append_data(&mut header, *name, *bytes)?;
        }
        builder.finish()?;
        Ok(path)
    }

    #[test]
    fn measure_counts_files_directories_and_directory_bytes() -> Result<()> {
        use tar::EntryType;

        let directory = tempfile::tempdir()?;
        let path = tar_with_entries(
            directory.path(),
            &[
                ("a.txt", EntryType::Regular, b"hello"),
                ("b.txt", EntryType::Regular, b""),
                ("sub", EntryType::Directory, b""),
                ("sub/c.txt", EntryType::Regular, b"abc"),
            ],
        )?;

        let measure = super::measure_file(&path)?;

        assert_eq!(measure.files, 3, "three regular entries need inodes");
        assert_eq!(
            measure.directories, 2,
            "the count holds the sub directory and the root"
        );
        assert_eq!(
            measure.bytes,
            4352 + 256 + (256 + 4096) + 4352,
            "the byte total keeps the footprint rule"
        );
        assert_eq!(
            measure.directory_bytes,
            2 * 4096,
            "one block run per directory holds the small entry lists"
        );
        Ok(())
    }

    #[test]
    fn measure_grows_directory_bytes_for_one_wide_directory() -> Result<()> {
        use tar::EntryType;

        let directory = tempfile::tempdir()?;
        let owned: Vec<(String, EntryType, Vec<u8>)> = (0..1000)
            .map(|index| (format!("wide/f{index:04}"), EntryType::Regular, Vec::new()))
            .collect();
        let entries: Vec<(&str, EntryType, &[u8])> =
            std::iter::once(("wide", EntryType::Directory, &[][..]))
                .chain(
                    owned
                        .iter()
                        .map(|(name, kind, bytes)| (name.as_str(), *kind, bytes.as_slice())),
                )
                .collect();
        let path = tar_with_entries(directory.path(), &entries)?;

        let measure = super::measure_file(&path)?;

        assert_eq!(measure.files, 1000, "every wide entry needs an inode");
        assert_eq!(measure.directories, 2, "the count holds wide and the root");
        assert_eq!(
            measure.directory_bytes,
            5 * 4096,
            "1000 short names need four blocks in wide and one in the root"
        );
        Ok(())
    }

    fn error_signature(error: &OciError) -> (String, String, Option<std::io::ErrorKind>) {
        let kind = match error {
            OciError::Io(source) => Some(source.kind()),
            _ => None,
        };
        (error.code().to_owned(), error.to_string(), kind)
    }

    fn assert_file_matches_separate_passes(path: &Path) -> Result<()> {
        let separate_measure = measure_file(path);
        let separate_digest = Digest::hash_reader(std::fs::File::open(path)?)?;
        let combined = measure_and_digest_file(path);
        match (separate_measure, combined) {
            (Ok(expected), Ok((measure, digest))) => {
                assert_eq!(
                    measure,
                    expected,
                    "the combined measure must match for {}",
                    path.display()
                );
                assert_eq!(
                    digest,
                    separate_digest,
                    "the combined digest must match for {}",
                    path.display()
                );
            }
            (Err(expected), Err(actual)) => {
                assert_eq!(
                    error_signature(&actual),
                    error_signature(&expected),
                    "the combined error must match the separate error for {}",
                    path.display()
                );
            }
            (expected, actual) => {
                return Err(OciError::Io(std::io::Error::other(format!(
                    "the separate and combined results must agree for {}: separate={expected:?} combined={actual:?}",
                    path.display()
                ))));
            }
        }
        Ok(())
    }

    fn assert_bytes_match_separate_passes(
        directory: &Path,
        name: &str,
        bytes: &[u8],
    ) -> Result<()> {
        let path = directory.join(name);
        std::fs::write(&path, bytes)?;
        assert_file_matches_separate_passes(&path)
    }

    #[test]
    fn measure_and_digest_matches_separate_passes() -> Result<()> {
        use tar::EntryType;

        let directory = tempfile::tempdir()?;
        let path = tar_with_entries(
            directory.path(),
            &[
                ("a.txt", EntryType::Regular, b"hello"),
                ("sub", EntryType::Directory, b""),
                ("sub/b.txt", EntryType::Regular, b"world"),
            ],
        )?;
        let measure = measure_file(&path)?;
        let expected = Digest::hash_reader(std::fs::File::open(&path)?)?;

        let (combined, digest) = measure_and_digest_file(&path)?;

        assert_eq!(combined, measure, "the combined pass keeps the measurement");
        assert_eq!(digest, expected, "the combined pass hashes the file bytes");
        Ok(())
    }

    #[test]
    fn measure_and_digest_matches_separate_passes_for_trailing_and_short_files() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (_, tar_bytes) = file_layer("/a.txt", 0o644, b"hello world")?;
        let mut trailing = tar_bytes.clone();
        trailing.extend_from_slice(b"trailing bytes after the tar end marker");
        let fixtures: [(&str, Vec<u8>); 6] = [
            ("trailing.tar", trailing),
            ("empty.tar", Vec::new()),
            ("one-byte.tar", vec![b'a']),
            ("short-header.tar", vec![0_u8; 100]),
            (
                "short.tar",
                tar_bytes[..tar_bytes.len().saturating_div(2)].to_vec(),
            ),
            (
                "header-only.tar",
                tar_bytes[..512.min(tar_bytes.len())].to_vec(),
            ),
        ];

        for (name, bytes) in fixtures {
            assert_bytes_match_separate_passes(directory.path(), name, &bytes)?;
        }
        Ok(())
    }

    #[test]
    fn measure_and_digest_matches_separate_passes_for_compressed_tar() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (_, tar_bytes) = file_layer("/a.txt", 0o644, b"compressed hello")?;

        let mut zstd = zstd::stream::write::Encoder::new(Vec::new(), 3)?;
        zstd.write_all(&tar_bytes)?;
        let compressed = zstd.finish()?;
        assert_bytes_match_separate_passes(directory.path(), "layer.tar.zst", &compressed)?;

        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(&tar_bytes)?;
        let compressed = gzip.finish()?;
        assert_bytes_match_separate_passes(directory.path(), "layer.tar.gz", &compressed)?;
        Ok(())
    }

    /// A reader that returns `data` up to `fail_at` bytes and then fails.
    struct FailingReader {
        data: Vec<u8>,
        offset: usize,
        fail_at: usize,
        kind: std::io::ErrorKind,
    }

    impl FailingReader {
        /// Create a reader that fails after `fail_at` bytes.
        fn new(data: Vec<u8>, fail_at: usize, kind: std::io::ErrorKind) -> Self {
            Self {
                data,
                offset: 0,
                fail_at,
                kind,
            }
        }

        /// Return the injected read error.
        fn error(&self) -> std::io::Error {
            std::io::Error::new(
                self.kind,
                format!("injected read failure at {}", self.fail_at),
            )
        }
    }

    impl Read for FailingReader {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if self.offset >= self.fail_at {
                return Err(self.error());
            }
            let limit = self.fail_at.min(self.data.len());
            let take = (limit - self.offset).min(buffer.len());
            if take == 0 {
                return Err(self.error());
            }
            buffer[..take].copy_from_slice(&self.data[self.offset..self.offset + take]);
            self.offset += take;
            Ok(take)
        }
    }

    /// Return the kind and message of one I/O error.
    fn io_signature(error: &std::io::Error) -> (std::io::ErrorKind, String) {
        (error.kind(), error.to_string())
    }

    #[test]
    fn measure_and_digest_matches_separate_errors_for_injected_read_failures() -> Result<()> {
        let (_, tar_bytes) = file_layer("/a.txt", 0o644, b"error fixture")?;

        let fail_at = 128.min(tar_bytes.len());
        let separate = measure_reader(FailingReader::new(
            tar_bytes.clone(),
            fail_at,
            std::io::ErrorKind::PermissionDenied,
        ));
        let combined = measure_and_digest_reader(FailingReader::new(
            tar_bytes.clone(),
            fail_at,
            std::io::ErrorKind::PermissionDenied,
        ));
        match (separate, combined) {
            (Err(expected), Err(actual)) => assert_eq!(
                error_signature(&actual),
                error_signature(&expected),
                "the measure read error must match"
            ),
            (expected, actual) => {
                return Err(OciError::Io(std::io::Error::other(format!(
                    "both passes must fail during measure: separate={expected:?} combined={actual:?}"
                ))));
            }
        }

        let mut with_trailing = tar_bytes.clone();
        with_trailing.extend(std::iter::repeat_n(0xa5_u8, 256 * 1024));
        let fail_at = tar_bytes.len() + 64 * 1024;
        let expected_measure = measure_reader(Cursor::new(with_trailing.clone()))?;
        let separate_measure = match measure_reader(FailingReader::new(
            with_trailing.clone(),
            fail_at,
            std::io::ErrorKind::BrokenPipe,
        )) {
            Ok(measure) => measure,
            Err(error) => {
                return Err(OciError::Io(std::io::Error::other(format!(
                    "the separate measure must finish before the trailing read error: {error}"
                ))));
            }
        };
        assert_eq!(
            separate_measure, expected_measure,
            "the separate measure must ignore the trailing read error"
        );

        let separate_digest_error = match Digest::hash_reader(FailingReader::new(
            with_trailing.clone(),
            fail_at,
            std::io::ErrorKind::BrokenPipe,
        )) {
            Err(crate::store::DigestError::Io(error)) => error,
            other => {
                return Err(OciError::Io(std::io::Error::other(format!(
                    "the separate digest must fail with an I/O error: {other:?}"
                ))));
            }
        };
        let combined_error = match measure_and_digest_reader(FailingReader::new(
            with_trailing,
            fail_at,
            std::io::ErrorKind::BrokenPipe,
        )) {
            Err(OciError::Io(error)) => error,
            other => {
                return Err(OciError::Io(std::io::Error::other(format!(
                    "the combined pass must fail with an I/O error: {other:?}"
                ))));
            }
        };
        assert_eq!(
            io_signature(&combined_error),
            io_signature(&separate_digest_error),
            "the trailing read error must match the separate digest error"
        );
        assert_eq!(combined_error.kind(), std::io::ErrorKind::BrokenPipe);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn prepare_keeps_layer_results_and_seed_in_input_order() -> Result<()> {
        let store = Store::new(InMemory::new());
        let mut fixtures = Vec::new();
        for index in 0..3 {
            let content = format!("layer fixture {index}");
            let (digest, bytes) = file_layer(&format!("/file-{index}"), 0o644, content.as_bytes())?;
            store.put_bytes(&digest, &bytes).await?;
            fixtures.push((digest, bytes));
        }
        let order = [2_usize, 0, 1];
        let mut layers = OciLayers::new(store);
        for index in order {
            layers = layers.stored_layer(fixtures[index].0.clone());
        }

        let prepared = layers.prepare().await?;

        let mut expected_seed = Vec::new();
        let mut expected_bytes = 0_u64;
        for (position, index) in order.into_iter().enumerate() {
            let (digest, bytes) = &fixtures[index];
            assert_eq!(
                std::fs::read(&prepared.files[position])?,
                bytes.as_slice(),
                "the layer at input position {position} must keep its bytes"
            );
            expected_seed.extend_from_slice(digest.to_string().as_bytes());
            expected_seed.push(0);
            expected_bytes = expected_bytes.saturating_add(bytes.len() as u64);
        }
        assert_eq!(prepared.plan().seed(), expected_seed.as_slice());
        assert_eq!(prepared.plan().planned_size(), plan_size(expected_bytes));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn prepare_materializes_verifies_and_stores_byte_layers() -> Result<()> {
        let store = Store::new(InMemory::new());
        let (digest, bytes) = file_layer("/layer.bin", 0o755, b"byte layer")?;

        let prepared = OciLayers::new(store.clone())
            .layer(Cursor::new(bytes.clone()), digest.clone())
            .prepare()
            .await?;
        assert!(
            store.has(&digest).await?,
            "a missing byte layer must enter the store"
        );
        assert_eq!(std::fs::read(&prepared.files[0])?, bytes.as_slice());

        let again = OciLayers::new(store.clone())
            .layer(Cursor::new(bytes.clone()), digest.clone())
            .prepare()
            .await?;
        assert_eq!(std::fs::read(&again.files[0])?, bytes.as_slice());

        let expected = Digest::hash_bytes(b"expected layer");
        let wrong = b"different layer".to_vec();
        let result = OciLayers::new(store.clone())
            .layer(Cursor::new(wrong.clone()), expected.clone())
            .prepare()
            .await;
        assert!(
            matches!(
                &result,
                Err(OciError::LayerDigest {
                    expected: found_expected,
                    actual,
                }) if found_expected == &expected && *actual == Digest::hash_bytes(&wrong)
            ),
            "a mismatched layer must fail with LayerDigest: {result:?}"
        );
        assert!(
            !store.has(&expected).await?,
            "a mismatched layer must not enter the store"
        );
        Ok(())
    }

    /// A guard that records one active layer read.
    struct ActiveLayer {
        /// The shared active read count.
        active: Arc<AtomicUsize>,
    }

    impl ActiveLayer {
        /// Record one active read and update the observed peak.
        fn enter(active: &Arc<AtomicUsize>, peak: &Arc<AtomicUsize>) -> Self {
            let current = active.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(current, Ordering::SeqCst);
            Self {
                active: Arc::clone(active),
            }
        }
    }

    impl Drop for ActiveLayer {
        fn drop(&mut self) {
            self.active.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Wait on a one-shot test gate without sleeping.
    fn wait_io_gate(gate: &Mutex<Option<std::sync::mpsc::Receiver<()>>>) -> std::io::Result<()> {
        let receiver = match gate.lock() {
            Ok(mut guard) => guard.take(),
            Err(_) => return Err(std::io::Error::other("the test gate lock is poisoned")),
        };
        let Some(receiver) = receiver else {
            return Err(std::io::Error::other("the test gate was not available"));
        };
        receiver
            .recv_timeout(Duration::from_secs(5))
            .map_err(|error| {
                std::io::Error::other(format!("the test gate did not release: {error}"))
            })
    }

    /// Release a one-shot test gate.
    fn signal_io_gate(sender: &std::sync::mpsc::Sender<()>) -> std::io::Result<()> {
        sender
            .send(())
            .map_err(|error| std::io::Error::other(format!("the test gate closed: {error}")))
    }

    /// Receive one started layer index with a failure timeout.
    async fn receive_started_layer(
        receiver: &mut tokio::sync::mpsc::UnboundedReceiver<usize>,
    ) -> Result<usize> {
        let value = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
            .await
            .map_err(|_| OciError::Io(std::io::Error::other("a layer did not start")))?;
        value.ok_or_else(|| OciError::Io(std::io::Error::other("the started channel closed")))
    }

    /// A reader that reports its start and waits on a gate before reading.
    struct ControlledReader {
        /// The layer index.
        index: usize,
        /// The layer bytes.
        data: Cursor<Vec<u8>>,
        /// The started event sender.
        started: tokio::sync::mpsc::UnboundedSender<usize>,
        /// The read gate.
        gate: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        /// The shared active read count.
        active: Arc<AtomicUsize>,
        /// The shared observed peak.
        peak: Arc<AtomicUsize>,
        /// Whether the reader passed its first read.
        entered: bool,
    }

    impl Read for ControlledReader {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if !self.entered {
                self.entered = true;
                let _guard = ActiveLayer::enter(&self.active, &self.peak);
                let _ = self.started.send(self.index);
                wait_io_gate(&self.gate)?;
            }
            self.data.read(buffer)
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn prepare_selects_lowest_index_error_when_a_later_layer_fails_first() -> Result<()> {
        let store = Store::new(InMemory::new());
        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
        let (release_zero_tx, release_zero_rx) = std::sync::mpsc::channel::<()>();
        let (release_one_tx, release_one_rx) = std::sync::mpsc::channel::<()>();
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let expected_zero = Digest::hash_bytes(b"expected layer zero");
        let wrong_zero = b"wrong layer zero".to_vec();
        let expected_one = Digest::hash_bytes(b"expected layer one");
        let wrong_one = b"wrong layer one".to_vec();
        let layers = OciLayers::new(store)
            .layer(
                ControlledReader {
                    index: 0,
                    data: Cursor::new(wrong_zero.clone()),
                    started: started_tx.clone(),
                    gate: Mutex::new(Some(release_zero_rx)),
                    active: active.clone(),
                    peak: peak.clone(),
                    entered: false,
                },
                expected_zero.clone(),
            )
            .layer(
                ControlledReader {
                    index: 1,
                    data: Cursor::new(wrong_one.clone()),
                    started: started_tx,
                    gate: Mutex::new(Some(release_one_rx)),
                    active: active.clone(),
                    peak: peak.clone(),
                    entered: false,
                },
                expected_one,
            );
        let (joined_tx, mut joined_rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
        let task = tokio::spawn(async move { layers.prepare_with(Some(2), Some(joined_tx)).await });

        let first_started = receive_started_layer(&mut started_rx).await?;
        let second_started = receive_started_layer(&mut started_rx).await?;
        let mut started = [first_started, second_started];
        started.sort_unstable();
        assert_eq!(
            started,
            [0, 1],
            "both layers must be active at the same time"
        );
        assert!(
            peak.load(Ordering::SeqCst) >= 2,
            "two layers must be active at the same time"
        );

        signal_io_gate(&release_one_tx)?;
        let joined = tokio::time::timeout(Duration::from_secs(5), joined_rx.recv())
            .await
            .map_err(|_| OciError::Io(std::io::Error::other("layer 1 was not joined")))?;
        assert_eq!(
            joined,
            Some(1),
            "layer 1 must finish before layer 0 returns"
        );

        signal_io_gate(&release_zero_tx)?;
        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .map_err(|_| OciError::Io(std::io::Error::other("prepare did not finish")))?
            .map_err(|error| OciError::Io(std::io::Error::other(error)))?;

        assert!(
            matches!(
                &result,
                Err(OciError::LayerDigest {
                    expected: found,
                    actual,
                }) if found == &expected_zero && *actual == Digest::hash_bytes(&wrong_zero)
            ),
            "the lowest failing layer must select the error: {result:?}"
        );
        assert_eq!(
            active.load(Ordering::SeqCst),
            0,
            "every layer read must finish"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn prepare_keeps_layer_files_until_its_temporary_directory_drops() -> Result<()> {
        let store = Store::new(InMemory::new());
        let (digest, bytes) = file_layer("/layer.bin", 0o644, b"lifetime")?;
        store.put_bytes(&digest, &bytes).await?;

        let prepared = OciLayers::new(store.clone())
            .stored_layer(digest.clone())
            .prepare()
            .await?;
        let file = prepared.files[0].clone();
        let directory = file
            .parent()
            .ok_or_else(|| OciError::Io(std::io::Error::other("the layer file has no parent")))?
            .to_path_buf();
        assert!(file.is_file(), "the layer file exists until drop");
        drop(prepared);
        assert!(
            !file.exists(),
            "the temporary layer file must be removed on drop"
        );
        assert!(
            !directory.exists(),
            "the temporary directory must be removed on drop"
        );

        let workdir = tempfile::tempdir()?;
        let prepared = OciLayers::new(store)
            .stored_layer(digest)
            .workdir(workdir.path().to_path_buf())
            .prepare()
            .await?;
        let file = prepared.files[0].clone();
        assert!(
            file.starts_with(workdir.path()),
            "the layer file must sit in the explicit workdir"
        );
        drop(prepared);
        assert!(
            file.is_file(),
            "an explicit workdir keeps its layer file after drop"
        );
        Ok(())
    }

    /// A reader that waits for its peer reader before it returns bytes.
    struct RendezvousReader {
        /// The layer bytes.
        data: Cursor<Vec<u8>>,
        /// The shared active read count.
        active: Arc<AtomicUsize>,
        /// The shared observed peak.
        peak: Arc<AtomicUsize>,
        /// Whether the reader passed its first read.
        entered: bool,
        /// The sender that signals the peer reader.
        peer_signal: std::sync::mpsc::Sender<()>,
        /// The gate that waits for the peer reader.
        peer_gate: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }

    impl Read for RendezvousReader {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if !self.entered {
                self.entered = true;
                let _guard = ActiveLayer::enter(&self.active, &self.peak);
                signal_io_gate(&self.peer_signal)?;
                wait_io_gate(&self.peer_gate)?;
            }
            self.data.read(buffer)
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn prepare_bounds_actual_layer_concurrency() -> Result<()> {
        let store = Store::new(InMemory::new());
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let (zero_tx, zero_rx) = std::sync::mpsc::channel::<()>();
        let (one_tx, one_rx) = std::sync::mpsc::channel::<()>();
        let (digest_zero, bytes_zero) = file_layer("/layer-0", 0o644, b"concurrent layer 0")?;
        let (digest_one, bytes_one) = file_layer("/layer-1", 0o644, b"concurrent layer 1")?;
        let layers = OciLayers::new(store)
            .layer(
                RendezvousReader {
                    data: Cursor::new(bytes_zero),
                    active: active.clone(),
                    peak: peak.clone(),
                    entered: false,
                    peer_signal: zero_tx,
                    peer_gate: Mutex::new(Some(one_rx)),
                },
                digest_zero,
            )
            .layer(
                RendezvousReader {
                    data: Cursor::new(bytes_one),
                    active: active.clone(),
                    peak: peak.clone(),
                    entered: false,
                    peer_signal: one_tx,
                    peer_gate: Mutex::new(Some(zero_rx)),
                },
                digest_one,
            );

        let prepared = layers.prepare_with(Some(2), None).await?;

        assert_eq!(prepared.files.len(), 2);
        let observed = peak.load(Ordering::SeqCst);
        assert!(
            observed >= 2,
            "the forced concurrency must run two layers at the same time: {observed}"
        );
        assert!(
            observed <= 2,
            "the forced concurrency 2 must cap layer concurrency: {observed}"
        );
        assert_eq!(
            active.load(Ordering::SeqCst),
            0,
            "every layer read must finish"
        );
        Ok(())
    }

    #[test]
    fn layer_prep_concurrency_is_bounded() {
        assert_eq!(layer_prep_concurrency(0), 1);
        assert_eq!(layer_prep_concurrency(1), 1);
        assert!(
            layer_prep_concurrency(100) <= super::MAX_LAYER_PREP_CONCURRENCY,
            "layer preparation must keep a bounded concurrency"
        );
        assert_eq!(
            layer_prep_concurrency(2),
            layer_prep_concurrency(100).min(2),
            "the layer count caps the concurrency"
        );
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
    // documented exception in the module docs in mod.rs.
    use std::collections::BTreeSet;

    use crate::store::Digest;

    use super::OciError;

    fn all_errors() -> std::result::Result<Vec<OciError>, Box<dyn std::error::Error>> {
        let store = Digest::parse("bad")
            .err()
            .ok_or("the digest parse must fail")?;
        Ok(vec![
            OciError::Zstd(ruzstd::decoding::errors::FrameDecoderError::NotYetInitialized),
            OciError::Store(crate::store::StoreError::NotFound {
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
