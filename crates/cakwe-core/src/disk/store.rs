//! Store a disk artifact in the object store.

use std::fs::File;
use std::future::Future;
use std::io::{BufReader, Read, Write};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use crate::store::{Digest, Store, StoreError, StreamOperation};
use cakwe_progress::{Progress, ProgressEvent};
use sha2::Digest as _;
use tokio::io::AsyncWrite;
use tokio::sync::mpsc;
use zstd::stream::read::Decoder as ZstdDecoder;
use zstd::stream::write::Encoder as ZstdEncoder;

use crate::disk::builder::{DiskError, Result};
use crate::disk::qcow2::QcowImage;

/// A qcow2 disk artifact that is in the object store.
///
/// The artifact is the zstd-compressed qcow2 image. The handle owns the
/// store it was built into. Older gzip artifacts are invalid and [`Self::write`]
/// returns invalid data for them. The manager replaces a corrupt named
/// volume store copy with a fresh empty volume.
#[derive(Clone, Debug)]
pub struct StoredDisk {
    store: Store,
    digest: Digest,
    size: u64,
    stored_size: u64,
}

impl StoredDisk {
    /// Compress a qcow2 image and store it.
    ///
    /// The function writes the zstd archive into `workdir` and stores it.
    /// The function hashes the archive while it writes it and returns the
    /// handle.
    /// # Errors
    ///
    /// Returns [`crate::DiskError::Io`] when a file operation fails.
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    pub async fn store(store: Store, image: &QcowImage, workdir: &Path) -> Result<Self> {
        Self::store_with_progress(store, image, workdir, &Progress::noop()).await
    }

    /// Compress a qcow2 image and store it. Report the stored artifact.
    ///
    /// The function writes the zstd archive into `workdir`, hashes the
    /// archive while it writes, stores it, and returns the handle.
    /// # Errors
    ///
    /// Returns [`crate::DiskError::Io`] when a file operation fails.
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    pub async fn store_with_progress(
        store: Store,
        image: &QcowImage,
        workdir: &Path,
        progress: &Progress,
    ) -> Result<Self> {
        let archive = workdir.join("base.qcow2.zst");
        let mut output = HashingWriter::new(File::create(&archive)?);
        let (stored_size, _) = compress_into(image.path(), &mut output, &mut |_done| {}, None)?;
        let digest = output.digest();
        let file = tokio::fs::File::open(&archive).await?;
        store.put(&digest, file).await?;

        progress.report(&ProgressEvent::DiskStored {
            virtual_bytes: image.size(),
            stored_bytes: stored_size,
        });
        Ok(Self {
            store,
            digest,
            size: image.size(),
            stored_size,
        })
    }

    /// Return the digest of the stored artifact.
    #[must_use]
    pub fn digest(&self) -> &Digest {
        &self.digest
    }

    /// Return the virtual disk size in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Return the stored artifact size in bytes.
    #[must_use]
    pub fn stored_size(&self) -> u64 {
        self.stored_size
    }

    /// Write the qcow2 image to `path`.
    ///
    /// The function streams the artifact from the store and decompresses
    /// the zstd archive into a temporary file next to `path`. It checks the
    /// compressed digest and renames the temporary file to `path` only on
    /// success. It returns the number of bytes written.
    /// # Errors
    ///
    /// Returns [`crate::DiskError::DiskNotFound`] when the artifact is not in the store.
    /// Returns [`crate::DiskError::Store`] when a store operation fails or the
    /// compressed digest does not match.
    /// Returns [`crate::DiskError::Io`] when a file operation fails or the
    /// archive is not valid zstd.
    pub async fn write(&self, path: &Path) -> Result<u64> {
        match stream_decode_content(&self.store, &self.digest, path).await {
            Err(DiskError::Store(StoreError::NotFound { .. })) => {
                Err(DiskError::DiskNotFound(self.digest.clone()))
            }
            result => result,
        }
    }
}

/// The input byte step between two compress progress reports.
const REPORT_STEP_BYTES: u64 = 16 * 1024 * 1024;

/// The copy buffer size for compression and decompression, in bytes.
const COPY_BUFFER_BYTES: usize = 1024 * 1024;

/// The zstd compression level for disk archives.
///
/// Level 3 is the zstd default. It balances compression speed and stored size
/// for disk saves.
const ZSTD_COMPRESSION_LEVEL: i32 = 3;

/// The input size from which zstd compression uses worker threads.
///
/// Small archives stay single threaded, so they avoid worker setup cost.
const ZSTD_MULTITHREAD_MIN_BYTES: u64 = 8 * 1024 * 1024;

/// The fixed zstd worker count for one large archive.
const ZSTD_MAX_WORKERS: u32 = 4;

/// Return the zstd worker count for one input size.
///
/// An input below [`ZSTD_MULTITHREAD_MIN_BYTES`] uses one worker. An
/// input at or above [`ZSTD_MULTITHREAD_MIN_BYTES`] uses
/// [`ZSTD_MAX_WORKERS`] workers. The result depends only on the input
/// size.
fn compression_workers(source_bytes: u64) -> u32 {
    if source_bytes < ZSTD_MULTITHREAD_MIN_BYTES {
        1
    } else {
        ZSTD_MAX_WORKERS
    }
}

/// The first four bytes of a zstd frame.
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// A reader that marks errors from the underlying source.
#[cfg(test)]
struct SourceReader<R> {
    inner: R,
}

#[cfg(test)]
impl<R> SourceReader<R> {
    /// Wrap `inner` so its read errors keep their original kind.
    fn new(inner: R) -> Self {
        Self { inner }
    }
}

#[cfg(test)]
impl<R: Read> Read for SourceReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        match self.inner.read(buffer) {
            Ok(read) => Ok(read),
            Err(error) => {
                let kind = error.kind();
                Err(std::io::Error::new(kind, SourceReadError { error }))
            }
        }
    }
}

/// Marks an I/O error that came from the archive source.
#[cfg(test)]
#[derive(Debug)]
struct SourceReadError {
    error: std::io::Error,
}

#[cfg(test)]
impl std::fmt::Display for SourceReadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.error, formatter)
    }
}

#[cfg(test)]
impl std::error::Error for SourceReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// A writer that counts the bytes it writes.
struct CountingWriter<W> {
    inner: W,
    written: u64,
}

impl<W> CountingWriter<W> {
    /// Wrap `inner` with a byte counter.
    fn new(inner: W) -> Self {
        Self { inner, written: 0 }
    }

    /// Return the bytes written so far.
    fn written(&self) -> u64 {
        self.written
    }
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(buffer)?;
        self.written = self.written.saturating_add(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// A writer that hashes every byte it writes.
struct HashingWriter<W> {
    inner: W,
    hasher: sha2::Sha256,
}

impl<W> HashingWriter<W> {
    /// Wrap `inner` with a SHA-256 hasher.
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: sha2::Sha256::new(),
        }
    }

    /// Return the digest of every byte that the writer accepted.
    fn digest(self) -> Digest {
        let Self { hasher, .. } = self;
        Digest::from_sha256(&hasher.finalize().into())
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

/// Return a cancelled error when `cancelled` is set, or the IO error.
fn stream_error(error: std::io::Error, cancelled: Option<&AtomicBool>) -> DiskError {
    if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
        DiskError::Cancelled
    } else {
        DiskError::Io(error)
    }
}

/// Compress a file with streaming zstd level 3.
///
/// The function returns the compressed size and the digest of the raw
/// input. The function calls `report` with the cumulative input byte
/// count. Reports stay at most one per [`REPORT_STEP_BYTES`] of input.
/// One final report carries the full input size. The reported values
/// increase monotonically.
///
/// The function checks `cancelled` once per read chunk and stops
/// with [`crate::DiskError::Cancelled`] when the caller sets the
/// flag. A `None` flag never cancels.
///
/// # Errors
///
/// Returns [`crate::DiskError::Io`] when a file operation fails.
/// Returns [`crate::DiskError::Cancelled`] when the caller sets the
/// cancel flag.
#[cfg(test)]
pub(crate) fn compress(
    source: &Path,
    target: &Path,
    report: &mut impl FnMut(u64),
    cancelled: Option<&AtomicBool>,
) -> Result<(u64, Digest)> {
    let file = File::open(source)?;
    let source_bytes = file.metadata()?.len();
    let input = BufReader::new(file);
    let mut output = File::create(target)?;
    compress_reader_into(input, source_bytes, &mut output, report, cancelled)
}

/// Compress `source` into `writer` with streaming zstd level 3.
///
/// The function returns the compressed bytes written to `writer` and the
/// digest of the raw input. Reports and cancellation behave as in
/// [`compress`].
///
/// # Errors
///
/// Returns [`crate::DiskError::Io`] when a file operation fails.
/// Returns [`crate::DiskError::Cancelled`] when the caller sets the
/// cancel flag.
pub(crate) fn compress_into<W: Write>(
    source: &Path,
    writer: &mut W,
    report: &mut impl FnMut(u64),
    cancelled: Option<&AtomicBool>,
) -> Result<(u64, Digest)> {
    let file = File::open(source)?;
    let source_bytes = file.metadata()?.len();
    let input = BufReader::new(file);
    compress_reader_into(input, source_bytes, writer, report, cancelled)
}

/// Compress `input` into `writer` and return the compressed count and raw digest.
fn compress_reader_into<W: Write>(
    mut input: impl Read,
    source_bytes: u64,
    writer: &mut W,
    report: &mut impl FnMut(u64),
    cancelled: Option<&AtomicBool>,
) -> Result<(u64, Digest)> {
    let mut output = CountingWriter::new(writer);
    let mut encoder = ZstdEncoder::new(&mut output, ZSTD_COMPRESSION_LEVEL)?;
    let workers = compression_workers(source_bytes);
    if workers > 1 {
        encoder
            .multithread(workers)
            .map_err(|error| stream_error(error, cancelled))?;
    }
    let mut hasher = sha2::Sha256::new();

    let mut buffer = vec![0_u8; COPY_BUFFER_BYTES];
    let mut done: u64 = 0;
    let mut reported: u64 = 0;
    loop {
        if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Err(DiskError::Cancelled);
        }
        let read = input.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        encoder
            .write_all(&buffer[..read])
            .map_err(|error| stream_error(error, cancelled))?;
        hasher.update(&buffer[..read]);
        // `read` is at most COPY_BUFFER_BYTES, so the cast cannot overflow.
        done += read as u64;
        if done - reported >= REPORT_STEP_BYTES {
            report(done);
            reported = done;
        }
    }
    encoder
        .finish()
        .map_err(|error| stream_error(error, cancelled))?;
    output
        .flush()
        .map_err(|error| stream_error(error, cancelled))?;
    if done != reported || done == 0 {
        report(done);
    }

    Ok((
        output.written(),
        Digest::from_sha256(&hasher.finalize().into()),
    ))
}

/// Decompress a zstd archive and return the written size.
///
/// The function accepts a zstd magic prefix only. A gzip or unknown archive
/// fails with invalid data. The function writes a temporary file next to
/// `target` and renames it on success. A failure removes the temporary file
/// and leaves a pre-existing file at `target` unchanged.
///
/// # Errors
///
/// Returns [`crate::DiskError::Io`] when a file operation fails or the
/// archive is not valid data.
#[cfg(test)]
pub(crate) fn decompress(source: &Path, target: &Path) -> Result<u64> {
    let mut input = BufReader::new(File::open(source)?);
    let mut prefix = [0_u8; ZSTD_MAGIC.len()];
    let mut prefix_len = 0;
    while prefix_len < prefix.len() {
        let read = input.read(&mut prefix[prefix_len..])?;
        if read == 0 {
            break;
        }
        prefix_len += read;
    }
    if prefix_len != ZSTD_MAGIC.len() || prefix != ZSTD_MAGIC {
        return Err(DiskError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the archive is not a zstd stream",
        )));
    }
    let reader = SourceReader::new(std::io::Read::chain(
        std::io::Cursor::new(prefix.to_vec()),
        input,
    ));
    decode_archive(ZstdDecoder::new(reader)?, target)
}

/// Decode `decoder` into a temporary file and rename it to `target`.
#[cfg(test)]
fn decode_archive(mut decoder: impl Read, target: &Path) -> Result<u64> {
    let parent = crate::disk::builder::parent_or_current(target);
    let temporary = tempfile::Builder::new()
        .prefix(".cakwe-decompress-")
        .tempfile_in(parent)?;
    let mut output = temporary.reopen()?;
    let mut buffer = vec![0_u8; COPY_BUFFER_BYTES];
    let mut size: u64 = 0;
    loop {
        let read = match decoder.read(&mut buffer) {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return match unwrap_source_error(error) {
                    Ok(source) => Err(DiskError::Io(source)),
                    Err(decoder_error) => Err(DiskError::Io(archive_format_error(decoder_error))),
                };
            }
        };
        if read == 0 {
            break;
        }
        output.write_all(&buffer[..read])?;
        // `read` is at most COPY_BUFFER_BYTES, so the cast cannot overflow.
        size += read as u64;
    }
    output.flush()?;
    drop(output);
    std::fs::rename(temporary.path(), target)?;

    Ok(size)
}

/// Return the original source error when the decoder only relayed it.
#[cfg(test)]
fn unwrap_source_error(
    error: std::io::Error,
) -> std::result::Result<std::io::Error, std::io::Error> {
    if !error
        .get_ref()
        .is_some_and(|inner| inner.is::<SourceReadError>())
    {
        return Err(error);
    }
    let kind = error.kind();
    let Some(inner) = error.into_inner() else {
        return Err(std::io::Error::new(
            kind,
            "the source read error marker was lost",
        ));
    };
    match inner.downcast::<SourceReadError>() {
        Ok(source) => Ok(source.error),
        Err(inner) => Err(std::io::Error::new(kind, inner)),
    }
}

/// Map archive format errors to invalid data and keep other errors unchanged.
fn archive_format_error(error: std::io::Error) -> std::io::Error {
    match error.kind() {
        std::io::ErrorKind::InvalidData
        | std::io::ErrorKind::UnexpectedEof
        | std::io::ErrorKind::InvalidInput
        | std::io::ErrorKind::Other => invalid_data_error(error),
        _ => error,
    }
}

/// Return `error` with the invalid-data kind.
fn invalid_data_error(error: std::io::Error) -> std::io::Error {
    if error.kind() == std::io::ErrorKind::InvalidData {
        error
    } else {
        std::io::Error::new(std::io::ErrorKind::InvalidData, error)
    }
}

/// The number of compressed chunks queued between the store and decoder.
const STREAM_QUEUE_CAPACITY: usize = 4;

/// A blocking reader over chunks from an async channel.
struct ChannelRead {
    receiver: mpsc::Receiver<Vec<u8>>,
    chunk: Vec<u8>,
    offset: usize,
}

impl ChannelRead {
    /// Create a blocking reader for `receiver`.
    fn new(receiver: mpsc::Receiver<Vec<u8>>) -> Self {
        Self {
            receiver,
            chunk: Vec::new(),
            offset: 0,
        }
    }
}

impl Read for ChannelRead {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            if self.offset < self.chunk.len() {
                let available = self.chunk.len() - self.offset;
                let take = available.min(buffer.len());
                buffer[..take].copy_from_slice(&self.chunk[self.offset..self.offset + take]);
                self.offset += take;
                return Ok(take);
            }
            match self.receiver.blocking_recv() {
                Some(chunk) => {
                    self.chunk = chunk;
                    self.offset = 0;
                }
                None => return Ok(0),
            }
        }
    }
}

/// The future type for one bounded channel send slot.
type ReserveOwnedFuture = Pin<
    Box<
        dyn Future<
                Output = std::result::Result<
                    tokio::sync::mpsc::OwnedPermit<Vec<u8>>,
                    tokio::sync::mpsc::error::SendError<()>,
                >,
            > + Send,
    >,
>;

/// An async writer that sends chunks to a blocking decoder.
struct ChannelSink {
    sender: Option<mpsc::Sender<Vec<u8>>>,
    buffer: Vec<u8>,
    reserve: Option<ReserveOwnedFuture>,
}

impl ChannelSink {
    /// Create a sink for `sender`.
    fn new(sender: mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            sender: Some(sender),
            buffer: Vec::with_capacity(COPY_BUFFER_BYTES),
            reserve: None,
        }
    }

    /// Return the error for a decoder that stopped before the input ended.
    fn closed_error() -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "the decompression task stopped",
        )
    }

    /// Send the buffered chunk when channel capacity is available.
    fn poll_send_buffer(&mut self, context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.buffer.is_empty() {
            return Poll::Ready(Ok(()));
        }
        if self.reserve.is_none() {
            let Some(sender) = self.sender.clone() else {
                return Poll::Ready(Err(Self::closed_error()));
            };
            self.reserve = Some(Box::pin(sender.reserve_owned()));
        }
        let Some(reserve) = self.reserve.as_mut() else {
            return Poll::Ready(Err(Self::closed_error()));
        };
        match reserve.as_mut().poll(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(permit)) => {
                self.reserve = None;
                let chunk = std::mem::take(&mut self.buffer);
                self.buffer = Vec::with_capacity(COPY_BUFFER_BYTES);
                self.sender = Some(permit.send(chunk));
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                self.reserve = None;
                self.sender = None;
                Poll::Ready(Err(Self::closed_error()))
            }
        }
    }
}

impl AsyncWrite for ChannelSink {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        loop {
            if this.reserve.is_some() || this.buffer.len() >= COPY_BUFFER_BYTES {
                match this.poll_send_buffer(context) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(())) => continue,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                }
            }
            let space = COPY_BUFFER_BYTES - this.buffer.len();
            let take = buffer.len().min(space);
            this.buffer.extend_from_slice(&buffer[..take]);
            return Poll::Ready(Ok(take));
        }
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.buffer.is_empty() {
                return Poll::Ready(Ok(()));
            }
            match this.poll_send_buffer(context) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => continue,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.poll_flush(context)
    }
}

/// An async writer that calls a callback with each written byte count.
struct CallbackWriter<W, F> {
    inner: W,
    on_written: F,
}

impl<W, F> CallbackWriter<W, F> {
    /// Wrap `inner` with `on_written`.
    fn new(inner: W, on_written: F) -> Self {
        Self { inner, on_written }
    }
}

impl<W, F> AsyncWrite for CallbackWriter<W, F>
where
    W: AsyncWrite + Unpin,
    F: FnMut(u64) + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write(context, buffer) {
            Poll::Ready(Ok(written)) => {
                if written > 0 {
                    (this.on_written)(written as u64);
                }
                Poll::Ready(Ok(written))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_shutdown(context)
    }
}

/// Drain one compressed channel reader to its end.
fn drain_channel(reader: &mut impl Read) -> std::io::Result<()> {
    std::io::copy(reader, &mut std::io::sink())?;
    Ok(())
}

/// Validate the zstd magic prefix and decode a channel to `output`.
fn decode_channel_to_file(mut source: ChannelRead, mut output: File) -> Result<u64> {
    let mut prefix = [0_u8; ZSTD_MAGIC.len()];
    let mut prefix_len = 0;
    while prefix_len < prefix.len() {
        let read = source.read(&mut prefix[prefix_len..])?;
        if read == 0 {
            break;
        }
        prefix_len += read;
    }
    if prefix_len != ZSTD_MAGIC.len() || prefix != ZSTD_MAGIC {
        drain_channel(&mut source)?;
        return Err(DiskError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the archive is not a zstd stream",
        )));
    }
    let reader = std::io::Cursor::new(prefix.to_vec()).chain(source);
    let mut decoder = match ZstdDecoder::try_new(reader) {
        Ok(decoder) => decoder,
        Err((mut source, error)) => {
            drain_channel(&mut source)?;
            return Err(DiskError::Io(error));
        }
    };
    let mut buffer = vec![0_u8; COPY_BUFFER_BYTES];
    let mut size: u64 = 0;
    let mut read_error = None;
    let mut output_error = None;
    loop {
        let read = match decoder.read(&mut buffer) {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                read_error = Some(archive_format_error(error));
                break;
            }
        };
        if read == 0 {
            break;
        }
        if let Err(error) = output.write_all(&buffer[..read]) {
            output_error = Some(error);
            break;
        }
        // `read` is at most COPY_BUFFER_BYTES, so the cast cannot overflow.
        size += read as u64;
    }
    if read_error.is_none()
        && output_error.is_none()
        && let Err(error) = output.flush()
    {
        output_error = Some(error);
    }
    let mut remaining = decoder.into_inner();
    drain_channel(&mut remaining)?;
    if let Some(error) = read_error {
        return Err(DiskError::Io(error));
    }
    if let Some(error) = output_error {
        return Err(DiskError::Io(error));
    }
    Ok(size)
}

/// Create a decode temporary file next to `target`.
fn decode_temp(target: &Path) -> Result<(tempfile::NamedTempFile, File)> {
    let parent = crate::disk::builder::parent_or_current(target);
    let temporary = tempfile::Builder::new()
        .prefix(".cakwe-decompress-")
        .tempfile_in(parent)?;
    let output = temporary.reopen()?;
    Ok((temporary, output))
}

/// Stream a content-addressed object through the decoder into `target`.
async fn stream_decode_content(store: &Store, digest: &Digest, target: &Path) -> Result<u64> {
    let (temporary, output) = match decode_temp(target) {
        Ok(value) => value,
        Err(error) => {
            return match store.has(digest).await {
                Ok(false) => Err(DiskError::DiskNotFound(digest.clone())),
                Ok(true) | Err(_) => Err(error),
            };
        }
    };
    let (sender, receiver) = mpsc::channel(STREAM_QUEUE_CAPACITY);
    let decoding = tokio::task::spawn_blocking(move || {
        decode_channel_to_file(ChannelRead::new(receiver), output)
    });
    let fetched = store.get(digest, ChannelSink::new(sender)).await;
    let decoded = decoding
        .await
        .map_err(|error| DiskError::Io(std::io::Error::other(error)))?;
    match (fetched, decoded) {
        (Ok(()), Ok(size)) => {
            std::fs::rename(temporary.path(), target)?;
            Ok(size)
        }
        (Ok(()), Err(error)) => Err(error),
        (Err(error), Ok(_)) => Err(error.into()),
        (Err(error), Err(decode_error)) => {
            if matches!(
                &error,
                StoreError::Stream {
                    operation: StreamOperation::Write,
                    ..
                }
            ) {
                Err(decode_error)
            } else {
                Err(error.into())
            }
        }
    }
}

/// Stream a named object through the decoder into `target`.
///
/// `on_written` receives the compressed byte count of each write from
/// the store. The function returns `Ok(Some(size))` after publishing
/// `target`. It returns `Ok(None)` when the named object is absent.
pub(crate) async fn stream_decode_named<F>(
    store: &Store,
    key: &str,
    target: &Path,
    on_written: F,
) -> Result<Option<u64>>
where
    F: FnMut(u64) + Send + Unpin,
{
    let (temporary, output) = decode_temp(target)?;
    let (sender, receiver) = mpsc::channel(STREAM_QUEUE_CAPACITY);
    let decoding = tokio::task::spawn_blocking(move || {
        decode_channel_to_file(ChannelRead::new(receiver), output)
    });
    let writer = CallbackWriter::new(ChannelSink::new(sender), on_written);
    let fetched = store.get_named(key, writer).await;
    let decoded = decoding
        .await
        .map_err(|error| DiskError::Io(std::io::Error::other(error)))?;
    match (fetched, decoded) {
        (Ok(false), _) => Ok(None),
        (Ok(true), Ok(size)) => {
            std::fs::rename(temporary.path(), target)?;
            Ok(Some(size))
        }
        (Ok(true), Err(error)) => Err(error),
        (Err(error), Ok(_)) => Err(error.into()),
        (Err(error), Err(decode_error)) => {
            if matches!(
                &error,
                StoreError::Stream {
                    operation: StreamOperation::Write,
                    ..
                }
            ) {
                Err(decode_error)
            } else {
                Err(error.into())
            }
        }
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    assert_send_sync::<StoredDisk>();
};
#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::path::Path;

    use super::decompress;

    /// A reader that always fails with a permission error.
    struct FailingReader;

    impl std::io::Read for FailingReader {
        fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "source denied",
            ))
        }
    }

    /// Return deterministic pseudo-random bytes for archive tests.
    fn test_bytes(size: usize) -> Vec<u8> {
        let mut bytes = vec![0_u8; size];
        let mut state = 0x1234_5678_u32;
        for byte in &mut bytes {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = (state >> 24) as u8;
        }
        bytes
    }

    /// Assert that no decompress temporary file stays in `directory`.
    fn assert_no_decompress_temp(
        directory: &Path,
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut leftovers = Vec::new();
        for entry in std::fs::read_dir(directory)? {
            let entry = entry?;
            let name = entry.file_name();
            if name.to_string_lossy().starts_with(".cakwe-decompress-") {
                leftovers.push(name);
            }
        }
        assert!(
            leftovers.is_empty(),
            "no decompress temp file may stay after a failure: {leftovers:?}"
        );
        Ok(())
    }

    /// Assert that invalid archive bytes fail with invalid data and keep the target.
    fn assert_invalid_archive_fails(
        directory: &Path,
        source_name: &str,
        bytes: &[u8],
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        let source = directory.join(source_name);
        std::fs::write(&source, bytes)?;
        let target = directory.join("disk.qcow2");
        std::fs::write(&target, b"keep")?;
        let result = decompress(&source, &target);
        assert!(
            matches!(
                &result,
                Err(crate::DiskError::Io(error))
                    if error.kind() == std::io::ErrorKind::InvalidData
            ),
            "the invalid archive must fail with invalid data: {result:?}"
        );
        assert_eq!(
            std::fs::read(&target)?,
            b"keep",
            "a failed decode must keep the existing target"
        );
        assert_no_decompress_temp(directory)
    }

    #[test]
    fn an_unknown_archive_leaves_no_target() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("bad.zst");
        std::fs::write(&source, b"not an archive")?;
        let target = directory.path().join("disk.qcow2");
        let result = decompress(&source, &target);
        assert!(
            matches!(
                &result,
                Err(crate::DiskError::Io(error))
                    if error.kind() == std::io::ErrorKind::InvalidData
            ),
            "the unknown archive must fail with invalid data: {result:?}"
        );
        assert!(!target.exists(), "no partial target stays after a failure");
        Ok(())
    }

    #[test]
    fn a_corrupt_zstd_archive_keeps_the_existing_target()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("corrupt.zst");
        std::fs::write(&source, [0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x01, 0x02])?;
        let target = directory.path().join("disk.qcow2");
        std::fs::write(&target, b"keep")?;
        let result = decompress(&source, &target);
        assert!(
            matches!(
                &result,
                Err(crate::DiskError::Io(error))
                    if error.kind() == std::io::ErrorKind::InvalidData
            ),
            "the corrupt archive must fail with invalid data: {result:?}"
        );
        assert_eq!(std::fs::read(&target)?, b"keep");
        Ok(())
    }

    #[test]
    fn a_gzip_archive_is_rejected_as_invalid_data()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        let directory = tempfile::tempdir()?;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&test_bytes(64 * 1024))?;
        let archive = encoder.finish()?;
        assert!(
            archive.starts_with(&[0x1f, 0x8b]),
            "the fixture must hold a gzip stream"
        );
        assert_invalid_archive_fails(directory.path(), "legacy.qcow2.gz", &archive)
    }

    #[test]
    fn short_prefixes_and_gzip_magic_are_rejected_as_invalid_data()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let cases: [(&str, &[u8]); 5] = [
            ("empty.zst", &[]),
            ("one.zst", &[0x28]),
            ("two.zst", &[0x28, 0xb5]),
            ("three.zst", &[0x28, 0xb5, 0x2f]),
            ("gzip-magic.zst", &[0x1f, 0x8b]),
        ];

        for (source_name, bytes) in cases {
            let directory = tempfile::tempdir()?;
            let source = directory.path().join(source_name);
            std::fs::write(&source, bytes)?;
            let target = directory.path().join("disk.qcow2");
            std::fs::write(&target, b"keep")?;
            let result = decompress(&source, &target);
            match result {
                Err(crate::DiskError::Io(error)) => {
                    assert_eq!(
                        error.kind(),
                        std::io::ErrorKind::InvalidData,
                        "{source_name} must fail with invalid data"
                    );
                    assert_eq!(
                        error.to_string(),
                        "the archive is not a zstd stream",
                        "{source_name} must state the zstd format requirement"
                    );
                }
                other => {
                    return Err(std::io::Error::other(format!(
                        "{source_name} must fail with invalid data: {other:?}"
                    ))
                    .into());
                }
            }
            assert_eq!(
                std::fs::read(&target)?,
                b"keep",
                "{source_name} must keep the existing target"
            );
            assert_no_decompress_temp(directory.path())?;
        }
        Ok(())
    }

    #[test]
    fn a_truncated_zstd_archive_fails_and_removes_the_temp()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let input = directory.path().join("input.bin");
        std::fs::write(&input, test_bytes(64 * 1024))?;
        let archive = directory.path().join("complete.zst");
        super::compress(&input, &archive, &mut |_done| {}, None)?;
        let complete = std::fs::read(&archive)?;
        let truncated = &complete[..complete.len() / 2];
        assert!(truncated.starts_with(&super::ZSTD_MAGIC));
        assert_invalid_archive_fails(directory.path(), "truncated.zst", truncated)
    }

    #[test]
    fn source_read_errors_keep_their_kind() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut reader = super::SourceReader::new(FailingReader);
        let mut buffer = [0_u8; 8];
        let error = match reader.read(&mut buffer) {
            Ok(read) => {
                return Err(std::io::Error::other(format!(
                    "the failing reader returned {read} bytes"
                ))
                .into());
            }
            Err(error) => error,
        };
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        let recovered = match super::unwrap_source_error(error) {
            Ok(error) => error,
            Err(error) => {
                return Err(std::io::Error::other(format!(
                    "the source error was not recovered: {error}"
                ))
                .into());
            }
        };
        assert_eq!(recovered.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(recovered.to_string(), "source denied");
        Ok(())
    }

    #[test]
    fn compress_reports_monotonic_bounded_input_bytes()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("big.bin");
        let size = 40 * 1024 * 1024_u64;
        let file = std::fs::File::create(&source)?;
        file.set_len(size)?;

        let target = directory.path().join("big.zst");
        let mut reports: Vec<u64> = Vec::new();
        let (stored, _) = super::compress(&source, &target, &mut |done| reports.push(done), None)?;

        assert!(stored > 0, "the archive must hold bytes");
        assert!(!reports.is_empty(), "at least the final report must fire");
        assert_eq!(reports.last(), Some(&size));
        assert!(
            reports.windows(2).all(|pair| pair[1] > pair[0]),
            "reports must increase strictly: {reports:?}"
        );
        assert!(
            reports.len() <= 3,
            "the 16 MiB step bounds reports on 40 MiB: {reports:?}"
        );
        Ok(())
    }

    #[test]
    fn compress_at_an_exact_step_multiple_reports_no_duplicate()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;

        let source = directory.path().join("exact.bin");
        let file = std::fs::File::create(&source)?;
        file.set_len(32 * 1024 * 1024)?;
        let target = directory.path().join("exact.zst");
        let mut reports: Vec<u64> = Vec::new();
        super::compress(&source, &target, &mut |done| reports.push(done), None)?;
        assert_eq!(
            reports,
            [16 * 1024 * 1024, 32 * 1024 * 1024],
            "an exact multiple must not repeat the final value"
        );

        let empty = directory.path().join("empty.bin");
        std::fs::write(&empty, b"")?;
        let empty_target = directory.path().join("empty.zst");
        let mut empty_reports: Vec<u64> = Vec::new();
        super::compress(
            &empty,
            &empty_target,
            &mut |done| {
                empty_reports.push(done);
            },
            None,
        )?;
        assert_eq!(empty_reports, [0], "an empty input reports one zero");
        Ok(())
    }

    #[test]
    fn compress_writes_zstd_that_round_trips() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("input.bin");
        let content = b"raw disk bytes repeated raw disk bytes repeated";
        std::fs::write(&source, content)?;
        let archive = directory.path().join("input.zst");

        let (stored, _) = super::compress(&source, &archive, &mut |_done| {}, None)?;

        let bytes = std::fs::read(&archive)?;
        assert_eq!(
            stored,
            bytes.len() as u64,
            "the stored size matches the file"
        );
        assert!(
            bytes.starts_with(&super::ZSTD_MAGIC),
            "the archive must start with zstd magic: {:?}",
            &bytes[..bytes.len().min(4)]
        );
        assert!(
            !bytes.starts_with(&[0x1f, 0x8b]),
            "the archive must not start with gzip magic"
        );
        let target = directory.path().join("roundtrip.bin");
        let size = decompress(&archive, &target)?;
        assert_eq!(size, content.len() as u64);
        assert_eq!(std::fs::read(&target)?, content);
        Ok(())
    }

    #[test]
    fn compress_returns_the_raw_input_digest() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("input.bin");
        let content = b"raw disk bytes";
        std::fs::write(&source, content)?;
        let target = directory.path().join("input.zst");

        let (_, digest) = super::compress(&source, &target, &mut |_done| {}, None)?;

        assert_eq!(
            digest,
            crate::store::Digest::hash_bytes(content),
            "the digest covers the raw input bytes"
        );
        Ok(())
    }

    #[test]
    fn compress_into_hashes_the_archive_while_it_writes()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("input.bin");
        let content = test_bytes(64 * 1024);
        std::fs::write(&source, &content)?;
        let archive = directory.path().join("input.zst");

        let mut writer = super::HashingWriter::new(std::fs::File::create(&archive)?);
        let (stored, digest) = super::compress_into(&source, &mut writer, &mut |_done| {}, None)?;
        let archive_digest = writer.digest();

        assert_eq!(
            digest,
            crate::store::Digest::hash_bytes(&content),
            "the raw digest covers the input bytes"
        );
        assert_eq!(
            archive_digest,
            crate::store::Digest::hash_reader(std::fs::File::open(&archive)?)?,
            "the archive digest covers the bytes written to the file"
        );
        assert_eq!(
            stored,
            std::fs::metadata(&archive)?.len(),
            "the stored count covers the compressed bytes"
        );
        Ok(())
    }

    #[test]
    fn compression_workers_follow_the_input_size_threshold() {
        assert_eq!(
            super::compression_workers(0),
            1,
            "an empty input stays single threaded"
        );
        assert_eq!(
            super::compression_workers(super::ZSTD_MULTITHREAD_MIN_BYTES - 1),
            1,
            "an input below the threshold stays single threaded"
        );
        assert_eq!(
            super::compression_workers(super::ZSTD_MULTITHREAD_MIN_BYTES),
            super::ZSTD_MAX_WORKERS,
            "an input at the threshold uses the fixed worker count"
        );
        assert_eq!(
            super::compression_workers(super::ZSTD_MULTITHREAD_MIN_BYTES + 1),
            super::ZSTD_MAX_WORKERS,
            "an input above the threshold uses the fixed worker count"
        );
        assert_eq!(
            super::compression_workers(u64::MAX),
            super::ZSTD_MAX_WORKERS,
            "a huge input uses the fixed worker count"
        );
    }

    #[test]
    fn large_compress_is_deterministic_through_the_worker_path()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("deterministic.bin");
        let size = super::ZSTD_MULTITHREAD_MIN_BYTES + 64 * 1024;
        let pattern = test_bytes(64 * 1024);
        let mut content = Vec::with_capacity(usize::try_from(size)?);
        while content.len() < usize::try_from(size)? {
            content.extend_from_slice(&pattern);
        }
        content.truncate(usize::try_from(size)?);
        std::fs::write(&source, &content)?;
        let first = directory.path().join("first.zst");
        let second = directory.path().join("second.zst");

        let (first_stored, first_digest) = super::compress(&source, &first, &mut |_done| {}, None)?;
        let (second_stored, second_digest) =
            super::compress(&source, &second, &mut |_done| {}, None)?;
        let first_bytes = std::fs::read(&first)?;
        let second_bytes = std::fs::read(&second)?;

        assert_eq!(
            first_stored, second_stored,
            "both worker-path compressions must store the same byte count"
        );
        assert_eq!(
            first_bytes, second_bytes,
            "both worker-path compressions must write the same archive bytes"
        );
        assert_eq!(
            crate::store::Digest::hash_bytes(&first_bytes),
            crate::store::Digest::hash_bytes(&second_bytes),
            "both worker-path compressions must produce the same archive digest"
        );
        assert_eq!(
            first_digest, second_digest,
            "both worker-path compressions must return the same raw digest"
        );
        assert_eq!(
            first_digest,
            crate::store::Digest::hash_bytes(&content),
            "the raw digest must cover the input"
        );
        Ok(())
    }

    #[test]
    fn large_compress_round_trips_through_the_worker_path()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("large.bin");
        let size = super::ZSTD_MULTITHREAD_MIN_BYTES + 1024 * 1024;
        let pattern = test_bytes(1024 * 1024);
        let mut content = Vec::with_capacity(usize::try_from(size)?);
        while content.len() < usize::try_from(size)? {
            content.extend_from_slice(&pattern);
        }
        content.truncate(usize::try_from(size)?);
        std::fs::write(&source, &content)?;
        let archive = directory.path().join("large.zst");
        let target = directory.path().join("large.out");

        let (stored, digest) = super::compress(&source, &archive, &mut |_done| {}, None)?;
        let decoded = decompress(&archive, &target)?;

        assert_eq!(
            digest,
            crate::store::Digest::hash_bytes(&content),
            "the raw digest must cover the large input"
        );
        assert!(stored > 0, "the large archive must hold bytes");
        assert_eq!(decoded, size, "the large archive must decode to its size");
        assert_eq!(
            std::fs::read(&target)?.len(),
            content.len(),
            "the decoded bytes must keep their length"
        );
        Ok(())
    }

    #[test]
    fn compress_stops_when_the_caller_cancels()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::AtomicBool;

        let directory = tempfile::tempdir()?;
        let source = directory.path().join("input.bin");
        std::fs::write(&source, b"raw disk bytes")?;
        let target = directory.path().join("input.zst");
        let cancelled = AtomicBool::new(true);

        let result = super::compress(&source, &target, &mut |_done| {}, Some(&cancelled));

        assert!(
            matches!(result, Err(crate::DiskError::Cancelled)),
            "a set cancel flag must stop the compression: {result:?}"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn stored_disk_write_rejects_a_legacy_gzip_object()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use crate::store::{Digest, Store};
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use object_store::memory::InMemory;

        let directory = tempfile::tempdir()?;
        let store = Store::new(InMemory::new());
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(b"legacy qcow bytes")?;
        let archive = encoder.finish()?;
        let digest = Digest::hash_bytes(&archive);
        store.put_bytes(&digest, &archive).await?;
        let disk = super::StoredDisk {
            store,
            digest,
            size: 16,
            stored_size: archive.len() as u64,
        };
        let target = directory.path().join("disk.qcow2");
        std::fs::write(&target, b"keep")?;

        let result = disk.write(&target).await;

        assert!(
            matches!(
                &result,
                Err(crate::DiskError::Io(error))
                    if error.kind() == std::io::ErrorKind::InvalidData
            ),
            "the old gzip disk object must fail with invalid data: {result:?}"
        );
        assert_eq!(
            std::fs::read(&target)?,
            b"keep",
            "a rejected disk write must keep the existing target"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn stored_disk_write_rejects_a_corrupt_object_before_publishing()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use object_store::memory::InMemory;
        use object_store::path::Path as ObjectPath;
        use object_store::{ObjectStoreExt as _, PutPayload};

        let directory = tempfile::tempdir()?;
        let source = directory.path().join("input.bin");
        std::fs::write(&source, test_bytes(64 * 1024))?;
        let archive = directory.path().join("valid.zst");
        super::compress(&source, &archive, &mut |_done| {}, None)?;
        let archive_bytes = std::fs::read(&archive)?;
        let digest = crate::store::Digest::hash_bytes(&archive_bytes);
        let mut corrupt = archive_bytes;
        corrupt[4] ^= 0xff;
        let backend = InMemory::new();
        let path = ObjectPath::from(format!("blobs/sha256/{}", digest.hex()));
        backend.put(&path, PutPayload::from(corrupt)).await?;
        let store = crate::store::Store::new(backend);
        let disk = super::StoredDisk {
            store,
            digest: digest.clone(),
            size: 16,
            stored_size: 0,
        };
        let target = directory.path().join("disk.qcow2");
        std::fs::write(&target, b"keep")?;

        let result = disk.write(&target).await;

        assert!(
            matches!(
                &result,
                Err(crate::DiskError::Store(
                    crate::store::StoreError::DigestMismatch { expected, .. }
                )) if expected == &digest
            ),
            "the corrupt disk object must fail digest verification: {result:?}"
        );
        assert_eq!(
            std::fs::read(&target)?,
            b"keep",
            "a corrupt disk object must keep the existing target"
        );
        assert_no_decompress_temp(directory.path())?;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn stored_disk_write_reports_not_found_before_a_target_error()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use crate::store::{Digest, Store};
        use object_store::memory::InMemory;

        let directory = tempfile::tempdir()?;
        let blocker = directory.path().join("not-a-directory");
        std::fs::write(&blocker, b"keep")?;
        let target = blocker.join("disk.qcow2");
        let digest = Digest::hash_bytes(b"missing artifact");
        let disk = super::StoredDisk {
            store: Store::new(InMemory::new()),
            digest: digest.clone(),
            size: 16,
            stored_size: 0,
        };

        let result = disk.write(&target).await;

        assert!(
            matches!(result, Err(crate::DiskError::DiskNotFound(ref found)) if found == &digest),
            "a missing artifact must win over the target parent failure: {result:?}"
        );
        assert!(blocker.is_file(), "the target parent file must stay intact");
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn stored_disk_write_keeps_a_target_error_for_a_present_object()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use crate::store::{Digest, Store};
        use object_store::memory::InMemory;

        let directory = tempfile::tempdir()?;
        let blocker = directory.path().join("not-a-directory");
        std::fs::write(&blocker, b"keep")?;
        let target = blocker.join("disk.qcow2");
        let archive = b"present artifact";
        let digest = Digest::hash_bytes(archive);
        let store = Store::new(InMemory::new());
        store.put_bytes(&digest, archive).await?;
        let disk = super::StoredDisk {
            store,
            digest,
            size: 16,
            stored_size: archive.len() as u64,
        };

        let result = disk.write(&target).await;

        assert!(
            matches!(result, Err(crate::DiskError::Io(_))),
            "a present artifact must report the target failure: {result:?}"
        );
        assert!(blocker.is_file(), "the target parent file must stay intact");
        Ok(())
    }
}
