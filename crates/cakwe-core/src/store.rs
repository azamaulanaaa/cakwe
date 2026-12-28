//! Content-addressed object storage for `cakwe`.
//!
//! The store keeps one content-addressed set. Every object is keyed by its
//! SHA-256 digest: layers, packs, manifests, and configs.
//!
//! The store also keeps a small named set for mutable caches. Named objects
//! are not content-addressed and are not verified. Use them for values that
//! change, such as job caches. Use the digest set for image content.
//!
//! The caller chooses the backend: `LocalFileSystem`, `InMemory`, S3, or a
//! custom store. The store does not create directories or choose a location.
//!
//! # Layout
//!
//! ```text
//! blobs/sha256/<hex>   content-addressed objects
//! named/<name>         named, mutable objects
//! ```
//!
//! Tags and other pointers are not content-addressed. They belong to the named
//! set.
//!
//! # Terms
//!
//! - A *blob* is one content-addressed object, keyed by its SHA-256 digest.
//! - An *object* is one value in the store, either content-addressed or named.
//! - A *digest* is the OCI text `sha256:` followed by 64 hexadecimal characters.
//! - A *named object* is a mutable object that is not content-addressed.
//!
//! # Example
//!
//! ```no_run
//! use cakwe_core::{Digest, Store};
//!
//! # async fn example(store: Store) -> Result<(), cakwe_core::StoreError> {
//! let bytes = b"{}";
//! let digest = Digest::hash_bytes(bytes);
//! store.put_bytes(&digest, bytes).await?;
//! # Ok(())
//! # }
//! ```

pub(crate) mod digest;

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::StreamExt;
use futures_util::stream::BoxStream;
use object_store::path::Path as ObjectPath;
use object_store::{ObjectStore, ObjectStoreExt, PutPayload};
use sha2::Digest as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::store::digest::BUFFER_SIZE;

/// The object store crate used for store backends.
///
/// Its store and error types appear in [`Store`] and [`StoreError`], so
/// callers can name the matching version through this re-export.
pub use object_store;

pub use digest::{Digest, DigestError};

/// The default number of parts one writer uploads at one time.
///
/// The value matches the `object_store` buffered writer default.
const DEFAULT_PART_CONCURRENCY: usize = 8;

/// The number of chunks queued for the hash task at one time.
///
/// One chunk holds [`BUFFER_SIZE`] bytes. The queue bounds the memory
/// that waits for a hash.
const HASH_QUEUE_CAPACITY: usize = 4;

/// The maximum number of hash buffers that one transfer allocates.
///
/// The pool holds the buffers in flight plus two buffers that allow the
/// reader and the hash task to work at the same time. This bounds the
/// transfer to six buffers of [`BUFFER_SIZE`] bytes.
const MAX_HASH_BUFFERS: usize = HASH_QUEUE_CAPACITY + 2;

/// A buffered writer for one object.
///
/// The caller writes the object and calls `shutdown` to publish it. The writer
/// does not verify the digest. A writer dropped without a shutdown or an
/// abort aborts its upload in the background.
pub struct Writer {
    inner: Option<object_store::buffered::BufWriter>,
    shutdown_started: bool,
}

impl Writer {
    /// Create a buffered writer for one object path.
    ///
    /// The writer uploads at most eight parts at one time.
    pub(crate) fn new(objects: Arc<dyn ObjectStore>, path: ObjectPath) -> Self {
        Self::with_concurrency(objects, path, DEFAULT_PART_CONCURRENCY)
    }

    /// Create a buffered writer with a part upload bound.
    ///
    /// The writer uploads at most `max_concurrency` parts at one time.
    /// A value of zero clamps to one.
    pub(crate) fn with_concurrency(
        objects: Arc<dyn ObjectStore>,
        path: ObjectPath,
        max_concurrency: usize,
    ) -> Self {
        Self {
            inner: Some(
                object_store::buffered::BufWriter::new(objects, path)
                    .with_max_concurrency(max_concurrency.max(1)),
            ),
            shutdown_started: false,
        }
    }

    /// Publish the object and consume the writer.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the backend fails to publish the object.
    pub async fn shutdown(mut self) -> std::io::Result<()> {
        match self.inner.take() {
            Some(mut inner) => tokio::io::AsyncWriteExt::shutdown(&mut inner).await,
            None => Ok(()),
        }
    }

    /// Abort the object and consume the writer.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the backend fails to abort the upload.
    pub async fn abort(mut self) -> std::io::Result<()> {
        // An abort after shutdown began would abort a flushed writer.
        // The flag keeps that call a no-op.
        if self.shutdown_started {
            return Ok(());
        }
        match self.inner.take() {
            Some(mut inner) => inner.abort().await.map_err(std::io::Error::other),
            None => Ok(()),
        }
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        // A dropped writer must not leave an active multipart upload.
        // The abort runs on a spawned task. Without a runtime the
        // backend lifecycle cleanup owns the upload. A writer whose
        // shutdown began already flushed. Drop spawns no abort then.
        if !self.shutdown_started
            && let Some(mut inner) = self.inner.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move {
                let _ = inner.abort().await;
            });
        }
    }
}

impl AsyncWrite for Writer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.inner.as_mut() {
            Some(inner) => Pin::new(inner).poll_write(cx, buf),
            None => Poll::Ready(Err(closed_writer_error())),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.inner.as_mut() {
            Some(inner) => Pin::new(inner).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.shutdown_started = true;
        match self.inner.as_mut() {
            Some(inner) => Pin::new(inner).poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

/// Return the error for a write to a consumed writer.
fn closed_writer_error() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "the writer is closed")
}

impl std::fmt::Debug for Writer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Writer").finish_non_exhaustive()
    }
}

/// The kind of one object stream operation.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum StreamOperation {
    /// A read from the stream.
    Read,
    /// A write to the stream.
    Write,
    /// A flush of the stream.
    Flush,
    /// A close of the stream.
    Close,
    /// A copy through the stream.
    Copy,
    /// A hash computation on the blocking pool.
    Hash,
}

impl std::fmt::Display for StreamOperation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Flush => "flush",
            Self::Close => "close",
            Self::Copy => "copy",
            Self::Hash => "hash",
        })
    }
}

/// An error from object store operations.
///
/// This is the store situation only. Digest parsing and hashing
/// failures use [`crate::store::DigestError`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// The object store returned an error.
    #[error("the object store returned an error: {0}")]
    ObjectStore(#[from] object_store::Error),

    /// The object stream could not complete an operation.
    #[error("the object stream could not complete a {operation}: {source}")]
    Stream {
        /// The operation that failed.
        operation: StreamOperation,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// The bytes do not match the digest.
    #[error("the digest `{expected}` does not match the actual digest `{actual}`")]
    DigestMismatch {
        /// The expected digest.
        expected: Digest,
        /// The digest of the received bytes.
        actual: Digest,
    },

    /// The object is not in the store.
    #[error("the object `{key}` is not in the object store")]
    NotFound {
        /// The object key.
        key: String,
    },

    /// A named object name is not valid.
    #[error(
        "`{0}` is not a valid object name: use 1 to 200 letters, digits, `-`, `_`, `.`, or `:`"
    )]
    InvalidName(String),

    /// A named object prefix is not valid.
    #[error("`{0}` is not a valid object name prefix: use letters, digits, `-`, `_`, `.`, or `:`")]
    InvalidPrefix(String),
}

impl StoreError {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::ObjectStore(_) => "store.object_store",
            Self::Stream { .. } => "store.stream",
            Self::DigestMismatch { .. } => "store.digest_mismatch",
            Self::NotFound { .. } => "store.not_found",
            Self::InvalidName(_) => "store.invalid_name",
            Self::InvalidPrefix(_) => "store.invalid_prefix",
        }
    }
}

/// A reader for one object.
///
/// The reader does not verify the digest. Use [`Store::get`] for a verified
/// copy.
pub struct Reader {
    stream: BoxStream<'static, object_store::Result<Bytes>>,
    buffer: Bytes,
    offset: usize,
    done: bool,
}

impl Reader {
    /// Create a reader from an object stream.
    fn new(stream: BoxStream<'static, object_store::Result<Bytes>>) -> Self {
        Self {
            stream,
            buffer: Bytes::new(),
            offset: 0,
            done: false,
        }
    }
}

impl std::fmt::Debug for Reader {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Reader")
            .field("offset", &self.offset)
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl AsyncRead for Reader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.offset < self.buffer.len() {
                let start = self.offset;
                let end = self.buffer.len().min(start.saturating_add(buf.remaining()));
                buf.put_slice(&self.buffer[start..end]);
                self.offset = end;
                return Poll::Ready(Ok(()));
            }
            if self.done {
                return Poll::Ready(Ok(()));
            }
            match self.stream.as_mut().poll_next(cx) {
                Poll::Ready(Some(Ok(bytes))) => {
                    self.buffer = bytes;
                    self.offset = 0;
                }
                Poll::Ready(Some(Err(error))) => {
                    self.done = true;
                    return Poll::Ready(Err(std::io::Error::other(error)));
                }
                Poll::Ready(None) => {
                    self.done = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// One read buffer in flight to the hash task.
struct HashBuffer {
    bytes: Vec<u8>,
    len: usize,
}

/// A bounded pool of buffers that hashes chunks on a blocking thread.
struct HashOffloader {
    sender: Option<tokio::sync::mpsc::Sender<HashBuffer>>,
    recycle: Option<tokio::sync::mpsc::Receiver<Vec<u8>>>,
    task: Option<tokio::task::JoinHandle<Digest>>,
    buffer: Vec<u8>,
    allocated: usize,
}

impl HashOffloader {
    /// Start the blocking hash task and allocate the first buffer.
    fn start() -> Self {
        let (sender, mut receiver) = tokio::sync::mpsc::channel::<HashBuffer>(HASH_QUEUE_CAPACITY);
        let (recycle_sender, recycle) = tokio::sync::mpsc::channel::<Vec<u8>>(MAX_HASH_BUFFERS);
        let task = tokio::task::spawn_blocking(move || {
            let mut hasher = sha2::Sha256::new();
            while let Some(chunk) = receiver.blocking_recv() {
                hasher.update(&chunk.bytes[..chunk.len]);
                let _ = recycle_sender.blocking_send(chunk.bytes);
            }
            Digest::from_sha256(&hasher.finalize().into())
        });
        Self {
            sender: Some(sender),
            recycle: Some(recycle),
            task: Some(task),
            buffer: vec![0_u8; BUFFER_SIZE],
            allocated: 1,
        }
    }

    /// Wait until one reusable buffer is available.
    async fn acquire(&mut self) -> std::result::Result<(), StoreError> {
        if !self.buffer.is_empty() {
            return Ok(());
        }
        if let Some(recycle) = &mut self.recycle
            && let Ok(buffer) = recycle.try_recv()
        {
            self.buffer = buffer;
            return Ok(());
        }
        if self.allocated < MAX_HASH_BUFFERS {
            self.buffer = vec![0_u8; BUFFER_SIZE];
            self.allocated += 1;
            return Ok(());
        }
        let Some(recycle) = &mut self.recycle else {
            return Err(hash_stopped_error());
        };
        match recycle.recv().await {
            Some(buffer) => {
                self.buffer = buffer;
                Ok(())
            }
            None => Err(hash_stopped_error()),
        }
    }

    /// Return the mutable read buffer.
    fn buffer_mut(&mut self) -> &mut [u8] {
        &mut self.buffer
    }

    /// Return the filled prefix of the read buffer.
    fn data(&self, len: usize) -> &[u8] {
        &self.buffer[..len]
    }

    /// Send the filled buffer to the hash task.
    async fn send(&mut self, len: usize) -> std::result::Result<(), StoreError> {
        let bytes = std::mem::take(&mut self.buffer);
        let Some(sender) = self.sender.clone() else {
            return Err(hash_stopped_error());
        };
        sender
            .send(HashBuffer { bytes, len })
            .await
            .map_err(|_| hash_stopped_error())
    }

    /// Stop the hash task and return the digest.
    async fn finish(mut self) -> std::result::Result<Digest, StoreError> {
        self.sender = None;
        self.recycle = None;
        self.buffer = Vec::new();
        let Some(task) = self.task.take() else {
            return Err(hash_stopped_error());
        };
        task.await.map_err(|error| StoreError::Stream {
            operation: StreamOperation::Hash,
            source: std::io::Error::other(error),
        })
    }
}

/// Return the error for a stopped hash task.
fn hash_stopped_error() -> StoreError {
    StoreError::Stream {
        operation: StreamOperation::Hash,
        source: std::io::Error::other("the hash task stopped"),
    }
}

/// Copy a stream and hash it on a blocking thread with reused buffers.
async fn copy_with_offloaded_hash(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
) -> std::result::Result<Digest, StoreError> {
    let mut hasher = HashOffloader::start();
    let mut outcome: std::result::Result<(), StoreError> = Ok(());
    loop {
        if let Err(error) = hasher.acquire().await {
            outcome = Err(error);
            break;
        }
        let read = match reader.read(hasher.buffer_mut()).await {
            Ok(read) => read,
            Err(source) => {
                outcome = Err(StoreError::Stream {
                    operation: StreamOperation::Read,
                    source,
                });
                break;
            }
        };
        if read == 0 {
            break;
        }
        if let Err(source) = writer.write_all(hasher.data(read)).await {
            outcome = Err(StoreError::Stream {
                operation: StreamOperation::Write,
                source,
            });
            break;
        }
        if let Err(error) = hasher.send(read).await {
            outcome = Err(error);
            break;
        }
    }
    let actual = hasher.finish().await?;
    outcome?;
    Ok(actual)
}

/// Copy a stream and hash it inline with one reusable buffer.
async fn copy_with_inline_hash(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
) -> std::result::Result<Digest, StoreError> {
    let mut hasher = sha2::Sha256::new();
    let mut buffer = vec![0_u8; BUFFER_SIZE];
    let mut outcome: std::result::Result<(), StoreError> = Ok(());
    loop {
        let read = match reader.read(&mut buffer).await {
            Ok(read) => read,
            Err(source) => {
                outcome = Err(StoreError::Stream {
                    operation: StreamOperation::Read,
                    source,
                });
                break;
            }
        };
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        if let Err(source) = writer.write_all(&buffer[..read]).await {
            outcome = Err(StoreError::Stream {
                operation: StreamOperation::Write,
                source,
            });
            break;
        }
    }
    let actual = Digest::from_sha256(&hasher.finalize().into());
    outcome?;
    Ok(actual)
}

/// A content-addressed object store.
///
/// Every object is keyed by its SHA-256 digest. The caller chooses the backend:
/// `LocalFileSystem`, `InMemory`, S3, or a custom store.
#[derive(Clone)]
pub struct Store {
    objects: Arc<dyn ObjectStore>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Store").finish_non_exhaustive()
    }
}

impl Store {
    /// Create a store from an object store.
    ///
    /// The caller chooses the backend and its location.
    pub fn new(objects: impl ObjectStore + 'static) -> Self {
        Self {
            objects: Arc::new(objects),
        }
    }

    /// Copy an object into the store.
    ///
    /// The function verifies the digest while it uploads the object. Hashing
    /// runs on a blocking thread. The function publishes the object only
    /// when the digest matches. The writer uses one PUT for a small object
    /// and a multipart upload for a large one.
    /// # Errors
    ///
    /// Returns [`StoreError::DigestMismatch`] when the bytes do not match `digest`.
    /// Returns [`StoreError::Stream`] when a read, write, or close fails.
    /// Returns [`StoreError::ObjectStore`] when the backend fails.
    pub async fn put(
        &self,
        digest: &Digest,
        reader: impl AsyncRead + Unpin,
    ) -> std::result::Result<(), StoreError> {
        let mut writer = self.writer(digest);
        let actual = match copy_with_offloaded_hash(reader, &mut writer).await {
            Ok(actual) => actual,
            Err(error) => {
                let _ = writer.abort().await;
                return Err(error);
            }
        };
        if actual != *digest {
            let _ = writer.abort().await;
            return Err(StoreError::DigestMismatch {
                expected: digest.clone(),
                actual,
            });
        }

        writer
            .shutdown()
            .await
            .map_err(|source| StoreError::Stream {
                operation: StreamOperation::Close,
                source,
            })?;
        Ok(())
    }

    /// Copy a small object into the store.
    ///
    /// The function verifies the digest before it publishes the object. Use
    /// [`Store::put`] for a large object.
    /// # Errors
    ///
    /// Returns [`StoreError::DigestMismatch`] when the bytes do not match `digest`.
    /// Returns [`StoreError::ObjectStore`] when the backend fails.
    pub async fn put_bytes(
        &self,
        digest: &Digest,
        bytes: &[u8],
    ) -> std::result::Result<(), StoreError> {
        let actual = Digest::hash_bytes(bytes);
        if actual != *digest {
            return Err(StoreError::DigestMismatch {
                expected: digest.clone(),
                actual,
            });
        }
        self.objects
            .put(&content_path(digest), PutPayload::from(bytes.to_vec()))
            .await?;
        Ok(())
    }

    /// Copy an object to a writer.
    ///
    /// The function verifies the digest while it copies. Hashing runs on a
    /// blocking thread. The function writes the bytes before it checks the
    /// digest, so the caller must discard the output when the function
    /// returns an error.
    /// # Errors
    ///
    /// Returns [`StoreError::NotFound`] when the object is absent.
    /// Returns [`StoreError::DigestMismatch`] when the bytes do not match `digest`.
    /// Returns [`StoreError::Stream`] when a read, write, or flush fails.
    /// Returns [`StoreError::ObjectStore`] when the backend fails.
    pub async fn get(
        &self,
        digest: &Digest,
        writer: impl AsyncWrite + Unpin,
    ) -> std::result::Result<(), StoreError> {
        self.get_inner(digest, writer, true).await
    }

    /// Copy an object to a writer and verify the digest.
    ///
    /// Set `offload` to run hashing on a blocking thread. Small-object
    /// readers keep the hash inline.
    async fn get_inner(
        &self,
        digest: &Digest,
        mut writer: impl AsyncWrite + Unpin,
        offload: bool,
    ) -> std::result::Result<(), StoreError> {
        let mut reader = self.reader(digest).await?;
        let actual = if offload {
            copy_with_offloaded_hash(&mut reader, &mut writer).await?
        } else {
            copy_with_inline_hash(&mut reader, &mut writer).await?
        };
        writer.flush().await.map_err(|source| StoreError::Stream {
            operation: StreamOperation::Flush,
            source,
        })?;

        if actual != *digest {
            return Err(StoreError::DigestMismatch {
                expected: digest.clone(),
                actual,
            });
        }
        Ok(())
    }

    /// Read a small object.
    ///
    /// The function returns `None` when the object is absent.
    /// # Errors
    ///
    /// Returns [`StoreError::DigestMismatch`] when the bytes do not match the digest.
    /// Returns [`StoreError::Stream`] when a read fails.
    /// Returns [`StoreError::ObjectStore`] when the backend fails.
    pub async fn get_bytes(
        &self,
        digest: &Digest,
    ) -> std::result::Result<Option<Vec<u8>>, StoreError> {
        let mut bytes = Vec::new();
        match self.get_inner(digest, &mut bytes, false).await {
            Ok(()) => Ok(Some(bytes)),
            Err(StoreError::NotFound { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Return `true` when the object is in the store.
    /// # Errors
    ///
    /// Returns [`StoreError::ObjectStore`] when the backend fails.
    pub async fn has(&self, digest: &Digest) -> std::result::Result<bool, StoreError> {
        let object = content_path(digest);
        match self.objects.head(&object).await {
            Ok(_) => Ok(true),
            Err(object_store::Error::NotFound { .. }) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Delete an object.
    ///
    /// The function does nothing when the object is absent. The function does
    /// not check references.
    /// # Errors
    ///
    /// Returns [`StoreError::ObjectStore`] when the backend fails.
    pub async fn delete(&self, digest: &Digest) -> std::result::Result<(), StoreError> {
        match self.objects.delete(&content_path(digest)).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Create a buffered writer for an object.
    ///
    /// The caller writes the object and calls `shutdown` to publish it. The
    /// writer does not verify the digest.
    pub fn writer(&self, digest: &Digest) -> Writer {
        Writer::new(self.objects.clone(), content_path(digest))
    }

    /// Create a buffered writer with a part upload bound.
    ///
    /// The writer uploads at most `max_concurrency` parts at one time.
    /// A value of zero clamps to one.
    pub fn writer_with_concurrency(&self, digest: &Digest, max_concurrency: usize) -> Writer {
        Writer::with_concurrency(self.objects.clone(), content_path(digest), max_concurrency)
    }

    /// Create a reader for an object.
    ///
    /// The reader does not verify the digest. Use [`Store::get`] for a verified
    /// copy.
    /// # Errors
    ///
    /// Returns [`StoreError::NotFound`] when the object is absent.
    /// Returns [`StoreError::ObjectStore`] when the backend fails.
    pub async fn reader(&self, digest: &Digest) -> std::result::Result<Reader, StoreError> {
        let object = content_path(digest);
        let result = match self.objects.get(&object).await {
            Ok(result) => result,
            Err(object_store::Error::NotFound { .. }) => {
                return Err(StoreError::NotFound {
                    key: digest.to_string(),
                });
            }
            Err(error) => return Err(error.into()),
        };
        Ok(Reader::new(result.into_stream()))
    }

    /// Store a named object.
    ///
    /// Named objects are not content-addressed. The function replaces any
    /// object with the same name, and it does not verify the bytes. Use named
    /// objects for mutable caches, not for image content.
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidName`] when the name is not valid.
    /// Returns [`StoreError::Stream`] when a read, write, or close fails.
    pub async fn put_named(
        &self,
        name: &str,
        mut reader: impl AsyncRead + Unpin,
    ) -> std::result::Result<(), StoreError> {
        let object = named_path(name)?;
        let mut writer = Writer::new(self.objects.clone(), object);
        let mut buffer = vec![0u8; BUFFER_SIZE];

        loop {
            let read = match reader.read(&mut buffer).await {
                Ok(read) => read,
                Err(source) => {
                    let _ = writer.abort().await;
                    return Err(StoreError::Stream {
                        operation: StreamOperation::Read,
                        source,
                    });
                }
            };
            if read == 0 {
                break;
            }
            if let Err(source) = writer.write_all(&buffer[..read]).await {
                let _ = writer.abort().await;
                return Err(StoreError::Stream {
                    operation: StreamOperation::Write,
                    source,
                });
            }
        }

        writer
            .shutdown()
            .await
            .map_err(|source| StoreError::Stream {
                operation: StreamOperation::Close,
                source,
            })
    }

    /// Copy a named object to a writer.
    ///
    /// The function returns `false` when the object is absent.
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidName`] when the name is not valid.
    /// Returns [`StoreError::ObjectStore`] when the backend fails.
    /// Returns [`StoreError::Stream`] when a copy or flush fails.
    pub async fn get_named(
        &self,
        name: &str,
        mut writer: impl AsyncWrite + Unpin,
    ) -> std::result::Result<bool, StoreError> {
        let object = named_path(name)?;
        let result = match self.objects.get(&object).await {
            Ok(result) => result,
            Err(object_store::Error::NotFound { .. }) => return Ok(false),
            Err(error) => return Err(error.into()),
        };

        let mut reader = Reader::new(result.into_stream());
        let mut buffer = vec![0_u8; BUFFER_SIZE];
        loop {
            let read = reader
                .read(&mut buffer)
                .await
                .map_err(|source| StoreError::Stream {
                    operation: StreamOperation::Copy,
                    source,
                })?;
            if read == 0 {
                break;
            }
            writer
                .write_all(&buffer[..read])
                .await
                .map_err(|source| StoreError::Stream {
                    operation: StreamOperation::Copy,
                    source,
                })?;
        }
        writer.flush().await.map_err(|source| StoreError::Stream {
            operation: StreamOperation::Flush,
            source,
        })?;
        Ok(true)
    }

    /// Return `true` when the named object is in the store.
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidName`] when the name is not valid.
    /// Returns [`StoreError::ObjectStore`] when the backend fails.
    pub async fn has_named(&self, name: &str) -> std::result::Result<bool, StoreError> {
        let object = named_path(name)?;
        match self.objects.head(&object).await {
            Ok(_) => Ok(true),
            Err(object_store::Error::NotFound { .. }) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Delete a named object.
    ///
    /// The function does nothing when the object is absent.
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidName`] when the name is not valid.
    /// Returns [`StoreError::ObjectStore`] when the backend fails.
    pub async fn delete_named(&self, name: &str) -> std::result::Result<(), StoreError> {
        let object = named_path(name)?;
        match self.objects.delete(&object).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Return the size of a named object in bytes.
    ///
    /// The function returns `None` when the object is absent.
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidName`] when the name is not valid.
    /// Returns [`StoreError::ObjectStore`] when the backend fails.
    pub async fn size_named(&self, name: &str) -> std::result::Result<Option<u64>, StoreError> {
        let object = named_path(name)?;
        match self.objects.head(&object).await {
            Ok(meta) => Ok(Some(meta.size)),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// List the names of the named objects that start with `prefix`.
    ///
    /// The names are returned without the `named/` part, in sorted order. An
    /// empty prefix lists every named object.
    ///
    /// The backend lists on path segments, and named objects are flat, so the
    /// function lists the `named/` directory and filters the names. A backend
    /// with many named objects returns them all to the caller's process; the
    /// manager keeps that set small.
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPrefix`] when the prefix is not valid.
    /// Returns [`StoreError::ObjectStore`] when the backend fails.
    pub async fn list_named(&self, prefix: &str) -> std::result::Result<Vec<String>, StoreError> {
        if !validate_name_chars(prefix) {
            return Err(StoreError::InvalidPrefix(prefix.to_owned()));
        }

        let root = ObjectPath::from("named");
        let mut stream = self.objects.list(Some(&root));
        let mut names = Vec::new();

        while let Some(item) = stream.next().await {
            let meta = item?;
            if let Some(name) = meta.location.to_string().strip_prefix("named/")
                && name.starts_with(prefix)
            {
                names.push(name.to_owned());
            }
        }

        names.sort();
        Ok(names)
    }

    /// List every content object with its size, ordered by digest.
    ///
    /// Content objects are the blobs under `blobs/sha256/`. Named objects are
    /// not content and do not appear in the list.
    ///
    /// Objects whose names are not valid digests, or whose names are
    /// outside the `blobs/sha256/` prefix, are skipped.
    ///
    /// The result holds every content object in memory. Callers keep the
    /// content set at image scale.
    /// # Errors
    ///
    /// Returns [`StoreError::ObjectStore`] when the backend fails.
    pub async fn list_content(&self) -> std::result::Result<Vec<(Digest, u64)>, StoreError> {
        let root = ObjectPath::from("blobs/sha256");
        let mut stream = self.objects.list(Some(&root));
        let mut objects = Vec::new();

        while let Some(item) = stream.next().await {
            let meta = item?;
            let location = meta.location.to_string();
            let Some(hex) = location.strip_prefix("blobs/sha256/") else {
                continue;
            };
            let Ok(digest) = Digest::parse(&format!("sha256:{hex}")) else {
                continue;
            };
            objects.push((digest, meta.size));
        }

        objects.sort();
        Ok(objects)
    }
}

/// Return the object path for a digest.
fn content_path(digest: &Digest) -> ObjectPath {
    ObjectPath::from(format!("blobs/sha256/{}", digest.hex()))
}

/// Return true when every byte of `name` is a valid name character.
///
/// The valid characters are letters, digits, `-`, `_`, `.`, and `:`.
/// An empty name passes this check. Callers that require a non-empty
/// name check the length separately.
fn validate_name_chars(name: &str) -> bool {
    name.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

/// Return the object path for a named object.
fn named_path(name: &str) -> std::result::Result<ObjectPath, StoreError> {
    if name.is_empty() || name.len() > 200 || !validate_name_chars(name) {
        return Err(StoreError::InvalidName(name.to_owned()));
    }

    Ok(ObjectPath::from(format!("named/{name}")))
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static>() {}
    const fn assert_send<T: Send + 'static>() {}
    assert_send_sync::<Store>();
    assert_send_sync::<StoreError>();
    // Writer is Send but not Sync: the buffered writer holds a
    // multipart upload future that is not Sync.
    assert_send::<Writer>();
    // Reader is Send but not Sync: its boxed object stream is not Sync.
    assert_send::<Reader>();
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn all_errors() -> Vec<StoreError> {
        vec![
            StoreError::ObjectStore(object_store::Error::Generic {
                store: "test",
                source: Box::new(std::io::Error::other("test failure")),
            }),
            StoreError::Stream {
                operation: StreamOperation::Read,
                source: std::io::Error::other("example stream failure"),
            },
            StoreError::DigestMismatch {
                expected: Digest::hash_bytes(b"expected"),
                actual: Digest::hash_bytes(b"actual"),
            },
            StoreError::NotFound {
                key: "key".to_owned(),
            },
            StoreError::InvalidName("bad/name".to_owned()),
            StoreError::InvalidPrefix("bad/prefix".to_owned()),
        ]
    }

    #[test]
    fn codes_are_unique() {
        let errors = all_errors();
        assert_eq!(errors.len(), 6);
        let codes: BTreeSet<_> = errors.iter().map(StoreError::code).collect();
        assert_eq!(codes.len(), errors.len());
    }

    #[test]
    fn messages_have_no_semicolon() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
        }
    }

    #[test]
    fn messages_have_no_trailing_period() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.ends_with('.'),
                "the message must contain no trailing period: {message}"
            );
        }
    }

    #[test]
    fn digest_mismatch_keeps_the_expected_digest_first() {
        let expected = Digest::hash_bytes(b"expected");
        let actual = Digest::hash_bytes(b"actual");
        let error = StoreError::DigestMismatch {
            expected: expected.clone(),
            actual: actual.clone(),
        };
        assert_eq!(
            error.to_string(),
            format!("the digest `{expected}` does not match the actual digest `{actual}`")
        );
        assert_eq!(error.code(), "store.digest_mismatch");
    }

    #[test]
    fn invalid_name_states_the_limit() {
        let error = StoreError::InvalidName("bad/name".to_owned());
        assert_eq!(
            error.to_string(),
            "`bad/name` is not a valid object name: use 1 to 200 letters, digits, `-`, `_`, `.`, or `:`"
        );
        assert_eq!(error.code(), "store.invalid_name");
    }
}
