//! One named zstd-compressed qcow2 object.
//!
//! Volumes use this storage: a named object holds a zstd archive of a
//! qcow2 image. The archive format is zstd only. Older gzip archives are
//! invalid and fail with invalid data. The manager treats that failure as a
//! corrupt store copy and replaces the volume with a fresh empty volume. This
//! module owns the common operations. A save compacts
//! eligible standalone snapshot-free qcow2 mappings before zstd, so
//! unreferenced and discarded clusters leave the stored archive. The save
//! streams compressed bytes directly into the store while zstd encodes them.
//! A load streams the stored zstd archive directly through the decoder into
//! a temporary file next to the target. The save
//! skips compaction when the source has no zero mapping range to reclaim, so
//! a dense image needs only one metadata walk. When the compacted file is
//! physically smaller, the save replaces the image at `path` before zstd to
//! lower the peak temporary disk use. Otherwise it removes the compacted
//! file and compresses `path` unchanged. Images with backing files,
//! snapshots, encryption, or other unsupported metadata are compressed
//! unchanged. The virtual disk size does not change. A save with progress
//! reports volume compact events during eligible compaction before it reports
//! volume save events for zstd. A skipped or unsupported preflight reports no
//! compact events. A compaction that stops early reports compact finished
//! with `completed` equal to `false`. The wrapper in [`crate::disk::cache`] adds the
//! creation path.

use std::io::{self, Write};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};

use crate::store::{Digest, Store, StoreError, StreamOperation};
use cakwe_progress::{Progress, ProgressEvent};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::mpsc;

use crate::disk::builder::{DiskError, Result, parent_or_current, write_error};
use crate::disk::qcow2;
use crate::disk::store::compress_into;

/// The compressed chunk size for streaming uploads, in bytes.
const STREAM_CHUNK_BYTES: usize = 1024 * 1024;

/// The number of compressed chunks buffered between compression and upload.
const STREAM_QUEUE_CHUNKS: usize = 4;

/// Report a cancelled save when a started save task drops before completion.
///
/// The guard becomes active after [`ProgressEvent::VolumeSaveStarted`].
/// Drop emits [`ProgressEvent::VolumeSaveCancelled`] when the cancel flag
/// is set and no earlier cancellation report ran. A successful save
/// disarms the guard.
struct SaveCancelledGuard<'a> {
    /// The save progress sink and plain volume name.
    progress: Option<(&'a Progress, &'a str)>,
    /// The cancel flag of the save.
    cancelled: Option<Arc<AtomicBool>>,
    /// The shared last reported input byte count.
    done_bytes: Arc<AtomicU64>,
    /// The qcow2 input size passed to zstd.
    total_bytes: u64,
    /// The shared flag that records one cancellation report.
    reported: Arc<AtomicBool>,
}

impl SaveCancelledGuard<'_> {
    /// Mark the save as reported so drop emits no cancellation event.
    fn disarm(&self) {
        self.reported.store(true, Ordering::SeqCst);
    }
}

impl Drop for SaveCancelledGuard<'_> {
    fn drop(&mut self) {
        if self.reported.swap(true, Ordering::SeqCst) {
            return;
        }
        let cancelled = self
            .cancelled
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst));
        if !cancelled {
            return;
        }
        let Some((progress, label)) = self.progress else {
            return;
        };
        progress.report(&ProgressEvent::VolumeSaveCancelled {
            label: label.to_owned(),
            done_bytes: self.done_bytes.load(Ordering::SeqCst),
            total_bytes: self.total_bytes,
        });
    }
}

/// The synchronous writer side of the compression-to-store channel.
struct ChannelWriter {
    sender: Option<mpsc::Sender<Vec<u8>>>,
    buffer: Vec<u8>,
    cancelled: Option<Arc<AtomicBool>>,
}

impl ChannelWriter {
    /// Create a writer that sends compressed chunks to `sender`.
    fn new(sender: mpsc::Sender<Vec<u8>>, cancelled: Option<Arc<AtomicBool>>) -> Self {
        Self {
            sender: Some(sender),
            buffer: Vec::with_capacity(STREAM_CHUNK_BYTES),
            cancelled,
        }
    }

    /// Return `true` when the caller cancelled the save.
    fn is_cancelled(&self) -> bool {
        self.cancelled
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
    }

    /// Send the buffered chunk or report a closed upload stream.
    fn send_buffer(&mut self) -> io::Result<()> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        let Some(sender) = self.sender.clone() else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the upload stream closed",
            ));
        };
        let chunk = std::mem::take(&mut self.buffer);
        self.buffer = Vec::with_capacity(STREAM_CHUNK_BYTES);
        sender.blocking_send(chunk).map_err(|_| {
            self.sender = None;
            io::Error::new(io::ErrorKind::BrokenPipe, "the upload stream closed")
        })
    }
}

impl Write for ChannelWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let mut remaining = data;
        while !remaining.is_empty() {
            if self.is_cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "the save was cancelled",
                ));
            }
            if self.buffer.len() >= STREAM_CHUNK_BYTES {
                self.send_buffer()?;
                continue;
            }
            let space = STREAM_CHUNK_BYTES - self.buffer.len();
            let take = remaining.len().min(space);
            self.buffer.extend_from_slice(&remaining[..take]);
            remaining = &remaining[take..];
            if self.buffer.len() >= STREAM_CHUNK_BYTES {
                self.send_buffer()?;
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "the save was cancelled",
            ));
        }
        self.send_buffer()
    }
}

/// The asynchronous reader side of the compression-to-store channel.
struct ChannelReader {
    receiver: mpsc::Receiver<Vec<u8>>,
    chunk: Vec<u8>,
    offset: usize,
    cancelled: Option<Arc<AtomicBool>>,
    failed: Arc<AtomicBool>,
}

impl ChannelReader {
    /// Create a reader for `receiver`.
    fn new(
        receiver: mpsc::Receiver<Vec<u8>>,
        cancelled: Option<Arc<AtomicBool>>,
        failed: Arc<AtomicBool>,
    ) -> Self {
        Self {
            receiver,
            chunk: Vec::new(),
            offset: 0,
            cancelled,
            failed,
        }
    }

    /// Return `true` when the caller cancelled the save.
    fn is_cancelled(&self) -> bool {
        self.cancelled
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
    }
}

impl AsyncRead for ChannelReader {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.is_cancelled() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "the save was cancelled",
                )));
            }
            if this.offset < this.chunk.len() {
                let start = this.offset;
                let end = this
                    .chunk
                    .len()
                    .min(start.saturating_add(buffer.remaining()));
                buffer.put_slice(&this.chunk[start..end]);
                this.offset = end;
                return Poll::Ready(Ok(()));
            }
            match this.receiver.poll_recv(context) {
                Poll::Ready(Some(chunk)) => {
                    this.chunk = chunk;
                    this.offset = 0;
                }
                Poll::Ready(None) => {
                    if this.is_cancelled() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "the save was cancelled",
                        )));
                    }
                    if this.failed.load(Ordering::SeqCst) {
                        return Poll::Ready(Err(io::Error::other("the compression task failed")));
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// A named qcow2 archive in the object store.
#[derive(Debug)]
pub(crate) struct NamedArchive {
    store: Store,
    key: String,
}

impl NamedArchive {
    /// Create a handle for `key`.
    pub(crate) fn new(store: Store, key: impl Into<String>) -> Self {
        Self {
            store,
            key: key.into(),
        }
    }

    /// Return the named-object key.
    pub(crate) fn key(&self) -> &str {
        &self.key
    }

    /// Return `true` when the store has the disk.
    pub(crate) async fn exists(&self) -> Result<bool> {
        Ok(self.store.has_named(&self.key).await?)
    }

    /// Return the stored size in bytes, or `None` when the disk is absent.
    pub(crate) async fn stored_size(&self) -> Result<Option<u64>> {
        Ok(self.store.size_named(&self.key).await?)
    }

    /// Fetch and decompress the disk into `path`.
    ///
    /// The function accepts a zstd archive only. An older gzip archive fails
    /// with invalid data and leaves `path` unchanged. The manager treats that
    /// failure as a corrupt store copy and replaces the volume with a fresh
    /// empty volume. The function streams the archive from the store and
    /// decodes it directly into a temporary file next to `path`. The
    /// temporary file shares the filesystem of the target copy. The function
    /// renames the temporary file to `path` on success.
    ///
    /// Returns the virtual disk size, or `None` when the object is absent.
    ///
    /// # Errors
    ///
    /// Returns [`crate::DiskError::OutOfSpace`] when a write on the
    /// target filesystem finds no space.
    /// Returns [`crate::DiskError::Io`] when a file operation fails or the
    /// archive is not valid zstd data.
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    pub(crate) async fn load(&self, path: &Path) -> Result<Option<u64>> {
        self.load_with_progress(path, |_| {}).await
    }

    /// Fetch and decompress the disk into `path` with a byte callback.
    ///
    /// `on_written` receives the compressed byte count of each write from
    /// the store. The function keeps the load, error, and rename rules of
    /// [`Self::load`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::DiskError::OutOfSpace`] when a write on the
    /// target filesystem finds no space.
    /// Returns [`crate::DiskError::Io`] when a file operation fails or the
    /// archive is not valid zstd data.
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    pub(crate) async fn load_with_progress<F>(
        &self,
        path: &Path,
        on_written: F,
    ) -> Result<Option<u64>>
    where
        F: FnMut(u64) + Send + Unpin,
    {
        if !self.store.has_named(&self.key).await? {
            return Ok(None);
        }

        match crate::disk::store::stream_decode_named(&self.store, &self.key, path, on_written)
            .await
        {
            Ok(Some(_)) => Ok(Some(qcow2::size(path)?)),
            Ok(None) => Ok(None),
            Err(DiskError::Io(source)) => Err(write_error(
                source,
                path,
                "decompressing the volume archive",
            )),
            Err(DiskError::Store(crate::store::StoreError::Stream { source, .. }))
                if source.kind() == std::io::ErrorKind::StorageFull =>
            {
                Err(write_error(source, path, "downloading the volume archive"))
            }
            Err(error) => Err(error),
        }
    }

    /// Compact and compress `path` and store it under the key.
    ///
    /// The function compacts eligible standalone snapshot-free qcow2
    /// mappings into a temporary file in the parent directory of `path`.
    /// The function skips compaction when the source has no zero mapping
    /// range to reclaim. Images with a backing file, snapshots, encryption,
    /// or other unsupported metadata are compressed unchanged. When the
    /// compacted file is physically smaller than `path`, the function replaces
    /// `path` with the compacted file in one rename before zstd. This
    /// lowers the peak temporary disk use during compression. Otherwise
    /// the function removes the compacted file and compresses `path`
    /// unchanged. The function streams the compressed bytes directly into
    /// the store while it compresses them. The physical size comparison is
    /// a heuristic. It does not predict the zstd size. The function returns
    /// the stored, compressed size in bytes and the digest of the qcow2 input
    /// that it compressed. If a failure occurs after the replacement, `path`
    /// stays a valid compacted qcow2 image.
    ///
    /// # Errors
    ///
    /// Returns [`crate::DiskError::OutOfSpace`] when a write on the
    /// target filesystem finds no space.
    /// Returns [`crate::DiskError::Io`] when a file operation fails.
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    pub(crate) async fn save(&self, path: &Path) -> Result<(u64, Digest)> {
        self.save_inner(path, None, None).await
    }

    /// Compact and compress `path`, store it under the key, and report the save.
    ///
    /// The function reports volume compact started, progress, and finished
    /// events with the plain volume name `label` during eligible compaction.
    /// A source that the preflight skips or rejects before compaction starts
    /// reports no compact events. An unsupported result during the
    /// compaction walk, a cancellation after compaction starts, or a
    /// compaction error reports compact finished with `completed` equal to
    /// `false`. A completed compaction reports compact finished with
    /// `completed` equal to `true`. A compaction error returns before the
    /// function reports any save event. The function reports the save
    /// started event after compaction and before zstd. It reports save
    /// started, progress, and finished events with the plain volume name
    /// `label` to `progress`. The function streams the compressed bytes to
    /// the store while it compresses them. The save started and finished
    /// events use the size of the actual qcow2 input that the function
    /// compressed after compaction or fallback. The function compacts
    /// eligible standalone snapshot-free qcow2 mappings. It skips compaction
    /// when the source has no zero mapping range to reclaim. When the
    /// compacted file is physically smaller, the function replaces `path`
    /// with the compacted file in one rename before zstd. This lowers the
    /// peak temporary disk use during compression. Otherwise the function
    /// removes the compacted file and compresses `path` unchanged. The
    /// physical comparison is a heuristic and does not predict the zstd
    /// size. The function returns the stored, compressed size in bytes and
    /// the digest of the qcow2 input that it compressed. If a failure
    /// occurs after the replacement, `path` stays a valid compacted qcow2
    /// image.
    ///
    /// # Errors
    ///
    /// Returns [`crate::DiskError::OutOfSpace`] when a write on the
    /// target filesystem finds no space.
    /// Returns [`crate::DiskError::Io`] when a file operation fails.
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    pub(crate) async fn save_with_progress(
        &self,
        path: &Path,
        progress: &Progress,
        label: &str,
    ) -> Result<(u64, Digest)> {
        self.save_inner(path, Some((progress, label)), None).await
    }

    /// Compact and compress `path`, store it under the key, and report the save.
    ///
    /// The function reports volume compact progress during eligible
    /// compaction and volume save progress during zstd with the plain volume
    /// name `label`. A source that the preflight skips or rejects before
    /// compaction starts reports no compact events. A cancellation during
    /// preflight reports no compact events and returns without a target. A
    /// cancellation or error after compaction starts reports compact finished
    /// at the current offset with `completed` equal to `false`. An
    /// unsupported result during the compaction walk also reports compact
    /// finished with `completed` equal to `false`. The
    /// function returns
    /// [`crate::DiskError::Cancelled`] when the
    /// caller sets `cancelled` during compaction, before the replacement,
    /// during compression, or while the compressed stream uploads. A
    /// cancellation after the save starts reports [`ProgressEvent::VolumeSaveCancelled`]
    /// with the last reported input bytes. A
    /// cancelled call publishes no stored object and leaves no temporary
    /// file. A flag set after the upload completes does not cancel the
    /// save. The
    /// function compacts eligible standalone snapshot-free qcow2 mappings.
    /// It skips compaction when the source has no zero mapping range to
    /// reclaim. When the compacted file is physically smaller, the function
    /// replaces `path` with the compacted file in one rename before zstd.
    /// This lowers the peak temporary disk use during compression. When
    /// the compacted file is not smaller, the function removes it and
    /// compresses `path` unchanged. A cancellation before the replacement
    /// leaves `path` unchanged. A cancellation after the replacement
    /// leaves a valid compacted qcow2 image at `path`. The physical
    /// comparison is a heuristic and does not predict the zstd size. The
    /// function returns the stored, compressed size in bytes and the
    /// digest of the qcow2 input that it compressed.
    ///
    /// # Errors
    ///
    /// Returns [`crate::DiskError::OutOfSpace`] when a write on the
    /// target filesystem finds no space.
    /// Returns [`crate::DiskError::Io`] when a file operation fails.
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    /// Returns [`crate::DiskError::Cancelled`] when the caller sets the
    /// cancel flag.
    pub(crate) async fn save_cancellable(
        &self,
        path: &Path,
        progress: &Progress,
        label: &str,
        cancelled: Arc<AtomicBool>,
    ) -> Result<(u64, Digest)> {
        self.save_inner(path, Some((progress, label)), Some(cancelled))
            .await
    }

    /// Compact `path`, compress the qcow2 input, and stream the archive to
    /// the store.
    ///
    /// A smaller compacted file replaces `path` before zstd. The function
    /// checks `cancelled` before that replacement. Otherwise the function
    /// removes the compacted file and uses `path`. A skipped or unsupported
    /// compaction uses `path`. Report compact and save events only when
    /// `progress` holds a sink and a label. A skipped or unsupported
    /// preflight reports no compact events. The function stops when
    /// `cancelled` holds a flag during compaction, compression, or the
    /// upload stream. A failed or cancelled stream aborts the store upload.
    async fn save_inner(
        &self,
        path: &Path,
        progress: Option<(&Progress, &str)>,
        cancelled: Option<Arc<AtomicBool>>,
    ) -> Result<(u64, Digest)> {
        let temporary = tempfile::tempdir_in(parent_or_current(path)).map_err(|error| {
            write_error(
                error,
                parent_or_current(path),
                "creating the compaction tempdir",
            )
        })?;
        let compacted_path = temporary.path().join("disk.compact.qcow2");
        let source = path.to_owned();
        let target = compacted_path.clone();
        let thread_cancelled = cancelled.clone();
        let compact_progress =
            progress.map(|(progress, label)| (progress.clone(), label.to_owned()));
        let compacted = tokio::task::spawn_blocking(move || {
            qcow2::compact_with_cancel(
                &source,
                &target,
                thread_cancelled.as_deref(),
                compact_progress
                    .as_ref()
                    .map(|(progress, label)| (progress, label.as_str())),
            )
        })
        .await
        .map_err(|source| DiskError::Io(std::io::Error::other(source)))?;
        let compacted = match compacted {
            Ok(outcome) => outcome,
            Err(qcow2::CompactError::Source(source)) => {
                return Err(write_error(source, path, "compacting the volume image"));
            }
            Err(qcow2::CompactError::Target(source)) => {
                return Err(write_error(
                    source,
                    &compacted_path,
                    "compacting the volume image",
                ));
            }
        };

        let total_bytes = match compacted {
            qcow2::CompactOutcome::Cancelled => return Err(DiskError::Cancelled),
            qcow2::CompactOutcome::Compacted(image) => {
                let compacted_bytes = std::fs::metadata(image.path())?.len();
                let original_bytes = std::fs::metadata(path)?.len();
                // A physical size comparison is a heuristic. It does not
                // predict the zstd size.
                if compacted_bytes < original_bytes {
                    check_cancelled(cancelled.as_deref())?;
                    replace_working_image(path, image.path())?;
                    compacted_bytes
                } else {
                    remove_compacted_image(image.path())?;
                    original_bytes
                }
            }
            qcow2::CompactOutcome::Skipped | qcow2::CompactOutcome::Unsupported => {
                std::fs::metadata(path)?.len()
            }
        };

        if let Some((progress, label)) = progress {
            progress.report(&ProgressEvent::VolumeSaveStarted {
                label: label.to_owned(),
                total_bytes,
            });
        }

        let (sender, receiver) = mpsc::channel::<Vec<u8>>(STREAM_QUEUE_CHUNKS);
        let producer_failed = Arc::new(AtomicBool::new(false));
        let reader = ChannelReader::new(receiver, cancelled.clone(), producer_failed.clone());
        let source = path.to_owned();
        let thread_cancelled = cancelled.clone();
        let reported = progress.map(|(progress, label)| (progress.clone(), label.to_owned()));
        let save_done = Arc::new(AtomicU64::new(0));
        let reported_done = save_done.clone();
        let cancelled_reported = Arc::new(AtomicBool::new(false));
        let cancel_guard = SaveCancelledGuard {
            progress,
            cancelled: cancelled.clone(),
            done_bytes: save_done.clone(),
            total_bytes,
            reported: cancelled_reported.clone(),
        };
        let failed_flag = producer_failed;
        // Compress on a blocking thread and stream compressed chunks to the
        // store upload. A long compression must not block a runtime worker
        // thread, and the bounded channel bounds the queued compressed bytes.
        let compressed = tokio::task::spawn_blocking(move || {
            let mut writer = ChannelWriter::new(sender, thread_cancelled.clone());
            let mut report = |done_bytes: u64| {
                reported_done.store(done_bytes, Ordering::SeqCst);
                if let Some((progress, label)) = &reported {
                    progress.report(&ProgressEvent::VolumeSaveProgress {
                        label: label.clone(),
                        done_bytes,
                        total_bytes,
                    });
                }
            };
            let mut result = compress_into(
                &source,
                &mut writer,
                &mut report,
                thread_cancelled.as_deref(),
            );
            if result.is_ok()
                && thread_cancelled
                    .as_ref()
                    .is_some_and(|flag| flag.load(Ordering::SeqCst))
            {
                result = Err(DiskError::Cancelled);
            }
            if result.is_err() {
                failed_flag.store(true, Ordering::SeqCst);
            }
            drop(writer);
            result
        });
        // Stream the compressed bytes into the named store object. The
        // store publishes the object only when the stream completes without
        // error.
        let upload = self.store.put_named(&self.key, reader).await;
        let compressed = compressed
            .await
            .map_err(|source| DiskError::Io(std::io::Error::other(source)))?;
        let report_cancelled = || {
            if cancelled_reported.swap(true, Ordering::SeqCst) {
                return;
            }
            if let Some((progress, label)) = progress {
                progress.report(&ProgressEvent::VolumeSaveCancelled {
                    label: label.to_owned(),
                    done_bytes: save_done.load(Ordering::SeqCst),
                    total_bytes,
                });
            }
        };
        let (stored, digest) = match (upload, compressed) {
            (_, Err(DiskError::Cancelled)) => {
                report_cancelled();
                return Err(DiskError::Cancelled);
            }
            (Ok(()), Ok(result)) => result,
            (Ok(()), Err(error)) => return Err(compress_error(error, path)),
            (Err(error), Ok(_)) => {
                if cancelled
                    .as_ref()
                    .is_some_and(|flag| flag.load(Ordering::SeqCst))
                {
                    report_cancelled();
                    return Err(DiskError::Cancelled);
                }
                return Err(error.into());
            }
            (Err(error), Err(producer_error)) => {
                if cancelled
                    .as_ref()
                    .is_some_and(|flag| flag.load(Ordering::SeqCst))
                    || matches!(&producer_error, DiskError::Cancelled)
                {
                    report_cancelled();
                    return Err(DiskError::Cancelled);
                }
                if matches!(
                    &error,
                    StoreError::Stream {
                        operation: StreamOperation::Read,
                        ..
                    }
                ) {
                    return Err(compress_error(producer_error, path));
                }
                return Err(error.into());
            }
        };

        if let Some((progress, label)) = progress {
            progress.report(&ProgressEvent::VolumeSaveFinished {
                label: label.to_owned(),
                done_bytes: total_bytes,
                total_bytes,
                stored_bytes: stored,
            });
        }
        cancel_guard.disarm();
        Ok((stored, digest))
    }

    /// Delete the disk from the store.
    pub(crate) async fn delete(&self) -> Result<()> {
        Ok(self.store.delete_named(&self.key).await?)
    }
}

/// Return [`DiskError::Cancelled`] when `cancelled` holds a set flag.
fn check_cancelled(cancelled: Option<&AtomicBool>) -> Result<()> {
    if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
        Err(DiskError::Cancelled)
    } else {
        Ok(())
    }
}

/// Map one compression failure with the source path context.
fn compress_error(error: DiskError, path: &Path) -> DiskError {
    match error {
        DiskError::Io(source) => write_error(source, path, "compressing the volume archive"),
        other => other,
    }
}

/// Replace the local working image with the compacted image.
fn replace_working_image(path: &Path, compacted: &Path) -> Result<()> {
    std::fs::rename(compacted, path).map_err(|error| {
        write_error(
            error,
            path,
            "replacing the volume image with the compacted image",
        )
    })
}

/// Remove the compacted image when it did not shrink.
fn remove_compacted_image(compacted: &Path) -> Result<()> {
    std::fs::remove_file(compacted).map_err(|error| {
        write_error(
            error,
            compacted,
            "removing the unused compacted volume image",
        )
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use super::{check_cancelled, remove_compacted_image, replace_working_image};
    use crate::disk::builder::{DiskError, Result};

    #[test]
    fn pre_replacement_cancel_check_reports_cancelled() -> Result<()> {
        assert!(
            check_cancelled(None).is_ok(),
            "a missing cancel flag must not cancel"
        );
        let clear = AtomicBool::new(false);
        assert!(
            check_cancelled(Some(&clear)).is_ok(),
            "a clear cancel flag must not cancel"
        );
        let set = AtomicBool::new(true);
        assert!(
            matches!(check_cancelled(Some(&set)), Err(DiskError::Cancelled)),
            "a set cancel flag must cancel before replacement"
        );
        Ok(())
    }

    #[test]
    fn replacement_failure_keeps_the_working_image() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let working = directory.path().join("source.qcow2");
        let original = b"original image";
        std::fs::write(&working, original)?;
        let missing = directory.path().join("missing.qcow2");

        let error = match replace_working_image(&working, &missing) {
            Ok(()) => {
                return Err(DiskError::Io(std::io::Error::other(
                    "the replacement must fail",
                )));
            }
            Err(error) => error,
        };

        assert!(
            matches!(error, DiskError::Io(_)),
            "a rename failure must map to an io error: {error:?}"
        );
        assert_eq!(
            std::fs::read(&working)?,
            original,
            "a failed replacement must keep the working image unchanged"
        );
        Ok(())
    }

    #[test]
    fn removal_failure_reports_an_io_error() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let compacted = directory.path().join("compacted.qcow2");
        std::fs::create_dir(&compacted)?;
        std::fs::write(compacted.join("entry"), b"data")?;

        let error = match remove_compacted_image(&compacted) {
            Ok(()) => {
                return Err(DiskError::Io(std::io::Error::other(
                    "the removal must fail",
                )));
            }
            Err(error) => error,
        };

        assert!(
            matches!(error, DiskError::Io(_)),
            "a removal failure must map to an io error: {error:?}"
        );
        assert!(
            compacted.exists(),
            "a failed removal must keep the compacted path"
        );
        Ok(())
    }
}
