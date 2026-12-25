//! One named zstd-compressed qcow2 object.
//!
//! Volumes use this storage: a named object holds a zstd archive of a
//! qcow2 image. The archive format is zstd only. Older gzip archives are
//! invalid and fail with invalid data. The manager treats that failure as a
//! corrupt store copy and replaces the volume with a fresh empty volume. This
//! module owns the common operations. A save compacts
//! eligible standalone snapshot-free qcow2 mappings before zstd, so
//! unreferenced and discarded clusters leave the stored archive. The save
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
//! with `completed` equal to `false`. The wrapper in [`crate::cache`] adds the
//! creation path.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use cakwe_progress::{Progress, ProgressEvent};
use cakwe_store::{Digest, Store};

use crate::builder::{DiskError, Result, parent_or_current, write_error};
use crate::qcow2;
use crate::store::{compress, decompress};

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
    /// empty volume. The archive tempdir sits in the parent directory of
    /// `path`. The tempdir shares the filesystem of the target copy.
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
        if !self.store.has_named(&self.key).await? {
            return Ok(None);
        }

        let temporary = tempfile::tempdir_in(parent_or_current(path)).map_err(|error| {
            write_error(
                error,
                parent_or_current(path),
                "creating the archive tempdir",
            )
        })?;
        let archive = temporary.path().join("disk.qcow2.zst");
        let file = tokio::fs::File::create(&archive)
            .await
            .map_err(|error| write_error(error, &archive, "creating the volume archive"))?;
        match self.store.get_named(&self.key, file).await {
            Ok(true) => {}
            Ok(false) => return Ok(None),
            Err(cakwe_store::StoreError::Stream { source, .. })
                if source.kind() == std::io::ErrorKind::StorageFull =>
            {
                return Err(write_error(
                    source,
                    &archive,
                    "downloading the volume archive",
                ));
            }
            Err(error) => return Err(error.into()),
        }

        decompress(&archive, path).map_err(|error| match error {
            DiskError::Io(source) => write_error(source, path, "decompressing the volume archive"),
            other => other,
        })?;
        Ok(Some(qcow2::size(path)?))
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
    /// unchanged. The physical size comparison is a heuristic. It does not
    /// predict the zstd size. The function returns the stored, compressed
    /// size in bytes and the digest of the qcow2 input that it compressed.
    /// If a failure occurs after the replacement, `path` stays a valid
    /// compacted qcow2 image.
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
    /// `label` to `progress`. The save started and finished events use the
    /// size of the actual qcow2 input that the function compressed after
    /// compaction or fallback. The function compacts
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
    /// during compression, or before the upload check. A flag set after
    /// the final check can still publish the object. A cancelled call
    /// publishes no stored object and leaves no temporary file. The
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

    /// Compact `path`, compress the qcow2 input, and store the archive.
    ///
    /// A smaller compacted file replaces `path` before zstd. The function
    /// checks `cancelled` before that replacement. Otherwise the function
    /// removes the compacted file and uses `path`. A skipped or unsupported
    /// compaction uses `path`. Report compact and save events only when
    /// `progress` holds a sink and a label. A skipped or unsupported
    /// preflight reports no compact events. Stop only when `cancelled` holds
    /// a flag.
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
                "creating the archive tempdir",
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

        let archive = temporary.path().join("disk.qcow2.zst");
        let source = path.to_owned();
        let target = archive.clone();
        let thread_cancelled = cancelled.clone();
        let reported = progress.map(|(progress, label)| (progress.clone(), label.to_owned()));
        // Compress on a blocking thread. A long compression must not
        // block a runtime worker thread.
        let compressed = tokio::task::spawn_blocking(move || {
            let mut report = |done_bytes: u64| {
                if let Some((progress, label)) = &reported {
                    progress.report(&ProgressEvent::VolumeSaveProgress {
                        label: label.clone(),
                        done_bytes,
                        total_bytes,
                    });
                }
            };
            compress(&source, &target, &mut report, thread_cancelled.as_deref())
        })
        .await;
        let compressed =
            compressed.map_err(|source| DiskError::Io(std::io::Error::other(source)))?;
        let (stored, digest) = compressed.map_err(|error| match error {
            DiskError::Io(source) => {
                write_error(source, &archive, "compressing the volume archive")
            }
            other => other,
        })?;

        check_cancelled(cancelled.as_deref())?;
        let file = tokio::fs::File::open(&archive).await?;
        // A store backend write failure keeps the store error. The
        // backend owns the object path. This layer cannot name the
        // filesystem that filled.
        self.store.put_named(&self.key, file).await?;

        if let Some((progress, label)) = progress {
            progress.report(&ProgressEvent::VolumeSaveFinished {
                label: label.to_owned(),
                done_bytes: total_bytes,
                total_bytes,
                stored_bytes: stored,
            });
        }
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
    use crate::builder::{DiskError, Result};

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
