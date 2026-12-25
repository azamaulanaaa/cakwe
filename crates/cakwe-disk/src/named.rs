//! One named gzip-compressed qcow2 object.
//!
//! Volumes use this storage: a named object holds a gzip archive of a
//! qcow2 image. This module owns the common operations. A save compacts
//! eligible standalone snapshot-free qcow2 mappings before gzip, so
//! unreferenced and discarded clusters leave the stored archive. Images
//! with backing files, snapshots, encryption, or other unsupported
//! metadata are compressed unchanged. The virtual disk size does not
//! change. The wrapper in [`crate::cache`] adds the creation path.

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
    /// The archive tempdir sits in the parent directory of `path`.
    /// The tempdir shares the filesystem of the target copy.
    ///
    /// Returns the virtual disk size, or `None` when the object is absent.
    ///
    /// # Errors
    ///
    /// Returns [`crate::DiskError::OutOfSpace`] when a write on the
    /// target filesystem finds no space.
    /// Returns [`crate::DiskError::Io`] when a file operation fails.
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
        let archive = temporary.path().join("disk.qcow2.gz");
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
    /// Images with a backing file, snapshots, encryption, or other
    /// unsupported metadata are compressed unchanged. The function
    /// compresses the compacted image when its physical size is smaller
    /// than `path`. Otherwise it compresses `path`. The physical size
    /// comparison is a heuristic. It does not predict the gzip size. The
    /// function returns the stored, compressed size in bytes and the digest
    /// of the qcow2 input that it compressed. The function leaves `path`
    /// unchanged.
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
    /// The function reports the started event after compaction and before
    /// gzip. It reports started, progress, and finished events with the
    /// plain volume name `label` to `progress`. The started and finished
    /// events use the size of the actual qcow2 input that the function
    /// compressed after compaction or fallback. The function compresses
    /// eligible standalone snapshot-free qcow2 mappings when the compacted
    /// file is physically smaller. Otherwise it compresses `path`
    /// unchanged. The physical comparison is a heuristic and does not
    /// predict the gzip size. The function returns the stored, compressed
    /// size in bytes and the digest of the qcow2 input that it compressed.
    /// The function leaves `path` unchanged.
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
    /// The function returns [`crate::DiskError::Cancelled`] when the
    /// caller sets `cancelled` during compaction or compression, or before
    /// the upload check. A flag set after the final check can still
    /// publish the object. A cancelled call publishes no stored object and
    /// leaves no temporary file. The function compresses eligible
    /// standalone snapshot-free qcow2 mappings when the compacted file is
    /// physically smaller. Otherwise it compresses `path` unchanged. The
    /// physical comparison is a heuristic and does not predict the gzip
    /// size. The function returns the stored, compressed size in bytes and
    /// the digest of the qcow2 input that it compressed. The function
    /// leaves `path` unchanged.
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

    /// Compact `path`, compress the smaller image, and store the archive.
    /// Report only when `progress` holds a sink and a label. Stop only
    /// when `cancelled` holds a flag.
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
        let compacted = tokio::task::spawn_blocking(move || {
            qcow2::compact_with_cancel(&source, &target, thread_cancelled.as_deref())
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

        let (compress_source, total_bytes) = match compacted {
            qcow2::CompactOutcome::Cancelled => return Err(DiskError::Cancelled),
            qcow2::CompactOutcome::Compacted(image) => {
                let compacted_bytes = std::fs::metadata(image.path())?.len();
                let original_bytes = std::fs::metadata(path)?.len();
                // A physical size comparison is a heuristic. It does not
                // predict the gzip size.
                if compacted_bytes < original_bytes {
                    (image.path().to_owned(), compacted_bytes)
                } else {
                    (path.to_owned(), original_bytes)
                }
            }
            qcow2::CompactOutcome::Unsupported => {
                let original_bytes = std::fs::metadata(path)?.len();
                (path.to_owned(), original_bytes)
            }
        };

        if let Some((progress, label)) = progress {
            progress.report(&ProgressEvent::VolumeSaveStarted {
                label: label.to_owned(),
                total_bytes,
            });
        }

        let archive = temporary.path().join("disk.qcow2.gz");
        let source = compress_source;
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

        if cancelled
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
        {
            return Err(DiskError::Cancelled);
        }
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
