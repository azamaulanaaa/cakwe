//! One named gzip-compressed qcow2 object.
//!
//! Volumes use this storage: a named object holds a gzip archive of a
//! qcow2 image. This module owns the common operations. The wrapper in
//! [`crate::cache`] adds the creation path.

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

    /// Compress `path` and store it under the key.
    ///
    /// The function returns the stored, compressed size in bytes and
    /// the digest of the raw input.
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

    /// Compress `path`, store it under the key, and report the save.
    ///
    /// The function reports started, progress, and finished events with
    /// the plain volume name `label` to `progress`. The function returns
    /// the stored, compressed size in bytes and the digest of the raw
    /// input.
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

    /// Compress `path`, store it under the key, and report the save.
    ///
    /// The function stops the compression with
    /// [`crate::DiskError::Cancelled`] when the caller sets
    /// `cancelled`. The function returns the stored, compressed size in
    /// bytes and the digest of the raw input.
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

    /// Compress `path` and store it under the key. Report only when
    /// `progress` holds a sink and a label. Stop only when `cancelled`
    /// holds a flag.
    async fn save_inner(
        &self,
        path: &Path,
        progress: Option<(&Progress, &str)>,
        cancelled: Option<Arc<AtomicBool>>,
    ) -> Result<(u64, Digest)> {
        let total_bytes = std::fs::metadata(path)?.len();
        if let Some((progress, label)) = progress {
            progress.report(&ProgressEvent::VolumeSaveStarted {
                label: label.to_owned(),
                total_bytes,
            });
        }

        let temporary = tempfile::tempdir_in(parent_or_current(path)).map_err(|error| {
            write_error(
                error,
                parent_or_current(path),
                "creating the archive tempdir",
            )
        })?;
        let archive = temporary.path().join("disk.qcow2.gz");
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
