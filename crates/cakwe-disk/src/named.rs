//! One named gzip-compressed qcow2 object.
//!
//! Volumes use this storage: a named object holds a gzip archive of a
//! qcow2 image. This module owns the common operations. The wrapper in
//! [`crate::cache`] adds the creation path.

use std::path::Path;

use cakwe_progress::{Progress, ProgressEvent};
use cakwe_store::Store;

use crate::builder::Result;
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
    /// Returns the virtual disk size, or `None` when the object is absent.
    pub(crate) async fn load(&self, path: &Path) -> Result<Option<u64>> {
        if !self.store.has_named(&self.key).await? {
            return Ok(None);
        }

        let temporary = tempfile::tempdir()?;
        let archive = temporary.path().join("disk.qcow2.gz");
        let file = tokio::fs::File::create(&archive).await?;
        if !self.store.get_named(&self.key, file).await? {
            return Ok(None);
        }

        decompress(&archive, path)?;
        Ok(Some(qcow2::size(path)?))
    }

    /// Compress `path` and store it under the key.
    ///
    /// The function returns the stored, compressed size in bytes.
    ///
    /// # Errors
    ///
    /// Returns [`crate::DiskError::Io`] when a file operation fails.
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    pub(crate) async fn save(&self, path: &Path) -> Result<u64> {
        self.save_inner(path, None).await
    }

    /// Compress `path`, store it under the key, and report the save.
    ///
    /// The function reports started, progress, and finished events with
    /// the plain volume name `label` to `progress`. The function returns
    /// the stored, compressed size in bytes.
    ///
    /// # Errors
    ///
    /// Returns [`crate::DiskError::Io`] when a file operation fails.
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    pub(crate) async fn save_with_progress(
        &self,
        path: &Path,
        progress: &Progress,
        label: &str,
    ) -> Result<u64> {
        self.save_inner(path, Some((progress, label))).await
    }

    /// Compress `path` and store it under the key. Report only when
    /// `progress` holds a sink and a label.
    async fn save_inner(&self, path: &Path, progress: Option<(&Progress, &str)>) -> Result<u64> {
        let total_bytes = std::fs::metadata(path)?.len();
        if let Some((progress, label)) = progress {
            progress.report(&ProgressEvent::VolumeSaveStarted {
                label: label.to_owned(),
                total_bytes,
            });
        }

        let temporary = tempfile::tempdir()?;
        let archive = temporary.path().join("disk.qcow2.gz");
        let mut report = |done_bytes: u64| {
            if let Some((progress, label)) = progress {
                progress.report(&ProgressEvent::VolumeSaveProgress {
                    label: label.to_owned(),
                    done_bytes,
                    total_bytes,
                });
            }
        };
        let stored = compress(path, &archive, &mut report)?;

        let file = tokio::fs::File::open(&archive).await?;
        self.store.put_named(&self.key, file).await?;

        if let Some((progress, label)) = progress {
            progress.report(&ProgressEvent::VolumeSaveFinished {
                label: label.to_owned(),
                done_bytes: total_bytes,
                total_bytes,
                stored_bytes: stored,
            });
        }
        Ok(stored)
    }

    /// Delete the disk from the store.
    pub(crate) async fn delete(&self) -> Result<()> {
        Ok(self.store.delete_named(&self.key).await?)
    }
}
