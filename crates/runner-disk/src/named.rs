//! One named gzip-compressed qcow2 object.
//!
//! Volumes and data disks use the same storage: a named object holds a gzip
//! archive of a qcow2 image. This module owns the common operations. The
//! wrappers in [`crate::cache`] and [`crate::data`] add their creation path.

use std::path::Path;

use runner_store::Store;

use crate::error::Result;
use crate::qcow2;
use crate::store::{compress, decompress};

/// A named qcow2 archive in the object store.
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

    /// Return the store that holds the disk.
    pub(crate) fn store(&self) -> &Store {
        &self.store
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
    /// Returns the stored, compressed size in bytes.
    pub(crate) async fn save(&self, path: &Path) -> Result<u64> {
        let temporary = tempfile::tempdir()?;
        let archive = temporary.path().join("disk.qcow2.gz");
        let stored = compress(path, &archive)?;

        let file = tokio::fs::File::open(&archive).await?;
        self.store.put_named(&self.key, file).await?;
        Ok(stored)
    }

    /// Delete the disk from the store.
    pub(crate) async fn delete(&self) -> Result<()> {
        Ok(self.store.delete_named(&self.key).await?)
    }
}
