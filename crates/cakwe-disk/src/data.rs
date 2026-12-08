//! Named data disks.
//!
//! A data disk is a standalone qcow2 image with an ext4 filesystem. The builder
//! creates it once from a tar stream. The cakwe attaches it to the guest as a
//! block device and mounts it for one session. The mount is read-only by
//! default, and the manager never saves a data disk. The named store keeps one
//! image per name.

use std::fs::File;
use std::path::Path;

use cakwe_progress::Progress;
use cakwe_store::{Digest, Store};
use tokio::io::AsyncRead;

use crate::builder::build_image;
use crate::error::{Error, Result};
use crate::named::NamedArchive;
use crate::oci::OciLayers;

/// The named-object prefix for data disks.
///
/// Data disks share the named-object space with image records and volumes, so
/// the prefix keeps the sets apart and lets the manager list data disks.
pub const DATA_PREFIX: &str = "data.";

/// A named data disk in the store.
///
/// The disk holds an ext4 filesystem that the manager builds from a tar stream.
/// The manager mounts it for one session and never saves changes, so the stored
/// image stays the same.
pub struct DiskData {
    disk: NamedArchive,
    name: String,
}

impl DiskData {
    /// Create a handle for `name`.
    pub fn new(store: Store, name: impl Into<String>) -> Self {
        let name = name.into();
        Self {
            disk: NamedArchive::new(store, format!("{DATA_PREFIX}{name}")),
            name,
        }
    }

    /// Return the named-object key that stores this data disk.
    pub fn key(&self) -> String {
        self.disk.key().to_owned()
    }

    /// Return `true` when the store has the data disk.
    /// # Errors
    ///
    /// Returns [`crate::Error::Store`] when a store operation fails.
    pub async fn exists(&self) -> Result<bool> {
        self.disk.exists().await
    }

    /// Return the stored size in bytes, or `None` when the disk is absent.
    /// # Errors
    ///
    /// Returns [`crate::Error::Store`] when a store operation fails.
    pub async fn stored_size(&self) -> Result<Option<u64>> {
        self.disk.stored_size().await
    }

    /// Build a data disk from a tar stream and store it under the name.
    ///
    /// The tar may be compressed with gzip or zstd. The function replaces the
    /// previous image. It returns the stored, compressed size in bytes.
    ///
    /// The function blocks the async thread while it writes files. Use a
    /// multi-thread runtime, or call the function from a blocking task.
    /// # Errors
    ///
    /// Returns [`crate::Error::Io`] when a file operation fails.
    /// Returns [`crate::Error::Store`] when a store operation fails.
    /// Returns [`crate::Error::LayerDigest`] when layer bytes do not match a digest.
    /// Returns [`crate::Error::Format`] when the ext4 formatter fails.
    /// Returns [`crate::Error::Zstd`] when a zstd layer is not valid.
    pub async fn create(&self, tar: impl AsyncRead + Send + Unpin) -> Result<u64> {
        self.create_with_progress(tar, &Progress::noop()).await
    }

    /// Build a data disk from a tar stream and store it under the name. Report progress.
    ///
    /// The tar may be compressed with gzip or zstd. The function replaces the
    /// previous image. It returns the stored, compressed size in bytes.
    ///
    /// The function blocks the async thread while it writes files. Use a
    /// multi-thread runtime, or call the function from a blocking task.
    /// # Errors
    ///
    /// Returns [`crate::Error::Io`] when a file operation fails.
    /// Returns [`crate::Error::Store`] when a store operation fails.
    /// Returns [`crate::Error::LayerDigest`] when layer bytes do not match a digest.
    /// Returns [`crate::Error::Format`] when the ext4 formatter fails.
    /// Returns [`crate::Error::Zstd`] when a zstd layer is not valid.
    pub async fn create_with_progress(
        &self,
        mut tar: impl AsyncRead + Send + Unpin,
        progress: &Progress,
    ) -> Result<u64> {
        let directory = tempfile::tempdir()?;
        let input = directory.path().join("data.tar");
        let mut output = tokio::fs::File::create(&input).await?;
        tokio::io::copy(&mut tar, &mut output).await?;
        output.sync_all().await?;
        drop(output);

        let digest = Digest::from_reader(File::open(&input)?)?;
        let layers = OciLayers::new(self.disk.store().clone()).layer(File::open(&input)?, digest);
        let image = build_image(layers, directory.path(), None, progress).await?;

        self.disk.save(image.path()).await
    }

    /// Write the data disk to `path` and return its virtual size.
    ///
    /// Fails with [`Error::DataDiskNotFound`] when the name is not stored.
    /// # Errors
    ///
    /// Returns [`crate::Error::DataDiskNotFound`] when the name is not stored.
    /// Returns [`crate::Error::Store`] when a store operation fails.
    /// Returns [`crate::Error::Io`] when a file operation fails.
    pub async fn materialize(&self, path: &Path) -> Result<u64> {
        self.disk
            .load(path)
            .await?
            .ok_or_else(|| Error::DataDiskNotFound(self.name.clone()))
    }

    /// Delete the data disk from the store.
    ///
    /// The function does nothing when the image is absent.
    /// # Errors
    ///
    /// Returns [`crate::Error::Store`] when a store operation fails.
    pub async fn delete(&self) -> Result<()> {
        self.disk.delete().await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use cakwe_store::Store;
    use object_store::memory::InMemory;

    use super::DiskData;
    use crate::error::{Error, Result};

    fn store() -> Store {
        Store::new(Arc::new(InMemory::new()))
    }

    fn tar_with_one_file() -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut bytes);
            let mut header = tar::Header::new_gnu();
            header.set_size(5);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, "hello.txt", b"hello".as_slice())?;
            builder.finish()?;
        }
        Ok(bytes)
    }

    #[tokio::test]
    async fn creates_materializes_and_deletes() -> Result<()> {
        let data = DiskData::new(store(), "fixture");
        assert!(!data.exists().await?);
        assert_eq!(data.stored_size().await?, None);

        let tar = tar_with_one_file()?;
        let stored = data.create(tar.as_slice()).await?;
        assert!(stored > 0);
        assert!(data.exists().await?);
        assert_eq!(data.stored_size().await?, Some(stored));

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("data.qcow2");
        let size = data.materialize(&path).await?;
        assert!(size > 0);
        assert_eq!(crate::qcow2::size(&path)?, size);

        data.delete().await?;
        assert!(!data.exists().await?);
        assert!(matches!(
            data.materialize(&path).await,
            Err(Error::DataDiskNotFound(_))
        ));
        Ok(())
    }
}
