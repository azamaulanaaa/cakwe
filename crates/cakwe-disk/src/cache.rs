//! Named cache disks.
//!
//! A cache disk is a standalone qcow2 image with an ext4 filesystem. The cakwe
//! attaches it to the guest as a block device, and the guest mounts it at the
//! directory that it should cache, so only that subtree is stored on the cache.
//! This module never mounts the image on the host. The named store keeps one
//! image per name.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use cakwe_progress::Progress;
use cakwe_store::{Digest, Store};

use crate::builder::Result;
use crate::ext4::Ext4Disk;
use crate::named::NamedArchive;
use crate::qcow2::convert_with_progress;
use crate::size::MIN_IMAGE_SIZE;

/// The named-object prefix for cache disks.
///
/// Volumes share the named-object space with image records, so the prefix keeps
/// the two sets apart and lets the manager list volumes.
pub const CACHE_PREFIX: &str = "volumes.";

/// A cache disk that was loaded or created.
#[derive(Debug)]
pub struct CachedDisk {
    path: PathBuf,
    size: u64,
    loaded: bool,
}

impl CachedDisk {
    /// Return the qcow2 path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return the virtual disk size in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Return `true` when the disk came from the store.
    ///
    /// The value is `false` when the builder created a new disk.
    #[must_use]
    pub fn loaded(&self) -> bool {
        self.loaded
    }
}

/// A named cache disk.
///
/// The cache keeps one standalone qcow2 image under `volumes.<name>`. The
/// image holds an ext4 filesystem. The cakwe attaches it to the guest as a block device, and
/// the guest mounts it at the directory that it should cache, so the cache
/// covers exactly that directory tree. The image is never mounted on the host.
///
/// The cache has one writer. Serialize jobs that share a name, or give each
/// slot its own name.
///
/// ```no_run
/// use std::path::Path;
///
/// use cakwe_disk::DiskCache;
/// use cakwe_store::Store;
///
/// # async fn example(store: Store, path: &Path) -> Result<(), cakwe_disk::DiskError> {
/// let mut cache = DiskCache::new(store, "target:my-project");
/// cache = cache.size(20 * 1024 * 1024 * 1024);
///
/// let disk = cache.materialize(path).await?;
/// println!("{} {} bytes", disk.path().display(), disk.size());
///
/// // Attach disk.path() to the guest as a block device, mount it inside the
/// // guest at /work/target, run the job, then unmount it.
///
/// cache.save(path).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct DiskCache {
    disk: NamedArchive,
    name: String,
    size: Option<u64>,
    progress: Option<Progress>,
}

impl DiskCache {
    /// Create a cache for `name`.
    ///
    /// The name accepts letters, digits, `-`, `_`, `.`, and `:`.
    pub fn new(store: Store, name: impl Into<String>) -> Self {
        let name = name.into();
        Self {
            disk: NamedArchive::new(store, format!("{CACHE_PREFIX}{name}")),
            name,
            size: None,
            progress: None,
        }
    }

    /// Set the virtual size for a new disk.
    ///
    /// The value must be a multiple of 128 MiB. The value is used only when the
    /// cache has no image yet. The default is [`MIN_IMAGE_SIZE`].
    pub fn size(mut self, bytes: u64) -> Self {
        self.size = Some(bytes);
        self
    }

    /// Set the progress sink for disk builds and saves.
    ///
    /// The sink reports the disk conversion when the cache builds a new
    /// image. The sink reports volume save progress in [`Self::save`]. A
    /// restore from the store reports nothing. The default sink reports
    /// nothing. The last call wins.
    pub fn progress(mut self, progress: Progress) -> Self {
        self.progress = Some(progress);
        self
    }

    /// Return the named-object key that stores this cache.
    #[must_use]
    pub fn key(&self) -> &str {
        self.disk.key()
    }

    /// Return `true` when the store has the cache image.
    /// # Errors
    ///
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    pub async fn exists(&self) -> Result<bool> {
        self.disk.exists().await
    }

    /// Return the stored size in bytes, or `None` when the image is absent.
    /// # Errors
    ///
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    pub async fn stored_size(&self) -> Result<Option<u64>> {
        self.disk.stored_size().await
    }

    /// Materialize the cache as a local qcow2 at `path`.
    ///
    /// When the named image is present, the function restores it. When it is
    /// absent, the function builds an empty ext4 image, makes it qcow2, and
    /// stores it under the name.
    /// # Errors
    ///
    /// Returns [`crate::SizeError::InvalidSize`] when the size is not a multiple of one block group.
    /// Returns [`crate::Ext4Error::Format`] when the ext4 formatter fails.
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    /// Returns [`crate::DiskError::Io`] when a file operation fails.
    pub async fn materialize(&self, path: &Path) -> Result<CachedDisk> {
        if let Some(size) = self.disk.load(path).await? {
            return Ok(CachedDisk {
                path: path.to_owned(),
                size,
                loaded: true,
            });
        }

        let size = self.size.unwrap_or(MIN_IMAGE_SIZE);
        let raw = path.with_extension("ext4");
        let disk = Ext4Disk::create(&raw, size, self.name.as_bytes())?;
        disk.finish()?;

        let progress = self.progress.clone().unwrap_or_else(Progress::noop);
        let image = convert_with_progress(&raw, path, &progress)?;
        std::fs::remove_file(&raw)?;
        self.disk.save(image.path()).await?;

        Ok(CachedDisk {
            path: path.to_owned(),
            size: image.size(),
            loaded: false,
        })
    }

    /// Compress the qcow2 image at `path` and store it under the name.
    ///
    /// The function replaces the previous image. It returns the stored
    /// size in bytes and the digest of the raw image at `path`. Call it
    /// after the guest has unmounted the disk and the VM no longer uses
    /// it, so the image is consistent.
    /// # Errors
    ///
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    /// Returns [`crate::DiskError::Io`] when a file operation fails.
    pub async fn save(&self, path: &Path) -> Result<(u64, Digest)> {
        let progress = self.progress.clone().unwrap_or_else(Progress::noop);
        self.disk
            .save_with_progress(path, &progress, &self.name)
            .await
    }

    /// Compress the qcow2 image at `path` and store it under the name.
    ///
    /// The function stops the compression with
    /// [`crate::DiskError::Cancelled`] when the caller sets
    /// `cancelled`. A stop before the upload publishes nothing. It
    /// returns the stored size in bytes and the digest of the raw
    /// image at `path`.
    /// Call it after the guest has unmounted the disk and the VM no
    /// longer uses it, so the image is consistent.
    /// # Errors
    ///
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    /// Returns [`crate::DiskError::Io`] when a file operation fails.
    /// Returns [`crate::DiskError::Cancelled`] when the caller sets the
    /// cancel flag.
    pub async fn save_cancellable(
        &self,
        path: &Path,
        cancelled: Arc<AtomicBool>,
    ) -> Result<(u64, Digest)> {
        let progress = self.progress.clone().unwrap_or_else(Progress::noop);
        self.disk
            .save_cancellable(path, &progress, &self.name, cancelled)
            .await
    }

    /// Delete the cache image from the store.
    ///
    /// The function does nothing when the image is absent.
    /// # Errors
    ///
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    pub async fn delete(&self) -> Result<()> {
        self.disk.delete().await
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    assert_send_sync::<DiskCache>();
    assert_send_sync::<CachedDisk>();
};
#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use cakwe_progress::{Progress, ProgressEvent};
    use cakwe_store::Store;
    use object_store::memory::InMemory;

    use super::DiskCache;
    use crate::builder::{DiskError, Result};

    #[expect(
        clippy::expect_used,
        reason = "a poisoned cache progress lock must fail the test loudly"
    )]
    #[tokio::test(flavor = "multi_thread")]
    async fn materialize_with_progress_reports_convert_progress() -> Result<()> {
        let seen = Arc::new(Mutex::new(Vec::<ProgressEvent>::new()));
        let recorded = seen.clone();
        let progress = Progress::from_closure(move |event| {
            recorded
                .lock()
                .expect("cache progress lock poisoned")
                .push(event.clone());
        });
        let store = Store::new(InMemory::new());
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("cache.qcow2");

        let mut cache = DiskCache::new(store, "fixture");
        cache = cache.progress(progress);
        let disk = cache.materialize(&path).await?;
        assert!(!disk.loaded(), "the first call must create the disk");

        let events = match seen.lock() {
            Ok(events) => events.clone(),
            Err(_) => {
                return Err(DiskError::Io(std::io::Error::other(
                    "the test lock must stay valid",
                )));
            }
        };
        let convert_count = events
            .iter()
            .filter(|event| matches!(event, ProgressEvent::DiskConvertProgress { .. }))
            .count();
        assert!(convert_count > 0, "the build must report convert progress");
        let reached_total = events.iter().any(|event| {
            matches!(
                event,
                ProgressEvent::DiskConvertProgress {
                    done_bytes,
                    total_bytes,
                } if *done_bytes == *total_bytes && *total_bytes > 0
            )
        });
        assert!(reached_total, "the build must reach the total size");
        Ok(())
    }
}
