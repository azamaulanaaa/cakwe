//! Named cache disks.
//!
//! A cache disk is a standalone qcow2 image with an ext4 filesystem. The runner
//! attaches it to the guest as a block device, and the guest mounts it at the
//! directory that it should cache, so only that subtree is stored on the cache.
//! This module never mounts the image on the host. The named store keeps one
//! image per name.

use std::path::{Path, PathBuf};

use runner_store::Store;

use crate::error::Result;
use crate::ext4::Ext4Disk;
use crate::qcow2::{convert, size};
use crate::size::MIN_IMAGE_SIZE;
use crate::store::{compress, decompress};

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
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return the virtual disk size in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Return `true` when the disk came from the store.
    ///
    /// The value is `false` when the builder created a new disk.
    pub fn loaded(&self) -> bool {
        self.loaded
    }
}

/// A named cache disk.
///
/// The cache keeps one standalone qcow2 image under `volumes.<name>`. The
/// image holds an ext4 filesystem. The runner attaches it to the guest as a block device, and
/// the guest mounts it at the directory that it should cache, so the cache
/// covers exactly that directory tree. The image is never mounted on the host.
///
/// The cache has one writer. Serialize jobs that share a name, or give each
/// slot its own name.
///
/// ```no_run
/// use std::path::Path;
///
/// use runner_disk::DiskCache;
/// use runner_store::Store;
///
/// # async fn example(store: Store, path: &Path) -> Result<(), runner_disk::Error> {
/// let cache = DiskCache::new(store, "target:my-project")
///     .size(20 * 1024 * 1024 * 1024);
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
pub struct DiskCache {
    store: Store,
    name: String,
    size: Option<u64>,
}

impl DiskCache {
    /// Create a cache for `name`.
    ///
    /// The name accepts letters, digits, `-`, `_`, `.`, and `:`.
    pub fn new(store: Store, name: impl Into<String>) -> Self {
        Self {
            store,
            name: name.into(),
            size: None,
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

    /// Return the named-object key that stores this cache.
    pub fn key(&self) -> String {
        format!("{CACHE_PREFIX}{}", self.name)
    }

    /// Return `true` when the store has the cache image.
    pub async fn exists(&self) -> Result<bool> {
        Ok(self.store.has_named(&self.key()).await?)
    }

    /// Return the stored size in bytes, or `None` when the image is absent.
    pub async fn stored_size(&self) -> Result<Option<u64>> {
        Ok(self.store.size_named(&self.key()).await?)
    }

    /// Materialize the cache as a local qcow2 at `path`.
    ///
    /// When the named image is present, the function restores it. When it is
    /// absent, the function builds an empty ext4 image, makes it qcow2, and
    /// stores it under the name.
    pub async fn materialize(&self, path: &Path) -> Result<CachedDisk> {
        if let Some(size) = self.load_into(path).await? {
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

        let image = convert(&raw, path)?;
        let _ = std::fs::remove_file(&raw);
        self.save(image.path()).await?;

        Ok(CachedDisk {
            path: path.to_owned(),
            size: image.size(),
            loaded: false,
        })
    }

    /// Compress the qcow2 image at `path` and store it under the name.
    ///
    /// The function replaces the previous image. It returns the stored size in
    /// bytes. Call it after the guest has unmounted the disk and the VM no
    /// longer uses it, so the image is consistent.
    pub async fn save(&self, path: &Path) -> Result<u64> {
        let temporary = tempfile::tempdir()?;
        let archive = temporary.path().join("cache.qcow2.gz");
        let stored_size = compress(path, &archive)?;

        let file = tokio::fs::File::open(&archive).await?;
        self.store.put_named(&self.key(), file).await?;

        Ok(stored_size)
    }

    /// Delete the cache image from the store.
    ///
    /// The function does nothing when the image is absent.
    pub async fn delete(&self) -> Result<()> {
        Ok(self.store.delete_named(&self.key()).await?)
    }

    /// Load the image into `path` and return its virtual size.
    async fn load_into(&self, path: &Path) -> Result<Option<u64>> {
        if !self.store.has_named(&self.key()).await? {
            return Ok(None);
        }

        let temporary = tempfile::tempdir()?;
        let archive = temporary.path().join("cache.qcow2.gz");
        let file = tokio::fs::File::create(&archive).await?;
        if !self.store.get_named(&self.key(), file).await? {
            return Ok(None);
        }

        decompress(&archive, path)?;
        Ok(Some(size(path)?))
    }
}
