//! Build a bootable qcow2 rootfs from OCI layer data.
//!
//! The crate separates these concerns:
//!
//! - [`ext4`] writes a raw ext4 image.
//! - [`qcow2`] converts the raw image into a standalone qcow2 image.
//! - [`oci`] resolves OCI layers, verifies their digests, and injects them into
//!   an [`Ext4Disk`].
//! - [`job`] creates a writable qcow2 overlay over a qcow2 base.
//! - [`root`] assembles the guest root disks: one overlay, or one blank
//!   upper disk over read-only lower disks.
//! - [`DiskBuilder`] composes them and stores the artifact.
//!
//! The crate is pure Rust. It does not call `mke2fs`, `qemu-img`, or any other
//! host tool. The ext4 writer is [`cakwe_ext4::Writer`]. The unpack layer
//! in [`ext4`] applies OCI whiteouts. The qcow2 writer is [`imago`], the same library that libkrun uses
//! to read qcow2.
//!
//! # Terms
//!
//! - *ext4* is the Linux filesystem inside the disk image.
//! - *qcow2* is the copy-on-write disk image format that the guest boots.
//! - A *layer* is one compressed tar archive from an OCI image.
//! - A *disk artifact* is the gzip-compressed qcow2 image in the store.
//!
//! # Example
//!
//! ```no_run
//! use std::io::Cursor;
//!
//! use cakwe_disk::DiskBuilder;
//! use cakwe_store::{Digest, Store};
//!
//! # async fn example(store: Store, bytes: Vec<u8>, digest: Digest)
//! # -> Result<(), cakwe_disk::Error> {
//! let disk = DiskBuilder::new(store)
//!     .layer(Cursor::new(bytes), digest)
//!     .build()
//!     .await?;
//! println!("{}", disk.digest());
//! # Ok(())
//! # }
//! ```
//!
//! The stages are also available separately:
//!
//! ```no_run
//! use cakwe_disk::{Ext4Disk, OciLayers};
//! use cakwe_store::{Digest, Store};
//!
//! # async fn example(store: Store, digest: Digest) -> Result<(), cakwe_disk::Error> {
//! let prepared = OciLayers::new(store).stored_layer(digest).prepare().await?;
//!
//! let mut disk = Ext4Disk::create(
//!     std::path::Path::new("/tmp/image.ext4"),
//!     prepared.plan().planned_size(),
//!     prepared.plan().seed(),
//! )?;
//! prepared.inject(&mut disk)?;
//! let image = disk.finish()?;
//! # let _ = image;
//! # Ok(())
//! # }
//! ```
//!
//! # Cache disks
//!
//! A cache disk is a named, standalone qcow2 image with an ext4 filesystem.
//! The cakwe attaches it to the guest as a block device, and the guest mounts
//! it at the directory that it should cache, so only that subtree is stored on
//! the disk. The image is never mounted on the host. Use one disk per cache
//! class (`target`, `cargo`, package stores) to keep independent sizes and
//! lifetimes.
//!
//! ```no_run
//! use std::path::Path;
//!
//! use cakwe_disk::DiskCache;
//! use cakwe_store::Store;
//!
//! # async fn example(store: Store, path: &Path) -> Result<(), cakwe_disk::Error> {
//! let cache = DiskCache::new(store, "target:my-project").size(20 * 1024 * 1024 * 1024);
//! let disk = cache.materialize(path).await?;
//! // Attach disk.path() to the guest, mount it inside the guest at
//! // /work/target, run the job, then unmount it.
//! cache.save(path).await?;
//! # let _ = disk;
//! # Ok(())
//! # }
//! ```
//!
//! # Boot contract
//!
//! The guest boots the upper disk from [`RootDisks`] as `vda`. The guest
//! mounts the upper disk read-write. The guest mounts each lower disk
//! read-only. The guest merges the upper disk over the lower disks with
//! overlayfs. The merged filesystem is `/`.
//!
//! ```text
//! BlockDevice::new("vda", upper_path, DiskFormat::Qcow2)    // read-write
//! BlockDevice::new("vdb", rootfs_path, DiskFormat::Qcow2)   // read-only
//! // guest init: mount overlayfs at the new root, with the upper disk
//! // as the upper filesystem and the lower disks in reverse order.
//! ```
//!
//! # Size
//!
//! Every disk size must be a multiple of one ext4 block group, which is
//! 128 MiB with 4096-byte blocks. [`plan_size`] applies that rule.
//!
//! The rootfs base disk size depends only on the image layers. Build the
//! base disk once at the planned size. Cache the base disk per image.
//!
//! The upper disk size depends only on the job. Create the upper disk
//! fresh for each job with [`create_blank_upper`]:
//!
//! - the value must be a multiple of 128 MiB
//! - the guest cannot write more than the value to the upper disk
//! - reads from the lower disks do not consume the upper disk
//! - the first write to a lower file copies the file to the upper disk
//! - the stored rootfs stays small, because unwritten blocks compress
//!
//! The limit is per job. Concurrent jobs can each use up to the limit, so plan
//! the host for `concurrency × limit`, and keep the workspace and build caches
//! on separate, independently bounded storage.

pub mod builder;
pub mod cache;
pub mod error;
pub mod export;
pub mod ext4;
pub mod job;
mod named;
pub mod oci;
pub mod qcow2;
pub mod root;
pub mod size;
pub mod snapshot;
pub mod store;
mod tar;

/// The ext4 image crate used for disk images.
///
/// Its error and image types appear in [`Error`], so callers can name
/// the matching versions through this re-export.
pub use cakwe_ext4;

pub use builder::DiskBuilder;
pub use cache::{CACHE_PREFIX, CachedDisk, DiskCache};
pub use cakwe_progress::{Progress, ProgressEvent};
pub use error::{Error, Result};
pub use export::{Exported, export_to_dir, extract_tar_to_dir, write_tar};
pub use ext4::{Ext4Disk, Ext4Image};
pub use job::{JobDisk, JobDiskBuilder, create_job};
pub use oci::{LayerFile, LayerPlan, OciLayers, PreparedLayers, file_layer, files_layer};
pub use qcow2::{QcowImage, convert, convert_with_progress};
pub use root::{
    FromLowers, FromUpper, MAX_LOWERS, RootBuilder, RootDisks, UpperDisk, create_blank_upper,
};
pub use size::{BLOCK_SIZE, GROUP_ALIGN, MIN_IMAGE_SIZE, PLAN_SLACK_MIN, plan_size};
pub use snapshot::{build_snapshot_qcow2, spool_dir, spool_dir_with_progress};
pub use store::StoredDisk;
