//! Build a bootable qcow2 rootfs from OCI layer data.
//!
//! The crate separates these concerns:
//!
//! - `ext4` writes a raw ext4 image.
//! - `qcow2` converts the raw image into a standalone qcow2 image.
//! - `oci` resolves OCI layers, verifies their digests, and injects them into
//!   an [`Ext4Disk`].
//! - `job` creates a writable qcow2 overlay over a qcow2 base.
//! - `root` assembles the guest root disks: one overlay, or one blank
//!   upper disk over read-only lower disks.
//! - [`DiskBuilder`] composes them and stores the artifact.
//!
//! The crate is pure Rust. It does not call `mke2fs`, `qemu-img`, or any other
//! host tool. The ext4 writer is [`cakwe_ext4::Writer`]. The unpack layer
//! in `ext4` applies OCI whiteouts. The qcow2 writer is [`imago`], the same library that libkrun uses
//! to read qcow2.
//!
//! # Terms
//!
//! - *ext4* is the Linux filesystem inside the disk image.
//! - *qcow2* is the copy-on-write disk image format that the guest boots.
//! - A *layer* is one compressed tar archive from an OCI image.
//! - A *disk artifact* is the zstd-compressed qcow2 image in the store.
//!   Older gzip artifacts are invalid. [`StoredDisk::write`] returns invalid
//!   data for them.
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
//! # -> Result<(), cakwe_disk::DiskError> {
//! let mut builder = DiskBuilder::new();
//! builder = builder.layer(Cursor::new(bytes), digest);
//! let disk = builder.build(store).await?;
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
//! # async fn example(store: Store, digest: Digest) -> Result<(), cakwe_disk::DiskError> {
//! let mut layers = OciLayers::new(store);
//! layers = layers.stored_layer(digest);
//! let prepared = layers.prepare().await?;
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
//! the disk. The image is never mounted on the host. A save compacts
//! eligible standalone snapshot-free qcow2 mappings before zstd, so
//! unreferenced and discarded clusters leave the stored archive. The save
//! skips compaction when the image has no zero mapping range to reclaim, so
//! a dense image needs only one metadata walk. When the compacted file is
//! smaller, the save replaces the local image before zstd to lower
//! temporary disk use. The save streams the compressed archive directly to
//! the store. A restore streams the archive through the decoder into a
//! temporary file next to the target. The stored archive format is zstd
//! only. Older gzip
//! cache archives are invalid. [`DiskCache::materialize`] returns invalid
//! data for them and leaves the target and store unchanged. The manager
//! replaces a corrupt stored volume copy with a fresh empty volume.
//! Images with a backing file, snapshots, encryption, or other unsupported
//! metadata are compressed unchanged. The virtual disk size does not
//! change. A save with progress reports volume compact progress during
//! eligible compaction before volume save progress during zstd. A skipped
//! or unsupported preflight reports no compact events. A compaction that
//! stops early reports compact finished with `completed` equal to `false`.
//! Use one disk per
//! cache class (`target`, `cargo`, package stores) to keep independent
//! sizes and lifetimes.
//!
//! ```no_run
//! use std::path::Path;
//!
//! use cakwe_disk::DiskCache;
//! use cakwe_store::Store;
//!
//! # async fn example(store: Store, path: &Path) -> Result<(), cakwe_disk::DiskError> {
//! let mut cache = DiskCache::new(store, "target:my-project");
//! cache = cache.size(20 * 1024 * 1024 * 1024);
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
//! # Errors
//!
//! Each module returns its own error type. [`DiskError`] composes the
//! module errors. Each error type returns one stable `code` string.
//! The composing error delegates the code of each wrapped variant to
//! the inner error.
//!
//! Most error messages in this crate follow the two-sentence style
//! that states the problem and then the fix. The ext4 wrapper
//! messages follow the concise lowercase style with no trailing
//! period, matching the wrapped `cakwe-ext4` messages. That split
//! is deliberate: the pre-existing messages are pinned by tests in
//! the owning modules, and the wrapper messages must not double the
//! periods of the messages they wrap.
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

pub(crate) mod builder;
pub(crate) mod cache;
pub(crate) mod export;
pub(crate) mod ext4;
pub(crate) mod job;
mod named;
pub(crate) mod oci;
pub(crate) mod qcow2;
pub(crate) mod root;
pub(crate) mod size;
pub(crate) mod snapshot;
pub(crate) mod store;
mod tar;

/// The ext4 image crate used for disk images.
///
/// Its error and image types appear in [`DiskError`], so callers can name
/// the matching versions through this re-export.
pub use cakwe_ext4;

pub use builder::{DiskBuilder, DiskError, Result};
pub use cache::{CACHE_PREFIX, CachedDisk, DiskCache};
pub use cakwe_progress::{Progress, ProgressEvent};
pub use export::{ExportError, Exported, export_to_dir, extract_tar_to_dir, write_tar};
pub use ext4::{Ext4Disk, Ext4Error, Ext4Image};
pub use job::{JobDisk, create_job};
pub use oci::{LayerFile, LayerPlan, OciError, OciLayers, PreparedLayers, file_layer, files_layer};
pub use qcow2::check_volume_image;
pub use qcow2::size as qcow2_size;
pub use qcow2::{Qcow2Error, QcowImage, convert, convert_with_progress};
pub use root::{MAX_LOWERS, RootBuilder, RootDisks, RootError, UpperDisk, create_blank_upper};
pub use size::{BLOCK_SIZE, GROUP_ALIGN, MIN_IMAGE_SIZE, PLAN_SLACK_MIN, SizeError, plan_size};
pub use snapshot::{SnapshotError, build_snapshot_qcow2, spool_dir, spool_dir_with_progress};
pub use store::StoredDisk;

/// Compress `bytes` as a gzip stream for legacy archive tests.
///
/// # Errors
///
/// Returns an I/O error when the gzip encoder fails.
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub fn gzip_archive_for_test(bytes: &[u8]) -> std::io::Result<Vec<u8>> {
    use std::io::Write as _;

    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes)?;
    encoder.finish()
}
