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

use crate::store::{Digest, Store};
use cakwe_progress::{Progress, ProgressEvent, ProgressThrottle};

use crate::disk::builder::Result;
use crate::disk::ext4::Ext4Disk;
use crate::disk::named::NamedArchive;
use crate::disk::qcow2::convert_with_progress;
use crate::disk::size::MIN_IMAGE_SIZE;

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
/// slot its own name. A save streams the compressed zstd archive directly
/// to the store. A load streams the stored archive through the decoder
/// into a temporary file next to the target.
///
/// ```no_run
/// use std::path::Path;
///
/// use cakwe_core::{DiskCache, Store};
///
/// # async fn example(store: Store, path: &Path) -> Result<(), cakwe_core::DiskError> {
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
    /// image. The sink reports volume compact progress during eligible
    /// compaction and volume save progress during zstd in [`Self::save`]
    /// and [`Self::save_cancellable`]. The save skips compaction without
    /// compact events when the image has no zero mapping range to reclaim. A
    /// skipped or unsupported preflight reports no compact events. A
    /// compaction that is cancelled, fails, or becomes unsupported after it
    /// starts reports compact finished with `completed` equal to `false`. A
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

    /// Return the configured virtual size for a new disk.
    #[must_use]
    pub(crate) fn configured_size(&self) -> u64 {
        self.size.unwrap_or(MIN_IMAGE_SIZE)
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
    /// When the named image is present, the function streams the archive from
    /// the store through the decoder into a temporary file next to `path` and
    /// renames it on success. The stored archive format is zstd. An older
    /// gzip archive fails with invalid data and leaves `path` and the store
    /// object unchanged. The manager treats that failure as a corrupt store
    /// copy and replaces it with a fresh empty volume. When the named image is
    /// absent, the function builds an empty ext4 image, makes it qcow2, and
    /// stores it under the name.
    /// # Errors
    ///
    /// Returns [`crate::SizeError::InvalidSize`] when the size is not a multiple of one block group.
    /// Returns [`crate::Ext4Error::Format`] when the ext4 formatter fails.
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    /// Returns [`crate::DiskError::OutOfSpace`] when a write on the
    /// target filesystem finds no space.
    /// Returns [`crate::DiskError::Io`] when a file operation fails.
    /// Returns [`crate::DiskError::Io`] with [`std::io::ErrorKind::InvalidData`]
    /// when the stored archive is not valid zstd data.
    pub async fn materialize(&self, path: &Path) -> Result<CachedDisk> {
        self.materialize_with(path, MaterializeMode::Legacy).await
    }

    /// Materialize the cache and report labeled preparation events.
    ///
    /// The function reports [`ProgressEvent::VolumePrepareProgress`] events
    /// with the cache name to `progress`. It reports the first progress
    /// value at once. Later values obey [`ProgressThrottle`]. It reports no
    /// start or finish event. The caller reports those around the call. A
    /// noop sink takes the plain [`Self::materialize`] path. The function
    /// keeps the load, create, error, and storage rules of
    /// [`Self::materialize`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::SizeError::InvalidSize`] when the size is not a multiple of one block group.
    /// Returns [`crate::Ext4Error::Format`] when the ext4 formatter fails.
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    /// Returns [`crate::DiskError::OutOfSpace`] when a write on the
    /// target filesystem finds no space.
    /// Returns [`crate::DiskError::Io`] when a file operation fails.
    /// Returns [`crate::DiskError::Io`] with [`std::io::ErrorKind::InvalidData`]
    /// when the stored archive is not valid zstd data.
    pub(crate) async fn materialize_with_prepare_progress(
        &self,
        path: &Path,
        progress: &Progress,
    ) -> Result<CachedDisk> {
        if progress.is_noop() {
            return self.materialize(path).await;
        }
        self.materialize_with(path, MaterializeMode::Prepared(progress))
            .await
    }

    /// Run the shared materialize body with one progress mode.
    async fn materialize_with(&self, path: &Path, mode: MaterializeMode<'_>) -> Result<CachedDisk> {
        match mode {
            MaterializeMode::Legacy => {
                if let Some(size) = self.disk.load(path).await? {
                    return Ok(CachedDisk {
                        path: path.to_owned(),
                        size,
                        loaded: true,
                    });
                }
            }
            MaterializeMode::Prepared(progress) => {
                if let Some(total_bytes) = self.disk.stored_size().await? {
                    let label = self.name.clone();
                    let event_progress = progress.clone();
                    let mut received = 0_u64;
                    let mut reported_any = false;
                    let mut throttle = ProgressThrottle::new();
                    let loaded = self
                        .disk
                        .load_with_progress(path, move |written| {
                            received = received.saturating_add(written);
                            let done_bytes = received.min(total_bytes);
                            if done_bytes < total_bytes
                                && (!reported_any || throttle.should_report(done_bytes))
                            {
                                reported_any = true;
                                event_progress.report(&ProgressEvent::VolumePrepareProgress {
                                    label: label.clone(),
                                    done_bytes,
                                    total_bytes,
                                });
                            }
                        })
                        .await?;
                    if let Some(size) = loaded {
                        return Ok(CachedDisk {
                            path: path.to_owned(),
                            size,
                            loaded: true,
                        });
                    }
                }
            }
        }

        let size = self.size.unwrap_or(MIN_IMAGE_SIZE);
        let raw = path.with_extension("ext4");
        let disk = Ext4Disk::create(&raw, size, self.name.as_bytes())?;
        disk.finish()?;

        let convert_progress = match mode {
            MaterializeMode::Legacy => self.progress.clone().unwrap_or_else(Progress::noop),
            MaterializeMode::Prepared(progress) => prepare_convert_progress(progress, &self.name),
        };
        let image = convert_with_progress(&raw, path, &convert_progress)?;
        std::fs::remove_file(&raw)?;
        self.disk.save(image.path()).await?;

        Ok(CachedDisk {
            path: path.to_owned(),
            size: image.size(),
            loaded: false,
        })
    }

    /// Compact and compress the qcow2 image at `path` and store it under the name.
    ///
    /// The function compacts eligible standalone snapshot-free qcow2
    /// mappings before zstd, so unreferenced and discarded clusters leave
    /// the stored archive. The virtual disk size does not change. It skips
    /// compaction when the image has no zero mapping range to reclaim.
    /// Images with a backing file, snapshots, encryption, or other
    /// unsupported metadata are compressed unchanged. The function replaces
    /// the stored image. When the compacted file is physically smaller than
    /// `path`, the function replaces `path` with the compacted file in one
    /// rename before zstd. This lowers the peak temporary disk use during
    /// compression. When the compacted file is not smaller, the function
    /// removes it and compresses `path` unchanged. The physical comparison
    /// is a heuristic. It does not predict the zstd size. The function
    /// returns the stored size in bytes and the digest of the qcow2 input
    /// that it compressed. The function reports volume compact started,
    /// progress, and finished events during eligible compaction and volume
    /// save progress during zstd to the configured progress sink. A skipped
    /// or unsupported preflight reports no compact events. A compaction that
    /// is cancelled, fails, or becomes unsupported after it starts reports
    /// compact finished with `completed` equal to `false`. A compaction that
    /// completes reports compact finished with `completed` equal to `true`.
    /// If a failure occurs after the replacement, `path` stays a valid
    /// compacted qcow2 image. Call it after the guest has unmounted the disk
    /// and the VM no longer uses it, so the image is consistent.
    /// # Errors
    ///
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    /// Returns [`crate::DiskError::OutOfSpace`] when a write on the
    /// target filesystem finds no space.
    /// Returns [`crate::DiskError::Io`] when a file operation fails.
    pub async fn save(&self, path: &Path) -> Result<(u64, Digest)> {
        let progress = self.progress.clone().unwrap_or_else(Progress::noop);
        self.disk
            .save_with_progress(path, &progress, &self.name)
            .await
    }

    /// Compact and compress the qcow2 image at `path` and store it under the name.
    ///
    /// The function returns [`crate::DiskError::Cancelled`] when the
    /// caller sets `cancelled` during compaction, before the replacement,
    /// during compression, or during the upload stream. A cancelled call
    /// publishes no stored object and leaves no temporary file. A flag
    /// set after the upload completes does not cancel the save. The
    /// function compacts eligible standalone snapshot-free qcow2 mappings
    /// before zstd. It skips compaction when the image has no zero mapping
    /// range to reclaim. Images with a backing file, snapshots, encryption,
    /// or other unsupported metadata are compressed unchanged. When the
    /// compacted file is physically smaller than `path`, the function
    /// replaces `path` with the compacted file in one rename before zstd.
    /// This lowers the peak temporary disk use during compression. When
    /// the compacted file is not smaller, the function removes it and
    /// compresses `path` unchanged. A cancellation before the replacement
    /// leaves `path` unchanged. A cancellation after the replacement
    /// leaves a valid compacted qcow2 image at `path`. The physical
    /// comparison is a heuristic. It does not predict the zstd size. The
    /// function returns the stored size in bytes and the digest of the
    /// qcow2 input that it compressed. The function reports volume compact
    /// started, progress, and finished events during eligible compaction and
    /// volume save progress during zstd to the configured progress sink. A
    /// skipped or unsupported preflight reports no compact events. A
    /// cancellation during preflight reports no compact events and leaves
    /// `path` unchanged. A compaction that is cancelled, fails, or becomes
    /// unsupported after it starts reports compact finished with `completed`
    /// equal to `false`. A compaction that completes reports compact
    /// finished with `completed` equal to `true`. Call it after the guest has
    /// unmounted the disk and the VM no longer uses it, so the image is
    /// consistent.
    /// # Errors
    ///
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    /// Returns [`crate::DiskError::OutOfSpace`] when a write on the
    /// target filesystem finds no space.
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

/// The progress mode for one materialize call.
#[derive(Clone, Copy)]
enum MaterializeMode<'a> {
    /// Report the legacy disk convert events through `DiskCache::progress`.
    Legacy,
    /// Report labeled preparation progress events through the sink.
    Prepared(&'a Progress),
}

/// Return a convert sink that reports labeled preparation progress.
///
/// The first progress value reports at once. Later values obey
/// [`ProgressThrottle`]. Values at the total stay out of this stream.
fn prepare_convert_progress(progress: &Progress, name: &str) -> Progress {
    let label = name.to_owned();
    let event_progress = progress.clone();
    let gate = std::sync::Mutex::new((false, ProgressThrottle::new()));
    Progress::from_closure(move |event| {
        let ProgressEvent::DiskConvertProgress {
            done_bytes,
            total_bytes,
        } = event
        else {
            return;
        };
        let done_bytes = (*done_bytes).min(*total_bytes);
        if done_bytes >= *total_bytes {
            return;
        }
        let Ok(mut gate) = gate.lock() else {
            return;
        };
        let (reported_any, throttle) = &mut *gate;
        if !*reported_any || throttle.should_report(done_bytes) {
            *reported_any = true;
            event_progress.report(&ProgressEvent::VolumePrepareProgress {
                label: label.clone(),
                done_bytes,
                total_bytes: *total_bytes,
            });
        }
    })
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    assert_send_sync::<DiskCache>();
    assert_send_sync::<CachedDisk>();
};
#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use crate::store::{Digest, Store};
    use cakwe_progress::{Progress, ProgressEvent};
    use object_store::memory::InMemory;

    use super::DiskCache;
    use crate::disk::builder::{DiskError, Result};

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

    #[expect(
        clippy::expect_used,
        reason = "a poisoned cache progress lock must fail the test loudly"
    )]
    #[tokio::test(flavor = "multi_thread")]
    async fn materialize_with_prepare_progress_reports_loaded_bytes() -> Result<()> {
        let store = Store::new(InMemory::new());
        let directory = tempfile::tempdir()?;
        let raw = directory.path().join("dense.ext4");
        let mut bytes = vec![0_u8; 4 * 1024 * 1024];
        let mut state = 0x1234_5678_u32;
        for byte in &mut bytes {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = (state >> 24) as u8;
        }
        std::fs::write(&raw, &bytes)?;
        let source = directory.path().join("dense.qcow2");
        crate::disk::qcow2::convert(&raw, &source)?;
        let cache = DiskCache::new(store, "fixture");
        let (stored_bytes, _) = cache.save(&source).await?;
        assert!(stored_bytes > 64 * 1024, "the fixture must span writes");

        let seen = Arc::new(Mutex::new(Vec::<ProgressEvent>::new()));
        let recorded = seen.clone();
        let progress = Progress::from_closure(move |event| {
            recorded
                .lock()
                .expect("cache progress lock poisoned")
                .push(event.clone());
        });
        let target = directory.path().join("loaded.qcow2");
        let loaded = cache
            .materialize_with_prepare_progress(&target, &progress)
            .await?;
        assert!(loaded.loaded(), "the disk must load from the store");
        assert_eq!(loaded.size(), 4 * 1024 * 1024);

        let events = match seen.lock() {
            Ok(events) => events.clone(),
            Err(_) => {
                return Err(DiskError::Io(std::io::Error::other(
                    "the test lock must stay valid",
                )));
            }
        };
        let points: Vec<(u64, u64)> = events
            .iter()
            .filter_map(|event| match event {
                ProgressEvent::VolumePrepareProgress {
                    label,
                    done_bytes,
                    total_bytes,
                } if label == "fixture" => Some((*done_bytes, *total_bytes)),
                _ => None,
            })
            .collect();
        assert!(
            !points.is_empty(),
            "a large load must report byte progress: {events:?}"
        );
        assert_eq!(
            points[0].1, stored_bytes,
            "the progress total must match the stored archive size"
        );
        assert!(
            points
                .iter()
                .all(|(done, total)| *done > 0 && *done < *total && *total == stored_bytes),
            "each progress point must stay below the total: {points:?}"
        );
        assert!(
            points.windows(2).all(|pair| pair[1].0 > pair[0].0),
            "load progress must grow monotonically: {points:?}"
        );
        Ok(())
    }

    /// Return `true` when a scratch entry sits in `directory`.
    fn scratch_entry_visible(directory: &std::path::Path) -> bool {
        let Ok(entries) = std::fs::read_dir(directory) else {
            return false;
        };
        entries.flatten().any(|entry| {
            let name = entry.file_name();
            let text = name.to_string_lossy();
            text.starts_with(".tmp") || text.starts_with(".cakwe-")
        })
    }

    /// Assert that `directory` holds no temporary entry.
    fn assert_no_scratch_entries(directory: &std::path::Path) -> Result<()> {
        let mut leftovers = Vec::new();
        for entry in std::fs::read_dir(directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let text = name.to_string_lossy();
            if text.starts_with(".tmp") || text.starts_with(".cakwe-") {
                leftovers.push(name);
            }
        }
        assert!(
            leftovers.is_empty(),
            "the operation must leave no temporary entry in {}: {leftovers:?}",
            directory.display()
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn dense_cache_save_skips_compaction_without_compact_events() -> Result<()> {
        let store = Store::new(InMemory::new());
        let directory = tempfile::tempdir()?;
        let raw = directory.path().join("dense.ext4");
        let mut bytes = vec![0_u8; 4 * 1024 * 1024];
        let mut state = 0x9e37_79b9_u32;
        for byte in &mut bytes {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = ((state >> 24) as u8) | 1;
        }
        std::fs::write(&raw, &bytes)?;
        let source = directory.path().join("dense.qcow2");
        crate::disk::qcow2::convert(&raw, &source)?;
        let original = std::fs::read(&source)?;
        let expected_digest = Digest::hash_bytes(&original);

        let seen = Arc::new(Mutex::new(Vec::<ProgressEvent>::new()));
        let recorded = seen.clone();
        let progress = Progress::from_closure(move |event| {
            if let Ok(mut events) = recorded.lock() {
                events.push(event.clone());
            }
        });
        let cache = DiskCache::new(store, "dense").progress(progress);

        let (stored, digest) = cache.save(&source).await?;

        assert!(stored > 0, "the save must store the archive");
        assert_eq!(
            digest, expected_digest,
            "a skipped compaction must compress the unchanged qcow2 input"
        );
        assert_eq!(
            std::fs::read(&source)?,
            original,
            "a skipped compaction must not change the local image"
        );
        let events = match seen.lock() {
            Ok(events) => events.clone(),
            Err(_) => {
                return Err(DiskError::Io(std::io::Error::other(
                    "the test lock must stay valid",
                )));
            }
        };
        assert!(
            !events.iter().any(|event| matches!(
                event,
                ProgressEvent::VolumeCompactStarted { .. }
                    | ProgressEvent::VolumeCompactProgress { .. }
                    | ProgressEvent::VolumeCompactFinished { .. }
            )),
            "a dense save that skips compaction must report no compact events: {events:?}"
        );
        assert!(
            events
                .iter()
                .any(|event| matches!(event, ProgressEvent::VolumeSaveStarted { .. })),
            "a dense save must report the save start: {events:?}"
        );
        assert!(
            events
                .iter()
                .any(|event| matches!(event, ProgressEvent::VolumeSaveFinished { .. })),
            "a dense save must report the save finish: {events:?}"
        );
        assert_no_scratch_entries(directory.path())?;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn save_cancellable_reports_a_started_cancelled_save() -> Result<()> {
        let store = Store::new(InMemory::new());
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("volume.qcow2");
        std::fs::write(&source, vec![0_u8; 64 * 1024])?;
        let flags = Arc::new(AtomicBool::new(false));
        let flag_for_sink = flags.clone();
        let seen = Arc::new(Mutex::new(Vec::<ProgressEvent>::new()));
        let recorded = seen.clone();
        let progress = Progress::from_closure(move |event| {
            if matches!(event, ProgressEvent::VolumeSaveStarted { .. }) {
                flag_for_sink.store(true, Ordering::SeqCst);
            }
            if let Ok(mut events) = recorded.lock() {
                events.push(event.clone());
            }
        });
        let cache = DiskCache::new(store, "cancel-save").progress(progress);

        let result = cache.save_cancellable(&source, flags).await;

        assert!(
            matches!(result, Err(DiskError::Cancelled)),
            "the cancelled save must return cancelled: {result:?}"
        );
        let events = match seen.lock() {
            Ok(events) => events.clone(),
            Err(_) => {
                return Err(DiskError::Io(std::io::Error::other(
                    "the test lock must stay valid",
                )));
            }
        };
        assert!(
            events
                .iter()
                .any(|event| matches!(event, ProgressEvent::VolumeSaveStarted { .. })),
            "the save must report the start before the cancellation: {events:?}"
        );
        assert!(
            events
                .iter()
                .any(|event| matches!(event, ProgressEvent::VolumeSaveCancelled { .. })),
            "the save must report the cancellation: {events:?}"
        );
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, ProgressEvent::VolumeSaveFinished { .. })),
            "a cancelled save must not report a finish: {events:?}"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn save_and_load_keep_scratch_in_the_target_parent() -> Result<()> {
        let store = Store::new(InMemory::new());
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("volume.qcow2");
        // Incompressible bytes keep the compression window open
        // long enough for the poll loop to see the scratch tempdir.
        let mut bytes = vec![0_u8; 32 * 1024 * 1024];
        let mut state = 0x1234_5678_u32;
        for byte in &mut bytes {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = (state >> 24) as u8;
        }
        let raw = directory.path().join("volume.ext4");
        std::fs::write(&raw, &bytes)?;
        crate::disk::qcow2::convert(&raw, &source)?;
        let original_bytes = std::fs::read(&source)?;

        let cache = DiskCache::new(store.clone(), "fixture");
        let save_cache = cache;
        let save_source = source.clone();
        let save_directory = directory.path().to_path_buf();
        let saving = tokio::spawn(async move { save_cache.save(&save_source).await });
        let mut scratch_seen = false;
        for _ in 0..2000 {
            if scratch_entry_visible(&save_directory) {
                scratch_seen = true;
                break;
            }
            if saving.is_finished() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        let saved = saving
            .await
            .map_err(|error| DiskError::Io(std::io::Error::other(error.to_string())))??;
        assert!(saved.0 > 0, "the save must store the archive");
        assert!(
            scratch_seen,
            "the save scratch tempdir must sit in the target parent"
        );
        assert_no_scratch_entries(&save_directory)?;
        let saved_local_bytes = std::fs::read(&source)?;
        assert!(
            saved_local_bytes.len() <= original_bytes.len(),
            "the save must not grow the local working image"
        );

        let load_directory = tempfile::tempdir()?;
        let load_cache = DiskCache::new(store, "fixture");
        let load_target = load_directory.path().join("volume.qcow2");
        let load_poll_directory = load_directory.path().to_path_buf();
        let loading = tokio::spawn(async move { load_cache.materialize(&load_target).await });
        let mut load_scratch_seen = false;
        for _ in 0..2000 {
            if scratch_entry_visible(&load_poll_directory) {
                load_scratch_seen = true;
                break;
            }
            if loading.is_finished() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        let loaded = loading
            .await
            .map_err(|error| DiskError::Io(std::io::Error::other(error.to_string())))??;
        assert!(loaded.loaded(), "the load must come from the store");
        assert!(
            load_scratch_seen,
            "the load scratch file must sit in the target parent"
        );
        let loaded_path = loaded.path().to_path_buf();
        assert_eq!(
            std::fs::read(&loaded_path)?,
            saved_local_bytes,
            "the round trip must keep every byte of the save input"
        );
        assert_no_scratch_entries(&load_poll_directory)?;
        Ok(())
    }
}
