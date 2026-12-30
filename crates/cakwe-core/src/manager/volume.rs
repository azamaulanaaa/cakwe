//! Volume attachment: one local qcow2 per mounted volume.
//!
//! The manager keeps one stable local copy per volume. The attach
//! hardlinks the copy into the per-session directory. The directory
//! holds the virtio device path for the guest. The manager tries to
//! remove the session hard link when it hands the volume to a
//! background sync or discards the volume. When the removal succeeds,
//! the stable local copy has one link only. A compaction can then
//! replace the stable path and release the old inode at once. This
//! lowers the peak and temporary disk use. A failed removal logs a
//! warning and does not stop the sync. The link stays until the
//! session tempdir cleanup.
//! The store keeps one compressed image per volume name. A background
//! sync uploads the local copy after the job stops.
//! A successful sync deletes the local copy and its dirty marker.
//! The next attach then loads the copy from the store.
//!
//! This module also holds the shared attached-disk mechanics: the slot
//! allocation, the device id rule, and the agent mount steps. Snapshot
//! attachment in [`super::snapshot`] uses the same mechanics. The manager
//! stores a volume by name. The manager locks the volume for the job. The
//! manager syncs the volume after the job stops.
//!
//! A snapshot has no name.
//! The manager builds a snapshot from a spool file. The manager discards
//! a snapshot after the job.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::disk::DiskCache;
use crate::store::Store;
use cakwe_progress::{Progress, ProgressEvent};
use cakwe_vm::DiskAttachment;

use super::volume_sync::{VolumeRegistry, VolumeSnapshot};
use crate::error::{Error, InputError, ResourceError, Result};
use crate::job::{Step, VolumeMount};
use crate::resource::{DEFAULT_VOLUME_SIZE, VolumeName};

/// The first device id for a volume. `vda` is the root disk.
const FIRST_DEVICE: u8 = b'b';

/// The last device id that the driver can attach.
const LAST_DEVICE: u8 = b'z';

/// A volume attached for one session.
pub(crate) struct AttachedVolume {
    /// The volume name.
    pub(crate) name: VolumeName,
    /// The virtio device id, for example `vdb`.
    pub(crate) id: String,
    /// The cache that can save the volume back to the store.
    ///
    /// A job end takes the cache for the background sync.
    pub(crate) cache: Option<DiskCache>,
    /// The local qcow2 that the VM attaches.
    ///
    /// The path hardlinks the stable local copy at attach. The manager
    /// tries to remove the session hard link when it hands the volume
    /// to a background sync or discards the volume.
    pub(crate) path: PathBuf,
    /// The stable local copy of the volume.
    ///
    /// A background sync reads this path after the handoff.
    pub(crate) stable_path: PathBuf,
    /// The lock that keeps one writer.
    ///
    /// A job end takes the lock for the background sync.
    lock: Option<VolumeLock>,
    /// The sync registry of the manager.
    registry: VolumeRegistry,
    /// The registry state before the attach.
    ///
    /// The drop path restores the state for a session that does not
    /// save the volume.
    resume: Option<VolumeSnapshot>,
}

impl AttachedVolume {
    /// Return the guest device path, for example `/dev/vdb`.
    pub(crate) fn device(&self) -> String {
        format!("/dev/{}", self.id)
    }

    /// Take the volume lock for a background sync or a discard.
    ///
    /// The call returns `None` after the first take. A taken lock
    /// also turns off the drop restore of the registry state.
    pub(crate) fn take_lock(&mut self) -> Option<VolumeLock> {
        self.lock.take()
    }

    /// Take the disk cache for a background sync.
    ///
    /// The call returns `None` after the first take.
    pub(crate) fn take_cache(&mut self) -> Option<DiskCache> {
        self.cache.take()
    }

    /// Try to remove the session hard link to the stable local copy.
    ///
    /// The call never removes the stable path. It skips removal when
    /// the session path equals the stable path. A missing session path
    /// is not an error. A failed removal logs a warning and the caller
    /// continues.
    pub(crate) fn remove_session_link(&self) {
        if self.path == self.stable_path {
            tracing::warn!(
                volume = %self.name,
                path = %self.path.display(),
                "the session volume path equals the stable path: skip the link removal"
            );
            return;
        }
        if let Err(error) = remove_if_exists(&self.path) {
            tracing::warn!(
                volume = %self.name,
                path = %self.path.display(),
                error = %error,
                "the session volume hard link could not be removed"
            );
        }
    }
}

impl Drop for AttachedVolume {
    fn drop(&mut self) {
        // A sync or a discard takes the lock first. The taken lock
        // skips the restore. A session that does not save restores
        // the pre-attach state here.
        if self.lock.is_some() {
            self.registry.restore(&self.name, self.resume.take());
        }
    }
}

/// One volume to attach, with the optional virtual size that the job requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VolumeRequest {
    /// The volume name.
    pub(crate) name: VolumeName,
    /// The requested virtual size in bytes, or `None` to keep the stored size.
    pub(crate) size: Option<u64>,
}

/// Collect one request per volume from the job mounts and the step mounts.
///
/// The function keeps the first-use order. Two mounts that request different
/// sizes for one volume are an error.
pub(crate) fn requests(job_volumes: &[VolumeMount], steps: &[Step]) -> Result<Vec<VolumeRequest>> {
    let mut requests: Vec<VolumeRequest> = Vec::new();
    let mounts = job_volumes
        .iter()
        .chain(steps.iter().flat_map(|step| step.volumes.iter()));

    for mount in mounts {
        match requests
            .iter_mut()
            .find(|request| request.name == mount.volume)
        {
            Some(request) => match (request.size, mount.size) {
                (Some(first), Some(second)) if first != second => {
                    return Err(Error::Resource(ResourceError::VolumeSizeConflict {
                        volume: mount.volume.clone(),
                        first,
                        second,
                    }));
                }
                (None, Some(size)) => request.size = Some(size),
                _ => {}
            },
            None => requests.push(VolumeRequest {
                name: mount.volume.clone(),
                size: mount.size,
            }),
        }
    }

    Ok(requests)
}

/// Attach `requests` under `directory`, locked for one writer.
///
/// Device ids start at `first_index`. The index counts the disks
/// before the volumes, for example the lower root disks.
///
/// The attach uses the stable local copy of each volume. A
/// running sync of the volume stops first. A present valid local
/// copy attaches direct. Any other state loads from the store.
///
/// A volume that is not in the store is created there. A request
/// with no size creates a new volume with [`DEFAULT_VOLUME_SIZE`].
/// A request with a size creates a new volume with that size. A
/// request with a size that differs from the stored volume is an
/// error.
///
/// The `progress` sink receives the prepare events of each attached
/// volume. The `registry` tracks the pre-attach state of each
/// volume for a later restore.
pub(crate) async fn attach(
    store: &Store,
    cache_dir: &Path,
    directory: &Path,
    requests: &[VolumeRequest],
    progress: &Progress,
    registry: &VolumeRegistry,
    first_index: usize,
) -> Result<Vec<AttachedVolume>> {
    if requests.len().saturating_add(first_index) > MAX_VOLUMES {
        return Err(Error::Input(InputError::TooManyVolumes(requests.len())));
    }

    let locks = cache_dir.join("locks");
    std::fs::create_dir_all(cache_dir.join("volumes"))?;
    let mut attached = Vec::with_capacity(requests.len());

    for (index, request) in requests.iter().enumerate() {
        let name = &request.name;
        // A running sync in this process stops before the attach.
        // The sync task holds the lock and owns the newest local
        // copy. The attach then uses the local copy directly.
        registry.cancel_sync(name).await;
        let lock = VolumeLock::acquire(&locks, name)?;
        let resume = registry.snapshot(name);
        let stable = stable_path(cache_dir, name);
        let mut cache = DiskCache::new(store.clone(), name.as_str()).progress(progress.clone());
        cache = cache.size(request.size.unwrap_or(DEFAULT_VOLUME_SIZE));

        let (size, _) =
            ensure_local_copy_with_progress(&cache, &stable, name, true, progress).await?;
        if let Some(wanted) = request.size
            && size != wanted
        {
            return Err(Error::Resource(ResourceError::VolumeSizeMismatch {
                volume: name.clone(),
                wanted,
                actual: size,
            }));
        }

        let (id, path) = slot(directory, "volume", first_index + index)?;
        std::fs::hard_link(&stable, &path)?;
        registry.mark_hot(name);
        attached.push(AttachedVolume {
            name: name.clone(),
            id,
            cache: Some(cache),
            path,
            stable_path: stable,
            lock: Some(lock),
            registry: registry.clone(),
            resume,
        });
    }

    Ok(attached)
}

/// Return the stable local path of one volume under the cache dir.
///
/// The volumes directory holds one raw copy per named volume. A
/// hard link joins the copy to the session slot at attach time. The
/// manager tries to remove the session link when it hands the volume
/// to a background sync or discards the volume.
pub(crate) fn stable_path(cache_dir: &Path, name: &VolumeName) -> PathBuf {
    cache_dir
        .join("volumes")
        .join(format!("{}.qcow2", name.as_str()))
}

/// Return the dirty marker path of the stable local copy at `stable`.
///
/// The marker sits beside the stable copy. The path appends `.dirty`
/// to the stable file name. A background sync writes the marker at
/// its start. A successful sync deletes the marker with the copy.
pub(crate) fn marker_path(stable: &Path) -> PathBuf {
    let mut path = stable.as_os_str().to_owned();
    path.push(".dirty");
    PathBuf::from(path)
}

/// Write the dirty marker of the stable local copy at `stable`.
///
/// The function writes a temporary file in the copy directory. The
/// function then renames the temporary file to the marker path.
/// # Errors
///
/// Returns an io error when a file operation fails.
pub(crate) fn write_dirty_marker(stable: &Path) -> std::io::Result<()> {
    let parent = stable
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary
        .persist(marker_path(stable))
        .map_err(|error| error.error)?;
    Ok(())
}

/// Remove one file. A missing file is not an error.
/// # Errors
///
/// Returns [`crate::Error`] when a file operation fails.
pub(crate) fn remove_if_exists(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(source.into()),
    }
}

/// Remove the stable local copy and its dirty marker.
/// # Errors
///
/// Returns [`crate::Error`] when a file operation fails.
pub(crate) fn remove_copy_files(stable: &Path) -> Result<()> {
    remove_if_exists(stable)?;
    remove_if_exists(&marker_path(stable))
}

/// Ensure the stable local copy of one volume exists.
///
/// A present valid local copy always hits.
/// No check compares the local copy with the store copy.
/// Validity means the file exists.
/// Validity also means the qcow2 header reads without error.
/// Validity also means the ext4 superblock read succeeds.
///
/// A corrupt local copy gets deleted with its marker.
/// The operation then loads the store copy.
/// A marker with no local copy means unsynced writes got lost.
/// The operation logs that loss at error level.
/// The operation then loads the store copy.
///
/// A corrupt store copy gets deleted.
/// The operation then creates a fresh empty volume.
/// An absent store copy creates a fresh empty volume direct.
/// With no `create_missing` and no lost copy, an absent store
/// copy is a missing volume error.
///
/// The function returns the virtual size of the copy and `true`
/// when the copy loaded or created during the call.
///
/// # Errors
///
/// Returns [`crate::Error`] with a missing volume when the store
/// has no copy and `create_missing` is `false` and no copy got lost.
/// Returns [`crate::Error`] when a disk operation fails.
/// Returns [`crate::Error`] when a file operation fails.
pub(crate) async fn ensure_local_copy(
    cache: &DiskCache,
    stable: &Path,
    name: &VolumeName,
    create_missing: bool,
) -> Result<(u64, bool)> {
    let mut preparer = VolumePreparer::disabled();
    ensure_local_copy_inner(cache, stable, name, create_missing, &mut preparer).await
}

/// Ensure the local copy of one volume exists with preparation progress.
///
/// The function reports preparation start, progress, and finish events to
/// `progress`. A local copy that already checks valid reports no events.
///
/// # Errors
///
/// Returns the same errors as [`ensure_local_copy`].
pub(crate) async fn ensure_local_copy_with_progress(
    cache: &DiskCache,
    stable: &Path,
    name: &VolumeName,
    create_missing: bool,
    progress: &Progress,
) -> Result<(u64, bool)> {
    let mut preparer = VolumePreparer::new(progress, name);
    let result = ensure_local_copy_inner(cache, stable, name, create_missing, &mut preparer).await;
    preparer.finish(result.is_ok());
    result
}

/// Run the local-copy check and materialization with one preparer.
async fn ensure_local_copy_inner(
    cache: &DiskCache,
    stable: &Path,
    name: &VolumeName,
    create_missing: bool,
    preparer: &mut VolumePreparer,
) -> Result<(u64, bool)> {
    let marker = marker_path(stable);
    let mut cause: Option<String> = None;
    if stable.is_file() {
        match crate::disk::check_volume_image(stable) {
            Ok(size) => return Ok((size, false)),
            Err(error) => {
                tracing::warn!(volume = %name, path = %stable.display(), error = %error, "the local volume copy is corrupt");
                cause = Some(error.to_string());
                remove_copy_files(stable)?;
            }
        }
    } else if marker.is_file() {
        tracing::error!(volume = %name, path = %stable.display(), "the dirty local volume copy is missing: the unsynced writes to the volume are lost");
        cause = Some(format!(
            "the dirty local copy `{}` is missing",
            stable.display()
        ));
    }

    let stored_bytes = cache.stored_size().await?;
    let Some(stored_bytes) = stored_bytes else {
        if !create_missing && cause.is_none() {
            return Err(Error::Resource(ResourceError::VolumeNotFound(name.clone())));
        }
        if let Some(cause_text) = &cause {
            tracing::warn!(volume = %name, path = %stable.display(), error = %cause_text, "no usable store copy exists: a fresh empty volume replaces the lost copy");
        }
        let progress = preparer.begin(cache.configured_size());
        let disk = cache
            .materialize_with_prepare_progress(stable, &progress)
            .await?;
        remove_if_exists(&marker)?;
        return Ok((disk.size(), true));
    };

    let progress = preparer.begin(stored_bytes);
    match cache
        .materialize_with_prepare_progress(stable, &progress)
        .await
    {
        Ok(disk) => match crate::disk::check_volume_image(stable) {
            Ok(_) => {
                remove_if_exists(&marker)?;
                Ok((disk.size(), true))
            }
            Err(error) => {
                replace_corrupt_store(
                    cache,
                    stable,
                    name,
                    cause.as_deref(),
                    error.to_string(),
                    preparer,
                )
                .await
            }
        },
        Err(error) => {
            let corrupt_load = matches!(
                &error,
                crate::disk::DiskError::Io(source)
                    if matches!(
                        source.kind(),
                        std::io::ErrorKind::InvalidData | std::io::ErrorKind::InvalidInput
                    )
            );
            if corrupt_load {
                replace_corrupt_store(
                    cache,
                    stable,
                    name,
                    cause.as_deref(),
                    error.to_string(),
                    preparer,
                )
                .await
            } else {
                Err(error.into())
            }
        }
    }
}

/// Report preparation start, progress, and finish for one volume.
struct VolumePreparer {
    /// The destination sink. The value is `None` when events are off.
    progress: Option<Progress>,
    /// The plain volume name.
    label: String,
    /// The time the preparation started. The value is `None` before start.
    started: Option<Instant>,
    /// The last reported byte count.
    done: Arc<AtomicU64>,
    /// The last reported total byte count.
    total: Arc<AtomicU64>,
    /// The sink passed to the local copy loader.
    sink: Option<Progress>,
}

impl VolumePreparer {
    /// Create a preparer that reports nothing.
    fn disabled() -> Self {
        Self {
            progress: None,
            label: String::new(),
            started: None,
            done: Arc::new(AtomicU64::new(0)),
            total: Arc::new(AtomicU64::new(0)),
            sink: None,
        }
    }

    /// Create a preparer for one volume name.
    fn new(progress: &Progress, name: &VolumeName) -> Self {
        Self {
            progress: Some(progress.clone()),
            label: name.as_str().to_owned(),
            started: None,
            done: Arc::new(AtomicU64::new(0)),
            total: Arc::new(AtomicU64::new(0)),
            sink: None,
        }
    }

    /// Start preparation with `total_bytes` and return the progress sink.
    fn begin(&mut self, total_bytes: u64) -> Progress {
        if self.started.is_some() {
            return self.sink.clone().unwrap_or_else(Progress::noop);
        }
        self.restart(total_bytes)
    }

    /// Restart preparation for a new attempt with `total_bytes`.
    ///
    /// The call resets the elapsed time and byte counts. It emits a new
    /// [`ProgressEvent::VolumePrepareStarted`] event and returns the
    /// progress sink for the new attempt.
    fn restart(&mut self, total_bytes: u64) -> Progress {
        let Some(progress) = self.progress.clone() else {
            return Progress::noop();
        };
        self.started = Some(Instant::now());
        self.done.store(0, Ordering::Relaxed);
        self.total.store(total_bytes, Ordering::Relaxed);
        progress.report(&ProgressEvent::VolumePrepareStarted {
            label: self.label.clone(),
            total_bytes,
        });
        if let Some(sink) = &self.sink {
            return sink.clone();
        }
        let real = progress;
        let done = self.done.clone();
        let total = self.total.clone();
        let label = self.label.clone();
        let sink = Progress::from_closure(move |event| {
            if let ProgressEvent::VolumePrepareProgress {
                label: event_label,
                done_bytes,
                total_bytes,
            } = event
                && event_label == &label
            {
                done.store(*done_bytes, Ordering::Relaxed);
                total.store(*total_bytes, Ordering::Relaxed);
            }
            real.report(event);
        });
        self.sink = Some(sink.clone());
        sink
    }

    /// Emit the finish event when preparation started.
    fn finish(&mut self, completed: bool) {
        let Some(started) = self.started.take() else {
            return;
        };
        let Some(progress) = self.progress.take() else {
            return;
        };
        let total_bytes = self.total.load(Ordering::Relaxed);
        let done_bytes = self.done.load(Ordering::Relaxed);
        let done_bytes = if completed {
            done_bytes.max(total_bytes)
        } else {
            done_bytes
        };
        self.sink = None;
        progress.report(&ProgressEvent::VolumePrepareFinished {
            label: std::mem::take(&mut self.label),
            done_bytes,
            total_bytes,
            elapsed: started.elapsed(),
            completed,
        });
    }
}

/// Delete a corrupt store copy and create a fresh empty volume.
///
/// The store copy at `cache` did not load or did not check.
/// The function warns with the store cause and the local cause.
/// The function deletes the store copy.
/// The function then creates a fresh empty volume at `stable`.
///
/// # Errors
///
/// Returns [`crate::Error`] when a disk operation fails.
/// Returns [`crate::Error`] when a file operation fails.
async fn replace_corrupt_store(
    cache: &DiskCache,
    stable: &Path,
    name: &VolumeName,
    local_cause: Option<&str>,
    store_cause: String,
    preparer: &mut VolumePreparer,
) -> Result<(u64, bool)> {
    match local_cause {
        Some(local_cause) => {
            tracing::warn!(volume = %name, path = %stable.display(), local_error = %local_cause, store_error = %store_cause, "the store volume copy is corrupt: a fresh empty volume replaces the lost copy");
        }
        None => {
            tracing::warn!(volume = %name, path = %stable.display(), error = %store_cause, "the store volume copy is corrupt: a fresh empty volume replaces the lost copy");
        }
    }
    if let Err(error) = cache.delete().await {
        tracing::warn!(volume = %name, path = %stable.display(), error = %error, "the corrupt store volume copy could not be deleted");
        return Err(error.into());
    }
    let progress = preparer.restart(cache.configured_size());
    let disk = cache
        .materialize_with_prepare_progress(stable, &progress)
        .await?;
    remove_if_exists(&marker_path(stable))?;
    Ok((disk.size(), true))
}

/// Build the block devices for `volumes`.
pub(crate) fn disks(volumes: &[AttachedVolume]) -> Vec<DiskAttachment> {
    volumes
        .iter()
        .map(|volume| DiskAttachment::new(&volume.id, &volume.path))
        .collect()
}

/// Check that `path` is a safe absolute mount path.
///
/// The manager passes the path to the agent as one argument, so this set is a
/// policy, not a quoting rule: it rejects relative paths, NUL, and long paths
/// before they reach the guest.
/// The check reserves the `.cakwe-lower` and `.cakwe-upper` suffixes.
pub(crate) fn validate_path(path: &str) -> Result<()> {
    let trimmed = path.trim_end_matches('/');
    if !path.starts_with('/')
        || trimmed.ends_with(".cakwe-lower")
        || trimmed.ends_with(".cakwe-upper")
        || path.len() > 512
        || path
            .split('/')
            .any(|segment| segment == "." || segment == "..")
        || !path.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'-' | b'_' | b':')
        })
    {
        return Err(Error::Input(InputError::InvalidMountPath(path.to_owned())));
    }
    Ok(())
}

/// The injected agent in the guest.
pub(crate) const AGENT: &str = super::agent::PATH;

/// The time limit for one agent command.
pub(crate) const TOOL_TIMEOUT: Duration = Duration::from_secs(30);

/// Build the guest command that mounts one attached disk at `path`.
///
/// The agent creates the directory when it is missing. Volumes and
/// snapshots share this mount mechanics. The command always mounts
/// read-write. A fresh plain mount wipes the volume contents after the mount.
/// A fresh overlay mount wipes the volume contents before the overlay mount.
/// An overlay mount presents the volume through an overlay filesystem.
pub(crate) fn mount_agent_step(device: &str, path: &str, fresh: bool, overlay: bool) -> Step {
    let mut step = Step::new(AGENT);
    step = step.arg("mount");
    step = step.arg(device);
    step = step.arg(path);
    if fresh {
        step = step.arg("--fresh");
    }
    if overlay {
        step = step.arg("--overlay");
    }
    step = step.timeout(TOOL_TIMEOUT);
    step
}

/// Build the guest command that unmounts `path`.
pub(crate) fn unmount_agent_step(path: &str) -> Step {
    let mut step = Step::new(AGENT);
    step = step.arg("umount");
    step = step.arg(path);
    step = step.timeout(TOOL_TIMEOUT);
    step
}

/// Build the guest command that mounts `volume` at `mount.path`.
///
/// The agent creates the directory when it is missing.
pub(crate) fn mount_step(volume: &AttachedVolume, mount: &VolumeMount) -> Step {
    mount_agent_step(&volume.device(), &mount.path, mount.fresh, mount.overlay)
}

/// Build the guest command that unmounts `mount.path`.
pub(crate) fn unmount_step(mount: &VolumeMount) -> Step {
    unmount_agent_step(&mount.path)
}

/// The maximum number of volumes that the device ids allow.
const MAX_VOLUMES: usize = (LAST_DEVICE - FIRST_DEVICE + 1) as usize;

/// Return the device id and local path for attachment `index`.
///
/// `kind` names the file, for example `volume` or `snapshot`.
pub(crate) fn slot(directory: &Path, kind: &str, index: usize) -> Result<(String, PathBuf)> {
    let id = device_id(index)?;
    let path = directory.join(format!("{kind}-{index}.qcow2"));
    Ok((id, path))
}

/// Return the device id for the volume at `index`.
pub(crate) fn device_id(index: usize) -> Result<String> {
    let offset =
        u8::try_from(index).map_err(|_| Error::Input(InputError::DeviceIdOverflow(index)))?;
    let letter = FIRST_DEVICE
        .checked_add(offset)
        .filter(|letter| *letter <= LAST_DEVICE)
        .ok_or(Error::Input(InputError::DeviceIdOverflow(index)))?;
    Ok(format!("vd{}", letter as char))
}

/// A per-volume lock that keeps one writer.
///
/// The lock is an OS advisory lock on one file. The kernel releases the
/// lock when the process exits, so a crash does not leave the volume
/// locked. The file stays on disk and is reused.
pub(crate) struct VolumeLock {
    /// The open file that holds the lock.
    _file: std::fs::File,
}

impl VolumeLock {
    /// Lock the volume, or fail when another writer holds it.
    ///
    /// The lock file is created when it is missing.
    pub(crate) fn acquire(directory: &Path, name: &VolumeName) -> Result<Self> {
        std::fs::create_dir_all(directory)?;
        let path = directory.join(format!("{}.lock", name.as_str()));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;

        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => {
                Err(Error::Resource(ResourceError::VolumeBusy(name.clone())))
            }
            Err(std::fs::TryLockError::Error(error)) => Err(error.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attached_with_paths(path: PathBuf, stable_path: PathBuf) -> Result<AttachedVolume> {
        Ok(AttachedVolume {
            name: "cache".parse()?,
            id: "vdb".to_owned(),
            cache: None,
            path,
            stable_path,
            lock: None,
            registry: VolumeRegistry::new(),
            resume: None,
        })
    }

    #[test]
    fn names_devices_in_order() -> Result<()> {
        assert_eq!(device_id(0)?, "vdb");
        assert_eq!(device_id(1)?, "vdc");
        assert!(device_id(MAX_VOLUMES).is_err());
        Ok(())
    }

    #[test]
    fn remove_session_link_keeps_the_stable_copy() -> Result<()> {
        let root = tempfile::tempdir()?;
        let stable = root.path().join("volumes").join("cache.qcow2");
        let Some(parent) = stable.parent() else {
            return Err(std::io::Error::other("the stable path has no parent").into());
        };
        std::fs::create_dir_all(parent)?;
        std::fs::write(&stable, b"volume data")?;
        let session = root.path().join("volume-0.qcow2");
        std::fs::hard_link(&stable, &session)?;

        let attached = attached_with_paths(session.clone(), stable.clone())?;
        attached.remove_session_link();

        assert!(!session.exists(), "the session hard link must be gone");
        assert!(stable.exists(), "the stable copy must stay");
        assert_eq!(
            std::fs::read(&stable)?,
            b"volume data",
            "the stable copy data must stay"
        );
        Ok(())
    }

    #[test]
    fn remove_session_link_skips_a_missing_or_equal_path() -> Result<()> {
        let root = tempfile::tempdir()?;
        let stable = root.path().join("cache.qcow2");
        std::fs::write(&stable, b"volume data")?;

        let equal = attached_with_paths(stable.clone(), stable.clone())?;
        equal.remove_session_link();
        assert_eq!(
            std::fs::read(&stable)?,
            b"volume data",
            "the stable path must not be removed"
        );

        let missing = root.path().join("missing.qcow2");
        let missing_attached = attached_with_paths(missing.clone(), stable.clone())?;
        missing_attached.remove_session_link();
        assert!(stable.exists(), "the stable copy must stay");
        assert!(!missing.exists(), "the missing path must stay absent");
        Ok(())
    }

    #[test]
    fn remove_session_link_keeps_the_stable_copy_on_a_failure() -> Result<()> {
        let root = tempfile::tempdir()?;
        let stable = root.path().join("stable.qcow2");
        std::fs::write(&stable, b"volume data")?;
        let session = root.path().join("session.qcow2");
        std::fs::create_dir(&session)?;

        let attached = attached_with_paths(session.clone(), stable.clone())?;
        attached.remove_session_link();

        assert!(session.is_dir(), "the failed removal must leave the path");
        assert!(stable.exists(), "the stable copy must stay");
        assert_eq!(
            std::fs::read(&stable)?,
            b"volume data",
            "the stable copy data must stay"
        );
        Ok(())
    }

    #[test]
    fn validates_mount_paths() {
        assert!(validate_path("/work/target").is_ok());

        for path in [
            "relative",
            "/has space",
            "/quote'",
            "/data.cakwe-lower",
            "/data.cakwe-upper/",
        ] {
            assert!(matches!(
                validate_path(path),
                Err(Error::Input(InputError::InvalidMountPath(_)))
            ));
        }
    }

    #[test]
    fn keeps_one_writer() -> Result<()> {
        let root = tempfile::tempdir()?;
        let name: VolumeName = "cache".parse()?;

        let first = VolumeLock::acquire(root.path(), &name)?;
        assert!(matches!(
            VolumeLock::acquire(root.path(), &name),
            Err(Error::Resource(ResourceError::VolumeBusy(_)))
        ));

        drop(first);
        assert!(VolumeLock::acquire(root.path(), &name).is_ok());
        Ok(())
    }

    #[test]
    fn a_lock_file_without_a_holder_is_reusable() -> Result<()> {
        let root = tempfile::tempdir()?;
        let name: VolumeName = "cache".parse()?;
        let path = root.path().join("cache.lock");
        std::fs::write(&path, "stale token from an old process")?;

        let lock = VolumeLock::acquire(root.path(), &name)?;
        drop(lock);

        assert!(VolumeLock::acquire(root.path(), &name).is_ok());
        Ok(())
    }

    #[test]
    fn remove_copy_files_removes_the_copy_and_the_marker() -> Result<()> {
        let root = tempfile::tempdir()?;
        let stable = root.path().join("volumes").join("cache.qcow2");
        let Some(parent) = stable.parent() else {
            return Err(std::io::Error::other("the stable path has no parent").into());
        };
        std::fs::create_dir_all(parent)?;
        std::fs::write(&stable, b"copy")?;
        write_dirty_marker(&stable)?;

        assert_eq!(
            marker_path(&stable),
            root.path().join("volumes").join("cache.qcow2.dirty"),
            "the marker path appends the dirty suffix"
        );
        assert!(
            marker_path(&stable).exists(),
            "the marker write must create the marker file"
        );

        remove_copy_files(&stable)?;

        assert!(!stable.exists(), "the stable copy must be gone");
        assert!(
            !marker_path(&stable).exists(),
            "the dirty marker must be gone"
        );
        Ok(())
    }

    #[test]
    fn mount_agent_step_adds_flags_only_when_requested() {
        let fresh_step = mount_agent_step("/dev/vdb", "/data", true, false);
        assert_eq!(
            fresh_step.args,
            ["mount", "/dev/vdb", "/data", "--fresh"],
            "a fresh mount passes the wipe flag"
        );
        let plain_step = mount_agent_step("/dev/vdb", "/data", false, false);
        assert_eq!(
            plain_step.args,
            ["mount", "/dev/vdb", "/data"],
            "a plain mount passes no wipe flag"
        );
        let overlay_step = mount_agent_step("/dev/vdb", "/data", false, true);
        assert_eq!(
            overlay_step.args,
            ["mount", "/dev/vdb", "/data", "--overlay"],
            "an overlay mount passes the overlay flag"
        );
        let fresh_overlay_step = mount_agent_step("/dev/vdb", "/data", true, true);
        assert_eq!(
            fresh_overlay_step.args,
            ["mount", "/dev/vdb", "/data", "--fresh", "--overlay"],
            "a fresh overlay mount passes both flags"
        );
    }
}

#[cfg(test)]
mod validate_tests {
    use super::validate_path;

    #[test]
    fn mount_path_rejects_dot_segments() {
        assert!(validate_path("/a/../escape").is_err());
        assert!(validate_path("/a/./b").is_err());
        assert!(validate_path("/").is_ok());
        assert!(validate_path("/a/b").is_ok());
        assert!(validate_path("/a/b/").is_ok());
    }
}
