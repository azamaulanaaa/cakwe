//! Volume attachment: one local qcow2 per mounted volume.
//!
//! The manager materializes a volume under a per-session directory, attaches it
//! as a virtio block device, and lets the guest mount it. The store keeps one
//! compressed image per volume name.
//!
//! This module also holds the shared attached-disk mechanics: the slot
//! allocation, the device id rule, and the agent mount steps. Snapshot
//! attachment in [`super::snapshot`] uses the same mechanics. The manager
//! stores a volume by name. The manager locks the volume for the job. The
//! manager saves the volume after the job stops.
//!
//! A snapshot has no name.
//! The manager builds a snapshot from a spool file. The manager discards
//! a snapshot after the job.

use std::path::{Path, PathBuf};
use std::time::Duration;

use cakwe_disk::DiskCache;
use cakwe_progress::Progress;
use cakwe_store::Store;
use cakwe_vm::DiskAttachment;

use crate::error::{Error, InputError, ResourceError, Result};
use crate::job::{Step, VolumeMount};
use crate::resource::{DEFAULT_VOLUME_SIZE, VolumeName};

/// The first device id for a volume. `vda` is the root disk.
const FIRST_DEVICE: u8 = b'b';

/// The last device id that the driver can attach.
const LAST_DEVICE: u8 = b'z';

/// A volume materialized for one session.
pub(crate) struct AttachedVolume {
    /// The volume name.
    pub(crate) name: VolumeName,
    /// The virtio device id, for example `vdb`.
    pub(crate) id: String,
    /// The cache that can save the volume back to the store.
    pub(crate) cache: DiskCache,
    /// The local qcow2 that the VM attaches.
    pub(crate) path: PathBuf,
    /// The lock that keeps one writer.
    _lock: VolumeLock,
}

impl AttachedVolume {
    /// Return the guest device path, for example `/dev/vdb`.
    pub(crate) fn device(&self) -> String {
        format!("/dev/{}", self.id)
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
/// A volume that is not in the store is created there. A request with no size
/// creates a new volume with [`DEFAULT_VOLUME_SIZE`]. A request with a size
/// creates a new volume with that size. A request with a size that differs
/// from the stored volume is an error.
///
/// The `progress` sink receives the save events of each attached volume.
pub(crate) async fn attach(
    store: &Store,
    cache_dir: &Path,
    directory: &Path,
    requests: &[VolumeRequest],
    progress: &Progress,
    first_index: usize,
) -> Result<Vec<AttachedVolume>> {
    if requests.len().saturating_add(first_index) > MAX_VOLUMES {
        return Err(Error::Input(InputError::TooManyVolumes(requests.len())));
    }

    let locks = cache_dir.join("locks");
    let mut attached = Vec::with_capacity(requests.len());

    for (index, request) in requests.iter().enumerate() {
        let name = &request.name;
        let lock = VolumeLock::acquire(&locks, name)?;
        let mut cache = DiskCache::new(store.clone(), name.as_str()).progress(progress.clone());
        cache = cache.size(request.size.unwrap_or(DEFAULT_VOLUME_SIZE));

        let (id, path) = slot(directory, "volume", first_index + index)?;
        let disk = cache.materialize(&path).await?;
        if let Some(wanted) = request.size
            && disk.size() != wanted
        {
            return Err(Error::Resource(ResourceError::VolumeSizeMismatch {
                volume: name.clone(),
                wanted,
                actual: disk.size(),
            }));
        }

        attached.push(AttachedVolume {
            name: name.clone(),
            id,
            cache,
            path,
            _lock: lock,
        });
    }

    Ok(attached)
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

    #[test]
    fn names_devices_in_order() -> Result<()> {
        assert_eq!(device_id(0)?, "vdb");
        assert_eq!(device_id(1)?, "vdc");
        assert!(device_id(MAX_VOLUMES).is_err());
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
