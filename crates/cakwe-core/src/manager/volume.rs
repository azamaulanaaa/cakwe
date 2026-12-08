//! Volume attachment: one local qcow2 per mounted volume.
//!
//! The manager materializes a volume under a per-session directory, attaches it
//! as a virtio block device, and lets the guest mount it. The store keeps one
//! compressed image per volume name.
//!
//! This module also holds the shared attached-disk mechanics: the slot
//! allocation, the device id rule, and the agent mount steps. Snapshot
//! attachment in [`super::snapshot`] uses the same mechanics. A volume
//! is named, stored, locked, and saved back on success. A snapshot is
//! unnamed, ephemeral, built from a spool file, and discarded.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cakwe_disk::DiskCache;
use cakwe_store::Store;
use cakwe_vm::DiskAttachment;

use crate::error::{Error, Result};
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
                    return Err(Error::VolumeSizeConflict {
                        volume: mount.volume.clone(),
                        first,
                        second,
                    });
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
/// A volume that is not in the store is created there. A request with no size
/// creates a new volume with [`DEFAULT_VOLUME_SIZE`]. A request with a size
/// creates a new volume with that size. A request with a size that differs
/// from the stored volume is an error.
pub(crate) async fn attach(
    store: &Store,
    cache_dir: &Path,
    directory: &Path,
    requests: &[VolumeRequest],
) -> Result<Vec<AttachedVolume>> {
    if requests.len() > MAX_VOLUMES {
        return Err(Error::TooManyVolumes(requests.len()));
    }

    let locks = cache_dir.join("locks");
    let mut attached = Vec::with_capacity(requests.len());

    for (index, request) in requests.iter().enumerate() {
        let name = &request.name;
        let lock = VolumeLock::acquire(&locks, name)?;
        let cache = DiskCache::new(store.clone(), name.as_str())
            .size(request.size.unwrap_or(DEFAULT_VOLUME_SIZE));

        let (id, path) = slot(directory, "volume", index)?;
        let disk = cache.materialize(&path).await?;
        if let Some(wanted) = request.size
            && disk.size() != wanted
        {
            return Err(Error::VolumeSizeMismatch {
                volume: name.clone(),
                wanted,
                actual: disk.size(),
            });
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
pub(crate) fn validate_path(path: &str) -> Result<()> {
    if !path.starts_with('/')
        || path.len() > 512
        || !path.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'-' | b'_' | b':')
        })
    {
        return Err(Error::InvalidMountPath(path.to_owned()));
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
/// read-write.
pub(crate) fn mount_agent_step(device: &str, path: &str) -> Step {
    Step::new(AGENT)
        .arg("mount")
        .arg(device)
        .arg(path)
        .timeout(TOOL_TIMEOUT)
}

/// Build the guest command that unmounts `path`.
pub(crate) fn unmount_agent_step(path: &str) -> Step {
    Step::new(AGENT)
        .arg("umount")
        .arg(path)
        .timeout(TOOL_TIMEOUT)
}

/// Build the guest command that mounts `volume` at `mount.path`.
///
/// The agent creates the directory when it is missing.
pub(crate) fn mount_step(volume: &AttachedVolume, mount: &VolumeMount) -> Step {
    mount_agent_step(&volume.device(), &mount.path)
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
    let offset = u8::try_from(index).map_err(|_| Error::DeviceIdOverflow(index))?;
    let letter = FIRST_DEVICE
        .checked_add(offset)
        .filter(|letter| *letter <= LAST_DEVICE)
        .ok_or(Error::DeviceIdOverflow(index))?;
    Ok(format!("vd{}", letter as char))
}

/// A per-volume lock that keeps one writer.
///
/// The lock is a file that the process creates and removes. It is a best-effort
/// lock: a crash leaves the file behind, and the operator removes it after
/// checking that no job uses the volume.
pub(crate) struct VolumeLock {
    path: PathBuf,
    token: String,
}

impl VolumeLock {
    /// Create the lock file, or fail when another writer holds it.
    pub(crate) fn acquire(directory: &Path, name: &VolumeName) -> Result<Self> {
        std::fs::create_dir_all(directory)?;
        let path = directory.join(format!("{}.lock", name.as_str()));
        let token = new_token();

        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut file) => {
                if let Err(error) = file.write_all(token.as_bytes()) {
                    let _ = std::fs::remove_file(&path);
                    return Err(error.into());
                }
                Ok(Self { path, token })
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                Err(Error::VolumeBusy(name.clone()))
            }
            Err(error) => Err(error.into()),
        }
    }
}

/// Return a token that is unique for one acquisition.
fn new_token() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let count = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{}-{count}-{nanos}", std::process::id())
}

impl Drop for VolumeLock {
    fn drop(&mut self) {
        // Remove the file only when it still holds our token. A later
        // holder may have taken the same path after a crash.
        if let Ok(content) = std::fs::read_to_string(&self.path)
            && content.trim() == self.token
        {
            let _ = std::fs::remove_file(&self.path);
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

        for path in ["relative", "/has space", "/quote'"] {
            assert!(matches!(
                validate_path(path),
                Err(Error::InvalidMountPath(_))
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
            Err(Error::VolumeBusy(_))
        ));

        drop(first);
        assert!(VolumeLock::acquire(root.path(), &name).is_ok());
        Ok(())
    }

    #[test]
    fn drop_keeps_a_lock_file_with_another_token() -> Result<()> {
        let root = tempfile::tempdir()?;
        let name: VolumeName = "cache".parse()?;

        let first = VolumeLock::acquire(root.path(), &name)?;
        let path = root.path().join("cache.lock");
        std::fs::write(&path, "another-holder")?;

        drop(first);

        assert!(path.exists());
        assert!(matches!(
            VolumeLock::acquire(root.path(), &name),
            Err(Error::VolumeBusy(_))
        ));
        Ok(())
    }
}
