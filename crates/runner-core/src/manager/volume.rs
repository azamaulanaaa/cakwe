//! Volume attachment: one local qcow2 per mounted volume.
//!
//! The manager materializes a volume under a per-session directory, attaches it
//! as a virtio block device, and lets the guest mount it. The store keeps one
//! compressed image per volume name.

use std::path::{Path, PathBuf};
use std::time::Duration;

use runner_disk::DiskCache;
use runner_store::Store;
use runner_vm::DiskAttachment;

use crate::error::{Error, Result};
use crate::job::{Step, VolumeMount};
use crate::resource::VolumeName;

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

/// Attach `names` under `directory`, locked for one writer.
///
/// Every name must already exist in the store. A missing volume is an error
/// rather than a silent empty cache.
pub(crate) async fn attach(
    store: &Store,
    cache_dir: &Path,
    directory: &Path,
    names: &[VolumeName],
) -> Result<Vec<AttachedVolume>> {
    if names.len() > MAX_VOLUMES {
        return Err(Error::TooManyVolumes(names.len()));
    }

    let locks = cache_dir.join("locks");
    let mut attached = Vec::with_capacity(names.len());

    for (index, name) in names.iter().enumerate() {
        let lock = VolumeLock::acquire(&locks, name)?;
        let cache = DiskCache::new(store.clone(), name.as_str());
        if !cache.exists().await? {
            return Err(Error::VolumeNotFound(name.clone()));
        }

        let path = directory.join(format!("volume-{index}.qcow2"));
        cache.materialize(&path).await?;

        attached.push(AttachedVolume {
            name: name.clone(),
            id: device_id(index)?,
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

/// Check that `mount` names a safe absolute path.
///
/// The guest mounts through a shell, so a path that needs quoting is rejected
/// instead of escaped. The accepted set is deliberately small.
pub(crate) fn validate(mount: &VolumeMount) -> Result<()> {
    let path = &mount.path;
    if !path.starts_with('/')
        || path.len() > 512
        || !path.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'-' | b'_' | b':')
        })
    {
        return Err(Error::InvalidVolumePath(path.clone()));
    }
    Ok(())
}

/// Candidate paths for `mkdir`.
///
/// Busybox images put the applets in `/bin`; many distributions use
/// `/usr/bin`. The first path that starts wins.
pub(crate) const MKDIR: [&str; 2] = ["/bin/mkdir", "/usr/bin/mkdir"];

/// Candidate paths for `mount`.
pub(crate) const MOUNT: [&str; 2] = ["/bin/mount", "/usr/bin/mount"];

/// Candidate paths for `umount`.
pub(crate) const UMOUNT: [&str; 2] = ["/bin/umount", "/usr/bin/umount"];

/// The time limit for a mount or unmount command.
const TOOL_TIMEOUT: Duration = Duration::from_secs(30);

/// Build the guest command that creates `mount.path`.
pub(crate) fn mkdir_step(program: &str, mount: &VolumeMount) -> Step {
    Step::new(program)
        .arg("-p")
        .arg(&mount.path)
        .timeout(TOOL_TIMEOUT)
}

/// Build the guest command that mounts `volume` at `mount.path`.
pub(crate) fn mount_step(program: &str, volume: &AttachedVolume, mount: &VolumeMount) -> Step {
    Step::new(program)
        .arg("-t")
        .arg("ext4")
        .arg(volume.device())
        .arg(&mount.path)
        .timeout(TOOL_TIMEOUT)
}

/// Build the guest command that unmounts `mount.path`.
pub(crate) fn unmount_step(program: &str, mount: &VolumeMount) -> Step {
    Step::new(program).arg(&mount.path).timeout(TOOL_TIMEOUT)
}

/// The maximum number of volumes that the device ids allow.
const MAX_VOLUMES: usize = (LAST_DEVICE - FIRST_DEVICE + 1) as usize;

/// Return the device id for the volume at `index`.
fn device_id(index: usize) -> Result<String> {
    let offset = u8::try_from(index).map_err(|_| Error::TooManyVolumes(index + 1))?;
    let letter = FIRST_DEVICE
        .checked_add(offset)
        .filter(|letter| *letter <= LAST_DEVICE)
        .ok_or(Error::TooManyVolumes(index + 1))?;
    Ok(format!("vd{}", letter as char))
}

/// A per-volume lock that keeps one writer.
///
/// The lock is a file that the process creates and removes. It is a best-effort
/// lock: a crash leaves the file behind, and the operator removes it after
/// checking that no job uses the volume.
struct VolumeLock {
    path: PathBuf,
}

impl VolumeLock {
    /// Create the lock file, or fail when another writer holds it.
    fn acquire(directory: &Path, name: &VolumeName) -> Result<Self> {
        std::fs::create_dir_all(directory)?;
        let path = directory.join(format!("{}.lock", name.as_str()));

        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(_) => Ok(Self { path }),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                Err(Error::VolumeBusy(name.clone()))
            }
            Err(error) => Err(error.into()),
        }
    }
}

impl Drop for VolumeLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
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
    fn validates_mount_paths() -> Result<()> {
        let name: VolumeName = "cache".parse()?;
        validate(&VolumeMount {
            volume: name.clone(),
            path: "/work/target".to_owned(),
        })?;

        for path in ["relative", "/has space", "/quote'"] {
            assert!(matches!(
                validate(&VolumeMount {
                    volume: name.clone(),
                    path: path.to_owned()
                }),
                Err(Error::InvalidVolumePath(_))
            ));
        }
        Ok(())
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
}
