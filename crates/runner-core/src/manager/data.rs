//! Data disk attachment: one local qcow2 per mounted data disk.
//!
//! The manager materializes a named data disk under the per-session directory
//! and attaches it as a virtio block device. The guest mounts it once for the
//! whole session. The mount is read-only by default. The manager never saves a
//! data disk. A writable mount is a private copy for one session.

use std::path::{Path, PathBuf};

use runner_disk::DiskData;
use runner_store::Store;
use runner_vm::DiskAttachment;

use super::volume::{self, AGENT, TOOL_TIMEOUT};
use crate::error::{Error, Result};
use crate::job::{DataMount, Step};
use crate::resource::DataDiskName;

/// A data disk materialized for one session.
pub(crate) struct AttachedData {
    /// The data disk name.
    pub(crate) name: DataDiskName,
    /// The virtio device id, for example `vdb`.
    pub(crate) id: String,
    /// The local qcow2 that the VM attaches.
    pub(crate) path: PathBuf,
    /// The mount request, including the guest path.
    pub(crate) mount: DataMount,
}

impl AttachedData {
    /// Return the guest device path, for example `/dev/vdb`.
    pub(crate) fn device(&self) -> String {
        format!("/dev/{}", self.id)
    }
}

/// Attach `mounts` under `directory`, with device ids that start at `first_index`.
///
/// Every name must already exist in the store. A missing data disk is an error
/// rather than a silent empty mount.
pub(crate) async fn attach(
    store: &Store,
    directory: &Path,
    mounts: &[DataMount],
    first_index: usize,
) -> Result<Vec<AttachedData>> {
    let mut attached = Vec::with_capacity(mounts.len());

    for (offset, mount) in mounts.iter().enumerate() {
        volume::validate_path(&mount.path)?;

        let disk = DiskData::new(store.clone(), mount.disk.as_str());
        if !disk.exists().await? {
            return Err(Error::DataDiskNotFound(mount.disk.clone()));
        }

        let (id, path) = volume::slot(directory, "data", first_index + offset)?;
        disk.materialize(&path).await.map_err(|error| match error {
            runner_disk::Error::DataDiskNotFound(_) => Error::DataDiskNotFound(mount.disk.clone()),
            error => Error::Disk(error),
        })?;

        attached.push(AttachedData {
            name: mount.disk.clone(),
            id,
            path,
            mount: mount.clone(),
        });
    }

    Ok(attached)
}

/// Build the block devices for `data`.
pub(crate) fn disks(data: &[AttachedData]) -> Vec<DiskAttachment> {
    data.iter()
        .map(|data| {
            let disk = DiskAttachment::new(&data.id, &data.path);
            if data.mount.read_only {
                disk.read_only()
            } else {
                disk.read_write()
            }
        })
        .collect()
}

/// Build the guest command that mounts `data`.
pub(crate) fn mount_step(data: &AttachedData) -> Step {
    let mut step = Step::new(AGENT)
        .arg("mount")
        .arg(data.device())
        .arg(&data.mount.path);

    if data.mount.read_only {
        step = step.arg("--read-only");
    }

    step.timeout(TOOL_TIMEOUT)
}

/// Build the guest command that unmounts `data`.
pub(crate) fn unmount_step(data: &AttachedData) -> Step {
    Step::new(AGENT)
        .arg("umount")
        .arg(&data.mount.path)
        .timeout(TOOL_TIMEOUT)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use object_store::memory::InMemory;
    use runner_store::Store;

    use super::attach;
    use crate::error::{Error, Result};
    use crate::job::DataMount;
    use crate::resource::DataDiskName;

    #[tokio::test]
    async fn rejects_an_invalid_mount_path() -> Result<()> {
        let store = Store::new(Arc::new(InMemory::new()));
        let directory = tempfile::tempdir()?;
        let name: DataDiskName = "fixture".parse()?;
        let mounts = [DataMount::new(name, "relative")];

        assert!(matches!(
            attach(&store, directory.path(), &mounts, 0).await,
            Err(Error::InvalidMountPath(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn rejects_a_missing_data_disk() -> Result<()> {
        let store = Store::new(Arc::new(InMemory::new()));
        let directory = tempfile::tempdir()?;
        let name: DataDiskName = "fixture".parse()?;
        let mounts = [DataMount::new(name.clone(), "/data")];

        assert!(matches!(
            attach(&store, directory.path(), &mounts, 0).await,
            Err(Error::DataDiskNotFound(disk)) if disk == name
        ));
        Ok(())
    }
}
