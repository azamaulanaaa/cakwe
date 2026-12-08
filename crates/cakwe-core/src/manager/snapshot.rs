//! Snapshot attachment: one local qcow2 per mounted snapshot.
//!
//! The manager builds each snapshot qcow2 directly into the per-session
//! slot path from the spool tar file. The manager attaches the slot
//! disk as a virtio block device. The guest mounts it once for the
//! whole session. The mount is read-only by default. Guest writes are
//! discarded. The manager never saves a snapshot disk.
//!
//! The spool file belongs to the caller. The caller must keep the
//! spool file until the attach step returns. Every run path attaches
//! before the VM boots, so the caller keeps the spool until the run or
//! boot call returns.

use std::path::{Path, PathBuf};

use cakwe_progress::Progress;
use cakwe_vm::DiskAttachment;

use super::volume::{self, AGENT, TOOL_TIMEOUT};
use crate::error::{Error, Result};
use crate::job::{SnapshotMount, Step};

/// A snapshot disk built for one session.
pub(crate) struct AttachedSnapshot {
    /// The virtio device id, for example `vdb`.
    pub(crate) id: String,
    /// The local qcow2 that the VM attaches.
    pub(crate) path: PathBuf,
    /// The mount request, including the guest path.
    pub(crate) mount: SnapshotMount,
}

impl AttachedSnapshot {
    /// Return the guest device path, for example `/dev/vdb`.
    pub(crate) fn device(&self) -> String {
        format!("/dev/{}", self.id)
    }
}

/// Build each snapshot disk under `directory`, with device ids that
/// start at `first_index`.
///
/// The function reads each spool tar file in `mounts` and writes the
/// slot qcow2 to the session directory. The function stores no bytes
/// in the object store. A missing spool file is an error.
pub(crate) async fn attach(
    directory: &Path,
    mounts: &[SnapshotMount],
    first_index: usize,
    progress: &Progress,
) -> Result<Vec<AttachedSnapshot>> {
    let mut attached = Vec::with_capacity(mounts.len());

    for (offset, mount) in mounts.iter().enumerate() {
        volume::validate_path(&mount.path)?;
        if !mount.spool.is_file() {
            return Err(Error::SnapshotSpoolNotFound(mount.spool.clone()));
        }

        let (id, path) = volume::slot(directory, "snapshot", first_index + offset)?;
        let spool = mount.spool.clone();
        let target = path.clone();
        let build_progress = progress.clone();
        tokio::task::spawn_blocking(move || {
            cakwe_disk::build_snapshot_qcow2(&spool, &target, &build_progress)
        })
        .await
        .map_err(Error::Join)?
        .map_err(Error::Disk)?;

        attached.push(AttachedSnapshot {
            id,
            path,
            mount: mount.clone(),
        });
    }

    Ok(attached)
}

/// Build the block devices for `snapshots`.
pub(crate) fn disks(snapshots: &[AttachedSnapshot]) -> Vec<DiskAttachment> {
    snapshots
        .iter()
        .map(|snapshot| {
            let disk = DiskAttachment::new(&snapshot.id, &snapshot.path);
            if snapshot.mount.read_only {
                disk.read_only()
            } else {
                disk.read_write()
            }
        })
        .collect()
}

/// Build the guest command that mounts `snapshot`.
pub(crate) fn mount_step(snapshot: &AttachedSnapshot) -> Step {
    let mut step = Step::new(AGENT)
        .arg("mount")
        .arg(snapshot.device())
        .arg(&snapshot.mount.path);

    if snapshot.mount.read_only {
        step = step.arg("--read-only");
    }

    step.timeout(TOOL_TIMEOUT)
}

/// Build the guest command that unmounts `snapshot`.
pub(crate) fn unmount_step(snapshot: &AttachedSnapshot) -> Step {
    Step::new(AGENT)
        .arg("umount")
        .arg(&snapshot.mount.path)
        .timeout(TOOL_TIMEOUT)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use cakwe_progress::Progress;

    use super::attach;
    use crate::error::{Error, Result};
    use crate::job::SnapshotMount;

    /// Write one plain tar spool file with one `hello.txt` entry.
    fn spool_with_hello(directory: &std::path::Path) -> Result<PathBuf> {
        let path = directory.join("snapshot.tar");
        let file = std::fs::File::create(&path)?;
        let mut builder = tar::Builder::new(file);
        let mut header = tar::Header::new_gnu();
        header.set_size(6);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, "hello.txt", b"hello\n".as_slice())?;
        builder.finish()?;
        let _ = builder.into_inner()?;
        Ok(path)
    }

    #[tokio::test]
    async fn rejects_an_invalid_mount_path() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mounts = [SnapshotMount::new(
            directory.path().join("snapshot.tar"),
            "relative",
        )];

        assert!(matches!(
            attach(directory.path(), &mounts, 0, &Progress::noop()).await,
            Err(Error::InvalidMountPath(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn rejects_a_missing_spool_file() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let spool = directory.path().join("missing.tar");
        let mounts = [SnapshotMount::new(spool.clone(), "/data")];

        assert!(matches!(
            attach(directory.path(), &mounts, 0, &Progress::noop()).await,
            Err(Error::SnapshotSpoolNotFound(path)) if path == spool
        ));
        Ok(())
    }

    #[tokio::test]
    async fn attach_builds_a_slot_disk_from_the_spool() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let spool = spool_with_hello(directory.path())?;
        let mounts = [SnapshotMount::new(spool, "/data")];

        let attached = attach(directory.path(), &mounts, 0, &Progress::noop()).await?;

        assert_eq!(attached.len(), 1);
        assert_eq!(attached[0].id, "vdb");
        assert!(attached[0].path.is_file(), "the slot disk exists");
        assert!(cakwe_disk::qcow2::size(&attached[0].path)? > 0);

        let extracted = directory.path().join("extracted");
        cakwe_disk::export_to_dir(&attached[0].path, &extracted, &Progress::noop())?;
        assert_eq!(
            std::fs::read_to_string(extracted.join("hello.txt"))?,
            "hello\n"
        );
        Ok(())
    }
}
