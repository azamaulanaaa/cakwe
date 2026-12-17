//! Snapshot attachment: one local qcow2 per mounted snapshot.
//!
//! The manager builds each snapshot qcow2 directly into the per-session
//! slot path from the spool tar file. The manager attaches the slot
//! disk as a virtio block device. The guest mounts it once for the
//! whole session. The mount is always writable in the guest. Guest
//! writes are discarded. The manager never saves a snapshot disk.
//!
//! Internally, a snapshot is an ephemeral prefilled volume. Both
//! volumes and snapshots share the slot allocation, the device id
//! rule, the block attachment, and the agent mount steps in
//! [`super::volume`]. The two kinds differ in three points only.
//!
//! The source differs: a volume materializes from the store, and a
//! snapshot builds from a spool file. The persistence differs. The
//! manager saves a volume after the job stops. The manager discards a
//! snapshot after the job.
//!
//! The mount scope differs: a volume mounts for one step, and a snapshot
//! mounts for the whole job. Snapshots never use the store, a volume
//! lock, or the save-back path.
//!
//! The spool file belongs to the caller. The caller must keep the
//! spool file until the attach step returns. Every run path attaches
//! before the VM boots, so the caller keeps the spool until the run or
//! boot call returns.

use std::path::{Path, PathBuf};

use cakwe_progress::Progress;
use cakwe_vm::DiskAttachment;

use super::volume;
use crate::error::{Error, GuestError, Result};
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
            return Err(Error::Guest(GuestError::SnapshotSpoolNotFound(
                mount.spool.clone(),
            )));
        }

        let (id, path) = volume::slot(directory, "snapshot", first_index + offset)?;
        let spool = mount.spool.clone();
        let target = path.clone();
        let guest_path = mount.path.clone();
        let build_progress = progress.clone();
        tokio::task::spawn_blocking(move || {
            cakwe_disk::build_snapshot_qcow2(&spool, &target, &guest_path, &build_progress)
        })
        .await
        .map_err(Error::from)?
        .map_err(Error::from)?;

        attached.push(AttachedSnapshot {
            id,
            path,
            mount: mount.clone(),
        });
    }

    Ok(attached)
}

/// Build the block devices for `snapshots`.
///
/// Each snapshot device is read-write. The slot qcow2 is a private
/// per-session copy. Host immutability comes from the spool snapshot.
/// The manager never writes guest changes back to the host directory.
pub(crate) fn disks(snapshots: &[AttachedSnapshot]) -> Vec<DiskAttachment> {
    snapshots
        .iter()
        .map(|snapshot| {
            let disk = DiskAttachment::new(&snapshot.id, &snapshot.path);
            disk.read_write()
        })
        .collect()
}

/// Build the guest command that mounts `snapshot`.
///
/// The command never passes `--read-only`. The guest can write to the
/// private per-session copy. The manager discards the copy at the end
/// of the session.
pub(crate) fn mount_step(snapshot: &AttachedSnapshot) -> Step {
    volume::mount_agent_step(&snapshot.device(), &snapshot.mount.path, false, false)
}

/// Build the guest command that unmounts `snapshot`.
pub(crate) fn unmount_step(snapshot: &AttachedSnapshot) -> Step {
    volume::unmount_agent_step(&snapshot.mount.path)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use cakwe_progress::Progress;

    use super::{AttachedSnapshot, attach, disks, mount_step};
    use crate::error::{Error, GuestError, InputError, Result};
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
            Err(Error::Input(InputError::InvalidMountPath(_)))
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
            Err(Error::Guest(GuestError::SnapshotSpoolNotFound(path))) if path == spool
        ));
        Ok(())
    }

    #[test]
    fn snapshot_mounts_are_always_writable() {
        let attached = AttachedSnapshot {
            id: "vdb".to_owned(),
            path: PathBuf::from("/tmp/vm/snapshot-0.qcow2"),
            mount: SnapshotMount::new("/tmp/snapshot.tar", "/data"),
        };

        let devices = disks(std::slice::from_ref(&attached));
        assert_eq!(devices.len(), 1);
        assert!(
            !devices[0].is_read_only(),
            "the snapshot device is writable"
        );

        let step = mount_step(&attached);
        assert!(
            !step.args.iter().any(|arg| arg == "--read-only"),
            "the mount step passes no read-only flag: {:?}",
            step.args
        );
        assert_eq!(step.args, ["mount", "/dev/vdb", "/data"]);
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
        assert!(cakwe_disk::qcow2_size(&attached[0].path)? > 0);

        let extracted = directory.path().join("extracted");
        cakwe_disk::export_to_dir(&attached[0].path, &extracted, &Progress::noop())?;
        assert_eq!(
            std::fs::read_to_string(extracted.join("hello.txt"))?,
            "hello\n"
        );
        Ok(())
    }
}
