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

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cakwe_progress::{Progress, ProgressEvent};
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
/// slot qcow2 to the session directory. The function builds independent
/// snapshots with a small bounded number of concurrent tasks. The
/// function returns the attached snapshots in mount order. The function
/// reports one combined monotonic convert progress stream. The function
/// removes the slot files when a build fails. The function stores no
/// bytes in the object store. A missing spool file is an error.
pub(crate) async fn attach(
    directory: &Path,
    mounts: &[SnapshotMount],
    first_index: usize,
    progress: &Progress,
) -> Result<Vec<AttachedSnapshot>> {
    attach_with(
        directory,
        mounts,
        first_index,
        progress,
        |spool, target, guest_path, build_progress| {
            crate::disk::build_snapshot_qcow2(spool, target, guest_path, build_progress)
                .map(|_| ())
                .map_err(Error::from)
        },
    )
    .await
}

/// Build each snapshot disk with the given `build` function.
///
/// The function keeps the scheduling, error selection, progress
/// aggregation, and cleanup rules of [`attach`].
async fn attach_with<F>(
    directory: &Path,
    mounts: &[SnapshotMount],
    first_index: usize,
    progress: &Progress,
    build: F,
) -> Result<Vec<AttachedSnapshot>>
where
    F: Fn(&Path, &Path, &str, &Progress) -> Result<()> + Send + Sync + 'static,
{
    attach_with_seam(directory, mounts, first_index, progress, None, None, build).await
}

/// Build each snapshot disk with optional test scheduling hooks.
///
/// The function uses `concurrency_override` instead of the production bound
/// when it holds a value. The function sends each joined task index to
/// `joined_probe` when it holds a sender.
async fn attach_with_seam<F>(
    directory: &Path,
    mounts: &[SnapshotMount],
    first_index: usize,
    progress: &Progress,
    concurrency_override: Option<usize>,
    joined_probe: Option<tokio::sync::mpsc::UnboundedSender<usize>>,
    build: F,
) -> Result<Vec<AttachedSnapshot>>
where
    F: Fn(&Path, &Path, &str, &Progress) -> Result<()> + Send + Sync + 'static,
{
    let mut planned = Vec::with_capacity(mounts.len());
    for (offset, mount) in mounts.iter().enumerate() {
        let (id, path) = volume::slot(directory, "snapshot", first_index + offset)?;
        planned.push(PlannedSnapshot {
            id,
            path,
            spool: mount.spool.clone(),
            guest_path: mount.path.clone(),
            mount: mount.clone(),
        });
    }

    let build = Arc::new(build);
    let concurrency = concurrency_override
        .unwrap_or_else(|| snapshot_build_concurrency(planned.len()))
        .max(1);
    let mut pending: VecDeque<usize> = (0..planned.len()).collect();
    let mut tasks = tokio::task::JoinSet::new();
    let mut first_error: Option<(usize, Error)> = None;
    let (progress_sender, mut progress_receiver) =
        tokio::sync::mpsc::channel::<(usize, u64, u64)>(PROGRESS_QUEUE_EVENTS);
    let mut combined = CombinedConvertProgress::new(planned.len());

    while !pending.is_empty() || !tasks.is_empty() {
        while first_error.is_none() && tasks.len() < concurrency {
            let Some(index) = pending.pop_front() else {
                break;
            };
            let spool = planned[index].spool.clone();
            let target = planned[index].path.clone();
            let guest_path = planned[index].guest_path.clone();
            let mount_path = planned[index].mount.path.clone();
            let build_progress = mount_progress(progress_sender.clone(), index);
            let build = Arc::clone(&build);
            tasks.spawn_blocking(move || {
                let result = (|| -> Result<()> {
                    volume::validate_path(&mount_path)?;
                    if !spool.is_file() {
                        return Err(Error::Guest(GuestError::SnapshotSpoolNotFound(spool)));
                    }
                    build(&spool, &target, &guest_path, &build_progress)
                })();
                (index, result)
            });
        }
        if tasks.is_empty() {
            break;
        }
        tokio::select! {
            message = progress_receiver.recv() => {
                if let Some((index, done_bytes, total_bytes)) = message {
                    report_combined_progress(
                        &mut combined,
                        progress,
                        index,
                        done_bytes,
                        total_bytes,
                    );
                }
            }
            joined = tasks.join_next() => {
                let Some(joined) = joined else {
                    break;
                };
                let joined_index = match joined {
                    Ok((index, Ok(()))) => Some(index),
                    Ok((index, Err(error))) => {
                        if first_error.as_ref().is_none_or(|(first, _)| index < *first) {
                            first_error = Some((index, error));
                        }
                        Some(index)
                    }
                    Err(error) => {
                        if first_error.is_none() {
                            first_error = Some((usize::MAX, Error::from(error)));
                        }
                        None
                    }
                };
                if let (Some(probe), Some(index)) = (&joined_probe, joined_index) {
                    let _ = probe.send(index);
                }
            }
        }
        while let Ok((index, done_bytes, total_bytes)) = progress_receiver.try_recv() {
            report_combined_progress(&mut combined, progress, index, done_bytes, total_bytes);
        }
    }
    while let Ok((index, done_bytes, total_bytes)) = progress_receiver.try_recv() {
        report_combined_progress(&mut combined, progress, index, done_bytes, total_bytes);
    }
    if let Some((_, error)) = first_error {
        cleanup_planned(&planned);
        return Err(error);
    }
    if let Some((done_bytes, total_bytes)) = combined.finish() {
        progress.report(&ProgressEvent::DiskConvertProgress {
            done_bytes,
            total_bytes,
        });
    }

    Ok(planned
        .into_iter()
        .map(|snapshot| AttachedSnapshot {
            id: snapshot.id,
            path: snapshot.path,
            mount: snapshot.mount,
        })
        .collect())
}

/// The number of per-mount convert progress events buffered for aggregation.
const PROGRESS_QUEUE_EVENTS: usize = 32;

/// Return a per-mount progress sink that sends convert values to the aggregator.
fn mount_progress(sender: tokio::sync::mpsc::Sender<(usize, u64, u64)>, index: usize) -> Progress {
    Progress::from_closure(move |event| {
        if let ProgressEvent::DiskConvertProgress {
            done_bytes,
            total_bytes,
        } = event
        {
            let _ = sender.blocking_send((index, *done_bytes, *total_bytes));
        }
    })
}

/// Aggregate per-mount convert progress into one monotonic stream.
struct CombinedConvertProgress {
    /// The latest `(done, total)` values for each mount.
    mounts: Vec<(u64, u64)>,
    /// The last emitted `(done, total)` values.
    reported: Option<(u64, u64)>,
}

impl CombinedConvertProgress {
    /// Create an aggregator for `count` mounts.
    fn new(count: usize) -> Self {
        Self {
            mounts: vec![(0, 0); count],
            reported: None,
        }
    }

    /// Record one mount value and return the next combined event when due.
    ///
    /// The method suppresses a completion value before [`Self::finish`]
    /// runs, so an event never reports the total before every build ends.
    fn record(&mut self, index: usize, done_bytes: u64, total_bytes: u64) -> Option<(u64, u64)> {
        let slot = self.mounts.get_mut(index)?;
        let total = total_bytes.max(slot.1);
        let done = done_bytes.min(total).max(slot.0);
        *slot = (done, total);
        let (combined_done, combined_total) = self.totals();
        if let Some((last_done, _)) = self.reported
            && combined_done <= last_done
        {
            return None;
        }
        if combined_done >= combined_total {
            return None;
        }
        let event = (combined_done, combined_total);
        self.reported = Some(event);
        Some(event)
    }

    /// Return the final combined event when all builds finished.
    fn finish(&mut self) -> Option<(u64, u64)> {
        let (done, total) = self.totals();
        if total == 0 || self.reported == Some((done, total)) {
            return None;
        }
        self.reported = Some((done, total));
        Some((done, total))
    }

    /// Return the summed `(done, total)` values across all mounts.
    fn totals(&self) -> (u64, u64) {
        let mut done = 0_u64;
        let mut total = 0_u64;
        for (mount_done, mount_total) in &self.mounts {
            done = done.saturating_add(*mount_done);
            total = total.saturating_add(*mount_total);
        }
        (done, total)
    }
}

/// Forward one combined convert progress event when it advances.
fn report_combined_progress(
    combined: &mut CombinedConvertProgress,
    progress: &Progress,
    index: usize,
    done_bytes: u64,
    total_bytes: u64,
) {
    if let Some((done_bytes, total_bytes)) = combined.record(index, done_bytes, total_bytes) {
        progress.report(&ProgressEvent::DiskConvertProgress {
            done_bytes,
            total_bytes,
        });
    }
}

/// Remove each planned slot file after an attach failure.
fn cleanup_planned(planned: &[PlannedSnapshot]) {
    for snapshot in planned {
        match std::fs::remove_file(&snapshot.path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                tracing::warn!(
                    path = %snapshot.path.display(),
                    error = %error,
                    "the snapshot slot file could not be removed"
                );
            }
        }
    }
}

/// One snapshot slot that the attach step plans to build.
struct PlannedSnapshot {
    /// The virtio device id.
    id: String,
    /// The slot qcow2 path.
    path: PathBuf,
    /// The spool tar source.
    spool: PathBuf,
    /// The guest mount path.
    guest_path: String,
    /// The mount request.
    mount: SnapshotMount,
}

/// The maximum number of concurrent snapshot build tasks.
const MAX_SNAPSHOT_BUILD_CONCURRENCY: usize = 4;

/// Return the bounded concurrency for `count` snapshot builds.
///
/// The function uses at most one quarter of the available parallelism
/// and never more than four builds. A single snapshot uses one task.
fn snapshot_build_concurrency(count: usize) -> usize {
    if count == 0 {
        return 1;
    }
    let parallelism = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let quarter = parallelism / 4;
    quarter.clamp(1, MAX_SNAPSHOT_BUILD_CONCURRENCY).min(count)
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
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use cakwe_progress::{Progress, ProgressEvent};

    use super::{
        AttachedSnapshot, MAX_SNAPSHOT_BUILD_CONCURRENCY, attach, attach_with_seam, disks,
        mount_step, snapshot_build_concurrency,
    };
    use crate::error::{Error, GuestError, InputError, Result};
    use crate::job::SnapshotMount;

    /// A guard that records one active snapshot build.
    struct ActiveBuild {
        /// The shared active build count.
        active: Arc<AtomicUsize>,
    }

    impl ActiveBuild {
        /// Record one active build and update the observed peak.
        fn enter(active: &Arc<AtomicUsize>, peak: &Arc<AtomicUsize>) -> Self {
            let current = active.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(current, Ordering::SeqCst);
            Self {
                active: Arc::clone(active),
            }
        }
    }

    impl Drop for ActiveBuild {
        fn drop(&mut self) {
            self.active.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Wait on a one-shot test gate without sleeping.
    fn wait_gate(gate: &Mutex<Option<std::sync::mpsc::Receiver<()>>>) -> Result<()> {
        let receiver = match gate.lock() {
            Ok(mut guard) => guard.take(),
            Err(_) => {
                return Err(std::io::Error::other("the test gate lock is poisoned").into());
            }
        };
        let Some(receiver) = receiver else {
            return Err(std::io::Error::other("the test gate was not available").into());
        };
        receiver
            .recv_timeout(Duration::from_secs(5))
            .map_err(|error| {
                std::io::Error::other(format!("the test gate did not release: {error}")).into()
            })
    }

    /// Release a one-shot test gate.
    fn signal_gate(sender: &std::sync::mpsc::Sender<()>) -> Result<()> {
        sender
            .send(())
            .map_err(|error| std::io::Error::other(format!("the test gate closed: {error}")).into())
    }

    /// Receive one started build index with a failure timeout.
    async fn receive_started(
        receiver: &mut tokio::sync::mpsc::UnboundedReceiver<usize>,
    ) -> Result<usize> {
        let value = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
            .await
            .map_err(|_| std::io::Error::other("a snapshot build did not start"))?;
        value.ok_or_else(|| std::io::Error::other("the started channel closed").into())
    }

    /// Write one plain tar spool file with one `hello.txt` entry.
    fn spool_with_hello(directory: &std::path::Path) -> Result<PathBuf> {
        spool_with_entry(directory, "snapshot.tar", "hello.txt", b"hello\n")
    }

    /// Write one plain tar spool file with one named regular entry.
    fn spool_with_entry(
        directory: &std::path::Path,
        spool_name: &str,
        entry_name: &str,
        content: &[u8],
    ) -> Result<PathBuf> {
        let path = directory.join(spool_name);
        let file = std::fs::File::create(&path)?;
        let mut builder = tar::Builder::new(file);
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, entry_name, content)?;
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
        assert!(crate::disk::qcow2_size(&attached[0].path)? > 0);

        let extracted = directory.path().join("extracted");
        crate::disk::export_to_dir(&attached[0].path, &extracted, &Progress::noop())?;
        assert_eq!(
            std::fs::read_to_string(extracted.join("hello.txt"))?,
            "hello\n"
        );
        Ok(())
    }

    #[tokio::test]
    async fn attach_builds_multiple_snapshots_in_mount_order() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let first = spool_with_entry(directory.path(), "first.tar", "first.txt", b"first\n")?;
        let second = spool_with_entry(directory.path(), "second.tar", "second.txt", b"second\n")?;
        let mounts = [
            SnapshotMount::new(first, "/first"),
            SnapshotMount::new(second, "/second"),
        ];

        let attached = attach(directory.path(), &mounts, 0, &Progress::noop()).await?;

        assert_eq!(attached.len(), 2, "every snapshot must attach");
        assert_eq!(attached[0].id, "vdb");
        assert_eq!(attached[1].id, "vdc");
        assert_eq!(attached[0].mount.path, "/first");
        assert_eq!(attached[1].mount.path, "/second");
        for (index, (snapshot, name, content)) in [
            (&attached[0], "first.txt", "first\n"),
            (&attached[1], "second.txt", "second\n"),
        ]
        .into_iter()
        .enumerate()
        {
            let extracted = directory.path().join(format!("extracted-{index}"));
            crate::disk::export_to_dir(&snapshot.path, &extracted, &Progress::noop())?;
            assert_eq!(
                std::fs::read_to_string(extracted.join(name))?,
                content,
                "the snapshot {index} must keep its own content"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn attach_cleans_slot_disks_when_a_mount_fails() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let first = spool_with_entry(directory.path(), "first.tar", "first.txt", b"first\n")?;
        let missing = directory.path().join("missing.tar");
        let mounts = [
            SnapshotMount::new(first, "/first"),
            SnapshotMount::new(missing.clone(), "/missing"),
        ];

        let result = attach(directory.path(), &mounts, 0, &Progress::noop()).await;

        assert!(
            matches!(
                result,
                Err(Error::Guest(GuestError::SnapshotSpoolNotFound(path))) if path == missing
            ),
            "the missing spool must fail the attach"
        );
        let mut leftovers = Vec::new();
        for entry in std::fs::read_dir(directory.path())? {
            let entry = entry?;
            let name = entry.file_name();
            let text = name.to_string_lossy();
            if text.starts_with("snapshot-")
                || text.starts_with(".tmp")
                || text.starts_with(".cakwe-")
            {
                leftovers.push(name);
            }
        }
        assert!(
            leftovers.is_empty(),
            "a failed attach must remove slot disks and temporary files: {leftovers:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn attach_selects_the_lowest_index_mount_error() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let first_missing = directory.path().join("missing-0.tar");
        let second_missing = directory.path().join("missing-1.tar");
        let mounts = [
            SnapshotMount::new(first_missing.clone(), "/first"),
            SnapshotMount::new(second_missing, "/second"),
        ];

        let result = attach(directory.path(), &mounts, 0, &Progress::noop()).await;

        assert!(
            matches!(
                result,
                Err(Error::Guest(GuestError::SnapshotSpoolNotFound(path))) if path == first_missing
            ),
            "the lowest mount index must select the error"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn attach_selects_lowest_index_error_when_a_later_mount_fails_first() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let spool = spool_with_hello(directory.path())?;
        let mounts = [
            SnapshotMount::new(spool.clone(), "/first"),
            SnapshotMount::new(spool, "/second"),
        ];
        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
        let (release_first_tx, release_first_rx) = std::sync::mpsc::channel::<()>();
        let (release_second_tx, release_second_rx) = std::sync::mpsc::channel::<()>();
        let first_gate = Mutex::new(Some(release_first_rx));
        let second_gate = Mutex::new(Some(release_second_rx));
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let build_active = active.clone();
        let build_peak = peak.clone();
        let builder = move |_spool: &Path,
                            target: &Path,
                            guest_path: &str,
                            _progress: &Progress|
              -> Result<()> {
            let index = if guest_path == "/first" { 0_usize } else { 1 };
            let _guard = ActiveBuild::enter(&build_active, &build_peak);
            started_tx.send(index).map_err(|error| {
                Error::from(std::io::Error::other(format!(
                    "the started channel closed: {error}"
                )))
            })?;
            if index == 0 {
                wait_gate(&first_gate)?;
                let _ = std::fs::write(target, b"first partial");
                return Err(Error::Guest(GuestError::SnapshotSpoolNotFound(
                    PathBuf::from("first"),
                )));
            }
            wait_gate(&second_gate)?;
            let _ = std::fs::write(target, b"second partial");
            Err(Error::Guest(GuestError::SnapshotSpoolNotFound(
                PathBuf::from("second"),
            )))
        };
        let (joined_tx, mut joined_rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
        let directory_path = directory.path().to_path_buf();
        let task_mounts = mounts.clone();
        let task = tokio::spawn(async move {
            attach_with_seam(
                &directory_path,
                &task_mounts,
                0,
                &Progress::noop(),
                Some(2),
                Some(joined_tx),
                builder,
            )
            .await
        });

        let first_started = receive_started(&mut started_rx).await?;
        let second_started = receive_started(&mut started_rx).await?;
        let mut started = [first_started, second_started];
        started.sort_unstable();
        assert_eq!(started, [0, 1], "both mounts must build at the same time");
        assert!(
            peak.load(Ordering::SeqCst) >= 2,
            "two mounts must be active at the same time"
        );

        signal_gate(&release_second_tx)?;
        let joined = tokio::time::timeout(Duration::from_secs(5), joined_rx.recv())
            .await
            .map_err(|_| std::io::Error::other("mount 1 was not joined"))?;
        assert_eq!(
            joined,
            Some(1),
            "mount 1 must finish before mount 0 returns"
        );

        signal_gate(&release_first_tx)?;
        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .map_err(|_| std::io::Error::other("the attach task did not finish"))?
            .map_err(std::io::Error::other)?;

        assert!(
            matches!(
                result,
                Err(Error::Guest(GuestError::SnapshotSpoolNotFound(path)))
                    if path == Path::new("first")
            ),
            "the lowest failing mount must win even when a later mount fails first"
        );
        assert_eq!(
            active.load(Ordering::SeqCst),
            0,
            "every snapshot build must finish"
        );
        assert!(
            !directory.path().join("snapshot-0.qcow2").exists(),
            "the failed attach must remove the first partial slot"
        );
        assert!(
            !directory.path().join("snapshot-1.qcow2").exists(),
            "the failed attach must remove the second partial slot"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn attach_reports_monotonic_combined_convert_progress() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let spool = spool_with_hello(directory.path())?;
        let mounts: Vec<SnapshotMount> = (0..3)
            .map(|index| SnapshotMount::new(spool.clone(), format!("/progress-{index}")))
            .collect();
        let seen = Arc::new(Mutex::new(Vec::<ProgressEvent>::new()));
        let recorded = seen.clone();
        let progress = Progress::from_closure(move |event| {
            if let Ok(mut events) = recorded.lock() {
                events.push(event.clone());
            }
        });
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let (zero_to_one_tx, zero_to_one_rx) = std::sync::mpsc::channel::<()>();
        let (one_to_zero_tx, one_to_zero_rx) = std::sync::mpsc::channel::<()>();
        let (release_one_tx, release_one_rx) = std::sync::mpsc::channel::<()>();
        let (proceed_two_tx, proceed_two_rx) = std::sync::mpsc::channel::<()>();
        let zero_gate = Mutex::new(Some(one_to_zero_rx));
        let one_gate = Mutex::new(Some(zero_to_one_rx));
        let release_one_gate = Mutex::new(Some(release_one_rx));
        let proceed_two_gate = Mutex::new(Some(proceed_two_rx));
        let build_active = active.clone();
        let build_peak = peak.clone();
        let builder = move |_spool: &Path,
                            _target: &Path,
                            guest_path: &str,
                            build_progress: &Progress|
              -> Result<()> {
            let _guard = ActiveBuild::enter(&build_active, &build_peak);
            match guest_path {
                "/progress-0" => {
                    build_progress.report(&ProgressEvent::DiskConvertProgress {
                        done_bytes: 40,
                        total_bytes: 100,
                    });
                    signal_gate(&zero_to_one_tx)?;
                    wait_gate(&zero_gate)?;
                    build_progress.report(&ProgressEvent::DiskConvertProgress {
                        done_bytes: 100,
                        total_bytes: 100,
                    });
                    Ok(())
                }
                "/progress-1" => {
                    wait_gate(&one_gate)?;
                    build_progress.report(&ProgressEvent::DiskConvertProgress {
                        done_bytes: 20,
                        total_bytes: 200,
                    });
                    signal_gate(&one_to_zero_tx)?;
                    wait_gate(&release_one_gate)?;
                    build_progress.report(&ProgressEvent::DiskConvertProgress {
                        done_bytes: 200,
                        total_bytes: 200,
                    });
                    signal_gate(&proceed_two_tx)?;
                    Ok(())
                }
                "/progress-2" => {
                    signal_gate(&release_one_tx)?;
                    wait_gate(&proceed_two_gate)?;
                    build_progress.report(&ProgressEvent::DiskConvertProgress {
                        done_bytes: 50,
                        total_bytes: 100,
                    });
                    build_progress.report(&ProgressEvent::DiskConvertProgress {
                        done_bytes: 100,
                        total_bytes: 100,
                    });
                    Ok(())
                }
                _ => Err(std::io::Error::other("unexpected snapshot mount path").into()),
            }
        };

        let attached = attach_with_seam(
            directory.path(),
            &mounts,
            0,
            &progress,
            Some(2),
            None,
            builder,
        )
        .await?;

        assert_eq!(attached.len(), mounts.len());
        assert_eq!(
            peak.load(Ordering::SeqCst),
            2,
            "the forced concurrency must keep exactly two builds in flight"
        );
        let events = match seen.lock() {
            Ok(events) => events.clone(),
            Err(_) => {
                return Err(std::io::Error::other("the progress lock is poisoned").into());
            }
        };
        let points: Vec<(u64, u64)> = events
            .iter()
            .filter_map(|event| match event {
                ProgressEvent::DiskConvertProgress {
                    done_bytes,
                    total_bytes,
                } => Some((*done_bytes, *total_bytes)),
                _ => None,
            })
            .collect();
        assert_eq!(
            points,
            vec![(40, 100), (60, 300), (120, 300), (350, 400), (400, 400)],
            "the combined progress must interleave both mounts and suppress early completion"
        );
        assert!(
            !points.contains(&(300, 300)),
            "the intermediate mount completion must not report the combined total"
        );
        assert!(
            points.windows(2).all(|pair| pair[1].0 > pair[0].0
                && pair[1].1 >= pair[0].1
                && pair[1].0 <= pair[1].1),
            "combined progress must grow monotonically: {points:?}"
        );
        assert_eq!(
            points.iter().filter(|(done, total)| done == total).count(),
            1,
            "only the final combined progress may report completion: {points:?}"
        );
        assert_eq!(
            active.load(Ordering::SeqCst),
            0,
            "every snapshot build must finish"
        );
        Ok(())
    }

    #[test]
    fn snapshot_build_concurrency_is_bounded() {
        assert_eq!(snapshot_build_concurrency(0), 1);
        assert_eq!(snapshot_build_concurrency(1), 1);
        assert!(
            snapshot_build_concurrency(100) <= MAX_SNAPSHOT_BUILD_CONCURRENCY,
            "snapshot builds must keep a bounded concurrency"
        );
        assert_eq!(
            snapshot_build_concurrency(2),
            snapshot_build_concurrency(100).min(2),
            "the mount count caps the concurrency"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn attach_bounds_actual_snapshot_build_concurrency() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let spool = spool_with_hello(directory.path())?;
        let mounts = [
            SnapshotMount::new(spool.clone(), "/snapshot-0"),
            SnapshotMount::new(spool, "/snapshot-1"),
        ];
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let (zero_tx, zero_rx) = std::sync::mpsc::channel::<()>();
        let (one_tx, one_rx) = std::sync::mpsc::channel::<()>();
        let zero_gate = Mutex::new(Some(one_rx));
        let one_gate = Mutex::new(Some(zero_rx));
        let build_active = active.clone();
        let build_peak = peak.clone();
        let builder = move |_spool: &Path,
                            target: &Path,
                            guest_path: &str,
                            _progress: &Progress|
              -> Result<()> {
            let _guard = ActiveBuild::enter(&build_active, &build_peak);
            if guest_path == "/snapshot-0" {
                signal_gate(&zero_tx)?;
                wait_gate(&zero_gate)?;
            } else {
                signal_gate(&one_tx)?;
                wait_gate(&one_gate)?;
            }
            let _ = std::fs::write(target, guest_path);
            Ok(())
        };

        let attached = attach_with_seam(
            directory.path(),
            &mounts,
            0,
            &Progress::noop(),
            Some(2),
            None,
            builder,
        )
        .await?;

        assert_eq!(
            peak.load(Ordering::SeqCst),
            2,
            "the forced concurrency must run two builds at the same time"
        );
        assert_eq!(
            active.load(Ordering::SeqCst),
            0,
            "every snapshot build must finish"
        );
        assert_eq!(
            attached
                .iter()
                .map(|snapshot| snapshot.mount.path.as_str())
                .collect::<Vec<_>>(),
            mounts
                .iter()
                .map(|mount| mount.path.as_str())
                .collect::<Vec<_>>(),
            "the result order must match the mount order"
        );
        Ok(())
    }
}
