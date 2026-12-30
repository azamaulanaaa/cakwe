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
use std::time::Instant;

use cakwe_progress::{Progress, ProgressEvent, ProgressThrottle};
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
/// reports one start, monotonic progress, and finish stream per snapshot.
/// The function removes the slot files when a build fails. The function
/// stores no bytes in the object store. A missing spool file is an error.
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
    let mut started_at: Vec<Option<Instant>> = vec![None; planned.len()];
    let mut latest: Vec<(u64, u64)> = vec![(0, 0); planned.len()];
    let mut gates: Vec<SnapshotProgressGate> = vec![SnapshotProgressGate::default(); planned.len()];

    while !pending.is_empty() || !tasks.is_empty() {
        while first_error.is_none() && tasks.len() < concurrency {
            let Some(index) = pending.pop_front() else {
                break;
            };
            let spool = planned[index].spool.clone();
            let target = planned[index].path.clone();
            let guest_path = planned[index].guest_path.clone();
            let mount_path = planned[index].mount.path.clone();
            progress.report(&ProgressEvent::SnapshotPrepareStarted {
                label: mount_path.clone(),
            });
            started_at[index] = Some(Instant::now());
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
                    report_snapshot_progress(
                        progress,
                        &planned,
                        &mut latest,
                        &mut gates,
                        index,
                        done_bytes,
                        total_bytes,
                    );
                }
            }
            joined = tasks.join_next() => {
                while let Ok((index, done_bytes, total_bytes)) = progress_receiver.try_recv() {
                    report_snapshot_progress(
                        progress,
                        &planned,
                        &mut latest,
                        &mut gates,
                        index,
                        done_bytes,
                        total_bytes,
                    );
                }
                let Some(joined) = joined else {
                    break;
                };
                let joined_index = match joined {
                    Ok((index, Ok(()))) => {
                        report_snapshot_finished(
                            progress,
                            &planned,
                            &mut started_at,
                            &latest,
                            index,
                            true,
                        );
                        Some(index)
                    }
                    Ok((index, Err(error))) => {
                        report_snapshot_finished(
                            progress,
                            &planned,
                            &mut started_at,
                            &latest,
                            index,
                            false,
                        );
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
            report_snapshot_progress(
                progress,
                &planned,
                &mut latest,
                &mut gates,
                index,
                done_bytes,
                total_bytes,
            );
        }
    }
    while let Ok((index, done_bytes, total_bytes)) = progress_receiver.try_recv() {
        report_snapshot_progress(
            progress,
            &planned,
            &mut latest,
            &mut gates,
            index,
            done_bytes,
            total_bytes,
        );
    }
    for index in 0..planned.len() {
        report_snapshot_finished(progress, &planned, &mut started_at, &latest, index, false);
    }
    if let Some((_, error)) = first_error {
        cleanup_planned(&planned);
        return Err(error);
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
///
/// The sink sends the first value, then throttled values. The final value
/// always passes so the finish event has the full total.
fn mount_progress(sender: tokio::sync::mpsc::Sender<(usize, u64, u64)>, index: usize) -> Progress {
    let gate = std::sync::Mutex::new((false, ProgressThrottle::new()));
    Progress::from_closure(move |event| {
        let ProgressEvent::DiskConvertProgress {
            done_bytes,
            total_bytes,
        } = event
        else {
            return;
        };
        if *done_bytes >= *total_bytes {
            let _ = sender.blocking_send((index, *done_bytes, *total_bytes));
            return;
        }
        let Ok(mut gate) = gate.lock() else {
            return;
        };
        let (reported_any, throttle) = &mut *gate;
        if !*reported_any || throttle.should_report(*done_bytes) {
            *reported_any = true;
            let _ = sender.blocking_send((index, *done_bytes, *total_bytes));
        }
    })
}

/// The per-snapshot gate for periodic convert progress.
#[derive(Clone, Debug, Default)]
struct SnapshotProgressGate {
    /// The byte and time gate for periodic reports.
    throttle: ProgressThrottle,
    /// True after the first progress report of the snapshot.
    reported_any: bool,
}

/// Record and report one snapshot convert progress value.
///
/// The function always updates the latest value. The function reports the
/// first value and then only throttled values below the total. The finish
/// event owns completion.
fn report_snapshot_progress(
    progress: &Progress,
    planned: &[PlannedSnapshot],
    latest: &mut [(u64, u64)],
    gates: &mut [SnapshotProgressGate],
    index: usize,
    done_bytes: u64,
    total_bytes: u64,
) {
    let Some(slot) = latest.get_mut(index) else {
        return;
    };
    let total = total_bytes.max(slot.1);
    let done = done_bytes.min(total).max(slot.0);
    *slot = (done, total);
    if done >= total {
        return;
    }
    let Some(gate) = gates.get_mut(index) else {
        return;
    };
    if !gate.reported_any || gate.throttle.should_report(done) {
        gate.reported_any = true;
        let Some(snapshot) = planned.get(index) else {
            return;
        };
        progress.report(&ProgressEvent::SnapshotPrepareProgress {
            label: snapshot.mount.path.clone(),
            done_bytes: done,
            total_bytes: total,
        });
    }
}

/// Report one finished snapshot preparation.
fn report_snapshot_finished(
    progress: &Progress,
    planned: &[PlannedSnapshot],
    started_at: &mut [Option<Instant>],
    latest: &[(u64, u64)],
    index: usize,
    completed: bool,
) {
    let Some(started) = started_at.get_mut(index).and_then(Option::take) else {
        return;
    };
    let Some(snapshot) = planned.get(index) else {
        return;
    };
    let (done_bytes, total_bytes) = latest.get(index).copied().unwrap_or((0, 0));
    progress.report(&ProgressEvent::SnapshotPrepareFinished {
        label: snapshot.mount.path.clone(),
        done_bytes,
        total_bytes,
        elapsed: started.elapsed(),
        completed,
    });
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
    async fn attach_reports_prepare_start_and_finish() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let spool = spool_with_hello(directory.path())?;
        let mounts = [SnapshotMount::new(spool, "/data")];
        let seen = Arc::new(Mutex::new(Vec::<ProgressEvent>::new()));
        let recorded = seen.clone();
        let progress = Progress::from_closure(move |event| {
            if let Ok(mut events) = recorded.lock() {
                events.push(event.clone());
            }
        });

        let attached = attach(directory.path(), &mounts, 0, &progress).await?;

        assert_eq!(attached.len(), 1);
        let events = match seen.lock() {
            Ok(events) => events.clone(),
            Err(_) => return Err(std::io::Error::other("the progress lock is poisoned").into()),
        };
        let started = events.iter().position(|event| {
            matches!(
                event,
                ProgressEvent::SnapshotPrepareStarted { label } if label == "/data"
            )
        });
        let finished = events.iter().position(|event| {
            matches!(
                event,
                ProgressEvent::SnapshotPrepareFinished {
                    label,
                    done_bytes,
                    total_bytes,
                    completed: true,
                    ..
                } if label == "/data" && *done_bytes == *total_bytes && *total_bytes > 0
            )
        });
        let started =
            started.ok_or_else(|| std::io::Error::other("the snapshot prepare start must fire"))?;
        let finished = finished
            .ok_or_else(|| std::io::Error::other("the snapshot prepare finish must fire"))?;
        assert!(
            started < finished,
            "the snapshot prepare start must come before its finish: {events:?}"
        );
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
    async fn attach_reports_prepare_progress_per_snapshot() -> Result<()> {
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
        let mut points: Vec<(String, u64, u64)> = Vec::new();
        let mut started: Vec<String> = Vec::new();
        let mut finished: Vec<(String, u64, u64, bool)> = Vec::new();
        for event in &events {
            match event {
                ProgressEvent::SnapshotPrepareStarted { label } => {
                    started.push(label.clone());
                }
                ProgressEvent::SnapshotPrepareProgress {
                    label,
                    done_bytes,
                    total_bytes,
                } => {
                    points.push((label.clone(), *done_bytes, *total_bytes));
                }
                ProgressEvent::SnapshotPrepareFinished {
                    label,
                    done_bytes,
                    total_bytes,
                    completed,
                    ..
                } => {
                    finished.push((label.clone(), *done_bytes, *total_bytes, *completed));
                }
                ProgressEvent::DiskConvertProgress { .. } => {
                    return Err(std::io::Error::other(
                        "snapshot attach must report prepare progress, not disk convert progress",
                    )
                    .into());
                }
                _ => {}
            }
        }
        started.sort();
        assert_eq!(
            started,
            vec![
                "/progress-0".to_owned(),
                "/progress-1".to_owned(),
                "/progress-2".to_owned(),
            ],
            "each snapshot must report one start before it builds"
        );
        for label in ["/progress-0", "/progress-1", "/progress-2"] {
            let label_points: Vec<(u64, u64)> = points
                .iter()
                .filter(|(event_label, _, _)| event_label == label)
                .map(|(_, done, total)| (*done, *total))
                .collect();
            assert!(
                label_points.windows(2).all(|pair| pair[1].0 > pair[0].0
                    && pair[1].1 >= pair[0].1
                    && pair[1].0 <= pair[1].1),
                "progress for {label} must grow monotonically: {label_points:?}"
            );
            assert!(
                label_points.iter().all(|(done, total)| done < total),
                "progress for {label} must stop before the total: {label_points:?}"
            );
            let start_index = events
                .iter()
                .position(|event| {
                    matches!(
                        event,
                        ProgressEvent::SnapshotPrepareStarted { label: event_label }
                            if event_label == label
                    )
                })
                .ok_or_else(|| std::io::Error::other("each snapshot must report a start"))?;
            let finish_index = events
                .iter()
                .position(|event| {
                    matches!(
                        event,
                        ProgressEvent::SnapshotPrepareFinished { label: event_label, .. }
                            if event_label == label
                    )
                })
                .ok_or_else(|| std::io::Error::other("each snapshot must report a finish"))?;
            assert!(
                start_index < finish_index,
                "the start of {label} must come before its finish"
            );
        }
        assert_eq!(
            points,
            vec![
                ("/progress-0".to_owned(), 40, 100),
                ("/progress-1".to_owned(), 20, 200),
                ("/progress-2".to_owned(), 50, 100),
            ],
            "each mount must report its own convert progress"
        );
        let mut finished_labels: Vec<String> = finished
            .iter()
            .map(|(label, _, _, _)| label.clone())
            .collect();
        finished_labels.sort();
        assert_eq!(
            finished_labels,
            vec![
                "/progress-0".to_owned(),
                "/progress-1".to_owned(),
                "/progress-2".to_owned(),
            ],
            "every snapshot must report one finish"
        );
        for (label, done, total, completed) in &finished {
            assert!(*completed, "the finish of {label} must report success");
            assert_eq!(done, total, "the finish of {label} must carry the total");
        }
        assert_eq!(
            active.load(Ordering::SeqCst),
            0,
            "every snapshot build must finish"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn attach_throttles_many_small_progress_values() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let spool = spool_with_hello(directory.path())?;
        let mounts = [SnapshotMount::new(spool, "/data")];
        let seen = Arc::new(Mutex::new(Vec::<ProgressEvent>::new()));
        let recorded = seen.clone();
        let progress = Progress::from_closure(move |event| {
            if let Ok(mut events) = recorded.lock() {
                events.push(event.clone());
            }
        });
        let builder = move |_spool: &Path,
                            _target: &Path,
                            _guest_path: &str,
                            build_progress: &Progress|
              -> Result<()> {
            for done in 1..=1000_u64 {
                build_progress.report(&ProgressEvent::DiskConvertProgress {
                    done_bytes: done,
                    total_bytes: 1_000_000,
                });
            }
            build_progress.report(&ProgressEvent::DiskConvertProgress {
                done_bytes: 1_000_000,
                total_bytes: 1_000_000,
            });
            Ok(())
        };

        let attached =
            attach_with_seam(directory.path(), &mounts, 0, &progress, None, None, builder).await?;

        assert_eq!(attached.len(), 1);
        let events = match seen.lock() {
            Ok(events) => events.clone(),
            Err(_) => return Err(std::io::Error::other("the progress lock is poisoned").into()),
        };
        let progress_count = events
            .iter()
            .filter(|event| matches!(event, ProgressEvent::SnapshotPrepareProgress { .. }))
            .count();
        assert!(
            (1..=10).contains(&progress_count),
            "many small values must emit bounded progress events: {progress_count}"
        );
        let finished = events.iter().any(|event| {
            matches!(
                event,
                ProgressEvent::SnapshotPrepareFinished {
                    label,
                    done_bytes,
                    total_bytes,
                    completed: true,
                    ..
                } if label == "/data"
                    && *done_bytes == 1_000_000
                    && *total_bytes == 1_000_000
            )
        });
        assert!(
            finished,
            "the final value must still reach the finish event: {events:?}"
        );
        Ok(())
    }

    #[expect(
        clippy::panic,
        reason = "the test needs one snapshot task to panic so JoinSet returns a JoinError"
    )]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn attach_reports_one_finish_per_snapshot_after_a_panic() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let spool = spool_with_hello(directory.path())?;
        let mounts = [
            SnapshotMount::new(spool.clone(), "/panic"),
            SnapshotMount::new(spool, "/ok"),
        ];
        let seen = Arc::new(Mutex::new(Vec::<ProgressEvent>::new()));
        let recorded = seen.clone();
        let progress = Progress::from_closure(move |event| {
            if let Ok(mut events) = recorded.lock() {
                events.push(event.clone());
            }
        });
        let (panic_started_tx, panic_started_rx) = std::sync::mpsc::channel::<()>();
        let (release_ok_tx, release_ok_rx) = std::sync::mpsc::channel::<()>();
        let ok_gate = Mutex::new(Some(release_ok_rx));
        let builder = move |_spool: &Path,
                            _target: &Path,
                            guest_path: &str,
                            build_progress: &Progress|
              -> Result<()> {
            if guest_path == "/panic" {
                signal_gate(&panic_started_tx)?;
                std::panic::panic_any("snapshot build panic");
            }
            wait_gate(&ok_gate)?;
            build_progress.report(&ProgressEvent::DiskConvertProgress {
                done_bytes: 10,
                total_bytes: 100,
            });
            build_progress.report(&ProgressEvent::DiskConvertProgress {
                done_bytes: 100,
                total_bytes: 100,
            });
            Ok(())
        };
        let directory_path = directory.path().to_path_buf();
        let task_mounts = mounts.to_vec();
        let task = tokio::spawn(async move {
            attach_with_seam(
                &directory_path,
                &task_mounts,
                0,
                &progress,
                Some(2),
                None,
                builder,
            )
            .await
        });

        panic_started_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|error| {
                std::io::Error::other(format!("the panicking snapshot did not start: {error}"))
            })?;
        tokio::time::sleep(Duration::from_millis(100)).await;
        signal_gate(&release_ok_tx)?;
        let joined = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .map_err(|_| std::io::Error::other("the attach task did not finish"))?
            .map_err(|error| std::io::Error::other(format!("the attach task failed: {error}")))?;
        assert!(joined.is_err(), "a panicking snapshot must fail the attach");

        let events = match seen.lock() {
            Ok(events) => events.clone(),
            Err(_) => return Err(std::io::Error::other("the progress lock is poisoned").into()),
        };
        let mut finishes: Vec<(String, bool)> = Vec::new();
        for event in &events {
            if let ProgressEvent::SnapshotPrepareFinished {
                label, completed, ..
            } = event
            {
                finishes.push((label.clone(), *completed));
            }
        }
        assert_eq!(
            finishes
                .iter()
                .filter(|(label, _)| label == "/panic")
                .count(),
            1,
            "the panicking snapshot must report one finish: {events:?}"
        );
        assert_eq!(
            finishes.iter().filter(|(label, _)| label == "/ok").count(),
            1,
            "the successful snapshot must report one finish: {events:?}"
        );
        assert!(
            finishes
                .iter()
                .any(|(label, completed)| label == "/panic" && !*completed),
            "the panicking snapshot must finish incomplete: {events:?}"
        );
        assert!(
            finishes
                .iter()
                .any(|(label, completed)| label == "/ok" && *completed),
            "the successful snapshot must finish complete: {events:?}"
        );
        let ok_finish = events
            .iter()
            .position(|event| {
                matches!(
                    event,
                    ProgressEvent::SnapshotPrepareFinished {
                        label,
                        completed: true,
                        ..
                    } if label == "/ok"
                )
            })
            .ok_or_else(|| std::io::Error::other("the /ok finish must exist"))?;
        assert!(
            !events.iter().skip(ok_finish + 1).any(|event| {
                matches!(
                    event,
                    ProgressEvent::SnapshotPrepareProgress { label, .. } if label == "/ok"
                )
            }),
            "no progress event for /ok may follow its finish: {events:?}"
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
