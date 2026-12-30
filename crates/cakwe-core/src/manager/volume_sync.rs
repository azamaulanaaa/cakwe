//! Background volume sync between jobs.
//!
//! The manager keeps one stable local copy per named volume. A
//! finished job tries to remove the session hard link to the copy and
//! hands the copy and the volume lock to a background sync task. When
//! the removal succeeds, the stable local copy is the only link to
//! the inode. A compaction that replaces the stable path then releases
//! the old inode at once and lowers the peak temporary disk use. A
//! failed removal logs a warning and does not stop the sync. The link
//! stays until the session tempdir cleanup. The task writes a dirty
//! marker beside the copy. The task then compacts eligible standalone
//! snapshot-free qcow2 mappings, compresses the qcow2 input, and
//! uploads it to the store. A successful sync deletes the local copy
//! and the marker. A failed sync keeps the local copy and the marker.
//! The registry tracks each volume as hot, syncing, or dirty. The
//! registry also records the last sync outcome of a syncing volume.
//! Attach, export, and remove each cancel a running sync first.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use crate::disk::{DiskCache, DiskError};
use cakwe_progress::Progress;
use tokio::runtime::Handle;
use tokio::task::JoinHandle;

use super::volume::{VolumeLock, marker_path, remove_if_exists, write_dirty_marker};
use super::{INTERRUPT_CONFIRM_WINDOW, InterruptAction, InterruptSignal, InterruptStage};
use crate::resource::VolumeName;

/// The wait step between two checks for a taken sync handle.
const CANCEL_WAIT_STEP: Duration = Duration::from_millis(2);

/// The most checks for a taken sync handle before `cancel_sync` gives up.
const CANCEL_WAIT_ATTEMPTS: usize = 500;

/// The lifecycle state of one named volume in this process.
///
/// The registry keeps the state in memory only. A process restart
/// forgets every state. The marker file and the local copy on disk
/// carry the dirty fact across a restart.
#[derive(Debug)]
enum VolumeState {
    /// A session has the volume attached. The session holds the lock.
    Hot,
    /// A background task uploads the local copy to the store.
    /// The task holds the lock.
    Syncing(SyncingVolume),
    /// The local copy is the newest truth. The store copy is stale.
    Dirty,
}

/// One running background sync.
///
/// The task handle is `None` while the sync starts. The handle is
/// also `None` while `cancel_sync` or the grace join owns the task.
/// The cancel flag stops the compaction and compression phases of the
/// sync. The outcome is `Some` after the task records its end. The task
/// records the outcome before the task returns.
#[derive(Debug)]
struct SyncingVolume {
    /// The running task, when neither `cancel_sync` nor the grace join
    /// owns it.
    task: Option<JoinHandle<()>>,
    /// The flag that stops the compaction and compression phases.
    cancelled: Arc<AtomicBool>,
    /// The recorded outcome, when the task recorded its end.
    outcome: Option<SyncOutcome>,
}

/// The result of one background sync task.
#[derive(Debug)]
pub(crate) enum SyncOutcome {
    /// The task published the local copy to the store.
    /// The task deleted the local copy and the dirty marker.
    Synced,
    /// The task stopped before it published anything.
    /// An explicit cancel or a shutdown grace timeout is the source.
    /// The local copy and the marker stay for a later retry.
    Cancelled,
    /// The task failed. The local copy stays the newest truth.
    /// The local copy and the marker stay for a later retry.
    Failed(DiskError),
}

/// The pre-attach state of one volume, without the sync task.
///
/// A snapshot resumes after a session that does not save.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum VolumeSnapshot {
    /// The local copy is the newest truth.
    Dirty,
}

/// The in-memory lifecycle registry of the named volumes.
///
/// One registry serves one manager. Clones share one state map.
#[derive(Clone, Debug)]
pub(crate) struct VolumeRegistry {
    states: Arc<Mutex<HashMap<VolumeName, VolumeState>>>,
    /// The shutdown latch. A set flag cancels each sync when it starts.
    cancel_on_start: Arc<AtomicBool>,
}

/// Run one background sync and return its outcome.
///
/// The function writes the dirty marker beside the local copy. The
/// function then uploads the copy to the store. A success deletes
/// the local copy and the marker. A failure keeps both files. An
/// explicit cancel before publish keeps both files too. The function
/// sends volume compact, save, and cancellation progress to `progress`.
async fn run_sync(
    cache: DiskCache,
    stable_path: &std::path::Path,
    cancelled: Arc<AtomicBool>,
    progress: Progress,
) -> SyncOutcome {
    if let Err(source) = write_dirty_marker(stable_path) {
        return SyncOutcome::Failed(DiskError::Io(source));
    }
    let cache = cache.progress(progress);
    match cache.save_cancellable(stable_path, cancelled.clone()).await {
        Ok(_) => match remove_synced_copy(stable_path) {
            Ok(()) => SyncOutcome::Synced,
            Err(source) => SyncOutcome::Failed(DiskError::Io(source)),
        },
        Err(_) if cancelled.load(Ordering::SeqCst) => SyncOutcome::Cancelled,
        Err(source) => SyncOutcome::Failed(source),
    }
}

/// Remove the local copy and the dirty marker after a sync success.
///
/// # Errors
///
/// Returns the io error of the first failed removal.
fn remove_synced_copy(stable_path: &std::path::Path) -> std::io::Result<()> {
    fn io_error(error: crate::Error) -> std::io::Error {
        match error {
            crate::Error::Host(crate::error::HostError::Io(source)) => source,
            other => std::io::Error::other(other.to_string()),
        }
    }
    remove_if_exists(stable_path).map_err(io_error)?;
    remove_if_exists(&marker_path(stable_path)).map_err(io_error)
}

impl VolumeRegistry {
    /// Create an empty registry.
    pub(crate) fn new() -> Self {
        Self {
            states: Arc::new(Mutex::new(HashMap::new())),
            cancel_on_start: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Return the snapshot of `name`, or `None` for a new volume.
    ///
    /// A hot state reads as `None`. A syncing state reads as dirty.
    /// The caller holds the volume lock, so no sync writes the local
    /// copy during the call.
    pub(crate) fn snapshot(&self, name: &VolumeName) -> Option<VolumeSnapshot> {
        let states = self.lock_states();
        match states.get(name) {
            Some(VolumeState::Dirty | VolumeState::Syncing(_)) => Some(VolumeSnapshot::Dirty),
            _ => None,
        }
    }

    /// Mark `name` as attached to a running session.
    pub(crate) fn mark_hot(&self, name: &VolumeName) {
        self.lock_states().insert(name.clone(), VolumeState::Hot);
    }

    /// Mark `name` dirty. The local copy is the newest truth.
    ///
    /// Export calls the function after it loads the copy from the
    /// store into the stable path. The function replaces any
    /// existing state of `name`.
    pub(crate) fn mark_dirty(&self, name: &VolumeName) {
        self.lock_states().insert(name.clone(), VolumeState::Dirty);
    }

    /// Restore the state of `name` after a session that does not save.
    ///
    /// The function acts only when the state is hot. A `None`
    /// snapshot removes the entry. The next attach then loads the
    /// volume from the store. A poisoned lock skips the restore.
    /// The next registry access panics on the poisoned lock.
    pub(crate) fn restore(&self, name: &VolumeName, resume: Option<VolumeSnapshot>) {
        let Ok(mut states) = self.states.lock() else {
            return;
        };
        if !matches!(states.get(name), Some(VolumeState::Hot)) {
            return;
        }
        match resume {
            Some(VolumeSnapshot::Dirty) => {
                states.insert(name.clone(), VolumeState::Dirty);
            }
            None => {
                states.remove(name);
            }
        }
    }

    /// Forget the state of `name`.
    pub(crate) fn forget(&self, name: &VolumeName) {
        self.lock_states().remove(name);
    }

    /// Start the background sync of one volume.
    ///
    /// The caller tries to remove the session hard link first. When the
    /// removal succeeds, the stable local copy is the only link to the
    /// inode. The function inserts the syncing state. It spawns the
    /// task on `handle` and stores the task handle. The task owns `lock`
    /// until it ends. The task writes the dirty marker at its start.
    /// The task records its outcome in the state before it returns. A
    /// successful task deletes the local copy and the marker. The
    /// function sends progress events to `progress`. A set shutdown
    /// latch makes the new task start cancelled.
    pub(crate) fn begin_sync(
        &self,
        handle: &Handle,
        name: VolumeName,
        cache: DiskCache,
        stable_path: PathBuf,
        lock: VolumeLock,
        progress: Progress,
    ) {
        let cancelled = Arc::new(AtomicBool::new(false));
        {
            let mut states = self.lock_states();
            cancelled.store(
                self.cancel_on_start.load(Ordering::SeqCst),
                Ordering::SeqCst,
            );
            states.insert(
                name.clone(),
                VolumeState::Syncing(SyncingVolume {
                    task: None,
                    cancelled: cancelled.clone(),
                    outcome: None,
                }),
            );
        }
        let registry = self.clone();
        let task_name = name.clone();
        let task_cancelled = cancelled.clone();
        let task = handle.spawn(async move {
            let _lock = lock;
            let outcome = run_sync(cache, &stable_path, task_cancelled, progress).await;
            registry.complete_sync(&task_name, outcome);
        });
        let mut task = Some(task);
        {
            let mut states = self.lock_states();
            match states.get_mut(&name) {
                Some(VolumeState::Syncing(syncing)) if syncing.task.is_none() => {
                    syncing.task = task.take();
                }
                _ => {}
            }
        }
        if let Some(task) = task {
            // The entry changed before the handle landed. The sync
            // must not run without a registry owner.
            task.abort();
        }
    }

    /// Cancel the running sync of `name`, when one runs.
    ///
    /// The function sets the cancel flag and aborts the task. It
    /// waits for the task to stop. The local copy stays the newest
    /// truth after the call. A volume with no running sync keeps its
    /// state.
    pub(crate) async fn cancel_sync(&self, name: &VolumeName) {
        // One take attempt inside the lock. The guard ends with the
        // block, before any await.
        enum Take {
            Taken(Arc<AtomicBool>, JoinHandle<()>),
            Busy,
            Empty,
        }
        let mut attempts = 0_usize;
        let (cancelled, task) = loop {
            let step = {
                let mut states = self.lock_states();
                match states.get_mut(name) {
                    Some(VolumeState::Syncing(syncing)) => {
                        if let Some(task) = syncing.task.take() {
                            Take::Taken(syncing.cancelled.clone(), task)
                        } else {
                            Take::Busy
                        }
                    }
                    _ => Take::Empty,
                }
            };
            match step {
                Take::Taken(cancelled, task) => break (cancelled, Some(task)),
                Take::Empty => return,
                Take::Busy => {
                    if attempts >= CANCEL_WAIT_ATTEMPTS {
                        return;
                    }
                    attempts += 1;
                    tokio::time::sleep(CANCEL_WAIT_STEP).await;
                }
            }
        };
        cancelled.store(true, Ordering::SeqCst);
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
        // A task that already recorded a synced outcome cleared its
        // entry in `take_recorded_outcome`. Any other recorded
        // outcome settles as dirty there. A task with no recorded
        // outcome stopped at the abort. That state is dirty too.
        let _recorded = self.take_recorded_outcome(name);
        let mut states = self.lock_states();
        if matches!(states.get(name), Some(VolumeState::Syncing(_))) {
            states.insert(name.clone(), VolumeState::Dirty);
        }
    }

    /// Cancel every running sync and cancel each later sync at its start.
    ///
    /// The function sets the shutdown latch. The call sets the cancel
    /// flag of each running task and aborts the task. A later call to
    /// [`Self::begin_sync`] starts cancelled. The function keeps the
    /// state entry for the join to settle.
    pub(crate) fn cancel_all_syncs(&self) {
        self.cancel_on_start.store(true, Ordering::SeqCst);
        let states = self.lock_states();
        for state in states.values() {
            if let VolumeState::Syncing(syncing) = state {
                syncing.cancelled.store(true, Ordering::SeqCst);
                if let Some(task) = &syncing.task {
                    task.abort();
                }
            }
        }
    }

    /// Return the number of volumes with a sync still in progress.
    ///
    /// A sync is in progress while the task has recorded no outcome.
    pub(crate) fn running_save_count(&self) -> usize {
        let states = self.lock_states();
        states
            .values()
            .filter(
                |state| matches!(state, VolumeState::Syncing(syncing) if syncing.outcome.is_none()),
            )
            .count()
    }

    /// Return the names of the volumes with a sync still in progress.
    ///
    /// A sync is in progress while the task has recorded no outcome.
    /// The result holds each name once, in name order.
    pub(crate) fn running_sync_names(&self) -> Vec<VolumeName> {
        let states = self.lock_states();
        let mut names: Vec<VolumeName> = states
            .iter()
            .filter(|(_, state)| {
                matches!(state, VolumeState::Syncing(syncing) if syncing.outcome.is_none())
            })
            .map(|(name, _)| name.clone())
            .collect();
        names.sort_by(|left, right| left.as_str().cmp(right.as_str()));
        names
    }

    /// Wait for the running syncs, at most `grace` for all of them.
    ///
    /// The function drains the outcomes that the tasks already
    /// recorded. The function then waits for each live task against
    /// one deadline at the end of `grace`. A task that outruns the
    /// deadline reads as cancelled. The function sets the cancel flag
    /// of each outrunning task and aborts the task. A recorded
    /// outcome wins over the cancel reading. A sync that starts later
    /// is absent from the result. A sync that `cancel_sync` already
    /// owns is absent too. A task that stops without a recorded
    /// outcome reads as failed.
    pub(crate) async fn join_syncs_with_grace(
        &self,
        grace: Duration,
    ) -> Vec<(VolumeName, SyncOutcome)> {
        let deadline = tokio::time::Instant::now() + grace;
        self.join_syncs_inner(Some(deadline), None).await
    }

    /// Wait for the running syncs with interrupt control.
    ///
    /// The wait has no deadline. The saves run to their end. The
    /// first interrupt warns. A second interrupt within the
    /// confirmation window cancels each save that still runs. An
    /// interrupt at or after the window warns again and starts a new
    /// window. A terminate signal cancels each save at once with no
    /// warning. A closed interrupt channel counts as no further
    /// signal.
    pub(crate) async fn join_syncs_with_interrupts(
        &self,
        interrupts: &mut tokio::sync::mpsc::UnboundedReceiver<InterruptSignal>,
    ) -> Vec<(VolumeName, SyncOutcome)> {
        self.join_syncs_inner(None, Some(InterruptReceiver::Signals(interrupts)))
            .await
    }

    /// Wait for the running syncs with legacy unit interrupt control.
    ///
    /// Each unit value counts as [`InterruptSignal::Interrupt`]. See
    /// [`VolumeRegistry::join_syncs_with_interrupts`] for the wait
    /// contract.
    pub(crate) async fn join_syncs_with_unit_interrupts(
        &self,
        interrupts: &mut tokio::sync::mpsc::UnboundedReceiver<()>,
    ) -> Vec<(VolumeName, SyncOutcome)> {
        self.join_syncs_inner(None, Some(InterruptReceiver::Units(interrupts)))
            .await
    }

    /// Wait for the running syncs after a confirmed shutdown.
    ///
    /// The function drains recorded outcomes, then cancels each task
    /// that still runs at once. A task that already recorded an outcome
    /// keeps that outcome. A later sync starts cancelled through the
    /// shutdown latch.
    pub(crate) async fn join_syncs_confirmed(&self) -> Vec<(VolumeName, SyncOutcome)> {
        self.join_syncs_inner(None, Some(InterruptReceiver::Confirmed))
            .await
    }

    /// Wait for the running syncs and return the outcomes.
    ///
    /// A deadline cancels each task that outruns it. An interrupt
    /// channel with no deadline waits for each task to its end.
    async fn join_syncs_inner(
        &self,
        deadline: Option<tokio::time::Instant>,
        mut interrupts: Option<InterruptReceiver<'_>>,
    ) -> Vec<(VolumeName, SyncOutcome)> {
        let mut outcomes = Vec::new();
        let recorded: Vec<VolumeName> = {
            let states = self.lock_states();
            states
                .iter()
                .filter(|(_, state)| {
                    matches!(state, VolumeState::Syncing(syncing) if syncing.outcome.is_some())
                })
                .map(|(name, _)| name.clone())
                .collect()
        };
        for name in recorded {
            if let Some(outcome) = self.take_recorded_outcome(&name) {
                outcomes.push((name, outcome));
            }
        }

        let mut tasks: Vec<(VolumeName, Arc<AtomicBool>, JoinHandle<()>)> = Vec::new();
        {
            let mut states = self.lock_states();
            for (name, state) in states.iter_mut() {
                if let VolumeState::Syncing(syncing) = state
                    && let Some(task) = syncing.task.take()
                {
                    tasks.push((name.clone(), syncing.cancelled.clone(), task));
                }
            }
        }
        let mut unfinished: Vec<(VolumeName, Arc<AtomicBool>, JoinHandle<()>)> = Vec::new();
        let mut stage = InterruptStage::new();
        let mut grace_active = deadline.is_some();
        let mut force_cancel = matches!(interrupts.as_ref(), Some(InterruptReceiver::Confirmed));
        for (name, cancelled, mut task) in tasks {
            if force_cancel {
                unfinished.push((name, cancelled, task));
                continue;
            }
            let joined: Option<Result<(), tokio::task::JoinError>> = loop {
                let received = if grace_active && let Some(deadline) = deadline {
                    tokio::select! {
                        joined = tokio::time::timeout_at(deadline, &mut task) => {
                            break joined.ok();
                        }
                        signal = recv_interrupt(&mut interrupts) => signal,
                    }
                } else {
                    tokio::select! {
                        joined = &mut task => break Some(joined),
                        signal = recv_interrupt(&mut interrupts) => signal,
                    }
                };
                let Some(signal) = received else {
                    continue;
                };
                match note_interrupt_signal(&mut stage, signal, &mut grace_active) {
                    InterruptAction::Warn => {}
                    InterruptAction::Confirm => {
                        force_cancel = true;
                        break None;
                    }
                }
            };
            let Some(joined) = joined else {
                unfinished.push((name, cancelled, task));
                continue;
            };
            if let Some(outcome) = self.take_recorded_outcome(&name) {
                outcomes.push((name, outcome));
                continue;
            }
            let outcome = match joined {
                Ok(()) => SyncOutcome::Failed(DiskError::Io(std::io::Error::other(
                    "the volume sync task ended without an outcome",
                ))),
                Err(_) if cancelled.load(Ordering::SeqCst) => SyncOutcome::Cancelled,
                Err(source) => SyncOutcome::Failed(DiskError::Io(std::io::Error::other(format!(
                    "the volume sync task stopped before it finished: {source}"
                )))),
            };
            {
                let mut states = self.lock_states();
                if matches!(states.get(&name), Some(VolumeState::Syncing(_))) {
                    states.insert(name.clone(), VolumeState::Dirty);
                }
            }
            outcomes.push((name, outcome));
        }
        for (name, cancelled, task) in unfinished {
            cancelled.store(true, Ordering::SeqCst);
            task.abort();
            let _ = task.await;
            if let Some(outcome) = self.take_recorded_outcome(&name) {
                outcomes.push((name, outcome));
                continue;
            }
            {
                let mut states = self.lock_states();
                if matches!(states.get(&name), Some(VolumeState::Syncing(_))) {
                    states.insert(name.clone(), VolumeState::Dirty);
                }
            }
            outcomes.push((name, SyncOutcome::Cancelled));
        }
        outcomes
    }

    /// Record the end of the sync of `name`.
    ///
    /// The function stores the outcome in the syncing state. The
    /// state stays syncing until a drain settles it. A drain clears
    /// the entry after a synced outcome. A drain sets dirty after
    /// each other outcome. The function changes only a `Syncing`
    /// state.
    fn complete_sync(&self, name: &VolumeName, outcome: SyncOutcome) {
        let mut states = self.lock_states();
        if let Some(VolumeState::Syncing(syncing)) = states.get_mut(name) {
            syncing.outcome = Some(outcome);
        }
    }

    /// Take the recorded outcome of `name` and settle its state.
    ///
    /// A synced outcome removes the registry entry. Each other
    /// outcome sets the dirty state. The function returns `None`
    /// when no outcome is recorded.
    fn take_recorded_outcome(&self, name: &VolumeName) -> Option<SyncOutcome> {
        let mut states = self.lock_states();
        let (outcome, synced) = {
            let state = states.get_mut(name)?;
            let VolumeState::Syncing(syncing) = state else {
                return None;
            };
            let outcome = syncing.outcome.take()?;
            let synced = matches!(outcome, SyncOutcome::Synced);
            (outcome, synced)
        };
        if synced {
            states.remove(name);
        } else if matches!(states.get(name), Some(VolumeState::Syncing(_))) {
            states.insert(name.clone(), VolumeState::Dirty);
        }
        Some(outcome)
    }

    /// Lock the state map.
    ///
    /// A poisoned lock is a fatal bug. The function panics on poison.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal; a poisoned volume registry must not drop state changes silently"
    )]
    fn lock_states(&self) -> MutexGuard<'_, HashMap<VolumeName, VolumeState>> {
        self.states.lock().expect("volume registry lock poisoned")
    }
}

/// One interrupt channel that feeds the save wait.
enum InterruptReceiver<'a> {
    /// Explicit interrupt signal values.
    Signals(&'a mut tokio::sync::mpsc::UnboundedReceiver<InterruptSignal>),
    /// Legacy unit values. Each unit value counts as [`InterruptSignal::Interrupt`].
    Units(&'a mut tokio::sync::mpsc::UnboundedReceiver<()>),
    /// A confirmed shutdown. The wait cancels each save at once.
    Confirmed,
}

/// Wait for one interrupt signal.
///
/// Return `None` when the channel closes. The function then drops the
/// receiver. A missing receiver waits forever.
async fn recv_interrupt(interrupts: &mut Option<InterruptReceiver<'_>>) -> Option<InterruptSignal> {
    match interrupts {
        Some(InterruptReceiver::Signals(receiver)) => {
            let signal = receiver.recv().await;
            if signal.is_none() {
                *interrupts = None;
            }
            signal
        }
        Some(InterruptReceiver::Units(receiver)) => {
            let signal = receiver.recv().await;
            if signal.is_none() {
                *interrupts = None;
                return None;
            }
            Some(InterruptSignal::Interrupt)
        }
        Some(InterruptReceiver::Confirmed) | None => {
            std::future::pending::<Option<InterruptSignal>>().await
        }
    }
}

/// Apply one interrupt signal to the save wait.
///
/// A warning signal removes the grace deadline and logs one warning
/// with the `interrupt` field. The client UI layer skips the line
/// while its animated countdown bar is visible. A confirming signal
/// forces cancellation.
fn note_interrupt_signal(
    stage: &mut InterruptStage,
    signal: InterruptSignal,
    grace_active: &mut bool,
) -> InterruptAction {
    let action = stage.on_signal(signal);
    if action == InterruptAction::Warn {
        *grace_active = false;
        let window_seconds = INTERRUPT_CONFIRM_WINDOW.as_secs();
        tracing::warn!(
            interrupt = true,
            interrupt_window_seconds = window_seconds,
            "interrupt received, press Ctrl+C again within {window_seconds}s to cancel volume saves"
        );
    }
    action
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    assert_send_sync::<VolumeRegistry>();
};

#[cfg(test)]
mod tests {
    use crate::store::Store;
    use object_store::memory::InMemory;

    use super::*;
    use crate::error::{Error, ResourceError, Result};

    /// Write one stable file of `bytes` length in `directory`.
    fn stable_file(directory: &std::path::Path, bytes: u64) -> Result<PathBuf> {
        let path = directory.join("fixture.qcow2");
        let file = std::fs::File::create(&path)?;
        file.set_len(bytes)?;
        Ok(path)
    }

    #[test]
    fn a_new_volume_has_no_snapshot() -> Result<()> {
        let registry = VolumeRegistry::new();
        let name: VolumeName = "fixture".parse()?;

        assert_eq!(registry.snapshot(&name), None, "a new volume has no state");

        Ok(())
    }

    #[test]
    fn restore_replaces_hot_with_the_snapshot() -> Result<()> {
        let registry = VolumeRegistry::new();
        let name: VolumeName = "fixture".parse()?;

        registry.mark_hot(&name);
        registry.restore(&name, Some(VolumeSnapshot::Dirty));
        assert_eq!(
            registry.snapshot(&name),
            Some(VolumeSnapshot::Dirty),
            "the restore must bring back the dirty state"
        );

        registry.mark_hot(&name);
        registry.restore(&name, None);
        assert_eq!(
            registry.snapshot(&name),
            None,
            "a missing snapshot must remove the entry"
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_finished_sync_deletes_the_local_copy_and_the_marker() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = stable_file(directory.path(), 4096)?;
        let store = Store::new(InMemory::new());
        let name: VolumeName = "fixture".parse()?;
        let locks = directory.path().join("locks");
        let lock = VolumeLock::acquire(&locks, &name)?;
        let registry = VolumeRegistry::new();
        let cache = DiskCache::new(store.clone(), name.as_str());

        registry.begin_sync(
            &tokio::runtime::Handle::current(),
            name.clone(),
            cache,
            path.clone(),
            lock,
            Progress::noop(),
        );
        let outcomes = registry
            .join_syncs_with_grace(Duration::from_secs(30))
            .await;

        assert_eq!(outcomes.len(), 1, "one sync must run");
        assert!(
            matches!(&outcomes[0].1, SyncOutcome::Synced),
            "the sync must publish the copy: {:?}",
            outcomes[0].1
        );
        assert_eq!(
            registry.snapshot(&name),
            None,
            "a finished sync must clear the registry entry"
        );
        assert!(
            store
                .has_named("volumes.fixture")
                .await
                .is_ok_and(|present| present),
            "the sync must publish the store copy"
        );
        assert!(
            !path.exists(),
            "a synced volume has no local copy after the sync"
        );
        assert!(
            !marker_path(&path).exists(),
            "a synced volume has no dirty marker after the sync"
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_sync_keeps_the_marker_and_records_the_outcome() -> Result<()> {
        let directory = tempfile::tempdir()?;
        // No stable file. The save must fail on the missing copy.
        let path = directory.path().join("fixture.qcow2");
        let store = Store::new(InMemory::new());
        let name: VolumeName = "fixture".parse()?;
        let locks = directory.path().join("locks");
        let lock = VolumeLock::acquire(&locks, &name)?;
        let registry = VolumeRegistry::new();
        let cache = DiskCache::new(store.clone(), name.as_str());

        registry.begin_sync(
            &tokio::runtime::Handle::current(),
            name.clone(),
            cache,
            path.clone(),
            lock,
            Progress::noop(),
        );
        // Wait until the task records the failure. The join call
        // below must still drain the recorded outcome.
        let mut recorded = false;
        for _ in 0..200 {
            recorded = {
                let states = registry.lock_states();
                matches!(states.get(&name), Some(VolumeState::Syncing(syncing)) if syncing.outcome.is_some())
            };
            if recorded {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            recorded,
            "the task must record the outcome before the join runs"
        );
        let outcomes = registry
            .join_syncs_with_grace(Duration::from_secs(30))
            .await;

        assert_eq!(outcomes.len(), 1, "one sync must run");
        assert!(
            matches!(&outcomes[0].1, SyncOutcome::Failed(_)),
            "a sync that fails before the join must read as failed: {:?}",
            outcomes[0].1
        );
        assert_eq!(
            registry.snapshot(&name),
            Some(VolumeSnapshot::Dirty),
            "a failed sync must leave the volume dirty"
        );
        assert!(
            marker_path(&path).exists(),
            "a failed sync must keep the dirty marker"
        );
        assert!(
            store
                .has_named("volumes.fixture")
                .await
                .is_ok_and(|present| !present),
            "a failed sync must publish nothing"
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_stopped_sync_task_reads_as_failed_in_the_grace_join() -> Result<()> {
        let registry = VolumeRegistry::new();
        let name: VolumeName = "fixture".parse()?;
        // An aborted task joins with an error. A panicked task
        // joins with an error too. Both must read as failed.
        let task = tokio::spawn(async { std::future::pending::<()>().await });
        task.abort();
        registry.lock_states().insert(
            name.clone(),
            VolumeState::Syncing(SyncingVolume {
                task: Some(task),
                cancelled: Arc::new(AtomicBool::new(false)),
                outcome: None,
            }),
        );

        let outcomes = registry
            .join_syncs_with_grace(Duration::from_secs(30))
            .await;

        assert_eq!(outcomes.len(), 1, "one sync must run");
        assert!(
            matches!(&outcomes[0].1, SyncOutcome::Failed(_)),
            "a stopped sync must read as failed: {:?}",
            outcomes[0].1
        );
        assert_eq!(
            registry.snapshot(&name),
            Some(VolumeSnapshot::Dirty),
            "a stopped sync must leave the volume dirty"
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn cancel_sync_marks_the_volume_dirty_and_publishes_nothing() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = stable_file(directory.path(), 512 * 1024 * 1024)?;
        let store = Store::new(InMemory::new());
        let name: VolumeName = "fixture".parse()?;
        let locks = directory.path().join("locks");
        let lock = VolumeLock::acquire(&locks, &name)?;
        let registry = VolumeRegistry::new();
        let cache = DiskCache::new(store.clone(), name.as_str());

        registry.begin_sync(
            &tokio::runtime::Handle::current(),
            name.clone(),
            cache,
            path.clone(),
            lock,
            Progress::noop(),
        );
        // Wait for the marker. The task writes it at its start.
        for _ in 0..200 {
            if marker_path(&path).exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        registry.cancel_sync(&name).await;

        assert_eq!(
            registry.snapshot(&name),
            Some(VolumeSnapshot::Dirty),
            "a cancelled sync must leave the local copy as the truth"
        );
        assert!(
            path.exists(),
            "a cancelled sync must keep the local copy for a later retry"
        );
        assert!(
            marker_path(&path).exists(),
            "a cancelled sync must keep the dirty marker for a later retry"
        );
        assert!(
            store
                .has_named("volumes.fixture")
                .await
                .is_ok_and(|present| !present),
            "a cancelled sync must publish nothing"
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn join_syncs_with_grace_cancels_a_sync_that_outruns_the_grace() -> Result<()> {
        let registry = VolumeRegistry::new();
        let name: VolumeName = "fixture".parse()?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn(async { std::future::pending::<()>().await });
        registry.lock_states().insert(
            name.clone(),
            VolumeState::Syncing(SyncingVolume {
                task: Some(task),
                cancelled: cancelled.clone(),
                outcome: None,
            }),
        );
        assert_eq!(
            registry.running_sync_names(),
            std::slice::from_ref(&name),
            "a sync with no recorded outcome must read as running"
        );

        let outcomes = registry
            .join_syncs_with_grace(Duration::from_millis(50))
            .await;

        assert_eq!(outcomes.len(), 1, "one sync must run");
        assert!(
            matches!(&outcomes[0].1, SyncOutcome::Cancelled),
            "a sync that outruns the grace must read as cancelled: {:?}",
            outcomes[0].1
        );
        assert!(
            cancelled.load(Ordering::SeqCst),
            "the grace join must set the cancel flag"
        );
        assert_eq!(
            registry.snapshot(&name),
            Some(VolumeSnapshot::Dirty),
            "a cancelled sync must leave the volume dirty"
        );
        assert!(
            registry.running_sync_names().is_empty(),
            "no sync may run after the grace join"
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn join_syncs_with_grace_waits_for_a_sync_inside_the_grace() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = stable_file(directory.path(), 4096)?;
        let store = Store::new(InMemory::new());
        let name: VolumeName = "fixture".parse()?;
        let locks = directory.path().join("locks");
        let lock = VolumeLock::acquire(&locks, &name)?;
        let registry = VolumeRegistry::new();
        let cache = DiskCache::new(store.clone(), name.as_str());

        registry.begin_sync(
            &tokio::runtime::Handle::current(),
            name.clone(),
            cache,
            path.clone(),
            lock,
            Progress::noop(),
        );

        let outcomes = registry.join_syncs_with_grace(Duration::from_secs(5)).await;

        assert_eq!(outcomes.len(), 1, "one sync must run");
        assert!(
            matches!(&outcomes[0].1, SyncOutcome::Synced),
            "a sync inside the grace must publish the copy: {:?}",
            outcomes[0].1
        );
        assert_eq!(
            registry.snapshot(&name),
            None,
            "a finished sync must clear the registry entry"
        );
        assert!(
            !marker_path(&path).exists(),
            "a synced volume has no dirty marker after the sync"
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn join_syncs_with_interrupts_completes_on_the_first_interrupt() -> Result<()> {
        let registry = VolumeRegistry::new();
        let name: VolumeName = "fixture".parse()?;
        let task_registry = registry.clone();
        let task_name = name.clone();
        let task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            task_registry.complete_sync(&task_name, SyncOutcome::Synced);
        });
        registry.lock_states().insert(
            name.clone(),
            VolumeState::Syncing(SyncingVolume {
                task: Some(task),
                cancelled: Arc::new(AtomicBool::new(false)),
                outcome: None,
            }),
        );
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel::<InterruptSignal>();
        let _sent = sender.send(InterruptSignal::Interrupt);

        let outcomes = tokio::time::timeout(
            Duration::from_secs(5),
            registry.join_syncs_with_interrupts(&mut receiver),
        )
        .await;

        assert!(outcomes.is_ok(), "the sync must run to its end");
        let outcomes = outcomes.unwrap_or_default();

        assert_eq!(outcomes.len(), 1, "one sync must run");
        assert!(
            matches!(&outcomes[0].1, SyncOutcome::Synced),
            "the first interrupt must not cancel the sync: {:?}",
            outcomes[0].1
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn join_syncs_with_interrupts_completes_without_a_press() -> Result<()> {
        let registry = VolumeRegistry::new();
        let name: VolumeName = "fixture".parse()?;
        let task_registry = registry.clone();
        let task_name = name.clone();
        let task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            task_registry.complete_sync(&task_name, SyncOutcome::Synced);
        });
        registry.lock_states().insert(
            name.clone(),
            VolumeState::Syncing(SyncingVolume {
                task: Some(task),
                cancelled: Arc::new(AtomicBool::new(false)),
                outcome: None,
            }),
        );
        let (_sender, mut receiver) = tokio::sync::mpsc::unbounded_channel::<InterruptSignal>();

        let outcomes = tokio::time::timeout(
            Duration::from_secs(5),
            registry.join_syncs_with_interrupts(&mut receiver),
        )
        .await;

        assert!(outcomes.is_ok(), "the sync must run to its end");
        let outcomes = outcomes.unwrap_or_default();

        assert_eq!(outcomes.len(), 1, "one sync must run");
        assert!(
            matches!(&outcomes[0].1, SyncOutcome::Synced),
            "a sync without a press must run to its end: {:?}",
            outcomes[0].1
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn join_syncs_with_interrupts_cancels_on_the_second_interrupt() -> Result<()> {
        let registry = VolumeRegistry::new();
        let name: VolumeName = "fixture".parse()?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn(async { std::future::pending::<()>().await });
        registry.lock_states().insert(
            name.clone(),
            VolumeState::Syncing(SyncingVolume {
                task: Some(task),
                cancelled: cancelled.clone(),
                outcome: None,
            }),
        );
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel::<InterruptSignal>();
        let _sent = sender.send(InterruptSignal::Interrupt);
        let _sent = sender.send(InterruptSignal::Interrupt);

        let outcomes = tokio::time::timeout(
            Duration::from_secs(5),
            registry.join_syncs_with_interrupts(&mut receiver),
        )
        .await;

        assert!(
            outcomes.is_ok(),
            "the second interrupt must cancel the wait at once"
        );
        let outcomes = outcomes.unwrap_or_default();
        assert_eq!(outcomes.len(), 1, "one sync must run");
        assert!(
            matches!(&outcomes[0].1, SyncOutcome::Cancelled),
            "the second interrupt must cancel the sync: {:?}",
            outcomes[0].1
        );
        assert!(
            cancelled.load(Ordering::SeqCst),
            "the second interrupt must set the cancel flag"
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn join_syncs_with_interrupts_cancels_at_once_on_terminate() -> Result<()> {
        let registry = VolumeRegistry::new();
        let name: VolumeName = "fixture".parse()?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn(async { std::future::pending::<()>().await });
        registry.lock_states().insert(
            name.clone(),
            VolumeState::Syncing(SyncingVolume {
                task: Some(task),
                cancelled: cancelled.clone(),
                outcome: None,
            }),
        );
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel::<InterruptSignal>();
        let _sent = sender.send(InterruptSignal::Terminate);

        let outcomes = tokio::time::timeout(
            Duration::from_secs(5),
            registry.join_syncs_with_interrupts(&mut receiver),
        )
        .await;

        assert!(
            outcomes.is_ok(),
            "one terminate signal must cancel the wait at once"
        );
        let outcomes = outcomes.unwrap_or_default();
        assert_eq!(outcomes.len(), 1, "one sync must run");
        assert!(
            matches!(&outcomes[0].1, SyncOutcome::Cancelled),
            "a terminate signal must cancel the sync: {:?}",
            outcomes[0].1
        );
        assert!(
            cancelled.load(Ordering::SeqCst),
            "a terminate signal must set the cancel flag"
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn join_syncs_with_unit_interrupts_maps_units_to_interrupts() -> Result<()> {
        let registry = VolumeRegistry::new();
        let name: VolumeName = "fixture".parse()?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn(async { std::future::pending::<()>().await });
        registry.lock_states().insert(
            name.clone(),
            VolumeState::Syncing(SyncingVolume {
                task: Some(task),
                cancelled: cancelled.clone(),
                outcome: None,
            }),
        );
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel::<()>();
        let _sent = sender.send(());
        let _sent = sender.send(());

        let outcomes = tokio::time::timeout(
            Duration::from_secs(5),
            registry.join_syncs_with_unit_interrupts(&mut receiver),
        )
        .await;

        assert!(
            outcomes.is_ok(),
            "two unit interrupts must cancel the wait at once"
        );
        let outcomes = outcomes.unwrap_or_default();
        assert_eq!(outcomes.len(), 1, "one sync must run");
        assert!(
            matches!(&outcomes[0].1, SyncOutcome::Cancelled),
            "two unit interrupts must cancel the sync: {:?}",
            outcomes[0].1
        );
        assert!(
            cancelled.load(Ordering::SeqCst),
            "two unit interrupts must set the cancel flag"
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn join_syncs_with_unit_interrupts_warns_once_and_ignores_close() -> Result<()> {
        let registry = VolumeRegistry::new();
        let name: VolumeName = "fixture".parse()?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let task_registry = registry.clone();
        let task_name = name.clone();
        let task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            task_registry.complete_sync(&task_name, SyncOutcome::Synced);
        });
        registry.lock_states().insert(
            name.clone(),
            VolumeState::Syncing(SyncingVolume {
                task: Some(task),
                cancelled: cancelled.clone(),
                outcome: None,
            }),
        );
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel::<()>();
        let _sent = sender.send(());
        drop(sender);

        let outcomes = tokio::time::timeout(
            Duration::from_secs(5),
            registry.join_syncs_with_unit_interrupts(&mut receiver),
        )
        .await;

        assert!(outcomes.is_ok(), "the sync must run to its end");
        let outcomes = outcomes.unwrap_or_default();
        assert_eq!(outcomes.len(), 1, "one sync must run");
        assert!(
            matches!(&outcomes[0].1, SyncOutcome::Synced),
            "one unit interrupt and a close must not cancel the sync: {:?}",
            outcomes[0].1
        );
        assert!(
            !cancelled.load(Ordering::SeqCst),
            "one unit interrupt and a close must not set the cancel flag"
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn join_syncs_with_interrupts_completes_when_the_channel_closes() -> Result<()> {
        let registry = VolumeRegistry::new();
        let name: VolumeName = "fixture".parse()?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let task_registry = registry.clone();
        let task_name = name.clone();
        let task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            task_registry.complete_sync(&task_name, SyncOutcome::Synced);
        });
        registry.lock_states().insert(
            name.clone(),
            VolumeState::Syncing(SyncingVolume {
                task: Some(task),
                cancelled: cancelled.clone(),
                outcome: None,
            }),
        );
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel::<InterruptSignal>();
        drop(sender);

        let outcomes = tokio::time::timeout(
            Duration::from_secs(5),
            registry.join_syncs_with_interrupts(&mut receiver),
        )
        .await;

        assert!(outcomes.is_ok(), "the sync must run to its end");
        let outcomes = outcomes.unwrap_or_default();

        assert_eq!(outcomes.len(), 1, "one sync must run");
        assert!(
            matches!(&outcomes[0].1, SyncOutcome::Synced),
            "a sync with a closed channel must run to its end: {:?}",
            outcomes[0].1
        );
        assert!(
            !cancelled.load(Ordering::SeqCst),
            "a closed channel must not set the cancel flag"
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn join_syncs_confirmed_cancels_a_running_sync() -> Result<()> {
        let registry = VolumeRegistry::new();
        let name: VolumeName = "fixture".parse()?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn(async { std::future::pending::<()>().await });
        registry.lock_states().insert(
            name.clone(),
            VolumeState::Syncing(SyncingVolume {
                task: Some(task),
                cancelled: cancelled.clone(),
                outcome: None,
            }),
        );

        let outcomes = registry.join_syncs_confirmed().await;

        assert_eq!(outcomes.len(), 1, "one sync must run");
        assert!(
            matches!(&outcomes[0].1, SyncOutcome::Cancelled),
            "a confirmed join must cancel the sync: {:?}",
            outcomes[0].1
        );
        assert_eq!(
            registry.snapshot(&name),
            Some(VolumeSnapshot::Dirty),
            "a cancelled sync must leave the volume dirty"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn cancel_all_syncs_marks_a_running_sync_cancelled() -> Result<()> {
        let registry = VolumeRegistry::new();
        let name: VolumeName = "fixture".parse()?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn(async { std::future::pending::<()>().await });
        registry.lock_states().insert(
            name.clone(),
            VolumeState::Syncing(SyncingVolume {
                task: Some(task),
                cancelled: cancelled.clone(),
                outcome: None,
            }),
        );

        registry.cancel_all_syncs();

        assert!(
            cancelled.load(Ordering::SeqCst),
            "the call must set the cancel flag of a running sync"
        );
        let outcomes = registry.join_syncs_confirmed().await;
        assert_eq!(outcomes.len(), 1, "one sync must run");
        assert!(
            matches!(&outcomes[0].1, SyncOutcome::Cancelled),
            "the running sync must settle as cancelled: {:?}",
            outcomes[0].1
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn cancel_all_syncs_cancels_a_running_real_save_and_reports_progress() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = stable_file(directory.path(), 512 * 1024 * 1024)?;
        let store = Store::new(InMemory::new());
        let name: VolumeName = "fixture".parse()?;
        let locks = directory.path().join("locks");
        let lock = VolumeLock::acquire(&locks, &name)?;
        let registry = VolumeRegistry::new();
        let cache = DiskCache::new(store.clone(), name.as_str());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = seen.clone();
        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let gate_sink = gate.clone();
        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let progress = Progress::from_closure(move |event| {
            if let Ok(mut events) = recorded.lock() {
                events.push(event.clone());
            }
            if matches!(
                event,
                cakwe_progress::ProgressEvent::VolumeSaveStarted { .. }
            ) {
                let _sent = started_tx.send(());
                let (lock, wake) = &*gate_sink;
                if let Ok(mut released) = lock.lock() {
                    while !*released {
                        released = match wake.wait(released) {
                            Ok(guard) => guard,
                            Err(_) => return,
                        };
                    }
                }
            }
        });

        registry.begin_sync(
            &tokio::runtime::Handle::current(),
            name.clone(),
            cache,
            path.clone(),
            lock,
            progress,
        );
        let started = tokio::time::timeout(Duration::from_secs(5), started_rx.recv()).await;
        let started = matches!(started, Ok(Some(())));
        registry.cancel_all_syncs();
        {
            let (lock, wake) = &*gate;
            if let Ok(mut released) = lock.lock() {
                *released = true;
                wake.notify_all();
            }
        }
        assert!(
            started,
            "the save must report its start before the cancellation"
        );
        let outcomes = registry.join_syncs_confirmed().await;

        assert_eq!(outcomes.len(), 1, "one running sync must settle");
        assert!(
            matches!(&outcomes[0].1, SyncOutcome::Cancelled),
            "the running save must stop as cancelled: {:?}",
            outcomes[0].1
        );
        assert_eq!(
            registry.running_save_count(),
            0,
            "no sync may remain active after the join"
        );
        assert!(path.exists(), "a cancelled save must keep the local copy");
        assert!(
            store
                .has_named("volumes.fixture")
                .await
                .is_ok_and(|present| !present),
            "a cancelled save must publish nothing"
        );
        let events = match seen.lock() {
            Ok(events) => events.clone(),
            Err(_) => {
                return Err(Error::Host(crate::error::HostError::Io(
                    std::io::Error::other("the test event lock must stay valid"),
                )));
            }
        };
        assert!(
            events.iter().any(|event| matches!(
                event,
                cakwe_progress::ProgressEvent::VolumeSaveStarted { label, .. }
                    if label == "fixture"
            )),
            "the save must report its start: {events:?}"
        );
        assert!(
            events.iter().any(|event| matches!(
                event,
                cakwe_progress::ProgressEvent::VolumeSaveCancelled { label, .. }
                    if label == "fixture"
            )),
            "the aborted save must report its cancellation: {events:?}"
        );
        assert!(
            !events.iter().any(|event| matches!(
                event,
                cakwe_progress::ProgressEvent::VolumeSaveFinished { .. }
            )),
            "a cancelled save must not report a finish: {events:?}"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn cancel_all_syncs_cancels_a_late_sync() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = stable_file(directory.path(), 512 * 1024 * 1024)?;
        let store = Store::new(InMemory::new());
        let name: VolumeName = "fixture".parse()?;
        let locks = directory.path().join("locks");
        let lock = VolumeLock::acquire(&locks, &name)?;
        let registry = VolumeRegistry::new();
        let cache = DiskCache::new(store.clone(), name.as_str());
        registry.cancel_all_syncs();

        registry.begin_sync(
            &tokio::runtime::Handle::current(),
            name.clone(),
            cache,
            path.clone(),
            lock,
            Progress::noop(),
        );
        let outcomes = registry.join_syncs_confirmed().await;

        assert_eq!(outcomes.len(), 1, "one late sync must run");
        assert!(
            matches!(&outcomes[0].1, SyncOutcome::Cancelled),
            "a late sync after cancellation must stop: {:?}",
            outcomes[0].1
        );
        assert_eq!(
            registry.running_save_count(),
            0,
            "no sync may remain active after the join"
        );
        assert!(path.exists(), "a cancelled sync must keep the local copy");
        assert!(
            store
                .has_named("volumes.fixture")
                .await
                .is_ok_and(|present| !present),
            "a cancelled sync must publish nothing"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn background_sync_reports_save_progress() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = stable_file(directory.path(), 4096)?;
        let store = Store::new(InMemory::new());
        let name: VolumeName = "fixture".parse()?;
        let locks = directory.path().join("locks");
        let lock = VolumeLock::acquire(&locks, &name)?;
        let registry = VolumeRegistry::new();
        let cache = DiskCache::new(store.clone(), name.as_str());
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = seen.clone();
        let progress = Progress::from_closure(move |event| {
            if let Ok(mut events) = recorded.lock() {
                events.push(event.clone());
            }
        });

        registry.begin_sync(
            &tokio::runtime::Handle::current(),
            name.clone(),
            cache,
            path,
            lock,
            progress,
        );
        let outcomes = registry
            .join_syncs_with_grace(Duration::from_secs(30))
            .await;

        assert_eq!(outcomes.len(), 1, "one sync must run");
        assert!(
            matches!(&outcomes[0].1, SyncOutcome::Synced),
            "the sync must publish the copy: {:?}",
            outcomes[0].1
        );
        let events = match seen.lock() {
            Ok(events) => events.clone(),
            Err(_) => {
                return Err(Error::Host(crate::error::HostError::Io(
                    std::io::Error::other("the test event lock must stay valid"),
                )));
            }
        };
        assert!(
            events
                .iter()
                .any(|event| matches!(event, cakwe_progress::ProgressEvent::VolumeSaveStarted { label, .. } if label == "fixture")),
            "the background sync must report the save start: {events:?}"
        );
        assert!(
            events
                .iter()
                .any(|event| matches!(event, cakwe_progress::ProgressEvent::VolumeSaveFinished { label, .. } if label == "fixture")),
            "the background sync must report the save finish: {events:?}"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn another_writer_gets_volume_busy_during_a_sync() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = stable_file(directory.path(), 512 * 1024 * 1024)?;
        let store = Store::new(InMemory::new());
        let name: VolumeName = "fixture".parse()?;
        let locks = directory.path().join("locks");
        let lock = VolumeLock::acquire(&locks, &name)?;
        let registry = VolumeRegistry::new();
        let cache = DiskCache::new(store.clone(), name.as_str());

        registry.begin_sync(
            &tokio::runtime::Handle::current(),
            name.clone(),
            cache,
            path,
            lock,
            Progress::noop(),
        );
        assert!(
            matches!(
                VolumeLock::acquire(&locks, &name),
                Err(Error::Resource(ResourceError::VolumeBusy(_)))
            ),
            "the sync task must hold the lock"
        );

        registry.cancel_sync(&name).await;
        assert!(
            VolumeLock::acquire(&locks, &name).is_ok(),
            "the cancel must release the lock"
        );

        Ok(())
    }
}
