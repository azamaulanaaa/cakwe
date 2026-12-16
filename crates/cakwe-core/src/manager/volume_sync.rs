//! Background volume sync between jobs.
//!
//! The manager keeps one stable local copy per named volume. A
//! finished job hands the copy and the volume lock to a background
//! sync task. The task compresses the copy and uploads it to the
//! store. The registry tracks each volume as hot, syncing, cold, or
//! dirty. Attach, export, and remove each cancel a running sync
//! first. A cold attach verifies the local copy by digest before use.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use cakwe_disk::{DiskCache, DiskError};
use cakwe_store::Digest;
use tokio::runtime::Handle;
use tokio::task::JoinHandle;

use super::volume::VolumeLock;
use crate::resource::VolumeName;

/// The wait step between two checks for a taken sync handle.
const CANCEL_WAIT_STEP: Duration = Duration::from_millis(2);

/// The most checks for a taken sync handle before `cancel_sync` gives up.
const CANCEL_WAIT_ATTEMPTS: usize = 500;

/// The lifecycle state of one named volume in this process.
///
/// The registry keeps the state in memory only. A process restart
/// forgets every state. The first attach after a restart loads the
/// volume from the store.
#[derive(Debug)]
enum VolumeState {
    /// A session has the volume attached. The session holds the lock.
    Hot,
    /// A background task uploads the local copy to the store.
    /// The task holds the lock.
    Syncing(SyncingVolume),
    /// The store copy matches the local copy.
    ///
    /// The digest covers the raw local image.
    Cold {
        /// The raw image digest recorded at sync completion.
        digest: Digest,
    },
    /// The local copy is the newest truth. The store copy is stale.
    Dirty,
}

/// One running background sync.
///
/// The task handle is `None` while the sync starts. The handle is
/// also `None` while `cancel_sync` or `join_syncs` owns the task.
/// The cancel flag stops the compression phase of the sync.
#[derive(Debug)]
struct SyncingVolume {
    /// The running task, when neither `cancel_sync` nor `join_syncs`
    /// owns it.
    task: Option<JoinHandle<SyncOutcome>>,
    /// The flag that stops the compression phase.
    cancelled: Arc<AtomicBool>,
}

/// The result of one background sync task.
#[derive(Debug)]
pub(crate) enum SyncOutcome {
    /// The task published the local copy to the store.
    Synced(Digest),
    /// The task stopped before it published anything.
    Cancelled,
    /// The task failed. The local copy stays the newest truth.
    Failed(DiskError),
}

/// The pre-attach state of one volume, without the sync task.
///
/// A snapshot resumes after a session that does not save. The cold
/// variant carries the registry digest for the attach hash check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum VolumeSnapshot {
    /// The store copy matched the local copy at sync completion.
    Cold {
        /// The raw image digest recorded at sync completion.
        digest: Digest,
    },
    /// The local copy is the newest truth.
    Dirty,
}

/// The in-memory lifecycle registry of the named volumes.
///
/// One registry serves one manager. Clones share one state map.
#[derive(Clone, Debug)]
pub(crate) struct VolumeRegistry {
    states: Arc<Mutex<HashMap<VolumeName, VolumeState>>>,
}

impl VolumeRegistry {
    /// Create an empty registry.
    pub(crate) fn new() -> Self {
        Self {
            states: Arc::new(Mutex::new(HashMap::new())),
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
            Some(VolumeState::Cold { digest }) => Some(VolumeSnapshot::Cold {
                digest: digest.clone(),
            }),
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
            Some(VolumeSnapshot::Cold { digest }) => {
                states.insert(name.clone(), VolumeState::Cold { digest });
            }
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
    /// The function inserts the syncing state. It spawns the task on
    /// `handle` and stores the task handle. The task owns `lock`
    /// until it ends. The task sets the cold or dirty state when it
    /// ends, unless `cancel_sync` owns the transition.
    pub(crate) fn begin_sync(
        &self,
        handle: &Handle,
        name: VolumeName,
        cache: DiskCache,
        stable_path: PathBuf,
        lock: VolumeLock,
    ) {
        let cancelled = Arc::new(AtomicBool::new(false));
        self.lock_states().insert(
            name.clone(),
            VolumeState::Syncing(SyncingVolume {
                task: None,
                cancelled: cancelled.clone(),
            }),
        );
        let registry = self.clone();
        let task_name = name.clone();
        let task_cancelled = cancelled.clone();
        let task = handle.spawn(async move {
            let _lock = lock;
            let outcome = match cache
                .save_cancellable(&stable_path, task_cancelled.clone())
                .await
            {
                Ok((_, digest)) => SyncOutcome::Synced(digest),
                Err(_) if task_cancelled.load(Ordering::SeqCst) => SyncOutcome::Cancelled,
                Err(source) => SyncOutcome::Failed(source),
            };
            registry.complete_sync(&task_name, &outcome);
            outcome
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
            Taken(Arc<AtomicBool>, JoinHandle<SyncOutcome>),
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
        let mut states = self.lock_states();
        if matches!(states.get(name), Some(VolumeState::Syncing(_))) {
            states.insert(name.clone(), VolumeState::Dirty);
        }
    }

    /// Wait for the syncs running at the call and return the outcomes.
    ///
    /// The function takes each task handle from the registry at the
    /// call. A sync that starts later is absent from the result. A
    /// sync that `cancel_sync` already owns is absent too. A task
    /// that ends without an outcome reads as cancelled.
    pub(crate) async fn join_syncs(&self) -> Vec<(VolumeName, SyncOutcome)> {
        let mut tasks: Vec<(VolumeName, JoinHandle<SyncOutcome>)> = Vec::new();
        {
            let mut states = self.lock_states();
            for (name, state) in states.iter_mut() {
                if let VolumeState::Syncing(syncing) = state
                    && let Some(task) = syncing.task.take()
                {
                    tasks.push((name.clone(), task));
                }
            }
        }
        let mut outcomes = Vec::with_capacity(tasks.len());
        for (name, task) in tasks {
            let outcome = task.await.unwrap_or(SyncOutcome::Cancelled);
            outcomes.push((name, outcome));
        }
        outcomes
    }

    /// Record the end of the sync of `name`.
    ///
    /// The function changes only a `Syncing` state. `cancel_sync`
    /// owns the final transition and sets `Dirty` when the state is
    /// still `Syncing` after the join. The function logs a failed
    /// sync with the volume name and the error.
    fn complete_sync(&self, name: &VolumeName, outcome: &SyncOutcome) {
        let failure = match outcome {
            SyncOutcome::Failed(source) => Some(source),
            _ => None,
        };
        {
            let mut states = self.lock_states();
            let Some(state) = states.get_mut(name) else {
                return;
            };
            if !matches!(state, VolumeState::Syncing(_)) {
                return;
            }
            *state = match outcome {
                SyncOutcome::Synced(digest) => VolumeState::Cold {
                    digest: digest.clone(),
                },
                SyncOutcome::Failed(_) | SyncOutcome::Cancelled => VolumeState::Dirty,
            };
        }
        if let Some(source) = failure {
            tracing::warn!(volume = %name, error = %source, "the volume sync failed");
        }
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

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    assert_send_sync::<VolumeRegistry>();
};

#[cfg(test)]
mod tests {
    use cakwe_store::Store;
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
        let digest = Digest::hash_bytes(b"disk");

        registry.mark_hot(&name);
        registry.restore(
            &name,
            Some(VolumeSnapshot::Cold {
                digest: digest.clone(),
            }),
        );
        assert_eq!(
            registry.snapshot(&name),
            Some(VolumeSnapshot::Cold { digest }),
            "the restore must bring back the cold state"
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
    async fn a_finished_sync_records_the_cold_digest() -> Result<()> {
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
        );
        let outcomes = registry.join_syncs().await;

        assert_eq!(outcomes.len(), 1, "one sync must run");
        let expected = Digest::hash_bytes(std::fs::read(&path)?);
        assert!(
            matches!(&outcomes[0].1, SyncOutcome::Synced(digest) if *digest == expected),
            "the sync must publish the copy with the raw digest: {:?}",
            outcomes[0].1
        );
        assert_eq!(
            registry.snapshot(&name),
            Some(VolumeSnapshot::Cold { digest: expected }),
            "a finished sync must leave the volume cold"
        );
        assert!(
            store
                .has_named("volumes.fixture")
                .await
                .is_ok_and(|present| present),
            "the sync must publish the store copy"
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
            path,
            lock,
        );
        registry.cancel_sync(&name).await;

        assert_eq!(
            registry.snapshot(&name),
            Some(VolumeSnapshot::Dirty),
            "a cancelled sync must leave the local copy as the truth"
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
