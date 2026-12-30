//! The cakwe: the public façade over the image, cache, and VM stages.
//!
//! [`Cakwe`] owns the host resources: the object store, the base-disk
//! cache, the durable volumes, and the booted VMs. It
//! exposes the resource lifecycle (`pull`, `image`, `images`, `stats`,
//! `remove_image`, `remove_all_images`, `volumes`, `volume`, `create_volume`,
//! `remove_volume`, `export_volume`, `boot`) and two recipes,
//! [`Cakwe::run`] and [`Cakwe::run_image`], that compose them.
//!
//! The `agent`, `image`, `cache`, `snapshot`, `vm`, and `session` modules are private to this
//! module. The cache layout, the base key, and the VM wiring are therefore not
//! part of the API.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::Platform;
use crate::disk::{
    CACHE_PREFIX, DiskCache, GROUP_ALIGN, RootBuilder, RootDisks, create_blank_upper,
};
use crate::store::Store;
use cakwe_platform::{Error as WorkloadError, Execution};
use cakwe_progress::{Progress, ProgressEvent};
use cakwe_vm::DiskAttachment;

use crate::admission::{
    AdmissionMode, AdmissionPermit, AdmissionPolicy, AdmissionRequest, AdmissionScheduler,
    CancelToken, QueuedNotice, QueuedReason, QueuedSink, report_wait,
};
use crate::cache_temp::{CACHE_TEMP_SESSION_PREFIX, CACHE_TEMP_VOLUME_PREFIX};
use crate::error::{Error, GuestError, HostError, InputError, ResourceError, Result};
use crate::job::{
    FinishedStep, Job, Outcome, OutputStream, Resources, SnapshotMount, StartedStep, Step,
    StepOutputChunk, VolumeMount,
};
use crate::monitoring::{BootEvent, BootOutcome, BootPhase, BootReport, BootTimer, StepReport};
use crate::resource::{
    BaseDisk, ExportedVolume, Image, ImageId, ObjectSweep, RemovedImages, Stats, VmId, Volume,
    VolumeName,
};

mod agent;
mod async_session;
mod builder;
mod cache;
mod emulator;
mod image;
mod interrupt;
mod options;
mod session;
mod snapshot;
mod store_lock;
mod store_objects;
mod vm;
mod volume;
mod volume_sync;

use agent::Agent;
pub use async_session::AsyncVmSession;
pub use builder::{CakweBuilder, StoreSource};
use emulator::BinfmtRegistration;
use image::ImageRecord;
pub use interrupt::{INTERRUPT_CONFIRM_WINDOW, InterruptAction, InterruptSignal, InterruptStage};
use options::{BootSink, StartSink, StepSink};
pub use options::{PullOptions, RunOptions};
pub use session::VmSession;
use session::{SessionDisks, SessionEnv};
use volume_sync::{SyncOutcome, VolumeRegistry};

/// The interrupt channel kind for the shutdown wait.
enum ShutdownInterrupts<'a> {
    /// Explicit signal values.
    Signals(&'a mut tokio::sync::mpsc::UnboundedReceiver<InterruptSignal>),
    /// Legacy unit values. Each unit value counts as [`InterruptSignal::Interrupt`].
    Unit(&'a mut tokio::sync::mpsc::UnboundedReceiver<()>),
    /// A confirmed shutdown cancels each running save at once.
    Confirmed,
}

/// Runs jobs against one store and one cache directory.
///
/// This is the orchestration façade. Parent crates, such as the CLI and a
/// future daemon, own one `Cakwe` and call its methods per job.
///
/// The manager sequences stages that are private to this crate: image
/// resolution and pull, the base-disk cache, and the VM session. Only the
/// resource methods are public, so the cache layout, the base key, and the VM
/// wiring can change without breaking a caller.
///
/// Build a manager with [`CakweBuilder::new`].
///
/// The current executable must dispatch [`crate::worker_main`] when
/// [`crate::is_worker`] is true; the VM runs in a supervised worker
/// process.
///
/// The guest entrypoint must exist in the image. The default is the injected
/// agent at `/.cakwe/agent`, which keeps the VM alive without a shell, so a
/// distroless image boots. Use [`CakweBuilder::idle`] to run a
/// different entrypoint.
///
/// Guest network access is a setting at VM boot. Use
/// [`CakweBuilder::network`] with `false` to disable network
/// access for every VM. Code cannot change this value for a running VM.
#[derive(Clone)]
pub struct Cakwe {
    store: Store,
    cache_dir: PathBuf,
    idle: Option<Vec<String>>,
    network: bool,
    /// The application-provided guest network proxy binary.
    gvproxy_bin: Option<PathBuf>,
    /// The application-provided qemu directory for foreign workloads.
    qemu_dir: Option<PathBuf>,
    /// Extra directories for the VM worker's loader search path.
    library_dirs: Vec<PathBuf>,
    /// The application-provided static guest agent file.
    agent_bin: PathBuf,
    agent: Arc<Agent>,
    /// The injected layers for foreign platforms, keyed by platform.
    injected: Arc<Mutex<HashMap<Platform, Arc<Agent>>>>,
    progress: Progress,
    host_info: crate::host::HostInfo,
    admission: Arc<AdmissionScheduler>,
    volume_registry: VolumeRegistry,
    pull_layer_bound: usize,
    pull_downloads: Arc<tokio::sync::Semaphore>,
    pull_parts: Arc<tokio::sync::Semaphore>,
    layer_dedup: Arc<crate::image::LayerDedup>,
}

impl std::fmt::Debug for Cakwe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cakwe")
            .field("cache_dir", &self.cache_dir)
            .field("idle", &self.idle)
            .field("network", &self.network)
            .field("gvproxy_bin", &self.gvproxy_bin)
            .field("qemu_dir", &self.qemu_dir)
            .field("library_dirs", &self.library_dirs)
            .field("agent_bin", &self.agent_bin)
            .field("progress", &self.progress)
            .field("agent", &self.agent.digest())
            .field("host_info", &self.host_info)
            .field("admission_policy", &self.admission.policy())
            .field("volume_registry", &self.volume_registry)
            .field("pull_layer_bound", &self.pull_layer_bound)
            .finish_non_exhaustive()
    }
}

/// The grace the shutdown gives a running volume save.
///
/// The shutdown waits at most this long for the running saves in
/// total. The shutdown then cancels each save that still runs. The
/// shutdown then continues.
const SHUTDOWN_SYNC_GRACE: Duration = Duration::from_secs(5);

/// The maximum time Wait mode waits for a held volume lock.
///
/// A background sync, an export, or another process can hold the lock.
/// The value is 10 minutes. Changing the value changes how long a job
/// waits before it returns [`ResourceError::VolumeLockTimeout`].
const VOLUME_LOCK_WAIT_TIMEOUT: Duration = Duration::from_secs(600);

/// The pause between two volume lock retries.
const VOLUME_LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(150);

/// The minimum time between repeated notices for one held volume lock.
const VOLUME_LOCK_REPORT_INTERVAL: Duration = Duration::from_secs(10);

/// The wait settings for volume lock retries.
struct VolumeLockWait<'a> {
    /// The queued notice sink for the client.
    on_queued: Option<QueuedSink>,
    /// The cancellation token for the job.
    cancel: Option<&'a CancelToken>,
    /// The maximum time Wait mode waits for a held lock.
    timeout: Duration,
}

impl Cakwe {
    /// Return the store.
    ///
    /// Use the store to pre-seed layers, or to inspect what a job pulled.
    #[must_use]
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Return the cache directory.
    ///
    /// The directory holds prepared base disks and per-VM temporary
    /// directories. Its internal layout is not part of the API; treat the path
    /// as a location to measure or clean, not as a set of files to read.
    #[must_use]
    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    /// Return `true` when a new VM gets guest network access at boot.
    #[must_use]
    pub fn network_enabled(&self) -> bool {
        self.network
    }

    /// Return the host facts from the build time probe.
    ///
    /// The budgets in the facts have no operator limit.
    /// Admission applies the operator limit from the builder.
    /// A missing budget means the host sets no known limit.
    #[must_use]
    pub fn host_info(&self) -> &crate::host::HostInfo {
        &self.host_info
    }

    /// Return the admission policy of the manager.
    #[must_use]
    pub fn admission_policy(&self) -> AdmissionPolicy {
        self.admission.policy()
    }

    /// Return the effective vCPU budget for admission.
    ///
    /// The value is `None` when no known limit applies.
    #[must_use]
    pub fn budget_vcpus(&self) -> Option<u32> {
        known_budget(self.admission.budgets().0)
    }

    /// Return the effective memory budget for admission in MiB.
    ///
    /// The value is `None` when no known limit applies.
    #[must_use]
    pub fn budget_memory_mib(&self) -> Option<u32> {
        known_budget(self.admission.budgets().1)
    }

    /// Return the number of jobs that hold an admission permit.
    #[must_use]
    pub fn running_jobs(&self) -> usize {
        self.admission.counts().0
    }

    /// Return the number of jobs that wait for admission.
    #[must_use]
    pub fn queued_jobs(&self) -> usize {
        self.admission.counts().1
    }

    /// Return the number of background volume saves in progress.
    ///
    /// A save is in progress from sync start until it records its result.
    #[must_use]
    pub fn running_volume_saves(&self) -> usize {
        self.volume_registry.running_save_count()
    }

    /// Cancel each running background volume save and later volume saves.
    ///
    /// The call sets the shutdown latch of the manager. Each running
    /// save stops and keeps its local copy for a later retry. Each later
    /// save starts cancelled. Use this call only when shutdown is
    /// confirmed.
    pub fn cancel_volume_saves(&self) {
        self.volume_registry.cancel_all_syncs();
    }

    /// Return a manager that reports progress to `progress`.
    ///
    /// The manager shares the store and the cache with this manager. Use it
    /// when one call needs a different progress sink. The last sink wins.
    pub fn with_progress(&self, progress: Progress) -> Self {
        let mut manager = self.clone();
        manager.progress = progress;
        manager
    }

    /// Pull `reference` for the guest platform and add it to the local index.
    ///
    /// The function resolves the reference, pulls the missing layers and the
    /// manifest, and writes the index record last. Pulling the same reference
    /// again for the same platform replaces its record, so a moved tag points
    /// at its new manifest. Use [`Cakwe::pull_with`] to select another
    /// platform.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the image stage fails.
    /// Returns [`crate::Error`] when an image record is not valid.
    /// Returns [`crate::Error`] when a store operation fails.
    pub async fn pull(&self, reference: &str) -> Result<Image> {
        self.pull_with(reference, PullOptions::new()).await
    }

    /// Pull `reference` with `options` and add it to the local index.
    ///
    /// The same reference can stay indexed for several platforms at the same
    /// time. A different platform needs a static qemu-user binary on the host
    /// only when the image runs.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the image stage fails.
    /// Returns [`crate::Error`] when an image record is not valid.
    /// Returns [`crate::Error`] when a store operation fails.
    pub async fn pull_with(&self, reference: &str, options: PullOptions) -> Result<Image> {
        let platform = options.platform.unwrap_or_else(Platform::guest);
        let bound = options.layer_bound.unwrap_or(self.pull_layer_bound);
        let _lock = store_lock::StoreLock::shared(&self.cache_dir).await?;
        Ok(image::pull(
            &self.store,
            reference,
            &platform,
            &self.progress,
            bound,
            &self.pull_budget(),
        )
        .await?
        .image())
    }

    /// Return the shared pull budgets and dedup map for one pull.
    fn pull_budget(&self) -> image::PullBudget {
        image::PullBudget {
            downloads: self.pull_downloads.clone(),
            parts: self.pull_parts.clone(),
            dedup: self.layer_dedup.clone(),
        }
    }

    /// Return one image from the local index.
    ///
    /// Fails with [`crate::Error`] when the id is not indexed.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the id is not indexed.
    /// Returns [`crate::Error`] when a store operation fails.
    /// Returns [`crate::Error`] when an image record is not valid.
    pub async fn image(&self, id: &ImageId) -> Result<Image> {
        Ok(image::load(&self.store, id).await?.image())
    }

    /// Return every image in the local index, ordered by reference and platform.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when a store operation fails.
    /// Returns [`crate::Error`] when an image record is not valid.
    pub async fn images(&self) -> Result<Vec<Image>> {
        Ok(image::list(&self.store)
            .await?
            .iter()
            .map(ImageRecord::image)
            .collect())
    }

    /// Return the disk usage that the manager knows about.
    ///
    /// Image sizes come from the index, so the function does not scan the
    /// content-addressed store. Base-disk sizes come from the cache directory.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when a store operation fails.
    /// Returns [`crate::Error`] when an image record is not valid.
    /// Returns [`crate::Error`] when a file operation fails.
    pub async fn stats(&self) -> Result<Stats> {
        let images = image::list(&self.store).await?;
        let volumes = self.volumes().await?;
        let (base_disks, base_bytes) = cache::base_stats(&self.cache_dir.join("bases")).await?;

        Ok(Stats {
            images: images.len(),
            layer_bytes: images
                .iter()
                .fold(0_u64, |total, record| total.saturating_add(record.size)),
            base_disks,
            base_bytes,
            volumes: volumes.len(),
            volume_bytes: volumes.iter().fold(0_u64, |total, volume| {
                total.saturating_add(volume.stored_bytes)
            }),
        })
    }

    /// Remove an image, its base disk, and the store objects it leaves behind.
    ///
    /// The function removes the index records for `id` and, when no other
    /// record uses the same manifest digest, the prepared base disk. The
    /// function then sweeps the store. The sweep removes every content
    /// object that no remaining indexed image reaches. An object that
    /// another indexed image reaches stays in the store.
    ///
    /// The sweep does not run while a pull holds the store lock. The
    /// function returns [`ObjectSweep::Skipped`] in that case.
    ///
    /// Do not remove an image while a session booted from it is running: the
    /// running overlay may still read the base disk.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the id is not indexed.
    /// Returns [`crate::Error`] when a store operation fails.
    /// Returns [`crate::Error`] when an image record is not valid.
    /// Returns [`crate::Error`] when a stored manifest is not valid.
    /// Returns [`crate::Error`] when a file operation fails.
    pub async fn remove_image(&self, id: &ImageId) -> Result<ObjectSweep> {
        let records = self.remove_image_record(id).await?;
        self.sweep_objects(&records).await
    }

    /// Remove every indexed image and sweep the store once.
    ///
    /// The function removes each distinct image id in index order. An id
    /// that is not indexed at removal time is skipped and reported. One
    /// sweep runs after all removals. The sweep does not run while a pull
    /// holds the store lock.
    ///
    /// Do not remove images while a session from one of them is running.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when a store operation fails.
    /// Returns [`crate::Error`] when an image record is not valid.
    /// Returns [`crate::Error`] when a stored manifest is not valid.
    /// Returns [`crate::Error`] when a file operation fails.
    pub async fn remove_all_images(&self) -> Result<RemovedImages> {
        let records = image::list(&self.store).await?;
        let mut ids: Vec<ImageId> = Vec::new();
        for record in &records {
            let id = record.id();
            if !ids.contains(&id) {
                ids.push(id);
            }
        }

        let mut removed = Vec::new();
        let mut skipped = Vec::new();
        for id in &ids {
            match self.remove_image_record(id).await {
                Ok(_) => removed.push(id.clone()),
                Err(Error::Resource(ResourceError::ImageNotFound(_))) => {
                    skipped.push(id.clone());
                }
                Err(error) => return Err(error),
            }
        }

        let records = image::list(&self.store).await?;
        let sweep = self.sweep_objects(&records).await?;
        Ok(RemovedImages {
            removed,
            skipped,
            sweep,
        })
    }

    /// Remove the records and the base disk for `id`, without a sweep.
    ///
    /// The function returns the records that stay indexed.
    async fn remove_image_record(&self, id: &ImageId) -> Result<Vec<ImageRecord>> {
        let record = image::load(&self.store, id).await?;
        let key = self.record_base_key(&record);
        if !image::remove(&self.store, id).await? {
            return Err(Error::Resource(ResourceError::ImageNotFound(id.clone())));
        }

        // Another reference may still point at the same digest.
        let records = image::list(&self.store).await?;
        let shared = records.iter().any(|record| record.id() == *id);
        if !shared && let Some(key) = key {
            cache::remove_base(&self.cache_dir.join("bases"), &key).await?;
        }
        Ok(records)
    }

    /// Sweep the content objects that no record in `records` reaches.
    ///
    /// The sweep does not run while a pull holds the store lock.
    async fn sweep_objects(&self, records: &[ImageRecord]) -> Result<ObjectSweep> {
        match store_lock::StoreLock::try_exclusive(&self.cache_dir)? {
            Some(_lock) => {
                let (objects, object_bytes) =
                    store_objects::remove_unreachable(&self.store, records).await?;
                Ok(ObjectSweep::Completed {
                    objects,
                    object_bytes,
                })
            }
            None => Ok(ObjectSweep::Skipped),
        }
    }

    /// Return every prepared base disk, ordered by key.
    ///
    /// The record names the reference of the indexed image that uses the
    /// disk. The reference is `None` when no indexed image uses the disk.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when a store operation fails.
    /// Returns [`crate::Error`] when an image record is not valid.
    /// Returns [`crate::Error`] when a file operation fails.
    pub async fn base_disks(&self) -> Result<Vec<BaseDisk>> {
        let records = image::list(&self.store).await?;
        let mut references = HashMap::with_capacity(records.len());
        for record in &records {
            if let Some(key) = self.record_base_key(record) {
                references.insert(key, record.reference.clone());
            }
        }
        cache::base_disks(&self.cache_dir.join("bases"), &references).await
    }

    /// Remove one prepared base disk by key.
    ///
    /// The key comes from [`Cakwe::base_disks`]. The function refuses a disk
    /// that an indexed image uses. Remove the image first.
    ///
    /// Do not remove a disk while a session that booted from it is running.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the key is not 64 hex
    /// characters.
    /// Returns [`crate::Error`] when an indexed image uses the
    /// disk.
    /// Returns [`crate::Error`] when the disk is not cached.
    /// Returns [`crate::Error`] when a store operation fails.
    /// Returns [`crate::Error`] when an image record is not valid.
    /// Returns [`crate::Error`] when a file operation fails.
    pub async fn remove_base_disk(&self, key: &str) -> Result<()> {
        if key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(Error::Input(InputError::InvalidBaseDiskKey(key.to_owned())));
        }
        let key = key.to_ascii_lowercase();
        let records = image::list(&self.store).await?;
        for record in &records {
            if self.record_base_key(record).as_deref() == Some(key.as_str()) {
                return Err(Error::Resource(ResourceError::BaseDiskInUse {
                    key,
                    reference: record.reference.clone(),
                }));
            }
        }

        let bases = self.cache_dir.join("bases");
        if !tokio::fs::try_exists(cache::base_path(&bases, &key)).await? {
            return Err(Error::Resource(ResourceError::BaseDiskNotFound(key)));
        }
        cache::remove_base(&bases, &key).await
    }

    /// Return every volume, ordered by name.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when a store operation fails.
    pub async fn volumes(&self) -> Result<Vec<Volume>> {
        let mut volumes = Vec::new();
        for (text, size) in self.named_sizes(CACHE_PREFIX).await? {
            let Ok(name) = text.parse::<VolumeName>() else {
                continue;
            };
            volumes.push(Volume {
                name,
                stored_bytes: size,
            });
        }
        volumes.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(volumes)
    }

    /// Return the named objects with `prefix` and their stored sizes.
    async fn named_sizes(&self, prefix: &str) -> Result<Vec<(String, u64)>> {
        let mut objects = Vec::new();
        for key in self.store.list_named(prefix).await? {
            let Some(text) = key.strip_prefix(prefix) else {
                continue;
            };
            let Some(size) = self.store.size_named(&key).await? else {
                continue;
            };
            objects.push((text.to_owned(), size));
        }
        Ok(objects)
    }

    /// Return one volume.
    ///
    /// Fails with [`crate::Error`] when the name is not stored.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the name is not stored.
    /// Returns [`crate::Error`] when a disk operation fails.
    pub async fn volume(&self, name: &VolumeName) -> Result<Volume> {
        let cache = DiskCache::new(self.store.clone(), name.as_str());
        let size = cache
            .stored_size()
            .await?
            .ok_or_else(|| Error::Resource(ResourceError::VolumeNotFound(name.clone())))?;
        Ok(Volume {
            name: name.clone(),
            stored_bytes: size,
        })
    }

    /// Create an empty volume.
    ///
    /// `size` is the virtual disk size and must be a multiple of 128 MiB; the
    /// disk builder rejects other values. Fails with [`crate::Error`]
    /// when the name is taken.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the name is taken.
    /// Returns [`crate::Error`] when the new volume is not stored.
    /// Returns [`crate::Error`] when a disk operation fails.
    /// Returns [`crate::Error`] when a file operation fails.
    pub async fn create_volume(&self, name: &VolumeName, size: u64) -> Result<Volume> {
        let mut cache = DiskCache::new(self.store.clone(), name.as_str());
        cache = cache.size(size);
        if cache.exists().await? {
            return Err(Error::Resource(ResourceError::VolumeExists(name.clone())));
        }

        let directory = tempfile::Builder::new()
            .prefix(CACHE_TEMP_VOLUME_PREFIX)
            .tempdir_in(&self.cache_dir)?;
        let path = directory.path().join("volume.qcow2");
        let store = self.store.clone();
        let name_text = name.as_str().to_owned();
        let progress = self.progress.clone();
        cache::build_on_blocking_thread(move || async move {
            DiskCache::new(store, name_text)
                .size(size)
                .progress(progress)
                .materialize(&path)
                .await
        })
        .await?;

        // A stale local copy from a removed volume must not hit
        // at the next attach. The new store copy is the truth now.
        volume::remove_copy_files(&volume::stable_path(&self.cache_dir, name))?;

        let size = cache
            .stored_size()
            .await?
            .ok_or_else(|| Error::Resource(ResourceError::VolumeNotFound(name.clone())))?;
        Ok(Volume {
            name: name.clone(),
            stored_bytes: size,
        })
    }

    /// Remove a volume and its data.
    ///
    /// The function cancels a running background sync of the
    /// volume. It then holds the volume lock while it deletes the
    /// store copy, the stable local copy, the dirty marker, and
    /// the registry entry.
    ///
    /// Fails with [`crate::Error`] when the name is not stored.
    /// Fails with [`crate::Error`] when a session has the volume
    /// attached.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the name is not stored.
    /// Returns [`crate::Error`] when the volume lock is held.
    /// Returns [`crate::Error`] when a disk operation fails.
    pub async fn remove_volume(&self, name: &VolumeName) -> Result<()> {
        let cache = DiskCache::new(self.store.clone(), name.as_str());
        if !cache.exists().await? {
            return Err(Error::Resource(ResourceError::VolumeNotFound(name.clone())));
        }
        self.volume_registry.cancel_sync(name).await;
        let _lock = volume::VolumeLock::acquire(&self.cache_dir.join("locks"), name)?;
        cache.delete().await?;
        let stable = volume::stable_path(&self.cache_dir, name);
        volume::remove_copy_files(&stable)?;
        self.volume_registry.forget(name);
        Ok(())
    }

    /// Wait for the background volume syncs running at the call.
    ///
    /// A standalone run calls the function before process exit. The
    /// server calls the function after the transport stops. The
    /// function gives the running syncs at most 5 seconds in total
    /// to finish. The function then cancels each sync that still
    /// runs. A cancelled sync keeps the local copy and the dirty
    /// marker for a later retry.
    ///
    /// The function logs one info message with the volume names
    /// when a sync still runs at the call. The function logs each
    /// failed sync at error level. Each error log line holds the
    /// volume name and the full message. The
    /// function logs each cancelled sync at warning level. The
    /// function returns an error for the first failed sync. A
    /// cancelled sync is not a failure.
    /// # Errors
    ///
    /// Returns [`crate::Error`] with the first failed sync, when a
    /// sync fails.
    pub async fn shutdown(&self) -> Result<()> {
        self.shutdown_with_grace(SHUTDOWN_SYNC_GRACE).await
    }

    /// Wait for the background volume syncs at the call, with
    /// explicit interrupt signals.
    ///
    /// A standalone run and the server call the function after the
    /// run ends. The function logs one info message with the volume
    /// names when a sync still runs at the call. The wait has no
    /// deadline. The saves run to their end. The first interrupt
    /// warns and starts the confirmation window. A second interrupt
    /// within [`INTERRUPT_CONFIRM_WINDOW`] cancels each save that
    /// still runs. An interrupt at or after the window warns again
    /// and starts a new window. A [`InterruptSignal::Terminate`]
    /// cancels each save at once with no warning. A closed interrupt
    /// channel counts as no further signal. See [`Cakwe::shutdown`]
    /// for the full contract. This function replaces the grace period
    /// with the interrupt stages.
    /// # Errors
    ///
    /// Returns [`crate::Error`] with the first failed sync, when a
    /// sync fails.
    pub async fn shutdown_with_signals(
        &self,
        interrupts: &mut tokio::sync::mpsc::UnboundedReceiver<InterruptSignal>,
    ) -> Result<()> {
        self.shutdown_with_grace_and_interrupts(
            SHUTDOWN_SYNC_GRACE,
            Some(ShutdownInterrupts::Signals(interrupts)),
        )
        .await
    }

    /// Wait for the background volume syncs after a confirmed shutdown.
    ///
    /// A server calls the function after a signal or terminate signal
    /// confirmed shutdown. The function drains each recorded outcome,
    /// then cancels each save that still runs at once. A later save
    /// starts cancelled through [`Cakwe::cancel_volume_saves`]. The
    /// function logs each failed and cancelled sync as
    /// [`Cakwe::shutdown_with_signals`] does.
    /// # Errors
    ///
    /// Returns [`crate::Error`] with the first failed sync, when a
    /// sync fails.
    pub async fn shutdown_confirmed(&self) -> Result<()> {
        self.shutdown_with_grace_and_interrupts(
            SHUTDOWN_SYNC_GRACE,
            Some(ShutdownInterrupts::Confirmed),
        )
        .await
    }

    /// Wait for the background volume syncs at the call, with legacy
    /// unit interrupt control.
    ///
    /// Each unit value counts as [`InterruptSignal::Interrupt`]. The
    /// wait has no deadline. The saves run to their end. The first
    /// unit value warns. A second unit value within
    /// [`INTERRUPT_CONFIRM_WINDOW`] cancels each save that still runs.
    /// The channel cannot send a terminate signal. Use
    /// [`Cakwe::shutdown_with_signals`] to send one. See
    /// [`Cakwe::shutdown`] for the full contract. This function
    /// replaces the grace period with the interrupt stages.
    /// # Errors
    ///
    /// Returns [`crate::Error`] with the first failed sync, when a
    /// sync fails.
    pub async fn shutdown_with_interrupts(
        &self,
        interrupts: &mut tokio::sync::mpsc::UnboundedReceiver<()>,
    ) -> Result<()> {
        self.shutdown_with_grace_and_interrupts(
            SHUTDOWN_SYNC_GRACE,
            Some(ShutdownInterrupts::Unit(interrupts)),
        )
        .await
    }

    /// Wait for the pending volume syncs, at most `grace` for the
    /// running ones.
    ///
    /// The function logs one info message with the volume names
    /// when a sync still runs at the call. The function cancels
    /// each sync that outruns `grace`. See [`Cakwe::shutdown`] for
    /// the full contract.
    /// # Errors
    ///
    /// Returns [`crate::Error`] with the first failed sync, when a
    /// sync fails.
    async fn shutdown_with_grace(&self, grace: Duration) -> Result<()> {
        self.shutdown_with_grace_and_interrupts(grace, None).await
    }

    async fn shutdown_with_grace_and_interrupts(
        &self,
        grace: Duration,
        interrupts: Option<ShutdownInterrupts<'_>>,
    ) -> Result<()> {
        let running = self.volume_registry.running_sync_names();
        let interrupt_logging = interrupts.is_some();
        if !running.is_empty() {
            let names = running
                .iter()
                .map(|name| name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            if interrupt_logging {
                tracing::info!(volumes = %names, "waiting for volume saves before exit");
            } else {
                tracing::info!(
                    volumes = %names,
                    grace_seconds = grace.as_secs(),
                    "waiting for volume saves before exit, a save over the grace period is cancelled"
                );
            }
        }
        let outcomes = match interrupts {
            Some(ShutdownInterrupts::Signals(receiver)) => {
                self.volume_registry
                    .join_syncs_with_interrupts(receiver)
                    .await
            }
            Some(ShutdownInterrupts::Unit(receiver)) => {
                self.volume_registry
                    .join_syncs_with_unit_interrupts(receiver)
                    .await
            }
            Some(ShutdownInterrupts::Confirmed) => {
                self.volume_registry.join_syncs_confirmed().await
            }
            None => self.volume_registry.join_syncs_with_grace(grace).await,
        };
        let mut failure = None;
        for (name, outcome) in outcomes {
            match outcome {
                SyncOutcome::Failed(source) => {
                    let error = Error::Guest(GuestError::VolumeSave {
                        volume: name.clone(),
                        source,
                    });
                    tracing::error!(volume = %name, error = %error, "the volume save failed");
                    if failure.is_none() {
                        failure = Some(error);
                    }
                }
                SyncOutcome::Cancelled => {
                    tracing::warn!(
                        volume = %name,
                        "volume save cancelled at shutdown, local copy stays dirty for retry"
                    );
                }
                SyncOutcome::Synced => {}
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Write a volume to a directory on this host.
    ///
    /// The function reads the local volume image. It runs no guest. The
    /// target directory holds the volume tree from its root. The
    /// function cancels a running background sync of the volume
    /// first. It then reads the local copy, or loads it from the
    /// store when no usable local copy exists.
    ///
    /// The target must not exist, or must be an existing empty directory.
    /// A non-empty directory, a regular file, and a symbolic link target
    /// are errors. The function extracts into a sibling temporary
    /// directory in the parent of the target. The function then renames
    /// the temporary directory into place. A failure leaves a
    /// pre-existing target unchanged.
    ///
    /// The function holds the volume lock while it reads the image.
    ///
    /// Fails with [`crate::Error`] when the volume has no usable
    /// local copy and is not stored.
    /// Fails with [`crate::Error`] when a session holds the volume.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the volume has no usable local
    /// copy and is not stored.
    /// Returns [`crate::Error`] when another holder has the volume
    /// lock.
    /// Returns [`crate::Error`] when the disk stage fails.
    /// Returns [`crate::Error`] when a file operation fails.
    pub async fn export_volume(&self, name: &VolumeName, target: &Path) -> Result<ExportedVolume> {
        self.export_volume_inner(name, target, self.progress.clone(), true)
            .await
    }

    /// Write a volume as one plain tar file at `archive`.
    ///
    /// The tar file is an internal transport format only. The server
    /// uses the file to stream volume content to a remote client. The
    /// client extracts the tar stream to a directory. No user selects
    /// this tar file as an export result. The function cancels a
    /// running background sync of the volume first.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the volume has no usable local
    /// copy and is not stored.
    /// Returns [`crate::Error`] when another holder has the volume
    /// lock.
    /// Returns [`crate::Error`] when the disk stage fails.
    /// Returns [`crate::Error`] when a file operation fails.
    #[doc(hidden)]
    pub async fn export_volume_tar_with_progress(
        &self,
        name: &VolumeName,
        archive: &Path,
        progress: Progress,
    ) -> Result<ExportedVolume> {
        self.export_volume_inner(name, archive, progress, false)
            .await
    }

    /// Export one volume to a directory or to one internal tar file.
    ///
    /// Set `to_dir` to `true` for a directory target. Set `to_dir` to
    /// `false` for one plain tar file at `target`.
    async fn export_volume_inner(
        &self,
        name: &VolumeName,
        target: &Path,
        progress: Progress,
        to_dir: bool,
    ) -> Result<ExportedVolume> {
        // Export needs the local copy now. A running sync stops
        // first, as at attach time.
        self.volume_registry.cancel_sync(name).await;
        let _lock = volume::VolumeLock::acquire(&self.cache_dir.join("locks"), name)?;
        let cache = DiskCache::new(self.store.clone(), name.as_str());
        let stable = volume::stable_path(&self.cache_dir, name);
        std::fs::create_dir_all(self.cache_dir.join("volumes"))?;
        let loaded = match volume::ensure_local_copy(&cache, &stable, name, false).await {
            Ok((_, loaded)) => loaded,
            Err(Error::Host(HostError::Disk(source))) => {
                return Err(Error::Guest(GuestError::VolumeExport {
                    volume: name.clone(),
                    source,
                }));
            }
            Err(error) => return Err(error),
        };
        if loaded {
            self.volume_registry.mark_dirty(name);
        }

        let target = target.to_path_buf();
        let exported = match cache::build_on_blocking_thread(move || async move {
            if to_dir {
                crate::disk::export_to_dir(&stable, &target, &progress)
                    .map_err(crate::disk::DiskError::from)
            } else {
                crate::disk::write_tar(&stable, &target, &progress)
                    .map_err(crate::disk::DiskError::from)
            }
        })
        .await
        {
            Ok(exported) => exported,
            Err(Error::Host(HostError::Disk(source))) => {
                return Err(Error::Guest(GuestError::VolumeExport {
                    volume: name.clone(),
                    source,
                }));
            }
            Err(error) => return Err(error),
        };

        Ok(ExportedVolume {
            entries: exported.entries(),
            skipped: exported.skipped(),
            bytes: exported.bytes(),
        })
    }

    /// Load `id` and materialize its base disk.
    async fn prepare(&self, id: &ImageId, progress: &Progress) -> Result<Prepared> {
        let record = image::load(&self.store, id).await?;
        self.prepare_record(&record, progress).await
    }

    /// Return the base-disk key for a record when it is known.
    ///
    /// A record stores the key after the first base build. A native record
    /// written before that field existed still falls back to the plain agent
    /// digest. A foreign record without a stored key has no base disk.
    fn record_base_key(&self, record: &ImageRecord) -> Option<String> {
        record.base_key.clone().or_else(|| {
            (record.platform.execution() == Execution::Native)
                .then(|| cache::base_key(&record.id(), self.agent.digest()))
        })
    }

    /// Return the injected layer and workload mode for one platform.
    ///
    /// A native platform uses the plain agent. A foreign platform adds the
    /// qemu-user binary to the layer, so the layer digest also keys the base
    /// disk on the emulator content.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal; a poisoned injected-agent cache must not fall through to re-resolve"
    )]
    async fn injection(&self, platform: &Platform) -> Result<Injection> {
        match platform.execution() {
            Execution::Native => Ok(Injection {
                agent: self.agent.clone(),
                workload: Workload::Native,
            }),
            Execution::Emulated(binfmt) => {
                let registration = || {
                    Workload::Emulated(BinfmtRegistration::new(
                        binfmt,
                        emulator::guest_path(binfmt.target()),
                    ))
                };
                let cached_agent = {
                    let map = self
                        .injected
                        .lock()
                        .expect("injected sessions lock poisoned");
                    map.get(platform).cloned()
                };
                if let Some(agent) = cached_agent {
                    return Ok(Injection {
                        agent,
                        workload: registration(),
                    });
                }

                let emulator =
                    emulator::resolve(&self.store, platform, binfmt, self.qemu_dir.as_deref())
                        .await?;
                let agent = Arc::new(Agent::with_emulator(&self.agent_bin, &emulator)?);
                {
                    let mut map = self
                        .injected
                        .lock()
                        .expect("injected sessions lock poisoned");
                    map.insert(platform.clone(), agent.clone());
                }
                Ok(Injection {
                    agent,
                    workload: registration(),
                })
            }
            // `Execution` is non-exhaustive, so a future value also fails
            // safely as an unsupported platform.
            _ => Err(Error::Input(InputError::Platform(
                WorkloadError::UnsupportedPlatform {
                    text: platform.to_string(),
                },
            ))),
        }
    }

    /// Materialize the base disk for a record that is already loaded.
    async fn prepare_record(&self, record: &ImageRecord, progress: &Progress) -> Result<Prepared> {
        let bases = self.cache_dir.join("bases");
        let injection = self.injection(&record.platform).await?;
        let base =
            cache::base_disk(&self.store, &bases, record, &injection.agent, progress).await?;
        let key = cache::base_key(&record.id(), injection.agent.digest());
        if record.base_key.as_deref() != Some(key.as_str()) {
            let mut saved = record.clone();
            saved.base_key = Some(key);
            image::save(&self.store, &saved).await?;
        }
        Ok(Prepared {
            info: record.image(),
            base,
            env: image::image_env(&record.env),
            workload: injection.workload,
            agent: injection.agent.clone(),
            warm_layers: Vec::new(),
        })
    }

    /// Boot the indexed image with `volumes` and `snapshots` attached.
    ///
    /// A missing volume is created in the store with the default size. The
    /// call materializes the base disk and the volume images on the async
    /// side. The call builds each snapshot
    /// disk from its spool file during this call. The caller must keep
    /// each spool file until this call returns. The call then starts the
    /// VM on a blocking thread, so it is safe to call from a Tokio
    /// runtime. It is the only way to create a [`VmSession`]; the session
    /// methods are blocking, so run them on a blocking thread.
    ///
    /// A step selects a volume with [`Step::volume`]. Snapshots are mounted
    /// once for the whole session at the path in each [`SnapshotMount`]. The
    /// mount is always writable in the guest. Mounting runs the injected
    /// agent in the guest. The image needs no shell and no mount tools, so
    /// a distroless image works.
    ///
    /// A manual session has no job environment variables. The OCI image
    /// variables apply to every step as the lowest layer. Each step carries
    /// its own variables with [`Step::env`] and removes variables with
    /// [`Step::env_unset`]. Use [`Cakwe::run`] with [`Job::env`] for
    /// variables that every step shares.
    ///
    /// The new VM gets guest network access only if the manager enables
    /// network access. See [`Cakwe::network_enabled`].
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the id is not indexed.
    /// Returns [`crate::Error`] when admission rejects the job.
    /// Returns [`crate::Error`] when the cache filesystem has less free
    /// space than the upper disk needs.
    /// Returns [`crate::Error`] when a volume lock is held.
    /// Returns [`crate::Error`] with [`ResourceError::VolumeLockTimeout`]
    /// when a volume lock stays held past the wait bound.
    /// Returns [`crate::Error`] when a spool file is missing.
    /// Returns [`crate::Error`] when a snapshot mount path is not valid.
    /// Returns [`crate::Error`] when a disk operation fails.
    /// Returns [`crate::Error`] when the VM stage fails.
    /// Returns [`crate::Error`] when a file operation fails.
    /// Returns [`crate::Error`] when the blocking task fails.
    pub async fn boot(
        &self,
        id: &ImageId,
        volumes: &[VolumeName],
        snapshots: &[SnapshotMount],
    ) -> Result<VmSession> {
        let progress = self.progress.clone();
        let requests = volumes
            .iter()
            .map(|name| volume::VolumeRequest {
                name: name.clone(),
                size: None,
            })
            .collect::<Vec<_>>();
        let names = requests
            .iter()
            .map(|request| request.name.clone())
            .collect();
        let permit = self
            .admission
            .acquire(admission_request(Resources::default(), names), None)
            .await?;
        let prepared = self.prepare(id, &progress).await?;
        check_upper_disk_space(&self.cache_dir, &prepared.base, 0)?;
        let first_index = prepared.warm_layers.len() + 1;
        let (permit, directory, attached, attached_snapshots) =
            with_prepare_phase(&progress, requests.len(), snapshots.len(), async {
                let (permit, directory, attached) = self
                    .prepare_volumes_with_admission(
                        permit,
                        &requests,
                        Resources::default(),
                        first_index,
                        &progress,
                        VolumeLockWait {
                            on_queued: None,
                            cancel: None,
                            timeout: VOLUME_LOCK_WAIT_TIMEOUT,
                        },
                    )
                    .await?;
                let attached_snapshots = snapshot::attach(
                    directory.path(),
                    snapshots,
                    first_index + attached.len(),
                    &progress,
                )
                .await?;
                Ok((permit, directory, attached, attached_snapshots))
            })
            .await?;
        let network = self.network;
        let network_default = network;
        let manager = self.clone();

        tokio::task::spawn_blocking(move || {
            let (session, _report) = manager.start_session(
                SessionStart {
                    prepared: &prepared,
                    directory,
                    volumes: attached,
                    job_volumes: Vec::new(),
                    snapshots: attached_snapshots,
                    network,
                    network_default,
                    resources: Resources::default(),
                    env: SessionEnv::default(),
                    admission: permit,
                    cancel: None,
                },
                None,
            )?;
            Ok(session)
        })
        .await
        .map_err(Error::from)?
    }

    /// Create the session directory and attach `requests` into it.
    async fn prepare_volumes(
        &self,
        requests: &[volume::VolumeRequest],
        first_index: usize,
        progress: &Progress,
    ) -> Result<(tempfile::TempDir, Vec<volume::AttachedVolume>)> {
        let directory = tempfile::Builder::new()
            .prefix(CACHE_TEMP_SESSION_PREFIX)
            .tempdir_in(&self.cache_dir)?;
        let attached = volume::attach(
            &self.store,
            &self.cache_dir,
            directory.path(),
            requests,
            progress,
            &self.volume_registry,
            first_index,
        )
        .await?;
        Ok((directory, attached))
    }

    /// Attach volumes under one permit, with a cross process retry.
    ///
    /// The scheduler cannot see a holder in another process.
    /// The file lock stays the truth across processes.
    /// Wait mode releases the permit on an external lock conflict.
    /// Wait mode reports the busy volume through `on_queued`, or logs
    /// a warning when no queued sink exists.
    /// Wait mode sleeps and runs the admission cycle again.
    /// Wait mode returns [`ResourceError::VolumeLockTimeout`] when
    /// `wait.timeout` expires.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when admission rejects the job.
    /// Returns [`crate::Error`] when a volume lock stays held.
    /// Returns [`crate::Error`] when a disk operation fails.
    /// Returns [`crate::Error`] when the job is cancelled.
    async fn prepare_volumes_with_admission(
        &self,
        mut permit: AdmissionPermit,
        requests: &[volume::VolumeRequest],
        resources: Resources,
        first_index: usize,
        progress: &Progress,
        wait: VolumeLockWait<'_>,
    ) -> Result<(
        AdmissionPermit,
        tempfile::TempDir,
        Vec<volume::AttachedVolume>,
    )> {
        let VolumeLockWait {
            on_queued,
            cancel,
            timeout,
        } = wait;
        let started = tokio::time::Instant::now();
        let mut last_reported: Option<(VolumeName, tokio::time::Instant)> = None;
        loop {
            if cancel.is_some_and(|token| token.is_cancelled()) {
                return Err(Error::Cancelled);
            }
            match self.prepare_volumes(requests, first_index, progress).await {
                Ok((directory, attached)) => return Ok((permit, directory, attached)),
                Err(Error::Resource(ResourceError::VolumeBusy(volume)))
                    if self.admission.policy().mode == AdmissionMode::Wait =>
                {
                    let waited = started.elapsed();
                    if waited >= timeout {
                        return Err(Error::Resource(ResourceError::VolumeLockTimeout {
                            volume,
                            wait_seconds: timeout.as_secs(),
                        }));
                    }
                    let report_due = match &last_reported {
                        Some((last_volume, reported_at)) => {
                            *last_volume != volume
                                || reported_at.elapsed() >= VOLUME_LOCK_REPORT_INTERVAL
                        }
                        None => true,
                    };
                    if report_due {
                        let notice =
                            QueuedNotice::new(QueuedReason::Volume(volume.clone()), 1, waited);
                        if on_queued.is_some() {
                            report_wait(&on_queued, notice);
                        } else {
                            tracing::warn!(
                                volume = %volume,
                                waited_ms =
                                    u64::try_from(waited.as_millis()).unwrap_or(u64::MAX),
                                "the volume lock is busy: wait for the holder to release it"
                            );
                        }
                        last_reported = Some((volume, tokio::time::Instant::now()));
                    }
                    drop(permit);
                    wait_for_volume_lock_retry(cancel).await?;
                    let names = requests
                        .iter()
                        .map(|request| request.name.clone())
                        .collect();
                    permit = self
                        .admission
                        .acquire_cancellable(
                            admission_request(resources, names),
                            on_queued.clone(),
                            cancel,
                        )
                        .await?;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Start a VM on the current thread.
    ///
    /// The function reports the boot start and final boot report to
    /// `on_boot` on this thread. It returns the ready session and the
    /// final report on success. The final report also reaches the callback
    /// on failure and cancel.
    fn start_session(
        &self,
        start: SessionStart<'_>,
        on_boot: Option<&mut BootSink>,
    ) -> Result<(VmSession, BootReport)> {
        let (result, report) = run_boot(on_boot, |timer| self.boot_session(start, timer));
        result.map(|session| (session, report))
    }

    /// Run the boot phases and return the ready session.
    fn boot_session(&self, start: SessionStart<'_>, timer: &mut BootTimer) -> Result<VmSession> {
        let SessionStart {
            prepared,
            directory,
            volumes,
            job_volumes,
            snapshots,
            network,
            network_default,
            resources,
            env,
            admission,
            cancel,
        } = start;
        timer.enter(BootPhase::Disk, Instant::now());
        let upper = directory.path().join("upper.qcow2");
        let root = build_root(prepared, resources.disk_mib, &upper)?;
        let lower_devices = lower_devices(&root)?;
        let mut disks = lower_disks(&root)?;
        disks.extend(volume::disks(&volumes));
        disks.extend(snapshot::disks(&snapshots));
        check_cancelled(cancel.as_ref())?;
        timer.complete(Instant::now());

        let socket = directory.path().join("control.sock");
        let console = directory.path().join("console.log");
        timer.enter(BootPhase::Vm, Instant::now());
        let vm = match vm::start(vm::VmStart {
            root: &root,
            socket: &socket,
            console: &console,
            idle: self.idle.as_deref(),
            library_dirs: &self.library_dirs,
            agent_bin: &self.agent_bin,
            network,
            network_proxy: self.gvproxy_bin.as_deref(),
            resources,
            disks,
        }) {
            Ok(vm) => vm,
            // Read the tail before the return drops the session directory.
            Err(source) => return Err(vm::start_error(source, &console)),
        };
        check_cancelled(cancel.as_ref())?;
        timer.complete(Instant::now());

        timer.enter(BootPhase::Guest, Instant::now());
        if let Err(source) = vm::probe(&vm) {
            return Err(vm::start_error(source, &console));
        }
        check_cancelled(cancel.as_ref())?;
        timer.complete(Instant::now());

        // The image variables form the lowest layer. The caller layer that
        // `env` carries here sits above the image layer and below the step.
        let env = SessionEnv {
            image_env: prepared.env.clone(),
            env: env.env,
            env_unset: env.env_unset,
        };

        VmSession::new(
            VmId::next(),
            prepared.info.id.clone(),
            vm,
            directory,
            SessionDisks {
                volumes,
                job_volumes,
                snapshots,
                lower_devices,
                admission,
                cancel,
                network_default,
            },
            env,
            prepared.workload.clone(),
            timer,
        )
    }

    /// Pull `job.image`, prepare it, and run the steps in one VM.
    ///
    /// The VM is stopped and its directory is removed on every path, including
    /// an error. The function stops at the first failing step and returns the
    /// results up to that step. Step failures are returned in the [`Outcome`];
    /// setup failures are returned as [`Error`]. A job with no steps succeeds
    /// when the guest boots and the probe passes.
    ///
    /// Every snapshot in [`Job::snapshot`] is built from its spool file at
    /// boot and mounted for the whole job. The caller must keep each spool
    /// file until this call returns. The mount is always writable in the
    /// guest. Guest writes are discarded at the end of the job. The host
    /// directory does not change.
    ///
    /// Every step receives the OCI image variables first. The image layer
    /// is the same for every run of the image, as with a container. Every
    /// step then receives the job variables from [`Job::env`]. A step
    /// variable with the same name replaces the value below it. A name in
    /// [`Step::env_unset`] removes the value below it for that step only.
    /// A name in [`Job::env_unset`] removes the value from every step.
    ///
    /// The job VM gets guest network access only if the manager enables
    /// network access. The job value gives the default for every step.
    /// A step value overrides the job default for that step only.
    ///
    /// Use [`RunOptions::image_id`] to run an already indexed image without
    /// a registry request.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the job image is empty.
    /// Returns [`crate::Error`] when a job
    /// or step variable name is not valid.
    /// Returns [`crate::Error`] when a job
    /// or step variable value contains a NUL byte.
    /// Returns [`crate::Error`] when the image stage fails.
    /// Returns [`crate::Error`] when a disk operation fails.
    /// Returns [`crate::Error`] when the VM stage fails.
    /// Returns [`crate::Error`] when the blocking task fails.
    pub async fn run(&self, job: &Job) -> Result<Outcome> {
        self.run_with(job, RunOptions::new()).await
    }

    /// Pull `job.image`, prepare it, and run the steps in one VM with options.
    ///
    /// The options select the image source, the callbacks, and the progress
    /// sink. An image id in the options runs an indexed image without a
    /// registry request. The callbacks run on the thread that runs the steps.
    /// A callback must not block for long and must not panic. A panic in a
    /// callback stops the blocking task and returns [`crate::Error`].
    ///
    /// Every snapshot in [`Job::snapshot`] is built from its spool file at
    /// boot and mounted for the whole job. The caller must keep each spool
    /// file until this call returns.
    ///
    /// The job VM gets guest network access only if the manager enables
    /// network access. The job value gives the default for every step.
    /// A step value overrides the job default for that step only.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the job image is empty and
    /// the options set no image id.
    /// Returns [`crate::Error`] when a job
    /// or step variable name is not valid.
    /// Returns [`crate::Error`] when a job
    /// or step variable value contains a NUL byte.
    /// Returns [`crate::Error`] when the image stage fails.
    /// Returns [`crate::Error`] when admission rejects the job.
    /// Returns [`crate::Error`] with [`ResourceError::VolumeLockTimeout`]
    /// when a volume lock stays held past the wait bound.
    /// Returns [`crate::Error`] when the cache filesystem has less free
    /// space than the job upper disk needs.
    /// Returns [`crate::Error`] when a disk operation fails.
    /// Returns [`crate::Error`] when the VM stage fails.
    /// Returns [`crate::Error`] when the blocking task fails.
    pub async fn run_with(&self, job: &Job, options: RunOptions) -> Result<Outcome> {
        let RunOptions {
            image_id,
            on_step,
            on_step_start,
            on_boot,
            on_sample,
            on_output,
            on_queued,
            progress,
            cancel,
        } = options;
        let progress = progress.unwrap_or_else(|| self.progress.clone());

        if image_id.is_none() && job.image.trim().is_empty() {
            return Err(Error::Input(InputError::MissingImage));
        }
        let requests = volume::requests(&job.volumes, &job.steps)?;
        let volume_names = requests
            .iter()
            .map(|request| request.name.clone())
            .collect::<Vec<_>>();
        let on_queued_sink: Option<QueuedSink> = on_queued.map(|callback| {
            Arc::new(Mutex::new(Some(
                Box::new(callback) as Box<dyn FnMut(QueuedNotice) + Send>
            )))
        });
        let permit = self
            .admission
            .acquire_cancellable(
                admission_request(job.resources, volume_names),
                on_queued_sink.clone(),
                cancel.as_ref(),
            )
            .await?;
        check_cancelled(cancel.as_ref())?;

        let record = match image_id {
            Some(id) => image::load(&self.store, &id).await?,
            None => {
                if job.image.trim().is_empty() {
                    return Err(Error::Input(InputError::MissingImage));
                }
                let _lock = store_lock::StoreLock::shared(&self.cache_dir).await?;
                let platform = job.platform.clone().unwrap_or_else(Platform::guest);
                image::pull(
                    &self.store,
                    &job.image,
                    &platform,
                    &progress,
                    self.pull_layer_bound,
                    &self.pull_budget(),
                )
                .await?
            }
        };
        let prepared = self.prepare_record(&record, &progress).await?;
        check_cancelled(cancel.as_ref())?;
        let env = SessionEnv {
            image_env: Vec::new(),
            env: job.env.clone(),
            env_unset: job.env_unset.clone(),
        };
        let network_default = self.network && job.network;
        let step_enables_network = job.steps.iter().any(|step| step.network == Some(true));
        let network = network_default || (self.network && step_enables_network);
        let on_output: Option<OutputCallback> = on_output.map(|callback| {
            Arc::new(Mutex::new(Some(
                Box::new(callback) as Box<dyn FnMut(StepOutputChunk) + Send>
            )))
        });
        let (steps, job_report, boot_report) = self
            .execute(ExecuteRequest {
                prepared,
                steps: job.steps.clone(),
                snapshots: job.snapshots.clone(),
                job_volumes: job.volumes.clone(),
                env,
                network,
                network_default,
                resources: job.resources,
                permit,
                requests,
                cancel,
                on_queued: on_queued_sink,
                sinks: JobSinks {
                    on_step,
                    on_step_start,
                    on_boot,
                    on_sample: on_sample.map(monitor_sample_sink),
                    on_output,
                    progress,
                },
            })
            .await?;

        Ok(completed_outcome(
            record.id(),
            steps,
            job_report,
            boot_report,
        ))
    }

    /// Attach the volumes and snapshots, run the steps on a blocking
    /// thread, and start the volume syncs.
    async fn execute(
        &self,
        request: ExecuteRequest,
    ) -> Result<(Vec<FinishedStep>, crate::monitoring::JobReport, BootReport)> {
        let ExecuteRequest {
            prepared,
            steps,
            snapshots,
            job_volumes,
            env,
            network,
            network_default,
            resources,
            permit,
            requests,
            cancel,
            on_queued,
            sinks,
        } = request;
        let first_index = prepared.warm_layers.len() + 1;
        check_upper_disk_space(&self.cache_dir, &prepared.base, resources.disk_mib)?;
        let (permit, directory, attached, attached_snapshots) =
            with_prepare_phase(&sinks.progress, requests.len(), snapshots.len(), async {
                let (permit, directory, attached) = self
                    .prepare_volumes_with_admission(
                        permit,
                        &requests,
                        resources,
                        first_index,
                        &sinks.progress,
                        VolumeLockWait {
                            on_queued,
                            cancel: cancel.as_ref(),
                            timeout: VOLUME_LOCK_WAIT_TIMEOUT,
                        },
                    )
                    .await?;
                check_cancelled(cancel.as_ref())?;
                let attached_snapshots = snapshot::attach(
                    directory.path(),
                    &snapshots,
                    first_index + attached.len(),
                    &sinks.progress,
                )
                .await?;
                check_cancelled(cancel.as_ref())?;
                Ok((permit, directory, attached, attached_snapshots))
            })
            .await?;
        let manager = self.clone();
        let handle = tokio::runtime::Handle::current();

        tokio::task::spawn_blocking(move || {
            manager.run_session(
                SessionStart {
                    prepared: &prepared,
                    directory,
                    volumes: attached,
                    job_volumes,
                    snapshots: attached_snapshots,
                    network,
                    network_default,
                    resources,
                    env,
                    admission: permit,
                    cancel,
                },
                &steps,
                sinks,
                &handle,
            )
        })
        .await
        .map_err(Error::from)?
    }

    /// Boot a prepared image and run the steps until one fails.
    ///
    /// The job stops the VM and then starts a background sync of
    /// each attached volume. The syncs start after every outcome:
    /// success, a failed or timed-out step, a cancel, and an exec
    /// error. A failed stop discards the volumes. The code logs a
    /// stop error on a failed job. The error does not hide the step
    /// results or the original error. A mount with `fresh: true`
    /// starts from an empty volume instead.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal; a poisoned step-output callback lock must not drop output silently"
    )]
    fn run_session(
        &self,
        start: SessionStart<'_>,
        steps: &[Step],
        mut sinks: JobSinks,
        handle: &tokio::runtime::Handle,
    ) -> Result<(Vec<FinishedStep>, crate::monitoring::JobReport, BootReport)> {
        let (mut session, boot_report) = self.start_session(start, sinks.on_boot.as_mut())?;
        session.set_sample_sink(sinks.on_sample);
        let current_step = Arc::new(AtomicU32::new(0));
        if let Some(on_output) = &sinks.on_output {
            let on_output = on_output.clone();
            let current_step = current_step.clone();
            session.set_output_sink(Some(Arc::new(
                move |stream: OutputStream, bytes: Vec<u8>| {
                    let chunk =
                        StepOutputChunk::new(current_step.load(Ordering::Relaxed), stream, bytes);
                    let mut callback = on_output
                        .lock()
                        .expect("step output callback lock poisoned")
                        .take();
                    if let Some(callback_ref) = callback.as_mut() {
                        callback_ref(chunk);
                    }
                    if let Some(callback_inner) = callback.take() {
                        let mut slot = on_output
                            .lock()
                            .expect("step output callback lock poisoned");
                        if slot.is_none() {
                            *slot = Some(callback_inner);
                        }
                    }
                },
            )));
        }
        let mut results = Vec::with_capacity(steps.len());
        let mut failed = false;
        let mut pending_error: Option<Error> = None;

        for (position, step) in steps.iter().enumerate() {
            if session.is_cancelled() {
                pending_error = Some(Error::Cancelled);
                break;
            }
            let index = u32::try_from(position + 1).unwrap_or(u32::MAX);
            current_step.store(index, Ordering::Relaxed);
            if let Some(on_step_start) = sinks.on_step_start.as_mut() {
                on_step_start(StartedStep::new(index, step.label()));
            }
            let reports_before = session.step_reports().len();
            let result = match session.exec(step) {
                Ok(result) => result,
                Err(error) => {
                    pending_error = Some(error);
                    break;
                }
            };
            let step_failed = !result.success();
            let report = step_report_for(reports_before, session.step_reports());
            let finished = FinishedStep::new(result, report);
            if let Some(on_step) = sinks.on_step.as_mut() {
                on_step(finished.clone());
            }
            results.push(finished);
            if step_failed {
                failed = true;
                break;
            }
        }

        let job_report = session.job_report();
        let failed_or_errored = failed || pending_error.is_some();

        // Always stop first. The syncs start only after a successful
        // stop. A failed stop discards the volumes. Capture a stop
        // error. A cancel can land during the stop. The recheck
        // after teardown catches it.
        let failure = match session.stop() {
            Ok(()) => {
                session.begin_volume_syncs(&self.volume_registry, handle, &self.progress);
                None
            }
            Err(error) => {
                session.discard_volumes(&self.volume_registry);
                Some(error)
            }
        };
        if pending_error.is_none() && session.is_cancelled() {
            pending_error = Some(Error::Cancelled);
        }
        if let Some(error) = failure {
            if failed_or_errored || pending_error.is_some() {
                tracing::warn!(error = %error, "the session stop failed");
            } else {
                return Err(error);
            }
        }

        match pending_error {
            Some(error) => Err(error),
            None => Ok((results, job_report, boot_report)),
        }
    }
}

/// The largest host-derived layer bound for one pull.
const MAX_PULL_LAYERS: usize = 16;

/// Derive the layer bound for one pull from the host CPU budget.
///
/// The bound is the budget clamped to one through [`MAX_PULL_LAYERS`].
/// A missing budget gives the image builder default. The budget comes
/// from the host probe (effective CPUs minus one). Raw parallelism
/// alone ignores a cgroup CPU limit.
fn pull_layer_bound(budget_vcpus: Option<u32>) -> usize {
    match budget_vcpus {
        Some(budget) => usize::try_from(budget)
            .unwrap_or(usize::MAX)
            .clamp(1, MAX_PULL_LAYERS),
        None => crate::image::DEFAULT_LAYER_DOWNLOADS_IN_FLIGHT,
    }
}

/// Return one budget value when a known limit applies.
///
/// A budget of `u32::MAX` means no known limit applies.
fn known_budget(budget: u32) -> Option<u32> {
    if budget == u32::MAX {
        None
    } else {
        Some(budget)
    }
}

/// Build the outcome for one completed run.
fn completed_outcome(
    image_id: ImageId,
    steps: Vec<FinishedStep>,
    job_report: crate::monitoring::JobReport,
    boot_report: BootReport,
) -> Outcome {
    Outcome {
        image_id,
        steps,
        job_report: Some(job_report),
        boot_report: Some(boot_report),
    }
}

/// Run the pre-boot preparation work and report its phase boundaries.
///
/// The function reports [`ProgressEvent::PrepareStarted`] before `action`
/// when the counts are not zero. It reports
/// [`ProgressEvent::PrepareFinished`] after `action` with the elapsed time
/// and the result state.
async fn with_prepare_phase<T, F>(
    progress: &Progress,
    volumes: usize,
    snapshots: usize,
    action: F,
) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    let report = volumes.saturating_add(snapshots) > 0;
    let started = Instant::now();
    if report {
        progress.report(&ProgressEvent::PrepareStarted { volumes, snapshots });
    }
    let result = action.await;
    if report {
        progress.report(&ProgressEvent::PrepareFinished {
            elapsed: started.elapsed(),
            completed: result.is_ok(),
        });
    }
    result
}

/// Run one boot action and report the boot start and final report.
///
/// The callback receives [`BootEvent::Started`] before the action runs and
/// [`BootEvent::Report`] after it returns. A cancelled error reports the
/// cancelled outcome. Each other error reports the failed outcome.
fn run_boot<T>(
    mut on_boot: Option<&mut BootSink>,
    action: impl FnOnce(&mut BootTimer) -> Result<T>,
) -> (Result<T>, BootReport) {
    if let Some(callback) = &mut on_boot {
        callback(BootEvent::Started);
    }
    let mut timer = BootTimer::new(Instant::now());
    let result = action(&mut timer);
    let outcome = match &result {
        Ok(_) => BootOutcome::Ok,
        Err(Error::Cancelled) => BootOutcome::Cancelled,
        Err(_) => BootOutcome::Failed,
    };
    let report = timer.finish(outcome, Instant::now());
    if let Some(callback) = &mut on_boot {
        callback(BootEvent::Report(report.clone()));
    }
    (result, report)
}

/// Return [`Error::Cancelled`] when a cancel token is cancelled.
///
/// # Errors
///
/// Returns [`Error::Cancelled`] when `cancel` holds a cancelled token.
fn check_cancelled(cancel: Option<&CancelToken>) -> Result<()> {
    match cancel {
        Some(token) if token.is_cancelled() => Err(Error::Cancelled),
        _ => Ok(()),
    }
}

/// Wait for one volume lock retry interval, or stop on cancel.
///
/// # Errors
///
/// Returns [`Error::Cancelled`] when `cancel` is set while the call waits.
async fn wait_for_volume_lock_retry(cancel: Option<&CancelToken>) -> Result<()> {
    match cancel {
        Some(token) => {
            tokio::select! {
                () = tokio::time::sleep(VOLUME_LOCK_RETRY_INTERVAL) => Ok(()),
                () = token.wait_cancelled() => Err(Error::Cancelled),
            }
        }
        None => {
            tokio::time::sleep(VOLUME_LOCK_RETRY_INTERVAL).await;
            Ok(())
        }
    }
}

/// Build one admission request from resources and volume names.
fn admission_request(resources: Resources, volumes: Vec<VolumeName>) -> AdmissionRequest {
    AdmissionRequest {
        vcpus: u32::from(resources.vcpus),
        memory_mib: resources.memory_mib,
        volumes,
    }
}

/// Return the report that the step at `reports_before` added.
///
/// The session stores one report per finished step.
/// The helper returns `None` when the count does not grow by one.
fn step_report_for(reports_before: usize, reports: &[StepReport]) -> Option<StepReport> {
    if reports.len() == reports_before + 1 {
        reports.last().cloned()
    } else {
        None
    }
}

/// The sink that receives each measured sample during a run.
type SampleSink = session::SampleSink;

/// The callback that receives each guest output chunk during a run.
type OutputCallback = Arc<Mutex<Option<Box<dyn FnMut(StepOutputChunk) + Send>>>>;

/// The callbacks for one job run.
struct JobSinks {
    /// The callback for each started step.
    on_step_start: Option<StartSink>,
    /// The callback for each finished step.
    on_step: Option<StepSink>,
    /// The callback for boot start and the final boot report.
    on_boot: Option<BootSink>,
    /// The callback for each measured sample.
    on_sample: Option<SampleSink>,
    /// The callback for each guest output chunk.
    on_output: Option<OutputCallback>,
    /// The progress sink for the disk builds of the run.
    progress: Progress,
}

impl Default for JobSinks {
    fn default() -> Self {
        Self {
            on_step_start: None,
            on_step: None,
            on_boot: None,
            on_sample: None,
            on_output: None,
            progress: Progress::noop(),
        }
    }
}

/// Wrap a sample callback for use on the sampler and session threads.
#[expect(
    clippy::expect_used,
    reason = "lock poisoning is fatal; a poisoned sample callback lock must not drop samples silently"
)]
fn monitor_sample_sink(
    on_sample: impl FnMut(crate::monitoring::VmMonitorSample) + Send + 'static,
) -> SampleSink {
    let cell = Arc::new(Mutex::new(Some(on_sample)));
    Arc::new(move |sample| {
        let mut callback = cell.lock().expect("sample callback lock poisoned").take();
        if let Some(callback_ref) = callback.as_mut() {
            callback_ref(sample.clone());
        }
        if let Some(callback_inner) = callback.take() {
            let mut slot = cell.lock().expect("sample callback lock poisoned");
            if slot.is_none() {
                *slot = Some(callback_inner);
            }
        }
    })
}

/// Return the upper disk size for one job.
///
/// The size is the larger value. One value is the rootfs base size.
/// One value is the requested size from `disk_mib`. A zero request
/// gives the base size. The request rounds up to one ext4 block group.
fn upper_size(base_size: u64, disk_mib: u32) -> u64 {
    let wanted = u64::from(disk_mib) * 1024 * 1024;
    let wanted = wanted.div_ceil(GROUP_ALIGN) * GROUP_ALIGN;
    base_size.max(wanted)
}

/// Check the cache filesystem free space for one job upper disk.
///
/// The required bytes come from [`upper_size`] and the read-only base
/// disk size. The check runs before volume attach and the VM start.
/// A filesystem free-space failure skips the check with a warning so a
/// guest still runs on a host where the call is not available.
///
/// # Errors
///
/// Returns [`HostError::InsufficientDiskSpace`] when the cache
/// filesystem has less free space than the upper disk needs.
/// Returns [`crate::Error`] when the base disk header cannot be read.
fn check_upper_disk_space(cache_dir: &Path, base: &Path, disk_mib: u32) -> Result<()> {
    let base_size = crate::disk::qcow2_size(base)?;
    let required_bytes = upper_size(base_size, disk_mib);
    match crate::disk_space::available_space(cache_dir) {
        Ok(available_bytes) if available_bytes < required_bytes => {
            Err(Error::Host(HostError::InsufficientDiskSpace {
                path: cache_dir.to_path_buf(),
                required_bytes,
                available_bytes,
            }))
        }
        Ok(_) => Ok(()),
        Err(error) => {
            tracing::warn!(
                cache_dir = %cache_dir.display(),
                error = %error,
                "the upper disk free space check is skipped because the cache filesystem size failed"
            );
            Ok(())
        }
    }
}

/// Build the guest root disks for one job.
///
/// The function creates a fresh blank upper disk at `upper`. The size
/// comes from [`upper_size`]. The function injects the agent layer
/// into the upper disk. The guest boots the upper disk first. The
/// guest needs the agent before the root composition runs.
///
/// The lower disks are the rootfs base disk and the warm layers. The
/// warm layers keep promotion order. The oldest layer is first.
fn build_root(prepared: &Prepared, disk_mib: u32, upper: &Path) -> Result<RootDisks> {
    let base_size = crate::disk::qcow2_size(&prepared.base)?;
    let size = upper_size(base_size, disk_mib);
    create_blank_upper(upper, size, prepared.agent.bytes(), prepared.agent.digest())?;

    let mut builder = RootBuilder::new();
    for layer in &prepared.warm_layers {
        builder = builder.warm_layer(layer);
    }
    Ok(builder.build(upper, &prepared.base)?)
}

/// Return the read-only block devices for the lower disks of `root`.
///
/// The first lower disk gets device `vdb`. Each next lower disk gets
/// the next device id.
fn lower_disks(root: &RootDisks) -> Result<Vec<DiskAttachment>> {
    let mut disks = Vec::with_capacity(root.lowers().len());
    for (index, lower) in root.lowers().iter().enumerate() {
        let id = volume::device_id(index)?;
        let mut disk = DiskAttachment::new(id, lower.clone());
        disk = disk.read_only();
        disks.push(disk);
    }
    Ok(disks)
}

/// Return the guest device paths for the lower disks of `root`.
///
/// The call order matches [`lower_disks`]. The first path is the
/// rootfs disk. The last path is the newest warm layer.
fn lower_devices(root: &RootDisks) -> Result<Vec<String>> {
    let mut devices = Vec::with_capacity(root.lowers().len());
    for index in 0..root.lowers().len() {
        devices.push(format!("/dev/{}", volume::device_id(index)?));
    }
    Ok(devices)
}

/// An image whose base disk is ready to boot.
#[derive(Clone)]
struct Prepared {
    info: Image,
    base: PathBuf,
    /// The OCI image environment variables, as name/value pairs.
    env: Vec<(String, String)>,
    /// How the workload runs in the guest.
    workload: Workload,
    /// The injected agent layer for the workload platform.
    ///
    /// The upper disk carries the same layer. The guest boots the
    /// upper disk first. The guest needs the agent before the agent
    /// composes the root filesystem.
    agent: Arc<Agent>,
    /// The warm layer disks, in promotion order.
    ///
    /// The oldest layer is first. The newest layer is last. An empty
    /// list means the job boots with the rootfs disk only.
    warm_layers: Vec<PathBuf>,
}

/// The injected agent layer and the workload mode that it supports.
struct Injection {
    agent: Arc<Agent>,
    workload: Workload,
}

/// How a job's programs run in the guest.
#[derive(Clone)]
pub(crate) enum Workload {
    /// The workload uses the guest architecture.
    Native,
    /// The workload uses another architecture and runs under qemu-user.
    Emulated(BinfmtRegistration),
}

/// The inputs for one job execution.
struct ExecuteRequest {
    prepared: Prepared,
    steps: Vec<Step>,
    snapshots: Vec<SnapshotMount>,
    job_volumes: Vec<VolumeMount>,
    env: SessionEnv,
    network: bool,
    /// The job default network state for the steps.
    network_default: bool,
    resources: Resources,
    permit: AdmissionPermit,
    requests: Vec<volume::VolumeRequest>,
    cancel: Option<CancelToken>,
    on_queued: Option<QueuedSink>,
    sinks: JobSinks,
}

/// The inputs for a VM session start.
struct SessionStart<'a> {
    prepared: &'a Prepared,
    directory: tempfile::TempDir,
    volumes: Vec<volume::AttachedVolume>,
    /// The volumes to mount for the whole session.
    job_volumes: Vec<VolumeMount>,
    snapshots: Vec<snapshot::AttachedSnapshot>,
    /// Guest network access in the VM at boot.
    network: bool,
    /// The default network state the steps restore after each step.
    network_default: bool,
    /// The VM resource limits.
    resources: Resources,
    env: SessionEnv,
    /// The admission permit for the session.
    admission: AdmissionPermit,
    /// The cancel token for the session steps, when the caller set one.
    cancel: Option<CancelToken>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_agent(root: &Path) -> Result<PathBuf> {
        let path = root.join("cakwe-agent");
        std::fs::write(&path, b"agent bytes")?;
        Ok(path)
    }

    /// Build one prepared image with a valid small base disk.
    fn test_prepared(root: &Path) -> Result<Prepared> {
        let agent = Arc::new(Agent::new(&test_agent(root)?)?);
        let base = root.join("base.qcow2");
        crate::disk::create_blank_upper(&base, GROUP_ALIGN, agent.bytes(), agent.digest())?;
        Ok(Prepared {
            info: Image {
                id: ImageId::new("0".repeat(64)),
                reference: "test:base".to_owned(),
                platform: "linux/amd64".to_owned(),
                layer_bytes: 0,
            },
            base,
            env: Vec::new(),
            workload: Workload::Native,
            agent,
            warm_layers: Vec::new(),
        })
    }

    #[test]
    fn manager_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        fn assert_send<T: Send + 'static>() {}
        assert_bounds::<Cakwe>();
        assert_bounds::<CakweBuilder>();
        assert_bounds::<Prepared>();
        assert_bounds::<Job>();
        assert_bounds::<Outcome>();
        assert_bounds::<crate::monitoring::JobReport>();
        assert_bounds::<crate::monitoring::StepReport>();
        assert_bounds::<crate::monitoring::VmMonitorSample>();
        assert_send::<VmSession>();
        assert_bounds::<AsyncVmSession>();
    }

    #[test]
    fn pull_layer_bound_follows_the_host_budget() {
        assert_eq!(
            pull_layer_bound(None),
            crate::image::DEFAULT_LAYER_DOWNLOADS_IN_FLIGHT,
            "a missing budget gives the builder default"
        );
        assert_eq!(pull_layer_bound(Some(0)), 1, "a zero budget clamps to one");
        assert_eq!(
            pull_layer_bound(Some(1)),
            1,
            "a one-CPU host gets one layer"
        );
        assert_eq!(pull_layer_bound(Some(2)), 2);
        assert_eq!(pull_layer_bound(Some(11)), 11);
        assert_eq!(
            pull_layer_bound(Some(99)),
            MAX_PULL_LAYERS,
            "a large host stops at the cap"
        );
    }

    /// Build one step report with the given step name.
    fn report(name: &str) -> StepReport {
        StepReport {
            step_name: name.to_owned(),
            time_taken: std::time::Duration::ZERO,
            cpu_seconds: std::time::Duration::ZERO,
            cpu_percent_avg: 0.0,
            cpu_peak_percent: 0.0,
            ram_peak_bytes: 0,
            net_rx_bytes: 0,
            net_tx_bytes: 0,
            disk_read_bytes: 0,
            disk_written_bytes: 0,
            mounts: Vec::new(),
        }
    }

    #[test]
    fn upper_size_keeps_the_base_size_for_a_small_request() {
        assert_eq!(upper_size(GROUP_ALIGN, 0), GROUP_ALIGN);
        assert_eq!(upper_size(GROUP_ALIGN, 1), GROUP_ALIGN);
        assert_eq!(upper_size(GROUP_ALIGN, 129), GROUP_ALIGN * 2);
        assert_eq!(upper_size(GROUP_ALIGN * 4, 129), GROUP_ALIGN * 4);
    }

    #[test]
    fn check_upper_disk_space_skips_the_check_when_the_size_call_fails() -> Result<()> {
        let root = tempfile::tempdir()?;
        let prepared = test_prepared(root.path())?;
        let result = check_upper_disk_space(Path::new("bad\0cache"), &prepared.base, u32::MAX);

        assert!(
            result.is_ok(),
            "a failed free-space call must skip the check: {result:?}"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn execute_rejects_a_job_without_enough_cache_space() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new()
            .admission_mode(AdmissionMode::Unlimited)
            .prepare(
                StoreSource::Directory(root.path().join("objects")),
                root.path().join("cache"),
                test_agent(root.path())?,
            )?;
        let prepared = test_prepared(root.path())?;
        let name: VolumeName = "disk-check-volume".parse()?;
        let permit = manager
            .admission
            .acquire(admission_request(Resources::default(), Vec::new()), None)
            .await?;
        let request = ExecuteRequest {
            prepared,
            steps: Vec::new(),
            snapshots: Vec::new(),
            job_volumes: Vec::new(),
            env: SessionEnv::default(),
            network: false,
            network_default: false,
            resources: Resources::default().with_disk_mib(u32::MAX),
            permit,
            requests: vec![volume::VolumeRequest {
                name: name.clone(),
                size: None,
            }],
            cancel: None,
            on_queued: None,
            sinks: JobSinks::default(),
        };

        let error = manager
            .execute(request)
            .await
            .err()
            .ok_or_else(|| std::io::Error::other("the disk check must fail"))?;

        match &error {
            Error::Host(HostError::InsufficientDiskSpace {
                path,
                required_bytes,
                available_bytes,
            }) => {
                assert_eq!(path.as_path(), manager.cache_dir());
                assert_eq!(*required_bytes, upper_size(GROUP_ALIGN, u32::MAX));
                assert!(
                    *available_bytes < *required_bytes,
                    "the available bytes {available_bytes} must be below the required bytes {required_bytes}"
                );
            }
            other => {
                return Err(std::io::Error::other(format!(
                    "the error must report insufficient disk space: {other:?}"
                ))
                .into());
            }
        }
        assert!(matches!(
            error,
            Error::Host(HostError::InsufficientDiskSpace { .. })
        ));
        assert!(
            matches!(
                manager.volume(&name).await,
                Err(Error::Resource(ResourceError::VolumeNotFound(_)))
            ),
            "the disk check must run before a volume is created"
        );
        let mut entries = std::fs::read_dir(manager.cache_dir())?;
        assert!(
            entries.next().is_none(),
            "the disk check must run before any session or volume directory exists"
        );
        Ok(())
    }

    fn capture_boot_sink() -> (BootSink, Arc<Mutex<Vec<BootEvent>>>) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = events.clone();
        let sink: BootSink = Box::new(move |event| {
            if let Ok(mut events) = captured.lock() {
                events.push(event);
            }
        });
        (sink, events)
    }

    #[test]
    fn boot_callback_reports_start_work_and_final_report()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let order = Arc::new(Mutex::new(Vec::new()));
        let callback_order = order.clone();
        let mut sink: BootSink = Box::new(move |event| {
            let label = match event {
                BootEvent::Started => "started",
                BootEvent::Report(_) => "report",
            };
            if let Ok(mut order) = callback_order.lock() {
                order.push(label.to_owned());
            }
        });
        let action_order = order.clone();
        let (result, report) = run_boot(Some(&mut sink), move |timer| {
            if let Ok(mut order) = action_order.lock() {
                order.push("work".to_owned());
            }
            timer.enter(BootPhase::Disk, Instant::now());
            timer.complete(Instant::now());
            Ok(())
        });

        assert!(result.is_ok());
        let labels = order
            .lock()
            .map_err(|_| "the boot order lock is poisoned")?
            .clone();
        assert_eq!(labels, ["started", "work", "report"]);
        assert_eq!(report.outcome, BootOutcome::Ok);
        assert_eq!(report.phases.len(), 1);
        assert_eq!(report.phases[0].phase, BootPhase::Disk);
        Ok(())
    }

    #[test]
    fn boot_callback_reports_a_failed_phase() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let (mut sink, captured) = capture_boot_sink();
        let (result, report) = run_boot(Some(&mut sink), |timer| -> Result<()> {
            timer.enter(BootPhase::Disk, Instant::now());
            timer.complete(Instant::now());
            timer.enter(BootPhase::Vm, Instant::now());
            Err(Error::SessionStopped)
        });

        assert!(matches!(result, Err(Error::SessionStopped)));
        assert_eq!(report.outcome, BootOutcome::Failed);
        assert_eq!(report.phase, Some(BootPhase::Vm));
        assert_eq!(report.phases.len(), 1);
        assert_eq!(report.phases[0].phase, BootPhase::Disk);
        let events = captured
            .lock()
            .map_err(|_| "the boot events lock is poisoned")?
            .clone();
        assert_eq!(events.len(), 2);
        assert!(matches!(&events[0], BootEvent::Started));
        let Some(BootEvent::Report(reported)) = events.get(1) else {
            return Err("the final boot report must reach the callback".into());
        };
        assert_eq!(reported, &report);
        Ok(())
    }

    #[test]
    fn boot_callback_reports_a_cancelled_phase()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (mut sink, captured) = capture_boot_sink();
        let (result, report) = run_boot(Some(&mut sink), |timer| -> Result<()> {
            timer.enter(BootPhase::Disk, Instant::now());
            timer.complete(Instant::now());
            timer.enter(BootPhase::Vm, Instant::now());
            timer.complete(Instant::now());
            timer.enter(BootPhase::Guest, Instant::now());
            Err(Error::Cancelled)
        });

        assert!(matches!(result, Err(Error::Cancelled)));
        assert_eq!(report.outcome, BootOutcome::Cancelled);
        assert_eq!(report.phase, Some(BootPhase::Guest));
        let phases: Vec<BootPhase> = report.phases.iter().map(|entry| entry.phase).collect();
        assert_eq!(phases, [BootPhase::Disk, BootPhase::Vm]);
        let events = captured
            .lock()
            .map_err(|_| "the boot events lock is poisoned")?
            .clone();
        assert_eq!(events.len(), 2);
        let Some(BootEvent::Report(reported)) = events.get(1) else {
            return Err("the final boot report must reach the callback".into());
        };
        assert_eq!(reported, &report);
        Ok(())
    }

    #[test]
    fn successful_run_outcome_keeps_the_callback_boot_report()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (mut sink, captured) = capture_boot_sink();
        let (result, report) = run_boot(Some(&mut sink), |timer| -> Result<()> {
            timer.enter(BootPhase::Disk, Instant::now());
            timer.complete(Instant::now());
            Ok(())
        });
        result?;
        let events = captured
            .lock()
            .map_err(|_| "the boot events lock is poisoned")?
            .clone();
        let Some(BootEvent::Report(callback_report)) = events.get(1) else {
            return Err("the final boot report must reach the callback".into());
        };
        let outcome = completed_outcome(
            ImageId::new("0".repeat(64)),
            Vec::new(),
            crate::monitoring::JobReport::default(),
            report,
        );

        assert_eq!(outcome.boot_report.as_ref(), Some(callback_report));
        Ok(())
    }

    #[test]
    fn step_report_for_returns_the_new_report() {
        let reports = [report("one"), report("two")];

        assert_eq!(
            step_report_for(0, &reports[..1]).map(|value| value.step_name),
            Some("one".to_owned())
        );
        assert_eq!(
            step_report_for(1, &reports).map(|value| value.step_name),
            Some("two".to_owned())
        );
    }

    #[test]
    fn step_report_for_returns_none_without_one_new_report() {
        let reports = [report("one"), report("two")];

        assert_eq!(step_report_for(2, &reports), None);
        assert_eq!(step_report_for(0, &reports), None);
        assert_eq!(step_report_for(0, &[]), None);
    }

    #[test]
    fn prepare_creates_the_directories() -> Result<()> {
        let root = tempfile::tempdir()?;
        let store_dir = root.path().join("objects");
        let cache_dir = root.path().join("cache");

        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(store_dir.clone()),
            &cache_dir,
            test_agent(root.path())?,
        )?;

        assert!(store_dir.is_dir());
        assert!(cache_dir.is_dir());
        assert_eq!(manager.cache_dir(), cache_dir);
        Ok(())
    }

    #[test]
    fn prepare_rejects_a_missing_or_empty_agent_file()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let missing = root.path().join("missing-agent");
        let result = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            &missing,
        );
        let error = result.err().ok_or("the missing agent must fail")?;
        assert!(matches!(
            error,
            Error::Input(InputError::InvalidAgent { .. })
        ));
        assert!(
            error.to_string().contains("missing-agent"),
            "the error must name the path: {error}"
        );

        let empty = root.path().join("empty-agent");
        std::fs::write(&empty, [])?;
        let result = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            &empty,
        );
        let error = result.err().ok_or("the empty agent must fail")?;
        assert!(matches!(
            error,
            Error::Input(InputError::InvalidAgent { .. })
        ));
        assert!(
            error.to_string().contains("empty-agent"),
            "the error must name the path: {error}"
        );
        Ok(())
    }

    #[test]
    fn network_is_enabled_by_default() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;

        assert!(manager.network_enabled());
        Ok(())
    }

    #[test]
    fn network_disabled_disables_network_for_new_vms() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().network(false).prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;

        assert!(!manager.network_enabled());
        Ok(())
    }

    #[test]
    fn gvproxy_bin_is_unset_by_default() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;

        assert_eq!(manager.gvproxy_bin, None, "the proxy binary starts unset");
        Ok(())
    }

    #[test]
    fn builder_idle_defaults_to_the_agent() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;

        assert_eq!(
            manager.idle,
            Some(vec![super::agent::PATH.to_owned(), "idle".to_owned()])
        );
        assert_eq!(
            manager.qemu_dir, None,
            "the default qemu directory is unset"
        );
        assert!(
            manager.library_dirs.is_empty(),
            "the default holds no library directories"
        );
        assert_eq!(
            manager.agent_bin,
            root.path().join("cakwe-agent"),
            "the manager holds the configured agent path"
        );
        manager
            .progress
            .report(&cakwe_progress::ProgressEvent::PullStarted {
                reference: "test".to_owned(),
            });
        Ok(())
    }

    #[test]
    fn builder_defaults_and_last_calls_win() -> Result<()> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let root = tempfile::tempdir()?;
        let first_reports = Arc::new(AtomicUsize::new(0));
        let second_reports = Arc::new(AtomicUsize::new(0));
        let first_sink = {
            let count = first_reports.clone();
            Progress::from_closure(move |_event| {
                count.fetch_add(1, Ordering::SeqCst);
            })
        };
        let second_sink = {
            let count = second_reports.clone();
            Progress::from_closure(move |_event| {
                count.fetch_add(1, Ordering::SeqCst);
            })
        };
        let manager = CakweBuilder::new()
            .idle(["first"])
            .idle(["/bin/sh", "-c", "exec sleep 3600"])
            .qemu_dir(root.path().join("qemu-first"))
            .qemu_dir(root.path().join("qemu-second"))
            .library_dir(root.path().join("lib-first"))
            .library_dir(root.path().join("lib-second"))
            .progress(first_sink)
            .progress(second_sink)
            .admission_mode(AdmissionMode::FailFast)
            .admission_mode(AdmissionMode::Wait)
            .max_vcpus(2)
            .max_vcpus(4)
            .prepare(
                StoreSource::Directory(root.path().join("objects")),
                root.path().join("cache"),
                test_agent(root.path())?,
            )?;

        assert_eq!(
            manager.idle,
            Some(vec![
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                "exec sleep 3600".to_owned(),
            ])
        );
        assert_eq!(
            manager.qemu_dir,
            Some(root.path().join("qemu-second")),
            "the last qemu directory wins"
        );
        assert_eq!(
            manager.library_dirs,
            [
                root.path().join("lib-first"),
                root.path().join("lib-second"),
            ],
            "library directories accumulate in call order"
        );
        let policy = manager.admission.policy();
        assert_eq!(policy.mode, AdmissionMode::Wait);
        assert_eq!(policy.max_vcpus, Some(4));
        assert_eq!(policy.max_memory_mib, None);
        assert_eq!(policy.max_concurrent_jobs, None);
        assert_eq!(policy.max_queued_jobs, None);
        assert_eq!(policy.cpu_overcommit, 1.0);

        manager
            .progress
            .report(&cakwe_progress::ProgressEvent::PullStarted {
                reference: "test".to_owned(),
            });
        assert_eq!(
            first_reports.load(Ordering::SeqCst),
            0,
            "the first progress sink loses"
        );
        assert_eq!(
            second_reports.load(Ordering::SeqCst),
            1,
            "the last progress sink wins"
        );
        Ok(())
    }

    #[test]
    fn gvproxy_bin_setters_last_call_wins() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new()
            .gvproxy_bin("/first/gvproxy")
            .gvproxy_bin("/second/gvproxy")
            .prepare(
                StoreSource::Directory(root.path().join("objects")),
                root.path().join("cache"),
                test_agent(root.path())?,
            )?;

        assert_eq!(
            manager.gvproxy_bin.as_deref(),
            Some(std::path::Path::new("/second/gvproxy")),
            "the last proxy binary must win"
        );
        Ok(())
    }

    #[test]
    fn network_setters_last_call_wins() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().network(false).network(true).prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;

        assert!(manager.network_enabled());
        Ok(())
    }

    #[test]
    fn host_info_reports_one_cpu_at_the_minimum() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;

        assert!(manager.host_info().logical_cpus >= 1);
        assert_eq!(manager.running_jobs(), 0);
        assert_eq!(manager.queued_jobs(), 0);
        Ok(())
    }

    #[test]
    fn prepare_rejects_a_zero_admission_limit() -> Result<()> {
        let root = tempfile::tempdir()?;
        let result = CakweBuilder::new().max_vcpus(0).prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        );

        assert!(matches!(
            result,
            Err(Error::Input(InputError::InvalidAdmissionPolicy(_)))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn run_rejects_a_job_above_the_operator_limit() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut policy = AdmissionPolicy::new();
        policy = policy.max_vcpus(1);
        let agent_bin = test_agent(root.path())?;
        let mut builder = CakweBuilder::new();
        builder = builder.admission_policy(policy);
        let manager = builder.prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            agent_bin,
        )?;
        let mut job = Job::new("alpine:3.20");
        job = job.resources(Resources::new(2, 2048));

        let result = manager.run(&job).await;

        assert!(matches!(
            result,
            Err(Error::Resource(ResourceError::ResourcesExceedHost { .. }))
        ));
        assert_eq!(manager.running_jobs(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn reports_empty_stats() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;

        assert_eq!(manager.stats().await?, Stats::default());
        assert!(manager.images().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn rejects_an_empty_image() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;

        let result = manager.run(&Job::new("")).await;

        assert!(matches!(
            result,
            Err(Error::Input(InputError::MissingImage))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn run_with_rejects_an_empty_image() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;

        let result = manager.run_with(&Job::new(""), RunOptions::new()).await;

        assert!(matches!(
            result,
            Err(Error::Input(InputError::MissingImage))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn run_with_options_rejects_an_empty_image() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;

        let mut options = RunOptions::new();
        options = options.on_sample(|_sample| {});
        let result = manager.run_with(&Job::new(""), options).await;

        assert!(matches!(
            result,
            Err(Error::Input(InputError::MissingImage))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn run_with_rejects_a_preset_cancel_token() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let cancel = CancelToken::new();
        cancel.cancel();

        let mut options = RunOptions::new();
        options = options.cancel_token(cancel);
        let result = manager.run_with(&Job::new("alpine:3.22"), options).await;

        assert!(
            matches!(result, Err(Error::Cancelled)),
            "a preset cancel flag must reject the run: {result:?}"
        );
        assert_eq!(manager.running_jobs(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn rejects_an_unknown_image() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let id = ImageId::new("0".repeat(64));

        assert!(matches!(
            manager.boot(&id, &[], &[]).await,
            Err(Error::Resource(ResourceError::ImageNotFound(_)))
        ));
        assert!(matches!(
            manager.image(&id).await,
            Err(Error::Resource(ResourceError::ImageNotFound(_)))
        ));
        assert!(matches!(
            manager.remove_image(&id).await,
            Err(Error::Resource(ResourceError::ImageNotFound(_)))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn remove_image_removes_the_base_disk() -> Result<()> {
        let root = tempfile::tempdir()?;
        let cache = root.path().join("cache");
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            &cache,
            test_agent(root.path())?,
        )?;
        let record = ImageRecord {
            reference: "test:image".to_owned(),
            platform: Platform::linux_amd64(),
            base_key: None,
            manifest: crate::store::Digest::hash_bytes(b"image"),
            layers: Vec::new(),
            size: 0,
            env: Vec::new(),
        };
        image::save(manager.store(), &record).await?;
        let id = record.id();

        let bases = cache.join("bases");
        std::fs::create_dir_all(&bases)?;
        let base = bases.join(format!(
            "{}.qcow2",
            cache::base_key(&id, manager.agent.digest())
        ));
        std::fs::write(&base, b"disk")?;

        manager.remove_image(&id).await?;

        assert!(!base.exists());
        assert!(manager.images().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn a_foreign_record_without_a_base_does_not_need_qemu() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let platform = if Platform::guest() == Platform::linux_amd64() {
            Platform::linux_arm64()
        } else {
            Platform::linux_amd64()
        };
        let record = image::ImageRecord {
            reference: "docker.io/library/alpine:3.22".to_owned(),
            platform,
            base_key: None,
            manifest: crate::store::Digest::hash_bytes(b"foreign"),
            layers: Vec::new(),
            size: 0,
            env: Vec::new(),
        };
        image::save(&manager.store, &record).await?;

        assert!(manager.base_disks().await?.is_empty());
        manager.remove_image(&record.id()).await?;
        assert!(manager.images().await?.is_empty());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn creates_lists_and_removes_a_volume() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "test:cache".parse()?;
        let size = crate::disk::MIN_IMAGE_SIZE;

        let created = manager.create_volume(&name, size).await?;
        assert_eq!(created.name, name);
        assert!(created.stored_bytes > 0);

        let volumes = manager.volumes().await?;
        assert_eq!(volumes.len(), 1);
        assert_eq!(volumes[0].name, name);
        assert!(matches!(
            manager.create_volume(&name, size).await,
            Err(Error::Resource(ResourceError::VolumeExists(_)))
        ));

        manager.remove_volume(&name).await?;
        assert!(manager.volumes().await?.is_empty());
        assert!(matches!(
            manager.volume(&name).await,
            Err(Error::Resource(ResourceError::VolumeNotFound(_)))
        ));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn attach_creates_a_missing_volume_and_checks_the_size() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "auto-cache".parse()?;
        let directory = tempfile::tempdir()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: Some(crate::disk::MIN_IMAGE_SIZE),
        };

        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        assert_eq!(attached.len(), 1);
        assert!(
            manager.volume(&name).await.is_ok(),
            "a missing volume is created in the store"
        );
        drop(attached);

        let larger = volume::VolumeRequest {
            name: name.clone(),
            size: Some(2 * crate::disk::MIN_IMAGE_SIZE),
        };
        assert!(matches!(
            volume::attach(
                &manager.store,
                manager.cache_dir(),
                directory.path(),
                &[larger],
                &Progress::noop(),
                &manager.volume_registry,
                0
            )
            .await,
            Err(Error::Resource(ResourceError::VolumeSizeMismatch { .. }))
        ));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn attach_uses_the_default_size_for_a_new_volume() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "default-cache".parse()?;
        let directory = tempfile::tempdir()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: None,
        };

        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            directory.path(),
            &[request],
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        let path = directory.path().join("probe.qcow2");
        let disk = crate::disk::DiskCache::new(manager.store.clone(), name.as_str())
            .materialize(&path)
            .await?;
        assert_eq!(disk.size(), crate::DEFAULT_VOLUME_SIZE);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn exports_a_volume_to_a_directory() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "test:cache".parse()?;
        let target = root.path().join("cache-out");

        assert!(matches!(
            manager.export_volume(&name, &target).await,
            Err(Error::Resource(ResourceError::VolumeNotFound(_)))
        ));
        assert!(!target.exists(), "no target stays after a failure");

        manager
            .create_volume(&name, crate::disk::MIN_IMAGE_SIZE)
            .await?;
        let exported = manager.export_volume(&name, &target).await?;

        // An empty volume writes an empty directory.
        assert_eq!(exported.entries, 0, "entry count");
        assert_eq!(exported.skipped, 0, "skipped count");
        assert_eq!(exported.bytes, 0, "regular file bytes");
        assert!(target.is_dir(), "the target is a directory");
        let mut entries = std::fs::read_dir(&target)?;
        assert!(entries.next().is_none(), "the directory is empty");
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn export_cancels_a_running_sync_and_reads_the_local_copy() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "sync-cache".parse()?;
        manager
            .create_volume(&name, crate::disk::MIN_IMAGE_SIZE)
            .await?;

        // One attach creates the stable local copy.
        let directory = tempfile::tempdir()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: None,
        };
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        // A background sync of the stable copy starts here.
        let stable = volume::stable_path(manager.cache_dir(), &name);
        let lock = volume::VolumeLock::acquire(&manager.cache_dir().join("locks"), &name)?;
        let cache = DiskCache::new(manager.store.clone(), name.as_str());
        manager.volume_registry.begin_sync(
            &tokio::runtime::Handle::current(),
            name.clone(),
            cache,
            stable,
            lock,
            Progress::noop(),
        );

        let target = root.path().join("sync-out");
        manager.export_volume(&name, &target).await?;

        assert!(target.is_dir(), "the export must succeed during the sync");
        assert_eq!(
            manager.volume_registry.snapshot(&name),
            Some(volume_sync::VolumeSnapshot::Dirty),
            "the export must cancel the sync and mark the volume dirty"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn export_reads_a_dirty_local_copy_without_a_store_copy() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "dirty-cache".parse()?;
        manager
            .create_volume(&name, crate::disk::MIN_IMAGE_SIZE)
            .await?;

        let directory = tempfile::tempdir()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: None,
        };
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        manager.volume_registry.mark_dirty(&name);
        DiskCache::new(manager.store.clone(), name.as_str())
            .delete()
            .await?;

        let target = root.path().join("dirty-out");
        manager.export_volume(&name, &target).await?;
        assert!(
            target.is_dir(),
            "the dirty local copy must export without a store copy"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn export_loads_the_store_copy_after_a_sync() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "cold-cache".parse()?;
        manager
            .create_volume(&name, crate::disk::MIN_IMAGE_SIZE)
            .await?;

        let directory = tempfile::tempdir()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: None,
        };
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        // A finished sync deletes the local copy and the marker.
        let stable = volume::stable_path(manager.cache_dir(), &name);
        let lock = volume::VolumeLock::acquire(&manager.cache_dir().join("locks"), &name)?;
        let cache = DiskCache::new(manager.store.clone(), name.as_str());
        manager.volume_registry.begin_sync(
            &tokio::runtime::Handle::current(),
            name.clone(),
            cache,
            stable.clone(),
            lock,
            Progress::noop(),
        );
        manager.shutdown().await?;
        assert_eq!(
            manager.volume_registry.snapshot(&name),
            None,
            "a finished sync must clear the registry entry"
        );
        assert!(
            !stable.exists(),
            "a synced volume has no local copy after the sync"
        );

        // The export loads the store copy. The load marks dirty.
        let target = root.path().join("cold-out");
        manager.export_volume(&name, &target).await?;
        assert!(
            target.is_dir(),
            "the export must load the store copy after a sync"
        );
        assert_eq!(
            manager.volume_registry.snapshot(&name),
            Some(volume_sync::VolumeSnapshot::Dirty),
            "a load at export must mark the volume dirty"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn export_rejects_a_hot_volume() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "hot-cache".parse()?;
        manager
            .create_volume(&name, crate::disk::MIN_IMAGE_SIZE)
            .await?;

        // The attach stays alive and holds the volume lock.
        let directory = tempfile::tempdir()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: None,
        };
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;

        let target = root.path().join("hot-out");
        let result = manager.export_volume(&name, &target).await;
        assert!(
            matches!(result, Err(Error::Resource(ResourceError::VolumeBusy(_)))),
            "the export must reject a hot volume: {result:?}"
        );
        drop(attached);
        Ok(())
    }

    #[tokio::test]
    async fn prepare_phase_reports_start_finish_and_state() -> Result<()> {
        let seen = Arc::new(Mutex::new(Vec::<cakwe_progress::ProgressEvent>::new()));
        let recorded = seen.clone();
        let progress = Progress::from_closure(move |event| {
            if let Ok(mut events) = recorded.lock() {
                events.push(event.clone());
            }
        });

        with_prepare_phase(&progress, 2, 1, async { Ok::<(), Error>(()) }).await?;
        let success = match seen.lock() {
            Ok(events) => events.clone(),
            Err(_) => return Err(std::io::Error::other("the progress lock is poisoned").into()),
        };
        assert_eq!(success.len(), 2, "one start and one finish: {success:?}");
        assert!(matches!(
            success.first(),
            Some(ProgressEvent::PrepareStarted {
                volumes: 2,
                snapshots: 1
            })
        ));
        assert!(matches!(
            success.last(),
            Some(ProgressEvent::PrepareFinished {
                completed: true,
                ..
            })
        ));

        if let Ok(mut events) = seen.lock() {
            events.clear();
        }
        let result = with_prepare_phase(&progress, 1, 0, async {
            Err::<(), Error>(Error::Cancelled)
        })
        .await;
        assert!(matches!(result, Err(Error::Cancelled)));
        let stopped = match seen.lock() {
            Ok(events) => events.clone(),
            Err(_) => return Err(std::io::Error::other("the progress lock is poisoned").into()),
        };
        assert_eq!(stopped.len(), 2, "one start and one finish: {stopped:?}");
        assert!(matches!(
            stopped.first(),
            Some(ProgressEvent::PrepareStarted {
                volumes: 1,
                snapshots: 0
            })
        ));
        assert!(matches!(
            stopped.last(),
            Some(ProgressEvent::PrepareFinished {
                completed: false,
                ..
            })
        ));

        if let Ok(mut events) = seen.lock() {
            events.clear();
        }
        with_prepare_phase(&progress, 0, 0, async { Ok::<(), Error>(()) }).await?;
        let empty = match seen.lock() {
            Ok(events) => events.clone(),
            Err(_) => return Err(std::io::Error::other("the progress lock is poisoned").into()),
        };
        assert!(
            empty.is_empty(),
            "a run with no volumes or snapshots must report no prepare phase: {empty:?}"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn execute_reports_prepare_progress_before_boot_failure() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "prepare-cache".parse()?;
        let requests = vec![volume::VolumeRequest {
            name: name.clone(),
            size: Some(crate::disk::MIN_IMAGE_SIZE),
        }];
        let permit = manager
            .admission
            .acquire(admission_request(Resources::default(), vec![name]), None)
            .await?;
        let seen = Arc::new(Mutex::new(Vec::<ProgressEvent>::new()));
        let recorded = seen.clone();
        let progress = Progress::from_closure(move |event| {
            if let Ok(mut events) = recorded.lock() {
                events.push(event.clone());
            }
        });
        let boot_events = Arc::new(Mutex::new(Vec::<String>::new()));
        let boot_capture = boot_events.clone();
        let missing = root.path().join("missing.tar");
        let result = manager
            .execute(ExecuteRequest {
                prepared: test_prepared(root.path())?,
                steps: Vec::new(),
                snapshots: vec![SnapshotMount::new(missing, "/data")],
                job_volumes: Vec::new(),
                env: SessionEnv::default(),
                network: false,
                network_default: false,
                resources: Resources::default(),
                permit,
                requests,
                cancel: None,
                on_queued: None,
                sinks: JobSinks {
                    on_boot: Some(Box::new(move |event| {
                        if matches!(event, BootEvent::Started)
                            && let Ok(mut events) = boot_capture.lock()
                        {
                            events.push("started".to_owned());
                        }
                    })),
                    progress,
                    ..Default::default()
                },
            })
            .await;
        assert!(
            matches!(
                result,
                Err(Error::Guest(GuestError::SnapshotSpoolNotFound(_)))
            ),
            "the missing snapshot spool must fail preparation: {result:?}"
        );
        let events = match seen.lock() {
            Ok(events) => events.clone(),
            Err(_) => return Err(std::io::Error::other("the progress lock is poisoned").into()),
        };
        let index_of =
            |predicate: &dyn Fn(&ProgressEvent) -> bool| events.iter().position(predicate);
        let prepare_started = index_of(&|event| {
            matches!(
                event,
                ProgressEvent::PrepareStarted {
                    volumes: 1,
                    snapshots: 1
                }
            )
        })
        .ok_or_else(|| std::io::Error::other("the prepare start must fire"))?;
        let volume_started = index_of(&|event| {
            matches!(
                event,
                ProgressEvent::VolumePrepareStarted { label, .. } if label == "prepare-cache"
            )
        })
        .ok_or_else(|| std::io::Error::other("the volume prepare start must fire"))?;
        let volume_finished = index_of(&|event| {
            matches!(
                event,
                ProgressEvent::VolumePrepareFinished {
                    label,
                    completed: true,
                    ..
                } if label == "prepare-cache"
            )
        })
        .ok_or_else(|| std::io::Error::other("the volume prepare finish must fire"))?;
        let snapshot_started = index_of(&|event| {
            matches!(
                event,
                ProgressEvent::SnapshotPrepareStarted { label } if label == "/data"
            )
        })
        .ok_or_else(|| std::io::Error::other("the snapshot prepare start must fire"))?;
        let snapshot_finished = index_of(&|event| {
            matches!(
                event,
                ProgressEvent::SnapshotPrepareFinished {
                    label,
                    completed: false,
                    ..
                } if label == "/data"
            )
        })
        .ok_or_else(|| std::io::Error::other("the snapshot prepare finish must fire"))?;
        let prepare_finished = index_of(&|event| {
            matches!(
                event,
                ProgressEvent::PrepareFinished {
                    completed: false,
                    ..
                }
            )
        })
        .ok_or_else(|| std::io::Error::other("the prepare stop must fire"))?;
        assert!(
            prepare_started < volume_started
                && volume_started < volume_finished
                && volume_finished < snapshot_started
                && snapshot_started < snapshot_finished
                && snapshot_finished < prepare_finished,
            "the prepare events must keep their phase order: {events:?}"
        );
        let boot = match boot_events.lock() {
            Ok(events) => events.clone(),
            Err(_) => return Err(std::io::Error::other("the boot lock is poisoned").into()),
        };
        assert!(
            boot.is_empty(),
            "a preparation failure must not report boot start: {boot:?}"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn prepare_volumes_retries_a_busy_lock_and_reports_the_wait() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "retry-cache".parse()?;
        manager
            .create_volume(&name, crate::disk::MIN_IMAGE_SIZE)
            .await?;
        let lock = volume::VolumeLock::acquire(&manager.cache_dir().join("locks"), &name)?;
        let notices = Arc::new(Mutex::new(Vec::<QueuedNotice>::new()));
        let captured = notices.clone();
        let sink: QueuedSink = Arc::new(Mutex::new(Some(Box::new(move |notice: QueuedNotice| {
            if let Ok(mut notices) = captured.lock() {
                notices.push(notice);
            }
        }))));
        let requests = vec![volume::VolumeRequest {
            name: name.clone(),
            size: None,
        }];
        let permit = manager
            .admission
            .acquire(
                admission_request(Resources::default(), vec![name.clone()]),
                None,
            )
            .await?;
        let runner = manager.clone();
        let task = tokio::spawn(async move {
            runner
                .prepare_volumes_with_admission(
                    permit,
                    &requests,
                    Resources::default(),
                    0,
                    &Progress::noop(),
                    VolumeLockWait {
                        on_queued: Some(sink),
                        cancel: None,
                        timeout: VOLUME_LOCK_WAIT_TIMEOUT,
                    },
                )
                .await
        });

        let mut saw_notice = false;
        for _ in 0..200 {
            let matched = match notices.lock() {
                Ok(notices) => notices.iter().any(|notice| {
                    notice.reason == QueuedReason::Volume(name.clone()) && notice.position == 1
                }),
                Err(_) => false,
            };
            if matched {
                saw_notice = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            saw_notice,
            "the busy volume lock must emit one queued notice"
        );

        drop(lock);
        let joined = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .map_err(|_| std::io::Error::other("the volume retry did not finish"))??;
        let (_permit, _directory, attached) = joined?;
        assert_eq!(
            attached.first().map(|volume| &volume.name),
            Some(&name),
            "the retry must attach the volume after the lock release"
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn prepare_volumes_times_out_when_a_lock_stays_held() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "stuck-cache".parse()?;
        let _lock = volume::VolumeLock::acquire(&manager.cache_dir().join("locks"), &name)?;
        let requests = vec![volume::VolumeRequest {
            name: name.clone(),
            size: None,
        }];
        let permit = manager
            .admission
            .acquire(
                admission_request(Resources::default(), vec![name.clone()]),
                None,
            )
            .await?;
        let wait_timeout = Duration::from_secs(1);

        let result = manager
            .prepare_volumes_with_admission(
                permit,
                &requests,
                Resources::default(),
                0,
                &Progress::noop(),
                VolumeLockWait {
                    on_queued: None,
                    cancel: None,
                    timeout: wait_timeout,
                },
            )
            .await;

        match result {
            Err(Error::Resource(ResourceError::VolumeLockTimeout {
                volume,
                wait_seconds,
            })) => {
                assert_eq!(volume, name, "the timeout must name the held volume");
                assert_eq!(
                    wait_seconds,
                    wait_timeout.as_secs(),
                    "the timeout must report the wait bound"
                );
            }
            Err(other) => {
                return Err(std::io::Error::other(format!(
                    "the held volume lock must time out: {other}"
                ))
                .into());
            }
            Ok(_) => {
                return Err(std::io::Error::other(
                    "the held volume lock must not attach the volume",
                )
                .into());
            }
        }
        assert_eq!(
            manager.running_jobs(),
            0,
            "a timed out wait must release the admission permit"
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn prepare_volumes_cancels_during_a_lock_retry() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "cancelled-cache".parse()?;
        let _lock = volume::VolumeLock::acquire(&manager.cache_dir().join("locks"), &name)?;
        let cancel = CancelToken::new();
        let cancel_in_sink = cancel.clone();
        let sink: QueuedSink =
            Arc::new(Mutex::new(Some(Box::new(move |_notice: QueuedNotice| {
                cancel_in_sink.cancel();
            }))));
        let requests = vec![volume::VolumeRequest {
            name: name.clone(),
            size: None,
        }];
        let permit = manager
            .admission
            .acquire(
                admission_request(Resources::default(), vec![name.clone()]),
                None,
            )
            .await?;

        let started = tokio::time::Instant::now();
        let result = manager
            .prepare_volumes_with_admission(
                permit,
                &requests,
                Resources::default(),
                0,
                &Progress::noop(),
                VolumeLockWait {
                    on_queued: Some(sink),
                    cancel: Some(&cancel),
                    timeout: VOLUME_LOCK_WAIT_TIMEOUT,
                },
            )
            .await;

        match &result {
            Err(Error::Cancelled) => {}
            Err(other) => {
                return Err(std::io::Error::other(format!(
                    "a cancel during the lock retry must stop the wait: {other}"
                ))
                .into());
            }
            Ok(_) => {
                return Err(std::io::Error::other(
                    "a cancel during the lock retry must not attach the volume",
                )
                .into());
            }
        }
        assert!(
            started.elapsed() < VOLUME_LOCK_RETRY_INTERVAL,
            "a cancel during the lock retry must stop before the retry sleep ends: waited {:?}",
            started.elapsed()
        );
        assert_eq!(
            manager.running_jobs(),
            0,
            "a cancelled retry must release the admission permit"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn attach_uses_a_present_valid_local_copy_without_a_store_copy() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "hit-cache".parse()?;
        manager
            .create_volume(&name, crate::disk::MIN_IMAGE_SIZE)
            .await?;

        let directory = tempfile::tempdir()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: None,
        };
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        let stable = volume::stable_path(manager.cache_dir(), &name);
        let before = crate::store::Digest::hash_bytes(std::fs::read(&stable)?);
        DiskCache::new(manager.store.clone(), name.as_str())
            .delete()
            .await?;

        let second_directory = tempfile::tempdir()?;
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            second_directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        assert_eq!(
            crate::store::Digest::hash_bytes(std::fs::read(&stable)?),
            before,
            "a present valid local copy must hit without a store load"
        );
        assert!(
            !DiskCache::new(manager.store.clone(), name.as_str())
                .exists()
                .await?,
            "a local hit must not recreate the store copy"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn attach_reports_volume_prepare_events_to_the_given_sink() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "reported-cache".parse()?;
        manager
            .create_volume(&name, crate::disk::MIN_IMAGE_SIZE)
            .await?;
        let stored_bytes = DiskCache::new(manager.store.clone(), name.as_str())
            .stored_size()
            .await?
            .ok_or_else(|| std::io::Error::other("the volume must be stored"))?;

        let seen = Arc::new(Mutex::new(Vec::<ProgressEvent>::new()));
        let recorded = seen.clone();
        let progress = Progress::from_closure(move |event| {
            if let Ok(mut events) = recorded.lock() {
                events.push(event.clone());
            }
        });
        let directory = tempfile::tempdir()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: None,
        };
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            directory.path(),
            std::slice::from_ref(&request),
            &progress,
            &manager.volume_registry,
            0,
        )
        .await?;
        assert_eq!(attached.len(), 1);
        let events = match seen.lock() {
            Ok(events) => events.clone(),
            Err(_) => return Err(std::io::Error::other("the progress lock is poisoned").into()),
        };
        let started = events.iter().position(|event| {
            matches!(
                event,
                ProgressEvent::VolumePrepareStarted { label, total_bytes }
                    if label == "reported-cache" && *total_bytes == stored_bytes
            )
        });
        let finished = events.iter().position(|event| {
            matches!(
                event,
                ProgressEvent::VolumePrepareFinished {
                    label,
                    done_bytes,
                    total_bytes,
                    completed: true,
                    ..
                } if label == "reported-cache"
                    && *done_bytes == stored_bytes
                    && *total_bytes == stored_bytes
            )
        });
        let started =
            started.ok_or_else(|| std::io::Error::other("the volume prepare start must fire"))?;
        let finished =
            finished.ok_or_else(|| std::io::Error::other("the volume prepare finish must fire"))?;
        assert!(
            started < finished,
            "the volume prepare start must come before its finish: {events:?}"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn attach_replaces_a_corrupt_local_copy_from_the_store_copy() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "corrupt-cache".parse()?;
        manager
            .create_volume(&name, crate::disk::MIN_IMAGE_SIZE)
            .await?;

        let directory = tempfile::tempdir()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: None,
        };
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        let stable = volume::stable_path(manager.cache_dir(), &name);
        std::fs::write(&stable, b"not a qcow2 image")?;

        let second_directory = tempfile::tempdir()?;
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            second_directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        assert_eq!(
            crate::disk::check_volume_image(&stable)?,
            crate::disk::MIN_IMAGE_SIZE,
            "a corrupt local copy must fall back to the store copy"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn attach_replaces_a_torn_local_copy_from_the_store_copy() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "torn-cache".parse()?;
        manager
            .create_volume(&name, crate::disk::MIN_IMAGE_SIZE)
            .await?;

        let directory = tempfile::tempdir()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: None,
        };
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        // A valid qcow2 header over a zeroed virtual disk. The
        // ext4 superblock read must fail the probe.
        let stable = volume::stable_path(manager.cache_dir(), &name);
        let raw = root.path().join("zero.ext4");
        let file = std::fs::File::create(&raw)?;
        file.set_len(crate::disk::MIN_IMAGE_SIZE)?;
        drop(file);
        crate::disk::convert(&raw, &stable)?;

        let second_directory = tempfile::tempdir()?;
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            second_directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        assert_eq!(
            crate::disk::check_volume_image(&stable)?,
            crate::disk::MIN_IMAGE_SIZE,
            "a torn local copy must reconstruct from the store copy"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn attach_creates_a_fresh_volume_when_both_copies_are_corrupt() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "fresh-cache".parse()?;
        manager
            .create_volume(&name, crate::disk::MIN_IMAGE_SIZE)
            .await?;

        let directory = tempfile::tempdir()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: None,
        };
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        let stable = volume::stable_path(manager.cache_dir(), &name);
        std::fs::write(&stable, b"not a qcow2 image")?;
        let key = DiskCache::new(manager.store.clone(), name.as_str())
            .key()
            .to_owned();
        let garbage = root.path().join("garbage.zst");
        std::fs::write(&garbage, b"not zstd data")?;
        let file = tokio::fs::File::open(&garbage).await?;
        manager.store.put_named(&key, file).await?;

        let second_directory = tempfile::tempdir()?;
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            second_directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        assert_eq!(
            crate::disk::check_volume_image(&stable)?,
            crate::DEFAULT_VOLUME_SIZE,
            "two corrupt copies must create a fresh empty volume"
        );
        assert!(
            manager.volume(&name).await.is_ok(),
            "a fresh volume must store a usable copy"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn attach_replaces_a_legacy_gzip_store_copy_with_a_fresh_volume() -> Result<()> {
        let fixture_store = Store::new(object_store::memory::InMemory::new());
        let fixture_directory = tempfile::tempdir()?;
        let fixture_path = fixture_directory.path().join("legacy.qcow2");
        let fixture = DiskCache::new(fixture_store, "fixture")
            .size(crate::disk::MIN_IMAGE_SIZE)
            .materialize(&fixture_path)
            .await?;
        assert!(!fixture.loaded(), "the fixture must create a new volume");
        let bytes = std::fs::read(fixture.path())?;
        let archive = crate::disk::gzip_archive_for_test(&bytes)?;
        assert!(
            archive.starts_with(&[0x1f, 0x8b]),
            "the legacy fixture must hold a gzip archive"
        );

        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "legacy-gzip-cache".parse()?;
        let key = DiskCache::new(manager.store.clone(), name.as_str())
            .key()
            .to_owned();
        manager.store.put_named(&key, archive.as_slice()).await?;

        let directory = tempfile::tempdir()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: None,
        };
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        let stable = volume::stable_path(manager.cache_dir(), &name);
        assert_eq!(
            crate::disk::check_volume_image(&stable)?,
            crate::DEFAULT_VOLUME_SIZE,
            "a legacy gzip store copy must be replaced with a fresh volume"
        );
        assert!(
            !volume::marker_path(&stable).exists(),
            "the fresh volume must not leave a dirty marker"
        );
        let mut stored = Vec::new();
        assert!(
            manager.store.get_named(&key, &mut stored).await?,
            "the fresh volume must be stored under the volume key"
        );
        assert!(
            stored.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]),
            "the fresh volume store copy must use zstd"
        );
        assert_ne!(
            stored, archive,
            "the fresh zstd object must replace the legacy gzip object"
        );
        let volumes = stable.parent().ok_or_else(|| {
            std::io::Error::other("the stable volume path must have a parent directory")
        })?;
        for entry in std::fs::read_dir(volumes)? {
            let entry = entry?;
            let entry_name = entry.file_name();
            let text = entry_name.to_string_lossy();
            assert!(
                !text.starts_with(".cakwe-decompress-"),
                "no decompress temp file may stay after repair: {text}"
            );
            assert!(
                !text.starts_with(".tmp"),
                "no archive tempdir may stay after repair: {text}"
            );
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn attach_creates_a_fresh_volume_when_the_store_copy_is_not_a_qcow2_image() -> Result<()>
    {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "zstd-cache".parse()?;
        manager
            .create_volume(&name, crate::disk::MIN_IMAGE_SIZE)
            .await?;

        let directory = tempfile::tempdir()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: None,
        };
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        let stable = volume::stable_path(manager.cache_dir(), &name);
        std::fs::write(&stable, b"not a qcow2 image")?;
        // A valid zstd object over invalid qcow2 content. The
        // decompress step succeeds. The qcow2 read must fail.
        let garbage = root.path().join("garbage.bin");
        std::fs::write(&garbage, b"not a qcow2 image")?;
        DiskCache::new(manager.store.clone(), name.as_str())
            .save(&garbage)
            .await?;

        let second_directory = tempfile::tempdir()?;
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            second_directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        assert_eq!(
            crate::disk::check_volume_image(&stable)?,
            crate::DEFAULT_VOLUME_SIZE,
            "a store copy with no qcow2 header must create a fresh empty volume"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn attach_restarts_preparation_when_the_store_copy_is_corrupt() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "restart-cache".parse()?;
        let garbage = root.path().join("garbage.bin");
        let mut bytes = vec![0_u8; 4 * 1024 * 1024];
        let mut state = 0x9e37_79b9_u32;
        for byte in &mut bytes {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = (state >> 24) as u8;
        }
        bytes[0] = 0;
        std::fs::write(&garbage, &bytes)?;
        let cache = DiskCache::new(manager.store.clone(), name.as_str());
        cache.save(&garbage).await?;
        let stored_bytes = cache
            .stored_size()
            .await?
            .ok_or_else(|| std::io::Error::other("the corrupt store copy must exist"))?;

        let seen = Arc::new(Mutex::new(Vec::<ProgressEvent>::new()));
        let recorded = seen.clone();
        let progress = Progress::from_closure(move |event| {
            if let Ok(mut events) = recorded.lock() {
                events.push(event.clone());
            }
        });
        let directory = tempfile::tempdir()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: Some(crate::disk::MIN_IMAGE_SIZE),
        };
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            directory.path(),
            std::slice::from_ref(&request),
            &progress,
            &manager.volume_registry,
            0,
        )
        .await?;
        assert_eq!(attached.len(), 1);
        let events = match seen.lock() {
            Ok(events) => events.clone(),
            Err(_) => return Err(std::io::Error::other("the progress lock is poisoned").into()),
        };
        let mut starts: Vec<u64> = Vec::new();
        let mut current_total: Option<u64> = None;
        let mut last_done = 0_u64;
        let mut finished_total: Option<u64> = None;
        let mut first_segment_saw_progress = false;
        for event in &events {
            match event {
                ProgressEvent::VolumePrepareStarted { label, total_bytes }
                    if label.as_str() == name.as_str() =>
                {
                    starts.push(*total_bytes);
                    current_total = Some(*total_bytes);
                    last_done = 0;
                }
                ProgressEvent::VolumePrepareProgress {
                    label,
                    done_bytes,
                    total_bytes,
                } if label.as_str() == name.as_str() => {
                    assert_eq!(
                        Some(*total_bytes),
                        current_total,
                        "a progress total must match its latest start total"
                    );
                    assert!(
                        *done_bytes >= last_done,
                        "progress must not regress within one attempt: {events:?}"
                    );
                    assert!(
                        *done_bytes <= *total_bytes,
                        "progress must stay within its total: {events:?}"
                    );
                    if starts.len() == 1 {
                        first_segment_saw_progress = true;
                    }
                    last_done = *done_bytes;
                }
                ProgressEvent::VolumePrepareFinished {
                    label,
                    done_bytes,
                    total_bytes,
                    completed: true,
                    ..
                } if label.as_str() == name.as_str() => {
                    assert_eq!(
                        Some(*total_bytes),
                        current_total,
                        "the finish total must match its latest start total"
                    );
                    assert_eq!(
                        done_bytes, total_bytes,
                        "a completed finish must carry its full total"
                    );
                    finished_total = Some(*total_bytes);
                }
                _ => {}
            }
        }
        assert_eq!(
            starts.first().copied(),
            Some(stored_bytes),
            "the corrupt load must start with the stored size"
        );
        assert!(
            first_segment_saw_progress,
            "the corrupt load must report progress before the replacement"
        );
        assert!(
            starts.len() >= 2,
            "the replacement must start a new preparation attempt: {events:?}"
        );
        let Some(final_start) = starts.last().copied() else {
            return Err(std::io::Error::other("the replacement must emit a start").into());
        };
        assert_eq!(
            final_start,
            crate::disk::MIN_IMAGE_SIZE,
            "the replacement total must use the configured volume size"
        );
        assert_eq!(
            finished_total,
            Some(final_start),
            "the finish total must match the replacement start total"
        );
        assert_ne!(
            starts[0], final_start,
            "the replacement total must differ from the corrupt load total"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn attach_loads_the_store_copy_when_only_the_marker_stays() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "marker-cache".parse()?;
        manager
            .create_volume(&name, crate::disk::MIN_IMAGE_SIZE)
            .await?;

        let directory = tempfile::tempdir()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: None,
        };
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        let stable = volume::stable_path(manager.cache_dir(), &name);
        std::fs::remove_file(&stable)?;
        volume::write_dirty_marker(&stable)?;

        let second_directory = tempfile::tempdir()?;
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            second_directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        assert_eq!(
            crate::disk::check_volume_image(&stable)?,
            crate::disk::MIN_IMAGE_SIZE,
            "a marker with no local copy must load the store copy"
        );
        assert!(
            !volume::marker_path(&stable).exists(),
            "a store load must clear the stale marker"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn shutdown_returns_volume_save_for_a_failed_sync() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "failed-cache".parse()?;
        manager
            .create_volume(&name, crate::disk::MIN_IMAGE_SIZE)
            .await?;

        let directory = tempfile::tempdir()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: None,
        };
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        // The save must fail on the missing local copy. The
        // marker stays. The shutdown must report the failure.
        let stable = volume::stable_path(manager.cache_dir(), &name);
        std::fs::remove_file(&stable)?;
        let lock = volume::VolumeLock::acquire(&manager.cache_dir().join("locks"), &name)?;
        let cache = DiskCache::new(manager.store.clone(), name.as_str());
        manager.volume_registry.begin_sync(
            &tokio::runtime::Handle::current(),
            name.clone(),
            cache,
            stable.clone(),
            lock,
            Progress::noop(),
        );

        let shutdown = manager.shutdown().await;
        assert!(
            matches!(shutdown, Err(Error::Guest(GuestError::VolumeSave { .. }))),
            "the shutdown must return volume_save for a failed sync: {shutdown:?}"
        );
        if let Err(error) = &shutdown {
            assert!(matches!(error, Error::Guest(GuestError::VolumeSave { .. })));
            assert!(
                error
                    .to_string()
                    .contains("the manager could not save the volume `failed-cache`"),
                "the shutdown error must carry the full message: {error}"
            );
            assert!(
                !error.to_string().contains(';'),
                "the shutdown error message must contain no semicolon: {error}"
            );
        }
        assert!(
            volume::marker_path(&stable).exists(),
            "a failed sync must keep the dirty marker"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn shutdown_cancels_a_sync_that_outruns_the_grace() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "slow-cache".parse()?;
        manager
            .create_volume(&name, crate::disk::MIN_IMAGE_SIZE)
            .await?;

        let directory = tempfile::tempdir()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: None,
        };
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        let stable = volume::stable_path(manager.cache_dir(), &name);
        let file = std::fs::File::create(&stable)?;
        file.set_len(512 * 1024 * 1024)?;
        drop(file);
        let lock = volume::VolumeLock::acquire(&manager.cache_dir().join("locks"), &name)?;
        let cache = DiskCache::new(manager.store.clone(), name.as_str());
        let stored_before = cache.stored_size().await?;
        manager.volume_registry.begin_sync(
            &tokio::runtime::Handle::current(),
            name.clone(),
            cache,
            stable.clone(),
            lock,
            Progress::noop(),
        );
        // Wait for the marker. The task writes it at its start.
        for _ in 0..200 {
            if volume::marker_path(&stable).exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            volume::marker_path(&stable).exists(),
            "the sync task must write the dirty marker at its start"
        );

        let shutdown = manager
            .shutdown_with_grace(std::time::Duration::from_millis(10))
            .await;

        assert!(
            matches!(shutdown, Ok(())),
            "a cancelled sync is not a shutdown failure: {shutdown:?}"
        );
        assert!(
            stable.exists(),
            "a cancelled sync must keep the local copy for a later retry"
        );
        assert!(
            volume::marker_path(&stable).exists(),
            "a cancelled sync must keep the dirty marker for a later retry"
        );
        assert!(
            manager.volume_registry.running_sync_names().is_empty(),
            "no sync may run after the shutdown"
        );
        let stored_after = DiskCache::new(manager.store.clone(), name.as_str())
            .stored_size()
            .await?;
        assert_eq!(
            stored_after, stored_before,
            "a cancelled sync must publish nothing to the store"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn confirmed_shutdown_cancels_running_volume_saves() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "confirmed-cache".parse()?;
        manager
            .create_volume(&name, crate::disk::MIN_IMAGE_SIZE)
            .await?;

        let directory = tempfile::tempdir()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: None,
        };
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        let stable = volume::stable_path(manager.cache_dir(), &name);
        let file = std::fs::File::create(&stable)?;
        file.set_len(512 * 1024 * 1024)?;
        drop(file);
        let lock = volume::VolumeLock::acquire(&manager.cache_dir().join("locks"), &name)?;
        let cache = DiskCache::new(manager.store.clone(), name.as_str());
        let stored_before = cache.stored_size().await?;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = seen.clone();
        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let gate_sink = gate.clone();
        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let progress = Progress::from_closure(move |event| {
            if let Ok(mut events) = recorded.lock() {
                events.push(event.clone());
            }
            if matches!(event, ProgressEvent::VolumeSaveStarted { .. }) {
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
        manager.volume_registry.begin_sync(
            &tokio::runtime::Handle::current(),
            name.clone(),
            cache,
            stable.clone(),
            lock,
            progress,
        );
        let started =
            tokio::time::timeout(std::time::Duration::from_secs(5), started_rx.recv()).await;
        let started = matches!(started, Ok(Some(())));
        assert!(
            manager.running_volume_saves() > 0,
            "the running sync must count as active work"
        );

        manager.cancel_volume_saves();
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
        let shutdown = manager.shutdown_confirmed().await;

        assert!(
            matches!(shutdown, Ok(())),
            "a cancelled sync is not a shutdown failure: {shutdown:?}"
        );
        assert_eq!(
            manager.running_volume_saves(),
            0,
            "no volume save may remain active after a confirmed shutdown"
        );
        assert!(stable.exists(), "a cancelled sync must keep the local copy");
        let stored_after = DiskCache::new(manager.store.clone(), name.as_str())
            .stored_size()
            .await?;
        assert_eq!(
            stored_after, stored_before,
            "a cancelled sync must publish nothing to the store"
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
                .any(|event| matches!(event, ProgressEvent::VolumeSaveStarted { .. })),
            "the save must report its start: {events:?}"
        );
        assert!(
            events
                .iter()
                .any(|event| matches!(event, ProgressEvent::VolumeSaveCancelled { .. })),
            "the confirmed shutdown must report the save cancellation: {events:?}"
        );
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, ProgressEvent::VolumeSaveFinished { .. })),
            "a cancelled save must not report a finish: {events:?}"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn confirmed_shutdown_cancels_a_late_save_after_confirm() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "late-cache".parse()?;
        manager
            .create_volume(&name, crate::disk::MIN_IMAGE_SIZE)
            .await?;

        let directory = tempfile::tempdir()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: None,
        };
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        let stable = volume::stable_path(manager.cache_dir(), &name);
        let file = std::fs::File::create(&stable)?;
        file.set_len(4096)?;
        drop(file);
        let lock = volume::VolumeLock::acquire(&manager.cache_dir().join("locks"), &name)?;
        let cache = DiskCache::new(manager.store.clone(), name.as_str());
        let stored_before = cache.stored_size().await?;
        manager.cancel_volume_saves();
        manager.volume_registry.begin_sync(
            &tokio::runtime::Handle::current(),
            name.clone(),
            cache,
            stable.clone(),
            lock,
            Progress::noop(),
        );

        let shutdown = manager.shutdown_confirmed().await;

        assert!(
            matches!(shutdown, Ok(())),
            "a late cancelled sync is not a shutdown failure: {shutdown:?}"
        );
        assert_eq!(
            manager.running_volume_saves(),
            0,
            "a late save must not remain active after a confirmed shutdown"
        );
        assert!(
            stable.exists(),
            "a late cancelled save must keep the local copy"
        );
        let stored_after = DiskCache::new(manager.store.clone(), name.as_str())
            .stored_size()
            .await?;
        assert_eq!(
            stored_after, stored_before,
            "a late cancelled save must publish nothing to the store"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remove_volume_clears_the_local_copy_and_the_marker() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let name: VolumeName = "remove-cache".parse()?;
        manager
            .create_volume(&name, crate::disk::MIN_IMAGE_SIZE)
            .await?;

        let directory = tempfile::tempdir()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: None,
        };
        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &manager.volume_registry,
            0,
        )
        .await?;
        drop(attached);

        let stable = volume::stable_path(manager.cache_dir(), &name);
        volume::write_dirty_marker(&stable)?;
        manager.remove_volume(&name).await?;

        assert!(!stable.exists(), "remove must clear the stable local copy");
        assert!(
            !volume::marker_path(&stable).exists(),
            "remove must clear the dirty marker"
        );
        Ok(())
    }

    #[test]
    fn volume_requests_are_distinct_and_ordered() -> crate::error::Result<()> {
        let cache: VolumeName = "cache".parse()?;
        let target: VolumeName = "target".parse()?;
        let mut one = Step::sh("one");
        one = one.volume(VolumeMount::new(cache.clone(), "/cache"));
        let mut two = Step::sh("two");
        two = two.volume(VolumeMount::new(target.clone(), "/target"));
        two = two.volume(VolumeMount::new(cache.clone(), "/cache"));
        let steps = vec![one, two];

        let requests = volume::requests(&[], &steps)?;
        let names: Vec<_> = requests
            .iter()
            .map(|request| request.name.clone())
            .collect();
        assert_eq!(names, vec![cache, target]);
        Ok(())
    }

    #[test]
    fn volume_requests_take_one_size_and_reject_a_conflict() -> crate::error::Result<()> {
        let cache: VolumeName = "cache".parse()?;
        let mut one = Step::sh("one");
        one = one.volume(VolumeMount::new(cache.clone(), "/cache"));
        let mut sized = VolumeMount::new(cache.clone(), "/other");
        sized = sized.size(crate::disk::MIN_IMAGE_SIZE);
        let mut two = Step::sh("two");
        two = two.volume(sized);
        let steps = vec![one, two];

        let requests = volume::requests(&[], &steps)?;
        assert_eq!(requests[0].size, Some(crate::disk::MIN_IMAGE_SIZE));

        let mut sized_one = VolumeMount::new(cache.clone(), "/cache");
        sized_one = sized_one.size(crate::disk::MIN_IMAGE_SIZE);
        let mut one = Step::sh("one");
        one = one.volume(sized_one);
        let mut sized_two = VolumeMount::new(cache.clone(), "/other");
        sized_two = sized_two.size(2 * crate::disk::MIN_IMAGE_SIZE);
        let mut two = Step::sh("two");
        two = two.volume(sized_two);
        let steps = vec![one, two];
        assert!(matches!(
            volume::requests(&[], &steps),
            Err(Error::Resource(ResourceError::VolumeSizeConflict { .. }))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn remove_image_sweeps_objects_no_image_reaches() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let shared = crate::store::Digest::hash_bytes(b"shared");
        let only_a = crate::store::Digest::hash_bytes(b"only-a");
        let manifest_a_bytes =
            format!(r#"{{"layers":[{{"digest":"{shared}"}},{{"digest":"{only_a}"}}]}}"#)
                .into_bytes();
        let manifest_b_bytes = format!(r#"{{"layers":[{{"digest":"{shared}"}}]}}"#).into_bytes();
        let manifest_a = crate::store::Digest::hash_bytes(&manifest_a_bytes);
        let manifest_b = crate::store::Digest::hash_bytes(&manifest_b_bytes);
        manager
            .store()
            .put_bytes(&manifest_a, &manifest_a_bytes)
            .await
            .map_err(Error::from)?;
        manager
            .store()
            .put_bytes(&manifest_b, &manifest_b_bytes)
            .await
            .map_err(Error::from)?;
        manager
            .store()
            .put_bytes(&shared, b"shared")
            .await
            .map_err(Error::from)?;
        manager
            .store()
            .put_bytes(&only_a, b"only-a")
            .await
            .map_err(Error::from)?;

        let record_a = image::ImageRecord {
            reference: "test:a".to_owned(),
            platform: Platform::linux_amd64(),
            base_key: None,
            manifest: manifest_a.clone(),
            layers: vec![shared.clone(), only_a.clone()],
            size: 0,
            env: Vec::new(),
        };
        let record_b = image::ImageRecord {
            reference: "test:b".to_owned(),
            platform: Platform::linux_amd64(),
            base_key: None,
            manifest: manifest_b.clone(),
            layers: vec![shared.clone()],
            size: 0,
            env: Vec::new(),
        };
        image::save(manager.store(), &record_a).await?;
        image::save(manager.store(), &record_b).await?;

        let sweep = manager.remove_image(&record_a.id()).await?;

        let manifest_a_bytes = u64::try_from(manifest_a_bytes.len()).unwrap_or(u64::MAX);
        assert_eq!(
            sweep,
            ObjectSweep::Completed {
                objects: 2,
                object_bytes: manifest_a_bytes + 6,
            }
        );
        assert!(
            manager.store().has(&shared).await?,
            "the shared layer stays"
        );
        assert!(manager.store().has(&manifest_b).await?);
        assert!(!manager.store().has(&only_a).await?);
        assert!(!manager.store().has(&manifest_a).await?);
        assert_eq!(manager.images().await?.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn remove_image_skips_the_sweep_while_a_pull_runs() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let orphan = crate::store::Digest::hash_bytes(b"orphan");
        manager
            .store()
            .put_bytes(&orphan, b"orphan")
            .await
            .map_err(Error::from)?;
        let record = image::ImageRecord {
            reference: "test:image".to_owned(),
            platform: Platform::linux_amd64(),
            base_key: None,
            manifest: crate::store::Digest::hash_bytes(b"manifest"),
            layers: Vec::new(),
            size: 0,
            env: Vec::new(),
        };
        image::save(manager.store(), &record).await?;

        let pull = store_lock::StoreLock::shared(manager.cache_dir()).await?;
        let sweep = manager.remove_image(&record.id()).await?;
        assert_eq!(
            sweep,
            ObjectSweep::Skipped,
            "the sweep must wait for the pull"
        );
        assert!(manager.store().has(&orphan).await?);
        assert!(manager.images().await?.is_empty());

        drop(pull);
        let removed = manager.remove_all_images().await?;
        assert!(removed.removed.is_empty());
        assert!(removed.skipped.is_empty());
        assert_eq!(
            removed.sweep,
            ObjectSweep::Completed {
                objects: 1,
                object_bytes: 6,
            }
        );
        assert!(!manager.store().has(&orphan).await?);
        Ok(())
    }

    #[tokio::test]
    async fn remove_all_images_removes_every_image() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        for reference in ["test:a", "test:b"] {
            let record = image::ImageRecord {
                reference: reference.to_owned(),
                platform: Platform::linux_amd64(),
                base_key: None,
                manifest: crate::store::Digest::hash_bytes(reference.as_bytes()),
                layers: Vec::new(),
                size: 0,
                env: Vec::new(),
            };
            image::save(manager.store(), &record).await?;
        }

        let removed = manager.remove_all_images().await?;

        assert_eq!(removed.removed.len(), 2);
        assert!(removed.skipped.is_empty());
        assert!(matches!(removed.sweep, ObjectSweep::Completed { .. }));
        assert!(manager.images().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn removes_a_base_disk_by_key() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let bases = manager.cache_dir().join("bases");
        std::fs::create_dir_all(&bases)?;
        let key = "b".repeat(64);
        let base = bases.join(format!("{key}.qcow2"));
        std::fs::write(&base, b"disk")?;

        assert!(matches!(
            manager.remove_base_disk("bad").await,
            Err(Error::Input(InputError::InvalidBaseDiskKey(_)))
        ));
        assert!(matches!(
            manager.remove_base_disk(&"c".repeat(64)).await,
            Err(Error::Resource(ResourceError::BaseDiskNotFound(_)))
        ));

        manager.remove_base_disk(&key).await?;
        assert!(!base.exists());
        Ok(())
    }

    #[tokio::test]
    async fn remove_refuses_a_base_disk_of_an_indexed_image() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = CakweBuilder::new().prepare(
            StoreSource::Directory(root.path().join("objects")),
            root.path().join("cache"),
            test_agent(root.path())?,
        )?;
        let record = image::ImageRecord {
            reference: "docker.io/library/alpine:3.22".to_owned(),
            platform: Platform::linux_amd64(),
            base_key: None,
            manifest: crate::store::Digest::hash_bytes(b"manifest"),
            layers: Vec::new(),
            size: 0,
            env: Vec::new(),
        };
        image::save(&manager.store, &record).await?;
        let key = cache::base_key(&record.id(), manager.agent.digest());
        let bases = manager.cache_dir().join("bases");
        std::fs::create_dir_all(&bases)?;
        std::fs::write(bases.join(format!("{key}.qcow2")), b"disk")?;

        let disks = manager.base_disks().await?;
        assert_eq!(disks.len(), 1);
        assert_eq!(
            disks[0].reference.as_deref(),
            Some("docker.io/library/alpine:3.22")
        );
        assert!(matches!(
            manager.remove_base_disk(&key).await,
            Err(Error::Resource(ResourceError::BaseDiskInUse { .. }))
        ));
        Ok(())
    }
}
