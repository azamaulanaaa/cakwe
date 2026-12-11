//! The cakwe: the public façade over the image, cache, and VM stages.
//!
//! [`Cakwe`] owns the host resources: the object store, the base-disk
//! cache, the durable volumes, and the booted VMs. It
//! exposes the resource lifecycle (`pull`, `image`, `images`, `stats`,
//! `remove_image`, `prune`, `volumes`, `volume`, `create_volume`,
//! `remove_volume`, `export_volume`, `boot`) and two recipes,
//! [`Cakwe::run`] and [`Cakwe::run_image`], that compose them.
//!
//! The `agent`, `image`, `cache`, `snapshot`, `vm`, and `session` modules are private to this
//! module. The cache layout, the base key, and the VM wiring are therefore not
//! part of the API.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use cakwe_disk::{
    CACHE_PREFIX, DiskCache, GROUP_ALIGN, RootBuilder, RootDisks, create_blank_upper,
};
use cakwe_image::Platform;
use cakwe_platform::{Error as WorkloadError, Execution};
use cakwe_progress::Progress;
use cakwe_store::Store;
use cakwe_vm::DiskAttachment;
use object_store::local::LocalFileSystem;

use crate::admission::{
    AdmissionMode, AdmissionPermit, AdmissionPolicy, AdmissionRequest, AdmissionScheduler,
    CancelToken, QueuedNotice, QueuedSink, host_pressure_low,
};
use crate::error::{Error, GuestError, HostError, InputError, ResourceError, Result};
use crate::job::{
    FinishedStep, Job, Outcome, OutputStream, Resources, SnapshotMount, StartedStep, Step,
    StepOutputChunk, VolumeMount,
};
use crate::monitoring::{StepReport, VmMonitorSample};
use crate::resource::{
    BaseDisk, ExportedVolume, Image, ImageId, Pruned, Stats, VmId, Volume, VolumeName,
};

mod agent;
mod async_session;
mod cache;
mod emulator;
mod image;
mod session;
mod snapshot;
mod store_lock;
mod store_objects;
mod vm;
mod volume;

use agent::Agent;
pub use async_session::AsyncVmSession;
use emulator::BinfmtRegistration;
use image::ImageRecord;
pub use session::VmSession;
use session::{SessionDisks, SessionEnv};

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
/// Build a manager with [`Cakwe::builder`].
///
/// The current executable must dispatch [`cakwe_vm::worker_main`] when
/// [`cakwe_vm::is_worker`] is true; the VM runs in a supervised worker
/// process.
///
/// The guest entrypoint must exist in the image. The default is the injected
/// agent at `/.cakwe/agent`, which keeps the VM alive without a shell, so a
/// distroless image boots. Use [`CakweBuilder::idle`] to run a
/// different entrypoint.
///
/// Guest network access is a setting at VM boot. Use
/// [`CakweBuilder::network`] with `false` to disable network access for
/// every VM. Code cannot change this value for a running VM.
#[derive(Clone)]
pub struct Cakwe {
    store: Store,
    cache_dir: PathBuf,
    idle: Option<Vec<String>>,
    network: bool,
    /// The application-provided qemu directory for foreign workloads.
    qemu_dir: Option<PathBuf>,
    /// Extra directories for the VM worker's loader search path.
    library_dirs: Vec<PathBuf>,
    agent: Arc<Agent>,
    /// The injected layers for foreign platforms, keyed by platform.
    injected: Arc<Mutex<HashMap<Platform, Arc<Agent>>>>,
    progress: Progress,
    host_info: crate::host::HostInfo,
    admission: Arc<AdmissionScheduler>,
}

impl std::fmt::Debug for Cakwe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cakwe")
            .field("cache_dir", &self.cache_dir)
            .field("idle", &self.idle)
            .field("network", &self.network)
            .field("qemu_dir", &self.qemu_dir)
            .field("library_dirs", &self.library_dirs)
            .field("progress", &self.progress)
            .field("agent", &self.agent.digest())
            .field("host_info", &self.host_info)
            .field("admission_policy", &self.admission.policy())
            .finish_non_exhaustive()
    }
}

impl Cakwe {
    /// Return a builder for a manager.
    pub fn builder() -> CakweBuilder {
        CakweBuilder::new()
    }

    /// Return the store.
    ///
    /// Use the store to pre-seed layers, or to inspect what a job pulled.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Return the cache directory.
    ///
    /// The directory holds prepared base disks and per-VM temporary
    /// directories. Its internal layout is not part of the API; treat the path
    /// as a location to measure or clean, not as a set of files to read.
    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    /// Return `true` when a new VM gets guest network access at boot.
    pub fn network(&self) -> bool {
        self.network
    }

    /// Return the host facts from the build time probe.
    ///
    /// The budgets in the facts have no operator limit.
    /// Admission applies the operator limit from the builder.
    /// A missing budget means the host sets no known limit.
    pub fn host_info(&self) -> &crate::host::HostInfo {
        &self.host_info
    }

    /// Return the admission policy of the manager.
    pub fn admission_policy(&self) -> AdmissionPolicy {
        self.admission.policy()
    }

    /// Return the effective vCPU budget for admission.
    ///
    /// The value is `None` when no known limit applies.
    pub fn budget_vcpus(&self) -> Option<u32> {
        known_budget(self.admission.budgets().0)
    }

    /// Return the effective memory budget for admission in MiB.
    ///
    /// The value is `None` when no known limit applies.
    pub fn budget_memory_mib(&self) -> Option<u32> {
        known_budget(self.admission.budgets().1)
    }

    /// Return the number of jobs that hold an admission permit.
    pub fn running_jobs(&self) -> usize {
        self.admission.counts().0
    }

    /// Return the number of jobs that wait for admission.
    pub fn queued_jobs(&self) -> usize {
        self.admission.counts().1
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
        let _lock = store_lock::StoreLock::shared(&self.cache_dir).await?;
        Ok(
            image::pull(&self.store, reference, &platform, &self.progress)
                .await?
                .image(),
        )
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

    /// Remove an image and its base disk.
    ///
    /// The function removes the index records and, when no other reference uses
    /// the same manifest digest, the prepared base disk. Layers and manifests
    /// stay in the store because another image may share them. Call
    /// [`Cakwe::prune`] to remove orphaned base disks.
    ///
    /// Do not remove an image while a session booted from it is running: the
    /// running overlay may still read the base disk.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the id is not indexed.
    /// Returns [`crate::Error`] when a store operation fails.
    /// Returns [`crate::Error`] when an image record is not valid.
    /// Returns [`crate::Error`] when a file operation fails.
    pub async fn remove_image(&self, id: &ImageId) -> Result<()> {
        let record = image::load(&self.store, id).await?;
        let key = self.record_base_key(&record);
        if !image::remove(&self.store, id).await? {
            return Err(Error::Resource(ResourceError::ImageNotFound(id.clone())));
        }

        // Another reference may still point at the same digest.
        let shared = image::list(&self.store)
            .await?
            .iter()
            .any(|record| record.id() == *id);
        if !shared && let Some(key) = key {
            cache::remove_base(&self.cache_dir.join("bases"), &key).await?;
        }

        Ok(())
    }

    /// Remove the base disks and content objects that no indexed image needs.
    ///
    /// The function removes only finished base disks in the cache directory
    /// whose manifest digest is not in the index, so an in-flight build, a
    /// crashed build, and unrelated files stay. It then removes every content
    /// object that no indexed image reaches. It keeps the named objects: the
    /// image records and the volumes.
    ///
    /// Do not remove an image and then prune while a session from that image is
    /// running: a running overlay may still read its backing file. The function
    /// skips the store sweep when a pull holds the store lock.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when a store operation fails.
    /// Returns [`crate::Error`] when an image record is not valid.
    /// Returns [`crate::Error`] when a stored manifest is not valid.
    /// Returns [`crate::Error`] when a file operation fails.
    pub async fn prune(&self) -> Result<Pruned> {
        let records = image::list(&self.store).await?;
        let mut pruned = self.prune_bases(&records).await?;
        let (objects, object_bytes) = match store_lock::StoreLock::try_exclusive(&self.cache_dir)? {
            Some(_lock) => store_objects::remove_unreachable(&self.store, &records).await?,
            None => (0, 0),
        };
        pruned.objects = objects;
        pruned.object_bytes = object_bytes;
        Ok(pruned)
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

    /// Remove the prepared base disks that no indexed image needs.
    ///
    /// The function keeps an in-flight build and a crashed build, because
    /// only a finished `.qcow2` file counts.
    ///
    /// Do not remove an image and then prune while a session from that image
    /// is running: a running overlay may still read its backing file.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when a store operation fails.
    /// Returns [`crate::Error`] when an image record is not valid.
    /// Returns [`crate::Error`] when a file operation fails.
    pub async fn prune_base_disks(&self) -> Result<Pruned> {
        let records = image::list(&self.store).await?;
        self.prune_bases(&records).await
    }

    /// Remove the base disks that no record in `records` needs.
    async fn prune_bases(&self, records: &[ImageRecord]) -> Result<Pruned> {
        let bases = self.cache_dir.join("bases");
        let keep = records
            .iter()
            .filter_map(|record| self.record_base_key(record))
            .collect::<HashSet<_>>();
        cache::prune(&bases, &keep).await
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
        let cache = DiskCache::new(self.store.clone(), name.as_str()).size(size);
        if cache.exists().await? {
            return Err(Error::Resource(ResourceError::VolumeExists(name.clone())));
        }

        let directory = tempfile::Builder::new()
            .prefix("volume-")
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
    /// Fails with [`crate::Error`] when the name is not stored. Do not
    /// remove a volume while a session has it mounted.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the name is not stored.
    /// Returns [`crate::Error`] when a disk operation fails.
    pub async fn remove_volume(&self, name: &VolumeName) -> Result<()> {
        let cache = DiskCache::new(self.store.clone(), name.as_str());
        if !cache.exists().await? {
            return Err(Error::Resource(ResourceError::VolumeNotFound(name.clone())));
        }
        cache.delete().await?;
        Ok(())
    }

    /// Write a volume to a directory on this host.
    ///
    /// The function reads the stored volume image. It runs no guest. The
    /// target directory holds the volume tree from its root.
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
    /// Fails with [`crate::Error`] when the name is not stored.
    /// Fails with [`crate::Error`] when a session holds the volume.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the name is not stored.
    /// Returns [`crate::Error`] when a session holds the volume.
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
    /// this tar file as an export result.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the name is not stored.
    /// Returns [`crate::Error`] when a session holds the volume.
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
        let cache = DiskCache::new(self.store.clone(), name.as_str());
        if !cache.exists().await? {
            return Err(Error::Resource(ResourceError::VolumeNotFound(name.clone())));
        }

        let _lock = volume::VolumeLock::acquire(&self.cache_dir.join("locks"), name)?;
        let directory = tempfile::Builder::new()
            .prefix("export-")
            .tempdir_in(&self.cache_dir)?;
        let qcow2 = directory.path().join("volume.qcow2");
        cache.materialize(&qcow2).await.map_err(|source| {
            Error::Guest(GuestError::VolumeExport {
                volume: name.clone(),
                source,
            })
        })?;

        let target = target.to_path_buf();
        let exported = match cache::build_on_blocking_thread(move || async move {
            if to_dir {
                cakwe_disk::export_to_dir(&qcow2, &target, &progress)
            } else {
                cakwe_disk::write_tar(&qcow2, &target, &progress)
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
                if let Ok(map) = self.injected.lock()
                    && let Some(agent) = map.get(platform)
                {
                    return Ok(Injection {
                        agent: agent.clone(),
                        workload: registration(),
                    });
                }

                let emulator =
                    emulator::resolve(&self.store, platform, binfmt, self.qemu_dir.as_deref())
                        .await?;
                let agent = Arc::new(Agent::with_emulator(&emulator)?);
                if let Ok(mut map) = self.injected.lock() {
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
    /// network access. See [`Cakwe::network`].
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the id is not indexed.
    /// Returns [`crate::Error`] when admission rejects the job.
    /// Returns [`crate::Error`] when a volume lock is held.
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
        let first_index = prepared.warm_layers.len() + 1;
        let (permit, directory, attached) = self
            .prepare_volumes_with_admission(
                permit,
                &requests,
                Resources::default(),
                first_index,
                None,
                None,
            )
            .await?;
        let attached_snapshots = snapshot::attach(
            directory.path(),
            snapshots,
            first_index + attached.len(),
            &progress,
        )
        .await?;
        let network = self.network;
        let manager = self.clone();

        tokio::task::spawn_blocking(move || {
            manager.start_session(SessionStart {
                prepared: &prepared,
                directory,
                volumes: attached,
                job_volumes: Vec::new(),
                snapshots: attached_snapshots,
                network,
                resources: Resources::default(),
                env: SessionEnv::default(),
                admission: permit,
                cancel: None,
            })
        })
        .await
        .map_err(Error::from)?
    }

    /// Create the session directory and attach `requests` into it.
    async fn prepare_volumes(
        &self,
        requests: &[volume::VolumeRequest],
        first_index: usize,
    ) -> Result<(tempfile::TempDir, Vec<volume::AttachedVolume>)> {
        let directory = tempfile::Builder::new()
            .prefix("vm-")
            .tempdir_in(&self.cache_dir)?;
        let attached = volume::attach(
            &self.store,
            &self.cache_dir,
            directory.path(),
            requests,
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
    /// Wait mode sleeps and runs the admission cycle again.
    /// The retry has no timeout in Wait mode.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when admission rejects the job.
    /// Returns [`crate::Error`] when a volume lock is held.
    /// Returns [`crate::Error`] when a disk operation fails.
    async fn prepare_volumes_with_admission(
        &self,
        mut permit: AdmissionPermit,
        requests: &[volume::VolumeRequest],
        resources: Resources,
        first_index: usize,
        on_queued: Option<QueuedSink>,
        cancel: Option<&CancelToken>,
    ) -> Result<(
        AdmissionPermit,
        tempfile::TempDir,
        Vec<volume::AttachedVolume>,
    )> {
        loop {
            if cancel.is_some_and(|token| token.is_cancelled()) {
                return Err(Error::Cancelled);
            }
            match self.prepare_volumes(requests, first_index).await {
                Ok((directory, attached)) => return Ok((permit, directory, attached)),
                Err(Error::Resource(ResourceError::VolumeBusy(_)))
                    if self.admission.policy().mode == AdmissionMode::Wait =>
                {
                    drop(permit);
                    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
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
    fn start_session(&self, start: SessionStart<'_>) -> Result<VmSession> {
        let SessionStart {
            prepared,
            directory,
            volumes,
            job_volumes,
            snapshots,
            network,
            resources,
            env,
            admission,
            cancel,
        } = start;
        let upper = directory.path().join("upper.qcow2");
        let root = build_root(prepared, resources.disk_mib, &upper)?;
        let lower_devices = lower_devices(&root)?;
        let mut disks = lower_disks(&root)?;
        disks.extend(volume::disks(&volumes));
        disks.extend(snapshot::disks(&snapshots));

        let socket = directory.path().join("control.sock");
        let console = directory.path().join("console.log");
        let vm = match vm::start(vm::VmStart {
            root: &root,
            socket: &socket,
            console: &console,
            idle: self.idle.as_deref(),
            library_dirs: &self.library_dirs,
            network,
            resources,
            disks,
        }) {
            Ok(vm) => vm,
            // Read the tail before the return drops the session directory.
            Err(source) => return Err(vm::start_error(source, &console)),
        };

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
            },
            env,
            prepared.workload.clone(),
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
    /// The job VM gets guest network access only if the job enables network
    /// access and the manager enables network access.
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
    /// The job VM gets guest network access only if the job enables network
    /// access and the manager enables network access.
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
    /// Returns [`crate::Error`] when a disk operation fails.
    /// Returns [`crate::Error`] when the VM stage fails.
    /// Returns [`crate::Error`] when the blocking task fails.
    pub async fn run_with(&self, job: &Job, options: RunOptions) -> Result<Outcome> {
        let RunOptions {
            image_id,
            on_step,
            on_step_start,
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
                image::pull(&self.store, &job.image, &platform, &progress).await?
            }
        };
        let prepared = self.prepare_record(&record, &progress).await?;
        check_cancelled(cancel.as_ref())?;
        let env = SessionEnv {
            image_env: Vec::new(),
            env: job.env.clone(),
            env_unset: job.env_unset.clone(),
        };
        let network = self.network && job.network;
        let on_output: Option<OutputCallback> = on_output.map(|callback| {
            Arc::new(Mutex::new(Some(
                Box::new(callback) as Box<dyn FnMut(StepOutputChunk) + Send>
            )))
        });
        let (steps, job_report) = self
            .execute(ExecuteRequest {
                prepared,
                steps: job.steps.clone(),
                snapshots: job.snapshots.clone(),
                job_volumes: job.volumes.clone(),
                env,
                network,
                resources: job.resources,
                permit,
                requests,
                cancel,
                on_queued: on_queued_sink,
                sinks: JobSinks {
                    on_step,
                    on_step_start,
                    on_sample: on_sample.map(monitor_sample_sink),
                    on_output,
                    progress,
                },
            })
            .await?;

        Ok(Outcome {
            image_id: record.id(),
            steps,
            job_report: Some(job_report),
        })
    }

    /// Attach the volumes and snapshots, run the steps on a blocking
    /// thread, and save.
    async fn execute(
        &self,
        request: ExecuteRequest,
    ) -> Result<(Vec<FinishedStep>, crate::monitoring::JobReport)> {
        let ExecuteRequest {
            prepared,
            steps,
            snapshots,
            job_volumes,
            env,
            network,
            resources,
            permit,
            requests,
            cancel,
            on_queued,
            sinks,
        } = request;
        let first_index = prepared.warm_layers.len() + 1;
        // TODO(host-admission-volume-queue): check the upper disk size
        // against the free space on the cache filesystem here.
        // The check needs a safe statvfs call on each platform.
        let (permit, directory, attached) = self
            .prepare_volumes_with_admission(
                permit,
                &requests,
                resources,
                first_index,
                on_queued,
                cancel.as_ref(),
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
        let manager = self.clone();

        tokio::task::spawn_blocking(move || {
            manager.run_session(
                SessionStart {
                    prepared: &prepared,
                    directory,
                    volumes: attached,
                    job_volumes,
                    snapshots: attached_snapshots,
                    network,
                    resources,
                    env,
                    admission: permit,
                    cancel,
                },
                &steps,
                sinks,
            )
        })
        .await
        .map_err(Error::from)?
    }

    /// Boot a prepared image and run the steps until one fails.
    ///
    /// A successful job stops the VM and saves the attached volumes. A failed
    /// job stops the VM and discards them, so a broken build never overwrites a
    /// good cache.
    fn run_session(
        &self,
        start: SessionStart<'_>,
        steps: &[Step],
        mut sinks: JobSinks,
    ) -> Result<(Vec<FinishedStep>, crate::monitoring::JobReport)> {
        let mut session = self.start_session(start)?;
        session.set_sample_sink(sinks.on_sample);
        let current_step = Arc::new(AtomicU32::new(0));
        if let Some(on_output) = &sinks.on_output {
            let on_output = on_output.clone();
            let current_step = current_step.clone();
            session.set_output_sink(Some(Arc::new(move |stream: OutputStream, bytes: &[u8]| {
                let chunk = StepOutputChunk::new(
                    current_step.load(Ordering::Relaxed),
                    stream,
                    bytes.to_vec(),
                );
                if let Ok(mut callback) = on_output.lock()
                    && let Some(callback) = callback.as_mut()
                {
                    callback(chunk);
                }
            })));
        }
        let mut results = Vec::with_capacity(steps.len());
        let mut failed = false;

        for (position, step) in steps.iter().enumerate() {
            if session.is_cancelled() {
                return Err(Error::Cancelled);
            }
            let index = u32::try_from(position + 1).unwrap_or(u32::MAX);
            current_step.store(index, Ordering::Relaxed);
            if let Some(on_step_start) = sinks.on_step_start.as_mut() {
                on_step_start(StartedStep::new(index, step.label()));
            }
            let reports_before = session.step_reports().len();
            let result = session.exec(step)?;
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

        session.stop()?;
        if session.is_cancelled() {
            return Err(Error::Cancelled);
        }
        if !failed {
            session.save_volumes()?;
        }

        Ok((results, job_report))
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

/// Build one admission request from resources and volume names.
fn admission_request(resources: Resources, volumes: Vec<VolumeName>) -> AdmissionRequest {
    AdmissionRequest {
        vcpus: u32::from(resources.vcpus),
        memory_mib: resources.memory_mib,
        volumes,
    }
}

/// Options for one image pull.
///
/// The default pulls the guest platform. Use [`PullOptions::platform`] to
/// select another workload platform.
#[derive(Clone, Debug, Default)]
pub struct PullOptions {
    platform: Option<Platform>,
}

impl PullOptions {
    /// Create the default options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pull `platform` instead of the guest platform.
    ///
    /// The last call wins.
    pub fn platform(mut self, platform: Platform) -> Self {
        self.platform = Some(platform);
        self
    }
}

/// Options for one job run.
///
/// Start with [`RunOptions::new`] and chain the setters. The default runs the
/// job with no callbacks and the manager progress sink. A new option is one
/// method, not a new run function.
#[derive(Default)]
pub struct RunOptions {
    image_id: Option<ImageId>,
    on_step: Option<StepSink>,
    on_step_start: Option<StartSink>,
    on_sample: Option<Box<dyn FnMut(VmMonitorSample) + Send>>,
    on_output: Option<Box<dyn FnMut(StepOutputChunk) + Send>>,
    on_queued: Option<Box<dyn FnMut(QueuedNotice) + Send>>,
    progress: Option<Progress>,
    cancel: Option<CancelToken>,
}

impl RunOptions {
    /// Create the default options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Run the indexed image instead of pulling the job reference.
    ///
    /// The image id replaces the image pull. The job image text can be empty.
    pub fn image_id(mut self, id: ImageId) -> Self {
        self.image_id = Some(id);
        self
    }

    /// Call `callback` after each step finishes.
    ///
    /// The callback runs on the thread that runs the steps. It must not block
    /// for long and must not panic. The last callback wins.
    pub fn on_step(mut self, callback: impl FnMut(FinishedStep) + Send + 'static) -> Self {
        self.on_step = Some(Box::new(callback));
        self
    }

    /// Call `callback` before each step starts.
    ///
    /// The callback runs on the thread that runs the steps. It must not block
    /// for long and must not panic. The last callback wins.
    pub fn on_step_start(mut self, callback: impl FnMut(StartedStep) + Send + 'static) -> Self {
        self.on_step_start = Some(Box::new(callback));
        self
    }

    /// Call `callback` for each measured realtime sample.
    ///
    /// The callback runs on the sampler thread and on the session thread. It
    /// must not block for long and must not panic. The last callback wins.
    pub fn on_sample(mut self, callback: impl FnMut(VmMonitorSample) + Send + 'static) -> Self {
        self.on_sample = Some(Box::new(callback));
        self
    }

    /// Call `callback` for each guest output chunk during a step.
    ///
    /// The callback runs on the session execution thread. It must not block
    /// for long and must not panic. The last callback wins.
    pub fn on_output(mut self, callback: impl FnMut(StepOutputChunk) + Send + 'static) -> Self {
        self.on_output = Some(Box::new(callback));
        self
    }

    /// Report progress to `progress` instead of the manager sink.
    ///
    /// The last sink wins.
    pub fn progress(mut self, progress: Progress) -> Self {
        self.progress = Some(progress);
        self
    }

    /// Call `callback` when admission queues the job.
    ///
    /// The callback may fire again. The callback fires again when
    /// the reason changes. The callback fires again when the position changes.
    /// The callback runs on the thread that calls the run.
    /// The callback must not block for long. The callback must not panic.
    /// The notice names the reason, the position, and the waited time.
    /// The last callback wins.
    pub fn on_queued(mut self, callback: impl FnMut(QueuedNotice) + Send + 'static) -> Self {
        self.on_queued = Some(Box::new(callback));
        self
    }

    /// Cancel the run cooperatively when a holder cancels `token`.
    ///
    /// The run checks the token while admission waits, between
    /// the setup phases, between steps, and during each guest
    /// step. Cancellation kills the running guest step, stops
    /// the session, and discards volume changes. The run then
    /// returns [`crate::Error::Cancelled`]. The last call wins.
    pub fn cancel_token(mut self, token: CancelToken) -> Self {
        self.cancel = Some(token);
        self
    }
}

impl std::fmt::Debug for RunOptions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RunOptions")
            .field("image_id", &self.image_id)
            .field("on_step", &self.on_step.is_some())
            .field("on_step_start", &self.on_step_start.is_some())
            .field("on_sample", &self.on_sample.is_some())
            .field("on_output", &self.on_output.is_some())
            .field("on_queued", &self.on_queued.is_some())
            .field("progress", &self.progress.is_some())
            .field("cancel", &self.cancel.is_some())
            .finish()
    }
}

/// The callback that receives each started step before the step runs.
type StartSink = Box<dyn FnMut(StartedStep) + Send>;

/// The callback that receives each finished step as the step finishes.
type StepSink = Box<dyn FnMut(FinishedStep) + Send>;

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
#[derive(Default)]
struct JobSinks {
    /// The callback for each started step.
    on_step_start: Option<StartSink>,
    /// The callback for each finished step.
    on_step: Option<StepSink>,
    /// The callback for each measured sample.
    on_sample: Option<SampleSink>,
    /// The callback for each guest output chunk.
    on_output: Option<OutputCallback>,
    /// The progress sink for the disk builds of the run.
    progress: Progress,
}

/// Wrap a sample callback for use on the sampler and session threads.
fn monitor_sample_sink(
    on_sample: impl FnMut(crate::monitoring::VmMonitorSample) + Send + 'static,
) -> SampleSink {
    let cell = Arc::new(Mutex::new(Some(on_sample)));
    Arc::new(move |sample| {
        let mut callback = match cell.lock() {
            Ok(mut slot) => slot.take(),
            Err(_) => None,
        };
        if let Some(callback_ref) = callback.as_mut() {
            callback_ref(sample.clone());
        }
        if let Some(callback_inner) = callback.take()
            && let Ok(mut slot) = cell.lock()
            && slot.is_none()
        {
            *slot = Some(callback_inner);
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
    let base_size = cakwe_disk::qcow2::size(&prepared.base)?;
    let size = upper_size(base_size, disk_mib);
    let (cursor, digest) = prepared.agent.layer();
    let agent_tar = cursor.into_inner();
    create_blank_upper(upper, size, &agent_tar, &digest)?;

    let mut builder = RootBuilder::new(upper).lower(&prepared.base);
    for layer in &prepared.warm_layers {
        builder = builder.warm_layer(layer);
    }
    Ok(builder.build()?)
}

/// Return the read-only block devices for the lower disks of `root`.
///
/// The first lower disk gets device `vdb`. Each next lower disk gets
/// the next device id.
fn lower_disks(root: &RootDisks) -> Result<Vec<DiskAttachment>> {
    let mut disks = Vec::with_capacity(root.lowers().len());
    for (index, lower) in root.lowers().iter().enumerate() {
        let id = volume::device_id(index)?;
        disks.push(DiskAttachment::new(id, lower.clone()).read_only());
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
    /// Enable guest network access in the VM at boot.
    network: bool,
    /// The VM resource limits.
    resources: Resources,
    env: SessionEnv,
    /// The admission permit for the session.
    admission: AdmissionPermit,
    /// The cancel token for the session steps, when the caller set one.
    cancel: Option<CancelToken>,
}

/// A builder for [`Cakwe`].
///
/// The store and the cache directory are required. [`CakweBuilder::build`]
/// fails when either is missing, and creates the directories that do not exist.
#[derive(Default)]
pub struct CakweBuilder {
    source: Option<Source>,
    cache_dir: Option<PathBuf>,
    idle: Option<Vec<String>>,
    network: Option<bool>,
    qemu_dir: Option<PathBuf>,
    library_dirs: Vec<PathBuf>,
    progress: Option<Progress>,
    admission_policy: Option<AdmissionPolicy>,
}

/// Where the object store comes from.
#[derive(Clone)]
enum Source {
    /// Use the store the caller supplied.
    Store(Store),
    /// Create a local store in this directory.
    Directory(PathBuf),
}

impl CakweBuilder {
    /// Create an empty builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Use `store` as the object store.
    pub fn store(mut self, store: Store) -> Self {
        self.source = Some(Source::Store(store));
        self
    }

    /// Create a local object store in `store_dir`.
    ///
    /// The directory is created by [`CakweBuilder::build`] when it is
    /// missing.
    pub fn store_dir(mut self, store_dir: impl Into<PathBuf>) -> Self {
        self.source = Some(Source::Directory(store_dir.into()));
        self
    }

    /// Set the cache directory.
    ///
    /// The directory holds prepared base disks and per-VM temporary
    /// directories. Its internal layout is not part of the API. The directory
    /// is created by [`CakweBuilder::build`] when it is missing.
    pub fn cache_dir(mut self, cache_dir: impl Into<PathBuf>) -> Self {
        self.cache_dir = Some(cache_dir.into());
        self
    }

    /// Set the idle workload that keeps the guest alive.
    ///
    /// The first element is the executable. It must exist in the image.
    ///
    /// The default is the injected agent at `/.cakwe/agent` with `idle`. The
    /// agent is in every base image, so the default works without a shell. Use
    /// this method when the image must run a different entrypoint. The setting
    /// applies to every job that the manager runs, so use a separate manager
    /// when jobs need different idle workloads.
    pub fn idle(mut self, argv: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.idle = Some(argv.into_iter().map(Into::into).collect());
        self
    }

    /// Set guest network access in every new VM.
    ///
    /// Guest network access is enabled by default. The VM reads this value
    /// at boot. [`Job::network`] with `false` also disables network access
    /// for one job. A `false` value on this manager wins against a `true`
    /// value in [`Job`].
    /// Code cannot change this value for a running VM. The last call wins.
    pub fn network(mut self, network: bool) -> Self {
        self.network = Some(network);
        self
    }

    /// Set the directory that holds qemu-user binaries for foreign workloads.
    ///
    /// The application owns this payload. `cakwe-core` does not build or bundle
    /// qemu. The directory must contain `qemu-<target>-static` files, for
    /// example `qemu-aarch64-static`. The manager checks this directory before
    /// the environment and the host path. A missing file falls back to those
    /// sources. The last call wins.
    pub fn qemu_dir(mut self, directory: impl Into<PathBuf>) -> Self {
        self.qemu_dir = Some(directory.into());
        self
    }

    /// Add a directory to the VM worker's dynamic-loader search path.
    ///
    /// The application can use this for a runtime library such as libkrunfw.
    /// The manager does not inspect the directory. Directories are passed to
    /// the worker in call order, and each is prepended to the loader path, so
    /// the last directory has the highest priority.
    pub fn library_dir(mut self, directory: impl Into<PathBuf>) -> Self {
        self.library_dirs.push(directory.into());
        self
    }

    /// Set the progress sink for pull and base disk steps.
    ///
    /// The default sink drops each event. A per-call progress method
    /// replaces this sink for that one call. The last call wins.
    pub fn progress(mut self, progress: Progress) -> Self {
        self.progress = Some(progress);
        self
    }

    /// Set the host admission policy for the manager.
    ///
    /// The call replaces the policy from earlier admission calls.
    /// The default policy waits with no operator limit.
    /// The last call wins.
    pub fn admission_policy(mut self, policy: AdmissionPolicy) -> Self {
        self.admission_policy = Some(policy);
        self
    }

    /// Set the admission mode for the manager. The last call wins.
    ///
    /// The call changes the mode of the current policy.
    /// Use [`CakweBuilder::admission_policy`] to replace the whole policy.
    pub fn admission_mode(mut self, mode: AdmissionMode) -> Self {
        let policy = self.admission_policy.take().unwrap_or_default().mode(mode);
        self.admission_policy = Some(policy);
        self
    }

    /// Set the operator vCPU limit. The last call wins.
    pub fn max_vcpus(mut self, limit: u32) -> Self {
        let policy = self
            .admission_policy
            .take()
            .unwrap_or_default()
            .max_vcpus(limit);
        self.admission_policy = Some(policy);
        self
    }

    /// Set the operator memory limit in MiB. The last call wins.
    pub fn max_memory_mib(mut self, limit: u32) -> Self {
        let policy = self
            .admission_policy
            .take()
            .unwrap_or_default()
            .max_memory_mib(limit);
        self.admission_policy = Some(policy);
        self
    }

    /// Set the operator concurrent job limit. The last call wins.
    pub fn max_concurrent_jobs(mut self, limit: usize) -> Self {
        let policy = self
            .admission_policy
            .take()
            .unwrap_or_default()
            .max_concurrent_jobs(limit);
        self.admission_policy = Some(policy);
        self
    }

    /// Set the operator queued job limit. The last call wins.
    pub fn max_queued_jobs(mut self, limit: usize) -> Self {
        let policy = self
            .admission_policy
            .take()
            .unwrap_or_default()
            .max_queued_jobs(limit);
        self.admission_policy = Some(policy);
        self
    }

    /// Set the CPU overcommit factor. The last call wins.
    pub fn cpu_overcommit(mut self, factor: f64) -> Self {
        let policy = self
            .admission_policy
            .take()
            .unwrap_or_default()
            .cpu_overcommit(factor);
        self.admission_policy = Some(policy);
        self
    }

    /// Build the manager.
    ///
    /// Fails when the store or the cache directory is missing. Creates the
    /// store directory and the cache directory when they do not exist.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when no store is set.
    /// Returns [`crate::Error`] when no cache directory is set.
    /// Returns [`crate::Error`] when the admission policy is not valid.
    /// Returns [`crate::Error`] when a directory cannot be created.
    pub fn build(self) -> Result<Cakwe> {
        let admission_policy = self.admission_policy.unwrap_or_default();
        admission_policy.validate()?;
        let source = self.source.ok_or(Error::Host(HostError::MissingStore))?;
        let cache_dir = self
            .cache_dir
            .ok_or(Error::Host(HostError::MissingCacheDir))?;

        let store = match source {
            Source::Store(store) => store,
            Source::Directory(store_dir) => local_store(&store_dir)?,
        };

        std::fs::create_dir_all(&cache_dir)?;
        let agent = Arc::new(Agent::new()?);
        let idle = self
            .idle
            .or_else(|| Some(vec![agent::PATH.to_owned(), "idle".to_owned()]));
        let network = self.network.unwrap_or(true);
        let host_info = crate::host::HostInfo::probe();
        let admission = Arc::new(AdmissionScheduler::new(
            admission_policy,
            &host_info,
            Some(Arc::new(host_pressure_low)),
        ));

        Ok(Cakwe {
            store,
            cache_dir,
            idle,
            network,
            qemu_dir: self.qemu_dir,
            library_dirs: self.library_dirs,
            agent,
            injected: Arc::new(Mutex::new(HashMap::new())),
            progress: self.progress.unwrap_or_default(),
            host_info,
            admission,
        })
    }
}

/// Create a local object store in `store_dir`.
fn local_store(store_dir: &Path) -> Result<Store> {
    std::fs::create_dir_all(store_dir)?;
    let objects = LocalFileSystem::new_with_prefix(store_dir).map_err(std::io::Error::other)?;
    Ok(Store::new(Arc::new(objects)))
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn build_requires_a_store() {
        let result = Cakwe::builder().cache_dir(std::env::temp_dir()).build();
        assert!(matches!(result, Err(Error::Host(HostError::MissingStore))));
    }

    #[test]
    fn build_requires_a_cache_dir() {
        let store = Store::new(Arc::new(object_store::memory::InMemory::new()));
        let result = Cakwe::builder().store(store).build();
        assert!(matches!(
            result,
            Err(Error::Host(HostError::MissingCacheDir))
        ));
    }

    #[test]
    fn build_creates_the_directories() -> Result<()> {
        let root = tempfile::tempdir()?;
        let store_dir = root.path().join("objects");
        let cache_dir = root.path().join("cache");

        let manager = Cakwe::builder()
            .store_dir(&store_dir)
            .cache_dir(&cache_dir)
            .build()?;

        assert!(store_dir.is_dir());
        assert!(cache_dir.is_dir());
        assert_eq!(manager.cache_dir(), cache_dir);
        Ok(())
    }

    #[test]
    fn network_is_enabled_by_default() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(root.path().join("cache"))
            .build()?;

        assert!(manager.network());
        Ok(())
    }

    #[test]
    fn network_false_disables_network_for_new_vms() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(root.path().join("cache"))
            .network(false)
            .build()?;

        assert!(!manager.network());
        Ok(())
    }

    #[test]
    fn network_setters_last_call_wins() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(root.path().join("cache"))
            .network(false)
            .network(true)
            .build()?;

        assert!(manager.network());
        Ok(())
    }

    #[test]
    fn host_info_reports_one_cpu_at_the_minimum() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(root.path().join("cache"))
            .build()?;

        assert!(manager.host_info().logical_cpus >= 1);
        assert_eq!(manager.running_jobs(), 0);
        assert_eq!(manager.queued_jobs(), 0);
        Ok(())
    }

    #[test]
    fn build_rejects_a_zero_admission_limit() -> Result<()> {
        let root = tempfile::tempdir()?;
        let result = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(root.path().join("cache"))
            .max_vcpus(0)
            .build();

        assert!(matches!(
            result,
            Err(Error::Input(InputError::InvalidAdmissionPolicy(_)))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn run_rejects_a_job_above_the_operator_limit() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(root.path().join("cache"))
            .admission_policy(AdmissionPolicy::new().max_vcpus(1))
            .build()?;
        let job = Job::new("alpine:3.20").resources(Resources::new(2, 2048));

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
        let manager = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(root.path().join("cache"))
            .build()?;

        assert_eq!(manager.stats().await?, Stats::default());
        assert!(manager.images().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn rejects_an_empty_image() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(root.path().join("cache"))
            .build()?;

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
        let manager = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(root.path().join("cache"))
            .build()?;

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
        let manager = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(root.path().join("cache"))
            .build()?;

        let result = manager
            .run_with(&Job::new(""), RunOptions::new().on_sample(|_sample| {}))
            .await;

        assert!(matches!(
            result,
            Err(Error::Input(InputError::MissingImage))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn run_with_rejects_a_preset_cancel_token() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(root.path().join("cache"))
            .build()?;
        let cancel = CancelToken::new();
        cancel.cancel();

        let result = manager
            .run_with(
                &Job::new("alpine:3.22"),
                RunOptions::new().cancel_token(cancel),
            )
            .await;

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
        let manager = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(root.path().join("cache"))
            .build()?;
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
        let manager = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(&cache)
            .build()?;
        let record = ImageRecord {
            reference: "test:image".to_owned(),
            platform: Platform::linux_amd64(),
            base_key: None,
            manifest: cakwe_store::Digest::from_bytes(b"image"),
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
        let manager = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(root.path().join("cache"))
            .build()?;
        let platform = if Platform::guest() == Platform::linux_amd64() {
            Platform::linux_arm64()
        } else {
            Platform::linux_amd64()
        };
        let record = image::ImageRecord {
            reference: "docker.io/library/alpine:3.22".to_owned(),
            platform,
            base_key: None,
            manifest: cakwe_store::Digest::from_bytes(b"foreign"),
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
        let manager = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(root.path().join("cache"))
            .build()?;
        let name: VolumeName = "test:cache".parse()?;
        let size = cakwe_disk::MIN_IMAGE_SIZE;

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
        let manager = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(root.path().join("cache"))
            .build()?;
        let name: VolumeName = "auto-cache".parse()?;
        let directory = tempfile::tempdir()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: Some(cakwe_disk::MIN_IMAGE_SIZE),
        };

        let attached = volume::attach(
            &manager.store,
            manager.cache_dir(),
            directory.path(),
            std::slice::from_ref(&request),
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
            size: Some(2 * cakwe_disk::MIN_IMAGE_SIZE),
        };
        assert!(matches!(
            volume::attach(
                &manager.store,
                manager.cache_dir(),
                directory.path(),
                &[larger],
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
        let manager = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(root.path().join("cache"))
            .build()?;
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
            0,
        )
        .await?;
        drop(attached);

        let path = directory.path().join("probe.qcow2");
        let disk = cakwe_disk::DiskCache::new(manager.store.clone(), name.as_str())
            .materialize(&path)
            .await?;
        assert_eq!(disk.size(), crate::DEFAULT_VOLUME_SIZE);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn exports_a_volume_to_a_directory() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(root.path().join("cache"))
            .build()?;
        let name: VolumeName = "test:cache".parse()?;
        let target = root.path().join("cache-out");

        assert!(matches!(
            manager.export_volume(&name, &target).await,
            Err(Error::Resource(ResourceError::VolumeNotFound(_)))
        ));
        assert!(!target.exists(), "no target stays after a failure");

        manager
            .create_volume(&name, cakwe_disk::MIN_IMAGE_SIZE)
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

    #[test]
    fn volume_requests_are_distinct_and_ordered() -> crate::error::Result<()> {
        let cache: VolumeName = "cache".parse()?;
        let target: VolumeName = "target".parse()?;
        let steps = vec![
            Step::sh("one").volume(VolumeMount::new(cache.clone(), "/cache")),
            Step::sh("two")
                .volume(VolumeMount::new(target.clone(), "/target"))
                .volume(VolumeMount::new(cache.clone(), "/cache")),
        ];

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
        let steps = vec![
            Step::sh("one").volume(VolumeMount::new(cache.clone(), "/cache")),
            Step::sh("two")
                .volume(VolumeMount::new(cache.clone(), "/other").size(cakwe_disk::MIN_IMAGE_SIZE)),
        ];

        let requests = volume::requests(&[], &steps)?;
        assert_eq!(requests[0].size, Some(cakwe_disk::MIN_IMAGE_SIZE));

        let steps = vec![
            Step::sh("one")
                .volume(VolumeMount::new(cache.clone(), "/cache").size(cakwe_disk::MIN_IMAGE_SIZE)),
            Step::sh("two").volume(
                VolumeMount::new(cache.clone(), "/other").size(2 * cakwe_disk::MIN_IMAGE_SIZE),
            ),
        ];
        assert!(matches!(
            volume::requests(&[], &steps),
            Err(Error::Resource(ResourceError::VolumeSizeConflict { .. }))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn prune_removes_a_base_without_an_index_record() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(root.path().join("cache"))
            .build()?;
        let bases = manager.cache_dir().join("bases");
        std::fs::create_dir_all(&bases)?;
        let base = bases.join(format!("{}.qcow2", "a".repeat(64)));
        std::fs::write(&base, b"disk")?;
        let orphan = cakwe_store::Digest::from_bytes(b"orphan");
        manager
            .store()
            .put_bytes(&orphan, b"orphan")
            .await
            .map_err(Error::from)?;

        assert_eq!(manager.stats().await?.base_disks, 1);
        let disks = manager.base_disks().await?;
        assert_eq!(disks.len(), 1);
        assert_eq!(disks[0].key, "a".repeat(64));
        assert_eq!(disks[0].reference, None);
        assert_eq!(disks[0].stored_bytes, 4);

        let pruned = manager.prune().await?;
        assert_eq!(pruned.base_disks, 1);
        assert_eq!(pruned.base_bytes, 4);
        assert_eq!(pruned.objects, 1);
        assert_eq!(pruned.object_bytes, 6);
        assert!(!base.exists());
        assert!(!manager.store().has(&orphan).await?);
        assert_eq!(manager.stats().await?.base_disks, 0);
        assert!(manager.base_disks().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn prune_skips_the_store_sweep_while_a_pull_runs() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(root.path().join("cache"))
            .build()?;
        let orphan = cakwe_store::Digest::from_bytes(b"orphan");
        manager
            .store()
            .put_bytes(&orphan, b"orphan")
            .await
            .map_err(Error::from)?;

        let pull = store_lock::StoreLock::shared(manager.cache_dir()).await?;
        let held = manager.prune().await?;
        assert_eq!(held.objects, 0, "the sweep must wait for the pull");
        assert!(manager.store().has(&orphan).await?);

        drop(pull);
        let pruned = manager.prune().await?;
        assert_eq!(pruned.objects, 1);
        assert_eq!(pruned.object_bytes, 6);
        assert!(!manager.store().has(&orphan).await?);
        Ok(())
    }

    #[tokio::test]
    async fn removes_a_base_disk_by_key() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(root.path().join("cache"))
            .build()?;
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
        let manager = Cakwe::builder()
            .store_dir(root.path().join("objects"))
            .cache_dir(root.path().join("cache"))
            .build()?;
        let record = image::ImageRecord {
            reference: "docker.io/library/alpine:3.22".to_owned(),
            platform: Platform::linux_amd64(),
            base_key: None,
            manifest: cakwe_store::Digest::from_bytes(b"manifest"),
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
