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

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use cakwe_disk::{CACHE_PREFIX, DiskCache, create_job};
use cakwe_progress::Progress;
use cakwe_store::Store;
use object_store::local::LocalFileSystem;

use crate::error::{Error, Result};
use crate::job::{
    FinishedStep, Job, Outcome, OutputStream, Resources, SnapshotMount, Step, StepOutputChunk,
    StepResult, VolumeMount,
};
use crate::monitoring::StepReport;
use crate::resource::{
    BaseDisk, ExportedVolume, Image, ImageId, Pruned, Stats, VmId, Volume, VolumeName,
};

mod agent;
mod cache;
mod gc;
mod image;
mod session;
mod snapshot;
mod vm;
mod volume;

use agent::Agent;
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
/// Build a manager with [`Cakwe::builder`] or
/// [`Cakwe::local`].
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
    agent: Arc<Agent>,
    progress: Progress,
}

impl std::fmt::Debug for Cakwe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cakwe")
            .field("cache_dir", &self.cache_dir)
            .field("idle", &self.idle)
            .field("network", &self.network)
            .field("progress", &self.progress)
            .field("agent", &self.agent.digest())
            .finish_non_exhaustive()
    }
}

impl Cakwe {
    /// Return a builder for a manager.
    pub fn builder() -> CakweBuilder {
        CakweBuilder::new()
    }

    /// Create a manager backed by a local object store.
    ///
    /// `store_dir` holds image layers and disk artifacts. `cache_dir` holds
    /// prepared base disks and per-VM temporary directories.
    ///
    /// Both directories are created when they are missing.
    /// # Errors
    ///
    /// Returns [`crate::Error::Io`] when a directory or store cannot be created.
    pub fn local(store_dir: impl Into<PathBuf>, cache_dir: impl Into<PathBuf>) -> Result<Self> {
        Self::builder()
            .store_dir(store_dir)
            .cache_dir(cache_dir)
            .build()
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

    /// Pull `reference` and add it to the local index.
    ///
    /// The function resolves the reference, pulls the missing layers and the
    /// manifest, and writes the index record last. Pulling the same reference
    /// again replaces its record, so a moved tag points at its new manifest.
    /// # Errors
    ///
    /// Returns [`crate::Error::Image`] when the image stage fails.
    /// Returns [`crate::Error::RecordJson`] when an image record is not valid.
    /// Returns [`crate::Error::Store`] when a store operation fails.
    pub async fn pull(&self, reference: &str) -> Result<Image> {
        self.pull_with_progress(reference, self.progress.clone())
            .await
    }

    /// Pull `reference` and report progress to `progress`.
    ///
    /// The function behaves like [`Cakwe::pull`]. The sink in `progress`
    /// replaces the sink from [`CakweBuilder::progress`] for this pull.
    /// # Errors
    ///
    /// Returns [`crate::Error::Image`] when the image stage fails.
    /// Returns [`crate::Error::RecordJson`] when an image record is not valid.
    /// Returns [`crate::Error::Store`] when a store operation fails.
    pub async fn pull_with_progress(&self, reference: &str, progress: Progress) -> Result<Image> {
        Ok(image::pull(&self.store, reference, &progress)
            .await?
            .image())
    }

    /// Return one image from the local index.
    ///
    /// Fails with [`Error::ImageNotFound`] when the id is not indexed.
    /// # Errors
    ///
    /// Returns [`crate::Error::ImageNotFound`] when the id is not indexed.
    /// Returns [`crate::Error::Store`] when a store operation fails.
    /// Returns [`crate::Error::RecordJson`] when an image record is not valid.
    pub async fn image(&self, id: &ImageId) -> Result<Image> {
        Ok(image::load(&self.store, id).await?.image())
    }

    /// Return every image in the local index, ordered by reference.
    /// # Errors
    ///
    /// Returns [`crate::Error::Store`] when a store operation fails.
    /// Returns [`crate::Error::RecordJson`] when an image record is not valid.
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
    /// Returns [`crate::Error::Store`] when a store operation fails.
    /// Returns [`crate::Error::RecordJson`] when an image record is not valid.
    /// Returns [`crate::Error::Io`] when a file operation fails.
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
    /// Returns [`crate::Error::ImageNotFound`] when the id is not indexed.
    /// Returns [`crate::Error::Store`] when a store operation fails.
    /// Returns [`crate::Error::RecordJson`] when an image record is not valid.
    /// Returns [`crate::Error::Io`] when a file operation fails.
    pub async fn remove_image(&self, id: &ImageId) -> Result<()> {
        if !image::remove(&self.store, id).await? {
            return Err(Error::ImageNotFound(id.clone()));
        }

        // Another reference may still point at the same digest.
        let shared = image::list(&self.store)
            .await?
            .iter()
            .any(|record| record.id() == *id);
        if !shared {
            let key = cache::base_key(id, self.agent.digest());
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
    /// Do not run the function while another process pulls or runs an image.
    /// A pull writes the content objects before it writes the index record,
    /// so a concurrent collection can remove them. Do not remove an image and
    /// then prune while a session from that image is running: a running overlay
    /// may still read its backing file.
    /// # Errors
    ///
    /// Returns [`crate::Error::Store`] when a store operation fails.
    /// Returns [`crate::Error::RecordJson`] when an image record is not valid.
    /// Returns [`crate::Error::ManifestJson`] when a stored manifest is not valid.
    /// Returns [`crate::Error::Io`] when a file operation fails.
    pub async fn prune(&self) -> Result<Pruned> {
        let records = image::list(&self.store).await?;
        let mut pruned = self.prune_bases(&records).await?;
        let (objects, object_bytes) = gc::collect(&self.store, &records).await?;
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
    /// Returns [`crate::Error::Store`] when a store operation fails.
    /// Returns [`crate::Error::RecordJson`] when an image record is not valid.
    /// Returns [`crate::Error::Io`] when a file operation fails.
    pub async fn base_disks(&self) -> Result<Vec<BaseDisk>> {
        let records = image::list(&self.store).await?;
        let references = records
            .iter()
            .map(|record| {
                (
                    cache::base_key(&record.id(), self.agent.digest()),
                    record.reference.clone(),
                )
            })
            .collect();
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
    /// Returns [`crate::Error::InvalidBaseDiskKey`] when the key is not 64 hex
    /// characters.
    /// Returns [`crate::Error::BaseDiskInUse`] when an indexed image uses the
    /// disk.
    /// Returns [`crate::Error::BaseDiskNotFound`] when the disk is not cached.
    /// Returns [`crate::Error::Store`] when a store operation fails.
    /// Returns [`crate::Error::RecordJson`] when an image record is not valid.
    /// Returns [`crate::Error::Io`] when a file operation fails.
    pub async fn remove_base_disk(&self, key: &str) -> Result<()> {
        if key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(Error::InvalidBaseDiskKey(key.to_owned()));
        }
        let key = key.to_ascii_lowercase();
        let records = image::list(&self.store).await?;
        if let Some(record) = records
            .iter()
            .find(|record| cache::base_key(&record.id(), self.agent.digest()) == key)
        {
            return Err(Error::BaseDiskInUse {
                key,
                reference: record.reference.clone(),
            });
        }

        let bases = self.cache_dir.join("bases");
        if !tokio::fs::try_exists(cache::base_path(&bases, &key)).await? {
            return Err(Error::BaseDiskNotFound(key));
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
    /// Returns [`crate::Error::Store`] when a store operation fails.
    /// Returns [`crate::Error::RecordJson`] when an image record is not valid.
    /// Returns [`crate::Error::Io`] when a file operation fails.
    pub async fn prune_base_disks(&self) -> Result<Pruned> {
        let records = image::list(&self.store).await?;
        self.prune_bases(&records).await
    }

    /// Remove the base disks that no record in `records` needs.
    async fn prune_bases(&self, records: &[ImageRecord]) -> Result<Pruned> {
        let bases = self.cache_dir.join("bases");
        let keep = records
            .iter()
            .map(|record| cache::base_key(&record.id(), self.agent.digest()))
            .collect::<HashSet<_>>();
        cache::prune(&bases, &keep).await
    }

    /// Return every volume, ordered by name.
    /// # Errors
    ///
    /// Returns [`crate::Error::Store`] when a store operation fails.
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
    /// Fails with [`Error::VolumeNotFound`] when the name is not stored.
    /// # Errors
    ///
    /// Returns [`crate::Error::VolumeNotFound`] when the name is not stored.
    /// Returns [`crate::Error::Disk`] when a disk operation fails.
    pub async fn volume(&self, name: &VolumeName) -> Result<Volume> {
        let cache = DiskCache::new(self.store.clone(), name.as_str());
        let size = cache
            .stored_size()
            .await?
            .ok_or_else(|| Error::VolumeNotFound(name.clone()))?;
        Ok(Volume {
            name: name.clone(),
            stored_bytes: size,
        })
    }

    /// Create an empty volume.
    ///
    /// `size` is the virtual disk size and must be a multiple of 128 MiB; the
    /// disk builder rejects other values. Fails with [`Error::VolumeExists`]
    /// when the name is taken.
    /// # Errors
    ///
    /// Returns [`crate::Error::VolumeExists`] when the name is taken.
    /// Returns [`crate::Error::VolumeNotFound`] when the new volume is not stored.
    /// Returns [`crate::Error::Disk`] when a disk operation fails.
    /// Returns [`crate::Error::Io`] when a file operation fails.
    pub async fn create_volume(&self, name: &VolumeName, size: u64) -> Result<Volume> {
        let cache = DiskCache::new(self.store.clone(), name.as_str()).size(size);
        if cache.exists().await? {
            return Err(Error::VolumeExists(name.clone()));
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
                .materialize_with_progress(&path, &progress)
                .await
        })
        .await?;

        let size = cache
            .stored_size()
            .await?
            .ok_or_else(|| Error::VolumeNotFound(name.clone()))?;
        Ok(Volume {
            name: name.clone(),
            stored_bytes: size,
        })
    }

    /// Remove a volume and its data.
    ///
    /// Fails with [`Error::VolumeNotFound`] when the name is not stored. Do not
    /// remove a volume while a session has it mounted.
    /// # Errors
    ///
    /// Returns [`crate::Error::VolumeNotFound`] when the name is not stored.
    /// Returns [`crate::Error::Disk`] when a disk operation fails.
    pub async fn remove_volume(&self, name: &VolumeName) -> Result<()> {
        let cache = DiskCache::new(self.store.clone(), name.as_str());
        if !cache.exists().await? {
            return Err(Error::VolumeNotFound(name.clone()));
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
    /// Fails with [`Error::VolumeNotFound`] when the name is not stored.
    /// Fails with [`Error::VolumeBusy`] when a session holds the volume.
    /// # Errors
    ///
    /// Returns [`crate::Error::VolumeNotFound`] when the name is not stored.
    /// Returns [`crate::Error::VolumeBusy`] when a session holds the volume.
    /// Returns [`crate::Error::VolumeExport`] when the disk stage fails.
    /// Returns [`crate::Error::Io`] when a file operation fails.
    pub async fn export_volume(&self, name: &VolumeName, target: &Path) -> Result<ExportedVolume> {
        self.export_volume_with_progress(name, target, self.progress.clone())
            .await
    }

    /// Write a volume to a directory on this host. Report progress.
    ///
    /// The function behaves like [`Cakwe::export_volume`]. The sink in
    /// `progress` replaces the sink from [`CakweBuilder::progress`] here.
    /// # Errors
    ///
    /// Returns [`crate::Error::VolumeNotFound`] when the name is not stored.
    /// Returns [`crate::Error::VolumeBusy`] when a session holds the volume.
    /// Returns [`crate::Error::VolumeExport`] when the disk stage fails.
    /// Returns [`crate::Error::Io`] when a file operation fails.
    pub async fn export_volume_with_progress(
        &self,
        name: &VolumeName,
        target: &Path,
        progress: Progress,
    ) -> Result<ExportedVolume> {
        self.export_volume_inner(name, target, progress, true).await
    }

    /// Write a volume as one plain tar file at `archive`.
    ///
    /// The tar file is an internal transport format only. The server
    /// uses the file to stream volume content to a remote client. The
    /// client extracts the tar stream to a directory. No user selects
    /// this tar file as an export result.
    /// # Errors
    ///
    /// Returns [`crate::Error::VolumeNotFound`] when the name is not stored.
    /// Returns [`crate::Error::VolumeBusy`] when a session holds the volume.
    /// Returns [`crate::Error::VolumeExport`] when the disk stage fails.
    /// Returns [`crate::Error::Io`] when a file operation fails.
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
            return Err(Error::VolumeNotFound(name.clone()));
        }

        let _lock = volume::VolumeLock::acquire(&self.cache_dir.join("locks"), name)?;
        let directory = tempfile::Builder::new()
            .prefix("export-")
            .tempdir_in(&self.cache_dir)?;
        let qcow2 = directory.path().join("volume.qcow2");
        cache
            .materialize(&qcow2)
            .await
            .map_err(|source| Error::VolumeExport {
                volume: name.clone(),
                source,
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
            Err(Error::Disk(source)) => {
                return Err(Error::VolumeExport {
                    volume: name.clone(),
                    source,
                });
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

    /// Materialize the base disk for a record that is already loaded.
    async fn prepare_record(&self, record: &ImageRecord, progress: &Progress) -> Result<Prepared> {
        let bases = self.cache_dir.join("bases");
        let base = cache::base_disk(&self.store, &bases, record, &self.agent, progress).await?;
        Ok(Prepared {
            info: record.image(),
            base,
            env: image::image_env(&record.env),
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
    /// Returns [`crate::Error::ImageNotFound`] when the id is not indexed.
    /// Returns [`crate::Error::VolumeBusy`] when a volume lock is held.
    /// Returns [`crate::Error::SnapshotSpoolNotFound`] when a spool file is missing.
    /// Returns [`crate::Error::InvalidMountPath`] when a snapshot mount path is not valid.
    /// Returns [`crate::Error::Disk`] when a disk operation fails.
    /// Returns [`crate::Error::Vm`] when the VM stage fails.
    /// Returns [`crate::Error::Io`] when a file operation fails.
    /// Returns [`crate::Error::Join`] when the blocking task fails.
    pub async fn boot(
        &self,
        id: &ImageId,
        volumes: &[VolumeName],
        snapshots: &[SnapshotMount],
    ) -> Result<VmSession> {
        self.boot_with_progress(id, volumes, snapshots, self.progress.clone())
            .await
    }

    /// Boot the indexed image and report progress to `progress`.
    ///
    /// The function behaves like [`Cakwe::boot`]. The sink in `progress`
    /// replaces the sink from [`CakweBuilder::progress`] for this boot.
    /// # Errors
    ///
    /// Returns [`crate::Error::ImageNotFound`] when the id is not indexed.
    /// Returns [`crate::Error::VolumeBusy`] when a volume lock is held.
    /// Returns [`crate::Error::SnapshotSpoolNotFound`] when a spool file is missing.
    /// Returns [`crate::Error::InvalidMountPath`] when a snapshot mount path is not valid.
    /// Returns [`crate::Error::Disk`] when a disk operation fails.
    /// Returns [`crate::Error::Vm`] when the VM stage fails.
    /// Returns [`crate::Error::Io`] when a file operation fails.
    /// Returns [`crate::Error::Join`] when the blocking task fails.
    pub async fn boot_with_progress(
        &self,
        id: &ImageId,
        volumes: &[VolumeName],
        snapshots: &[SnapshotMount],
        progress: Progress,
    ) -> Result<VmSession> {
        let prepared = self.prepare(id, &progress).await?;
        let requests = volumes
            .iter()
            .map(|name| volume::VolumeRequest {
                name: name.clone(),
                size: None,
            })
            .collect::<Vec<_>>();
        let (directory, attached) = self.prepare_volumes(&requests).await?;
        let attached_snapshots =
            snapshot::attach(directory.path(), snapshots, attached.len(), &progress).await?;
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
            })
        })
        .await
        .map_err(Error::Join)?
    }

    /// Create the session directory and attach `requests` into it.
    async fn prepare_volumes(
        &self,
        requests: &[volume::VolumeRequest],
    ) -> Result<(tempfile::TempDir, Vec<volume::AttachedVolume>)> {
        let directory = tempfile::Builder::new()
            .prefix("vm-")
            .tempdir_in(&self.cache_dir)?;
        let attached =
            volume::attach(&self.store, &self.cache_dir, directory.path(), requests).await?;
        Ok((directory, attached))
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
        } = start;
        let overlay = directory.path().join("job.qcow2");
        create_job(&prepared.base, &overlay)?;

        let socket = directory.path().join("control.sock");
        let console = directory.path().join("console.log");
        let disks = volume::disks(&volumes)
            .into_iter()
            .chain(snapshot::disks(&snapshots))
            .collect();
        let vm = match vm::start(
            &overlay,
            &socket,
            &console,
            self.idle.as_deref(),
            network,
            resources,
            disks,
        ) {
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
            },
            env,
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
    /// Use [`Cakwe::run_image`] to run an already indexed image without
    /// a registry request.
    /// # Errors
    ///
    /// Returns [`crate::Error::MissingImage`] when the job image is empty.
    /// Returns [`crate::Error::InvalidEnvironmentVariableName`] when a job
    /// or step variable name is not valid.
    /// Returns [`crate::Error::InvalidEnvironmentVariableValue`] when a job
    /// or step variable value contains a NUL byte.
    /// Returns [`crate::Error::Image`] when the image stage fails.
    /// Returns [`crate::Error::Disk`] when a disk operation fails.
    /// Returns [`crate::Error::Vm`] when the VM stage fails.
    /// Returns [`crate::Error::Join`] when the blocking task fails.
    pub async fn run(&self, job: &Job) -> Result<Outcome> {
        self.run_with_events(job, |_result| {}).await
    }

    /// Pull `job.image`, prepare it, and run the steps in one VM. Call
    /// `on_step` after each step finishes.
    ///
    /// The function behaves like [`Cakwe::run`]. The difference is the
    /// callback. The callback receives each [`StepResult`] as the step
    /// finishes, before the next step starts. The callback runs on the
    /// blocking thread that runs the steps. The callback must not block
    /// for long and must not panic. A panic in the callback stops the
    /// blocking task and returns [`Error::Join`].
    ///
    /// The job VM gets guest network access only if the job enables network
    /// access and the manager enables network access.
    /// # Errors
    ///
    /// Returns [`crate::Error::MissingImage`] when the job image is empty.
    /// Returns [`crate::Error::InvalidEnvironmentVariableName`] when a job
    /// or step variable name is not valid.
    /// Returns [`crate::Error::InvalidEnvironmentVariableValue`] when a job
    /// or step variable value contains a NUL byte.
    /// Returns [`crate::Error::Image`] when the image stage fails.
    /// Returns [`crate::Error::Disk`] when a disk operation fails.
    /// Returns [`crate::Error::Vm`] when the VM stage fails.
    /// Returns [`crate::Error::Join`] when the blocking task fails.
    pub async fn run_with_events(
        &self,
        job: &Job,
        on_step: impl FnMut(StepResult) + Send + 'static,
    ) -> Result<Outcome> {
        self.run_job(
            job,
            Some(step_sink(on_step)),
            None,
            None,
            self.progress.clone(),
        )
        .await
    }

    /// Pull `job.image`, prepare it, and run the steps in one VM. Call
    /// `on_step` after each step finishes. Call `on_sample` for each
    /// measured realtime sample during the run.
    ///
    /// The function behaves like [`Cakwe::run_with_events`]. The sample
    /// callback runs on the sampler thread and on the session thread. The
    /// callback must not block for long and must not panic. A panic in a
    /// callback stops the blocking task and returns [`Error::Join`].
    ///
    /// The job VM gets guest network access only if the job enables network
    /// access and the manager enables network access.
    /// # Errors
    ///
    /// Returns [`crate::Error::MissingImage`] when the job image is empty.
    /// Returns [`crate::Error::InvalidEnvironmentVariableName`] when a job
    /// or step variable name is not valid.
    /// Returns [`crate::Error::InvalidEnvironmentVariableValue`] when a job
    /// or step variable value contains a NUL byte.
    /// Returns [`crate::Error::Image`] when the image stage fails.
    /// Returns [`crate::Error::Disk`] when a disk operation fails.
    /// Returns [`crate::Error::Vm`] when the VM stage fails.
    /// Returns [`crate::Error::Join`] when the blocking task fails.
    pub async fn run_with_monitor_events(
        &self,
        job: &Job,
        on_step: impl FnMut(StepResult) + Send + 'static,
        on_sample: impl FnMut(crate::monitoring::VmMonitorSample) + Send + 'static,
    ) -> Result<Outcome> {
        self.run_with_progress_events(job, on_step, on_sample, self.progress.clone())
            .await
    }

    /// Pull `job.image`, prepare it, and run the steps in one VM.
    ///
    /// The function behaves like [`Cakwe::run_with_monitor_events`]. It also
    /// reports the pull and base disk steps to `progress`. The sink in
    /// `progress` replaces the sink from [`CakweBuilder::progress`] here.
    /// # Errors
    ///
    /// Returns [`crate::Error::MissingImage`] when the job image is empty.
    /// Returns [`crate::Error::InvalidEnvironmentVariableName`] when a job
    /// or step variable name is not valid.
    /// Returns [`crate::Error::InvalidEnvironmentVariableValue`] when a job
    /// or step variable value contains a NUL byte.
    /// Returns [`crate::Error::Image`] when the image stage fails.
    /// Returns [`crate::Error::Disk`] when a disk operation fails.
    /// Returns [`crate::Error::Vm`] when the VM stage fails.
    /// Returns [`crate::Error::Join`] when the blocking task fails.
    pub async fn run_with_progress_events(
        &self,
        job: &Job,
        on_step: impl FnMut(StepResult) + Send + 'static,
        on_sample: impl FnMut(crate::monitoring::VmMonitorSample) + Send + 'static,
        progress: Progress,
    ) -> Result<Outcome> {
        self.run_job(
            job,
            Some(step_sink(on_step)),
            Some(monitor_sample_sink(on_sample)),
            None,
            progress,
        )
        .await
    }

    /// Pull `job.image`, prepare it, and run the steps in one VM.
    ///
    /// The function behaves like [`Cakwe::run_with_progress_events`]. It also
    /// calls `on_output` for each guest output chunk during a step.
    /// The chunk carries the one-based step index. The chunk carries the
    /// guest stream. The chunk carries the chunk bytes.
    /// Chunks from one stream arrive in the order the guest wrote the bytes.
    /// The chunks hold the captured bytes. Bytes past the capture cap drop
    /// from the chunks and from the [`StepResult`].
    /// The `on_output` callback runs on the session execution thread during
    /// the step. The callback runs before `on_step` for the same step.
    /// The `on_step` callback receives one [`FinishedStep`] value per step.
    /// The value carries the [`StepResult`] for the step.
    /// The value carries the [`StepReport`] for the step.
    /// The report is `None` when the session stores no report for the step.
    /// The callback must not block for long. The callback must not panic.
    /// A panic in the callback stops the blocking task. The call returns
    /// [`Error::Join`].
    /// The sink in `progress` replaces the sink from [`CakweBuilder::progress`] here.
    /// # Errors
    ///
    /// Returns [`crate::Error::MissingImage`] when the job image is empty.
    /// Returns [`crate::Error::InvalidEnvironmentVariableName`] when a job
    /// or step variable name is not valid.
    /// Returns [`crate::Error::InvalidEnvironmentVariableValue`] when a job
    /// or step variable value contains a NUL byte.
    /// Returns [`crate::Error::Image`] when the image stage fails.
    /// Returns [`crate::Error::Disk`] when a disk operation fails.
    /// Returns [`crate::Error::Vm`] when the VM stage fails.
    /// Returns [`crate::Error::Join`] when the blocking task fails.
    pub async fn run_with_progress_and_output_events(
        &self,
        job: &Job,
        on_step: impl FnMut(FinishedStep) + Send + 'static,
        on_sample: impl FnMut(crate::monitoring::VmMonitorSample) + Send + 'static,
        on_output: impl FnMut(StepOutputChunk) + Send + 'static,
        progress: Progress,
    ) -> Result<Outcome> {
        let on_output: OutputCallback = Arc::new(Mutex::new(Some(Box::new(on_output))));
        self.run_job(
            job,
            Some(Box::new(on_step)),
            Some(monitor_sample_sink(on_sample)),
            Some(on_output),
            progress,
        )
        .await
    }

    /// Run one job with the step sink, the sample sink, and the output sink.
    async fn run_job(
        &self,
        job: &Job,
        on_step: Option<StepSink>,
        on_sample: Option<SampleSink>,
        on_output: Option<OutputCallback>,
        progress: Progress,
    ) -> Result<Outcome> {
        if job.image.trim().is_empty() {
            return Err(Error::MissingImage);
        }

        let record = image::pull(&self.store, &job.image, &progress).await?;
        let prepared = self.prepare_record(&record, &progress).await?;
        let env = SessionEnv {
            image_env: Vec::new(),
            env: job.env.clone(),
            env_unset: job.env_unset.clone(),
        };
        let network = self.network && job.network;
        let (steps, step_reports, job_report) = self
            .execute(ExecuteRequest {
                prepared,
                steps: job.steps.clone(),
                snapshots: job.snapshots.clone(),
                job_volumes: job.volumes.clone(),
                env,
                network,
                resources: job.resources,
                sinks: JobSinks {
                    on_step,
                    on_sample,
                    on_output,
                    progress: progress.clone(),
                },
            })
            .await?;

        Ok(Outcome {
            image_id: record.id(),
            steps,
            step_reports,
            job_report: Some(job_report),
        })
    }

    /// Run the steps against an indexed image without resolving a reference.
    ///
    /// The function never contacts a registry, so it works offline as long as
    /// the image is in the local index. It stops at the first failing step, like
    /// [`Cakwe::run`]. Every snapshot in `snapshots` is built from its
    /// spool file and mounted for the whole session. Every volume in
    /// `job_volumes` is mounted for the whole session. The mount is always
    /// writable in the guest. The caller must keep each spool file until
    /// this call returns. The session VM gets guest network
    /// access only if the manager enables network access.
    /// # Errors
    ///
    /// Returns [`crate::Error::ImageNotFound`] when the id is not indexed.
    /// Returns [`crate::Error::InvalidEnvironmentVariableName`] when a step
    /// variable name is not valid.
    /// Returns [`crate::Error::InvalidEnvironmentVariableValue`] when a step
    /// variable value contains a NUL byte.
    /// Returns [`crate::Error::Disk`] when a disk operation fails.
    /// Returns [`crate::Error::Vm`] when the VM stage fails.
    /// Returns [`crate::Error::Join`] when the blocking task fails.
    pub async fn run_image(
        &self,
        id: &ImageId,
        steps: &[Step],
        snapshots: &[SnapshotMount],
        job_volumes: &[VolumeMount],
    ) -> Result<Outcome> {
        let record = image::load(&self.store, id).await?;
        let prepared = self.prepare_record(&record, &self.progress).await?;
        let (results, step_reports, job_report) = self
            .execute(ExecuteRequest {
                prepared,
                steps: steps.to_vec(),
                snapshots: snapshots.to_vec(),
                job_volumes: job_volumes.to_vec(),
                env: SessionEnv::default(),
                network: self.network,
                resources: Resources::default(),
                sinks: JobSinks {
                    progress: self.progress.clone(),
                    ..JobSinks::default()
                },
            })
            .await?;

        Ok(Outcome {
            image_id: record.id(),
            steps: results,
            step_reports,
            job_report: Some(job_report),
        })
    }

    /// Attach the volumes and snapshots, run the steps on a blocking
    /// thread, and save.
    async fn execute(
        &self,
        request: ExecuteRequest,
    ) -> Result<(
        Vec<StepResult>,
        Vec<crate::monitoring::StepReport>,
        crate::monitoring::JobReport,
    )> {
        let ExecuteRequest {
            prepared,
            steps,
            snapshots,
            job_volumes,
            env,
            network,
            resources,
            sinks,
        } = request;
        let requests = volume::requests(&job_volumes, &steps)?;
        let (directory, attached) = self.prepare_volumes(&requests).await?;
        let attached_snapshots = snapshot::attach(
            directory.path(),
            &snapshots,
            attached.len(),
            &sinks.progress,
        )
        .await?;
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
                },
                &steps,
                sinks,
            )
        })
        .await
        .map_err(Error::Join)?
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
    ) -> Result<(
        Vec<StepResult>,
        Vec<crate::monitoring::StepReport>,
        crate::monitoring::JobReport,
    )> {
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
            current_step.store(
                u32::try_from(position + 1).unwrap_or(u32::MAX),
                Ordering::Relaxed,
            );
            let reports_before = session.step_reports().len();
            let result = session.exec(step)?;
            let step_failed = !result.success();
            results.push(result.clone());
            if let Some(on_step) = sinks.on_step.as_mut() {
                let report = step_report_for(reports_before, session.step_reports());
                on_step(FinishedStep::new(result, report));
            }
            if step_failed {
                failed = true;
                break;
            }
        }

        let step_reports = session.step_reports().to_vec();
        let job_report = session.job_report();

        session.stop()?;
        if !failed {
            session.save_volumes()?;
        }

        Ok((results, step_reports, job_report))
    }
}

/// The callback that receives each finished step as the step finishes.
type StepSink = Box<dyn FnMut(FinishedStep) + Send>;

/// Wrap a step result callback for use as a step sink.
///
/// The wrapper drops the step report.
/// The wrapper keeps the older run signatures unchanged.
fn step_sink(on_step: impl FnMut(StepResult) + Send + 'static) -> StepSink {
    let mut on_step = on_step;
    Box::new(move |finished: FinishedStep| on_step(finished.result))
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
#[derive(Default)]
struct JobSinks {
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

/// An image whose base disk is ready to boot.
#[derive(Clone)]
struct Prepared {
    info: Image,
    base: PathBuf,
    /// The OCI image environment variables, as name/value pairs.
    env: Vec<(String, String)>,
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
    progress: Option<Progress>,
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

    /// Set the progress sink for pull and base disk steps.
    ///
    /// The default sink drops each event. A per-call progress method
    /// replaces this sink for that one call. The last call wins.
    pub fn progress(mut self, progress: Progress) -> Self {
        self.progress = Some(progress);
        self
    }

    /// Build the manager.
    ///
    /// Fails when the store or the cache directory is missing. Creates the
    /// store directory and the cache directory when they do not exist.
    /// # Errors
    ///
    /// Returns [`crate::Error::MissingStore`] when no store is set.
    /// Returns [`crate::Error::MissingCacheDir`] when no cache directory is set.
    /// Returns [`crate::Error::Io`] when a directory cannot be created.
    pub fn build(self) -> Result<Cakwe> {
        let source = self.source.ok_or(Error::MissingStore)?;
        let cache_dir = self.cache_dir.ok_or(Error::MissingCacheDir)?;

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

        Ok(Cakwe {
            store,
            cache_dir,
            idle,
            network,
            agent,
            progress: self.progress.unwrap_or_default(),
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
    fn step_sink_forwards_only_the_result() {
        let (sender, receiver) = std::sync::mpsc::channel();
        let mut sink = step_sink(move |result| {
            let _sent = sender.send(result.program.clone());
        });
        let result = StepResult {
            program: "build".to_owned(),
            code: 0,
            timed_out: false,
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        };

        sink(FinishedStep::new(result, Some(report("build"))));

        assert_eq!(receiver.recv().ok(), Some("build".to_owned()));
    }

    #[test]
    fn build_requires_a_store() {
        let result = Cakwe::builder().cache_dir(std::env::temp_dir()).build();
        assert!(matches!(result, Err(Error::MissingStore)));
    }

    #[test]
    fn build_requires_a_cache_dir() {
        let store = Store::new(Arc::new(object_store::memory::InMemory::new()));
        let result = Cakwe::builder().store(store).build();
        assert!(matches!(result, Err(Error::MissingCacheDir)));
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

    #[tokio::test]
    async fn reports_empty_stats() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::local(root.path().join("objects"), root.path().join("cache"))?;

        assert_eq!(manager.stats().await?, Stats::default());
        assert!(manager.images().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn rejects_an_empty_image() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::local(root.path().join("objects"), root.path().join("cache"))?;

        let result = manager.run(&Job::new("")).await;

        assert!(matches!(result, Err(Error::MissingImage)));
        Ok(())
    }

    #[tokio::test]
    async fn run_with_events_rejects_an_empty_image() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::local(root.path().join("objects"), root.path().join("cache"))?;

        let result = manager.run_with_events(&Job::new(""), |_result| {}).await;

        assert!(matches!(result, Err(Error::MissingImage)));
        Ok(())
    }

    #[tokio::test]
    async fn monitor_events_reject_an_empty_image() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::local(root.path().join("objects"), root.path().join("cache"))?;

        let result = manager
            .run_with_monitor_events(&Job::new(""), |_result| {}, |_sample| {})
            .await;

        assert!(matches!(result, Err(Error::MissingImage)));
        Ok(())
    }

    #[tokio::test]
    async fn rejects_an_unknown_image() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::local(root.path().join("objects"), root.path().join("cache"))?;
        let id = ImageId::new("0".repeat(64));

        assert!(matches!(
            manager.boot(&id, &[], &[]).await,
            Err(Error::ImageNotFound(_))
        ));
        assert!(matches!(
            manager.image(&id).await,
            Err(Error::ImageNotFound(_))
        ));
        assert!(matches!(
            manager.remove_image(&id).await,
            Err(Error::ImageNotFound(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn remove_image_removes_the_base_disk() -> Result<()> {
        let root = tempfile::tempdir()?;
        let cache = root.path().join("cache");
        let manager = Cakwe::local(root.path().join("objects"), &cache)?;
        let record = ImageRecord {
            reference: "test:image".to_owned(),
            platform: "linux/amd64".to_owned(),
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

    #[tokio::test(flavor = "multi_thread")]
    async fn creates_lists_and_removes_a_volume() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::local(root.path().join("objects"), root.path().join("cache"))?;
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
            Err(Error::VolumeExists(_))
        ));

        manager.remove_volume(&name).await?;
        assert!(manager.volumes().await?.is_empty());
        assert!(matches!(
            manager.volume(&name).await,
            Err(Error::VolumeNotFound(_))
        ));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn attach_creates_a_missing_volume_and_checks_the_size() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::local(root.path().join("objects"), root.path().join("cache"))?;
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
                &[larger]
            )
            .await,
            Err(Error::VolumeSizeMismatch { .. })
        ));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn exports_a_volume_to_a_directory() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::local(root.path().join("objects"), root.path().join("cache"))?;
        let name: VolumeName = "test:cache".parse()?;
        let target = root.path().join("cache-out");

        assert!(matches!(
            manager.export_volume(&name, &target).await,
            Err(Error::VolumeNotFound(_))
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
            Err(Error::VolumeSizeConflict { .. })
        ));
        Ok(())
    }

    #[tokio::test]
    async fn prune_removes_a_base_without_an_index_record() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::local(root.path().join("objects"), root.path().join("cache"))?;
        let bases = manager.cache_dir().join("bases");
        std::fs::create_dir_all(&bases)?;
        let base = bases.join(format!("{}.qcow2", "a".repeat(64)));
        std::fs::write(&base, b"disk")?;
        let orphan = cakwe_store::Digest::from_bytes(b"orphan");
        manager
            .store()
            .put_bytes(&orphan, b"orphan")
            .await
            .map_err(Error::Store)?;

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
    async fn removes_a_base_disk_by_key() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::local(root.path().join("objects"), root.path().join("cache"))?;
        let bases = manager.cache_dir().join("bases");
        std::fs::create_dir_all(&bases)?;
        let key = "b".repeat(64);
        let base = bases.join(format!("{key}.qcow2"));
        std::fs::write(&base, b"disk")?;

        assert!(matches!(
            manager.remove_base_disk("bad").await,
            Err(Error::InvalidBaseDiskKey(_))
        ));
        assert!(matches!(
            manager.remove_base_disk(&"c".repeat(64)).await,
            Err(Error::BaseDiskNotFound(_))
        ));

        manager.remove_base_disk(&key).await?;
        assert!(!base.exists());
        Ok(())
    }

    #[tokio::test]
    async fn remove_refuses_a_base_disk_of_an_indexed_image() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = Cakwe::local(root.path().join("objects"), root.path().join("cache"))?;
        let record = image::ImageRecord {
            reference: "docker.io/library/alpine:3.22".to_owned(),
            platform: "linux/amd64".to_owned(),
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
            Err(Error::BaseDiskInUse { .. })
        ));
        Ok(())
    }
}
