//! The manager builder.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cakwe_progress::Progress;
use cakwe_store::Store;
use object_store::local::LocalFileSystem;

use super::Cakwe;
use super::agent::Agent;
use crate::admission::{AdmissionMode, AdmissionPolicy, AdmissionScheduler, pressure_blocks};
use crate::error::{Error, HostError, Result};
use crate::job::Network;

/// A builder for [`Cakwe`].
///
/// Each setter consumes the builder and returns it.
/// [`CakweBuilder::build`] consumes the builder.
/// A builder cannot build twice.
/// The store and the cache directory are required. [`CakweBuilder::build`]
/// fails when either is missing, and creates the directories that do not exist.
pub struct CakweBuilder {
    source: Option<Source>,
    cache_dir: Option<PathBuf>,
    idle: Option<Vec<String>>,
    network: Option<Network>,
    gvproxy_bin: Option<PathBuf>,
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

impl std::fmt::Debug for CakweBuilder {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CakweBuilder")
            .field("source_present", &self.source.is_some())
            .field("cache_dir", &self.cache_dir)
            .field("idle_present", &self.idle.is_some())
            .field("network", &self.network)
            .field("gvproxy_bin", &self.gvproxy_bin)
            .field("qemu_dir", &self.qemu_dir)
            .field("library_dirs", &self.library_dirs)
            .field("progress_present", &self.progress.is_some())
            .field("admission_policy_present", &self.admission_policy.is_some())
            .finish()
    }
}

impl CakweBuilder {
    /// Create an empty builder.
    pub(crate) fn new() -> Self {
        Self {
            source: None,
            cache_dir: None,
            idle: None,
            network: None,
            gvproxy_bin: None,
            qemu_dir: None,
            library_dirs: Vec::new(),
            progress: None,
            admission_policy: None,
        }
    }

    /// Use `store` as the object store.
    ///
    /// Build a custom store with [`Store::new`] over an `object_store`
    /// backend. The backend type comes from the `object_store` crate.
    /// Add that crate as a direct dependency to implement a custom
    /// store. The backend error type is re-exported as
    /// [`crate::ObjectStoreError`]. A store from [`Cakwe::store`]
    /// needs no extra dependency.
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
    /// The default is the injected agent at `/.cakwe/agent` with `serve`. The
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
    /// at boot. [`crate::Job::network`] with [`Network::Disabled`] also
    /// disables network access for one job. [`Network::Disabled`] on this
    /// manager wins against [`Network::Enabled`] in [`crate::Job`].
    /// This manager value also wins against an enabled step value.
    /// Code cannot change this value for a running VM. The last call wins.
    pub fn network(mut self, network: Network) -> Self {
        self.network = Some(network);
        self
    }

    /// Set the guest network proxy binary.
    ///
    /// The application owns this payload. `cakwe-core` does not build or
    /// bundle the proxy. The supervisor spawns this `gvproxy` binary
    /// for each VM with guest network access enabled.
    /// The VM worker attaches a virtio-net device backed by it.
    /// Without a value the supervisor reads `CAKWE_GVPROXY_BIN`, then a
    /// `gvproxy` binary on `PATH`. The binary is `gvproxy.exe` on Windows.
    /// The last call wins.
    pub fn gvproxy_bin(mut self, binary: impl Into<PathBuf>) -> Self {
        self.gvproxy_bin = Some(binary.into());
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
        let mut policy = self.admission_policy.take().unwrap_or_default();
        policy = policy.mode(mode);
        self.admission_policy = Some(policy);
        self
    }

    /// Set the operator vCPU limit. The last call wins.
    pub fn max_vcpus(mut self, limit: u32) -> Self {
        let mut policy = self.admission_policy.take().unwrap_or_default();
        policy = policy.max_vcpus(limit);
        self.admission_policy = Some(policy);
        self
    }

    /// Set the operator memory limit in MiB. The last call wins.
    pub fn max_memory_mib(mut self, limit: u32) -> Self {
        let mut policy = self.admission_policy.take().unwrap_or_default();
        policy = policy.max_memory_mib(limit);
        self.admission_policy = Some(policy);
        self
    }

    /// Set the operator concurrent job limit. The last call wins.
    pub fn max_concurrent_jobs(mut self, limit: usize) -> Self {
        let mut policy = self.admission_policy.take().unwrap_or_default();
        policy = policy.max_concurrent_jobs(limit);
        self.admission_policy = Some(policy);
        self
    }

    /// Set the operator queued job limit. The last call wins.
    pub fn max_queued_jobs(mut self, limit: usize) -> Self {
        let mut policy = self.admission_policy.take().unwrap_or_default();
        policy = policy.max_queued_jobs(limit);
        self.admission_policy = Some(policy);
        self
    }

    /// Set the CPU overcommit factor. The last call wins.
    pub fn cpu_overcommit(mut self, factor: f64) -> Self {
        let mut policy = self.admission_policy.take().unwrap_or_default();
        policy = policy.cpu_overcommit(factor);
        self.admission_policy = Some(policy);
        self
    }

    /// Build the manager.
    ///
    /// The method consumes the builder.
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
        let Self {
            source,
            cache_dir,
            idle,
            network,
            gvproxy_bin,
            qemu_dir,
            library_dirs,
            progress,
            admission_policy,
        } = self;
        let admission_policy = admission_policy.unwrap_or_default();
        admission_policy.validate()?;
        let source = source.ok_or(Error::Host(HostError::MissingStore))?;
        let cache_dir = cache_dir.ok_or(Error::Host(HostError::MissingCacheDir))?;

        let store = match source {
            Source::Store(store) => store,
            Source::Directory(store_dir) => local_store(&store_dir)?,
        };

        std::fs::create_dir_all(&cache_dir)?;
        let agent = Arc::new(Agent::new()?);
        let idle = idle.or_else(|| Some(vec![super::agent::PATH.to_owned(), "serve".to_owned()]));
        let network = network.unwrap_or_default();
        let host_info = crate::host::HostInfo::probe();
        let admission = Arc::new(AdmissionScheduler::new(
            admission_policy,
            &host_info,
            Some(Arc::new(pressure_blocks)),
        ));

        Ok(Cakwe {
            store,
            cache_dir,
            idle,
            network,
            gvproxy_bin,
            qemu_dir,
            library_dirs,
            agent,
            injected: Arc::new(Mutex::new(HashMap::new())),
            progress: progress.unwrap_or_else(Progress::noop),
            host_info,
            admission,
        })
    }
}

/// Create a local object store in `store_dir`.
fn local_store(store_dir: &Path) -> Result<Store> {
    std::fs::create_dir_all(store_dir)?;
    let objects = LocalFileSystem::new_with_prefix(store_dir)
        .map_err(|error| Error::Host(HostError::ObjectStore(error)))?;
    Ok(Store::new(objects))
}
