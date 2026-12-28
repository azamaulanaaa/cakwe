//! The manager builder.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::store::Store;
use cakwe_progress::Progress;
use object_store::local::LocalFileSystem;

use super::Cakwe;
use super::agent::Agent;
use crate::admission::{AdmissionMode, AdmissionPolicy, AdmissionScheduler, pressure_blocks};
use crate::error::{Error, HostError, InputError, Result};
use crate::job::DEFAULT_NETWORK;

/// Where the object store comes from.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum StoreSource {
    /// Use the store the caller supplied.
    Store(Store),
    /// Create a local store in this directory.
    Directory(PathBuf),
}

/// A builder for [`Cakwe`].
///
/// Each setter consumes the builder and returns it.
/// [`CakweBuilder::build`] consumes the builder.
/// A builder cannot build twice.
/// The `new` value starts with the default values.
/// The build method takes the store source and the cache directory.
pub struct CakweBuilder {
    idle: Vec<String>,
    network: bool,
    gvproxy_bin: Option<PathBuf>,
    qemu_dir: Option<PathBuf>,
    library_dirs: Vec<PathBuf>,
    agent_bin: Option<PathBuf>,
    progress: Progress,
    admission_policy: AdmissionPolicy,
}

impl std::fmt::Debug for CakweBuilder {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CakweBuilder")
            .field("idle", &self.idle)
            .field("network", &self.network)
            .field("gvproxy_bin", &self.gvproxy_bin)
            .field("qemu_dir", &self.qemu_dir)
            .field("library_dirs", &self.library_dirs)
            .field("agent_bin", &self.agent_bin)
            .field("progress", &self.progress)
            .field("admission_policy", &self.admission_policy)
            .finish()
    }
}

impl CakweBuilder {
    /// Create a builder with the default values.
    #[must_use]
    pub fn new() -> Self {
        Self {
            idle: vec![super::agent::PATH.to_owned(), "idle".to_owned()],
            network: DEFAULT_NETWORK,
            gvproxy_bin: None,
            qemu_dir: None,
            library_dirs: Vec::new(),
            agent_bin: None,
            progress: Progress::noop(),
            admission_policy: AdmissionPolicy::default(),
        }
    }

    /// Set the idle workload that keeps the guest alive.
    ///
    /// The first element is the executable. It must exist in the image.
    ///
    /// The default is the injected agent at `/.cakwe/agent` with `idle`. The
    /// agent is in every base image, so the default works without a shell. Use
    /// this method when the image must run a different entrypoint. The setting
    /// applies to every job that the manager runs, so use a separate manager
    /// when jobs need different idle workloads. The last call wins.
    pub fn idle(mut self, argv: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.idle = argv.into_iter().map(Into::into).collect();
        self
    }

    /// Set guest network access in every new VM.
    ///
    /// Pass `true` to enable guest network access.
    /// Pass `false` to disable guest network access.
    /// The default is `true`.
    /// The last call wins.
    /// The VM reads this value at boot.
    /// [`crate::Job::network`] with `false` also disables network
    /// access for one job.
    /// A `false` value on this manager wins against a `true` job value.
    /// This manager value also wins against an enabled step value.
    /// Code cannot change this value for a running VM.
    pub fn network(mut self, network: bool) -> Self {
        self.network = network;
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
    /// The default is no value. The last call wins.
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
    /// sources. The default is no value. The last call wins.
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
    /// The default holds no directories. Calls accumulate in call order.
    pub fn library_dir(mut self, directory: impl Into<PathBuf>) -> Self {
        self.library_dirs.push(directory.into());
        self
    }

    /// Set the static guest agent file.
    ///
    /// The application owns this payload. `cakwe-core` does not build or
    /// bundle the agent. The manager reads the file to build the agent layer
    /// at `/.cakwe/agent`. The manager also passes the same path to the VM
    /// worker. The file must exist and must not be empty.
    /// The default is no value. The last call wins.
    pub fn agent_bin(mut self, path: impl Into<PathBuf>) -> Self {
        self.agent_bin = Some(path.into());
        self
    }

    /// Set the progress sink for pull and base disk steps.
    ///
    /// The default sink drops each event. A per-call progress method
    /// replaces this sink for that one call. The last call wins.
    pub fn progress(mut self, progress: Progress) -> Self {
        self.progress = progress;
        self
    }

    /// Set the host admission policy for the manager.
    ///
    /// The call replaces the policy from earlier admission calls.
    /// The default policy waits with no operator limit.
    /// The last call wins.
    pub fn admission_policy(mut self, policy: AdmissionPolicy) -> Self {
        self.admission_policy = policy;
        self
    }

    /// Set the admission mode for the manager.
    ///
    /// The default is [`AdmissionMode::Wait`]. The last call wins.
    ///
    /// The call changes the mode of the current policy.
    /// Use [`CakweBuilder::admission_policy`] to replace the whole policy.
    pub fn admission_mode(mut self, mode: AdmissionMode) -> Self {
        let mut policy = std::mem::take(&mut self.admission_policy);
        policy = policy.mode(mode);
        self.admission_policy = policy;
        self
    }

    /// Set the operator vCPU limit.
    ///
    /// The default sets no vCPU limit. The last call wins.
    pub fn max_vcpus(mut self, limit: u32) -> Self {
        let mut policy = std::mem::take(&mut self.admission_policy);
        policy = policy.max_vcpus(limit);
        self.admission_policy = policy;
        self
    }

    /// Set the operator memory limit in MiB.
    ///
    /// The default sets no memory limit. The last call wins.
    pub fn max_memory_mib(mut self, limit: u32) -> Self {
        let mut policy = std::mem::take(&mut self.admission_policy);
        policy = policy.max_memory_mib(limit);
        self.admission_policy = policy;
        self
    }

    /// Set the operator concurrent job limit.
    ///
    /// The default sets no concurrent job limit. The last call wins.
    pub fn max_concurrent_jobs(mut self, limit: usize) -> Self {
        let mut policy = std::mem::take(&mut self.admission_policy);
        policy = policy.max_concurrent_jobs(limit);
        self.admission_policy = policy;
        self
    }

    /// Set the operator queued job limit.
    ///
    /// The default sets no queued job limit. The last call wins.
    pub fn max_queued_jobs(mut self, limit: usize) -> Self {
        let mut policy = std::mem::take(&mut self.admission_policy);
        policy = policy.max_queued_jobs(limit);
        self.admission_policy = policy;
        self
    }

    /// Set the CPU overcommit factor.
    ///
    /// The default is 1.0. The last call wins.
    pub fn cpu_overcommit(mut self, factor: f64) -> Self {
        let mut policy = std::mem::take(&mut self.admission_policy);
        policy = policy.cpu_overcommit(factor);
        self.admission_policy = policy;
        self
    }

    /// Build the manager.
    ///
    /// The method takes the store source and the cache directory.
    /// The method consumes the builder.
    ///
    /// `StoreSource::Store` uses the supplied store.
    /// `StoreSource::Directory` creates a local store in the directory.
    /// The cache directory holds prepared base disks and per-VM temporary directories.
    /// Creates the store directory and the cache directory when they do not exist.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the admission policy is not valid.
    /// Returns [`crate::Error`] when a directory cannot be created.
    /// Returns [`crate::Error`] when the local store cannot be created.
    /// Returns [`crate::Error`] when the agent path is unset.
    /// Returns [`crate::Error`] when the agent file cannot be read or is empty.
    pub fn build(self, source: StoreSource, cache_dir: impl Into<PathBuf>) -> Result<Cakwe> {
        let Self {
            idle,
            network,
            gvproxy_bin,
            qemu_dir,
            library_dirs,
            agent_bin,
            progress,
            admission_policy,
        } = self;
        let cache_dir = cache_dir.into();
        admission_policy.validate()?;
        let agent_bin = agent_bin.ok_or(Error::Input(InputError::MissingAgentBin))?;

        let store = match source {
            StoreSource::Store(store) => store,
            StoreSource::Directory(store_dir) => local_store(&store_dir)?,
        };

        std::fs::create_dir_all(&cache_dir)?;
        let agent = Arc::new(Agent::new(&agent_bin)?);
        let host_info = crate::host::HostInfo::probe();
        let admission = Arc::new(AdmissionScheduler::new(
            admission_policy,
            &host_info,
            Some(Arc::new(pressure_blocks)),
        ));
        let pull_layer_bound = super::pull_layer_bound(host_info.budget_vcpus);

        Ok(Cakwe {
            store,
            cache_dir,
            idle: Some(idle),
            network,
            gvproxy_bin,
            qemu_dir,
            library_dirs,
            agent_bin,
            agent,
            injected: Arc::new(Mutex::new(HashMap::new())),
            progress,
            host_info,
            admission,
            volume_registry: super::volume_sync::VolumeRegistry::new(),
            pull_layer_bound,
            pull_downloads: Arc::new(tokio::sync::Semaphore::new(pull_layer_bound)),
            pull_parts: Arc::new(tokio::sync::Semaphore::new(
                pull_layer_bound * crate::image::DEFAULT_PARTS_PER_LAYER,
            )),
            layer_dedup: Arc::new(crate::image::LayerDedup::new()),
        })
    }
}

impl Default for CakweBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Create a local object store in `store_dir`.
fn local_store(store_dir: &Path) -> Result<Store> {
    std::fs::create_dir_all(store_dir)?;
    let objects = LocalFileSystem::new_with_prefix(store_dir)
        .map_err(|error| Error::Host(HostError::ObjectStore(error)))?;
    Ok(Store::new(objects))
}
