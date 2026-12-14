//! The job description and its results.
//!
//! These types are the data contract of [`crate::Cakwe`]. The input types are
//! built with constructors and builders; their fields are public for inspection
//! but the types are `#[non_exhaustive]`, so new fields can be added without
//! breaking a caller that reads them.
//!
//! The module has no dependency on the disk or VM crates. The only external
//! type is [`Platform`], a pure value type from `cakwe-platform`. The types are
//! candidates for a shared protocol crate: it can take this module and the
//! platform crate, and [`crate`] can re-export them, so `cakwe_core::Job`
//! keeps working for callers.

use std::path::PathBuf;

use cakwe_image::Platform;

use crate::monitoring::{JobReport, StepReport};
use crate::resource::{ImageId, VolumeName};

/// Guest network access for a VM or for one step.
///
/// The default is [`Network::Enabled`]. A VM reads the job value at boot.
/// A step value applies at step run time. The session freezes or resumes
/// the guest network proxy on the host to apply a step value.
///
/// The core crate defines the enum. The VM crate defines a matching enum
/// for the VM builder. The manager converts the value at the crate boundary.
/// The job module keeps no dependency on the VM crate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Network {
    /// Guest network access is enabled.
    #[default]
    Enabled,
    /// Guest network access is disabled.
    Disabled,
}

impl Network {
    /// Return `true` when guest network access is enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        matches!(self, Self::Enabled)
    }

    /// Return the setting for one enabled flag.
    ///
    /// The function converts a wire or file flag to the enum.
    /// Builders and setters take the enum. The flag form stays at the edge.
    pub const fn from_enabled(enabled: bool) -> Self {
        if enabled {
            Self::Enabled
        } else {
            Self::Disabled
        }
    }
}

/// The VM resource limits for one job.
///
/// The values match the `cakwe-vm` defaults when the job sets nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Resources {
    /// The number of virtual CPUs.
    pub vcpus: u8,
    /// The guest memory in MiB.
    pub memory_mib: u32,
    /// The minimum upper disk size in MiB.
    ///
    /// The upper disk is the writable root disk of the job. Zero uses
    /// the rootfs base size (image payload plus slack). A nonzero value
    /// rounds up to a whole 128 MiB group. The larger of the base size
    /// and this minimum wins. The value never changes the cached
    /// rootfs disk.
    pub disk_mib: u32,
}

impl Resources {
    /// Create limits with `vcpus` virtual CPUs and `memory_mib` MiB of memory.
    pub const fn new(vcpus: u8, memory_mib: u32) -> Self {
        Self {
            vcpus,
            memory_mib,
            disk_mib: 0,
        }
    }

    /// Set the minimum upper disk size in MiB.
    pub const fn with_disk_mib(mut self, disk_mib: u32) -> Self {
        self.disk_mib = disk_mib;
        self
    }
}

impl Default for Resources {
    fn default() -> Self {
        Self {
            vcpus: 2,
            memory_mib: 2048,
            disk_mib: 0,
        }
    }
}

/// One job: an image and the steps to run inside it.
///
/// A job runs in one VM. The image becomes the base disk, the VM writes to a
/// per-job overlay, and every step runs in the same guest.
#[derive(Clone)]
#[non_exhaustive]
pub struct Job {
    /// The OCI image reference, for example `alpine:3.20`.
    pub image: String,
    /// The workload platform, or `None` for the guest platform.
    ///
    /// The guest platform is `linux/<host architecture>`, which runs
    /// natively. `None` and `Some(Platform::guest())` have the same effect.
    /// A different platform, such as `linux/arm64` on an x86_64 host, selects
    /// that image from the index and runs its programs under qemu-user. The
    /// host needs a static qemu-user binary for the architecture.
    pub platform: Option<Platform>,
    /// The steps to run, in order.
    pub steps: Vec<Step>,
    /// The environment variables for every step, as name/value pairs.
    ///
    /// A step variable with the same name replaces the job value. A name in
    /// [`Job::env_unset`] removes the variable from every step. The cakwe
    /// sets a default `PATH` for a step when no layer sets or unsets `PATH`.
    pub env: Vec<(String, String)>,
    /// The environment variables to remove from every step.
    ///
    /// Each name removes the job value for every step. For `PATH`, the name
    /// also removes the default `PATH`. A step can set the name again with
    /// [`Step::env`] to restore its own value for that step.
    pub env_unset: Vec<String>,
    /// The directory snapshots to mount for the whole job.
    pub snapshots: Vec<SnapshotMount>,
    /// The volumes to mount for the whole job.
    ///
    /// The manager mounts each volume once before the first step and
    /// unmounts it after the last step. A step can also mount a volume
    /// for its own duration.
    pub volumes: Vec<VolumeMount>,
    /// The VM resource limits.
    pub resources: Resources,
    /// Guest network access in the job VM.
    ///
    /// The VM reads this value at boot. The value is the default for
    /// every step. A step value overrides this value for that step
    /// only.
    /// [`crate::CakweBuilder::network`] with [`Network::Disabled`] disables
    /// network access for every job. That setting also wins against an
    /// enabled step value.
    pub network: Network,
}

impl std::fmt::Debug for Job {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Job")
            .field("image", &self.image)
            .field("platform", &self.platform)
            .field("steps", &self.steps)
            .field(
                "env_keys",
                &self
                    .env
                    .iter()
                    .map(|(name, _value)| name)
                    .collect::<Vec<_>>(),
            )
            .field("env_unset", &self.env_unset)
            .field("snapshots", &self.snapshots)
            .field("volumes", &self.volumes)
            .field("resources", &self.resources)
            .field("network", &self.network)
            .finish()
    }
}

impl Default for Job {
    fn default() -> Self {
        Self {
            image: String::new(),
            platform: None,
            steps: Vec::new(),
            env: Vec::new(),
            env_unset: Vec::new(),
            snapshots: Vec::new(),
            volumes: Vec::new(),
            resources: Resources::default(),
            network: Network::Enabled,
        }
    }
}

impl Job {
    /// Create a job for `image` with no steps.
    pub fn new(image: impl Into<String>) -> Self {
        Self {
            image: image.into(),
            platform: None,
            steps: Vec::new(),
            env: Vec::new(),
            env_unset: Vec::new(),
            snapshots: Vec::new(),
            volumes: Vec::new(),
            resources: Resources::default(),
            network: Network::Enabled,
        }
    }

    /// Set the workload platform for image resolution.
    ///
    /// Use this method for an image of another architecture, for example
    /// `linux/arm64` on an x86_64 host. The guest kernel stays native. The
    /// image content and the step programs run under qemu-user. A platform
    /// equal to the guest platform keeps the native path.
    ///
    /// The host needs a static qemu-user binary for a foreign architecture.
    /// Set `CAKWE_QEMU_BIN`, or install `qemu-<arch>-static`.
    pub fn platform(mut self, platform: Platform) -> Self {
        self.platform = Some(platform);
        self
    }

    /// Set one environment variable for every step.
    ///
    /// A step can replace the value with [`Step::env`] or remove the
    /// variable with [`Step::env_unset`]. The last call for a name wins.
    pub fn env(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        let name = name.into();
        self.env_unset.retain(|removed| removed != &name);
        self.env.push((name, value.into()));
        self
    }

    /// Remove one environment variable from every step.
    ///
    /// A step can set the variable again with [`Step::env`]. The last call
    /// for a name wins.
    pub fn env_unset(mut self, name: impl Into<String>) -> Self {
        let name = name.into();
        self.env.retain(|(set_name, _)| set_name != &name);
        if !self.env_unset.contains(&name) {
            self.env_unset.push(name);
        }
        self
    }

    /// Append one step.
    pub fn step(mut self, step: Step) -> Self {
        self.steps.push(step);
        self
    }

    /// Mount one directory snapshot for the whole job.
    ///
    /// The manager builds the snapshot disk at boot and mounts it once at
    /// `mount.path`. The mount is always writable in the guest. The disk
    /// is a private copy for the job. The manager discards the copy when
    /// the job ends. Guest writes never return to the host directory.
    pub fn snapshot(mut self, mount: SnapshotMount) -> Self {
        self.snapshots.push(mount);
        self
    }

    /// Mount `mount` for the whole job.
    ///
    /// The manager mounts the volume once before the first step and
    /// unmounts it after the last step. The path rules match
    /// [`Step::volume`]. A missing volume is created in the store before
    /// the VM boots. Build the mount with [`VolumeMount::new`] and the
    /// optional [`VolumeMount::size`] call.
    pub fn volume(mut self, mount: VolumeMount) -> Self {
        self.volumes.push(mount);
        self
    }

    /// Set the VM resource limits.
    ///
    /// The VM reads these values at boot. The last call wins.
    pub fn resources(mut self, resources: Resources) -> Self {
        self.resources = resources;
        self
    }

    /// Set guest network access in the job VM.
    ///
    /// The VM reads this value at boot. The last call wins.
    /// [`crate::Cakwe::run`] combines this value with the manager value.
    /// The job VM has network access only if both values are
    /// [`Network::Enabled`].
    pub fn network(mut self, network: Network) -> Self {
        self.network = network;
        self
    }
}

/// One process to run inside the guest.
///
/// Build a step with [`Step::new`] and the chained setters. The executable does
/// not need to be a shell; any absolute path in the image works.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct Step {
    /// The executable path inside the guest.
    ///
    /// The value is also used as `argv[0]`.
    pub program: String,
    /// The arguments after `argv[0]`.
    pub args: Vec<String>,
    /// The step name for messages and reports.
    ///
    /// The name is not passed to the guest. An empty name means the step
    /// has no name, and [`Step::label`] returns the program instead.
    pub name: String,
    /// The environment variables for the process, as name/value pairs.
    ///
    /// The guest process receives exactly these variables, the job variables
    /// from [`Job::env`] that this list does not replace or unset, the OCI
    /// image variables that no higher layer replaces or unsets, and a
    /// default `PATH` when no layer sets or unsets `PATH`. If a name repeats,
    /// the last value wins and the process receives the name once. The value
    /// applies only to this step. The next step receives the job (or image)
    /// value again. Step variables never leak to the next step.
    pub env: Vec<(String, String)>,
    /// The environment variables to remove from the process environment.
    ///
    /// Each name removes the job value for this step. For `PATH`, the name
    /// also removes the default `PATH`. The guest process does not receive
    /// the name at all. Use this field to clear a variable that the job sets.
    pub env_unset: Vec<String>,
    /// The working directory inside the guest.
    ///
    /// The guest init working directory, usually `/`, is used when unset.
    pub cwd: Option<String>,
    /// How long the step may run before it is killed.
    ///
    /// The process receives `SIGKILL` when the deadline expires. `None` waits
    /// without a deadline.
    pub timeout: Option<std::time::Duration>,
    /// The volumes to mount for this step.
    ///
    /// The manager attaches every volume named by any step before it boots the
    /// VM. Mounting happens inside the guest with the injected agent, so the
    /// image needs no tools, and a distroless image works.
    pub volumes: Vec<VolumeMount>,
    /// The guest network state for this step only.
    ///
    /// The value overrides the job network state for this step. The
    /// next step receives the job value again. `None` keeps the job
    /// value for this step.
    pub network: Option<Network>,
}

impl std::fmt::Debug for Step {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Step")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("name", &self.name)
            .field(
                "env_keys",
                &self
                    .env
                    .iter()
                    .map(|(name, _value)| name)
                    .collect::<Vec<_>>(),
            )
            .field("env_unset", &self.env_unset)
            .field("cwd", &self.cwd)
            .field("timeout", &self.timeout)
            .field("volumes", &self.volumes)
            .field("network", &self.network)
            .finish()
    }
}

impl Step {
    /// Create a step that runs `program`.
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            ..Self::default()
        }
    }

    /// Append one argument after `argv[0]`.
    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    /// Set the step name for messages and reports.
    ///
    /// The name is not passed to the guest. The last call wins.
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Return the label for messages and reports.
    ///
    /// The label is the name when it is set, or the program.
    #[must_use]
    pub fn label(&self) -> &str {
        if self.name.is_empty() {
            &self.program
        } else {
            &self.name
        }
    }

    /// Set one environment variable.
    ///
    /// The value replaces a job value with the same name. If a name repeats,
    /// the last value wins. The last call for a name wins over
    /// [`Step::env_unset`].
    pub fn env(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        let name = name.into();
        self.env_unset.retain(|removed| removed != &name);
        self.env.push((name, value.into()));
        self
    }

    /// Remove one environment variable from the process environment.
    ///
    /// The name removes the job value for this step. For `PATH`, the name
    /// also removes the default `PATH`. The last call for a name wins over
    /// [`Step::env`].
    pub fn env_unset(mut self, name: impl Into<String>) -> Self {
        let name = name.into();
        self.env.retain(|(set_name, _)| set_name != &name);
        if !self.env_unset.contains(&name) {
            self.env_unset.push(name);
        }
        self
    }

    /// Set the working directory.
    pub fn cwd(mut self, dir: impl Into<String>) -> Self {
        self.cwd = Some(dir.into());
        self
    }

    /// Set the time limit for the step.
    pub fn timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Create a step that runs `script` with `/bin/sh -c`.
    ///
    /// The image must contain `/bin/sh`. Use [`Step::new`] for images that do
    /// not.
    pub fn sh(script: impl Into<String>) -> Self {
        Self::new("/bin/sh").arg("-c").arg(script)
    }

    /// Mount `mount` for this step.
    ///
    /// The path must be absolute and contain only letters, digits, `/`, `.`,
    /// `-`, `_`, and `:`. The manager mounts the volume before the step and
    /// unmounts it afterwards, including when the step fails or times out.
    /// A missing volume is created in the store before the VM boots. Build
    /// the mount with [`VolumeMount::new`] and the optional
    /// [`VolumeMount::size`] call.
    pub fn volume(mut self, mount: VolumeMount) -> Self {
        self.volumes.push(mount);
        self
    }

    /// Set the guest network state for this step only.
    ///
    /// Without a call, the step keeps the job network state. The
    /// value overrides the job network state for this step. The
    /// next step receives the job value again. The last call wins.
    pub fn network(mut self, network: Network) -> Self {
        self.network = Some(network);
        self
    }
}

/// One volume mounted into a job or a step.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VolumeMount {
    /// The volume to mount.
    pub volume: VolumeName,
    /// The absolute path inside the guest.
    pub path: String,
    /// The virtual disk size in bytes, or `None` to keep the stored size.
    ///
    /// A missing volume is created with this size. The default size
    /// applies when no layer sets a size. An existing volume with a
    /// different size is an error.
    pub size: Option<u64>,
    /// Wipe the volume contents at mount time.
    ///
    /// A plain mount starts from an empty directory. The default is false.
    pub fresh: bool,
    /// Mount the volume as an overlay instead of a plain directory.
    ///
    /// Guest writes persist in the volume. The default is false.
    /// A fresh overlay mount wipes the volume before the overlay mount.
    pub overlay: bool,
}

impl VolumeMount {
    /// Mount `volume` at `path` with no size request.
    pub fn new(volume: VolumeName, path: impl Into<String>) -> Self {
        Self {
            volume,
            path: path.into(),
            size: None,
            fresh: false,
            overlay: false,
        }
    }

    /// Request a virtual disk size in bytes.
    ///
    /// The size must be a multiple of 128 MiB. A new volume is created with
    /// this size. An existing volume with a different size is an error. The
    /// last call wins.
    pub fn size(mut self, size: u64) -> Self {
        self.size = Some(size);
        self
    }

    /// Request a wipe of the volume contents at mount time.
    ///
    /// A plain mount starts from an empty directory.
    /// Without a call, the mount keeps the contents. The last call wins.
    pub fn fresh(mut self, fresh: bool) -> Self {
        self.fresh = fresh;
        self
    }

    /// Request an overlay mount for the volume.
    ///
    /// Guest writes persist in the volume.
    /// Without a call, the mount uses the volume directory itself. The last call wins.
    pub fn overlay(mut self, overlay: bool) -> Self {
        self.overlay = overlay;
        self
    }
}

/// One directory snapshot mounted into the VM.
///
/// The snapshot is a spool tar file with the content of one host
/// directory at the spool moment. The manager builds a qcow2 disk from
/// the spool at boot. The manager mounts the disk once for the whole
/// session at `path`.
///
/// The snapshot is not a live mount. Host changes after the spool step
/// are not visible in the guest. The mount is always writable in the
/// guest. The writable disk is a private per-job copy. Guest writes
/// are discarded at the end of the job. Guest writes never return to
/// the host directory. Host immutability comes from the spool
/// snapshot, not from a mount flag.
///
/// # Spool ownership
///
/// The caller owns the file at `spool`. The caller must keep the spool
/// file until the manager returns from the run or boot call. The
/// manager reads the spool and builds the slot disk during that call.
/// The manager does not keep the spool after the call returns.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SnapshotMount {
    /// The spool tar file for the snapshot.
    ///
    /// Spool a host directory to this file before the run. Keep the
    /// file until the run or boot call returns.
    pub spool: PathBuf,
    /// The absolute path inside the guest.
    pub path: String,
}

impl SnapshotMount {
    /// Mount the snapshot at `spool` at `path` for the whole VM.
    ///
    /// The mount is always writable in the guest. The `spool` file
    /// must hold one plain tar file with the snapshot content. The
    /// caller must keep the file until the run or boot call returns.
    /// The path must be absolute and contain only letters, digits,
    /// `/`, `.`, `-`, `_`, and `:`.
    pub fn new(spool: impl Into<PathBuf>, path: impl Into<String>) -> Self {
        Self {
            spool: spool.into(),
            path: path.into(),
        }
    }
}

/// The result of one step.
///
/// The type is `#[non_exhaustive]`: read fields directly, but do not build it
/// with a struct literal. Fields are added when the cakwe gains new reported
/// data, such as an output cap or a cache hit.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct StepResult {
    /// The executable that ran.
    pub program: String,
    /// The shell-style exit code: the status, or `128 + signal`.
    pub code: i32,
    /// Return `true` when the step deadline expired.
    pub timed_out: bool,
    /// The captured standard output.
    pub stdout: Vec<u8>,
    /// The captured standard error.
    pub stderr: Vec<u8>,
    /// The cakwe dropped standard output past the capture cap.
    pub stdout_truncated: bool,
    /// The cakwe dropped standard error past the capture cap.
    pub stderr_truncated: bool,
}

impl StepResult {
    /// Return `true` when the step exited with code zero before its deadline.
    #[must_use]
    pub fn success(&self) -> bool {
        self.code == 0 && !self.timed_out
    }
}

/// One finished step with its measured report.
///
/// The result carries the exit code and the captured output.
/// The report carries the measured values for the step.
/// The report is `None` when the session stores no report for the step.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct FinishedStep {
    /// The result of the step.
    pub result: StepResult,
    /// The measured report for the step.
    ///
    /// The value is `None` when no report exists for the step.
    pub report: Option<StepReport>,
}

impl FinishedStep {
    /// Create a finished step from the result and the report.
    pub fn new(result: StepResult, report: Option<StepReport>) -> Self {
        Self { result, report }
    }
}

/// One started step.
///
/// The index is the one-based step position in the job.
/// The name is the step label.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct StartedStep {
    /// The one-based step position.
    pub index: u32,
    /// The step label.
    pub name: String,
}

impl StartedStep {
    /// Create a started step from the index and the name.
    pub fn new(index: u32, name: impl Into<String>) -> Self {
        Self {
            index,
            name: name.into(),
        }
    }
}

/// One guest stream that a step writes to.
///
/// The enum is `#[non_exhaustive]`. The crate can add a stream later.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum OutputStream {
    /// The guest standard output stream.
    Stdout,
    /// The guest standard error stream.
    Stderr,
}

/// One chunk of guest output during a step.
///
/// The index gives the one-based step position in the job.
/// Chunks from one stream arrive in the order the guest wrote the bytes.
/// The chunks hold the captured bytes. The capture cap drops bytes past
/// the cap from the chunks and from the [`StepResult`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct StepOutputChunk {
    /// The one-based step position.
    pub index: u32,
    /// The guest stream that wrote the chunk.
    pub stream: OutputStream,
    /// The chunk bytes.
    pub data: Vec<u8>,
}

impl StepOutputChunk {
    /// Create a chunk from the index, the stream, and the bytes.
    pub fn new(index: u32, stream: OutputStream, data: Vec<u8>) -> Self {
        Self {
            index,
            stream,
            data,
        }
    }
}

/// The result of a job.
///
/// A step failure is part of the outcome, not an error. Orchestration errors
/// (image, disk, VM) are returned as [`crate::Error`]. The step list stops at
/// the first failing step.
///
/// A job with no steps succeeds when the guest boots and the probe passes.
///
/// The type is `#[non_exhaustive]`, so new summary fields, such as the resolved
/// image digest, do not break a caller that reads the existing ones.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Outcome {
    /// The image that ran, after the reference resolved.
    pub image_id: ImageId,
    /// The steps that ran, in order, with their measured reports.
    pub steps: Vec<FinishedStep>,
    /// The measured report of the whole job.
    pub job_report: Option<JobReport>,
}

impl Outcome {
    /// Return `true` when every step that ran exited with code zero.
    #[must_use]
    pub fn success(&self) -> bool {
        self.steps.iter().all(|step| step.result.success())
    }

    /// Return the first failing step result, if any.
    #[must_use]
    pub fn failed(&self) -> Option<&StepResult> {
        self.steps
            .iter()
            .find(|step| !step.result.success())
            .map(|step| &step.result)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FinishedStep, ImageId, Job, Network, Outcome, Resources, SnapshotMount, Step, StepResult,
        VolumeMount, VolumeName,
    };

    fn id() -> ImageId {
        ImageId::new("0".repeat(64))
    }

    fn result(code: i32) -> StepResult {
        StepResult {
            program: "step".to_owned(),
            code,
            timed_out: false,
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    fn finished(code: i32) -> FinishedStep {
        FinishedStep::new(result(code), None)
    }

    #[test]
    fn job_sets_and_unsets_environment_variables() {
        let mut job = Job::new("alpine:3.20");
        job = job.env("CARGO_TERM_COLOR", "always");
        job = job.env_unset("PATH");

        assert_eq!(
            job.env,
            [("CARGO_TERM_COLOR".to_owned(), "always".to_owned())]
        );
        assert_eq!(job.env_unset, ["PATH"]);

        job = job.env("PATH", "/bin");

        assert_eq!(job.env_unset, Vec::<String>::new());
        assert_eq!(job.env[1], ("PATH".to_owned(), "/bin".to_owned()));
    }

    #[test]
    fn a_step_unset_removes_the_step_value() {
        let mut step = Step::sh("true");
        step = step.env("FOO", "bar");
        step = step.env_unset("FOO");

        assert_eq!(step.env, Vec::<(String, String)>::new());
        assert_eq!(step.env_unset, ["FOO"]);

        step = step.env("FOO", "baz");

        assert_eq!(step.env_unset, Vec::<String>::new());
        assert_eq!(step.env, [("FOO".to_owned(), "baz".to_owned())]);
    }

    #[test]
    fn step_mounts_a_volume() -> crate::error::Result<()> {
        let name: VolumeName = "build-cache".parse()?;
        let mut step = Step::sh("echo");
        step = step.volume(VolumeMount::new(name.clone(), "/cache"));

        assert_eq!(step.volumes.len(), 1);
        assert_eq!(step.volumes[0].volume, name);
        assert_eq!(step.volumes[0].path, "/cache");
        Ok(())
    }

    #[test]
    fn a_new_volume_mount_keeps_volume_contents() -> crate::error::Result<()> {
        let name: VolumeName = "build-cache".parse()?;
        let mount = VolumeMount::new(name, "/cache");

        assert!(!mount.fresh, "a new mount must not wipe by default");
        assert!(!mount.overlay, "a new mount must not overlay by default");
        Ok(())
    }

    #[test]
    fn the_last_fresh_or_overlay_call_wins() -> crate::error::Result<()> {
        let name: VolumeName = "build-cache".parse()?;
        let mount = VolumeMount::new(name, "/cache")
            .fresh(true)
            .overlay(true)
            .fresh(false)
            .overlay(false);

        assert!(!mount.fresh, "the last fresh call must win");
        assert!(!mount.overlay, "the last overlay call must win");
        Ok(())
    }

    #[test]
    fn a_step_label_is_the_name_or_the_program() {
        let mut step = Step::new("program");
        assert_eq!(step.label(), "program");

        step = step.name("build");
        assert_eq!(step.name, "build");
        assert_eq!(step.label(), "build");
    }

    #[test]
    fn job_mounts_a_volume_for_every_step() -> crate::error::Result<()> {
        let name: VolumeName = "job-cache".parse()?;
        let mut sized = VolumeMount::new(name.clone(), "/sized");
        sized = sized.size(2 * cakwe_disk::MIN_IMAGE_SIZE);
        let mut job = Job::new("alpine:3.20");
        job = job.volume(VolumeMount::new(name.clone(), "/cache"));
        job = job.volume(sized);

        assert_eq!(job.volumes.len(), 2);
        assert_eq!(job.volumes[0].volume, name);
        assert_eq!(job.volumes[0].path, "/cache");
        assert_eq!(job.volumes[0].size, None);
        assert_eq!(job.volumes[1].size, Some(2 * cakwe_disk::MIN_IMAGE_SIZE));
        Ok(())
    }

    #[test]
    fn snapshot_mounts_carry_the_spool_and_the_guest_path() {
        let spool = std::path::PathBuf::from("/tmp/snapshot.tar");
        let mount = SnapshotMount::new(spool.clone(), "/data");

        assert_eq!(mount.spool, spool);
        assert_eq!(mount.path, "/data");
    }

    #[test]
    fn job_resources_default_and_set() {
        let mut job = Job::new("alpine:3.20");
        assert_eq!(job.resources, Resources::default());

        job = job.resources(Resources::new(4, 4096));
        assert_eq!(job.resources, Resources::new(4, 4096));
    }

    #[test]
    fn success_requires_every_step() {
        assert!(
            Outcome {
                image_id: id(),
                steps: vec![finished(0), finished(0)],
                job_report: None,
            }
            .success()
        );
        assert!(
            !Outcome {
                image_id: id(),
                steps: vec![finished(0), finished(3)],
                job_report: None,
            }
            .success()
        );
        assert!(
            Outcome {
                image_id: id(),
                steps: Vec::new(),
                job_report: None,
            }
            .success()
        );
    }

    #[test]
    fn failed_returns_the_first_failure() {
        let outcome = Outcome {
            image_id: id(),
            steps: vec![finished(0), finished(2), finished(3)],
            job_report: None,
        };

        assert_eq!(outcome.failed().map(|step| step.code), Some(2));
    }

    #[test]
    fn a_timed_out_step_is_not_success() {
        let mut step = result(0);
        step.timed_out = true;
        assert!(!step.success());
        assert!(
            !Outcome {
                image_id: id(),
                steps: vec![FinishedStep::new(step, None)],
                job_report: None,
            }
            .success()
        );
    }

    #[test]
    fn job_enables_network_by_default() {
        assert_eq!(Job::new("alpine:3.20").network, Network::Enabled);
        assert_eq!(Job::default().network, Network::Enabled);
        assert!(Job::new("alpine:3.20").network.is_enabled());
    }

    #[test]
    fn step_network_is_unset_by_default() {
        assert_eq!(Step::new("true").network, None);
    }

    #[test]
    fn step_network_last_call_wins() {
        assert_eq!(
            Step::new("true").network(Network::Disabled).network,
            Some(Network::Disabled)
        );
        assert_eq!(
            Step::new("true")
                .network(Network::Disabled)
                .network(Network::Enabled)
                .network,
            Some(Network::Enabled)
        );
    }

    #[test]
    fn job_network_setters_last_call_wins() {
        assert_eq!(
            Job::new("alpine:3.20").network(Network::Disabled).network,
            Network::Disabled
        );
        assert_eq!(
            Job::new("alpine:3.20")
                .network(Network::Disabled)
                .network(Network::Enabled)
                .network,
            Network::Enabled
        );
    }
}

#[cfg(test)]
mod debug_tests {
    use super::{Job, Step};

    #[test]
    fn job_debug_output_redacts_environment_values() {
        let mut job = Job::new("alpine");
        job = job.env("TOKEN", "super-secret-value");
        let text = format!("{job:?}");
        assert!(
            !text.contains("super-secret-value"),
            "the debug output must not contain the secret: {text}"
        );
        assert!(
            text.contains("TOKEN"),
            "the debug output keeps the key: {text}"
        );
    }

    #[test]
    fn step_debug_output_redacts_environment_values() {
        let mut step = Step::new("/bin/echo");
        step = step.env("TOKEN", "super-secret-value");
        let text = format!("{step:?}");
        assert!(
            !text.contains("super-secret-value"),
            "the debug output must not contain the secret: {text}"
        );
        assert!(
            text.contains("TOKEN"),
            "the debug output keeps the key: {text}"
        );
    }
}
