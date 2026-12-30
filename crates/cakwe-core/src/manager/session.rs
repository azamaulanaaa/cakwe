//! One booted VM that the caller controls.
//!
//! [`VmSession`] owns the VM and its per-VM directory. The methods are
//! blocking, because the guest control protocol is synchronous. Call them on a
//! blocking thread, or give one session to one worker thread and send it
//! commands over a channel.

use std::io::BufRead;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use cakwe_progress::Progress;
use cakwe_vm::{
    CaptureOptions, ExecCapture, ExecRequest, OutputStream as VmOutputStream, Vm, VmState,
    exec_capture_with,
};

use super::Workload;
use super::agent;
use super::emulator::BinfmtRegistration;
use super::snapshot::{self, AttachedSnapshot};
use super::volume::{self, AttachedVolume};
use super::volume_sync::VolumeRegistry;
use crate::admission::CancelToken;
use crate::error::{Error, GuestError, HostError, InputError, Result};
use crate::job::{OutputStream, Step, StepResult, VolumeMount};
use crate::monitoring::{
    BootPhase, BootTimer, GuestSnapshot, HostDiskStart, JobReport, MonitorAccumulator,
    SampleLineKey, StepReport, TakenSnapshot, VmAllocation, VmMonitorSample, sample_line_key,
};
use crate::resource::{ImageId, VmId, VmStatus};

/// The `PATH` given to a step that does not set one.
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// The chunk count in the output forward channel.
///
/// The bound keeps a fast guest from growing memory without limit.
/// A full channel blocks a reader thread until the session thread
/// receives the next chunk. The session thread receives chunks
/// while the step runs.
const FORWARD_CHANNEL_CHUNKS: usize = 64;

/// The interval between two intra-step sampler polls.
const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);

/// The deadline for one intra-step sampler poll.
const SAMPLE_TIMEOUT: Duration = Duration::from_secs(5);

/// The time that sampler shutdown waits for the killed stats process.
const SAMPLER_STOP_TIMEOUT: Duration = Duration::from_secs(1);

/// The maximum bytes kept from one sampler output line.
///
/// A longer line is discarded until its newline or end of stream.
const MAX_WATCH_LINE_BYTES: usize = 64 * 1024;

/// The sink that receives measured samples for display by the caller.
pub(crate) type SampleSink = Arc<dyn Fn(&VmMonitorSample) + Send + Sync>;

/// The sink that receives guest output chunks for display by the caller.
///
/// The sink runs on the session execution thread.
/// The sink must not block for long. The sink must not panic.
pub(crate) type OutputSink = Arc<dyn Fn(OutputStream, Vec<u8>) + Send + Sync>;

/// The environment variables below one step, in layer order.
///
/// The image layer comes from the OCI image config. The job layer comes
/// from [`crate::Job::env`] and [`crate::Job::env_unset`]. A value in a
/// higher layer replaces the value below it. An unset name in a higher
/// layer removes the value below it. The step layer then applies on top.
#[derive(Clone, Debug, Default)]
pub(crate) struct SessionEnv {
    /// The image environment variables, as name/value pairs.
    pub(crate) image_env: Vec<(String, String)>,
    /// The job environment variables, as name/value pairs.
    pub(crate) env: Vec<(String, String)>,
    /// The job environment variables to remove.
    pub(crate) env_unset: Vec<String>,
}

/// A running VM and the directory that holds its disks.
///
/// The session is created by [`crate::Cakwe::boot`]. Dropping it stops
/// the VM when it is still running and removes the per-VM directory.
///
/// Drop can block for a long time. Drop unmounts each mounted snapshot.
/// One unmount waits up to the agent timeout of 30 seconds. Drop then stops
/// the VM. The stop waits up to the shutdown timeout before it kills the
/// worker. Call [`VmSession::stop`] first to observe errors from these steps.
/// Drop ignores errors from the unmount and stop steps.
///
/// A step that declares volumes mounts them for its duration, including when it
/// fails or times out. A job-level volume stays mounted for the whole job.
/// Mounting runs the injected agent at `/.cakwe/agent` in
/// the guest, so an image needs no shell and no mount tools. A distroless image
/// works because every base image contains the agent.
///
/// Snapshots are mounted when the session starts, and they stay mounted until
/// `stop` or `delete`. Job-level volumes mount with the snapshots and stay
/// mounted until `stop` or `delete`. A snapshot mount is always writable in the
/// guest. The writable disk is a private per-session copy. The
/// manager never saves a snapshot disk, so a session cannot change the
/// host directory.
///
/// A manual session does not sync volume changes to the store.
/// `stop` and `delete` restore the pre-attach registry state. The
/// local copy stays on disk after a manual session. The next attach
/// uses a present valid local copy. The
/// recipe [`crate::Cakwe::run`] starts a background sync of each
/// volume after the VM stops, whatever the outcome.
pub struct VmSession {
    id: VmId,
    image: ImageId,
    vm: Option<Vm>,
    volumes: Vec<AttachedVolume>,
    /// The volumes that stay mounted for the whole session.
    job_volumes: Vec<VolumeMount>,
    job_volumes_mounted: bool,
    snapshots: Vec<AttachedSnapshot>,
    snapshots_mounted: bool,
    env: SessionEnv,
    monitor: MonitorAccumulator,
    sample_sink: Option<SampleSink>,
    output_sink: Option<OutputSink>,
    last_emitted_key: Option<SampleLineKey>,
    _directory: tempfile::TempDir,
    _admission: crate::admission::AdmissionPermit,
    /// The cancel token for the steps of this session, when set.
    cancel: Option<CancelToken>,
    /// The default network state the steps restore after each step.
    network_default: bool,
}

/// The disks attached to one session.
pub(crate) struct SessionDisks {
    /// Every attached volume, for the job and for the steps.
    pub(crate) volumes: Vec<AttachedVolume>,
    /// The volumes to mount for the whole session.
    pub(crate) job_volumes: Vec<VolumeMount>,
    /// The attached snapshots.
    pub(crate) snapshots: Vec<AttachedSnapshot>,
    /// The guest devices of the lower root disks, in build order.
    ///
    /// The first device is the rootfs disk. The last device is the
    /// newest warm layer.
    pub(crate) lower_devices: Vec<String>,
    /// The admission permit for the session.
    pub(crate) admission: crate::admission::AdmissionPermit,
    /// The cancel token for the session steps, when the caller set one.
    pub(crate) cancel: Option<CancelToken>,
    /// The default network state the steps restore after each step.
    pub(crate) network_default: bool,
}

impl std::fmt::Debug for VmSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VmSession")
            .field("id", &self.id)
            .field("image", &self.image)
            .field("has_vm", &self.vm.is_some())
            .field("volumes", &self.volumes.len())
            .field("job_volumes", &self.job_volumes.len())
            .field("snapshots", &self.snapshots.len())
            .field("sample_sink_present", &self.sample_sink.is_some())
            .field("output_sink_present", &self.output_sink.is_some())
            .field("cancel_present", &self.cancel.is_some())
            .finish_non_exhaustive()
    }
}

impl VmSession {
    /// Create a session around a running VM and mount its snapshots.
    ///
    /// The session resets the guest cgroup peaks before the snapshot mounts.
    /// The reset makes the cgroup peaks cover the job only.
    /// A failed reset does not fail the session.
    /// The session captures host disk sizes at start for the job report.
    /// The function records the root, monitor, mounts, and network boot
    /// phases in `timer`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the session start passes the session inputs and the boot timer"
    )]
    pub(crate) fn new(
        id: VmId,
        image: ImageId,
        vm: Vm,
        directory: tempfile::TempDir,
        disks: SessionDisks,
        env: SessionEnv,
        workload: Workload,
        timer: &mut BootTimer,
    ) -> Result<Self> {
        let SessionDisks {
            volumes,
            job_volumes,
            snapshots,
            lower_devices,
            admission,
            cancel,
            network_default,
        } = disks;
        timer.enter(BootPhase::Root, Instant::now());
        // Check the image and session layers here. A job with no steps
        // then still reports an invalid name or value instead of a silent
        // success.
        let mut variables = Vec::new();
        apply_layer(&mut variables, &env.image_env, &[])?;
        apply_layer(&mut variables, &env.env, &env.env_unset)?;

        let allocation = VmAllocation {
            vcpus: Some(u64::from(vm.vcpus())),
            memory_bytes: Some(vm.memory_bytes()),
        };
        let mut host_starts = vec![HostDiskStart::capture(
            "root",
            "root",
            &directory.path().join("upper.qcow2"),
        )];
        for volume in &volumes {
            host_starts.push(HostDiskStart::capture(
                "volume",
                volume.name.as_str(),
                &volume.path,
            ));
        }
        for entry in &snapshots {
            host_starts.push(HostDiskStart::capture(
                "snapshot",
                entry.mount.path.as_str(),
                &entry.path,
            ));
        }
        let mut session = Self {
            id,
            image,
            vm: Some(vm),
            volumes,
            job_volumes,
            job_volumes_mounted: false,
            snapshots,
            snapshots_mounted: false,
            env,
            monitor: MonitorAccumulator::new(Instant::now(), allocation),
            sample_sink: None,
            output_sink: None,
            last_emitted_key: None,
            _directory: directory,
            _admission: admission,
            cancel,
            network_default,
        };
        session.monitor.set_host_disks(host_starts);
        // Compose the root first. The guest boots the blank upper disk.
        // The lower disks are not visible until the agent pivots to the
        // merged root. Every later agent command runs in the merge.
        if let Some(vm) = session.vm.as_ref() {
            compose_root(vm, &lower_devices, session.cancel.as_ref())?;
        }
        if let (Workload::Emulated(registration), Some(vm)) = (&workload, session.vm.as_ref()) {
            register_binfmt(vm, registration, session.cancel.as_ref())?;
        }
        super::check_cancelled(session.cancel.as_ref())?;
        timer.complete(Instant::now());

        timer.enter(BootPhase::Monitor, Instant::now());
        if let Some(vm) = session.vm.as_ref()
            && let Err(Error::Cancelled) =
                agent_step(vm, &reset_peaks_step(), "monitor", session.cancel.as_ref())
        {
            return Err(Error::Cancelled);
        }
        super::check_cancelled(session.cancel.as_ref())?;
        timer.complete(Instant::now());

        timer.enter(BootPhase::Mounts, Instant::now());
        session.mount_snapshots()?;
        session.mount_job_volumes()?;
        super::check_cancelled(session.cancel.as_ref())?;
        timer.complete(Instant::now());

        timer.enter(BootPhase::Network, Instant::now());
        // A default-off session freezes the proxy before the first
        // step. The freeze does nothing when no proxy runs.
        if !session.network_default
            && let Some(vm) = session.vm.as_ref()
        {
            vm.freeze_network_proxy()?;
        }
        super::check_cancelled(session.cancel.as_ref())?;
        timer.complete(Instant::now());
        Ok(session)
    }

    /// Mount every job-level volume for the session.
    fn mount_job_volumes(&mut self) -> Result<()> {
        self.job_volumes_mounted = false;

        let Some(vm) = self.vm.as_ref() else {
            return Err(Error::SessionStopped);
        };

        let mut mounted: Vec<&VolumeMount> = Vec::with_capacity(self.job_volumes.len());
        for mount in &self.job_volumes {
            let attached = self
                .volumes
                .iter()
                .find(|attached| attached.name == mount.volume)
                .ok_or_else(|| {
                    Error::Input(InputError::VolumeNotAttached {
                        volume: mount.volume.clone(),
                        vm: self.id,
                    })
                })?;
            let result = match agent_step(
                vm,
                &volume::mount_step(attached, mount),
                mount.volume.as_str(),
                self.cancel.as_ref(),
            ) {
                Ok(result) => result,
                Err(error) => {
                    let _ = unmount_all(vm, &mounted, self.cancel.as_ref());
                    return Err(error);
                }
            };
            if result.code != 0 {
                let _ = unmount_all(vm, &mounted, self.cancel.as_ref());
                return Err(mount_error(mount, &result));
            }
            mounted.push(mount);
        }

        self.job_volumes_mounted = true;
        Ok(())
    }

    /// Unmount every job-level volume in reverse order.
    fn unmount_job_volumes(&mut self) -> Result<()> {
        if !self.job_volumes_mounted {
            return Ok(());
        }
        self.job_volumes_mounted = false;

        let Some(vm) = self.vm.as_ref() else {
            return Ok(());
        };

        let mounted: Vec<&VolumeMount> = self.job_volumes.iter().collect();
        // Teardown ignores the cancel token. A cancelled token must not
        // fail the unmount and skip the save.
        unmount_all(vm, &mounted, None)
    }

    /// Mount every attached snapshot for the session.
    fn mount_snapshots(&mut self) -> Result<()> {
        self.snapshots_mounted = false;

        let Some(vm) = self.vm.as_ref() else {
            return Err(Error::SessionStopped);
        };

        let mut mounted: Vec<&AttachedSnapshot> = Vec::with_capacity(self.snapshots.len());
        for entry in &self.snapshots {
            let result = match agent_step(
                vm,
                &snapshot::mount_step(entry),
                entry.mount.path.as_str(),
                self.cancel.as_ref(),
            ) {
                Ok(result) => result,
                Err(error) => {
                    // Keep the mount error. Cleanup is best effort here.
                    let _ = unmount_snapshots_all(vm, &mounted, self.cancel.as_ref());
                    return Err(error);
                }
            };

            if result.code != 0 {
                let _ = unmount_snapshots_all(vm, &mounted, self.cancel.as_ref());
                return Err(snapshot_mount_error(entry, &result));
            }
            mounted.push(entry);
        }

        self.snapshots_mounted = true;
        Ok(())
    }

    /// Unmount every snapshot in reverse order, returning the first failure.
    fn unmount_snapshots(&mut self) -> Result<()> {
        if !self.snapshots_mounted {
            return Ok(());
        }
        self.snapshots_mounted = false;

        let Some(vm) = self.vm.as_ref() else {
            return Ok(());
        };

        let mut failure = None;
        for entry in self.snapshots.iter().rev() {
            // Teardown ignores the cancel token, as in unmount_job_volumes.
            // A cancel must not fail stop and skip the save.
            match agent_step(
                vm,
                &snapshot::unmount_step(entry),
                entry.mount.path.as_str(),
                None,
            ) {
                Ok(result) if result.code == 0 => {}
                Ok(result) => {
                    if failure.is_none() {
                        failure = Some(snapshot_unmount_error(entry, &result));
                    }
                }
                Err(error) => {
                    if failure.is_none() {
                        failure = Some(error);
                    }
                }
            }
        }

        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Return the session id.
    #[must_use]
    pub fn id(&self) -> VmId {
        self.id
    }

    /// Return the image that the VM booted.
    #[must_use]
    pub fn image_id(&self) -> &ImageId {
        &self.image
    }

    /// Return `true` when a holder cancelled the token.
    #[must_use]
    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|token| token.is_cancelled())
    }

    /// Return the current state.
    #[must_use]
    pub fn status(&self) -> VmStatus {
        match &self.vm {
            Some(vm) => VmStatus::from(vm.state()),
            None => VmStatus::Stopped,
        }
    }

    /// Take one realtime monitor sample from the guest.
    ///
    /// The sample paths are `/` and the snapshot mount paths.
    /// The sample paths also include the current step volume paths.
    /// The function prints nothing.
    /// The function updates the peaks and the sample history.
    /// # Errors
    ///
    /// Returns [`crate::Error::SessionStopped`] when the session has stopped.
    /// Returns [`crate::Error`] when the guest does not start the agent.
    /// Returns [`crate::Error`] when the agent output is not one JSON object.
    /// Returns [`crate::Error`] when the agent exits with an error code.
    /// Returns [`crate::Error`] when the VM stage fails.
    /// Returns [`crate::Error`] when an output reader thread stops early.
    pub fn sample(&mut self) -> Result<VmMonitorSample> {
        let vm = self.vm.as_ref().ok_or(Error::SessionStopped)?;
        let mut paths = vec!["/".to_owned()];
        for entry in &self.snapshots {
            if !paths.contains(&entry.mount.path) {
                paths.push(entry.mount.path.clone());
            }
        }
        for mount in &self.job_volumes {
            if !paths.contains(&mount.path) {
                paths.push(mount.path.clone());
            }
        }
        for path in self.monitor.current_step_paths() {
            if !paths.contains(path) {
                paths.push(path.clone());
            }
        }
        let snapshot = fetch_snapshot(vm, &paths, self.cancel.as_ref())?;
        let sample = self.monitor.record(snapshot, Instant::now());
        emit_sample(&self.sample_sink, &mut self.last_emitted_key, &sample);
        Ok(sample)
    }

    /// Set the sink that receives each measured sample.
    pub(crate) fn set_sample_sink(&mut self, sink: Option<SampleSink>) {
        self.sample_sink = sink;
    }

    /// Set the sink that receives each guest output chunk.
    ///
    /// Only a step that the caller runs streams chunks through the sink.
    /// Internal agent steps never reach the sink.
    pub(crate) fn set_output_sink(&mut self, sink: Option<OutputSink>) {
        self.output_sink = sink;
    }

    /// Return the completed step reports, in order.
    #[must_use]
    pub fn step_reports(&self) -> &[StepReport] {
        self.monitor.step_reports()
    }

    /// Return the realtime samples that the session took, in order.
    #[must_use]
    pub fn samples(&self) -> &[VmMonitorSample] {
        self.monitor.samples()
    }

    /// Return the measured report for the whole job.
    ///
    /// The time taken runs from session creation to this call.
    /// The totals use the first-to-last counter delta.
    #[must_use]
    pub fn job_report(&self) -> JobReport {
        self.monitor.job_report(Instant::now())
    }

    /// Run one step and capture its output.
    ///
    /// The call blocks until the process exits or its timeout expires. A
    /// timeout kills the step process and returns [`StepResult::timed_out`].
    ///
    /// Every volume that the step declares is mounted first and unmounted
    /// afterwards, in reverse order, even when the step fails or times out.
    ///
    /// The process environment contains the image variables, the session
    /// variables above the image layer, and the step variables above the
    /// session layer. A value in a higher layer replaces the value below
    /// it. A name in an unset list removes the value below it. The cakwe
    /// sets a default `PATH` when no layer sets or unsets `PATH`. Step
    /// values apply only to this step. The next step receives the session
    /// (and image) value again, and no step changes the session layer.
    ///
    /// A step network value overrides the job default for this step
    /// only. The session freezes or resumes the guest network proxy on
    /// the host. The next step receives the job value again. The
    /// session restores the job value after the step on every path.
    ///
    /// Monitoring takes one snapshot before the mounts.
    /// Monitoring takes one snapshot after the step run and before the unmounts.
    /// A sampler polls guest stats during the step run on a second control handle.
    /// The sampler stops and joins before the call returns.
    /// A failed snapshot never changes the step result.
    /// The report uses the step samples after a failed snapshot.
    /// The report keeps zero values without step samples.
    /// # Errors
    ///
    /// Returns [`crate::Error::SessionStopped`] when the session has stopped.
    /// Returns [`crate::Error`] when a
    /// variable name is not valid.
    /// Returns [`crate::Error`] when a
    /// variable value contains a NUL byte.
    /// Returns [`crate::Error`] when a mount path is not valid.
    /// Returns [`crate::Error`] when a volume is not attached.
    /// Returns [`crate::Error`] when the guest does not start the agent.
    /// Returns [`crate::Error`] when the guest cannot mount a volume.
    /// Returns [`crate::Error`] when the guest cannot unmount a volume.
    /// Returns [`crate::Error::Cancelled`] when a holder cancelled the token.
    /// Returns [`crate::Error`] when the guest network proxy cannot be
    /// frozen or resumed for the step.
    /// Returns [`crate::Error`] when a file operation fails.
    /// Returns [`crate::Error`] when the VM stage fails.
    /// Returns [`crate::Error`] when an output reader thread stops early.
    pub fn exec(&mut self, step: &Step) -> Result<StepResult> {
        let step_started_at = Instant::now();
        let vm = self.vm.as_ref().ok_or(Error::SessionStopped)?;
        if self.is_cancelled() {
            return Err(Error::Cancelled);
        }

        // Build the command before the mounts. An invalid variable name or
        // value then fails the step without a mount or unmount cycle.
        let command = command(&self.env, step)?;

        // Resolve every mount first. The loop must not fail after it mounts
        // the first volume.
        let mut resolved: Vec<(&VolumeMount, &AttachedVolume)> =
            Vec::with_capacity(step.volumes.len());
        for mount in &step.volumes {
            volume::validate_path(&mount.path)?;
            let attached = self
                .volumes
                .iter()
                .find(|attached| attached.name == mount.volume)
                .ok_or_else(|| {
                    Error::Input(InputError::VolumeNotAttached {
                        volume: mount.volume.clone(),
                        vm: self.id,
                    })
                })?;
            resolved.push((mount, attached));
        }

        // The monitor paths are the root path, the snapshot paths, and the
        // step volume paths. A failed before snapshot keeps the step result.
        let mut paths = vec!["/".to_owned()];
        for entry in &self.snapshots {
            if !paths.contains(&entry.mount.path) {
                paths.push(entry.mount.path.clone());
            }
        }
        for mount in &self.job_volumes {
            if !paths.contains(&mount.path) {
                paths.push(mount.path.clone());
            }
        }
        for mount in &step.volumes {
            if !paths.contains(&mount.path) {
                paths.push(mount.path.clone());
            }
        }
        self.monitor
            .begin_step(step.label().to_owned(), step_started_at, paths.clone());
        let before = match fetch_snapshot(vm, &paths, self.cancel.as_ref()) {
            Ok(snapshot) => {
                let taken = TakenSnapshot {
                    snapshot,
                    received_at: Instant::now(),
                };
                // The step report needs the taken snapshot after recording.
                let sample = self.monitor.record_taken(taken.clone());
                emit_sample(&self.sample_sink, &mut self.last_emitted_key, &sample);
                Some(taken)
            }
            Err(_) => None,
        };

        let mut mounted: Vec<&VolumeMount> = Vec::with_capacity(step.volumes.len());
        for (mount, attached) in resolved {
            let result = match agent_step(
                vm,
                &volume::mount_step(attached, mount),
                mount.volume.as_str(),
                self.cancel.as_ref(),
            ) {
                Ok(result) => result,
                Err(error) => {
                    let _ = unmount_all(vm, &mounted, self.cancel.as_ref());
                    self.monitor.clear_current_step();
                    return Err(error);
                }
            };
            if result.code != 0 {
                let _ = unmount_all(vm, &mounted, self.cancel.as_ref());
                self.monitor.clear_current_step();
                return Err(mount_error(mount, &result));
            }
            mounted.push(mount);
        }

        // The step network value overrides the job default for this
        // step only. A failed toggle fails the step before it runs.
        // The restore after the step puts the job default back.
        let effective_network = step.network.unwrap_or(self.network_default);
        if let Err(error) = self.apply_network(effective_network) {
            let _ = unmount_all(vm, &mounted, self.cancel.as_ref());
            self.monitor.clear_current_step();
            return Err(error);
        }

        let sampler = start_sampler(
            vm,
            &paths,
            self.monitor.allocation(),
            self.monitor.started_at(),
            self.sample_sink.clone(),
            step.label().to_owned(),
            step_started_at,
        );
        let result = run_step(
            vm,
            step,
            &command,
            self.output_sink.as_ref(),
            self.cancel.as_ref(),
        );
        stop_sampler(sampler, &mut self.monitor);
        self.last_emitted_key = self.monitor.samples().last().map(sample_line_key);
        let restored = self.apply_network(self.network_default);

        // The after snapshot runs while the step mounts stay mounted.
        // A failed after snapshot keeps the step result.
        let after = if result.is_ok() {
            match fetch_snapshot(vm, &paths, self.cancel.as_ref()) {
                Ok(snapshot) => {
                    let taken = TakenSnapshot {
                        snapshot,
                        received_at: Instant::now(),
                    };
                    // The step report needs the taken snapshot after recording.
                    let sample = self.monitor.record_taken(taken.clone());
                    emit_sample(&self.sample_sink, &mut self.last_emitted_key, &sample);
                    Some(taken)
                }
                Err(_) => None,
            }
        } else {
            None
        };

        // Teardown ignores the cancel token, as in stop. A cancelled
        // token must not leave the step volume mounted at the save. The
        // match below keeps a step error ahead of the unmount result.
        let unmounted = unmount_all(vm, &mounted, None).and(restored);

        if matches!((&result, &unmounted), (Ok(_), Ok(()))) {
            let time_taken = step_started_at.elapsed();
            self.monitor
                .finish_step(step.label(), before.as_ref(), after.as_ref(), time_taken);
        }
        self.monitor.clear_current_step();

        match (result, unmounted) {
            (Ok(result), Ok(())) => Ok(result),
            (Ok(_), Err(error)) => Err(error),
            (Err(error), _) => Err(error),
        }
    }

    /// Apply one network state to the guest network proxy.
    ///
    /// The call does nothing when the VM runs without a proxy. The
    /// caller passes `true` to resume the proxy. The caller passes
    /// `false` to freeze the proxy.
    /// # Errors
    ///
    /// Returns [`crate::Error::SessionStopped`] when the session has stopped.
    /// Returns [`crate::Error`] when the VM stage fails.
    fn apply_network(&self, enabled: bool) -> Result<()> {
        let vm = self.vm.as_ref().ok_or(Error::SessionStopped)?;
        if enabled {
            vm.resume_network_proxy()?;
        } else {
            vm.freeze_network_proxy()?;
        }
        Ok(())
    }

    /// Pause the VM.
    /// # Errors
    ///
    /// Returns [`crate::Error::SessionStopped`] when the session has stopped.
    /// Returns [`crate::Error`] when the VM stage fails.
    pub fn pause(&mut self) -> Result<()> {
        self.vm.as_mut().ok_or(Error::SessionStopped)?.pause()?;
        Ok(())
    }

    /// Resume a paused VM.
    /// # Errors
    ///
    /// Returns [`crate::Error::SessionStopped`] when the session has stopped.
    /// Returns [`crate::Error`] when the VM stage fails.
    pub fn resume(&mut self) -> Result<()> {
        self.vm.as_mut().ok_or(Error::SessionStopped)?.resume()?;
        Ok(())
    }

    /// Stop the VM and keep the session.
    ///
    /// The guest process table is destroyed. The per-VM directory stays until
    /// the session is dropped or [`VmSession::delete`] is called. Volume
    /// changes are not saved; use [`crate::Cakwe::run`] for a job that
    /// persists them.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the guest does not start the agent.
    /// Returns [`crate::Error`] when the guest cannot unmount a snapshot.
    /// Returns [`crate::Error`] when the VM stage fails.
    pub fn stop(&mut self) -> Result<()> {
        let volumes = self.unmount_job_volumes();
        let unmount = self.unmount_snapshots();
        let stopped = match self.vm.take() {
            Some(vm) => Ok(vm.stop()?),
            None => Ok(()),
        };
        volumes.and(unmount).and(stopped)
    }

    /// Stop the VM and remove its directory.
    /// # Errors
    ///
    /// Returns the errors that [`VmSession::stop`] returns.
    pub fn delete(mut self) -> Result<()> {
        self.stop()
    }

    /// Hand the attached volumes to background syncs.
    ///
    /// The function serves the manager recipe. The recipe calls it
    /// after a successful stop, whatever the job outcome. It
    /// requires a stopped or paused VM so that every volume is
    /// quiescent. For each volume that moves to a sync, the function
    /// tries to remove the session hard link first. When the removal
    /// succeeds, the stable local copy has one link only. A compaction
    /// replacement can then release the old inode at once and lower
    /// the peak temporary disk use. A missing link is safe. A failed
    /// link removal logs a warning and the sync still runs. The link
    /// stays until the session tempdir cleanup. Each volume lock and
    /// cache moves to one sync task. The registry tracks the sync state
    /// of each volume.
    pub(crate) fn begin_volume_syncs(
        &mut self,
        registry: &VolumeRegistry,
        handle: &tokio::runtime::Handle,
        progress: &Progress,
    ) {
        begin_volume_syncs_for(&mut self.volumes, registry, handle, progress);
    }

    /// Discard the attached volumes after a failed stop.
    ///
    /// The function forgets the registry state of each volume. The
    /// function tries to remove each session hard link first, then
    /// removes the stable local copy and its dirty marker, best effort.
    /// A missing link is safe and a failed link removal logs a warning.
    /// The next attach loads the volume from the store. The local copy
    /// may hold torn guest writes. No sync uploads it.
    pub(crate) fn discard_volumes(&mut self, registry: &VolumeRegistry) {
        discard_volume_files(&mut self.volumes, registry);
    }
}

/// Hand `volumes` to background sync tasks.
///
/// The function tries to remove the session hard link of each volume
/// that moves to a sync before the task starts. A failed link removal
/// logs a warning and never stops the sync. The sync reads the stable
/// local copy only.
fn begin_volume_syncs_for(
    volumes: &mut [AttachedVolume],
    registry: &VolumeRegistry,
    handle: &tokio::runtime::Handle,
    progress: &Progress,
) {
    for volume in volumes {
        let (Some(cache), Some(lock)) = (volume.take_cache(), volume.take_lock()) else {
            continue;
        };
        volume.remove_session_link();
        registry.begin_sync(
            handle,
            volume.name.clone(),
            cache,
            volume.stable_path.clone(),
            lock,
            progress.clone(),
        );
    }
}

/// Remove the session hard links and local copies of `volumes`.
///
/// The function tries to remove each session hard link first, then
/// removes the stable local copy and its dirty marker. A failed removal
/// logs a warning. The function forgets the registry state of each
/// volume.
fn discard_volume_files(volumes: &mut [AttachedVolume], registry: &VolumeRegistry) {
    for volume in volumes {
        let _lock = volume.take_lock();
        volume.remove_session_link();
        // Best effort. A failed removal leaves the probe and
        // the store load as the next attach fallback.
        if let Err(error) = volume::remove_copy_files(&volume.stable_path) {
            tracing::warn!(volume = %volume.name, path = %volume.stable_path.display(), error = %error, "the discarded local volume copy could not be removed");
        }
        registry.forget(&volume.name);
    }
}

/// Unmount every volume in reverse order, returning the first failure.
fn unmount_all(vm: &Vm, mounted: &[&VolumeMount], cancel: Option<&CancelToken>) -> Result<()> {
    let mut failure = None;

    for mount in mounted.iter().rev().copied() {
        match agent_step(
            vm,
            &volume::unmount_step(mount),
            mount.volume.as_str(),
            cancel,
        ) {
            Ok(result) if result.code == 0 => {}
            Ok(result) => {
                if failure.is_none() {
                    failure = Some(unmount_error(mount, &result));
                }
            }
            Err(error) => {
                if failure.is_none() {
                    failure = Some(error);
                }
            }
        }
    }

    match failure {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Build the guest stats step for `paths`.
fn stats_step(paths: &[String]) -> Step {
    let mut step = Step::new(volume::AGENT);
    step = step.arg("stats");
    for path in paths {
        step = step.arg(path);
    }
    step = step.timeout(volume::TOOL_TIMEOUT);
    step
}

/// Build the streaming guest stats step for `paths`.
///
/// The agent keeps one process open and writes one JSON snapshot line
/// per `SAMPLE_INTERVAL`. The sampler reads those lines over one exec
/// connection.
fn watch_stats_step(paths: &[String]) -> Step {
    let mut step = Step::new(volume::AGENT);
    step = step.arg("watch-stats");
    step = step.arg("--interval-ms");
    step = step.arg(SAMPLE_INTERVAL.as_millis().to_string());
    for path in paths {
        step = step.arg(path);
    }
    step
}

/// Build the guest reset-peaks step.
fn reset_peaks_step() -> Step {
    let mut step = Step::new(volume::AGENT);
    step = step.arg("reset-peaks");
    step = step.timeout(volume::TOOL_TIMEOUT);
    step
}

/// Fetch one guest snapshot with the agent stats command.
///
/// The agent prints one JSON object to standard output.
/// The host parses that byte stream as internal data transport.
/// The fetch tries the primary controller first.
/// The fetch retries on a fresh additional controller after a primary failure.
/// The fetch does not retry on an additional controller when the caller cancelled the job.
/// # Errors
///
/// Returns [`crate::Error`] when the guest does not start the agent.
/// Returns [`crate::Error`] when the agent output is not one JSON object.
/// Returns [`crate::Error`] when the agent exits with an error code.
/// Returns [`crate::Error`] when the VM stage fails.
/// Returns [`crate::Error`] when an output reader thread stops early.
fn fetch_snapshot(
    vm: &Vm,
    paths: &[String],
    cancel: Option<&CancelToken>,
) -> Result<GuestSnapshot> {
    match fetch_snapshot_with_primary_controller(vm, paths, cancel) {
        Ok(snapshot) => Ok(snapshot),
        Err(error) => {
            if cancel.is_some_and(|token| token.is_cancelled()) {
                Err(error)
            } else {
                match fetch_snapshot_with_additional_controller(vm, paths) {
                    Ok(snapshot) => Ok(snapshot),
                    Err(_) => Err(error),
                }
            }
        }
    }
}

/// Fetch one guest snapshot on the primary controller.
///
/// The caller uses an additional controller after a failure.
/// # Errors
///
/// Returns [`crate::Error`] when the guest does not start the agent.
/// Returns [`crate::Error`] when the agent output is not one JSON object.
/// Returns [`crate::Error`] when the agent exits with an error code.
/// Returns [`crate::Error`] when the VM stage fails.
fn fetch_snapshot_with_primary_controller(
    vm: &Vm,
    paths: &[String],
    cancel: Option<&CancelToken>,
) -> Result<GuestSnapshot> {
    let result = agent_step(vm, &stats_step(paths), "monitor", cancel)?;
    if result.code != 0 || result.timed_out {
        return Err(Error::Guest(GuestError::MonitorSnapshotExit {
            code: result.code,
            detail: detail(&result.stderr),
        }));
    }
    serde_json::from_slice(&result.stdout)
        .map_err(|error| Error::Guest(GuestError::MonitorSnapshot(error)))
}

/// Fetch one guest snapshot on a fresh additional controller.
///
/// The sampler uses the same controller path during a step.
/// The path works when the primary controller fetch fails.
/// # Errors
///
/// Returns [`crate::Error`] when the additional controller cannot open.
/// Returns [`crate::Error`] when the agent output is not one JSON object.
/// Returns [`crate::Error`] when the agent exits with an error code.
/// Returns [`crate::Error`] when the VM stage fails.
fn fetch_snapshot_with_additional_controller(vm: &Vm, paths: &[String]) -> Result<GuestSnapshot> {
    let controller = vm.open_additional_controller()?;
    let exec_request = request(&command(&SessionEnv::default(), &stats_step(paths))?);
    let capture = exec_capture_with(&controller, &exec_request, SAMPLE_TIMEOUT)?;
    if capture.code != 0 || capture.timed_out {
        return Err(Error::Guest(GuestError::MonitorSnapshotExit {
            code: capture.code,
            detail: detail(&capture.stderr),
        }));
    }
    serde_json::from_slice(&capture.stdout)
        .map_err(|error| Error::Guest(GuestError::MonitorSnapshot(error)))
}

/// Send one sample to the sink when the display identity changed.
fn emit_sample(
    sink: &Option<SampleSink>,
    last_key: &mut Option<SampleLineKey>,
    sample: &VmMonitorSample,
) {
    let key = sample_line_key(sample);
    if last_key.as_ref() == Some(&key) {
        return;
    }
    *last_key = Some(key);
    if let Some(sink) = sink {
        sink(sample);
    }
}

/// A stop flag shared between the sampler owner and its reader.
struct StopFlag {
    stopped: AtomicBool,
}

impl StopFlag {
    /// Create a clear stop flag.
    fn new() -> Arc<Self> {
        Arc::new(Self {
            stopped: AtomicBool::new(false),
        })
    }

    /// Set the stop flag.
    fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
    }

    /// Return `true` when the owner set the stop flag.
    fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }
}

/// One sampler thread with a completion handshake for bounded joins.
struct SamplerThread<T> {
    handle: std::thread::JoinHandle<T>,
    done: std::sync::mpsc::Receiver<()>,
}

/// The result of one bounded sampler thread join.
enum SamplerJoin<T> {
    /// The thread completed and returned its value.
    Joined(T),
    /// The thread panicked.
    Failed,
    /// The deadline expired before the thread completed.
    TimedOut,
}

impl<T: Send + 'static> SamplerThread<T> {
    /// Spawn one named sampler thread.
    fn spawn(name: &str, run: impl FnOnce() -> T + Send + 'static) -> std::io::Result<Self> {
        let (done_tx, done) = std::sync::mpsc::channel();
        let handle = std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                let value = run();
                let _ = done_tx.send(());
                value
            })?;
        Ok(Self { handle, done })
    }

    /// Join the thread until `deadline`, then detach it if it is still running.
    ///
    /// The thread sends the completion signal just before it returns. When
    /// the deadline expires first, the join handle is dropped and the
    /// thread continues detached.
    fn join_until(self, deadline: Instant) -> SamplerJoin<T> {
        let Self { handle, done } = self;
        let remaining = deadline.saturating_duration_since(Instant::now());
        match done.recv_timeout(remaining) {
            Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => match handle.join() {
                Ok(value) => SamplerJoin::Joined(value),
                Err(_) => SamplerJoin::Failed,
            },
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if matches!(
                    done.try_recv(),
                    Ok(()) | Err(std::sync::mpsc::TryRecvError::Disconnected)
                ) {
                    match handle.join() {
                        Ok(value) => SamplerJoin::Joined(value),
                        Err(_) => SamplerJoin::Failed,
                    }
                } else {
                    drop(handle);
                    SamplerJoin::TimedOut
                }
            }
        }
    }
}

/// One running intra-step sampler thread and its stats process.
struct Sampler {
    stop: Arc<StopFlag>,
    process: Option<cakwe_vm::GuestProcess>,
    reader: Option<SamplerThread<MonitorAccumulator>>,
    stderr: Option<SamplerThread<()>>,
}

impl Sampler {
    /// Start the reader and stderr threads for one streaming process.
    fn start(
        stream: cakwe_vm::StreamingProcess,
        paths: &[String],
        session_started_at: Instant,
        allocation: VmAllocation,
        sink: Option<SampleSink>,
        step_name: String,
        step_started_at: Instant,
    ) -> Option<Self> {
        let (process, stdout, stderr) = stream.into_parts();
        let stop = StopFlag::new();
        let thread_stop = stop.clone();
        let owned_paths = paths.to_vec();
        let reader = match SamplerThread::spawn("cakwe-sampler-reader", move || {
            let mut monitor = MonitorAccumulator::new(session_started_at, allocation);
            monitor.begin_step(step_name, step_started_at, owned_paths);
            run_watch_reader(stdout, &mut monitor, sink.as_ref(), &thread_stop);
            monitor
        }) {
            Ok(handle) => handle,
            Err(_) => {
                let _ = process.kill_within(SAMPLER_STOP_TIMEOUT);
                return None;
            }
        };
        let stderr_handle = match SamplerThread::spawn("cakwe-sampler-stderr", move || {
            let mut stderr = stderr;
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
        }) {
            Ok(handle) => handle,
            Err(_) => {
                let deadline = Instant::now() + SAMPLER_STOP_TIMEOUT;
                let remaining = deadline.saturating_duration_since(Instant::now());
                let _ = process.kill_within(remaining);
                let _ = reader.join_until(deadline);
                return None;
            }
        };
        Some(Self {
            stop,
            process: Some(process),
            reader: Some(reader),
            stderr: Some(stderr_handle),
        })
    }

    /// Stop the stats process and close its output pipes before `deadline`.
    fn stop_process(&mut self, deadline: Instant) {
        if let Some(process) = self.process.take() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let _ = process.kill_within(remaining);
        }
    }

    /// Stop the process, join the threads, and return the monitor before `deadline`.
    fn shutdown(&mut self, deadline: Instant) -> Option<MonitorAccumulator> {
        self.stop_process(deadline);
        if let Some(stderr) = self.stderr.take() {
            let _ = stderr.join_until(deadline);
        }
        let result = self
            .reader
            .take()
            .and_then(|reader| match reader.join_until(deadline) {
                SamplerJoin::Joined(monitor) => Some(monitor),
                SamplerJoin::Failed | SamplerJoin::TimedOut => None,
            });
        self.stop.stop();
        result
    }

    /// Stop the process, join the threads, and return the monitor.
    fn finish(mut self) -> Option<MonitorAccumulator> {
        let deadline = Instant::now() + SAMPLER_STOP_TIMEOUT;
        self.shutdown(deadline)
    }
}

impl Drop for Sampler {
    fn drop(&mut self) {
        // Stop the process and join the threads within one overall deadline.
        let deadline = Instant::now() + SAMPLER_STOP_TIMEOUT;
        let _ = self.shutdown(deadline);
    }
}

/// Start the intra-step sampler on a second controller handle.
///
/// The sampler starts one `watch-stats` process over one exec
/// connection and reads one JSON snapshot line per interval. Return
/// `None` when the second handle, the request, or the process cannot
/// start. A `None` result never changes the step result.
fn start_sampler(
    vm: &Vm,
    paths: &[String],
    allocation: VmAllocation,
    session_started_at: Instant,
    sink: Option<SampleSink>,
    step_name: String,
    step_started_at: Instant,
) -> Option<Sampler> {
    let controller = vm.open_additional_controller().ok()?;
    let watch_command = command(&SessionEnv::default(), &watch_stats_step(paths)).ok()?;
    let exec_request = request(&watch_command);
    let stream = cakwe_vm::exec_stream_with(&controller, &exec_request).ok()?;
    Sampler::start(
        stream,
        paths,
        session_started_at,
        allocation,
        sink,
        step_name,
        step_started_at,
    )
}

/// The outcome of reading one sampler line.
enum WatchLine {
    /// The stream ended before a line completed.
    Eof,
    /// One complete line is in the buffer.
    Line,
    /// The line was longer than the line cap and was discarded.
    Skipped,
}

/// Read one line up to `limit` bytes into `line`.
///
/// Bytes past `limit` are consumed until the next newline without
/// storage. A line at end of stream without a newline still counts.
fn read_watch_line(
    reader: &mut impl BufRead,
    line: &mut Vec<u8>,
    limit: usize,
) -> std::io::Result<WatchLine> {
    line.clear();
    let mut read_any = false;
    let mut oversized = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(if !read_any {
                WatchLine::Eof
            } else if oversized {
                WatchLine::Skipped
            } else {
                WatchLine::Line
            });
        }
        let newline = available.iter().position(|&byte| byte == b'\n');
        let take = newline.unwrap_or(available.len());
        if !oversized {
            if line.len().saturating_add(take) > limit {
                oversized = true;
                line.clear();
            } else {
                line.extend_from_slice(&available[..take]);
            }
        }
        let consumed = take + usize::from(newline.is_some());
        read_any |= consumed > 0;
        reader.consume(consumed);
        if newline.is_some() {
            return Ok(if oversized {
                WatchLine::Skipped
            } else {
                WatchLine::Line
            });
        }
    }
}

/// Read snapshot lines from `reader` and record each valid snapshot.
///
/// A malformed or oversized line is ignored. A read error or the stop
/// flag ends the loop. The timestamp comes from the host receipt time
/// of the line.
fn run_watch_reader(
    reader: impl std::io::Read,
    monitor: &mut MonitorAccumulator,
    sink: Option<&SampleSink>,
    stop: &StopFlag,
) {
    let mut reader = std::io::BufReader::new(reader);
    let mut line = Vec::new();
    loop {
        if stop.is_stopped() {
            break;
        }
        match read_watch_line(&mut reader, &mut line, MAX_WATCH_LINE_BYTES) {
            Ok(WatchLine::Eof) => break,
            Ok(WatchLine::Line) => {}
            Ok(WatchLine::Skipped) => continue,
            Err(_) => break,
        }
        if stop.is_stopped() {
            break;
        }
        let mut trimmed = line.as_slice();
        while matches!(trimmed.last(), Some(b'\r' | b'\n')) {
            trimmed = &trimmed[..trimmed.len().saturating_sub(1)];
        }
        if trimmed.is_empty() {
            continue;
        }
        let Ok(snapshot) = serde_json::from_slice::<GuestSnapshot>(trimmed) else {
            continue;
        };
        let sample = monitor.record(snapshot, Instant::now());
        if let Some(sink) = sink {
            sink(&sample);
        }
    }
}

/// Stop the sampler, join the threads, and merge the sampled data.
fn stop_sampler(sampler: Option<Sampler>, monitor: &mut MonitorAccumulator) {
    let Some(sampler) = sampler else {
        return;
    };
    if let Some(other) = sampler.finish() {
        monitor.merge_from(other);
    }
}

/// Register the qemu-user interpreter for a foreign workload.
///
/// The agent mounts `binfmt_misc` when it is missing and writes the entry for
/// the target. The entry pins the interpreter, so the guest keeps the exact
/// binary that the base disk injected.
fn register_binfmt(
    vm: &Vm,
    registration: &BinfmtRegistration,
    cancel: Option<&CancelToken>,
) -> Result<()> {
    let mut step = Step::new(agent::PATH);
    step = step.arg("binfmt");
    step = step.arg("register");
    step = step.arg(registration.target);
    step = step.arg(registration.magic.as_str());
    step = step.arg(registration.mask.as_str());
    step = step.arg(registration.guest_path.as_str());
    let result = agent_step(vm, &step, "emulation", cancel)?;
    if result.code == 0 {
        return Ok(());
    }
    Err(Error::Guest(GuestError::BinfmtRegister {
        target: registration.target.to_owned(),
        code: result.code,
        detail: detail(&result.stderr),
    }))
}

/// Run one agent command, and report a failed start as a typed error.
///
/// A timeout is a [`StepResult`] with `timed_out` set, not an error. An error
/// here means the guest did not start the process.
fn agent_step(
    vm: &Vm,
    step: &Step,
    disk: &str,
    cancel: Option<&CancelToken>,
) -> Result<StepResult> {
    // Agent steps carry no variables of their own. The empty session layer
    // keeps this path identical to a step with no job variables: the agent
    // receives only the default `PATH`.
    let command = command(&SessionEnv::default(), step)?;
    run_step(vm, step, &command, None, cancel).map_err(|error| match error {
        // Cancellation is not an agent start failure. Keep it so the
        // caller can tell a stopped job from a failed agent command.
        Error::Cancelled => Error::Cancelled,
        error => Error::Guest(GuestError::AgentNotStarted {
            disk: disk.to_owned(),
            program: step.program.clone(),
            source: vm_error_source(error),
        }),
    })
}

/// Return the VM error for one run failure.
///
/// A VM failure keeps its original error. A local failure becomes an I/O
/// error with the same message.
fn vm_error_source(error: Error) -> cakwe_vm::VmError {
    match error {
        Error::Host(HostError::Vm(source)) => source,
        Error::Host(HostError::Io(source)) => source.into(),
        other => std::io::Error::other(other.to_string()).into(),
    }
}

/// Merge the lower root disks under the upper disk in the guest.
///
/// The agent mounts each lower device read-only. Then the agent
/// mounts overlayfs with the boot root as the upper filesystem. Then
/// the agent pivots to the merged root. The call runs before every
/// other agent command of the session.
fn compose_root(vm: &Vm, lower_devices: &[String], cancel: Option<&CancelToken>) -> Result<()> {
    let mut step = Step::new(agent::PATH);
    step = step.arg("compose-root");
    for device in lower_devices {
        step = step.arg("--lower");
        step = step.arg(device);
    }
    step = step.timeout(volume::TOOL_TIMEOUT);

    let result = agent_step(vm, &step, "root", cancel)?;
    if result.code == 0 {
        Ok(())
    } else {
        Err(Error::Guest(GuestError::RootCompose {
            code: result.code,
            detail: detail(&result.stderr),
        }))
    }
}

/// Build the error for a failed mount.
fn mount_error(mount: &VolumeMount, result: &StepResult) -> Error {
    Error::Guest(GuestError::VolumeMount {
        volume: mount.volume.clone(),
        path: mount.path.clone(),
        code: result.code,
        detail: detail(&result.stderr),
    })
}

/// Build the error for a failed unmount.
fn unmount_error(mount: &VolumeMount, result: &StepResult) -> Error {
    Error::Guest(GuestError::VolumeUnmount {
        volume: mount.volume.clone(),
        path: mount.path.clone(),
        code: result.code,
        detail: detail(&result.stderr),
    })
}

/// Unmount every snapshot in reverse order, returning the first failure.
fn unmount_snapshots_all(
    vm: &Vm,
    mounted: &[&AttachedSnapshot],
    cancel: Option<&CancelToken>,
) -> Result<()> {
    let mut failure = None;

    for entry in mounted.iter().rev().copied() {
        match agent_step(
            vm,
            &snapshot::unmount_step(entry),
            entry.mount.path.as_str(),
            cancel,
        ) {
            Ok(result) if result.code == 0 => {}
            Ok(result) => {
                if failure.is_none() {
                    failure = Some(snapshot_unmount_error(entry, &result));
                }
            }
            Err(error) => {
                if failure.is_none() {
                    failure = Some(error);
                }
            }
        }
    }

    match failure {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Build the error for a failed snapshot mount.
fn snapshot_mount_error(snapshot: &AttachedSnapshot, result: &StepResult) -> Error {
    Error::Guest(GuestError::SnapshotMount {
        path: snapshot.mount.path.clone(),
        code: result.code,
        detail: detail(&result.stderr),
    })
}

/// Build the error for a failed snapshot unmount.
fn snapshot_unmount_error(snapshot: &AttachedSnapshot, result: &StepResult) -> Error {
    Error::Guest(GuestError::SnapshotUnmount {
        path: snapshot.mount.path.clone(),
        code: result.code,
        detail: detail(&result.stderr),
    })
}

/// Trim captured standard error to a bounded detail string.
fn detail(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let text = text.replace(';', ",");
    if text.is_empty() {
        "no output".to_owned()
    } else {
        text.chars().take(512).collect()
    }
}

impl Drop for VmSession {
    fn drop(&mut self) {
        // Drop unmounts each job volume and snapshot and then stops the VM.
        // One unmount can wait up to the 30 second agent timeout. The stop
        // can wait up to the VM shutdown timeout. Call `stop` first to
        // observe errors.
        let _ = self.unmount_job_volumes();
        let _ = self.unmount_snapshots();
        if let Some(vm) = self.vm.take() {
            let _ = vm.stop();
        }
    }
}

impl From<VmState> for VmStatus {
    fn from(state: VmState) -> Self {
        match state {
            VmState::Running => Self::Running,
            VmState::Paused => Self::Paused,
            VmState::Stopped => Self::Stopped,
            // `VmState` is non-exhaustive. Report a state that this crate does
            // not know instead of guessing that the VM is usable.
            _ => Self::Unknown,
        }
    }
}

/// Run one step and capture its output.
///
/// The sink in `sink` receives each kept chunk during the run.
/// A value of `None` disables streaming for the step.
fn run_step(
    vm: &Vm,
    step: &Step,
    command: &Command,
    sink: Option<&OutputSink>,
    cancel: Option<&CancelToken>,
) -> Result<StepResult> {
    let request = request(command);
    let mut options = CaptureOptions::new();
    if let Some(timeout) = step.timeout {
        options = options.timeout(timeout);
    }
    if let Some(token) = cancel {
        options = options.cancel(token.atomic());
    }
    let capture = match sink {
        Some(sink) => run_step_streaming(vm, &request, options, sink)?,
        None => vm.exec_capture_with_output(&request, options)?,
    };
    if capture.cancelled {
        return Err(Error::Cancelled);
    }

    Ok(StepResult {
        program: step.program.clone(),
        code: capture.code,
        timed_out: capture.timed_out,
        stdout: capture.stdout,
        stderr: capture.stderr,
        stdout_truncated: capture.stdout_truncated,
        stderr_truncated: capture.stderr_truncated,
    })
}

/// One message on the step output forward channel.
enum ForwardMessage {
    /// One kept guest output chunk.
    Chunk(OutputStream, Vec<u8>),
    /// The capture thread finished its run.
    Finished,
}

/// Run one step and forward each kept chunk to `sink` on this thread.
///
/// A scoped thread runs the capture. This thread receives the chunks
/// from the bounded channel and calls `sink` for each chunk. The
/// capture thread sends a finish message after the capture returns,
/// so the loop ends at once even when a timed-out capture left a
/// reader detached on a pipe. Detached readers can hold pipes after
/// a timeout; the finish message does not wait for them.
fn run_step_streaming(
    vm: &Vm,
    request: &ExecRequest,
    options: CaptureOptions<'_>,
    sink: &OutputSink,
) -> Result<ExecCapture> {
    let (sender, receiver) =
        std::sync::mpsc::sync_channel::<ForwardMessage>(FORWARD_CHANNEL_CHUNKS);
    let vm_sink: cakwe_vm::OwnedOutputSink = {
        let sender = sender.clone();
        Arc::new(move |stream, bytes| {
            let _sent = sender.send(ForwardMessage::Chunk(core_output_stream(stream), bytes));
        })
    };
    let finish_sender = sender;
    let options = options.owned_sink(vm_sink);
    std::thread::scope(|scope| -> Result<ExecCapture> {
        let handle = scope.spawn(|| {
            let result = vm.exec_capture_with_output(request, options);
            let _sent = finish_sender.send(ForwardMessage::Finished);
            result
        });
        forward_output_chunks(receiver, sink);
        match handle.join() {
            Ok(result) => Ok(result?),
            Err(_) => Err(Error::Host(HostError::ReaderPanicked)),
        }
    })
}

/// Send each received chunk to `sink` on the current thread.
///
/// The loop returns when the capture thread sends [`ForwardMessage::Finished`]
/// or the channel disconnects. Queued chunks drain before the loop
/// returns after a finish message.
fn forward_output_chunks(receiver: std::sync::mpsc::Receiver<ForwardMessage>, sink: &OutputSink) {
    loop {
        match receiver.recv() {
            Ok(ForwardMessage::Chunk(stream, bytes)) => sink(stream, bytes),
            Ok(ForwardMessage::Finished) => {
                while let Ok(ForwardMessage::Chunk(stream, bytes)) = receiver.try_recv() {
                    sink(stream, bytes);
                }
                return;
            }
            Err(_) => return,
        }
    }
}

/// Convert a VM stream to the core stream type.
///
/// An unknown stream converts to standard output.
fn core_output_stream(stream: VmOutputStream) -> OutputStream {
    match stream {
        VmOutputStream::Stdout => OutputStream::Stdout,
        VmOutputStream::Stderr => OutputStream::Stderr,
        _ => OutputStream::Stdout,
    }
}

/// The parts of one guest command.
struct Command {
    /// The executable the guest execs. This is the step program when it
    /// contains a slash; for a bare name it is `/bin/sh`, which resolves
    /// the name through the step `PATH` (see [`command`]).
    program: String,
    /// `argv[0]` followed by the step arguments.
    argv: Vec<String>,
    /// Environment variables in `NAME=value` form.
    env: Vec<String>,
    cwd: Option<String>,
}

/// Build the guest command for one step.
///
/// The guest protocol uses the first argument as `argv[0]`, so the program
/// path is repeated as the first element.
///
/// A program without a slash is wrapped as
/// `/bin/sh -c 'exec "$@"' sh <program> <args...>`: the guest control
/// server execs the program verbatim with no `PATH` search, so a bare
/// name like `echo` would fail with ENOENT. The shell resolves it
/// through the step environment's `PATH`, and `exec` replaces the shell
/// with the program, preserving argv, signals, and exit codes exactly.
/// Quoting is not involved: arguments travel as separate argv elements
/// and `"$@"` forwards them untouched. A program that names no file on
/// that `PATH` fails in the shell (exit code 127) instead of at execve.
/// Programs containing a slash, including the injected agent's absolute
/// path, run unwrapped and need no shell in the image.
///
/// # Errors
///
/// Returns [`crate::Error`] when a variable
/// name is not valid.
/// Returns [`crate::Error`] when a variable
/// value contains a NUL byte.
fn command(session_env: &SessionEnv, step: &Step) -> Result<Command> {
    let (program, argv) = if step.program.contains('/') {
        let mut argv = Vec::with_capacity(step.args.len() + 1);
        argv.push(step.program.clone());
        argv.extend(step.args.iter().cloned());
        (step.program.clone(), argv)
    } else {
        let mut argv = Vec::with_capacity(step.args.len() + 5);
        argv.push("/bin/sh".to_owned());
        argv.push("-c".to_owned());
        argv.push("exec \"$@\"".to_owned());
        argv.push("sh".to_owned());
        argv.push(step.program.clone());
        argv.extend(step.args.iter().cloned());
        ("/bin/sh".to_owned(), argv)
    };

    Ok(Command {
        program,
        argv,
        env: environment(session_env, step)?,
        cwd: step.cwd.clone(),
    })
}

/// Build the process environment for one step, in `NAME=value` form.
///
/// The image layer applies first. The job layer applies second. The step
/// layer applies last, so a value in a higher layer replaces the value
/// below it. Each unset list removes the names from the layers below it.
/// Within one layer, a name in the unset list removes the layer values too.
/// The builders keep a name in at most one list per layer, so this order
/// only matters for a caller that builds the lists by hand.
///
/// A repeated name keeps the position of the first entry and takes the last
/// value. The process receives each name once.
///
/// The default `PATH` appears first when no layer sets `PATH` and no unset
/// list names `PATH`. An unset `PATH` clears the variable completely.
fn environment(session_env: &SessionEnv, step: &Step) -> Result<Vec<String>> {
    let mut variables: Vec<(String, String)> = Vec::new();
    apply_layer(&mut variables, &session_env.image_env, &[])?;
    apply_layer(&mut variables, &session_env.env, &session_env.env_unset)?;
    apply_layer(&mut variables, &step.env, &step.env_unset)?;

    let path_is_set = variables.iter().any(|(name, _)| name == "PATH");
    let path_is_unset = session_env
        .env_unset
        .iter()
        .chain(&step.env_unset)
        .any(|name| name == "PATH");
    if !path_is_set && !path_is_unset {
        variables.insert(0, ("PATH".to_owned(), DEFAULT_PATH.to_owned()));
    }

    Ok(variables
        .into_iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect())
}

/// Apply one environment layer to the variables collected so far.
///
/// # Errors
///
/// Returns [`crate::Error`] when a variable
/// name is not valid.
/// Returns [`crate::Error`] when a variable
/// value contains a NUL byte.
fn apply_layer(
    variables: &mut Vec<(String, String)>,
    env: &[(String, String)],
    env_unset: &[String],
) -> Result<()> {
    for (name, value) in env {
        validate_environment_name(name)?;
        validate_environment_value(name, value)?;
        match variables.iter_mut().find(|(set_name, _)| set_name == name) {
            Some(existing) => existing.1.clone_from(value),
            None => variables.push((name.clone(), value.clone())),
        }
    }
    for name in env_unset {
        validate_environment_name(name)?;
        variables.retain(|(set_name, _)| set_name != name);
    }
    Ok(())
}

/// Check that `name` is a valid environment variable name.
///
/// Valid names start with an ASCII letter or `_` and then hold ASCII
/// letters, digits, or `_`. The check rejects a name with `=` or a NUL byte
/// before the guest sees it, so the name cannot hide a second variable.
///
/// # Errors
///
/// Returns [`crate::Error`] when the name
/// is not valid.
fn validate_environment_name(name: &str) -> Result<()> {
    let mut characters = name.chars();
    let first_is_valid = matches!(
        characters.next(),
        Some(character) if character.is_ascii_alphabetic() || character == '_'
    );
    let rest_is_valid =
        characters.all(|character| character.is_ascii_alphanumeric() || character == '_');

    if first_is_valid && rest_is_valid {
        Ok(())
    } else {
        Err(Error::Input(InputError::InvalidEnvironmentVariableName(
            name.to_owned(),
        )))
    }
}

/// Check that `value` can travel in one `NAME=value` string to the guest.
///
/// A NUL byte ends the C string in the guest. The check rejects the value
/// here so the caller gets a typed error, not a failed process start.
///
/// # Errors
///
/// Returns [`crate::Error`] when the value
/// contains a NUL byte.
fn validate_environment_value(name: &str, value: &str) -> Result<()> {
    if value.contains('\0') {
        Err(Error::Input(InputError::InvalidEnvironmentVariableValue {
            name: name.to_owned(),
        }))
    } else {
        Ok(())
    }
}

/// Build the guest request for one step.
fn request(command: &Command) -> ExecRequest {
    let mut request = ExecRequest::new(&command.program);

    for arg in &command.argv {
        request = request.arg(arg);
    }
    for var in &command.env {
        request = request.env_var(var);
    }
    // A step with no cwd runs in `/`. The guest init process keeps the
    // old blank root as its cwd after the agent pivots to the merged
    // root. An inherited cwd would resolve relative paths in the old
    // root. An explicit `/` resolves in the merged root.
    let cwd = command.cwd.as_deref().unwrap_or("/");
    request = request.cwd(cwd);

    request
}

#[cfg(test)]
mod tests {
    use crate::disk::DiskCache;
    use crate::store::Store;
    use cakwe_progress::Progress;
    use object_store::memory::InMemory;

    use std::sync::Mutex;

    use super::*;
    use crate::manager::volume_sync;
    use crate::resource::VolumeName;

    struct VolumeFixture {
        store: Store,
        registry: VolumeRegistry,
        name: VolumeName,
        _cache_dir: tempfile::TempDir,
        _directory: tempfile::TempDir,
        attached: Vec<AttachedVolume>,
    }

    async fn attached_volume_fixture() -> Result<VolumeFixture> {
        let store = Store::new(InMemory::new());
        let cache_dir = tempfile::tempdir()?;
        let directory = tempfile::tempdir()?;
        let registry = VolumeRegistry::new();
        let name: VolumeName = "link-sync".parse()?;
        let request = volume::VolumeRequest {
            name: name.clone(),
            size: Some(crate::disk::MIN_IMAGE_SIZE),
        };
        let attached = volume::attach(
            &store,
            cache_dir.path(),
            directory.path(),
            std::slice::from_ref(&request),
            &Progress::noop(),
            &registry,
            0,
        )
        .await?;
        Ok(VolumeFixture {
            store,
            registry,
            name,
            _cache_dir: cache_dir,
            _directory: directory,
            attached,
        })
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn begin_volume_syncs_removes_the_session_link_before_the_sync() -> Result<()> {
        let mut fixture = attached_volume_fixture().await?;
        assert_eq!(fixture.attached.len(), 1, "one volume must attach");
        let session_path = fixture.attached[0].path.clone();
        let stable = fixture.attached[0].stable_path.clone();

        assert!(
            session_path.is_file(),
            "the attach must create the session hard link"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;

            let session_meta = std::fs::metadata(&session_path)?;
            let stable_meta = std::fs::metadata(&stable)?;
            assert_eq!(
                session_meta.dev(),
                stable_meta.dev(),
                "the session path must sit on the stable filesystem"
            );
            assert_eq!(
                session_meta.ino(),
                stable_meta.ino(),
                "the session path must be a hard link to the stable copy"
            );
            assert!(
                stable_meta.nlink() >= 2,
                "the stable copy must have a session hard link"
            );
        }

        begin_volume_syncs_for(
            &mut fixture.attached,
            &fixture.registry,
            &tokio::runtime::Handle::current(),
            &Progress::noop(),
        );

        assert!(
            !session_path.exists(),
            "the handoff must remove the session hard link"
        );
        assert!(
            stable.exists(),
            "the stable copy must stay for the background sync"
        );

        let outcomes = fixture
            .registry
            .join_syncs_with_grace(Duration::from_secs(30))
            .await;
        assert_eq!(outcomes.len(), 1, "one sync must run");
        assert!(
            matches!(&outcomes[0].1, volume_sync::SyncOutcome::Synced),
            "the background sync must succeed after the link removal: {:?}",
            outcomes[0].1
        );
        assert!(!stable.exists(), "a synced volume has no stable local copy");
        assert!(
            fixture.store.has_named("volumes.link-sync").await?,
            "the sync must publish the store copy"
        );

        let restored = fixture._directory.path().join("restored.qcow2");
        DiskCache::new(fixture.store.clone(), fixture.name.as_str())
            .materialize(&restored)
            .await?;
        assert_eq!(
            crate::disk::check_volume_image(&restored)?,
            crate::disk::MIN_IMAGE_SIZE,
            "the stored volume must keep its virtual size"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn begin_volume_syncs_forwards_the_progress_sink() -> Result<()> {
        let mut fixture = attached_volume_fixture().await?;
        let seen = std::sync::Arc::new(Mutex::new(Vec::new()));
        let recorded = seen.clone();
        let progress = Progress::from_closure(move |event| {
            if let Ok(mut events) = recorded.lock() {
                events.push(event.clone());
            }
        });

        begin_volume_syncs_for(
            &mut fixture.attached,
            &fixture.registry,
            &tokio::runtime::Handle::current(),
            &progress,
        );
        let outcomes = fixture
            .registry
            .join_syncs_with_grace(Duration::from_secs(30))
            .await;

        assert_eq!(outcomes.len(), 1, "one sync must run");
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
                cakwe_progress::ProgressEvent::VolumeSaveStarted { .. }
            )),
            "the handoff must forward save progress: {events:?}"
        );
        assert!(
            events.iter().any(|event| matches!(
                event,
                cakwe_progress::ProgressEvent::VolumeSaveFinished { .. }
            )),
            "the handoff must forward the save finish: {events:?}"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn begin_volume_syncs_accepts_a_missing_session_link() -> Result<()> {
        let mut fixture = attached_volume_fixture().await?;
        let session_path = fixture.attached[0].path.clone();
        let stable = fixture.attached[0].stable_path.clone();
        std::fs::remove_file(&session_path)?;
        assert!(
            !session_path.exists(),
            "the fixture must remove the session link"
        );

        begin_volume_syncs_for(
            &mut fixture.attached,
            &fixture.registry,
            &tokio::runtime::Handle::current(),
            &Progress::noop(),
        );

        assert!(stable.exists(), "the stable copy must stay for the sync");
        let outcomes = fixture
            .registry
            .join_syncs_with_grace(Duration::from_secs(30))
            .await;
        assert_eq!(outcomes.len(), 1, "one sync must run");
        assert!(
            matches!(&outcomes[0].1, volume_sync::SyncOutcome::Synced),
            "a missing session link must not stop the sync: {:?}",
            outcomes[0].1
        );
        assert!(
            fixture.store.has_named("volumes.link-sync").await?,
            "the sync must publish the store copy"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn begin_volume_syncs_runs_when_the_session_link_removal_fails() -> Result<()> {
        let mut fixture = attached_volume_fixture().await?;
        let session_path = fixture.attached[0].path.clone();
        let stable = fixture.attached[0].stable_path.clone();
        std::fs::remove_file(&session_path)?;
        std::fs::create_dir(&session_path)?;

        begin_volume_syncs_for(
            &mut fixture.attached,
            &fixture.registry,
            &tokio::runtime::Handle::current(),
            &Progress::noop(),
        );

        assert!(
            session_path.is_dir(),
            "the failed removal must leave the session path"
        );
        assert!(
            stable.exists(),
            "the failed removal must keep the stable copy for the sync"
        );

        let outcomes = fixture
            .registry
            .join_syncs_with_grace(Duration::from_secs(30))
            .await;
        assert_eq!(outcomes.len(), 1, "one sync must run");
        assert!(
            matches!(&outcomes[0].1, volume_sync::SyncOutcome::Synced),
            "a failed link removal must not stop the sync: {:?}",
            outcomes[0].1
        );
        assert!(!stable.exists(), "a synced volume has no stable local copy");
        assert!(
            fixture.store.has_named("volumes.link-sync").await?,
            "the sync must publish the store copy"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn discard_volumes_removes_the_session_link_and_the_local_copy() -> Result<()> {
        let mut fixture = attached_volume_fixture().await?;
        let session_path = fixture.attached[0].path.clone();
        let stable = fixture.attached[0].stable_path.clone();
        volume::write_dirty_marker(&stable)?;
        fixture.registry.mark_dirty(&fixture.name);
        assert_eq!(
            fixture.registry.snapshot(&fixture.name),
            Some(volume_sync::VolumeSnapshot::Dirty),
            "the fixture must seed a visible registry state"
        );

        discard_volume_files(&mut fixture.attached, &fixture.registry);

        assert!(
            !session_path.exists(),
            "the discard must remove the session hard link"
        );
        assert!(
            !stable.exists(),
            "the discard must remove the stable local copy"
        );
        assert!(
            !volume::marker_path(&stable).exists(),
            "the discard must remove the dirty marker"
        );
        assert_eq!(
            fixture.registry.snapshot(&fixture.name),
            None,
            "the discard must forget the registry state"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn discard_volumes_continues_when_the_session_link_removal_fails() -> Result<()> {
        let mut fixture = attached_volume_fixture().await?;
        let session_path = fixture.attached[0].path.clone();
        let stable = fixture.attached[0].stable_path.clone();
        std::fs::remove_file(&session_path)?;
        std::fs::create_dir(&session_path)?;
        volume::write_dirty_marker(&stable)?;
        fixture.registry.mark_dirty(&fixture.name);
        assert_eq!(
            fixture.registry.snapshot(&fixture.name),
            Some(volume_sync::VolumeSnapshot::Dirty),
            "the fixture must seed a visible registry state"
        );

        discard_volume_files(&mut fixture.attached, &fixture.registry);

        assert!(
            session_path.is_dir(),
            "the failed removal must leave the session path"
        );
        assert!(
            !stable.exists(),
            "the discard must remove the stable local copy"
        );
        assert!(
            !volume::marker_path(&stable).exists(),
            "the discard must remove the dirty marker"
        );
        assert_eq!(
            fixture.registry.snapshot(&fixture.name),
            None,
            "the discard must forget the registry state"
        );
        Ok(())
    }

    fn session_env(env: &[(&str, &str)], env_unset: &[&str]) -> SessionEnv {
        SessionEnv {
            image_env: Vec::new(),
            env: env
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            env_unset: env_unset.iter().map(ToString::to_string).collect(),
        }
    }

    fn with_image_env(mut session: SessionEnv, image_env: &[(&str, &str)]) -> SessionEnv {
        session.image_env = image_env
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        session
    }

    #[test]
    fn command_puts_the_program_first() -> Result<()> {
        let mut step = Step::new("/bin/sh");
        step = step.arg("-c");
        step = step.arg("true");

        let command = command(&SessionEnv::default(), &step)?;

        assert_eq!(command.program, "/bin/sh");
        assert_eq!(command.argv, ["/bin/sh", "-c", "true"]);
        assert_eq!(command.env, [format!("PATH={DEFAULT_PATH}")]);
        assert_eq!(command.cwd, None);
        Ok(())
    }

    #[test]
    fn bare_program_names_resolve_through_the_shell() -> Result<()> {
        let mut step = Step::new("echo");
        step = step.arg("hello");
        step = step.arg("a b");
        step = step.arg("$HOME");

        let command = command(&SessionEnv::default(), &step)?;

        // The guest execs no `PATH` search, so the shell resolves the
        // bare name. Arguments stay separate argv elements (`"$@"`), so
        // spaces and shell metacharacters in them are data, not syntax.
        assert_eq!(command.program, "/bin/sh");
        assert_eq!(
            command.argv,
            [
                "/bin/sh",
                "-c",
                "exec \"$@\"",
                "sh",
                "echo",
                "hello",
                "a b",
                "$HOME"
            ]
        );
        Ok(())
    }

    #[test]
    fn slash_programs_run_unwrapped() -> Result<()> {
        for program in ["/bin/echo", "./tool", "../tool", "a/b"] {
            let mut step = Step::new(program);
            step = step.arg("x");

            let command = command(&SessionEnv::default(), &step)?;

            assert_eq!(command.program, program, "program {program:?}");
            assert_eq!(command.argv, [program, "x"], "program {program:?}");
        }
        Ok(())
    }

    #[test]
    fn command_keeps_a_user_path_and_other_variables() -> Result<()> {
        let mut step = Step::new("/bin/echo");
        step = step.env("PATH", "/custom/bin");
        step = step.env("LANG", "C");

        let command = command(&SessionEnv::default(), &step)?;

        assert_eq!(command.env, ["PATH=/custom/bin", "LANG=C"]);
        Ok(())
    }

    #[test]
    fn command_passes_the_working_directory() -> Result<()> {
        let mut step = Step::new("pwd");
        step = step.cwd("/work");

        let command = command(&SessionEnv::default(), &step)?;

        assert_eq!(command.cwd.as_deref(), Some("/work"));
        Ok(())
    }

    #[test]
    fn session_variables_apply_to_a_step_without_variables() -> Result<()> {
        let session = session_env(&[("FOO", "job")], &[]);
        let step = Step::new("/bin/true");

        let command = command(&session, &step)?;

        assert_eq!(
            command.env,
            [format!("PATH={DEFAULT_PATH}"), "FOO=job".to_owned()]
        );
        Ok(())
    }

    #[test]
    fn image_variables_apply_under_the_job_and_step_variables() -> Result<()> {
        let session = with_image_env(
            session_env(&[("FOO", "job")], &[]),
            &[
                ("PATH", "/image/bin"),
                ("FOO", "image"),
                ("ONLY_IMAGE", "x"),
            ],
        );
        let step = Step::new("/bin/true");

        let built = command(&session, &step)?;

        // The image `PATH` replaces the default `PATH`. The job value
        // replaces the image value for the same name.
        assert_eq!(built.env, ["PATH=/image/bin", "FOO=job", "ONLY_IMAGE=x"]);

        // The image layer is fixed. A second step with the same inputs
        // receives the identical environment, in the identical order.
        let again = command(&session, &step)?;
        assert_eq!(again.env, built.env);
        assert_eq!(
            session.image_env,
            [
                ("PATH".to_owned(), "/image/bin".to_owned()),
                ("FOO".to_owned(), "image".to_owned()),
                ("ONLY_IMAGE".to_owned(), "x".to_owned()),
            ]
        );
        Ok(())
    }

    #[test]
    fn a_job_unset_removes_an_image_variable() -> Result<()> {
        let session = with_image_env(
            session_env(&[], &["ONLY_IMAGE", "PATH"]),
            &[("PATH", "/image/bin"), ("ONLY_IMAGE", "x")],
        );
        let step = Step::new("/bin/true");

        let command = command(&session, &step)?;

        assert_eq!(command.env, Vec::<String>::new());
        Ok(())
    }

    #[test]
    fn a_step_unset_removes_an_image_variable_for_that_step_only() -> Result<()> {
        let session = with_image_env(
            session_env(&[], &[]),
            &[("PATH", "/image/bin"), ("ONLY_IMAGE", "x")],
        );
        let mut first = Step::new("/bin/true");
        first = first.env_unset("ONLY_IMAGE");
        let second = Step::new("/bin/true");

        let first_command = command(&session, &first)?;
        let second_command = command(&session, &second)?;

        assert_eq!(first_command.env, ["PATH=/image/bin"]);
        assert_eq!(second_command.env, ["PATH=/image/bin", "ONLY_IMAGE=x"]);
        Ok(())
    }

    #[test]
    fn the_last_image_value_wins_for_a_repeated_name() -> Result<()> {
        let session = with_image_env(session_env(&[], &[]), &[("FOO", "first"), ("FOO", "last")]);
        let step = Step::new("/bin/true");

        let command = command(&session, &step)?;

        assert_eq!(
            command.env,
            [format!("PATH={DEFAULT_PATH}"), "FOO=last".to_owned()]
        );
        Ok(())
    }

    #[test]
    fn step_variables_replace_session_variables() -> Result<()> {
        let session = session_env(&[("FOO", "job"), ("OTHER", "x")], &[]);
        let mut step = Step::new("/bin/true");
        step = step.env("FOO", "step");
        step = step.env("FOO", "last");

        let command = command(&session, &step)?;

        assert_eq!(
            command.env,
            [
                format!("PATH={DEFAULT_PATH}"),
                "FOO=last".to_owned(),
                "OTHER=x".to_owned(),
            ]
        );
        Ok(())
    }

    #[test]
    fn step_overrides_do_not_carry_to_the_next_step() -> Result<()> {
        let session = session_env(&[("FOO", "job")], &[]);
        let mut first = Step::new("/bin/true");
        first = first.env("FOO", "step");
        first = first.env_unset("PATH");
        let mut second = Step::new("/bin/true");
        second = second.env("BAR", "removed-next");
        let mut third = Step::new("/bin/true");
        third = third.env_unset("FOO");
        let fourth = Step::new("/bin/true");

        let first_command = command(&session, &first)?;
        let second_command = command(&session, &second)?;
        let third_command = command(&session, &third)?;
        let fourth_command = command(&session, &fourth)?;

        // The first step replaces the job value and clears `PATH`.
        assert_eq!(first_command.env, ["FOO=step"]);
        // The next step receives the job value and the default `PATH` again.
        assert_eq!(
            second_command.env,
            [
                format!("PATH={DEFAULT_PATH}"),
                "FOO=job".to_owned(),
                "BAR=removed-next".to_owned(),
            ]
        );
        // An unset applies only to its own step too.
        assert_eq!(third_command.env, [format!("PATH={DEFAULT_PATH}")]);
        assert_eq!(
            fourth_command.env,
            [format!("PATH={DEFAULT_PATH}"), "FOO=job".to_owned()]
        );
        // No step changes the session layer for the steps after it.
        assert_eq!(session.env, [("FOO".to_owned(), "job".to_owned())]);
        assert_eq!(session.env_unset, Vec::<String>::new());
        Ok(())
    }

    #[test]
    fn a_step_unset_clears_session_variables_and_the_default_path() -> Result<()> {
        let session = session_env(&[("FOO", "job")], &[]);
        let mut step = Step::new("/bin/true");
        step = step.env_unset("FOO");
        step = step.env_unset("PATH");

        let command = command(&session, &step)?;

        assert_eq!(command.env, Vec::<String>::new());
        Ok(())
    }

    #[test]
    fn a_session_unset_clears_the_default_path() -> Result<()> {
        let session = session_env(&[("FOO", "job")], &["PATH"]);
        let step = Step::new("/bin/true");

        let command = command(&session, &step)?;

        assert_eq!(command.env, ["FOO=job"]);
        Ok(())
    }

    #[test]
    fn command_rejects_an_invalid_variable_name() {
        for name in ["", "1FOO", "A-B", "A=B", "A B"] {
            let mut step = Step::new("/bin/true");
            step = step.env(name, "x");

            assert!(
                matches!(command(&SessionEnv::default(), &step), Err(Error::Input(InputError::InvalidEnvironmentVariableName(invalid))) if invalid == name),
                "name {name:?}"
            );
        }
    }

    #[test]
    fn command_rejects_an_invalid_unset_name() {
        let mut step = Step::new("/bin/true");
        step = step.env_unset("A=B");

        assert!(matches!(
            command(&SessionEnv::default(), &step),
            Err(Error::Input(InputError::InvalidEnvironmentVariableName(invalid))) if invalid == "A=B"
        ));
    }

    #[test]
    fn command_rejects_an_invalid_session_name() {
        let session = session_env(&[("A=B", "x")], &[]);
        let step = Step::new("/bin/true");

        assert!(matches!(
            command(&session, &step),
            Err(Error::Input(InputError::InvalidEnvironmentVariableName(invalid))) if invalid == "A=B"
        ));
    }

    #[test]
    fn command_rejects_a_value_with_a_nul_byte() {
        let mut step = Step::new("/bin/true");
        step = step.env("FOO", "a\0b");

        assert!(matches!(
            command(&SessionEnv::default(), &step),
            Err(Error::Input(InputError::InvalidEnvironmentVariableValue { name })) if name == "FOO"
        ));
    }

    #[test]
    fn stopped_flag_reports_stop() {
        let flag = StopFlag::new();
        assert!(!flag.is_stopped(), "a new flag must be clear");
        flag.stop();
        assert!(flag.is_stopped(), "a stopped flag must report stopped");
    }

    #[test]
    fn watch_stats_step_carries_the_interval_and_paths() -> Result<()> {
        let paths = vec!["/".to_owned(), "/data".to_owned()];
        let step = watch_stats_step(&paths);
        let command = command(&SessionEnv::default(), &step)?;

        assert_eq!(command.program, volume::AGENT);
        assert_eq!(
            command.argv,
            [
                volume::AGENT,
                "watch-stats",
                "--interval-ms",
                "1000",
                "/",
                "/data",
            ]
        );
        Ok(())
    }

    #[test]
    fn watch_reader_records_valid_lines_and_skips_malformed_lines()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let input = concat!(
            "{\"uptime_secs\":1}\n",
            "not json\n",
            "{\"uptime_secs\":2}\n"
        );
        let mut monitor = MonitorAccumulator::new(
            Instant::now(),
            VmAllocation {
                vcpus: Some(2),
                memory_bytes: Some(2048 * 1024 * 1024),
            },
        );
        monitor.begin_step("step".to_owned(), Instant::now(), vec!["/".to_owned()]);
        let stop = StopFlag::new();
        let samples = Arc::new(Mutex::new(Vec::new()));
        let recorded = samples.clone();
        let sink: SampleSink = Arc::new(move |sample| {
            if let Ok(mut list) = recorded.lock() {
                list.push(sample.clone());
            }
        });

        run_watch_reader(input.as_bytes(), &mut monitor, Some(&sink), &stop);

        let samples = samples
            .lock()
            .map_err(|_| "the sample lock must stay valid")?;
        assert_eq!(samples.len(), 2, "only valid snapshot lines must record");
        assert!(
            samples[0].received_at <= samples[1].received_at,
            "sample timestamps must stay monotonic"
        );
        assert_eq!(samples[0].step_name.as_deref(), Some("step"));
        assert_eq!(samples[1].step_name.as_deref(), Some("step"));
        Ok(())
    }

    #[test]
    fn watch_reader_stops_after_the_stop_flag_is_set()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let input = "{\"uptime_secs\":1}\n{\"uptime_secs\":2}\n";
        let mut monitor = MonitorAccumulator::new(
            Instant::now(),
            VmAllocation {
                vcpus: Some(2),
                memory_bytes: Some(2048 * 1024 * 1024),
            },
        );
        monitor.begin_step("step".to_owned(), Instant::now(), vec!["/".to_owned()]);
        let stop = StopFlag::new();
        stop.stop();
        let samples = Arc::new(Mutex::new(Vec::new()));
        let recorded = samples.clone();
        let sink: SampleSink = Arc::new(move |sample| {
            if let Ok(mut list) = recorded.lock() {
                list.push(sample.clone());
            }
        });

        run_watch_reader(input.as_bytes(), &mut monitor, Some(&sink), &stop);

        assert!(
            samples
                .lock()
                .map_err(|_| "the sample lock must stay valid")?
                .is_empty(),
            "a stopped reader must record no sample"
        );
        Ok(())
    }

    #[cfg(unix)]
    fn spawn_fake_watch_stats_guest(
        socket: &std::path::Path,
    ) -> std::io::Result<std::thread::JoinHandle<std::io::Result<()>>> {
        use std::io;
        use std::os::unix::net::UnixListener;
        use std::sync::mpsc;
        use std::time::Duration;

        use cakwe_protocol::{ExitStatus, Request, Response};

        let listener = UnixListener::bind(socket)?;
        std::thread::Builder::new()
            .name("fake-watch-stats-guest".to_owned())
            .spawn(move || -> std::io::Result<()> {
                let (mut hello, _) = listener.accept()?;
                let hello_request = cakwe_protocol::read::<Request>(&mut hello)?;
                if !matches!(
                    hello_request,
                    Request::Hello { version } if version == cakwe_protocol::PROTOCOL_VERSION
                ) {
                    return Err(io::Error::other("expected the hello request"));
                }
                cakwe_protocol::write(
                    &mut hello,
                    &Response::Hello {
                        version: cakwe_protocol::PROTOCOL_VERSION,
                    },
                )?;
                drop(hello);

                let (mut stream, _) = listener.accept()?;
                let hello_request = cakwe_protocol::read::<Request>(&mut stream)?;
                if !matches!(
                    hello_request,
                    Request::Hello { version } if version == cakwe_protocol::PROTOCOL_VERSION
                ) {
                    return Err(io::Error::other("expected the hello request"));
                }
                cakwe_protocol::write(
                    &mut stream,
                    &Response::Hello {
                        version: cakwe_protocol::PROTOCOL_VERSION,
                    },
                )?;
                let exec_request = cakwe_protocol::read::<Request>(&mut stream)?;
                if !matches!(exec_request, Request::Exec(_)) {
                    return Err(io::Error::other("expected the exec request"));
                }
                cakwe_protocol::write(&mut stream, &Response::Started { pid: 42 })?;

                let mut requests = stream.try_clone()?;
                let (signal_tx, signal_rx) = mpsc::channel::<i32>();
                let reader = std::thread::spawn(move || -> std::io::Result<()> {
                    loop {
                        match cakwe_protocol::read::<Request>(&mut requests) {
                            Ok(Request::Signal { signal }) => {
                                let _ = signal_tx.send(signal);
                                return Ok(());
                            }
                            Ok(_) => {}
                            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                                return Ok(());
                            }
                            Err(error) => return Err(error),
                        }
                    }
                });

                let partial = b"{\"uptime_secs\":1}\n";
                cakwe_protocol::write(&mut stream, &Response::Stdout(partial[..8].to_vec()))?;
                cakwe_protocol::write(&mut stream, &Response::Stdout(partial[8..].to_vec()))?;
                cakwe_protocol::write(&mut stream, &Response::Stdout(b"not json\n".to_vec()))?;
                cakwe_protocol::write(&mut stream, &Response::Stdout(vec![0xff, 0xfe, b'\n']))?;
                let oversized = vec![b'x'; MAX_WATCH_LINE_BYTES + 128];
                let split = oversized.len() / 2;
                cakwe_protocol::write(&mut stream, &Response::Stdout(oversized[..split].to_vec()))?;
                cakwe_protocol::write(&mut stream, &Response::Stdout(oversized[split..].to_vec()))?;
                cakwe_protocol::write(&mut stream, &Response::Stdout(vec![b'\n']))?;
                cakwe_protocol::write(
                    &mut stream,
                    &Response::Stdout(b"{\"uptime_secs\":2}\r\n".to_vec()),
                )?;

                let signal = signal_rx
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(|_| io::Error::other("the host did not send a signal"))?;
                cakwe_protocol::write(
                    &mut stream,
                    &Response::Stdout(b"{\"uptime_secs\":99}\n{\"uptime_secs\":100}".to_vec()),
                )?;
                cakwe_protocol::write(
                    &mut stream,
                    &Response::Exited(ExitStatus::Signaled(signal)),
                )?;
                drop(stream);
                reader
                    .join()
                    .map_err(|_| io::Error::other("the fake guest reader stopped"))??;
                Ok(())
            })
    }

    #[cfg(unix)]
    #[test]
    fn sampler_reads_streamed_lines_before_stop_and_drains_final_lines()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::sync::mpsc;
        use std::time::Duration;

        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("guest.sock");
        let socket_text = socket
            .to_str()
            .ok_or("the socket path must be UTF-8")?
            .to_owned();
        let server = spawn_fake_watch_stats_guest(&socket)?;
        let controller = cakwe_vm::Controller::open(&socket_text, 2000)?;
        let request = cakwe_vm::ExecRequest::new("/usr/bin/cakwe-agent").arg("watch-stats");
        let stream = cakwe_vm::exec_stream_with(&controller, &request)?;
        let (sample_tx, sample_rx) = mpsc::channel();
        let sink: SampleSink = Arc::new(move |sample| {
            let _ = sample_tx.send(sample.clone());
        });
        let started = Instant::now();
        let sampler = Sampler::start(
            stream,
            &["/".to_owned()],
            started,
            VmAllocation {
                vcpus: Some(2),
                memory_bytes: Some(2048 * 1024 * 1024),
            },
            Some(sink),
            "step".to_owned(),
            started,
        )
        .ok_or("the sampler did not start")?;

        let first = sample_rx.recv_timeout(Duration::from_secs(5))?;
        let second = sample_rx.recv_timeout(Duration::from_secs(5))?;
        assert!(
            first.received_at <= second.received_at,
            "streamed samples must arrive before stop"
        );
        let mut monitor = MonitorAccumulator::new(
            started,
            VmAllocation {
                vcpus: Some(2),
                memory_bytes: Some(2048 * 1024 * 1024),
            },
        );
        monitor.begin_step("step".to_owned(), started, vec!["/".to_owned()]);
        stop_sampler(Some(sampler), &mut monitor);
        let mut later = 0_usize;
        while sample_rx.try_recv().is_ok() {
            later += 1;
        }
        assert_eq!(
            monitor.samples().len(),
            4,
            "valid streamed lines and final lines must merge into the monitor"
        );
        assert_eq!(later, 2, "buffered lines must drain before stop completes");
        server
            .join()
            .map_err(|_| "the fake guest thread stopped")??;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn dropping_the_sampler_stops_the_process_and_joins_its_threads()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::sync::mpsc;
        use std::time::Duration;

        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("guest.sock");
        let socket_text = socket
            .to_str()
            .ok_or("the socket path must be UTF-8")?
            .to_owned();
        let server = spawn_fake_watch_stats_guest(&socket)?;
        let controller = cakwe_vm::Controller::open(&socket_text, 2000)?;
        let request = cakwe_vm::ExecRequest::new("/usr/bin/cakwe-agent").arg("watch-stats");
        let stream = cakwe_vm::exec_stream_with(&controller, &request)?;
        let (sample_tx, sample_rx) = mpsc::channel();
        let sink: SampleSink = Arc::new(move |sample| {
            let _ = sample_tx.send(sample.clone());
        });
        let started = Instant::now();
        let sampler = Sampler::start(
            stream,
            &["/".to_owned()],
            started,
            VmAllocation {
                vcpus: Some(2),
                memory_bytes: Some(2048 * 1024 * 1024),
            },
            Some(sink),
            "step".to_owned(),
            started,
        )
        .ok_or("the sampler did not start")?;
        let _first = sample_rx.recv_timeout(Duration::from_secs(5))?;

        let (drop_tx, drop_rx) = mpsc::channel();
        let drop_thread = std::thread::spawn(move || {
            drop(sampler);
            let _ = drop_tx.send(());
        });
        let dropped = drop_rx.recv_timeout(Duration::from_secs(2));
        assert!(
            dropped.is_ok(),
            "the sampler drop path must join its threads"
        );
        let _ = drop_thread.join();

        let (server_tx, server_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let result = server
                .join()
                .map_err(|_| std::io::Error::other("the fake guest thread stopped"))
                .and_then(|result| result);
            let _ = server_tx.send(result);
        });
        let server_result = server_rx.recv_timeout(Duration::from_secs(2))?;
        server_result?;
        Ok(())
    }

    #[test]
    fn sampler_shutdown_detaches_a_stuck_thread_at_the_deadline()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::sync::mpsc;
        use std::time::Duration;

        let (release_tx, release_rx) = mpsc::channel::<()>();
        let stderr = SamplerThread::spawn("test-stuck-sampler-stderr", move || {
            let _ = release_rx.recv();
        })?;
        let mut sampler = Sampler {
            stop: StopFlag::new(),
            process: None,
            reader: None,
            stderr: Some(stderr),
        };
        let deadline = Instant::now() + Duration::from_millis(50);
        let started = Instant::now();
        let monitor = sampler.shutdown(deadline);
        let elapsed = started.elapsed();
        drop(release_tx);

        assert!(
            monitor.is_none(),
            "a stuck sampler thread must not return a monitor"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "the join must stop at the deadline: {elapsed:?}"
        );
        Ok(())
    }

    #[cfg(unix)]
    fn spawn_stuck_watch_stats_guest(
        socket: &std::path::Path,
        signal_tx: std::sync::mpsc::Sender<i32>,
    ) -> std::io::Result<std::thread::JoinHandle<std::io::Result<()>>> {
        use std::io;
        use std::os::unix::net::UnixListener;
        use std::sync::mpsc;
        use std::time::Duration;

        use cakwe_protocol::{Request, Response};

        let listener = UnixListener::bind(socket)?;
        std::thread::Builder::new()
            .name("fake-stuck-watch-stats-guest".to_owned())
            .spawn(move || -> io::Result<()> {
                let (mut hello, _) = listener.accept()?;
                let hello_request = cakwe_protocol::read::<Request>(&mut hello)?;
                if !matches!(
                    hello_request,
                    Request::Hello { version } if version == cakwe_protocol::PROTOCOL_VERSION
                ) {
                    return Err(io::Error::other("expected the hello request"));
                }
                cakwe_protocol::write(
                    &mut hello,
                    &Response::Hello {
                        version: cakwe_protocol::PROTOCOL_VERSION,
                    },
                )?;
                drop(hello);

                let (mut stream, _) = listener.accept()?;
                let hello_request = cakwe_protocol::read::<Request>(&mut stream)?;
                if !matches!(
                    hello_request,
                    Request::Hello { version } if version == cakwe_protocol::PROTOCOL_VERSION
                ) {
                    return Err(io::Error::other("expected the hello request"));
                }
                cakwe_protocol::write(
                    &mut stream,
                    &Response::Hello {
                        version: cakwe_protocol::PROTOCOL_VERSION,
                    },
                )?;
                let exec_request = cakwe_protocol::read::<Request>(&mut stream)?;
                if !matches!(exec_request, Request::Exec(_)) {
                    return Err(io::Error::other("expected the exec request"));
                }
                cakwe_protocol::write(&mut stream, &Response::Started { pid: 42 })?;

                let mut requests = stream.try_clone()?;
                let (closed_tx, closed_rx) = mpsc::channel();
                let reader = std::thread::spawn(move || -> io::Result<()> {
                    loop {
                        match cakwe_protocol::read::<Request>(&mut requests) {
                            Ok(Request::Signal { signal }) => {
                                let _ = signal_tx.send(signal);
                            }
                            Ok(_) => {}
                            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                                let _ = closed_tx.send(());
                                return Ok(());
                            }
                            Err(error) => {
                                let _ = closed_tx.send(());
                                return Err(error);
                            }
                        }
                    }
                });
                let _ = closed_rx.recv_timeout(Duration::from_secs(5));
                drop(stream);
                reader
                    .join()
                    .map_err(|_| io::Error::other("the fake guest reader stopped"))??;
                Ok(())
            })
    }

    #[cfg(unix)]
    fn join_server_with_timeout(
        server: std::thread::JoinHandle<std::io::Result<()>>,
        timeout: std::time::Duration,
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (server_tx, server_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = server
                .join()
                .map_err(|_| std::io::Error::other("the fake guest thread stopped"))
                .and_then(|result| result);
            let _ = server_tx.send(result);
        });
        server_rx.recv_timeout(timeout)??;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn sampler_finish_stays_within_the_deadline_when_the_relay_is_stuck()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::sync::mpsc;
        use std::time::Duration;

        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("guest.sock");
        let socket_text = socket
            .to_str()
            .ok_or("the socket path must be UTF-8")?
            .to_owned();
        let (signal_tx, signal_rx) = mpsc::channel();
        let server = spawn_stuck_watch_stats_guest(&socket, signal_tx)?;
        let controller = cakwe_vm::Controller::open(&socket_text, 2000)?;
        let request = cakwe_vm::ExecRequest::new("/usr/bin/cakwe-agent").arg("watch-stats");
        let stream = cakwe_vm::exec_stream_with(&controller, &request)?;
        let started = Instant::now();
        let sampler = Sampler::start(
            stream,
            &["/".to_owned()],
            started,
            VmAllocation {
                vcpus: Some(2),
                memory_bytes: Some(2048 * 1024 * 1024),
            },
            None,
            "step".to_owned(),
            started,
        )
        .ok_or("the sampler did not start")?;

        let finish_started = Instant::now();
        let _monitor = sampler.finish();
        let elapsed = finish_started.elapsed();
        assert!(
            elapsed < SAMPLER_STOP_TIMEOUT + Duration::from_secs(2),
            "the sampler finish must stay inside the overall deadline: {elapsed:?}"
        );
        let signal = signal_rx.recv_timeout(Duration::from_secs(2))?;
        assert_eq!(
            signal, 9,
            "sampler finish must request SIGKILL from the stuck guest process"
        );
        join_server_with_timeout(server, Duration::from_secs(2))?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn sampler_drop_stays_within_the_deadline_when_the_relay_is_stuck()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::sync::mpsc;
        use std::time::Duration;

        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("guest.sock");
        let socket_text = socket
            .to_str()
            .ok_or("the socket path must be UTF-8")?
            .to_owned();
        let (signal_tx, signal_rx) = mpsc::channel();
        let server = spawn_stuck_watch_stats_guest(&socket, signal_tx)?;
        let controller = cakwe_vm::Controller::open(&socket_text, 2000)?;
        let request = cakwe_vm::ExecRequest::new("/usr/bin/cakwe-agent").arg("watch-stats");
        let stream = cakwe_vm::exec_stream_with(&controller, &request)?;
        let started = Instant::now();
        let sampler = Sampler::start(
            stream,
            &["/".to_owned()],
            started,
            VmAllocation {
                vcpus: Some(2),
                memory_bytes: Some(2048 * 1024 * 1024),
            },
            None,
            "step".to_owned(),
            started,
        )
        .ok_or("the sampler did not start")?;

        let (drop_tx, drop_rx) = mpsc::channel();
        let drop_thread = std::thread::spawn(move || {
            let dropped_at = Instant::now();
            drop(sampler);
            let _ = drop_tx.send(dropped_at.elapsed());
        });
        let elapsed = drop_rx.recv_timeout(SAMPLER_STOP_TIMEOUT + Duration::from_secs(3))?;
        assert!(
            elapsed < SAMPLER_STOP_TIMEOUT + Duration::from_secs(2),
            "the sampler drop must stay inside the overall deadline: {elapsed:?}"
        );
        drop_thread
            .join()
            .map_err(|_| std::io::Error::other("the sampler drop thread stopped"))?;
        let signal = signal_rx.recv_timeout(Duration::from_secs(2))?;
        assert_eq!(
            signal, 9,
            "sampler drop must request SIGKILL from the stuck guest process"
        );
        join_server_with_timeout(server, Duration::from_secs(2))?;
        Ok(())
    }

    #[test]
    fn forward_output_chunks_delivers_chunks_in_order()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (sender, receiver) = std::sync::mpsc::sync_channel(4);
        let thread = std::thread::spawn(move || {
            let sent = sender.send(ForwardMessage::Chunk(OutputStream::Stdout, b"a".to_vec()));
            let _sent = sent;
            let sent = sender.send(ForwardMessage::Chunk(OutputStream::Stderr, b"b".to_vec()));
            let _sent = sent;
            let sent = sender.send(ForwardMessage::Finished);
            let _sent = sent;
        });
        let received = Arc::new(Mutex::new(Vec::new()));
        let recorded = received.clone();
        let sink: OutputSink = Arc::new(move |stream, bytes| {
            if let Ok(mut chunks) = recorded.lock() {
                chunks.push((stream, bytes));
            }
        });

        forward_output_chunks(receiver, &sink);
        let _joined = thread.join();

        let received = received
            .lock()
            .map_err(|_| "the chunk lock must stay valid")?;
        assert_eq!(
            *received,
            [
                (OutputStream::Stdout, b"a".to_vec()),
                (OutputStream::Stderr, b"b".to_vec()),
            ]
        );
        Ok(())
    }

    #[test]
    fn forward_output_chunks_keeps_each_concurrent_stream_in_order()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (sender, receiver) = std::sync::mpsc::sync_channel(16);
        let stdout_sender = sender.clone();
        let stdout_thread = std::thread::spawn(move || {
            for chunk in [b"a1".as_slice(), b"a2".as_slice()] {
                let sent =
                    stdout_sender.send(ForwardMessage::Chunk(OutputStream::Stdout, chunk.to_vec()));
                let _sent = sent;
            }
        });
        let stderr_sender = sender.clone();
        let stderr_thread = std::thread::spawn(move || {
            for chunk in [b"b1".as_slice(), b"b2".as_slice()] {
                let sent =
                    stderr_sender.send(ForwardMessage::Chunk(OutputStream::Stderr, chunk.to_vec()));
                let _sent = sent;
            }
        });
        let _joined = stdout_thread.join();
        let _joined = stderr_thread.join();
        let sent = sender.send(ForwardMessage::Finished);
        let _sent = sent;

        let received = Arc::new(Mutex::new(Vec::new()));
        let recorded = received.clone();
        let sink: OutputSink = Arc::new(move |stream, bytes| {
            if let Ok(mut chunks) = recorded.lock() {
                chunks.push((stream, bytes));
            }
        });

        forward_output_chunks(receiver, &sink);

        let received = received
            .lock()
            .map_err(|_| "the chunk lock must stay valid")?;
        let stdout: Vec<&[u8]> = received
            .iter()
            .filter(|(stream, _)| *stream == OutputStream::Stdout)
            .map(|(_, bytes)| bytes.as_slice())
            .collect();
        let stderr: Vec<&[u8]> = received
            .iter()
            .filter(|(stream, _)| *stream == OutputStream::Stderr)
            .map(|(_, bytes)| bytes.as_slice())
            .collect();
        assert_eq!(stdout, [b"a1".as_slice(), b"a2".as_slice()]);
        assert_eq!(stderr, [b"b1".as_slice(), b"b2".as_slice()]);
        assert_eq!(received.len(), 4, "every concurrent chunk must arrive once");
        Ok(())
    }

    #[test]
    fn forward_output_chunks_returns_when_the_run_finished()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        let received = Arc::new(Mutex::new(Vec::new()));
        let recorded = received.clone();
        let sink: OutputSink = Arc::new(move |stream, bytes| {
            if let Ok(mut chunks) = recorded.lock() {
                chunks.push((stream, bytes));
            }
        });
        let sent = sender.send(ForwardMessage::Finished);
        let _sent = sent;

        forward_output_chunks(receiver, &sink);

        let received = received
            .lock()
            .map_err(|_| "the chunk lock must stay valid")?;
        assert!(received.is_empty(), "a finished run must send no chunk");
        Ok(())
    }
}
