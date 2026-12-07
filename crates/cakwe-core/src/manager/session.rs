//! One booted VM that the caller controls.
//!
//! [`VmSession`] owns the VM and its per-VM directory. The methods are
//! blocking, because the guest control protocol is synchronous. Call them on a
//! blocking thread, or give one session to one worker thread and send it
//! commands over a channel.

use std::io::Read;
#[cfg(unix)]
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use cakwe_vm::{ExecRequest, GuestExit, Vm, VmState, exec_capture_with};

use super::data::{self, AttachedData};
use super::volume::{self, AttachedVolume};
use crate::error::{Error, Result};
use crate::job::{Step, StepResult, VolumeMount};
use crate::monitoring::{
    GuestSnapshot, HostDiskStart, JobReport, MonitorAccumulator, SampleLineKey, StepReport,
    TakenSnapshot, VmAllocation, VmMonitorSample, sample_line_key,
};
use crate::resource::{ImageId, VmId, VmStatus};

/// The `PATH` given to a step that does not set one.
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// The maximum captured bytes for one stream.
///
/// The reader keeps draining the stream past the cap. It drops the extra
/// bytes. The step result marks the stream as truncated.
pub(crate) const MAX_CAPTURE_BYTES: usize = 1024 * 1024;

/// The interval between two intra-step sampler polls.
const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);

/// The deadline for one intra-step sampler poll.
const SAMPLE_TIMEOUT: Duration = Duration::from_secs(5);

/// The sink that receives measured samples for display by the caller.
pub(crate) type SampleSink = Arc<dyn Fn(&VmMonitorSample) + Send + Sync>;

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
/// Drop can block for a long time. Drop unmounts each mounted data disk.
/// One unmount waits up to the agent timeout of 30 seconds. Drop then stops
/// the VM. The stop waits up to the shutdown timeout before it kills the
/// worker. Call [`VmSession::stop`] first to observe errors from these steps.
/// Drop ignores errors from the unmount and stop steps.
///
/// A step that declares volumes mounts them for its duration, including when it
/// fails or times out. Mounting runs the injected agent at `/.cakwe/agent` in
/// the guest, so an image needs no shell and no mount tools. A distroless image
/// works because every base image contains the agent.
///
/// Data disks are mounted when the session starts, and they stay mounted until
/// `stop` or `delete`. A data disk is read-only by default, and `DataMount`
/// can request a writable private copy. The manager never saves a data disk, so
/// a session cannot change the stored data.
///
/// A manual session does not save volume changes: `stop` and `delete` discard
/// them. The recipes [`crate::Cakwe::run`] and
/// [`crate::Cakwe::run_image`] save the volumes after a successful job.
pub struct VmSession {
    id: VmId,
    image: ImageId,
    vm: Option<Vm>,
    volumes: Vec<AttachedVolume>,
    data: Vec<AttachedData>,
    data_mounted: bool,
    env: SessionEnv,
    monitor: MonitorAccumulator,
    sample_sink: Option<SampleSink>,
    last_emitted_key: Option<SampleLineKey>,
    _directory: tempfile::TempDir,
}

impl VmSession {
    /// Create a session around a running VM and mount its data disks.
    ///
    /// The session resets the guest cgroup peaks before the data mounts.
    /// The reset makes the cgroup peaks cover the job only.
    /// A failed reset does not fail the session.
    /// The session captures host disk sizes at start for the job report.
    pub(crate) fn new(
        id: VmId,
        image: ImageId,
        vm: Vm,
        directory: tempfile::TempDir,
        volumes: Vec<AttachedVolume>,
        data: Vec<AttachedData>,
        env: SessionEnv,
    ) -> Result<Self> {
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
            &directory.path().join("job.qcow2"),
        )];
        for volume in &volumes {
            host_starts.push(HostDiskStart::capture(
                "volume",
                volume.name.as_str(),
                &volume.path,
            ));
        }
        for entry in &data {
            host_starts.push(HostDiskStart::capture(
                "data",
                entry.name.as_str(),
                &entry.path,
            ));
        }
        let mut session = Self {
            id,
            image,
            vm: Some(vm),
            volumes,
            data,
            data_mounted: false,
            env,
            monitor: MonitorAccumulator::new(Instant::now(), allocation),
            sample_sink: None,
            last_emitted_key: None,
            _directory: directory,
        };
        session.monitor.set_host_disks(host_starts);
        if let Some(vm) = session.vm.as_ref() {
            let _ = agent_step(vm, &reset_peaks_step(), "monitor");
        }
        session.mount_data()?;
        Ok(session)
    }

    /// Mount every attached data disk for the session.
    fn mount_data(&mut self) -> Result<()> {
        self.data_mounted = false;

        let Some(vm) = self.vm.as_ref() else {
            return Err(Error::SessionStopped);
        };

        let mut mounted: Vec<&AttachedData> = Vec::with_capacity(self.data.len());
        for entry in &self.data {
            let result = match agent_step(vm, &data::mount_step(entry), entry.name.as_str()) {
                Ok(result) => result,
                Err(error) => {
                    // Keep the mount error. Cleanup is best effort here.
                    let _ = unmount_data_all(vm, &mounted);
                    return Err(error);
                }
            };

            if result.code != 0 {
                let _ = unmount_data_all(vm, &mounted);
                return Err(data_mount_error(entry, &result));
            }
            mounted.push(entry);
        }

        self.data_mounted = true;
        Ok(())
    }

    /// Unmount every data disk in reverse order, returning the first failure.
    fn unmount_data(&mut self) -> Result<()> {
        if !self.data_mounted {
            return Ok(());
        }
        self.data_mounted = false;

        let Some(vm) = self.vm.as_ref() else {
            return Ok(());
        };

        let mut failure = None;
        for entry in self.data.iter().rev() {
            match agent_step(vm, &data::unmount_step(entry), entry.name.as_str()) {
                Ok(result) if result.code == 0 => {}
                Ok(result) => {
                    if failure.is_none() {
                        failure = Some(data_unmount_error(entry, &result));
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
    pub fn id(&self) -> VmId {
        self.id
    }

    /// Return the image that the VM booted.
    pub fn image_id(&self) -> &ImageId {
        &self.image
    }

    /// Return the current state.
    pub fn status(&self) -> VmStatus {
        match &self.vm {
            Some(vm) => VmStatus::from(vm.state()),
            None => VmStatus::Stopped,
        }
    }

    /// Take one realtime monitor sample from the guest.
    ///
    /// The sample paths are `/` and the data disk mount paths.
    /// The sample paths also include the current step volume paths.
    /// The function prints nothing.
    /// The function updates the peaks and the sample history.
    /// # Errors
    ///
    /// Returns [`crate::Error::SessionStopped`] when the session has stopped.
    /// Returns [`crate::Error::AgentNotStarted`] when the guest does not start the agent.
    /// Returns [`crate::Error::MonitorSnapshot`] when the agent output is not one JSON object.
    /// Returns [`crate::Error::MonitorSnapshotExit`] when the agent exits with an error code.
    /// Returns [`crate::Error::Vm`] when the VM stage fails.
    /// Returns [`crate::Error::ReaderPanicked`] when an output reader thread stops early.
    pub fn sample(&mut self) -> Result<VmMonitorSample> {
        let vm = self.vm.as_ref().ok_or(Error::SessionStopped)?;
        let mut paths = vec!["/".to_owned()];
        for entry in &self.data {
            if !paths.contains(&entry.mount.path) {
                paths.push(entry.mount.path.clone());
            }
        }
        for path in self.monitor.current_step_paths() {
            if !paths.contains(path) {
                paths.push(path.clone());
            }
        }
        let snapshot = fetch_snapshot(vm, &paths)?;
        let sample = self.monitor.record(snapshot, Instant::now());
        emit_sample(&self.sample_sink, &mut self.last_emitted_key, &sample);
        Ok(sample)
    }

    /// Set the sink that receives each measured sample.
    pub(crate) fn set_sample_sink(&mut self, sink: Option<SampleSink>) {
        self.sample_sink = sink;
    }

    /// Return the completed step reports, in order.
    pub fn step_reports(&self) -> &[StepReport] {
        self.monitor.step_reports()
    }

    /// Return the realtime samples that the session took, in order.
    pub fn samples(&self) -> &[VmMonitorSample] {
        self.monitor.samples()
    }

    /// Return the measured report for the whole job.
    ///
    /// The time taken runs from session creation to this call.
    /// The totals use the first-to-last counter delta.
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
    /// Monitoring takes one snapshot before the mounts.
    /// Monitoring takes one snapshot after the step run and before the unmounts.
    /// A sampler polls guest stats during the step run on a second control handle.
    /// The sampler stops and joins before the call returns.
    /// A failed snapshot never changes the step result.
    /// The report keeps the last known values or zero values for a failed snapshot.
    /// # Errors
    ///
    /// Returns [`crate::Error::SessionStopped`] when the session has stopped.
    /// Returns [`crate::Error::InvalidEnvironmentVariableName`] when a
    /// variable name is not valid.
    /// Returns [`crate::Error::InvalidEnvironmentVariableValue`] when a
    /// variable value contains a NUL byte.
    /// Returns [`crate::Error::InvalidMountPath`] when a mount path is not valid.
    /// Returns [`crate::Error::VolumeNotAttached`] when a volume is not attached.
    /// Returns [`crate::Error::AgentNotStarted`] when the guest does not start the agent.
    /// Returns [`crate::Error::VolumeMount`] when the guest cannot mount a volume.
    /// Returns [`crate::Error::VolumeUnmount`] when the guest cannot unmount a volume.
    /// Returns [`crate::Error::Io`] when a file operation fails.
    /// Returns [`crate::Error::Vm`] when the VM stage fails.
    /// Returns [`crate::Error::ReaderPanicked`] when an output reader thread stops early.
    pub fn exec(&mut self, step: &Step) -> Result<StepResult> {
        let step_started_at = Instant::now();
        let vm = self.vm.as_ref().ok_or(Error::SessionStopped)?;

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
                .ok_or_else(|| Error::VolumeNotAttached {
                    volume: mount.volume.clone(),
                    vm: self.id,
                })?;
            resolved.push((mount, attached));
        }

        // The monitor paths are the root path, the data disk paths, and the
        // step volume paths. A failed before snapshot keeps the step result.
        let mut paths = vec!["/".to_owned()];
        for entry in &self.data {
            if !paths.contains(&entry.mount.path) {
                paths.push(entry.mount.path.clone());
            }
        }
        for mount in &step.volumes {
            if !paths.contains(&mount.path) {
                paths.push(mount.path.clone());
            }
        }
        self.monitor
            .begin_step(step.program.clone(), step_started_at, paths.clone());
        let before = match fetch_snapshot(vm, &paths) {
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
            ) {
                Ok(result) => result,
                Err(error) => {
                    let _ = unmount_all(vm, &mounted);
                    self.monitor.clear_current_step();
                    return Err(error);
                }
            };
            if result.code != 0 {
                let _ = unmount_all(vm, &mounted);
                self.monitor.clear_current_step();
                return Err(mount_error(mount, &result));
            }
            mounted.push(mount);
        }

        let sampler = start_sampler(
            vm,
            &paths,
            self.monitor.allocation(),
            self.monitor.started_at(),
            self.sample_sink.clone(),
            step.program.clone(),
            step_started_at,
        );
        let result = run_step(vm, step, &command);
        stop_sampler(sampler, &mut self.monitor);
        self.last_emitted_key = self.monitor.samples().last().map(sample_line_key);

        // The after snapshot runs while the step mounts stay mounted.
        // A failed after snapshot keeps the step result.
        let after = if result.is_ok() {
            match fetch_snapshot(vm, &paths) {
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

        let unmounted = unmount_all(vm, &mounted);

        if matches!((&result, &unmounted), (Ok(_), Ok(()))) {
            let time_taken = step_started_at.elapsed();
            self.monitor
                .finish_step(&step.program, before.as_ref(), after.as_ref(), time_taken);
        }
        self.monitor.clear_current_step();

        match (result, unmounted) {
            (Ok(result), Ok(())) => Ok(result),
            (Ok(_), Err(error)) => Err(error),
            (Err(error), _) => Err(error),
        }
    }

    /// Pause the VM.
    /// # Errors
    ///
    /// Returns [`crate::Error::SessionStopped`] when the session has stopped.
    /// Returns [`crate::Error::Vm`] when the VM stage fails.
    pub fn pause(&mut self) -> Result<()> {
        self.vm.as_mut().ok_or(Error::SessionStopped)?.pause()?;
        Ok(())
    }

    /// Resume a paused VM.
    /// # Errors
    ///
    /// Returns [`crate::Error::SessionStopped`] when the session has stopped.
    /// Returns [`crate::Error::Vm`] when the VM stage fails.
    pub fn resume(&mut self) -> Result<()> {
        self.vm.as_mut().ok_or(Error::SessionStopped)?.resume()?;
        Ok(())
    }

    /// Stop the VM and keep the session.
    ///
    /// The guest process table is destroyed. The per-VM directory stays until
    /// the session is dropped or [`VmSession::delete`] is called. Volume
    /// changes are not saved; use [`crate::Cakwe::run`] or
    /// [`crate::Cakwe::run_image`] for a job that persists them.
    /// # Errors
    ///
    /// Returns [`crate::Error::AgentNotStarted`] when the guest does not start the agent.
    /// Returns [`crate::Error::DataUnmount`] when the guest cannot unmount a data disk.
    /// Returns [`crate::Error::Vm`] when the VM stage fails.
    pub fn stop(&mut self) -> Result<()> {
        let unmount = self.unmount_data();
        let stopped = match self.vm.take() {
            Some(vm) => Ok(vm.stop()?),
            None => Ok(()),
        };
        unmount.and(stopped)
    }

    /// Stop the VM and remove its directory.
    /// # Errors
    ///
    /// Returns the errors that [`VmSession::stop`] returns.
    pub fn delete(mut self) -> Result<()> {
        self.stop()
    }

    /// Save the attached volumes to the store.
    ///
    /// The function is for the manager's recipe after a successful job. It
    /// requires a stopped or paused VM so that every volume is quiescent.
    pub(crate) fn save_volumes(&self) -> Result<()> {
        if self.volumes.is_empty() {
            return Ok(());
        }

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(Error::Runtime)?;

        runtime.block_on(async {
            for volume in &self.volumes {
                volume
                    .cache
                    .save(&volume.path)
                    .await
                    .map_err(|source| Error::VolumeSave {
                        volume: volume.name.clone(),
                        source,
                    })?;
            }
            Ok::<(), Error>(())
        })
    }
}

/// Unmount every volume in reverse order, returning the first failure.
fn unmount_all(vm: &Vm, mounted: &[&VolumeMount]) -> Result<()> {
    let mut failure = None;

    for mount in mounted.iter().rev().copied() {
        match agent_step(vm, &volume::unmount_step(mount), mount.volume.as_str()) {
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
    let mut step = Step::new(volume::AGENT).arg("stats");
    for path in paths {
        step = step.arg(path);
    }
    step.timeout(volume::TOOL_TIMEOUT)
}

/// Build the guest reset-peaks step.
fn reset_peaks_step() -> Step {
    Step::new(volume::AGENT)
        .arg("reset-peaks")
        .timeout(volume::TOOL_TIMEOUT)
}

/// Fetch one guest snapshot with the agent stats command.
///
/// The agent prints one JSON object to standard output.
/// The host parses that byte stream as internal data transport.
/// # Errors
///
/// Returns [`crate::Error::AgentNotStarted`] when the guest does not start the agent.
/// Returns [`crate::Error::MonitorSnapshot`] when the agent output is not one JSON object.
/// Returns [`crate::Error::MonitorSnapshotExit`] when the agent exits with an error code.
/// Returns [`crate::Error::Vm`] when the VM stage fails.
/// Returns [`crate::Error::ReaderPanicked`] when an output reader thread stops early.
fn fetch_snapshot(vm: &Vm, paths: &[String]) -> Result<GuestSnapshot> {
    let result = agent_step(vm, &stats_step(paths), "monitor")?;
    if result.code != 0 || result.timed_out {
        return Err(Error::MonitorSnapshotExit {
            code: result.code,
            detail: detail(&result.stderr),
        });
    }
    serde_json::from_slice(&result.stdout).map_err(Error::MonitorSnapshot)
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

/// A stop flag with a timed wait for the sampler thread.
struct StopFlag {
    stopped: Mutex<bool>,
    changed: Condvar,
}

impl StopFlag {
    /// Create a clear stop flag.
    fn new() -> Arc<Self> {
        Arc::new(Self {
            stopped: Mutex::new(false),
            changed: Condvar::new(),
        })
    }

    /// Wait for one interval. Return `true` when the stop call happened.
    fn wait_interval(&self, interval: Duration) -> bool {
        let Ok(guard) = self.stopped.lock() else {
            return true;
        };
        if *guard {
            return true;
        }
        match self.changed.wait_timeout(guard, interval) {
            Ok((guard, _)) => *guard,
            Err(_) => true,
        }
    }

    /// Set the stop flag and wake the sampler thread.
    fn stop(&self) {
        if let Ok(mut guard) = self.stopped.lock() {
            *guard = true;
        }
        self.changed.notify_all();
    }
}

/// One running intra-step sampler thread.
struct Sampler {
    stop: Arc<StopFlag>,
    handle: Option<std::thread::JoinHandle<MonitorAccumulator>>,
}

impl Drop for Sampler {
    fn drop(&mut self) {
        // Stop the thread and join the handle on every exit path.
        self.stop.stop();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Start the intra-step sampler on a second controller handle.
///
/// Return `None` when the second handle or the request cannot start.
/// A `None` result never changes the step result.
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
    let exec_request = request(&command(&SessionEnv::default(), &stats_step(paths)).ok()?);
    let owned_paths = paths.to_vec();
    let stop = StopFlag::new();
    let thread_stop = stop.clone();
    let handle = std::thread::spawn(move || {
        let mut monitor = MonitorAccumulator::new(session_started_at, allocation);
        monitor.begin_step(step_name, step_started_at, owned_paths);
        loop {
            if thread_stop.wait_interval(SAMPLE_INTERVAL) {
                break;
            }
            match exec_capture_with(&controller, &exec_request, SAMPLE_TIMEOUT) {
                Ok(capture) if capture.code == 0 && !capture.timed_out => {
                    if let Ok(snapshot) = serde_json::from_slice::<GuestSnapshot>(&capture.stdout) {
                        let sample = monitor.record(snapshot, Instant::now());
                        if let Some(sink) = &sink {
                            sink(&sample);
                        }
                    }
                }
                _ => {}
            }
        }
        monitor
    });
    Some(Sampler {
        stop,
        handle: Some(handle),
    })
}

/// Stop the sampler, join the thread, and merge the sampled data.
fn stop_sampler(sampler: Option<Sampler>, monitor: &mut MonitorAccumulator) {
    let Some(mut sampler) = sampler else {
        return;
    };
    sampler.stop.stop();
    if let Some(handle) = sampler.handle.take()
        && let Ok(other) = handle.join()
    {
        monitor.merge_from(other);
    }
}

/// Run one agent command, and report a failed start as a typed error.
///
/// A timeout is a [`StepResult`] with `timed_out` set, not an error. An error
/// here means the guest did not start the process.
fn agent_step(vm: &Vm, step: &Step, disk: &str) -> Result<StepResult> {
    // Agent steps carry no variables of their own. The empty session layer
    // keeps this path identical to a step with no job variables: the agent
    // receives only the default `PATH`.
    let command = command(&SessionEnv::default(), step)?;
    run_step(vm, step, &command).map_err(|error| Error::AgentNotStarted {
        disk: disk.to_owned(),
        program: step.program.clone(),
        source: vm_error_source(error),
    })
}

/// Return the VM error for one run failure.
///
/// A VM failure keeps its original error. A local failure becomes an I/O
/// error with the same message.
fn vm_error_source(error: Error) -> cakwe_vm::Error {
    match error {
        Error::Vm(source) => source,
        Error::Io(source) => source.into(),
        other => std::io::Error::other(other.to_string()).into(),
    }
}

/// Build the error for a failed mount.
fn mount_error(mount: &VolumeMount, result: &StepResult) -> Error {
    Error::VolumeMount {
        volume: mount.volume.clone(),
        path: mount.path.clone(),
        code: result.code,
        detail: detail(&result.stderr),
    }
}

/// Build the error for a failed unmount.
fn unmount_error(mount: &VolumeMount, result: &StepResult) -> Error {
    Error::VolumeUnmount {
        volume: mount.volume.clone(),
        path: mount.path.clone(),
        code: result.code,
        detail: detail(&result.stderr),
    }
}

/// Unmount every data disk in reverse order, returning the first failure.
fn unmount_data_all(vm: &Vm, mounted: &[&AttachedData]) -> Result<()> {
    let mut failure = None;

    for entry in mounted.iter().rev().copied() {
        match agent_step(vm, &data::unmount_step(entry), entry.name.as_str()) {
            Ok(result) if result.code == 0 => {}
            Ok(result) => {
                if failure.is_none() {
                    failure = Some(data_unmount_error(entry, &result));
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

/// Build the error for a failed data mount.
fn data_mount_error(data: &AttachedData, result: &StepResult) -> Error {
    Error::DataMount {
        disk: data.name.clone(),
        path: data.mount.path.clone(),
        code: result.code,
        detail: detail(&result.stderr),
    }
}

/// Build the error for a failed data unmount.
fn data_unmount_error(data: &AttachedData, result: &StepResult) -> Error {
    Error::DataUnmount {
        disk: data.name.clone(),
        path: data.mount.path.clone(),
        code: result.code,
        detail: detail(&result.stderr),
    }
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
        // Drop unmounts each data disk and then stops the VM. One unmount
        // can wait up to the 30 second agent timeout. The stop can wait up
        // to the VM shutdown timeout. Call `stop` first to observe errors.
        let _ = self.unmount_data();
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
fn run_step(vm: &Vm, step: &Step, command: &Command) -> Result<StepResult> {
    let (stdout_reader, stdout_writer) = std::io::pipe()?;
    let (stderr_reader, stderr_writer) = std::io::pipe()?;

    #[cfg(unix)]
    let mut process = vm.exec(
        &request(command),
        None,
        stdout_writer.as_fd(),
        stderr_writer.as_fd(),
    )?;
    #[cfg(windows)]
    let mut process = vm.exec(
        &request(command),
        None,
        Box::new(stdout_writer),
        Box::new(stderr_writer),
    )?;

    // The controller duplicates the descriptors, so the parent must drop its
    // copies to let the reader threads see EOF.
    #[cfg(unix)]
    {
        drop(stdout_writer);
        drop(stderr_writer);
    }

    let stdout = Capture::new();
    let stderr = Capture::new();
    let stdout_thread = std::thread::spawn({
        let capture = stdout.clone();
        move || read_into(stdout_reader, capture)
    });
    let stderr_thread = std::thread::spawn({
        let capture = stderr.clone();
        move || read_into(stderr_reader, capture)
    });

    let exit = match step.timeout {
        Some(timeout) => process.wait_timeout(timeout)?,
        None => GuestExit::Exited(process.wait()?),
    };

    if exit.timed_out() {
        // A killed step can leave descendants holding the pipes open. Stop the
        // readers and return the captured prefix instead of joining a thread
        // that may never see EOF.
        stdout.stop();
        stderr.stop();
    } else {
        join_reader(stdout_thread)?;
        join_reader(stderr_thread)?;
    }

    Ok(StepResult {
        program: step.program.clone(),
        code: exit.code(),
        timed_out: exit.timed_out(),
        stdout: stdout.snapshot()?,
        stderr: stderr.snapshot()?,
        stdout_truncated: stdout.truncated(),
        stderr_truncated: stderr.truncated(),
    })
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
/// Returns [`crate::Error::InvalidEnvironmentVariableName`] when a variable
/// name is not valid.
/// Returns [`crate::Error::InvalidEnvironmentVariableValue`] when a variable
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
/// Returns [`crate::Error::InvalidEnvironmentVariableName`] when a variable
/// name is not valid.
/// Returns [`crate::Error::InvalidEnvironmentVariableValue`] when a variable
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
/// Returns [`crate::Error::InvalidEnvironmentVariableName`] when the name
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
        Err(Error::InvalidEnvironmentVariableName(name.to_owned()))
    }
}

/// Check that `value` can travel in one `NAME=value` string to the guest.
///
/// A NUL byte ends the C string in the guest. The check rejects the value
/// here so the caller gets a typed error, not a failed process start.
///
/// # Errors
///
/// Returns [`crate::Error::InvalidEnvironmentVariableValue`] when the value
/// contains a NUL byte.
fn validate_environment_value(name: &str, value: &str) -> Result<()> {
    if value.contains('\0') {
        Err(Error::InvalidEnvironmentVariableValue {
            name: name.to_owned(),
        })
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
    if let Some(cwd) = &command.cwd {
        request = request.cwd(cwd);
    }

    request
}

/// Output captured from one guest stream.
///
/// The buffer is shared so a timed-out step can return its captured prefix
/// without waiting for the reader thread to observe EOF.
struct Capture {
    bytes: Mutex<Vec<u8>>,
    stopped: AtomicBool,
    truncated: AtomicBool,
}

impl Capture {
    /// Create an empty capture.
    fn new() -> Arc<Self> {
        Arc::new(Self {
            bytes: Mutex::new(Vec::new()),
            stopped: AtomicBool::new(false),
            truncated: AtomicBool::new(false),
        })
    }

    /// Append one chunk up to the capture cap.
    fn push(&self, chunk: &[u8]) -> std::io::Result<()> {
        let mut bytes = self
            .bytes
            .lock()
            .map_err(|_| std::io::Error::other("the capture lock is poisoned"))?;
        let room = MAX_CAPTURE_BYTES.saturating_sub(bytes.len());
        let kept = room.min(chunk.len());
        bytes.extend_from_slice(&chunk[..kept]);
        if kept < chunk.len() {
            self.truncated.store(true, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Return `true` when the cap dropped bytes.
    fn truncated(&self) -> bool {
        self.truncated.load(Ordering::Relaxed)
    }

    /// Return a copy of the captured bytes.
    fn snapshot(&self) -> Result<Vec<u8>> {
        self.bytes
            .lock()
            .map(|bytes| bytes.clone())
            .map_err(|_| Error::Io(std::io::Error::other("the capture lock is poisoned")))
    }

    /// Stop appending new chunks.
    fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
    }
}

/// Read a guest stream into `capture` until EOF or a stop request.
fn read_into(mut reader: impl Read, capture: Arc<Capture>) -> std::io::Result<()> {
    let mut buffer = [0_u8; 8192];

    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 || capture.stopped.load(Ordering::Relaxed) {
            return Ok(());
        }
        capture.push(&buffer[..read])?;
    }
}

/// Join a reader thread.
fn join_reader(handle: std::thread::JoinHandle<std::io::Result<()>>) -> Result<()> {
    match handle.join() {
        Ok(result) => Ok(result?),
        Err(_) => Err(Error::ReaderPanicked),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let step = Step::new("/bin/sh").arg("-c").arg("true");

        let command = command(&SessionEnv::default(), &step)?;

        assert_eq!(command.program, "/bin/sh");
        assert_eq!(command.argv, ["/bin/sh", "-c", "true"]);
        assert_eq!(command.env, [format!("PATH={DEFAULT_PATH}")]);
        assert_eq!(command.cwd, None);
        Ok(())
    }

    #[test]
    fn bare_program_names_resolve_through_the_shell() -> Result<()> {
        let step = Step::new("echo").arg("hello").arg("a b").arg("$HOME");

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
            let step = Step::new(program).arg("x");

            let command = command(&SessionEnv::default(), &step)?;

            assert_eq!(command.program, program, "program {program:?}");
            assert_eq!(command.argv, [program, "x"], "program {program:?}");
        }
        Ok(())
    }

    #[test]
    fn command_keeps_a_user_path_and_other_variables() -> Result<()> {
        let step = Step::new("/bin/echo")
            .env("PATH", "/custom/bin")
            .env("LANG", "C");

        let command = command(&SessionEnv::default(), &step)?;

        assert_eq!(command.env, ["PATH=/custom/bin", "LANG=C"]);
        Ok(())
    }

    #[test]
    fn command_passes_the_working_directory() -> Result<()> {
        let step = Step::new("pwd").cwd("/work");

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
        let first = Step::new("/bin/true").env_unset("ONLY_IMAGE");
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
        let step = Step::new("/bin/true").env("FOO", "step").env("FOO", "last");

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
        let first = Step::new("/bin/true").env("FOO", "step").env_unset("PATH");
        let second = Step::new("/bin/true").env("BAR", "removed-next");
        let third = Step::new("/bin/true").env_unset("FOO");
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
        let step = Step::new("/bin/true").env_unset("FOO").env_unset("PATH");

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
            let step = Step::new("/bin/true").env(name, "x");

            assert!(
                matches!(command(&SessionEnv::default(), &step), Err(Error::InvalidEnvironmentVariableName(invalid)) if invalid == name),
                "name {name:?}"
            );
        }
    }

    #[test]
    fn command_rejects_an_invalid_unset_name() {
        let step = Step::new("/bin/true").env_unset("A=B");

        assert!(matches!(
            command(&SessionEnv::default(), &step),
            Err(Error::InvalidEnvironmentVariableName(invalid)) if invalid == "A=B"
        ));
    }

    #[test]
    fn command_rejects_an_invalid_session_name() {
        let session = session_env(&[("A=B", "x")], &[]);
        let step = Step::new("/bin/true");

        assert!(matches!(
            command(&session, &step),
            Err(Error::InvalidEnvironmentVariableName(invalid)) if invalid == "A=B"
        ));
    }

    #[test]
    fn command_rejects_a_value_with_a_nul_byte() {
        let step = Step::new("/bin/true").env("FOO", "a\0b");

        assert!(matches!(
            command(&SessionEnv::default(), &step),
            Err(Error::InvalidEnvironmentVariableValue { name }) if name == "FOO"
        ));
    }

    #[test]
    fn stopped_flag_reports_stop_without_waiting() {
        let flag = StopFlag::new();
        flag.stop();
        assert!(
            flag.wait_interval(std::time::Duration::from_secs(60)),
            "a stopped flag must return at once"
        );
    }

    #[test]
    fn reads_a_stream() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let capture = Capture::new();
        read_into(b"hello".as_slice(), capture.clone())?;
        assert_eq!(capture.snapshot()?, b"hello");
        Ok(())
    }

    #[test]
    fn the_capture_caps_bytes_and_marks_truncation()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let capture = Capture::new();
        let input = vec![b'x'; MAX_CAPTURE_BYTES + 10];
        read_into(input.as_slice(), capture.clone())?;
        assert_eq!(capture.snapshot()?.len(), MAX_CAPTURE_BYTES);
        assert!(capture.truncated());
        Ok(())
    }

    #[test]
    fn a_poisoned_capture_reports_an_error() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let capture = Capture::new();
        let holder = capture.clone();
        let handle = std::thread::spawn(move || {
            let _guard = holder.bytes.lock();
            let values: Vec<u8> = Vec::new();
            let _value = values[0];
        });
        assert!(handle.join().is_err());
        assert!(matches!(capture.snapshot(), Err(Error::Io(_))));
        assert!(capture.push(b"x").is_err());
        Ok(())
    }

    #[test]
    fn a_stopped_capture_discards_new_chunks() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let capture = Capture::new();
        capture.stop();
        read_into(b"hello".as_slice(), capture.clone())?;
        assert!(capture.snapshot()?.is_empty());
        Ok(())
    }
}
