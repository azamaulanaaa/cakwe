//! One booted VM that the caller controls.
//!
//! [`VmSession`] owns the VM and its per-VM directory. The methods are
//! blocking, because the guest control protocol is synchronous. Call them on a
//! blocking thread, or give one session to one worker thread and send it
//! commands over a channel.

use std::io::Read;
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use runner_vm::{ExecRequest, GuestExit, Vm, VmState};

use super::data::{self, AttachedData};
use super::volume::{self, AttachedVolume};
use crate::error::{Error, Result};
use crate::job::{Step, StepResult, VolumeMount};
use crate::resource::{ImageId, VmId, VmStatus};

/// The `PATH` given to a step that does not set one.
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// The maximum captured bytes for one stream.
///
/// The reader keeps draining the stream past the cap. It drops the extra
/// bytes. The step result marks the stream as truncated.
pub(crate) const MAX_CAPTURE_BYTES: usize = 1024 * 1024;

/// A running VM and the directory that holds its disks.
///
/// The session is created by [`crate::RunnerManager::boot`]. Dropping it stops
/// the VM when it is still running and removes the per-VM directory.
///
/// Drop can block for a long time. Drop unmounts each mounted data disk.
/// One unmount waits up to the agent timeout of 30 seconds. Drop then stops
/// the VM. The stop waits up to the shutdown timeout before it kills the
/// worker. Call [`VmSession::stop`] first to observe errors from these steps.
/// Drop ignores errors from the unmount and stop steps.
///
/// A step that declares volumes mounts them for its duration, including when it
/// fails or times out. Mounting runs the injected agent at `/.runner/agent` in
/// the guest, so an image needs no shell and no mount tools. A distroless image
/// works because every base image contains the agent.
///
/// Data disks are mounted when the session starts, and they stay mounted until
/// `stop` or `delete`. A data disk is read-only by default, and `DataMount`
/// can request a writable private copy. The manager never saves a data disk, so
/// a session cannot change the stored data.
///
/// A manual session does not save volume changes: `stop` and `delete` discard
/// them. The recipes [`crate::RunnerManager::run`] and
/// [`crate::RunnerManager::run_image`] save the volumes after a successful job.
pub struct VmSession {
    id: VmId,
    image: ImageId,
    vm: Option<Vm>,
    volumes: Vec<AttachedVolume>,
    data: Vec<AttachedData>,
    data_mounted: bool,
    _directory: tempfile::TempDir,
}

impl VmSession {
    /// Create a session around a running VM and mount its data disks.
    pub(crate) fn new(
        id: VmId,
        image: ImageId,
        vm: Vm,
        directory: tempfile::TempDir,
        volumes: Vec<AttachedVolume>,
        data: Vec<AttachedData>,
    ) -> Result<Self> {
        let mut session = Self {
            id,
            image,
            vm: Some(vm),
            volumes,
            data,
            data_mounted: false,
            _directory: directory,
        };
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

    /// Run one step and capture its output.
    ///
    /// The call blocks until the process exits or its timeout expires. A
    /// timeout kills the step process and returns [`StepResult::timed_out`].
    ///
    /// Every volume that the step declares is mounted first and unmounted
    /// afterwards, in reverse order, even when the step fails or times out.
    /// # Errors
    ///
    /// Returns [`crate::Error::SessionStopped`] when the session has stopped.
    /// Returns [`crate::Error::InvalidMountPath`] when a mount path is not valid.
    /// Returns [`crate::Error::VolumeNotAttached`] when a volume is not attached.
    /// Returns [`crate::Error::AgentNotStarted`] when the guest does not start the agent.
    /// Returns [`crate::Error::VolumeMount`] when the guest cannot mount a volume.
    /// Returns [`crate::Error::VolumeUnmount`] when the guest cannot unmount a volume.
    /// Returns [`crate::Error::Io`] when a file operation fails.
    /// Returns [`crate::Error::Vm`] when the VM stage fails.
    /// Returns [`crate::Error::ReaderPanicked`] when an output reader thread stops early.
    pub fn exec(&mut self, step: &Step) -> Result<StepResult> {
        let vm = self.vm.as_ref().ok_or(Error::SessionStopped)?;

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
                    return Err(error);
                }
            };
            if result.code != 0 {
                let _ = unmount_all(vm, &mounted);
                return Err(mount_error(mount, &result));
            }
            mounted.push(mount);
        }

        let result = run_step(vm, step);
        let unmounted = unmount_all(vm, &mounted);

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
    /// changes are not saved; use [`crate::RunnerManager::run`] or
    /// [`crate::RunnerManager::run_image`] for a job that persists them.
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

/// Run one agent command, and report a failed start as a typed error.
///
/// A timeout is a [`StepResult`] with `timed_out` set, not an error. An error
/// here means the guest did not start the process.
fn agent_step(vm: &Vm, step: &Step, disk: &str) -> Result<StepResult> {
    run_step(vm, step).map_err(|error| Error::AgentNotStarted {
        disk: disk.to_owned(),
        program: step.program.clone(),
        source: vm_error_source(error),
    })
}

/// Return the VM error for one run failure.
///
/// A VM failure keeps its original error. A local failure becomes an I/O
/// error with the same message.
fn vm_error_source(error: Error) -> runner_vm::Error {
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
fn run_step(vm: &Vm, step: &Step) -> Result<StepResult> {
    let (stdout_reader, stdout_writer) = std::io::pipe()?;
    let (stderr_reader, stderr_writer) = std::io::pipe()?;

    let mut process = vm.exec(
        &request(step),
        None,
        stdout_writer.as_fd(),
        stderr_writer.as_fd(),
    )?;

    // The controller duplicates the descriptors, so the parent must drop its
    // copies to let the reader threads see EOF.
    drop(stdout_writer);
    drop(stderr_writer);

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
fn command(step: &Step) -> Command {
    let mut argv = Vec::with_capacity(step.args.len() + 1);
    argv.push(step.program.clone());
    argv.extend(step.args.iter().cloned());

    let mut env = Vec::with_capacity(step.env.len() + 1);
    if !step.env.iter().any(|(name, _)| name == "PATH") {
        env.push(format!("PATH={DEFAULT_PATH}"));
    }
    for (name, value) in &step.env {
        env.push(format!("{name}={value}"));
    }

    Command {
        argv,
        env,
        cwd: step.cwd.clone(),
    }
}

/// Build the guest request for one step.
fn request(step: &Step) -> ExecRequest {
    let command = command(step);
    let mut request = ExecRequest::new(&step.program);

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

    #[test]
    fn command_puts_the_program_first() {
        let step = Step::new("/bin/sh").arg("-c").arg("true");

        let command = command(&step);

        assert_eq!(command.argv, ["/bin/sh", "-c", "true"]);
        assert_eq!(command.env, [format!("PATH={DEFAULT_PATH}")]);
        assert_eq!(command.cwd, None);
    }

    #[test]
    fn command_keeps_a_user_path_and_other_variables() {
        let step = Step::new("/bin/echo")
            .env("PATH", "/custom/bin")
            .env("LANG", "C");

        let command = command(&step);

        assert_eq!(command.env, ["PATH=/custom/bin", "LANG=C"]);
    }

    #[test]
    fn command_passes_the_working_directory() {
        let step = Step::new("pwd").cwd("/work");

        assert_eq!(command(&step).cwd.as_deref(), Some("/work"));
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
