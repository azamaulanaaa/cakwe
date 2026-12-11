//! Build, boot, and control a supervised job VM.

use std::io::{Read, Write};
#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[cfg(unix)]
use krun_init_blob::Process;

use crate::config::{VmBuilder, VmConfig};
use crate::console::ConsoleOutput;
use crate::control::Control;
use crate::error::{Error, Result};
use crate::exec::{ExecRequest, OutputSink, OutputStream};
use crate::state::VmState;
use crate::worker::{CONFIG_ENV, STATUS_ENV, WORKER_ENV};

/// Guest signal numbers.
///
/// Signals go to the Linux guest init, so the numbers are the guest's,
/// not the host C library's. The values match Linux (and libkrun's guest).
pub(crate) const SIGINT: i32 = 2;
/// Guest signal numbers. See [`SIGINT`].
pub(crate) const SIGKILL: i32 = 9;
/// Guest signal numbers. See [`SIGINT`].
pub(crate) const SIGTERM: i32 = 15;

/// How long to wait between startup status checks.
const STARTUP_POLL: Duration = Duration::from_millis(2);

/// How long one cancellable wait sleeps before it rechecks the
/// deadline and the cancel flag. Short sleeps keep cancellation
/// prompt without busy-waiting on the completion channel.
const WAIT_POLL: Duration = Duration::from_millis(50);

/// A running job VM.
///
/// The VM runs in a supervised worker process. The parent owns the worker's
/// stdin, the guest controller, and the lifecycle state.
///
/// Dropping a running [`Vm`] kills the worker. Drop then waits for the
/// worker process to exit. Drop does not send `SIGTERM`. Drop does not use
/// the shutdown timeout. Call [`Vm::stop`] first for a graceful shutdown.
/// The graceful stop sends `SIGTERM`. It waits up to the shutdown timeout.
/// It then kills the worker when the timeout expires.
pub struct Vm {
    controller: crate::Controller,
    child: Child,
    command: ChildStdin,
    state: VmState,
    shutdown_timeout: Duration,
    vcpus: u8,
    memory_mib: u32,
    control_socket: PathBuf,
    control_timeout: Duration,
    _network_proxy: Option<crate::network_proxy::NetworkProxy>,
}

impl Vm {
    /// Start a supervised VM from `config`.
    ///
    /// The current executable is re-executed in worker mode. The binary must
    /// dispatch [`crate::worker_main`] when [`crate::is_worker`] is true.
    ///
    /// The call returns as soon as the worker has built the VMM. A worker that
    /// fails during startup reports the error instead of blocking the caller
    /// for the whole control timeout.
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidVcpus`] when the vCPU count is zero.
    /// Returns [`crate::Error::InvalidMemory`] when the memory is zero.
    /// Returns [`crate::Error::EmptyIdle`] when the idle command is empty.
    /// Returns [`crate::Error::InvalidTimeout`] when a timeout is too large.
    /// Returns [`crate::Error::MissingRootDisk`] when the root disk is not a file.
    /// Returns [`crate::Error::MissingDisk`] when an attached disk is not a file.
    /// Returns [`crate::Error::DiskIdEmpty`] when a disk id is empty.
    /// Returns [`crate::Error::DiskIdIsRoot`] when a disk id names the root disk.
    /// Returns [`crate::Error::DuplicateDiskId`] when a disk id repeats.
    /// Returns [`crate::Error::NonUtf8Path`] when a path is not valid UTF-8.
    /// Returns [`crate::Error::Io`] when a file operation fails.
    /// Returns [`crate::Error::Config`] when the worker config cannot be written.
    /// Returns [`crate::Error::WorkerSpawn`] when the worker cannot start.
    /// Returns [`crate::Error::MissingWorkerStdin`] when worker stdin is unavailable.
    /// Returns [`crate::Error::WorkerStartup`] when the worker reports a startup failure.
    /// Returns [`crate::Error::WorkerExitedBeforeStart`] when the worker exits first.
    /// Returns [`crate::Error::StartupTimeout`] when the worker stays silent.
    /// Returns [`crate::Error::MissingNetworkProxy`] when guest networking is
    /// enabled and no network proxy binary exists.
    /// Returns [`crate::Error::InvalidNetworkSocketPath`] when the network proxy socket path exceeds the host address limit.
    /// Returns [`crate::Error::NetworkProxySpawn`] when the network proxy binary does not start.
    /// Returns [`crate::Error::NetworkProxyExited`] when the network proxy exits first.
    /// Returns [`crate::Error::NetworkProxyStartupTimeout`] when the network proxy socket does not appear in time.
    /// Returns [`crate::Error::Control`] when the control channel cannot open.
    pub fn start(config: &VmConfig) -> Result<Self> {
        config.validate()?;

        // An enabled network spawns the guest network proxy first.
        // The worker then attaches virtio-net backed by the proxy
        // socket. The guard lives in the returned VM and kills the
        // proxy when the VM stops or drops.
        let mut network_proxy = None;
        let mut proxied_config = None;
        if config.network.is_enabled() {
            let proxy = crate::network_proxy::NetworkProxy::spawn(config.network_proxy.as_deref())?;
            let mut owned = config.clone();
            owned.network_socket = Some(proxy.socket_path().to_path_buf());
            proxied_config = Some(owned);
            network_proxy = Some(proxy);
        }
        let config: &VmConfig = proxied_config.as_ref().unwrap_or(config);

        let socket = match &config.control {
            Control::UnixSocket(path) => path_str(path)?.to_owned(),
        };
        let control_timeout = config.control_timeout;
        u32::try_from(control_timeout.as_millis())
            .map_err(|_| Error::InvalidTimeout(control_timeout))?;
        let shutdown_timeout = config.shutdown_timeout;
        let json = serde_json::to_vec(&config)?;

        let config_file = tempfile::NamedTempFile::new()?;
        std::fs::write(config_file.path(), json)?;
        let status_file = tempfile::NamedTempFile::new()?;

        let executable = std::env::current_exe()?;
        let mut command_builder = Command::new(executable);
        command_builder
            .env(WORKER_ENV, "1")
            .env(CONFIG_ENV, config_file.path())
            .env(STATUS_ENV, status_file.path())
            .stdin(Stdio::piped())
            .stdout(console_stdio(config.console.stdout_output())?)
            .stderr(console_stdio(config.console.stderr_output())?);
        for directory in &config.library_dirs {
            prepend_loader_search_path(&mut command_builder, directory);
        }
        let mut child = command_builder.spawn().map_err(Error::WorkerSpawn)?;

        let Some(command) = child.stdin.take() else {
            stop_worker(&mut child);
            return Err(Error::MissingWorkerStdin);
        };

        let deadline = Instant::now() + control_timeout;
        if let Err(error) = await_ready(status_file.path(), control_timeout, &mut child) {
            stop_worker(&mut child);
            return Err(error);
        }

        // Readiness means the worker has already read both files.
        drop(config_file);
        drop(status_file);

        // The timeout is validated above, so the remaining budget fits.
        let remaining = deadline.saturating_duration_since(Instant::now());
        let remaining_ms = u32::try_from(remaining.as_millis()).unwrap_or(u32::MAX);
        let controller = match crate::Controller::open(&socket, remaining_ms) {
            Ok(controller) => controller,
            Err(error) => {
                stop_worker(&mut child);
                return Err(error.into());
            }
        };

        Ok(Self {
            controller,
            child,
            command,
            state: VmState::Running,
            shutdown_timeout,
            vcpus: config.vcpus,
            memory_mib: config.memory_mib,
            control_socket: PathBuf::from(&socket),
            control_timeout,
            _network_proxy: network_proxy,
        })
    }

    /// Return the current lifecycle state.
    pub fn state(&self) -> VmState {
        self.state
    }

    /// Return the guest controller.
    pub fn controller(&self) -> &crate::Controller {
        &self.controller
    }

    /// Open a new controller handle for the same guest.
    ///
    /// Each operation on a controller opens a new connection.
    /// One guest serves any number of controllers.
    /// # Errors
    ///
    /// Returns [`crate::Error::NonUtf8Path`] when the socket path is not valid UTF-8.
    /// Returns [`crate::Error::InvalidTimeout`] when the timeout is too large.
    /// Returns [`crate::Error::Control`] when the control channel cannot open.
    pub fn open_additional_controller(&self) -> Result<crate::Controller> {
        let path = path_str(&self.control_socket)?;
        let timeout_ms = u32::try_from(self.control_timeout.as_millis())
            .map_err(|_| Error::InvalidTimeout(self.control_timeout))?;
        Ok(crate::Controller::open(path, timeout_ms)?)
    }

    /// Return the number of vCPUs in the running VM.
    pub fn vcpus(&self) -> u8 {
        self.vcpus
    }

    /// Return the guest memory in MiB in the running VM.
    pub fn memory_mib(&self) -> u32 {
        self.memory_mib
    }

    /// Return the guest memory in bytes in the running VM.
    pub fn memory_bytes(&self) -> u64 {
        u64::from(self.memory_mib).saturating_mul(1024 * 1024)
    }

    /// Freeze the guest network proxy process, when one runs.
    ///
    /// Guest networking stops while the proxy stays frozen. The guest
    /// keeps its address. The call does nothing when the VM runs
    /// without a network proxy.
    /// # Errors
    ///
    /// Returns [`crate::Error::Io`] when the freeze call fails.
    pub fn freeze_network_proxy(&self) -> Result<()> {
        match &self._network_proxy {
            Some(proxy) => proxy.freeze(),
            None => Ok(()),
        }
    }

    /// Resume the guest network proxy process after
    /// [`Self::freeze_network_proxy`].
    ///
    /// The call does nothing when the VM runs without a network proxy.
    /// # Errors
    ///
    /// Returns [`crate::Error::Io`] when the resume call fails.
    pub fn resume_network_proxy(&self) -> Result<()> {
        match &self._network_proxy {
            Some(proxy) => proxy.resume(),
            None => Ok(()),
        }
    }

    /// Start a guest process with pipe stdio.
    ///
    /// The returned [`GuestProcess`] carries a signal pipe. Use
    /// [`GuestProcess::signaler`] from another thread to deliver `SIGINT` or
    /// another signal while [`GuestProcess::wait`] is running.
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidState`] when the VM is not running.
    /// Returns [`crate::Error::SignalWrite`] when the signal pipe fails.
    /// Returns [`crate::Error::Control`] when the guest control channel fails.
    #[cfg(unix)]
    pub fn exec(
        &self,
        request: &ExecRequest,
        stdin: Option<BorrowedFd<'_>>,
        stdout: BorrowedFd<'_>,
        stderr: BorrowedFd<'_>,
    ) -> Result<GuestProcess> {
        self.ensure(VmState::Running, "running")?;

        let (signals, sender) = UnixStream::pair().map_err(Error::SignalWrite)?;
        let process = self
            .controller
            .exec_pipes(&request.to_upstream(), stdin, stdout, stderr)?;

        Ok(GuestProcess {
            process,
            signals,
            sender,
            waited: false,
        })
    }

    /// Start a guest process with pipe stdio.
    ///
    /// The returned [`GuestProcess`] carries a signal channel. Use
    /// [`GuestProcess::signaler`] from another thread to deliver `SIGINT` or
    /// another signal while [`GuestProcess::wait`] is running. Windows has
    /// no `poll(2)` over pipe handles, so the stdio streams are owned
    /// `Read`/`Write` objects instead of borrowed descriptors.
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidState`] when the VM is not running.
    /// Returns [`crate::Error::SignalWrite`] when the signal channel fails.
    /// Returns [`crate::Error::Control`] when the guest control channel fails.
    #[cfg(windows)]
    pub fn exec(
        &self,
        request: &ExecRequest,
        stdin: Option<Box<dyn Read + Send>>,
        stdout: Box<dyn Write + Send>,
        stderr: Box<dyn Write + Send>,
    ) -> Result<GuestProcess> {
        self.ensure(VmState::Running, "running")?;

        let (signal_tx, signal_rx) = std::sync::mpsc::channel::<u8>();
        let process = self.controller.exec_pipes(request, stdin, stdout, stderr)?;

        Ok(GuestProcess {
            process,
            signal_tx,
            signal_rx: Some(signal_rx),
            waited: false,
        })
    }

    /// Run `request` and capture the exit code and the stdio.
    ///
    /// The options bound the wait and select the output sink. A
    /// deadline expiry or a set cancel flag kills the guest
    /// process with `SIGKILL`; the capture then reports
    /// [`ExecCapture::timed_out`] or [`ExecCapture::cancelled`].
    /// Descendants of a killed process are not signalled, so a
    /// shell that already forked a child can leave that child
    /// running; the VM remains the backstop for cleanup.
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidState`] when the VM is not running.
    /// Returns [`crate::Error::SignalWrite`] when the signal pipe fails.
    /// Returns [`crate::Error::Control`] when the guest control channel fails.
    /// Returns [`crate::Error::Io`] when a stream operation fails.
    pub fn exec_capture_with_output(
        &self,
        request: &ExecRequest,
        options: CaptureOptions<'_>,
    ) -> Result<ExecCapture> {
        self.ensure(VmState::Running, "running")?;
        exec_capture_with_output(&self.controller, request, options)
    }

    /// Deliver `signal` to the guest's idle workload.
    ///
    /// This stops the VM when the idle workload handles the signal. To signal a
    /// step process, use [`GuestProcess::signal`] instead.
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidState`] when the VM has stopped.
    /// Returns [`crate::Error::Control`] when the guest control channel fails.
    pub fn signal_entrypoint(&self, signal: i32) -> Result<()> {
        self.check_live("running or paused")?;
        Ok(self.controller.signal_entrypoint(signal)?)
    }

    /// Check that the guest entrypoint is alive.
    ///
    /// The check sends signal 0 through the guest control channel. The guest
    /// init answers it only after it has mounted the standard filesystems,
    /// pivoted to the block root, and started the entrypoint. No guest binary is
    /// executed, so the check also works for images without a shell.
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidState`] when the VM has stopped.
    /// Returns [`crate::Error::Control`] when the guest control channel fails.
    pub fn probe(&self) -> Result<()> {
        self.check_live("running or paused")?;
        Ok(self.controller.signal_entrypoint(0)?)
    }

    /// Pause the live VM.
    ///
    /// This stops the guest vCPUs but keeps the worker process and guest RAM
    /// alive. It does not create a durable checkpoint. If the worker exits or
    /// the host reboots, the paused state is lost.
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidState`] when the VM is not running.
    /// Returns [`crate::Error::Io`] when the worker command write fails.
    pub fn pause(&mut self) -> Result<()> {
        self.ensure(VmState::Running, "running")?;
        self.write_command("pause")?;
        self.state = VmState::Paused;
        Ok(())
    }

    /// Resume a live-paused VM.
    ///
    /// This continues the same worker process. It does not restore a durable
    /// checkpoint.
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidState`] when the VM is not paused.
    /// Returns [`crate::Error::Io`] when the worker command write fails.
    pub fn resume(&mut self) -> Result<()> {
        self.ensure(VmState::Paused, "paused")?;
        self.write_command("resume")?;
        self.state = VmState::Running;
        Ok(())
    }

    /// Signal the idle workload, then wait for the worker to exit.
    ///
    /// If the worker does not exit within the configured shutdown timeout, it
    /// is killed.
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidState`] when the VM has stopped.
    /// Returns [`crate::Error::Io`] when the worker wait fails.
    /// Returns [`crate::Error::WorkerExit`] when the worker exits with an error.
    pub fn stop(mut self) -> Result<()> {
        self.check_live("running or paused")?;

        if self.state == VmState::Paused {
            let _ = self.write_command("resume");
            self.state = VmState::Running;
        }

        let _ = self.controller.signal_entrypoint(SIGTERM);
        let result = self.shutdown();
        self.state = VmState::Stopped;
        result
    }

    /// Wait for the worker to exit without sending a signal.
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidState`] when the VM has stopped.
    /// Returns [`crate::Error::Io`] when the worker wait fails.
    /// Returns [`crate::Error::WorkerExit`] when the worker exits with an error.
    pub fn wait(mut self) -> Result<()> {
        self.check_live("running or paused")?;
        let result = self.wait_for_worker();
        self.state = VmState::Stopped;
        result
    }

    /// Ensure the VM is in `expected`.
    fn ensure(&self, expected: VmState, name: &'static str) -> Result<()> {
        if self.state == expected {
            Ok(())
        } else {
            Err(Error::InvalidState {
                expected: name,
                actual: self.state,
            })
        }
    }

    /// Check that the VM has not stopped.
    fn check_live(&self, name: &'static str) -> Result<()> {
        if self.state == VmState::Stopped {
            Err(Error::InvalidState {
                expected: name,
                actual: self.state,
            })
        } else {
            Ok(())
        }
    }

    /// Send a worker command.
    fn write_command(&mut self, command: &str) -> Result<()> {
        self.command.write_all(command.as_bytes())?;
        self.command.write_all(b"\n")?;
        self.command.flush()?;
        Ok(())
    }

    /// Stop the worker with a bounded grace period, then kill it.
    fn shutdown(&mut self) -> Result<()> {
        let deadline = Instant::now() + self.shutdown_timeout;

        loop {
            if let Some(status) = self.child.try_wait()? {
                return check_status(status);
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        let _ = self.child.kill();
        let status = self.child.wait()?;
        check_status(status)
    }

    /// Wait for the worker without killing it.
    fn wait_for_worker(&mut self) -> Result<()> {
        let status = self.child.wait()?;
        check_status(status)
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        // Drop kills the worker and waits for the reap. It sends no
        // `SIGTERM` and it uses no shutdown timeout. Call `Vm::stop` first
        // for a graceful guest shutdown.
        if self.state != VmState::Stopped {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

impl VmBuilder {
    /// Build the configuration and start the supervised VM.
    /// # Errors
    ///
    /// Returns [`crate::Error::MissingControl`] when no control endpoint is set.
    /// Returns the errors that [`Vm::start`] returns.
    pub fn start(self) -> Result<Vm> {
        let config = self.build()?;
        Vm::start(&config)
    }
}

/// Boot a VM, run `session`, and shut the VM down.
///
/// This is a convenience wrapper around [`Vm::start`]. The session receives a
/// [`crate::Controller`] for the guest. When the session returns, [`run`] signals the
/// idle workload, which stops the VM.
///
/// The function blocks until the VM exits. Call it from a dedicated thread if
/// the caller must remain responsive.
/// # Errors
///
/// Returns the errors that [`Vm::start`] returns.
/// Returns the error that the session returns.
/// Returns the errors that [`Vm::stop`] returns after a successful session.
pub fn run<T>(
    config: &VmConfig,
    session: impl FnOnce(&crate::Controller) -> Result<T>,
) -> Result<T> {
    let vm = Vm::start(config)?;
    let result = session(vm.controller());
    let stopped = vm.stop();

    match result {
        Ok(value) => {
            stopped?;
            Ok(value)
        }
        Err(error) => {
            let _ = stopped;
            Err(error)
        }
    }
}

/// Wait for the worker's startup status.
///
/// The worker writes one line to the status file. A line is only final once it
/// ends with a newline, so a partially written file is retried.
fn await_ready(path: &Path, timeout: Duration, child: &mut Child) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(line) = completed_status(path)? {
            return parse_ready(&line);
        }

        if let Some(status) = child.try_wait()? {
            return Err(Error::WorkerExitedBeforeStart(status));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::StartupTimeout(timeout));
        }
        std::thread::sleep(remaining.min(STARTUP_POLL));
    }
}

/// Return the status line if the worker finished writing it.
fn completed_status(path: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) if text.ends_with('\n') => Ok(Some(text.trim().to_owned())),
        Ok(_) => Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Interpret the startup status line.
fn parse_ready(line: &str) -> Result<()> {
    const STARTUP_CODE: &str = "vm.worker_startup";

    if line == "ready" {
        return Ok(());
    }
    if let Some(rest) = line.strip_prefix("failed ")
        && let Some((code, message)) = rest.split_once(": ")
    {
        return Err(Error::WorkerStartup {
            code: code.to_owned(),
            message: message.to_owned(),
        });
    }
    if let Some(reason) = line.strip_prefix("failed: ") {
        return Err(Error::WorkerStartup {
            code: STARTUP_CODE.to_owned(),
            message: reason.to_owned(),
        });
    }
    Err(Error::WorkerStartup {
        code: STARTUP_CODE.to_owned(),
        message: format!("unexpected startup status: {line}"),
    })
}

/// Kill and reap a worker that could not start.
fn stop_worker(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Check a worker exit status.
fn check_status(status: ExitStatus) -> Result<()> {
    if status.success() {
        Ok(())
    } else {
        Err(Error::WorkerExit(status))
    }
}

/// Convert a console destination into a worker stdio handle.
fn console_stdio(output: &ConsoleOutput) -> Result<Stdio> {
    match output {
        ConsoleOutput::Inherit => Ok(Stdio::inherit()),
        ConsoleOutput::Null => Ok(Stdio::null()),
        ConsoleOutput::File(path) => {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)?;
            Ok(Stdio::from(file))
        }
    }
}

/// A process started in the guest.
///
/// Signal delivery happens while [`wait`](GuestProcess::wait) is running.
/// Clone a [`Signaler`] from another thread to deliver a signal.
pub struct GuestProcess {
    #[cfg(unix)]
    process: Process,
    #[cfg(windows)]
    process: crate::winclient::Process,
    #[cfg(unix)]
    signals: UnixStream,
    #[cfg(unix)]
    sender: UnixStream,
    #[cfg(windows)]
    signal_tx: std::sync::mpsc::Sender<u8>,
    #[cfg(windows)]
    signal_rx: Option<std::sync::mpsc::Receiver<u8>>,
    waited: bool,
}

impl GuestProcess {
    /// Return the guest PID.
    pub fn pid(&self) -> i32 {
        self.process.pid()
    }

    /// Return a cloneable handle for sending signals.
    /// # Errors
    ///
    /// Returns [`crate::Error::SignalWrite`] when the signal pipe cannot be cloned.
    pub fn signaler(&self) -> Result<Signaler> {
        #[cfg(unix)]
        let sender = self.sender.try_clone().map_err(Error::SignalWrite)?;
        #[cfg(windows)]
        let sender = self.signal_tx.clone();
        Ok(Signaler { sender })
    }

    /// Send `signal` to this process.
    ///
    /// The signal is delivered while [`wait`](Self::wait) runs.
    /// # Errors
    ///
    /// Returns [`crate::Error::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::Error::InvalidSignal`] when the signal is outside 0 to 255.
    /// Returns [`crate::Error::SignalWrite`] when the signal pipe fails.
    pub fn signal(&self, signal: i32) -> Result<()> {
        if self.waited {
            return Err(Error::AlreadyWaited);
        }
        #[cfg(unix)]
        write_signal(&self.sender, signal)?;
        #[cfg(windows)]
        write_signal(&self.signal_tx, signal)?;
        Ok(())
    }

    /// Send `SIGINT` to this process.
    /// # Errors
    ///
    /// Returns [`crate::Error::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::Error::InvalidSignal`] when the signal is outside 0 to 255.
    /// Returns [`crate::Error::SignalWrite`] when the signal pipe fails.
    pub fn interrupt(&self) -> Result<()> {
        self.signal(SIGINT)
    }

    /// Send `SIGTERM` to this process.
    /// # Errors
    ///
    /// Returns [`crate::Error::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::Error::InvalidSignal`] when the signal is outside 0 to 255.
    /// Returns [`crate::Error::SignalWrite`] when the signal pipe fails.
    pub fn terminate(&self) -> Result<()> {
        self.signal(SIGTERM)
    }

    /// Send `SIGKILL` to this process.
    /// # Errors
    ///
    /// Returns [`crate::Error::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::Error::InvalidSignal`] when the signal is outside 0 to 255.
    /// Returns [`crate::Error::SignalWrite`] when the signal pipe fails.
    pub fn kill(&self) -> Result<()> {
        self.signal(SIGKILL)
    }

    /// Relay stdio and wait for the process to exit.
    ///
    /// Returns the shell-style exit code: the exit status, or `128 + signal`
    /// when the guest process was killed by a signal.
    /// # Errors
    ///
    /// Returns [`crate::Error::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::Error::Control`] when the guest control channel fails.
    pub fn wait(&mut self) -> Result<i32> {
        if self.waited {
            return Err(Error::AlreadyWaited);
        }
        self.waited = true;
        #[cfg(unix)]
        {
            Ok(self.process.wait(Some(self.signals.as_fd()))?)
        }
        #[cfg(windows)]
        {
            Ok(self.process.wait(self.signal_rx.take())?)
        }
    }

    /// Relay stdio and wait for the process, killing it after `timeout`.
    ///
    /// The process receives `SIGKILL` when the deadline expires. Its
    /// descendants are not signalled, so a shell that already forked a child
    /// can leave that child running; the VM remains the backstop for cleanup.
    ///
    /// The function consumes the process: after a timeout the guest process is
    /// gone and cannot be waited for again.
    /// # Errors
    ///
    /// Returns [`crate::Error::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::Error::SignalWrite`] when the signal pipe fails.
    /// Returns [`crate::Error::InvalidSignal`] when the kill signal is outside 0 to 255.
    /// Returns [`crate::Error::Control`] when the guest control channel fails.
    /// Returns [`crate::Error::WaitTaskEnded`] when the wait task ends without a status.
    pub fn wait_timeout(self, timeout: Duration) -> Result<GuestExit> {
        self.wait_with_options(WaitOptions::new().timeout(timeout))
    }

    /// Relay stdio and wait for the process under `options`.
    ///
    /// The process receives `SIGKILL` when the deadline in
    /// `options` expires or when the caller sets the cancel flag
    /// in `options`. Its descendants are not signalled, so a
    /// shell that already forked a child can leave that child
    /// running; the VM remains the backstop for cleanup.
    ///
    /// The function consumes the process: after a kill the guest
    /// process is gone and cannot be waited for again.
    /// # Errors
    ///
    /// Returns [`crate::Error::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::Error::SignalWrite`] when the signal pipe fails.
    /// Returns [`crate::Error::InvalidSignal`] when the kill signal is outside 0 to 255.
    /// Returns [`crate::Error::Control`] when the guest control channel fails.
    /// Returns [`crate::Error::WaitTaskEnded`] when the wait task ends without a status.
    pub fn wait_with_options(self, options: WaitOptions<'_>) -> Result<GuestExit> {
        if self.waited {
            return Err(Error::AlreadyWaited);
        }

        let signaler = self.signaler()?;
        #[cfg(unix)]
        let GuestProcess {
            mut process,
            signals,
            ..
        } = self;
        #[cfg(windows)]
        let GuestProcess {
            mut process,
            signal_rx,
            ..
        } = self;
        let (sender, receiver) = std::sync::mpsc::channel();

        #[cfg(unix)]
        std::thread::spawn(move || {
            let result = process.wait(Some(signals.as_fd()));
            let _ = sender.send(result);
        });
        #[cfg(windows)]
        std::thread::spawn(move || {
            let result = process.wait(signal_rx);
            let _ = sender.send(result);
        });

        let started = Instant::now();
        loop {
            match receiver.recv_timeout(options.slice(started)) {
                Ok(result) => return Ok(GuestExit::Exited(result?)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    // The process may have exited between the check and
                    // the kill. Prefer its real exit code over an ESRCH
                    // failure.
                    if let Ok(result) = receiver.try_recv() {
                        return Ok(GuestExit::Exited(result?));
                    }
                    let cancelled = options.is_cancelled();
                    let expired = options.is_expired(started);
                    if cancelled || expired {
                        signaler.kill()?;
                        let result = receiver.recv().map_err(Error::WaitTaskEnded)?;
                        return Ok(if cancelled {
                            GuestExit::Cancelled(result?)
                        } else {
                            GuestExit::TimedOut(result?)
                        });
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return match receiver.recv() {
                        Err(source) => Err(Error::WaitTaskEnded(source)),
                        Ok(result) => Ok(GuestExit::Exited(result?)),
                    };
                }
            }
        }
    }
}

/// The captured result of one guest process.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExecCapture {
    /// The shell-style exit code.
    pub code: i32,
    /// Return `true` when the deadline expired.
    pub timed_out: bool,
    /// Return `true` when the caller cancelled the wait.
    ///
    /// The capture holds the output produced before the kill. The
    /// code is the killed process exit code.
    pub cancelled: bool,
    /// The captured standard output.
    pub stdout: Vec<u8>,
    /// The captured standard error.
    pub stderr: Vec<u8>,
    /// The run dropped standard output past the capture cap.
    pub stdout_truncated: bool,
    /// The run dropped standard error past the capture cap.
    pub stderr_truncated: bool,
}

/// Bounds for one guest process wait.
///
/// Start with [`WaitOptions::new`] and chain the setters. The
/// default waits with no deadline and no cancel flag.
#[derive(Clone, Copy, Debug, Default)]
pub struct WaitOptions<'a> {
    timeout: Option<Duration>,
    cancel: Option<&'a AtomicBool>,
}

impl<'a> WaitOptions<'a> {
    /// Create the default options: no deadline and no cancel flag.
    pub fn new() -> Self {
        Self::default()
    }

    /// Kill the process when `timeout` expires.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Kill the process when the caller sets `flag`.
    pub fn cancel(mut self, flag: &'a AtomicBool) -> Self {
        self.cancel = Some(flag);
        self
    }

    /// Return `true` when the caller set the cancel flag.
    fn is_cancelled(&self) -> bool {
        self.cancel.is_some_and(|flag| flag.load(Ordering::SeqCst))
    }

    /// Return `true` when the deadline from `started` expired.
    fn is_expired(&self, started: Instant) -> bool {
        self.timeout.is_some_and(|limit| started.elapsed() >= limit)
    }

    /// Return the next sleep slice before the deadline check.
    fn slice(&self, started: Instant) -> Duration {
        match self.timeout {
            Some(limit) => WAIT_POLL.min(limit.saturating_sub(started.elapsed())),
            None => WAIT_POLL,
        }
    }
}

/// Options for one captured guest run.
///
/// Start with [`CaptureOptions::new`] and chain the setters. The
/// default waits with no deadline and no cancel flag, and
/// captures with no output sink.
#[derive(Clone, Default)]
pub struct CaptureOptions<'a> {
    wait: WaitOptions<'a>,
    sink: Option<OutputSink>,
}

impl<'a> CaptureOptions<'a> {
    /// Create the default options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Kill the process when `timeout` expires.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.wait.timeout = Some(timeout);
        self
    }

    /// Kill the process when the caller sets `flag`.
    pub fn cancel(mut self, flag: &'a AtomicBool) -> Self {
        self.wait.cancel = Some(flag);
        self
    }

    /// Send each kept output chunk to `sink` during the run.
    pub fn sink(mut self, sink: OutputSink) -> Self {
        self.sink = Some(sink);
        self
    }
}

impl std::fmt::Debug for CaptureOptions<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CaptureOptions")
            .field("wait", &self.wait)
            .field("sink", &self.sink.is_some())
            .finish()
    }
}

/// The maximum captured bytes for one stream in one capture run.
const MAX_CAPTURE_BYTES: usize = 1024 * 1024;

/// Run `request` on `controller` and capture the exit code and the stdio.
///
/// The function uses the given controller handle only.
/// The caller can run the function on a thread that owns a second handle.
/// Each exec operation opens a new guest connection.
/// # Errors
///
/// Returns [`crate::Error::SignalWrite`] when the signal pipe fails.
/// Returns [`crate::Error::Control`] when the guest control channel fails.
/// Returns [`crate::Error::Io`] when a stream operation fails.
pub fn exec_capture_with(
    controller: &crate::Controller,
    request: &ExecRequest,
    timeout: Duration,
) -> Result<ExecCapture> {
    exec_capture_with_output(controller, request, CaptureOptions::new().timeout(timeout))
}

/// Run `request` on `controller` and capture the exit code and the stdio.
///
/// The options bound the wait and select the output sink. A
/// deadline expiry or a set cancel flag kills the guest process
/// with `SIGKILL`; the capture then reports
/// [`ExecCapture::timed_out`] or [`ExecCapture::cancelled`].
/// The function uses the given controller handle only.
/// The caller can run the function on a thread that owns a second handle.
/// Each exec operation opens a new guest connection.
/// # Errors
///
/// Returns [`crate::Error::SignalWrite`] when the signal pipe fails.
/// Returns [`crate::Error::Control`] when the guest control channel fails.
/// Returns [`crate::Error::Io`] when a stream operation fails.
pub fn exec_capture_with_output(
    controller: &crate::Controller,
    request: &ExecRequest,
    options: CaptureOptions<'_>,
) -> Result<ExecCapture> {
    let CaptureOptions { wait, sink } = options;
    let (stdout_reader, stdout_writer) = std::io::pipe()?;
    let (stderr_reader, stderr_writer) = std::io::pipe()?;

    #[cfg(unix)]
    let process = start_with_controller(
        controller,
        request,
        stdout_writer.as_fd(),
        stderr_writer.as_fd(),
    )?;
    #[cfg(windows)]
    let process = start_with_controller(
        controller,
        request,
        Box::new(stdout_writer),
        Box::new(stderr_writer),
    )?;

    #[cfg(unix)]
    {
        drop(stdout_writer);
        drop(stderr_writer);
    }

    let stdout = Capture::new();
    let stderr = Capture::new();
    let stdout_sink = sink.clone();
    let stdout_thread = std::thread::spawn({
        let capture = stdout.clone();
        move || read_capture(stdout_reader, capture, OutputStream::Stdout, stdout_sink)
    });
    let stderr_thread = std::thread::spawn({
        let capture = stderr.clone();
        move || read_capture(stderr_reader, capture, OutputStream::Stderr, sink)
    });

    let exit = process.wait_with_options(wait)?;
    if exit.timed_out() || exit.cancelled() {
        // A killed process can leave descendants that hold the pipes open.
        // The readers stop at the next chunk. The call returns the prefix.
        stdout.stop();
        stderr.stop();
    } else {
        join_capture(stdout_thread)?;
        join_capture(stderr_thread)?;
    }

    Ok(ExecCapture {
        code: exit.code(),
        timed_out: exit.timed_out(),
        cancelled: exit.cancelled(),
        stdout: stdout.snapshot()?,
        stderr: stderr.snapshot()?,
        stdout_truncated: stdout.truncated(),
        stderr_truncated: stderr.truncated(),
    })
}

/// Start one guest process on `controller` with pipe stdio.
#[cfg(unix)]
fn start_with_controller(
    controller: &crate::Controller,
    request: &ExecRequest,
    stdout: BorrowedFd<'_>,
    stderr: BorrowedFd<'_>,
) -> Result<GuestProcess> {
    let (signals, sender) = UnixStream::pair().map_err(Error::SignalWrite)?;
    let process = controller.exec_pipes(&request.to_upstream(), None, stdout, stderr)?;
    Ok(GuestProcess {
        process,
        signals,
        sender,
        waited: false,
    })
}

/// Start one guest process on `controller` with pipe stdio.
#[cfg(windows)]
fn start_with_controller(
    controller: &crate::Controller,
    request: &ExecRequest,
    stdout: Box<dyn Write + Send>,
    stderr: Box<dyn Write + Send>,
) -> Result<GuestProcess> {
    let (signal_tx, signal_rx) = std::sync::mpsc::channel::<u8>();
    let process = controller.exec_pipes(request, None, stdout, stderr)?;
    Ok(GuestProcess {
        process,
        signal_tx,
        signal_rx: Some(signal_rx),
        waited: false,
    })
}

/// Output captured from one guest stream during one capture run.
///
/// The buffer is shared so a timed-out run can return its captured prefix
/// without waiting for the reader thread to observe the end of the stream.
struct Capture {
    bytes: std::sync::Mutex<Vec<u8>>,
    stopped: AtomicBool,
    truncated: AtomicBool,
}

impl Capture {
    /// Create an empty capture.
    fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            bytes: std::sync::Mutex::new(Vec::new()),
            stopped: AtomicBool::new(false),
            truncated: AtomicBool::new(false),
        })
    }

    /// Append one chunk up to the capture cap. Return the kept count.
    /// The cap drops extra bytes.
    fn push(&self, chunk: &[u8]) -> std::io::Result<usize> {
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
        Ok(kept)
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

    /// Stop the reader at the next chunk.
    fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
    }
}

/// Read one guest stream into `capture` until the stream ends or a stop
/// request arrives. The sink in `sink` receives each kept chunk.
fn read_capture(
    mut reader: impl Read,
    capture: std::sync::Arc<Capture>,
    stream: OutputStream,
    sink: Option<OutputSink>,
) -> std::io::Result<()> {
    let mut buffer = [0_u8; 8192];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 || capture.stopped.load(Ordering::Relaxed) {
            return Ok(());
        }
        let kept = capture.push(&buffer[..read])?;
        if kept > 0
            && let Some(sink) = &sink
        {
            sink(stream, &buffer[..kept]);
        }
    }
}

/// Join one capture reader thread.
fn join_capture(handle: std::thread::JoinHandle<std::io::Result<()>>) -> Result<()> {
    match handle.join() {
        Ok(result) => Ok(result?),
        Err(_) => Err(Error::Io(std::io::Error::other(
            "the capture reader thread stopped",
        ))),
    }
}

/// The outcome of waiting for a guest process with a deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GuestExit {
    /// The process exited before the deadline.
    Exited(i32),
    /// The deadline expired and the process was killed.
    TimedOut(i32),
    /// The cancel flag ended the wait and the process was killed.
    Cancelled(i32),
}

impl GuestExit {
    /// Return the shell-style exit code.
    pub fn code(self) -> i32 {
        match self {
            Self::Exited(code) | Self::TimedOut(code) | Self::Cancelled(code) => code,
        }
    }

    /// Return `true` when the deadline expired.
    pub fn timed_out(self) -> bool {
        matches!(self, Self::TimedOut(_))
    }

    /// Return `true` when the cancel flag ended the wait.
    pub fn cancelled(self) -> bool {
        matches!(self, Self::Cancelled(_))
    }
}

/// A cloneable handle for signaling a [`GuestProcess`].
pub struct Signaler {
    #[cfg(unix)]
    sender: UnixStream,
    #[cfg(windows)]
    sender: std::sync::mpsc::Sender<u8>,
}

impl Signaler {
    /// Send `signal` to the process.
    /// # Errors
    ///
    /// Returns [`crate::Error::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::Error::InvalidSignal`] when the signal is outside 0 to 255.
    /// Returns [`crate::Error::SignalWrite`] when the signal pipe fails.
    pub fn signal(&self, signal: i32) -> Result<()> {
        write_signal(&self.sender, signal)
    }

    /// Send `SIGINT` to the process.
    /// # Errors
    ///
    /// Returns [`crate::Error::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::Error::InvalidSignal`] when the signal is outside 0 to 255.
    /// Returns [`crate::Error::SignalWrite`] when the signal pipe fails.
    pub fn interrupt(&self) -> Result<()> {
        self.signal(SIGINT)
    }

    /// Send `SIGTERM` to the process.
    /// # Errors
    ///
    /// Returns [`crate::Error::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::Error::InvalidSignal`] when the signal is outside 0 to 255.
    /// Returns [`crate::Error::SignalWrite`] when the signal pipe fails.
    pub fn terminate(&self) -> Result<()> {
        self.signal(SIGTERM)
    }

    /// Send `SIGKILL` to the process.
    /// # Errors
    ///
    /// Returns [`crate::Error::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::Error::InvalidSignal`] when the signal is outside 0 to 255.
    /// Returns [`crate::Error::SignalWrite`] when the signal pipe fails.
    pub fn kill(&self) -> Result<()> {
        self.signal(SIGKILL)
    }
}

/// Write one signal number to the process signal pipe.
#[cfg(unix)]
fn write_signal(mut stream: &UnixStream, signal: i32) -> Result<()> {
    let signal = u8::try_from(signal).map_err(|_| Error::InvalidSignal(signal))?;
    stream.write_all(&[signal]).map_err(Error::SignalWrite)
}

/// Write one signal number to the process signal channel.
#[cfg(windows)]
fn write_signal(sender: &std::sync::mpsc::Sender<u8>, signal: i32) -> Result<()> {
    let signal = u8::try_from(signal).map_err(|_| Error::InvalidSignal(signal))?;
    sender.send(signal).map_err(|_| {
        Error::SignalWrite(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "the guest process signal channel is closed",
        ))
    })
}

/// Return a path as UTF-8.
fn path_str(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Error::NonUtf8Path(path.to_owned()))
}

/// Put `dir` first on the worker child's loader search path.
///
/// A runtime library can load by bare soname, so the application directory
/// must win the search: `LD_LIBRARY_PATH` on Linux, `DYLD_LIBRARY_PATH`
/// on macOS, and `PATH` on Windows
/// (LoadLibrary searches PATH after the executable directory, and the
/// worker is a re-exec of this executable, whose directory normally
/// holds no libkrunfw.dll).
fn prepend_loader_search_path(command: &mut Command, dir: &Path) {
    #[cfg(all(unix, not(target_os = "macos")))]
    let (key, separator) = ("LD_LIBRARY_PATH", ":");
    #[cfg(target_os = "macos")]
    let (key, separator) = ("DYLD_LIBRARY_PATH", ":");
    #[cfg(windows)]
    let (key, separator) = ("PATH", ";");

    let value = match std::env::var_os(key) {
        Some(existing) if !existing.is_empty() => {
            format!("{}{separator}{}", dir.display(), existing.to_string_lossy())
        }
        _ => dir.display().to_string(),
    };
    command.env(key, value);
}

#[cfg(all(test, unix))]
mod tests {
    use std::io::Read;

    use super::*;

    fn status_file(
        text: &str,
    ) -> std::result::Result<tempfile::NamedTempFile, Box<dyn std::error::Error>> {
        let file = tempfile::NamedTempFile::new()?;
        std::fs::write(file.path(), text)?;
        Ok(file)
    }

    fn sleeping_child() -> std::io::Result<Child> {
        Command::new("sh")
            .arg("-c")
            .arg("exec sleep 30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
    }

    fn stop(child: &mut Child) {
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn accepts_the_ready_status() {
        assert!(parse_ready("ready").is_ok());
    }

    #[test]
    fn guest_exit_cancelled_reports_code_and_kind() {
        let exit = GuestExit::Cancelled(137);
        assert_eq!(exit.code(), 137);
        assert!(exit.cancelled(), "a cancelled exit must report cancelled");
        assert!(
            !exit.timed_out(),
            "a cancelled exit must not report timed out"
        );
        assert!(
            !GuestExit::TimedOut(137).cancelled(),
            "a timed out exit must not report cancelled"
        );
        assert!(
            !GuestExit::Exited(0).cancelled(),
            "an exited process must not report cancelled"
        );
    }

    #[test]
    fn reports_the_worker_failure_code_and_reason() {
        assert!(matches!(
            parse_ready("failed vm.krun: no /dev/kvm"),
            Err(Error::WorkerStartup { code, message })
                if code == "vm.krun" && message == "no /dev/kvm"
        ));
    }

    #[test]
    fn accepts_the_old_failure_status() {
        assert!(matches!(
            parse_ready("failed: no /dev/kvm"),
            Err(Error::WorkerStartup { message, .. }) if message == "no /dev/kvm"
        ));
    }

    #[test]
    fn rejects_an_unknown_status() {
        assert!(matches!(
            parse_ready("starting"),
            Err(Error::WorkerStartup { .. })
        ));
    }

    #[test]
    fn waits_for_the_trailing_newline() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let partial = status_file("rea")?;
        assert!(completed_status(partial.path())?.is_none());

        let complete = status_file("ready\n")?;
        assert_eq!(completed_status(complete.path())?.as_deref(), Some("ready"));
        Ok(())
    }

    #[test]
    fn returns_when_the_worker_reports_ready() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let file = status_file("ready\n")?;
        let mut child = sleeping_child()?;

        let result = await_ready(file.path(), Duration::from_secs(5), &mut child);
        stop(&mut child);

        assert!(result.is_ok());
        Ok(())
    }

    #[test]
    fn reports_a_worker_startup_failure() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let file = status_file("failed vm.krun: no /dev/kvm\n")?;
        let mut child = sleeping_child()?;

        let result = await_ready(file.path(), Duration::from_secs(5), &mut child);
        stop(&mut child);

        assert!(matches!(result, Err(Error::WorkerStartup { .. })));
        Ok(())
    }

    #[test]
    fn times_out_when_the_worker_is_silent() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let file = tempfile::NamedTempFile::new()?;
        let mut child = sleeping_child()?;

        let result = await_ready(file.path(), Duration::from_millis(20), &mut child);
        stop(&mut child);

        assert!(matches!(result, Err(Error::StartupTimeout(_))));
        Ok(())
    }

    #[test]
    fn reports_a_worker_that_exits_early() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let file = tempfile::NamedTempFile::new()?;
        let mut child = Command::new("sh")
            .arg("-c")
            .arg("exit 3")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;

        let result = await_ready(file.path(), Duration::from_secs(5), &mut child);
        let _ = child.wait();

        assert!(matches!(result, Err(Error::WorkerExitedBeforeStart(_))));
        Ok(())
    }

    #[test]
    fn reports_a_timeout() {
        assert_eq!(GuestExit::Exited(0).code(), 0);
        assert!(!GuestExit::Exited(0).timed_out());
        assert_eq!(GuestExit::TimedOut(137).code(), 137);
        assert!(GuestExit::TimedOut(137).timed_out());
    }

    #[test]
    fn writes_signal_bytes() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (mut reader, writer) = UnixStream::pair()?;
        write_signal(&writer, SIGINT)?;

        let mut byte = [0_u8; 1];
        reader.read_exact(&mut byte)?;
        assert_eq!(byte[0], SIGINT as u8);
        Ok(())
    }

    #[test]
    fn rejects_signal_outside_the_wire_range() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let (_reader, writer) = UnixStream::pair()?;
        assert!(matches!(
            write_signal(&writer, 300),
            Err(Error::InvalidSignal(300))
        ));
        Ok(())
    }

    /// A reader that returns few bytes on each read call.
    struct SmallReader {
        /// The bytes to return.
        data: &'static [u8],
        /// The next byte position.
        position: usize,
    }

    impl Read for SmallReader {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let room = buffer.len().min(2);
            let end = (self.position + room).min(self.data.len());
            let count = end - self.position;
            buffer[..count].copy_from_slice(&self.data[self.position..end]);
            self.position = end;
            Ok(count)
        }
    }

    #[test]
    fn capture_reader_sends_chunks_to_the_sink()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::sync::Mutex;

        let chunks = std::sync::Arc::new(Mutex::new(Vec::new()));
        let recorded = chunks.clone();
        let sink: OutputSink = std::sync::Arc::new(move |stream, bytes| {
            if let Ok(mut chunks) = recorded.lock() {
                chunks.push((stream, bytes.to_vec()));
            }
        });
        let capture = Capture::new();
        let reader = SmallReader {
            data: b"hello",
            position: 0,
        };

        read_capture(reader, capture.clone(), OutputStream::Stderr, Some(sink))?;

        assert_eq!(capture.snapshot()?, b"hello");
        let chunks = chunks
            .lock()
            .map_err(|_| "the chunk lock must stay valid")?;
        assert_eq!(
            *chunks,
            [
                (OutputStream::Stderr, b"he".to_vec()),
                (OutputStream::Stderr, b"ll".to_vec()),
                (OutputStream::Stderr, b"o".to_vec()),
            ]
        );
        Ok(())
    }

    #[test]
    fn capture_reader_caps_bytes_and_marks_truncation()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sent = std::sync::Arc::new(AtomicUsize::new(0));
        let counted = sent.clone();
        let sink: OutputSink = std::sync::Arc::new(move |_stream, bytes| {
            counted.fetch_add(bytes.len(), Ordering::Relaxed);
        });
        let capture = Capture::new();
        let input = vec![b'x'; MAX_CAPTURE_BYTES + 10];

        read_capture(
            input.as_slice(),
            capture.clone(),
            OutputStream::Stdout,
            Some(sink),
        )?;

        assert_eq!(capture.snapshot()?.len(), MAX_CAPTURE_BYTES);
        assert!(capture.truncated(), "the reader must mark truncation");
        assert_eq!(sent.load(Ordering::Relaxed), MAX_CAPTURE_BYTES);
        Ok(())
    }

    #[test]
    fn a_stopped_capture_discards_new_chunks() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let capture = Capture::new();
        capture.stop();

        read_capture(
            b"hello".as_slice(),
            capture.clone(),
            OutputStream::Stdout,
            None,
        )?;

        assert!(capture.snapshot()?.is_empty());
        Ok(())
    }
}
