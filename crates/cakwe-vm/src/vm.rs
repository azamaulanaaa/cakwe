//! Build, boot, and control a supervised job VM.

use std::io::{Read, Write};
#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd};
#[cfg(unix)]
use std::os::unix::process::CommandExt as _;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
#[cfg(windows)]
use std::os::windows::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::config::{ConfigError, VmBuilder, VmConfig};
use crate::console::ConsoleOutput;
use crate::control::Control;
use crate::process_group::ChildProcess;

/// A result with [`VmError`] as the error type.
pub type Result<T> = std::result::Result<T, VmError>;

/// An error from booting or controlling a VM.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VmError {
    /// The configuration stage returned an error.
    #[error(transparent)]
    Config(#[from] crate::config::ConfigError),

    /// The worker stage returned an error.
    #[error(transparent)]
    Worker(#[from] WorkerError),

    /// The network proxy stage returned an error.
    #[error(transparent)]
    NetworkProxy(#[from] crate::network_proxy::NetworkProxyError),

    /// I/O failed.
    #[error("the VM worker could not read or write a file: {0}")]
    Io(#[from] std::io::Error),
}

impl VmError {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Config(error) => error.code(),
            Self::Worker(error) => error.code(),
            Self::NetworkProxy(error) => error.code(),
            Self::Io(_) => "vm.io",
        }
    }

    /// Return the process exit code for this error.
    ///
    /// Configuration errors use code 2. Other errors use code 1.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Config(error) => error.exit_code(),
            Self::Worker(error) => error.exit_code(),
            Self::NetworkProxy(error) => error.exit_code(),
            Self::Io(_) => 1,
        }
    }
}

/// An error from libkrun.
///
/// The group keeps one stable code (`vm.krun`) for every libkrun
/// failure. Callers match this group first. Callers match the
/// detail variant second.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KrunError {
    /// The payload load failed.
    #[error(transparent)]
    Payload(#[from] krun::PayloadError),
    /// The VM configuration failed.
    #[error(transparent)]
    Configuration(#[from] krun::ConfigurationError),
    /// The VM start failed.
    #[error(transparent)]
    Start(#[from] krun::StartError),
    /// The VM control call failed.
    #[error(transparent)]
    VmControl(#[from] krun::VmControlError),
}

impl KrunError {
    /// Return the stable code for the libkrun error group.
    #[must_use]
    pub fn code(&self) -> &'static str {
        "vm.krun"
    }
}

/// An error from the worker lifecycle.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WorkerError {
    /// The worker standard input is unavailable.
    #[error("the worker standard input is unavailable")]
    MissingWorkerStdin,
    /// The worker configuration path is missing.
    #[error("the worker configuration path is missing")]
    MissingWorkerConfig,
    /// The VM configuration failed validation.
    #[error(transparent)]
    Validation(#[from] crate::config::ConfigError),
    /// The worker configuration could not be serialized or parsed.
    #[error("the VM worker configuration is not valid JSON: {0}")]
    Config(#[from] serde_json::Error),
    /// The worker could not read the guest agent file.
    #[error("the worker could not read the agent file at `{}`: {source}", path.display())]
    ReadAgent {
        /// The agent file path.
        path: PathBuf,
        /// The OS error.
        #[source]
        source: std::io::Error,
    },
    /// The guest agent file is empty.
    #[error("the agent file at `{}` is empty", .0.display())]
    EmptyAgent(PathBuf),
    /// The VM worker could not start.
    #[error("the VM worker could not start: {0}")]
    WorkerSpawn(#[source] std::io::Error),
    /// The guest process signal channel failed.
    #[error("the guest process signal pipe returned an error: {0}")]
    SignalWrite(#[source] std::io::Error),
    /// The signal number does not fit in the control protocol.
    #[error("the signal number {0} is outside the range 0 to 255")]
    InvalidSignal(i32),
    /// The caller already waited for the guest process.
    #[error("the caller already waited for the guest process")]
    AlreadyWaited,
    /// The guest process wait task ended before it sent a status.
    #[error("the guest process wait task ended before it reported a status: {0}")]
    WaitTaskEnded(#[source] std::sync::mpsc::RecvError),
    /// The worker failed while preparing the VM.
    #[error("the VM worker failed during startup with `{code}`: {message}")]
    WorkerStartup {
        /// The stable code from the worker error.
        code: String,
        /// The worker error message.
        message: String,
    },
    /// The worker exited before it reported a startup status.
    #[error("the VM worker exited before it reported that it was ready: {}", exit_status_text(.0))]
    WorkerExitedBeforeStart(ExitStatus),
    /// The worker did not report a startup status in time.
    #[error("the VM worker did not report that it was ready within {} ms", .0.as_millis())]
    StartupTimeout(Duration),
    /// The worker exited unsuccessfully.
    #[error("the VM worker exited with {}", exit_status_text(.0))]
    WorkerExit(ExitStatus),
    /// The libkrun VM failed.
    #[error("libkrun returned an error: {0}")]
    Krun(#[from] KrunError),
    /// The guest control channel failed.
    #[error("the guest control channel returned an error: {0}")]
    Control(#[from] cakwe_protocol::client::ControlError),
    /// The VM is in the wrong state for this operation.
    #[error("the VM is not in the required state: expected {expected}, found {actual}")]
    InvalidState {
        /// The state the operation requires.
        expected: &'static str,
        /// The current state.
        actual: VmState,
    },
    /// I/O failed.
    #[error("the VM worker could not read or write a file: {0}")]
    Io(#[from] std::io::Error),
}

impl WorkerError {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingWorkerStdin => "vm.missing_worker_stdin",
            Self::MissingWorkerConfig => "vm.missing_worker_config",
            Self::Validation(error) => error.code(),
            Self::Config(_) => "vm.config",
            Self::ReadAgent { .. } => "vm.read_agent",
            Self::EmptyAgent(_) => "vm.empty_agent",
            Self::WorkerSpawn(_) => "vm.worker_spawn",
            Self::SignalWrite(_) => "vm.signal_write",
            Self::InvalidSignal(_) => "vm.invalid_signal",
            Self::AlreadyWaited => "vm.already_waited",
            Self::WaitTaskEnded(_) => "vm.wait_task_ended",
            Self::WorkerStartup { .. } => "vm.worker_startup",
            Self::WorkerExitedBeforeStart(_) => "vm.worker_exited_before_start",
            Self::StartupTimeout(_) => "vm.startup_timeout",
            Self::WorkerExit(_) => "vm.worker_exit",
            Self::Krun(error) => error.code(),
            Self::Control(_) => "vm.control",
            Self::InvalidState { .. } => "vm.invalid_state",
            Self::Io(_) => "vm.io",
        }
    }

    /// Return the process exit code for this error.
    ///
    /// The missing worker input, the missing worker configuration,
    /// and the worker configuration parse use code 2. Configuration
    /// validation delegates to [`crate::ConfigError::exit_code`].
    /// Other errors use code 1.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::MissingWorkerStdin | Self::MissingWorkerConfig | Self::Config(_) => 2,
            Self::Validation(error) => error.exit_code(),
            _ => 1,
        }
    }
}

impl From<cakwe_protocol::client::ControlError> for VmError {
    fn from(error: cakwe_protocol::client::ControlError) -> Self {
        Self::Worker(WorkerError::Control(error))
    }
}

impl From<krun::PayloadError> for WorkerError {
    fn from(error: krun::PayloadError) -> Self {
        Self::Krun(KrunError::Payload(error))
    }
}

impl From<krun::ConfigurationError> for WorkerError {
    fn from(error: krun::ConfigurationError) -> Self {
        Self::Krun(KrunError::Configuration(error))
    }
}

impl From<krun::StartError> for WorkerError {
    fn from(error: krun::StartError) -> Self {
        Self::Krun(KrunError::Start(error))
    }
}

impl From<krun::VmControlError> for WorkerError {
    fn from(error: krun::VmControlError) -> Self {
        Self::Krun(KrunError::VmControl(error))
    }
}

/// Format an exit status without Rust debug syntax.
#[cfg(unix)]
pub(crate) fn exit_status_text(status: &ExitStatus) -> String {
    if let Some(signal) = status.signal() {
        format!("signal {signal}")
    } else if let Some(code) = status.code() {
        format!("exit code {code}")
    } else {
        "an unknown status".to_owned()
    }
}

/// Format an exit status without Rust debug syntax.
///
/// Windows has no signal termination for a child process handle in `std`,
/// so only the exit code is reported.
#[cfg(not(unix))]
pub(crate) fn exit_status_text(status: &ExitStatus) -> String {
    if let Some(code) = status.code() {
        format!("exit code {code}")
    } else {
        "an unknown status".to_owned()
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    const fn assert_send<T: Send + 'static + ?Sized>() {}
    assert_send_sync::<VmError>();
    assert_send_sync::<WorkerError>();
    assert_send_sync::<Signaler>();
    assert_send_sync::<GuestProcess>();
    // Vm owns the worker child process handle. A child handle is Send
    // but not Sync.
    assert_send::<Vm>();
};
use crate::exec::{ExecRequest, OutputSink, OutputStream, OwnedOutputSink};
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

/// How long a timed-out wait allows the killed process to report its status.
const KILL_COMPLETION_TIMEOUT: Duration = Duration::from_secs(1);

/// The shell-style exit code of a process killed by `SIGKILL`.
const KILLED_SHELL_CODE: i32 = 128 + SIGKILL;

/// How long the shutdown loop sleeps between worker exit checks.
const SHUTDOWN_POLL: Duration = Duration::from_millis(25);

/// A running job VM.
///
/// The VM runs in a supervised worker process. The parent owns the worker's
/// stdin, the guest controller, and the lifecycle state.
///
/// Dropping a running [`Vm`] kills the worker process group on Unix or the
/// worker process on Windows. Drop then waits for the worker process to
/// exit. Drop does not send `SIGTERM`. Drop does not use the shutdown
/// timeout. Call [`Vm::stop`] first for a graceful shutdown. The graceful
/// stop sends `SIGTERM`. It waits up to the shutdown timeout. It then kills
/// the worker process group on Unix or the worker process on Windows when
/// the timeout expires. Drop also retries cleanup when an earlier stop or
/// wait failed before the worker was reaped.
pub struct Vm {
    controller: crate::Controller,
    child: Child,
    reaped: bool,
    command: ChildStdin,
    state: VmState,
    shutdown_timeout: Duration,
    vcpus: u8,
    memory_mib: u32,
    control_socket: PathBuf,
    control_timeout: Duration,
    _network_proxy: Option<crate::network_proxy::NetworkProxy>,
}

impl std::fmt::Debug for Vm {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Vm").finish_non_exhaustive()
    }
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
    /// Returns [`crate::ConfigError::InvalidVcpus`] when the vCPU count is zero.
    /// Returns [`crate::ConfigError::InvalidMemory`] when the memory is zero.
    /// Returns [`crate::ConfigError::EmptyIdle`] when the idle command is empty.
    /// Returns [`crate::ConfigError::InvalidTimeout`] when a timeout is too large.
    /// Returns [`crate::ConfigError::MissingRootDisk`] when the root disk is not a file.
    /// Returns [`crate::ConfigError::MissingDisk`] when an attached disk is not a file.
    /// Returns [`crate::ConfigError::DiskIdEmpty`] when a disk id is empty.
    /// Returns [`crate::ConfigError::DiskIdIsRoot`] when a disk id names the root disk.
    /// Returns [`crate::ConfigError::DuplicateDiskId`] when a disk id repeats.
    /// Returns [`crate::ConfigError::NonUtf8Path`] when a path is not valid UTF-8.
    /// Returns [`crate::VmError::Io`] when a file operation fails.
    /// Returns [`crate::WorkerError::Config`] when the worker config cannot be written.
    /// Returns [`crate::WorkerError::WorkerSpawn`] when the worker cannot start.
    /// Returns [`crate::WorkerError::MissingWorkerStdin`] when worker stdin is unavailable.
    /// Returns [`crate::WorkerError::WorkerStartup`] when the worker reports a startup failure.
    /// Returns [`crate::WorkerError::WorkerExitedBeforeStart`] when the worker exits first.
    /// Returns [`crate::WorkerError::StartupTimeout`] when the worker stays silent.
    /// Returns [`crate::NetworkProxyError::MissingNetworkProxy`] when guest networking is
    /// enabled and no network proxy binary exists.
    /// Returns [`crate::NetworkProxyError::InvalidNetworkSocketPath`] when the network proxy socket path exceeds the host address limit.
    /// Returns [`crate::NetworkProxyError::NetworkProxySpawn`] when the network proxy binary does not start.
    /// Returns [`crate::NetworkProxyError::NetworkProxyExited`] when the network proxy exits first.
    /// Returns [`crate::NetworkProxyError::NetworkProxyStartupTimeout`] when the network proxy socket does not appear in time.
    /// Returns [`crate::WorkerError::Control`] when the control channel cannot open.
    pub fn start(config: &VmConfig) -> Result<Self> {
        config.validate()?;

        // An enabled network spawns the guest network proxy first.
        // The worker then attaches virtio-net backed by the proxy
        // socket. The guard lives in the returned VM and kills the
        // proxy when the VM stops or drops.
        let mut network_proxy = None;
        let mut proxied_config = None;
        if config.network {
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
            .map_err(|_| ConfigError::InvalidTimeout(control_timeout))?;
        let shutdown_timeout = config.shutdown_timeout;
        let json = serde_json::to_vec(&config).map_err(WorkerError::Config)?;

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
        // The worker runs in its own process group. A terminal
        // Ctrl+C then reaches this process only. This supervisor
        // owns the worker stop decision.
        #[cfg(unix)]
        command_builder.process_group(0);
        #[cfg(windows)]
        command_builder.creation_flags(0x0000_0200);
        let mut child = command_builder.spawn().map_err(WorkerError::WorkerSpawn)?;

        let mut reaped = false;
        let Some(command) = child.stdin.take() else {
            stop_worker(&mut child, &mut reaped);
            return Err(WorkerError::MissingWorkerStdin.into());
        };

        let deadline = Instant::now() + control_timeout;
        if let Err(error) =
            await_ready(status_file.path(), control_timeout, &mut child, &mut reaped)
        {
            stop_worker(&mut child, &mut reaped);
            return Err(error.into());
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
                stop_worker(&mut child, &mut reaped);
                return Err(error.into());
            }
        };

        Ok(Self {
            controller,
            child,
            reaped,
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
    /// Returns [`crate::WorkerError::InvalidState`] when the VM has stopped.
    /// Returns [`crate::ConfigError::NonUtf8Path`] when the socket path is not valid UTF-8.
    /// Returns [`crate::ConfigError::InvalidTimeout`] when the timeout is too large.
    /// Returns [`crate::WorkerError::Control`] when the control channel cannot open.
    pub fn open_additional_controller(&self) -> Result<crate::Controller> {
        self.check_live("running or paused")?;
        let path = path_str(&self.control_socket)?;
        let timeout_ms = u32::try_from(self.control_timeout.as_millis())
            .map_err(|_| ConfigError::InvalidTimeout(self.control_timeout))?;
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
    /// On Unix the call freezes the proxy process group. On Windows it
    /// freezes the proxy process only. Guest networking stops while the
    /// proxy stays frozen. The guest keeps its address. The call does
    /// nothing when the VM runs without a network proxy.
    /// # Errors
    ///
    /// Returns [`crate::VmError::NetworkProxy`] when the freeze call fails.
    pub fn freeze_network_proxy(&self) -> Result<()> {
        match &self._network_proxy {
            Some(proxy) => {
                proxy.freeze()?;
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// Resume the guest network proxy process after
    /// [`Self::freeze_network_proxy`].
    ///
    /// On Unix the call resumes the proxy process group. On Windows it
    /// resumes the proxy process only. The call does nothing when the VM
    /// runs without a network proxy.
    /// # Errors
    ///
    /// Returns [`crate::VmError::NetworkProxy`] when the resume call fails.
    pub fn resume_network_proxy(&self) -> Result<()> {
        match &self._network_proxy {
            Some(proxy) => {
                proxy.resume()?;
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// Start a guest process with pipe stdio.
    ///
    /// The returned [`GuestProcess`] carries a signal channel. Use
    /// [`GuestProcess::signaler`] from another thread to deliver `SIGINT` or
    /// another signal while [`GuestProcess::wait`] is running.
    /// # Errors
    ///
    /// Returns [`crate::WorkerError::InvalidState`] when the VM is not running.
    /// Returns [`crate::WorkerError::Control`] when the guest control channel fails.
    #[cfg(unix)]
    pub fn exec(
        &self,
        request: &ExecRequest,
        stdin: Option<BorrowedFd<'_>>,
        stdout: BorrowedFd<'_>,
        stderr: BorrowedFd<'_>,
    ) -> Result<GuestProcess> {
        self.ensure(VmState::Running, "running")?;

        let stdin: Option<Box<dyn Read + Send>> = match stdin {
            Some(fd) => Some(Box::new(std::fs::File::from(
                fd.try_clone_to_owned()
                    .map_err(|error| WorkerError::Control(error.into()))?,
            ))),
            None => None,
        };
        let stdout: Box<dyn Write + Send> = Box::new(std::fs::File::from(
            stdout
                .try_clone_to_owned()
                .map_err(|error| WorkerError::Control(error.into()))?,
        ));
        let stderr: Box<dyn Write + Send> = Box::new(std::fs::File::from(
            stderr
                .try_clone_to_owned()
                .map_err(|error| WorkerError::Control(error.into()))?,
        ));
        let (signal_tx, signal_rx) = std::sync::mpsc::channel::<u8>();
        let spec = request.to_spec();
        let process = self.controller.exec_pipes(&spec, stdin, stdout, stderr)?;
        let pid = process.pid();

        Ok(GuestProcess {
            process: Some(process),
            signal_tx,
            signal_rx: std::sync::Mutex::new(Some(signal_rx)),
            waited: false,
            streaming: None,
            pid,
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
    /// Returns [`crate::WorkerError::InvalidState`] when the VM is not running.
    /// Returns [`crate::WorkerError::Control`] when the guest control channel fails.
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
        let spec = request.to_spec();
        let process = self.controller.exec_pipes(&spec, stdin, stdout, stderr)?;
        let pid = process.pid();

        Ok(GuestProcess {
            process: Some(process),
            signal_tx,
            signal_rx: std::sync::Mutex::new(Some(signal_rx)),
            waited: false,
            streaming: None,
            pid,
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
    /// Returns [`crate::WorkerError::InvalidState`] when the VM is not running.
    /// Returns [`crate::WorkerError::SignalWrite`] when the signal channel fails.
    /// Returns [`crate::WorkerError::Control`] when the guest control channel fails.
    /// Returns [`crate::VmError::Io`] when a stream operation fails.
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
    /// Returns [`crate::WorkerError::InvalidState`] when the VM has stopped.
    /// Returns [`crate::WorkerError::Control`] when the guest control channel fails.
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
    /// Returns [`crate::WorkerError::InvalidState`] when the VM has stopped.
    /// Returns [`crate::WorkerError::Control`] when the guest control channel fails.
    pub fn probe(&self) -> Result<()> {
        self.check_live("running or paused")?;
        Ok(self.controller.signal_entrypoint(0)?)
    }

    /// Pause the live VM.
    ///
    /// This stops the guest vCPUs but keeps the worker process and guest RAM
    /// alive. It does not create a durable checkpoint. If the worker exits or
    /// the host reboots, the paused state is lost. The worker applies the
    /// pause on a best-effort basis. A later call observes the guest state
    /// through the control channel.
    /// # Errors
    ///
    /// Returns [`crate::WorkerError::InvalidState`] when the VM is not running.
    /// Returns [`crate::VmError::Io`] when the worker command write fails.
    pub fn pause(&mut self) -> Result<()> {
        self.ensure(VmState::Running, "running")?;
        self.write_command("pause")?;
        self.state = VmState::Paused;
        Ok(())
    }

    /// Resume a live-paused VM.
    ///
    /// This continues the same worker process. It does not restore a durable
    /// checkpoint. The worker applies the resume on a best-effort basis.
    /// # Errors
    ///
    /// Returns [`crate::WorkerError::InvalidState`] when the VM is not paused.
    /// Returns [`crate::VmError::Io`] when the worker command write fails.
    pub fn resume(&mut self) -> Result<()> {
        self.ensure(VmState::Paused, "paused")?;
        self.write_command("resume")?;
        self.state = VmState::Running;
        Ok(())
    }

    /// Signal the idle workload, then wait for the worker to exit.
    ///
    /// Signal failures are best-effort. A resume or terminate signal may
    /// fail without failing the stop. The bounded shutdown wait and the
    /// final kill are authoritative.
    /// If the worker does not exit within the configured shutdown timeout, it
    /// is killed.
    /// # Errors
    ///
    /// Returns [`crate::WorkerError::InvalidState`] when the VM has stopped.
    /// Returns [`crate::VmError::Io`] when the worker wait fails.
    /// Returns [`crate::WorkerError::WorkerExit`] when the worker exits with an error.
    pub fn stop(mut self) -> Result<()> {
        let state = self.state;
        let result = stop_with(&mut VmStopOps(&mut self), state);
        self.state = VmState::Stopped;
        result
    }

    /// Wait for the worker to exit without sending a signal.
    /// # Errors
    ///
    /// Returns [`crate::WorkerError::InvalidState`] when the VM has stopped.
    /// Returns [`crate::VmError::Io`] when the worker wait fails.
    /// Returns [`crate::WorkerError::WorkerExit`] when the worker exits with an error.
    pub fn wait(mut self) -> Result<()> {
        self.check_live("running or paused")?;
        let result = self.wait_for_worker();
        self.state = VmState::Stopped;
        result
    }

    /// Ensure the VM is in `expected`.
    fn ensure(&self, expected: VmState, name: &'static str) -> Result<()> {
        ensure_state(self.state, expected, name)?;
        Ok(())
    }

    /// Check that the VM has not stopped.
    fn check_live(&self, name: &'static str) -> Result<()> {
        ensure_live(self.state, name)?;
        Ok(())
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
                self.reaped = true;
                return check_status(status);
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(SHUTDOWN_POLL);
        }

        let status =
            crate::process_group::terminate_after_timeout(&mut self.child, &mut self.reaped)?;
        check_status(status)
    }

    /// Wait for the worker without killing it.
    fn wait_for_worker(&mut self) -> Result<()> {
        let status = self.child.wait()?;
        self.reaped = true;
        check_status(status)
    }
}

/// Return an error when `state` is not `expected`.
///
/// The error names the state through `name` in the same text the
/// lifecycle methods have always produced.
fn ensure_state(
    state: VmState,
    expected: VmState,
    name: &'static str,
) -> std::result::Result<(), WorkerError> {
    if state == expected {
        Ok(())
    } else {
        Err(WorkerError::InvalidState {
            expected: name,
            actual: state,
        })
    }
}

/// Return an error when `state` is [`VmState::Stopped`].
fn ensure_live(state: VmState, name: &'static str) -> std::result::Result<(), WorkerError> {
    if state == VmState::Stopped {
        Err(WorkerError::InvalidState {
            expected: name,
            actual: state,
        })
    } else {
        Ok(())
    }
}

/// The stop operations [`Vm::stop`] sequences.
trait StopOps {
    fn resume(&mut self) -> Result<()>;
    fn signal_termination(&mut self) -> Result<()>;
    fn shutdown(&mut self) -> Result<()>;
}

/// Run the [`Vm::stop`] sequence against `ops` for a VM in `state`.
///
/// A stopped VM errors before any operation runs. A paused VM is
/// resumed first. Resume and terminate failures are best-effort.
/// The shutdown result is the stop result.
fn stop_with(ops: &mut impl StopOps, state: VmState) -> Result<()> {
    ensure_live(state, "running or paused")?;

    if state == VmState::Paused {
        let _ = ops.resume();
    }

    let _ = ops.signal_termination();
    ops.shutdown()
}

/// The stop operations of one [`Vm`].
struct VmStopOps<'a>(&'a mut Vm);

impl StopOps for VmStopOps<'_> {
    fn resume(&mut self) -> Result<()> {
        let result = self.0.write_command("resume");
        self.0.state = VmState::Running;
        result
    }

    fn signal_termination(&mut self) -> Result<()> {
        self.0.controller.signal_entrypoint(SIGTERM)?;
        Ok(())
    }

    fn shutdown(&mut self) -> Result<()> {
        self.0.shutdown()
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        // Drop kills the worker process group on Unix or the worker process
        // on Windows and waits for the reap. It sends no `SIGTERM` and it
        // uses no shutdown timeout. Call `Vm::stop` first for a graceful
        // guest shutdown. A failed stop or wait leaves `reaped` false so
        // Drop retries cleanup.
        if !self.reaped {
            let _ = crate::process_group::kill_and_reap(&mut self.child);
        }
    }
}

impl VmBuilder {
    /// Build the configuration and start the supervised VM.
    ///
    /// The method takes the root disk path and the control endpoint.
    ///
    /// # Errors
    ///
    /// Returns the errors that [`Vm::start`] returns.
    pub fn start(self, root_disk: impl Into<PathBuf>, control: Control) -> Result<Vm> {
        let config = self.build(root_disk, control)?;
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
fn await_ready(
    path: &Path,
    timeout: Duration,
    child: &mut impl ChildProcess,
    reaped: &mut bool,
) -> std::result::Result<(), WorkerError> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(line) = completed_status(path)? {
            return parse_ready(&line);
        }

        if let Some(status) = child.try_wait()? {
            *reaped = true;
            return Err(WorkerError::WorkerExitedBeforeStart(status));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(WorkerError::StartupTimeout(timeout));
        }
        std::thread::sleep(remaining.min(STARTUP_POLL));
    }
}

/// Return the status line if the worker finished writing it.
fn completed_status(path: &Path) -> std::result::Result<Option<String>, WorkerError> {
    match std::fs::read_to_string(path) {
        Ok(text) if text.ends_with('\n') => Ok(Some(text.trim().to_owned())),
        Ok(_) => Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Interpret the startup status line.
fn parse_ready(line: &str) -> std::result::Result<(), WorkerError> {
    const STARTUP_CODE: &str = "vm.worker_startup";

    if line == "ready" {
        return Ok(());
    }
    if let Some(rest) = line.strip_prefix("failed ")
        && let Some((code, message)) = rest.split_once(": ")
    {
        return Err(WorkerError::WorkerStartup {
            code: code.to_owned(),
            message: message.to_owned(),
        });
    }
    if let Some(reason) = line.strip_prefix("failed: ") {
        return Err(WorkerError::WorkerStartup {
            code: STARTUP_CODE.to_owned(),
            message: reason.to_owned(),
        });
    }
    Err(WorkerError::WorkerStartup {
        code: STARTUP_CODE.to_owned(),
        message: format!("unexpected startup status: {line}"),
    })
}

/// Kill and reap a worker that could not start.
///
/// The function does nothing when `reaped` is already true, so it never
/// signals a reaped process id.
fn stop_worker(child: &mut impl ChildProcess, reaped: &mut bool) {
    if *reaped {
        return;
    }
    *reaped = crate::process_group::kill_and_reap(child);
}

/// Check a worker exit status.
fn check_status(status: ExitStatus) -> Result<()> {
    if status.success() {
        Ok(())
    } else {
        Err(WorkerError::WorkerExit(status).into())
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

/// State of a guest process whose relay thread already runs.
struct StreamingWait {
    handle: Option<std::thread::JoinHandle<()>>,
    receiver: std::sync::mpsc::Receiver<Result<i32>>,
    abort: cakwe_protocol::client::ProcessAbort,
}

impl StreamingWait {
    /// Wait for the relayed process and join its relay thread.
    fn wait(mut self) -> Result<i32> {
        let result = self.receiver.recv();
        let joined = join_wait_thread(self.handle.take());
        let result = result.map_err(WorkerError::WaitTaskEnded)?;
        joined?;
        result
    }

    /// Wait until `deadline` for the relay result.
    ///
    /// Return `None` when the deadline expires before a result arrives.
    fn receive_until(&mut self, deadline: Instant) -> Result<Option<Result<i32>>> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match self.receiver.recv_timeout(remaining) {
            Ok(result) => {
                join_wait_thread(self.handle.take())?;
                Ok(Some(result))
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Ok(None),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                let result = self.receiver.recv();
                let joined = join_wait_thread(self.handle.take());
                let result = result.map_err(WorkerError::WaitTaskEnded)?;
                joined?;
                Ok(Some(result))
            }
        }
    }

    /// Shut down the control connection and detach a relay that missed its deadline.
    ///
    /// Shutting down the connection unblocks the relay wait. When the
    /// relay thread has not finished at the deadline, this function drops
    /// its join handle and the thread finishes detached after the shutdown.
    fn abort_relay(&mut self) {
        self.abort.abort();
        if let Some(handle) = self.handle.take()
            && handle.is_finished()
        {
            let _ = join_wait_thread(Some(handle));
        }
    }

    /// Wait under `options`, kill on expiry, and join the relay thread.
    fn wait_with_options(
        mut self,
        signaler: &Signaler,
        options: WaitOptions<'_>,
    ) -> Result<GuestExit> {
        let started = Instant::now();
        loop {
            let poll_deadline = Instant::now() + options.slice(started);
            if let Some(result) = self.receive_until(poll_deadline)? {
                return Ok(GuestExit::Exited(result?));
            }
            // The process may have exited between the check and
            // the kill. Prefer its real exit code over an ESRCH
            // failure.
            if let Ok(result) = self.receiver.try_recv() {
                join_wait_thread(self.handle.take())?;
                return Ok(GuestExit::Exited(result?));
            }
            let cancelled = options.is_cancelled();
            let expired = options.is_expired(started);
            if cancelled || expired {
                let killed = signaler.kill();
                let kill_deadline = Instant::now() + KILL_COMPLETION_TIMEOUT;
                let result = match self.receive_until(kill_deadline) {
                    Ok(Some(result)) => Some(result),
                    Ok(None) => {
                        self.abort_relay();
                        None
                    }
                    Err(error) => {
                        self.abort_relay();
                        return Err(error);
                    }
                };
                killed?;
                let code = match result {
                    Some(result) => result?,
                    None => KILLED_SHELL_CODE,
                };
                return Ok(if cancelled {
                    GuestExit::Cancelled(code)
                } else {
                    GuestExit::TimedOut(code)
                });
            }
        }
    }

    /// Wait until `deadline` after a kill has been requested.
    fn wait_killed_until(mut self, deadline: Instant, killed: Result<()>) -> Result<GuestExit> {
        match self.receive_until(deadline) {
            Ok(Some(result)) => {
                killed?;
                Ok(GuestExit::Exited(result?))
            }
            Ok(None) => {
                self.abort_relay();
                killed?;
                Ok(GuestExit::TimedOut(KILLED_SHELL_CODE))
            }
            Err(error) => {
                self.abort_relay();
                Err(error)
            }
        }
    }
}

/// Join the relay thread of one guest process.
fn join_wait_thread(handle: Option<std::thread::JoinHandle<()>>) -> Result<()> {
    match handle {
        None => Ok(()),
        Some(handle) => handle.join().map_err(|_| {
            VmError::Io(std::io::Error::other(
                "the guest process wait thread stopped",
            ))
        }),
    }
}

/// The process input retained until the wait relay thread takes it.
struct RelayInput {
    process: cakwe_protocol::client::Process,
    signal_rx: Option<std::sync::mpsc::Receiver<u8>>,
}

/// The inputs recovered when the wait relay thread cannot start.
struct RelaySpawnError {
    source: std::io::Error,
    input: Option<RelayInput>,
}

#[cfg(test)]
thread_local! {
    /// Mark the next wait relay spawn on this thread to fail.
    static FAIL_NEXT_WAIT_THREAD_SPAWN: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Make the next wait relay spawn on this thread fail.
#[cfg(test)]
fn fail_next_wait_thread_spawn() {
    FAIL_NEXT_WAIT_THREAD_SPAWN.with(|flag| flag.set(true));
}

/// Spawn the wait and stdio relay thread for one guest process.
///
/// The process and signal receiver stay in a shared slot until the thread
/// starts. A failed spawn returns both to the caller for explicit cleanup.
fn spawn_wait_thread(
    process: cakwe_protocol::client::Process,
    signal_rx: Option<std::sync::mpsc::Receiver<u8>>,
) -> std::result::Result<StreamingWait, RelaySpawnError> {
    let abort = process.abort_handle();
    let relay_input = std::sync::Arc::new(std::sync::Mutex::new(Some(RelayInput {
        process,
        signal_rx,
    })));
    let (sender, receiver) = std::sync::mpsc::channel();
    #[cfg(test)]
    let injected_failure = FAIL_NEXT_WAIT_THREAD_SPAWN.with(|flag| flag.replace(false));
    #[cfg(not(test))]
    let injected_failure = false;
    let spawned = if injected_failure {
        Err(std::io::Error::other(
            "injected guest wait relay thread spawn failure",
        ))
    } else {
        let thread_input = std::sync::Arc::clone(&relay_input);
        std::thread::Builder::new()
            .name("cakwe-guest-wait".to_owned())
            .spawn(move || {
                let input = match thread_input.lock() {
                    Ok(mut slot) => slot.take(),
                    Err(poisoned) => poisoned.into_inner().take(),
                };
                let Some(input) = input else {
                    return;
                };
                let RelayInput {
                    mut process,
                    signal_rx,
                } = input;
                let result = process.wait(signal_rx).map_err(VmError::from);
                let _ = sender.send(result);
            })
    };
    match spawned {
        Ok(handle) => Ok(StreamingWait {
            handle: Some(handle),
            receiver,
            abort,
        }),
        Err(source) => {
            let input = match relay_input.lock() {
                Ok(mut slot) => slot.take(),
                Err(poisoned) => poisoned.into_inner().take(),
            };
            Err(RelaySpawnError { source, input })
        }
    }
}

/// Kill and wait for a process whose relay thread could not start.
///
/// The wait stops at `timeout`. The cleanup result is ignored so the
/// caller returns the original spawn error.
fn cleanup_failed_relay(input: RelayInput, timeout: Duration) {
    let RelayInput { process, .. } = input;
    if timeout.is_zero() {
        process.abort_handle().abort();
        return;
    }
    let _ = process.kill_and_wait_within(timeout);
}

/// A process started in the guest.
///
/// Signal delivery happens while [`wait`](GuestProcess::wait) is running.
/// Clone a [`Signaler`] from another thread to deliver a signal.
pub struct GuestProcess {
    process: Option<cakwe_protocol::client::Process>,
    signal_tx: std::sync::mpsc::Sender<u8>,
    signal_rx: std::sync::Mutex<Option<std::sync::mpsc::Receiver<u8>>>,
    waited: bool,
    streaming: Option<std::sync::Mutex<StreamingWait>>,
    pid: i32,
}

impl std::fmt::Debug for GuestProcess {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GuestProcess")
            .finish_non_exhaustive()
    }
}

impl GuestProcess {
    /// Return the guest PID.
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Start the wait relay thread for this process.
    fn start_relay(mut self) -> Result<Self> {
        if self.waited || self.streaming.is_some() {
            return Err(VmError::Io(std::io::Error::other(
                "the guest process relay is already running",
            )));
        }
        let Some(process) = self.process.take() else {
            return Err(VmError::Io(std::io::Error::other(
                "the guest process has no control session",
            )));
        };
        let signal_rx = self
            .signal_rx
            .get_mut()
            .map_err(|_| {
                VmError::Io(std::io::Error::other(
                    "the guest process signal lock is poisoned",
                ))
            })?
            .take();
        let wait = match spawn_wait_thread(process, signal_rx) {
            Ok(wait) => wait,
            Err(failure) => {
                let RelaySpawnError { source, input } = failure;
                if let Some(input) = input {
                    cleanup_failed_relay(input, KILL_COMPLETION_TIMEOUT);
                }
                return Err(VmError::Io(source));
            }
        };
        self.streaming = Some(std::sync::Mutex::new(wait));
        Ok(self)
    }

    /// Return a cloneable handle for sending signals.
    pub fn signaler(&self) -> Result<Signaler> {
        Ok(Signaler {
            sender: self.signal_tx.clone(),
        })
    }

    /// Send `signal` to this process.
    ///
    /// The signal is delivered while [`wait`](Self::wait) runs.
    /// # Errors
    ///
    /// Returns [`crate::WorkerError::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::WorkerError::InvalidSignal`] when the signal is outside 0 to 255.
    /// Returns [`crate::WorkerError::SignalWrite`] when the signal channel fails.
    pub fn signal(&self, signal: i32) -> Result<()> {
        if self.waited {
            return Err(WorkerError::AlreadyWaited.into());
        }
        write_signal(&self.signal_tx, signal)?;
        Ok(())
    }

    /// Send `SIGINT` to this process.
    /// # Errors
    ///
    /// Returns [`crate::WorkerError::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::WorkerError::InvalidSignal`] when the signal is outside 0 to 255.
    /// Returns [`crate::WorkerError::SignalWrite`] when the signal channel fails.
    pub fn interrupt(&self) -> Result<()> {
        self.signal(SIGINT)
    }

    /// Send `SIGTERM` to this process.
    /// # Errors
    ///
    /// Returns [`crate::WorkerError::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::WorkerError::InvalidSignal`] when the signal is outside 0 to 255.
    /// Returns [`crate::WorkerError::SignalWrite`] when the signal channel fails.
    pub fn terminate(&self) -> Result<()> {
        self.signal(SIGTERM)
    }

    /// Send `SIGKILL` to this process.
    /// # Errors
    ///
    /// Returns [`crate::WorkerError::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::WorkerError::InvalidSignal`] when the signal is outside 0 to 255.
    /// Returns [`crate::WorkerError::SignalWrite`] when the signal channel fails.
    pub fn kill(&self) -> Result<()> {
        self.signal(SIGKILL)
    }

    /// Relay stdio and wait for the process to exit.
    ///
    /// Returns the shell-style exit code: the exit status, or `128 + signal`
    /// when the guest process was killed by a signal.
    /// # Errors
    ///
    /// The wait consumes the process even on failure. The waited flag is set
    /// before the wait starts. A failed wait cannot be retried.
    ///
    /// Returns [`crate::WorkerError::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::WorkerError::Control`] when the guest control channel fails.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal; resuming on poisoned state can lose the signal receiver"
    )]
    pub fn wait(&mut self) -> Result<i32> {
        if self.waited {
            return Err(WorkerError::AlreadyWaited.into());
        }
        self.waited = true;
        if let Some(streaming) = self.streaming.take() {
            let wait = streaming.into_inner().map_err(|_| {
                VmError::Io(std::io::Error::other(
                    "the guest process wait lock is poisoned",
                ))
            })?;
            return wait.wait();
        }
        let mut locked = self
            .signal_rx
            .lock()
            .expect("the guest process signal lock is poisoned");
        let signal_rx = locked.take();
        let process = self.process.as_mut().ok_or_else(|| {
            VmError::Io(std::io::Error::other(
                "the guest process has no control session",
            ))
        })?;
        Ok(process.wait(signal_rx)?)
    }

    /// Relay stdio and wait for the process, killing it after `timeout`.
    ///
    /// The process receives `SIGKILL` when the deadline expires. Its
    /// descendants are not signalled, so a shell that already forked a child
    /// can leave that child running; the VM remains the backstop for cleanup.
    /// After the kill, the call allows an additional fixed completion grace
    /// of one second for the relay status. A relay spawn failure uses that
    /// same cleanup grace. When the relay does not report the killed process
    /// status in time, the call shuts down the guest control connection and
    /// detaches the relay thread.
    ///
    /// The function consumes the process: after a timeout the guest process is
    /// gone and cannot be waited for again.
    /// # Errors
    ///
    /// Returns [`crate::WorkerError::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::WorkerError::SignalWrite`] when the signal channel fails.
    /// Returns [`crate::WorkerError::InvalidSignal`] when the kill signal is outside 0 to 255.
    /// Returns [`crate::WorkerError::Control`] when the guest control channel fails.
    /// Returns [`crate::WorkerError::WaitTaskEnded`] when the wait task ends without a status.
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
    /// After the kill, the call allows an additional fixed completion
    /// grace of one second for the relay status. A relay spawn failure
    /// uses that same cleanup grace. When the relay does not report the
    /// killed process status in time, the call shuts down the guest
    /// control connection and detaches the relay thread.
    ///
    /// The function consumes the process: after a kill the guest
    /// process is gone and cannot be waited for again.
    /// # Errors
    ///
    /// Returns [`crate::WorkerError::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::WorkerError::SignalWrite`] when the signal channel fails.
    /// Returns [`crate::WorkerError::InvalidSignal`] when the kill signal is outside 0 to 255.
    /// Returns [`crate::WorkerError::Control`] when the guest control channel fails.
    /// Returns [`crate::WorkerError::WaitTaskEnded`] when the wait task ends without a status.
    pub fn wait_with_options(mut self, options: WaitOptions<'_>) -> Result<GuestExit> {
        if self.waited {
            return Err(WorkerError::AlreadyWaited.into());
        }

        let signaler = self.signaler()?;
        if let Some(streaming) = self.streaming.take() {
            let wait = streaming.into_inner().map_err(|_| {
                VmError::Io(std::io::Error::other(
                    "the guest process wait lock is poisoned",
                ))
            })?;
            return wait.wait_with_options(&signaler, options);
        }
        let Some(process) = self.process.take() else {
            return Err(VmError::Io(std::io::Error::other(
                "the guest process has no control session",
            )));
        };
        let signal_rx = self
            .signal_rx
            .get_mut()
            .map_err(|_| {
                VmError::Io(std::io::Error::other(
                    "the guest process signal lock is poisoned",
                ))
            })?
            .take();
        let wait = match spawn_wait_thread(process, signal_rx) {
            Ok(wait) => wait,
            Err(failure) => {
                let RelaySpawnError { source, input } = failure;
                if let Some(input) = input {
                    cleanup_failed_relay(input, KILL_COMPLETION_TIMEOUT);
                }
                return Err(VmError::Io(source));
            }
        };
        wait.wait_with_options(&signaler, options)
    }

    /// Kill the process and wait for it to stop within `timeout`.
    ///
    /// The process receives `SIGKILL` immediately. The call waits for the
    /// relay thread until the deadline. At the deadline the call shuts down
    /// the guest control connection and detaches a relay thread that still
    /// does not finish. The returned exit code is the killed process code,
    /// or `137` when the deadline expires first.
    /// # Errors
    ///
    /// Returns [`crate::WorkerError::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::WorkerError::SignalWrite`] when the signal channel fails.
    /// Returns [`crate::WorkerError::WaitTaskEnded`] when the wait task ends without a status.
    /// Returns [`crate::VmError::Io`] when the relay cannot start or its lock is poisoned.
    pub fn kill_within(mut self, timeout: Duration) -> Result<GuestExit> {
        if self.waited {
            return Err(WorkerError::AlreadyWaited.into());
        }
        let signaler = self.signaler()?;
        let deadline = Instant::now() + timeout;
        let killed = signaler.kill();
        if let Some(streaming) = self.streaming.take() {
            let wait = streaming.into_inner().map_err(|_| {
                VmError::Io(std::io::Error::other(
                    "the guest process wait lock is poisoned",
                ))
            })?;
            return wait.wait_killed_until(deadline, killed);
        }
        let Some(process) = self.process.take() else {
            return Err(VmError::Io(std::io::Error::other(
                "the guest process has no control session",
            )));
        };
        let signal_rx = self
            .signal_rx
            .get_mut()
            .map_err(|_| {
                VmError::Io(std::io::Error::other(
                    "the guest process signal lock is poisoned",
                ))
            })?
            .take();
        let wait = match spawn_wait_thread(process, signal_rx) {
            Ok(wait) => wait,
            Err(failure) => {
                let RelaySpawnError { source, input } = failure;
                if let Some(input) = input {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    cleanup_failed_relay(input, remaining);
                }
                return Err(VmError::Io(source));
            }
        };
        wait.wait_killed_until(deadline, killed)
    }
}

impl Drop for GuestProcess {
    fn drop(&mut self) {
        let Some(streaming) = self.streaming.take() else {
            return;
        };
        let signaler = Signaler {
            sender: self.signal_tx.clone(),
        };
        let killed = signaler.kill();
        if let Ok(wait) = streaming.into_inner() {
            let deadline = Instant::now() + STREAM_DROP_TIMEOUT;
            let _ = wait.wait_killed_until(deadline, killed);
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
    owned_sink: Option<OwnedOutputSink>,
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

    /// Send each kept output chunk as an owned vector to `sink` during the run.
    ///
    /// The chunks match the chunks that [`CaptureOptions::sink`] would
    /// receive. The owned form avoids a second copy through a forward
    /// channel.
    pub fn owned_sink(mut self, sink: OwnedOutputSink) -> Self {
        self.owned_sink = Some(sink);
        self
    }
}

impl std::fmt::Debug for CaptureOptions<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CaptureOptions")
            .field("wait", &self.wait)
            .field("sink", &self.sink.is_some())
            .field("owned_sink", &self.owned_sink.is_some())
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
/// Returns [`crate::WorkerError::SignalWrite`] when the signal channel fails.
/// Returns [`crate::WorkerError::Control`] when the guest control channel fails.
/// Returns [`crate::VmError::Io`] when a stream operation fails.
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
/// Returns [`crate::WorkerError::SignalWrite`] when the signal channel fails.
/// Returns [`crate::WorkerError::Control`] when the guest control channel fails.
/// Returns [`crate::VmError::Io`] when a stream operation fails.
pub fn exec_capture_with_output(
    controller: &crate::Controller,
    request: &ExecRequest,
    options: CaptureOptions<'_>,
) -> Result<ExecCapture> {
    let CaptureOptions {
        wait,
        sink,
        owned_sink,
    } = options;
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
    let stdout_owned = owned_sink.clone();
    let stdout_thread = std::thread::spawn({
        let capture = stdout.clone();
        move || {
            read_capture(
                stdout_reader,
                capture,
                OutputStream::Stdout,
                stdout_sink,
                stdout_owned,
            )
        }
    });
    let stderr_thread = std::thread::spawn({
        let capture = stderr.clone();
        move || {
            read_capture(
                stderr_reader,
                capture,
                OutputStream::Stderr,
                sink,
                owned_sink,
            )
        }
    });

    let exit = process.wait_with_options(wait)?;
    let stopped = exit.timed_out() || exit.cancelled();
    if stopped {
        // A killed process can leave descendants that hold the pipes open.
        // The readers stop at the next chunk. The call returns the prefix.
        stdout.stop();
        stderr.stop();
    } else {
        join_capture(stdout_thread)?;
        join_capture(stderr_thread)?;
    }
    let stdout_truncated = stdout.truncated();
    let stderr_truncated = stderr.truncated();
    let (stdout_bytes, stderr_bytes) = if stopped {
        (stdout.snapshot()?, stderr.snapshot()?)
    } else {
        (stdout.into_snapshot()?, stderr.into_snapshot()?)
    };

    Ok(ExecCapture {
        code: exit.code(),
        timed_out: exit.timed_out(),
        cancelled: exit.cancelled(),
        stdout: stdout_bytes,
        stderr: stderr_bytes,
        stdout_truncated,
        stderr_truncated,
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
    let stdout: Box<dyn Write + Send> = Box::new(std::fs::File::from(
        stdout
            .try_clone_to_owned()
            .map_err(|error| WorkerError::Control(error.into()))?,
    ));
    let stderr: Box<dyn Write + Send> = Box::new(std::fs::File::from(
        stderr
            .try_clone_to_owned()
            .map_err(|error| WorkerError::Control(error.into()))?,
    ));
    let (signal_tx, signal_rx) = std::sync::mpsc::channel::<u8>();
    let spec = request.to_spec();
    let process = controller.exec_pipes(&spec, None, stdout, stderr)?;
    let pid = process.pid();
    Ok(GuestProcess {
        process: Some(process),
        signal_tx,
        signal_rx: std::sync::Mutex::new(Some(signal_rx)),
        waited: false,
        streaming: None,
        pid,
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
    let spec = request.to_spec();
    let process = controller.exec_pipes(&spec, None, stdout, stderr)?;
    let pid = process.pid();
    Ok(GuestProcess {
        process: Some(process),
        signal_tx,
        signal_rx: std::sync::Mutex::new(Some(signal_rx)),
        waited: false,
        streaming: None,
        pid,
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
            .map_err(|_| VmError::Io(std::io::Error::other("the capture lock is poisoned")))
    }

    /// Return the captured bytes without another copy when possible.
    fn into_snapshot(self: std::sync::Arc<Self>) -> Result<Vec<u8>> {
        match std::sync::Arc::try_unwrap(self) {
            Ok(capture) => capture
                .bytes
                .into_inner()
                .map_err(|_| VmError::Io(std::io::Error::other("the capture lock is poisoned"))),
            Err(shared) => shared.snapshot(),
        }
    }

    /// Stop the reader at the next chunk.
    fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
    }
}

/// Read one guest stream into `capture` until the stream ends or a stop
/// request arrives. Each kept chunk goes to the borrowed sink and the
/// owned sink when either is present.
fn read_capture(
    mut reader: impl Read,
    capture: std::sync::Arc<Capture>,
    stream: OutputStream,
    sink: Option<OutputSink>,
    owned_sink: Option<OwnedOutputSink>,
) -> std::io::Result<()> {
    let mut buffer = [0_u8; 8192];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 || capture.stopped.load(Ordering::Relaxed) {
            return Ok(());
        }
        let kept = capture.push(&buffer[..read])?;
        if kept > 0 {
            if let Some(sink) = &sink {
                sink(stream, &buffer[..kept]);
            }
            if let Some(owned_sink) = &owned_sink {
                owned_sink(stream, buffer[..kept].to_vec());
            }
        }
    }
}

/// Join one capture reader thread.
fn join_capture(handle: std::thread::JoinHandle<std::io::Result<()>>) -> Result<()> {
    match handle.join() {
        Ok(result) => Ok(result?),
        Err(_) => Err(VmError::Io(std::io::Error::other(
            "the capture reader thread stopped",
        ))),
    }
}

/// Start one guest process with streaming stdout and stderr pipes.
///
/// The wait relay thread starts before the function returns. The caller
/// owns the returned pipes and reads them while the relay thread runs.
/// The caller also owns the [`GuestProcess`]: kill it and wait for it to
/// stop the relay thread and close the pipes. Dropping the
/// [`StreamingProcess`] without splitting it kills its guest process and
/// waits for the relay thread within a bounded deadline.
/// # Errors
///
/// Returns [`WorkerError::SignalWrite`] when the signal channel fails.
/// Returns [`WorkerError::Control`] when the guest control channel fails.
/// Returns [`VmError::Io`] when the pipe or relay thread cannot be created.
pub fn exec_stream_with(
    controller: &crate::Controller,
    request: &ExecRequest,
) -> Result<StreamingProcess> {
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

    let process = process.start_relay()?;
    Ok(StreamingProcess {
        process: Some(process),
        stdout: Some(stdout_reader),
        stderr: Some(stderr_reader),
    })
}

/// The overall deadline for a dropped streaming process to stop its relay.
const STREAM_DROP_TIMEOUT: Duration = Duration::from_secs(1);

/// One guest process with open streaming stdout and stderr pipes.
///
/// The wait relay thread starts when [`exec_stream_with`] returns.
pub struct StreamingProcess {
    process: Option<GuestProcess>,
    stdout: Option<std::io::PipeReader>,
    stderr: Option<std::io::PipeReader>,
}

impl std::fmt::Debug for StreamingProcess {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let pid = self.process.as_ref().map_or(0, GuestProcess::pid);
        formatter
            .debug_struct("StreamingProcess")
            .field("pid", &pid)
            .finish_non_exhaustive()
    }
}

impl StreamingProcess {
    /// Split the process and its two output pipes.
    ///
    /// The wait relay thread runs while the caller reads the pipes. The
    /// caller drains the pipes and waits for or kills the process.
    #[expect(
        clippy::expect_used,
        reason = "exec_stream_with fills the process and both pipes before it returns"
    )]
    pub fn into_parts(mut self) -> (GuestProcess, std::io::PipeReader, std::io::PipeReader) {
        (
            self.process
                .take()
                .expect("the streaming process keeps its guest process"),
            self.stdout
                .take()
                .expect("the streaming process keeps its stdout pipe"),
            self.stderr
                .take()
                .expect("the streaming process keeps its stderr pipe"),
        )
    }
}

impl Drop for StreamingProcess {
    fn drop(&mut self) {
        if let Some(process) = self.process.take() {
            let _ = process.kill_within(STREAM_DROP_TIMEOUT);
        }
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
    sender: std::sync::mpsc::Sender<u8>,
}

impl std::fmt::Debug for Signaler {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Signaler").finish_non_exhaustive()
    }
}

impl Signaler {
    /// Send `signal` to the process.
    /// # Errors
    ///
    /// Returns [`crate::WorkerError::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::WorkerError::InvalidSignal`] when the signal is outside 0 to 255.
    /// Returns [`crate::WorkerError::SignalWrite`] when the signal channel fails.
    pub fn signal(&self, signal: i32) -> Result<()> {
        write_signal(&self.sender, signal).map_err(VmError::from)
    }

    /// Send `SIGINT` to the process.
    /// # Errors
    ///
    /// Returns [`crate::WorkerError::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::WorkerError::InvalidSignal`] when the signal is outside 0 to 255.
    /// Returns [`crate::WorkerError::SignalWrite`] when the signal channel fails.
    pub fn interrupt(&self) -> Result<()> {
        self.signal(SIGINT)
    }

    /// Send `SIGTERM` to the process.
    /// # Errors
    ///
    /// Returns [`crate::WorkerError::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::WorkerError::InvalidSignal`] when the signal is outside 0 to 255.
    /// Returns [`crate::WorkerError::SignalWrite`] when the signal channel fails.
    pub fn terminate(&self) -> Result<()> {
        self.signal(SIGTERM)
    }

    /// Send `SIGKILL` to the process.
    /// # Errors
    ///
    /// Returns [`crate::WorkerError::AlreadyWaited`] when the caller already waited.
    /// Returns [`crate::WorkerError::InvalidSignal`] when the signal is outside 0 to 255.
    /// Returns [`crate::WorkerError::SignalWrite`] when the signal channel fails.
    pub fn kill(&self) -> Result<()> {
        self.signal(SIGKILL)
    }
}

/// Write one signal number to the process signal channel.
fn write_signal(
    sender: &std::sync::mpsc::Sender<u8>,
    signal: i32,
) -> std::result::Result<(), WorkerError> {
    let signal = u8::try_from(signal).map_err(|_| WorkerError::InvalidSignal(signal))?;
    sender.send(signal).map_err(|_| {
        WorkerError::SignalWrite(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "the guest process signal channel is closed",
        ))
    })
}

/// Return a path as UTF-8.
fn path_str(path: &Path) -> crate::config::Result<&str> {
    path.to_str()
        .ok_or_else(|| ConfigError::NonUtf8Path(path.to_owned()))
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
            Err(WorkerError::WorkerStartup { code, message })
                if code == "vm.krun" && message == "no /dev/kvm"
        ));
    }

    #[test]
    fn accepts_the_old_failure_status() {
        assert!(matches!(
            parse_ready("failed: no /dev/kvm"),
            Err(WorkerError::WorkerStartup { message, .. }) if message == "no /dev/kvm"
        ));
    }

    #[test]
    fn rejects_an_unknown_status() {
        assert!(matches!(
            parse_ready("starting"),
            Err(WorkerError::WorkerStartup { .. })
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
        let mut reaped = false;

        let result = await_ready(file.path(), Duration::from_secs(5), &mut child, &mut reaped);
        stop(&mut child);

        assert!(result.is_ok());
        assert!(!reaped, "a ready worker stays unreaped");
        Ok(())
    }

    #[test]
    fn reports_a_worker_startup_failure() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let file = status_file("failed vm.krun: no /dev/kvm\n")?;
        let mut child = sleeping_child()?;
        let mut reaped = false;

        let result = await_ready(file.path(), Duration::from_secs(5), &mut child, &mut reaped);
        stop(&mut child);

        assert!(matches!(result, Err(WorkerError::WorkerStartup { .. })));
        assert!(!reaped, "a worker with a failure status stays unreaped");
        Ok(())
    }

    #[test]
    fn times_out_when_the_worker_is_silent() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let file = tempfile::NamedTempFile::new()?;
        let mut child = sleeping_child()?;
        let mut reaped = false;

        let result = await_ready(
            file.path(),
            Duration::from_millis(20),
            &mut child,
            &mut reaped,
        );
        stop(&mut child);

        assert!(matches!(result, Err(WorkerError::StartupTimeout(_))));
        assert!(!reaped, "a silent live worker stays unreaped");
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
        let mut reaped = false;

        let result = await_ready(file.path(), Duration::from_secs(5), &mut child, &mut reaped);

        assert!(matches!(
            result,
            Err(WorkerError::WorkerExitedBeforeStart(_))
        ));
        assert!(reaped, "the early exit reaps the worker");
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
        let (sender, receiver) = std::sync::mpsc::channel::<u8>();
        write_signal(&sender, SIGINT)?;

        assert_eq!(receiver.recv()?, SIGINT as u8);
        Ok(())
    }

    #[test]
    fn rejects_signal_outside_the_wire_range() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let (sender, _receiver) = std::sync::mpsc::channel::<u8>();
        assert!(matches!(
            write_signal(&sender, 300),
            Err(WorkerError::InvalidSignal(300))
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

        read_capture(
            reader,
            capture.clone(),
            OutputStream::Stderr,
            Some(sink),
            None,
        )?;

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
            None,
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
            None,
        )?;

        assert!(capture.snapshot()?.is_empty());
        Ok(())
    }

    #[test]
    fn owned_sink_receives_the_same_chunks_and_capture_takes_its_bytes()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::sync::Mutex;

        let chunks = std::sync::Arc::new(Mutex::new(Vec::new()));
        let recorded = chunks.clone();
        let owned_sink: crate::OwnedOutputSink = std::sync::Arc::new(move |stream, bytes| {
            if let Ok(mut chunks) = recorded.lock() {
                chunks.push((stream, bytes));
            }
        });
        let capture = Capture::new();
        let reader = SmallReader {
            data: b"hello",
            position: 0,
        };

        read_capture(
            reader,
            capture.clone(),
            OutputStream::Stdout,
            None,
            Some(owned_sink),
        )?;

        let chunks = chunks
            .lock()
            .map_err(|_| "the chunk lock must stay valid")?;
        assert_eq!(
            *chunks,
            [
                (OutputStream::Stdout, b"he".to_vec()),
                (OutputStream::Stdout, b"ll".to_vec()),
                (OutputStream::Stdout, b"o".to_vec()),
            ]
        );
        assert_eq!(capture.clone().into_snapshot()?, b"hello");
        Ok(())
    }

    fn spawn_fake_kill_guest(
        socket: &std::path::Path,
        signal_tx: std::sync::mpsc::Sender<i32>,
        release_rx: std::sync::mpsc::Receiver<()>,
    ) -> std::io::Result<std::thread::JoinHandle<std::io::Result<Option<i32>>>> {
        use std::io;
        use std::os::unix::net::UnixListener;
        use std::sync::mpsc;
        use std::time::Duration;

        use cakwe_protocol::{ExitStatus, Request, Response};

        let listener = UnixListener::bind(socket)?;
        std::thread::Builder::new()
            .name("fake-kill-guest".to_owned())
            .spawn(move || -> io::Result<Option<i32>> {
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
                let (found_tx, found_rx) = mpsc::channel::<i32>();
                let reader = std::thread::spawn(move || -> io::Result<()> {
                    loop {
                        match cakwe_protocol::read::<Request>(&mut requests) {
                            Ok(Request::Signal { signal }) => {
                                let _ = found_tx.send(signal);
                                return Ok(());
                            }
                            Ok(_) => {}
                            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                                return Ok(());
                            }
                            Err(error) => return Err(error),
                        }
                    }
                });
                let signal = found_rx.recv_timeout(Duration::from_secs(5)).ok();
                if let Some(signal) = signal {
                    let _ = signal_tx.send(signal);
                    let _ = release_rx.recv_timeout(Duration::from_secs(5));
                    cakwe_protocol::write(
                        &mut stream,
                        &Response::Exited(ExitStatus::Signaled(signal)),
                    )?;
                }
                drop(stream);
                reader
                    .join()
                    .map_err(|_| io::Error::other("the fake guest reader stopped"))??;
                Ok(signal)
            })
    }

    #[test]
    fn relay_spawn_failure_kills_and_waits_for_the_guest_process()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::sync::mpsc;
        use std::time::Duration;

        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("guest.sock");
        let (signal_tx, signal_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let server = spawn_fake_kill_guest(&socket, signal_tx, release_rx)?;
        let socket_text = socket
            .to_str()
            .ok_or("the socket path must be UTF-8")?
            .to_owned();
        let controller = crate::Controller::open(&socket_text, 2000)?;
        let request = ExecRequest::new("/usr/bin/cakwe-agent");
        let (result_tx, result_rx) = mpsc::channel::<Result<StreamingProcess>>();
        let call = std::thread::spawn(move || {
            fail_next_wait_thread_spawn();
            let result = exec_stream_with(&controller, &request);
            let _ = result_tx.send(result);
        });

        let signal = signal_rx.recv_timeout(Duration::from_secs(5))?;
        assert_eq!(
            signal, SIGKILL,
            "the failed relay setup must send SIGKILL to the guest process"
        );
        assert!(
            result_rx.try_recv().is_err(),
            "the failed relay setup must wait for the killed guest process"
        );
        release_tx.send(())?;
        match result_rx.recv_timeout(Duration::from_secs(5))? {
            Err(VmError::Io(error)) => assert!(
                error
                    .to_string()
                    .contains("injected guest wait relay thread spawn failure"),
                "the original spawn error must stay visible: {error}"
            ),
            other => {
                return Err(
                    format!("expected the injected VmError::Io spawn error: {other:?}").into(),
                );
            }
        }
        call.join()
            .map_err(|_| std::io::Error::other("the exec call thread stopped"))?;
        let server_result = server
            .join()
            .map_err(|_| std::io::Error::other("the fake guest thread stopped"))??;
        assert_eq!(
            server_result,
            Some(SIGKILL),
            "the fake guest must observe the cleanup kill"
        );
        Ok(())
    }

    #[test]
    fn wait_spawn_failure_kills_and_waits_for_the_guest_process()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::sync::mpsc;
        use std::time::Duration;

        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("guest.sock");
        let (signal_tx, signal_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let server = spawn_fake_kill_guest(&socket, signal_tx, release_rx)?;
        let socket_text = socket
            .to_str()
            .ok_or("the socket path must be UTF-8")?
            .to_owned();
        let controller = crate::Controller::open(&socket_text, 2000)?;
        let request = ExecRequest::new("/usr/bin/cakwe-agent");
        let process = controller.exec_pipes(
            &request.to_spec(),
            None,
            Box::new(std::io::sink()),
            Box::new(std::io::sink()),
        )?;
        let pid = process.pid();
        let (guest_signal_tx, guest_signal_rx) = mpsc::channel::<u8>();
        let guest = GuestProcess {
            process: Some(process),
            signal_tx: guest_signal_tx,
            signal_rx: std::sync::Mutex::new(Some(guest_signal_rx)),
            waited: false,
            streaming: None,
            pid,
        };
        let (result_tx, result_rx) = mpsc::channel::<Result<GuestExit>>();
        let call = std::thread::spawn(move || {
            fail_next_wait_thread_spawn();
            let result = guest.wait_timeout(Duration::from_secs(1));
            let _ = result_tx.send(result);
        });

        let signal = signal_rx.recv_timeout(Duration::from_secs(5))?;
        assert_eq!(
            signal, SIGKILL,
            "the failed wait relay setup must send SIGKILL to the guest process"
        );
        assert!(
            result_rx.try_recv().is_err(),
            "the failed wait relay setup must wait for the killed guest process"
        );
        release_tx.send(())?;
        match result_rx.recv_timeout(Duration::from_secs(5))? {
            Err(VmError::Io(error)) => assert!(
                error
                    .to_string()
                    .contains("injected guest wait relay thread spawn failure"),
                "the original spawn error must stay visible: {error}"
            ),
            other => {
                return Err(
                    format!("expected the injected VmError::Io spawn error: {other:?}").into(),
                );
            }
        }
        call.join()
            .map_err(|_| std::io::Error::other("the wait call thread stopped"))?;
        let server_result = server
            .join()
            .map_err(|_| std::io::Error::other("the fake guest thread stopped"))??;
        assert_eq!(
            server_result,
            Some(SIGKILL),
            "the fake guest must observe the cleanup kill"
        );
        Ok(())
    }

    fn manual_guest_process(
        controller: &crate::Controller,
        request: &ExecRequest,
    ) -> std::result::Result<GuestProcess, Box<dyn std::error::Error>> {
        let process = controller.exec_pipes(
            &request.to_spec(),
            None,
            Box::new(std::io::sink()),
            Box::new(std::io::sink()),
        )?;
        let pid = process.pid();
        let (signal_tx, signal_rx) = std::sync::mpsc::channel::<u8>();
        Ok(GuestProcess {
            process: Some(process),
            signal_tx,
            signal_rx: std::sync::Mutex::new(Some(signal_rx)),
            waited: false,
            streaming: None,
            pid,
        })
    }

    fn spawn_fake_stuck_kill_guest(
        socket: &std::path::Path,
        signal_tx: std::sync::mpsc::Sender<i32>,
    ) -> std::io::Result<std::thread::JoinHandle<std::io::Result<Option<i32>>>> {
        use std::io;
        use std::os::unix::net::UnixListener;
        use std::sync::mpsc;
        use std::time::Duration;

        use cakwe_protocol::{Request, Response};

        let listener = UnixListener::bind(socket)?;
        std::thread::Builder::new()
            .name("fake-stuck-kill-guest".to_owned())
            .spawn(move || -> io::Result<Option<i32>> {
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
                let reader = std::thread::spawn(move || -> io::Result<Option<i32>> {
                    let mut observed = None;
                    loop {
                        match cakwe_protocol::read::<Request>(&mut requests) {
                            Ok(Request::Signal { signal }) => {
                                if observed.is_none() {
                                    let _ = signal_tx.send(signal);
                                    observed = Some(signal);
                                }
                            }
                            Ok(_) => {}
                            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                                let _ = closed_tx.send(());
                                return Ok(observed);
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
                    .map_err(|_| io::Error::other("the fake guest reader stopped"))?
            })
    }

    fn join_fake_guest_with_timeout(
        server: std::thread::JoinHandle<std::io::Result<Option<i32>>>,
        timeout: std::time::Duration,
    ) -> std::result::Result<Option<i32>, Box<dyn std::error::Error>> {
        let (server_tx, server_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = server
                .join()
                .map_err(|_| std::io::Error::other("the fake guest thread stopped"))
                .and_then(|result| result);
            let _ = server_tx.send(result);
        });
        let result = server_rx.recv_timeout(timeout)??;
        Ok(result)
    }

    #[test]
    fn relay_spawn_failure_bounds_cleanup_for_a_stuck_guest_process()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("guest.sock");
        let (signal_tx, signal_rx) = mpsc::channel();
        let server = spawn_fake_stuck_kill_guest(&socket, signal_tx)?;
        let socket_text = socket
            .to_str()
            .ok_or("the socket path must be UTF-8")?
            .to_owned();
        let controller = crate::Controller::open(&socket_text, 2000)?;
        let request = ExecRequest::new("/usr/bin/cakwe-agent");
        let (result_tx, result_rx) = mpsc::channel::<(Result<StreamingProcess>, Duration)>();
        let call = std::thread::spawn(move || {
            fail_next_wait_thread_spawn();
            let started = Instant::now();
            let result = exec_stream_with(&controller, &request);
            let _ = result_tx.send((result, started.elapsed()));
        });

        let signal = signal_rx.recv_timeout(Duration::from_secs(5))?;
        assert_eq!(
            signal, SIGKILL,
            "the failed relay setup must send SIGKILL to the stuck guest process"
        );
        let (result, elapsed) =
            result_rx.recv_timeout(KILL_COMPLETION_TIMEOUT + Duration::from_secs(2))?;
        assert!(
            elapsed < KILL_COMPLETION_TIMEOUT + Duration::from_secs(1),
            "the relay spawn cleanup must stop at its bound: {elapsed:?}"
        );
        match result {
            Err(VmError::Io(error)) => assert!(
                error
                    .to_string()
                    .contains("injected guest wait relay thread spawn failure"),
                "the original spawn error must stay visible: {error}"
            ),
            other => {
                return Err(
                    format!("expected the injected VmError::Io spawn error: {other:?}").into(),
                );
            }
        }
        call.join()
            .map_err(|_| std::io::Error::other("the exec call thread stopped"))?;
        let observed = join_fake_guest_with_timeout(server, Duration::from_secs(2))?;
        assert_eq!(
            observed,
            Some(SIGKILL),
            "the stuck fake guest must observe the cleanup kill before the connection closes"
        );
        Ok(())
    }

    #[test]
    fn wait_spawn_failure_bounds_cleanup_for_a_stuck_guest_process()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("guest.sock");
        let (signal_tx, signal_rx) = mpsc::channel();
        let server = spawn_fake_stuck_kill_guest(&socket, signal_tx)?;
        let socket_text = socket
            .to_str()
            .ok_or("the socket path must be UTF-8")?
            .to_owned();
        let controller = crate::Controller::open(&socket_text, 2000)?;
        let request = ExecRequest::new("/usr/bin/cakwe-agent");
        let guest = manual_guest_process(&controller, &request)?;
        let (result_tx, result_rx) = mpsc::channel::<(Result<GuestExit>, Duration)>();
        let call = std::thread::spawn(move || {
            fail_next_wait_thread_spawn();
            let started = Instant::now();
            let result = guest.wait_timeout(Duration::from_millis(50));
            let _ = result_tx.send((result, started.elapsed()));
        });

        let signal = signal_rx.recv_timeout(Duration::from_secs(5))?;
        assert_eq!(
            signal, SIGKILL,
            "the failed wait relay setup must send SIGKILL to the stuck guest process"
        );
        let (result, elapsed) =
            result_rx.recv_timeout(KILL_COMPLETION_TIMEOUT + Duration::from_secs(2))?;
        assert!(
            elapsed < KILL_COMPLETION_TIMEOUT + Duration::from_secs(1),
            "the wait spawn cleanup must stop at the completion grace: {elapsed:?}"
        );
        match result {
            Err(VmError::Io(error)) => assert!(
                error
                    .to_string()
                    .contains("injected guest wait relay thread spawn failure"),
                "the original spawn error must stay visible: {error}"
            ),
            other => {
                return Err(
                    format!("expected the injected VmError::Io spawn error: {other:?}").into(),
                );
            }
        }
        call.join()
            .map_err(|_| std::io::Error::other("the wait call thread stopped"))?;
        let observed = join_fake_guest_with_timeout(server, Duration::from_secs(2))?;
        assert_eq!(
            observed,
            Some(SIGKILL),
            "the stuck fake guest must observe the cleanup kill before the connection closes"
        );
        Ok(())
    }

    #[test]
    fn kill_within_spawn_failure_uses_its_remaining_deadline_for_cleanup()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("guest.sock");
        let (signal_tx, signal_rx) = mpsc::channel();
        let server = spawn_fake_stuck_kill_guest(&socket, signal_tx)?;
        let socket_text = socket
            .to_str()
            .ok_or("the socket path must be UTF-8")?
            .to_owned();
        let controller = crate::Controller::open(&socket_text, 2000)?;
        let request = ExecRequest::new("/usr/bin/cakwe-agent");
        let guest = manual_guest_process(&controller, &request)?;
        let kill_timeout = Duration::from_millis(250);
        let elapsed_bound = Duration::from_millis(800);
        let (result_tx, result_rx) = mpsc::channel::<(Result<GuestExit>, Duration)>();
        let call = std::thread::spawn(move || {
            fail_next_wait_thread_spawn();
            let started = Instant::now();
            let result = guest.kill_within(kill_timeout);
            let _ = result_tx.send((result, started.elapsed()));
        });

        let signal = signal_rx.recv_timeout(Duration::from_secs(5))?;
        assert_eq!(
            signal, SIGKILL,
            "the failed kill relay setup must send SIGKILL to the stuck guest process"
        );
        let (result, elapsed) = result_rx.recv_timeout(Duration::from_secs(2))?;
        assert!(
            elapsed < elapsed_bound,
            "kill_within cleanup must honor its remaining deadline: {elapsed:?}"
        );
        match result {
            Err(VmError::Io(error)) => assert!(
                error
                    .to_string()
                    .contains("injected guest wait relay thread spawn failure"),
                "the original spawn error must stay visible: {error}"
            ),
            other => {
                return Err(
                    format!("expected the injected VmError::Io spawn error: {other:?}").into(),
                );
            }
        }
        call.join()
            .map_err(|_| std::io::Error::other("the kill call thread stopped"))?;
        let observed = join_fake_guest_with_timeout(server, Duration::from_secs(2))?;
        assert_eq!(
            observed,
            Some(SIGKILL),
            "the stuck fake guest must observe the cleanup kill before the connection closes"
        );
        Ok(())
    }
}

#[cfg(test)]
mod error_tests {
    use std::collections::BTreeSet;
    use std::process::{Command, ExitStatus, Stdio};
    use std::time::Duration;

    use super::{KrunError, VmError, WorkerError, ensure_live, ensure_state};
    use crate::config::ConfigError;
    use crate::network_proxy::NetworkProxyError;
    use crate::state::VmState;

    fn exited_status() -> Result<ExitStatus, Box<dyn std::error::Error>> {
        #[cfg(unix)]
        let mut child = Command::new("sh")
            .arg("-c")
            .arg("exit 3")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        #[cfg(windows)]
        let mut child = Command::new("cmd")
            .arg("/C")
            .arg("exit 3")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(child.wait()?)
    }

    fn json_error() -> Result<serde_json::Error, Box<dyn std::error::Error>> {
        serde_json::from_str::<serde_json::Value>("{")
            .err()
            .ok_or("the json parse must fail".into())
    }

    fn recv_error() -> Result<std::sync::mpsc::RecvError, Box<dyn std::error::Error>> {
        let (sender, receiver) = std::sync::mpsc::channel::<()>();
        drop(sender);
        receiver.recv().err().ok_or("the recv must fail".into())
    }

    fn krun_error() -> Result<krun::PayloadError, Box<dyn std::error::Error>> {
        krun::Payload::load_external(
            std::path::Path::new("/missing/kernel"),
            krun::KernelFormat::Raw,
            Some(std::path::Path::new("/missing/initrd")),
            "",
        )
        .err()
        .ok_or("the payload load must fail".into())
    }

    fn configuration_error() -> Result<krun::ConfigurationError, Box<dyn std::error::Error>> {
        krun::VmmBuilder::new()
            .build()
            .err()
            .ok_or("the VMM build must fail".into())
    }

    fn control_error() -> Result<crate::ControllerError, Box<dyn std::error::Error>> {
        crate::Controller::open("/missing/cakwe.sock", 1)
            .err()
            .ok_or("the control open must fail".into())
    }

    fn all_worker_errors() -> Result<Vec<WorkerError>, Box<dyn std::error::Error>> {
        let errors = vec![
            WorkerError::MissingWorkerStdin,
            WorkerError::MissingWorkerConfig,
            WorkerError::Validation(ConfigError::InvalidVcpus),
            WorkerError::Config(json_error()?),
            WorkerError::ReadAgent {
                path: std::path::PathBuf::from("/missing/cakwe-agent"),
                source: std::io::Error::other("test failure"),
            },
            WorkerError::EmptyAgent(std::path::PathBuf::from("/empty/cakwe-agent")),
            WorkerError::WorkerSpawn(std::io::Error::other("test failure")),
            WorkerError::SignalWrite(std::io::Error::other("test failure")),
            WorkerError::InvalidSignal(300),
            WorkerError::AlreadyWaited,
            WorkerError::WaitTaskEnded(recv_error()?),
            WorkerError::WorkerStartup {
                code: "vm.test".to_owned(),
                message: "test failure".to_owned(),
            },
            WorkerError::WorkerExitedBeforeStart(exited_status()?),
            WorkerError::StartupTimeout(Duration::from_secs(1)),
            WorkerError::WorkerExit(exited_status()?),
            WorkerError::Krun(KrunError::Payload(krun_error()?)),
            WorkerError::Control(control_error()?),
            WorkerError::InvalidState {
                expected: "running",
                actual: VmState::Running,
            },
            WorkerError::Io(std::io::Error::other("test failure")),
        ];
        Ok(errors)
    }

    #[test]
    fn worker_error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<WorkerError>();
        assert_bounds::<VmError>();
    }

    #[test]
    fn worker_codes_are_unique() -> Result<(), Box<dyn std::error::Error>> {
        let errors = all_worker_errors()?;
        let expected = 19;
        assert_eq!(errors.len(), expected);
        let codes: BTreeSet<_> = errors.iter().map(WorkerError::code).collect();
        assert_eq!(codes.len(), errors.len());
        Ok(())
    }

    #[test]
    fn worker_messages_have_no_semicolon_or_trailing_period()
    -> Result<(), Box<dyn std::error::Error>> {
        for error in all_worker_errors()? {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
            assert!(
                !message.ends_with('.'),
                "the message must contain no trailing period: {message}"
            );
        }
        Ok(())
    }

    #[test]
    fn krun_error_details_keep_the_group_code() -> Result<(), Box<dyn std::error::Error>> {
        let payload = WorkerError::Krun(KrunError::Payload(krun_error()?));
        let configuration = WorkerError::Krun(KrunError::Configuration(configuration_error()?));
        assert_eq!(payload.code(), "vm.krun");
        assert_eq!(configuration.code(), "vm.krun");
        assert!(
            payload
                .to_string()
                .starts_with("libkrun returned an error: "),
            "the payload message must state the libkrun prefix: {payload}"
        );
        assert!(
            configuration
                .to_string()
                .starts_with("libkrun returned an error: "),
            "the configuration message must state the libkrun prefix: {configuration}"
        );
        let configuration_message = configuration.to_string();
        assert!(
            !configuration_message.contains(';'),
            "the configuration message must contain no semicolon: {configuration_message}"
        );
        assert!(
            !configuration_message.ends_with('.'),
            "the configuration message must contain no trailing period: {configuration_message}"
        );
        assert_eq!(KrunError::Payload(krun_error()?).code(), "vm.krun");
        Ok(())
    }

    #[test]
    fn invalid_signal_states_the_range() {
        let error = WorkerError::InvalidSignal(300);
        assert_eq!(
            error.to_string(),
            "the signal number 300 is outside the range 0 to 255"
        );
        assert_eq!(error.code(), "vm.invalid_signal");
    }

    #[test]
    fn agent_file_errors_name_the_path() {
        let read = WorkerError::ReadAgent {
            path: std::path::PathBuf::from("/missing/cakwe-agent"),
            source: std::io::Error::other("test failure"),
        };
        assert_eq!(read.code(), "vm.read_agent");
        assert!(
            read.to_string().contains("/missing/cakwe-agent"),
            "the error must name the agent path: {read}"
        );
        let empty = WorkerError::EmptyAgent(std::path::PathBuf::from("/empty/cakwe-agent"));
        assert_eq!(empty.code(), "vm.empty_agent");
        assert!(
            empty.to_string().contains("/empty/cakwe-agent"),
            "the error must name the agent path: {empty}"
        );
    }

    #[test]
    fn startup_timeout_states_the_duration() {
        let error = WorkerError::StartupTimeout(Duration::from_millis(30));
        assert_eq!(
            error.to_string(),
            "the VM worker did not report that it was ready within 30 ms"
        );
    }

    #[test]
    fn worker_exit_codes_match_the_old_table() {
        assert_eq!(WorkerError::MissingWorkerStdin.exit_code(), 2);
        assert_eq!(WorkerError::MissingWorkerConfig.exit_code(), 2);
        assert_eq!(
            WorkerError::Validation(ConfigError::InvalidVcpus).exit_code(),
            2
        );
        assert_eq!(
            WorkerError::Validation(ConfigError::MissingRootDisk(std::path::PathBuf::from(
                "disk"
            )))
            .exit_code(),
            1
        );
        assert_eq!(WorkerError::AlreadyWaited.exit_code(), 1);
        assert_eq!(
            WorkerError::InvalidState {
                expected: "running",
                actual: VmState::Stopped,
            }
            .exit_code(),
            1
        );
    }

    #[test]
    fn vm_error_delegates_code_and_exit_code() {
        let config: VmError = ConfigError::InvalidVcpus.into();
        assert_eq!(config.code(), "vm.invalid_vcpus");
        assert_eq!(config.exit_code(), 2);
        let worker: VmError = WorkerError::AlreadyWaited.into();
        assert_eq!(worker.code(), "vm.already_waited");
        assert_eq!(worker.exit_code(), 1);
        let proxy: VmError = NetworkProxyError::MissingNetworkProxy.into();
        assert_eq!(proxy.code(), "vm.missing_network_proxy");
        assert_eq!(proxy.exit_code(), 2);
        let io: VmError = std::io::Error::other("test failure").into();
        assert_eq!(io.code(), "vm.io");
        assert_eq!(io.exit_code(), 1);
    }

    #[test]
    fn pause_from_stopped_errors() -> Result<(), Box<dyn std::error::Error>> {
        let error = ensure_state(VmState::Stopped, VmState::Running, "running")
            .err()
            .ok_or("pause from stopped must fail")?;
        assert_eq!(error.code(), "vm.invalid_state");
        Ok(())
    }

    #[test]
    fn resume_from_running_errors() -> Result<(), Box<dyn std::error::Error>> {
        let error = ensure_state(VmState::Running, VmState::Paused, "paused")
            .err()
            .ok_or("resume from running must fail")?;
        assert_eq!(error.code(), "vm.invalid_state");
        Ok(())
    }

    #[test]
    fn stop_twice_errors_and_stop_on_paused_is_live() {
        assert!(ensure_live(VmState::Stopped, "running or paused").is_err());
        assert!(ensure_live(VmState::Paused, "running or paused").is_ok());
        assert!(ensure_live(VmState::Running, "running or paused").is_ok());
    }

    #[test]
    fn open_additional_controller_requires_a_live_vm() -> Result<(), Box<dyn std::error::Error>> {
        for state in [VmState::Running, VmState::Paused] {
            assert!(
                ensure_live(state, "running or paused").is_ok(),
                "the state {state:?} must accept a new controller"
            );
        }
        let error = ensure_live(VmState::Stopped, "running or paused")
            .err()
            .ok_or("the stopped state must reject a new controller")?;
        assert!(matches!(
            error,
            WorkerError::InvalidState {
                expected: "running or paused",
                actual: VmState::Stopped,
            }
        ));
        assert_eq!(error.code(), "vm.invalid_state");
        Ok(())
    }
}

#[cfg(test)]
mod stop_tests {
    use std::cell::RefCell;

    use super::{StopOps, VmError, stop_with};
    use crate::state::VmState;

    #[derive(Debug, PartialEq, Eq)]
    enum StopCall {
        Resume,
        Signal,
        Shutdown,
    }

    struct RecordingOps {
        calls: RefCell<Vec<StopCall>>,
        resume_fails: bool,
        signal_fails: bool,
        shutdown_fails: bool,
    }

    impl RecordingOps {
        fn new() -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                resume_fails: false,
                signal_fails: false,
                shutdown_fails: false,
            }
        }
    }

    impl StopOps for RecordingOps {
        fn resume(&mut self) -> Result<(), VmError> {
            self.calls.borrow_mut().push(StopCall::Resume);
            if self.resume_fails {
                Err(VmError::Io(std::io::Error::other("resume failed")))
            } else {
                Ok(())
            }
        }

        fn signal_termination(&mut self) -> Result<(), VmError> {
            self.calls.borrow_mut().push(StopCall::Signal);
            if self.signal_fails {
                Err(VmError::Io(std::io::Error::other("signal failed")))
            } else {
                Ok(())
            }
        }

        fn shutdown(&mut self) -> Result<(), VmError> {
            self.calls.borrow_mut().push(StopCall::Shutdown);
            if self.shutdown_fails {
                Err(VmError::Io(std::io::Error::other("shutdown failed")))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn stop_on_paused_resumes_signals_then_shuts_down() -> Result<(), Box<dyn std::error::Error>> {
        let mut ops = RecordingOps::new();
        stop_with(&mut ops, VmState::Paused)?;
        assert_eq!(
            *ops.calls.borrow(),
            [StopCall::Resume, StopCall::Signal, StopCall::Shutdown]
        );
        Ok(())
    }

    #[test]
    fn stop_on_running_signals_then_shuts_down() -> Result<(), Box<dyn std::error::Error>> {
        let mut ops = RecordingOps::new();
        stop_with(&mut ops, VmState::Running)?;
        assert_eq!(*ops.calls.borrow(), [StopCall::Signal, StopCall::Shutdown]);
        Ok(())
    }

    #[test]
    fn stop_on_stopped_errors_without_calls() -> Result<(), Box<dyn std::error::Error>> {
        let mut ops = RecordingOps::new();
        let error = stop_with(&mut ops, VmState::Stopped)
            .err()
            .ok_or("stop on stopped must fail")?;
        assert_eq!(error.code(), "vm.invalid_state");
        assert!(ops.calls.borrow().is_empty(), "no stop operation may run");
        Ok(())
    }

    #[test]
    fn stop_surfaces_shutdown_failure_after_best_effort_signal_failures()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut ops = RecordingOps::new();
        ops.resume_fails = true;
        ops.signal_fails = true;
        ops.shutdown_fails = true;
        let error = stop_with(&mut ops, VmState::Paused)
            .err()
            .ok_or("the shutdown failure must surface")?;
        assert_eq!(error.code(), "vm.io");
        assert!(
            error.to_string().contains("shutdown failed"),
            "the shutdown error must surface verbatim: {error}"
        );
        assert_eq!(
            *ops.calls.borrow(),
            [StopCall::Resume, StopCall::Signal, StopCall::Shutdown]
        );
        Ok(())
    }
}

#[cfg(test)]
mod cleanup_tests {
    use std::collections::VecDeque;
    use std::process::{Command, ExitStatus, Stdio};
    use std::time::Duration;

    use super::{VmError, WorkerError, await_ready, check_status, stop_worker};
    use crate::process_group::{ChildProcess, kill_and_reap, terminate_after_timeout};

    enum FakeStep<T> {
        Value(T),
        Error(&'static str),
    }

    struct FakeChild {
        try_wait: VecDeque<FakeStep<Option<ExitStatus>>>,
        wait: VecDeque<FakeStep<ExitStatus>>,
        kill_fails: bool,
        kill_calls: usize,
        wait_calls: usize,
        try_wait_calls: usize,
    }

    impl FakeChild {
        fn new() -> Self {
            Self {
                try_wait: VecDeque::new(),
                wait: VecDeque::new(),
                kill_fails: false,
                kill_calls: 0,
                wait_calls: 0,
                try_wait_calls: 0,
            }
        }
    }

    impl ChildProcess for FakeChild {
        fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
            self.try_wait_calls += 1;
            match self.try_wait.pop_front() {
                Some(FakeStep::Value(value)) => Ok(value),
                Some(FakeStep::Error(message)) => Err(std::io::Error::other(message)),
                None => Ok(None),
            }
        }

        fn kill(&mut self) -> std::io::Result<()> {
            self.kill_calls += 1;
            if self.kill_fails {
                Err(std::io::Error::other("injected kill failure"))
            } else {
                Ok(())
            }
        }

        fn wait(&mut self) -> std::io::Result<ExitStatus> {
            self.wait_calls += 1;
            match self.wait.pop_front() {
                Some(FakeStep::Value(status)) => Ok(status),
                Some(FakeStep::Error(message)) => Err(std::io::Error::other(message)),
                None => Err(std::io::Error::other("unexpected wait call")),
            }
        }
    }

    fn failed_status() -> std::result::Result<ExitStatus, Box<dyn std::error::Error>> {
        #[cfg(unix)]
        let mut child = Command::new("sh")
            .arg("-c")
            .arg("exit 3")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        #[cfg(windows)]
        let mut child = Command::new("cmd")
            .arg("/C")
            .arg("exit 3")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(child.wait()?)
    }

    #[test]
    fn a_successful_kill_reaps_and_reports_a_failed_worker_status()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let status = failed_status()?;
        let mut child = FakeChild::new();
        child.wait.push_back(FakeStep::Value(status));
        let mut reaped = false;

        let status = terminate_after_timeout(&mut child, &mut reaped)?;

        assert!(reaped, "the wait reaps the worker");
        assert_eq!(child.kill_calls, 1);
        assert_eq!(child.wait_calls, 1);
        assert!(
            matches!(
                check_status(status),
                Err(VmError::Worker(WorkerError::WorkerExit(_)))
            ),
            "the failed status still reports a worker exit"
        );
        assert!(reaped, "the reaped flag stays set after a failed status");
        Ok(())
    }

    #[test]
    fn a_failed_kill_reaps_an_exited_worker_without_a_wait()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let status = failed_status()?;
        let mut child = FakeChild::new();
        child.kill_fails = true;
        child.try_wait.push_back(FakeStep::Value(Some(status)));
        let mut reaped = false;

        let status = terminate_after_timeout(&mut child, &mut reaped)?;

        assert!(reaped, "try_wait reaps the exited worker");
        assert_eq!(child.kill_calls, 1);
        assert_eq!(child.try_wait_calls, 1);
        assert_eq!(child.wait_calls, 0, "a failed kill must not block in wait");
        assert!(
            check_status(status).is_err(),
            "the reaped failed status reports a worker exit"
        );
        Ok(())
    }

    #[test]
    fn a_failed_kill_leaves_a_live_worker_unreaped()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut child = FakeChild::new();
        child.kill_fails = true;
        let mut reaped = false;

        let error = terminate_after_timeout(&mut child, &mut reaped)
            .err()
            .ok_or("the failed kill must return the kill error")?;

        assert!(error.to_string().contains("injected kill failure"));
        assert!(!reaped, "a live worker remains unreaped for Drop");
        assert_eq!(child.kill_calls, 1);
        assert_eq!(child.try_wait_calls, 1);
        assert_eq!(child.wait_calls, 0, "a failed kill must not block in wait");
        Ok(())
    }

    #[test]
    fn a_failed_wait_leaves_the_worker_unreaped()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut child = FakeChild::new();
        child
            .wait
            .push_back(FakeStep::Error("injected wait failure"));
        let mut reaped = false;

        let error = terminate_after_timeout(&mut child, &mut reaped)
            .err()
            .ok_or("the failed wait must return an error")?;

        assert!(error.to_string().contains("injected wait failure"));
        assert!(!reaped, "a failed wait leaves the worker unreaped");
        assert_eq!(child.kill_calls, 1);
        assert_eq!(child.wait_calls, 1);
        Ok(())
    }

    #[test]
    fn an_exited_worker_is_not_signaled_during_startup_cleanup()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let status_file = tempfile::NamedTempFile::new()?;
        let status = failed_status()?;
        let mut child = FakeChild::new();
        child.try_wait.push_back(FakeStep::Value(Some(status)));
        let mut reaped = false;

        let error = await_ready(
            status_file.path(),
            Duration::from_secs(1),
            &mut child,
            &mut reaped,
        )
        .err()
        .ok_or("the exited worker must fail startup")?;

        assert!(matches!(error, WorkerError::WorkerExitedBeforeStart(_)));
        assert!(reaped, "await_ready records the reaped worker");
        stop_worker(&mut child, &mut reaped);
        assert_eq!(
            child.kill_calls, 0,
            "startup cleanup must not signal a reaped worker"
        );
        assert_eq!(child.try_wait_calls, 1);
        assert_eq!(
            child.wait_calls, 0,
            "startup cleanup must not wait a reaped worker"
        );
        Ok(())
    }

    #[test]
    fn cleanup_reaps_an_exited_worker_after_a_failed_kill()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let status = failed_status()?;
        let mut child = FakeChild::new();
        child.kill_fails = true;
        child.try_wait.push_back(FakeStep::Value(Some(status)));

        assert!(
            kill_and_reap(&mut child),
            "try_wait reaps the exited worker after a failed kill"
        );
        assert_eq!(child.kill_calls, 1);
        assert_eq!(child.try_wait_calls, 1);
        assert_eq!(child.wait_calls, 0);
        Ok(())
    }

    #[test]
    fn cleanup_retries_until_the_worker_is_reaped()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let status = failed_status()?;
        let mut child = FakeChild::new();
        child.kill_fails = true;

        assert!(
            !kill_and_reap(&mut child),
            "a live worker stays unreaped after a failed kill"
        );
        assert_eq!(child.kill_calls, 1);
        assert_eq!(child.try_wait_calls, 1);
        assert_eq!(child.wait_calls, 0);

        child.kill_fails = false;
        child.wait.push_back(FakeStep::Value(status));
        assert!(kill_and_reap(&mut child), "the retry reaps the worker");
        assert_eq!(child.kill_calls, 2);
        assert_eq!(child.wait_calls, 1);
        Ok(())
    }
}
