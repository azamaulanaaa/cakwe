//! VM errors.

#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::ExitStatus;
use std::time::Duration;

use crate::state::VmState;

/// An error from booting or controlling a VM.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The root disk path does not name a regular file.
    #[error("the root disk `{0}` does not exist or is not a regular file")]
    MissingRootDisk(PathBuf),
    /// A path is not valid UTF-8.
    #[error("the path is not valid UTF-8: `{0}`")]
    NonUtf8Path(PathBuf),
    /// The number of vCPUs is zero.
    #[error("the number of vCPUs is zero, but it must be greater than zero")]
    InvalidVcpus,
    /// The guest memory is zero.
    #[error("the guest memory is zero, but it must be greater than zero")]
    InvalidMemory,
    /// The idle command is empty.
    #[error("the idle command is empty")]
    EmptyIdle,
    /// The control endpoint is not set.
    #[error("the control endpoint is not set")]
    MissingControl,
    /// The worker standard input is unavailable.
    #[error("the worker standard input is unavailable")]
    MissingWorkerStdin,
    /// The worker configuration path is missing.
    #[error("the worker configuration path is missing")]
    MissingWorkerConfig,
    /// A disk id is empty.
    #[error("the disk id is empty")]
    DiskIdEmpty,
    /// A disk id names the root disk.
    #[error("the disk id `vda` names the root disk")]
    DiskIdIsRoot,
    /// A disk id is a duplicate.
    #[error("the VM configuration uses the duplicate disk id `{id}`")]
    DuplicateDiskId {
        /// The repeated disk id.
        id: String,
    },
    /// A disk path does not name a regular file.
    #[error("the disk path `{}` does not exist or is not a regular file", path.display())]
    MissingDisk {
        /// The disk path.
        path: PathBuf,
    },
    /// A timeout does not fit in the API or in an instant.
    #[error("the timeout is too large: {} ms", .0.as_millis())]
    InvalidTimeout(Duration),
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
    /// The worker configuration could not be serialized or parsed.
    #[error("the VM worker configuration is not valid JSON: {0}")]
    Config(#[from] serde_json::Error),
    /// The VM worker could not start.
    #[error("the VM worker could not start: {0}")]
    WorkerSpawn(#[source] std::io::Error),
    /// The guest process signal pipe failed.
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
    Krun(#[from] krun::VmmError),
    /// The guest init configuration failed.
    #[error("the guest init configuration returned an error: {0}")]
    Init(#[from] krun_init_blob::ConfigError),
    /// The guest init overlay failed.
    #[error("the guest init overlay returned an error: {0}")]
    Apply(#[from] krun_init_blob::ApplyError),
    /// The guest control channel failed.
    #[cfg(unix)]
    #[error("the guest control channel returned an error: {0}")]
    Control(#[from] krun_init_blob::ControlError),
    /// The guest control channel failed.
    #[cfg(windows)]
    #[error("the guest control channel returned an error: {0}")]
    Control(#[from] crate::winclient::ControlError),
    /// The control socket path is too long for the host socket address.
    #[error("the control socket path `{0}` exceeds the host address limit")]
    InvalidControlPath(PathBuf),
    /// The guest network proxy binary is missing.
    #[error("the guest network proxy `gvproxy` is missing")]
    MissingNetworkProxy,
    /// The guest network proxy could not start.
    #[error("the guest network proxy could not start: {0}")]
    NetworkProxySpawn(#[source] std::io::Error),
    /// The guest network proxy exited before it was ready.
    #[error("the guest network proxy exited before it was ready: {}", exit_status_text(.0))]
    NetworkProxyExited(ExitStatus),
    /// The guest network proxy did not become ready in time.
    #[error("the guest network proxy did not become ready within {} ms", .0.as_millis())]
    NetworkProxyStartupTimeout(Duration),
    /// The network socket path is too long for the host socket address.
    #[error("the network socket path `{0}` exceeds the host address limit")]
    InvalidNetworkSocketPath(PathBuf),
}

impl Error {
    /// Return a stable code for this error.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingRootDisk(_) => "vm.missing_root_disk",
            Self::NonUtf8Path(_) => "vm.non_utf8_path",
            Self::InvalidVcpus => "vm.invalid_vcpus",
            Self::InvalidMemory => "vm.invalid_memory",
            Self::EmptyIdle => "vm.empty_idle",
            Self::MissingControl => "vm.missing_control",
            Self::MissingWorkerStdin => "vm.missing_worker_stdin",
            Self::MissingWorkerConfig => "vm.missing_worker_config",
            Self::DiskIdEmpty => "vm.disk_id_empty",
            Self::DiskIdIsRoot => "vm.disk_id_is_root",
            Self::DuplicateDiskId { .. } => "vm.duplicate_disk_id",
            Self::MissingDisk { .. } => "vm.missing_disk",
            Self::InvalidTimeout(_) => "vm.invalid_timeout",
            Self::InvalidState { .. } => "vm.invalid_state",
            Self::Io(_) => "vm.io",
            Self::Config(_) => "vm.config",
            Self::WorkerSpawn(_) => "vm.worker_spawn",
            Self::SignalWrite(_) => "vm.signal_write",
            Self::InvalidSignal(_) => "vm.invalid_signal",
            Self::AlreadyWaited => "vm.already_waited",
            Self::WaitTaskEnded(_) => "vm.wait_task_ended",
            Self::WorkerStartup { .. } => "vm.worker_startup",
            Self::WorkerExitedBeforeStart(_) => "vm.worker_exited_before_start",
            Self::StartupTimeout(_) => "vm.startup_timeout",
            Self::WorkerExit(_) => "vm.worker_exit",
            Self::Krun(_) => "vm.krun",
            Self::Init(_) => "vm.init",
            Self::Apply(_) => "vm.apply",
            Self::Control(_) => "vm.control",
            Self::InvalidControlPath(_) => "vm.invalid_control_path",
            Self::MissingNetworkProxy => "vm.missing_network_proxy",
            Self::NetworkProxySpawn(_) => "vm.network_proxy_spawn",
            Self::NetworkProxyExited(_) => "vm.network_proxy_exited",
            Self::NetworkProxyStartupTimeout(_) => "vm.network_proxy_startup_timeout",
            Self::InvalidNetworkSocketPath(_) => "vm.invalid_network_socket_path",
        }
    }

    /// Return the process exit code for this error.
    ///
    /// Configuration errors use code 2. Other errors use code 1.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::InvalidVcpus
            | Self::InvalidMemory
            | Self::EmptyIdle
            | Self::MissingControl
            | Self::MissingWorkerStdin
            | Self::MissingWorkerConfig
            | Self::DiskIdEmpty
            | Self::DiskIdIsRoot
            | Self::DuplicateDiskId { .. }
            | Self::MissingDisk { .. }
            | Self::InvalidTimeout(_)
            | Self::InvalidControlPath(_)
            | Self::InvalidNetworkSocketPath(_)
            | Self::MissingNetworkProxy
            | Self::Config(_) => 2,
            _ => 1,
        }
    }
}

/// Format an exit status without Rust debug syntax.
#[cfg(unix)]
fn exit_status_text(status: &ExitStatus) -> String {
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
fn exit_status_text(status: &ExitStatus) -> String {
    if let Some(code) = status.code() {
        format!("exit code {code}")
    } else {
        "an unknown status".to_owned()
    }
}

/// The result type for this crate.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::process::{Command, ExitStatus, Stdio};
    use std::time::Duration;

    use super::Error;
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

    fn krun_error() -> Result<krun::VmmError, Box<dyn std::error::Error>> {
        krun::Payload::load_external(
            "/missing/kernel",
            krun::KernelFormat::Raw,
            Some("/missing/initrd"),
            "",
        )
        .err()
        .ok_or("the payload load must fail".into())
    }

    fn init_error() -> Result<krun_init_blob::ConfigError, Box<dyn std::error::Error>> {
        krun_init_blob::Builder::from_oci_json("{")
            .err()
            .ok_or("the init parse must fail".into())
    }

    #[cfg(unix)]
    fn apply_error() -> Result<krun_init_blob::ApplyError, Box<dyn std::error::Error>> {
        let config = krun_init_blob::Config::builder()
            .control_socket("/tmp/cakwe.sock")
            .build();
        let mut overlay = krun::FsOverlay::new();
        let mut payload = krun::Payload::load_firmware("/missing/firmware", "")?;
        config
            .apply(&mut overlay, &mut payload)
            .err()
            .ok_or("the apply must fail".into())
    }

    fn control_error() -> Result<crate::ControllerError, Box<dyn std::error::Error>> {
        crate::Controller::open("/missing/cakwe.sock", 1)
            .err()
            .ok_or("the control open must fail".into())
    }

    #[cfg_attr(
        not(unix),
        expect(unused_mut, reason = "the Apply entry is only pushed on Unix")
    )]
    fn all_errors() -> Result<Vec<Error>, Box<dyn std::error::Error>> {
        let mut errors = vec![
            Error::MissingRootDisk(std::path::PathBuf::from("disk")),
            Error::NonUtf8Path(std::path::PathBuf::from("path")),
            Error::InvalidVcpus,
            Error::InvalidMemory,
            Error::EmptyIdle,
            Error::MissingControl,
            Error::MissingWorkerStdin,
            Error::MissingWorkerConfig,
            Error::DiskIdEmpty,
            Error::DiskIdIsRoot,
            Error::DuplicateDiskId {
                id: "vdb".to_owned(),
            },
            Error::MissingDisk {
                path: std::path::PathBuf::from("disk"),
            },
            Error::InvalidTimeout(Duration::from_secs(1)),
            Error::InvalidState {
                expected: "running",
                actual: VmState::Running,
            },
            Error::Io(std::io::Error::other("test failure")),
            Error::Config(json_error()?),
            Error::WorkerSpawn(std::io::Error::other("test failure")),
            Error::SignalWrite(std::io::Error::other("test failure")),
            Error::InvalidSignal(300),
            Error::AlreadyWaited,
            Error::WaitTaskEnded(recv_error()?),
            Error::WorkerStartup {
                code: "vm.test".to_owned(),
                message: "test failure".to_owned(),
            },
            Error::WorkerExitedBeforeStart(exited_status()?),
            Error::StartupTimeout(Duration::from_secs(1)),
            Error::WorkerExit(exited_status()?),
            Error::Krun(krun_error()?),
            Error::Init(init_error()?),
            Error::Control(control_error()?),
            Error::InvalidControlPath(std::path::PathBuf::from("control.sock")),
            Error::MissingNetworkProxy,
            Error::NetworkProxySpawn(std::io::Error::other("test failure")),
            Error::NetworkProxyExited(exited_status()?),
            Error::NetworkProxyStartupTimeout(Duration::from_secs(1)),
            Error::InvalidNetworkSocketPath(std::path::PathBuf::from("net.sock")),
        ];
        #[cfg(unix)]
        errors.push(Error::Apply(apply_error()?));
        Ok(errors)
    }

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<Error>();
    }

    #[test]
    fn codes_are_unique() -> Result<(), Box<dyn std::error::Error>> {
        let errors = all_errors()?;
        let codes: BTreeSet<_> = errors.iter().map(Error::code).collect();
        assert_eq!(codes.len(), errors.len());
        Ok(())
    }

    #[test]
    fn messages_have_no_semicolon() -> Result<(), Box<dyn std::error::Error>> {
        for error in all_errors()? {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
        }
        Ok(())
    }

    #[test]
    fn duplicate_disk_id_states_the_problem() {
        let error = Error::DuplicateDiskId {
            id: "vdb".to_owned(),
        };
        assert_eq!(
            error.to_string(),
            "the VM configuration uses the duplicate disk id `vdb`"
        );
        assert_eq!(error.code(), "vm.duplicate_disk_id");
    }

    #[test]
    fn invalid_signal_states_the_range() {
        let error = Error::InvalidSignal(300);
        assert_eq!(
            error.to_string(),
            "the signal number 300 is outside the range 0 to 255"
        );
        assert_eq!(error.code(), "vm.invalid_signal");
    }

    #[test]
    fn invalid_timeout_states_the_limit() {
        let error = Error::InvalidTimeout(Duration::from_millis(u64::from(u32::MAX) + 1));
        assert!(error.to_string().contains("4294967296"));
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn startup_timeout_states_the_duration() {
        let error = Error::StartupTimeout(Duration::from_millis(30));
        assert_eq!(
            error.to_string(),
            "the VM worker did not report that it was ready within 30 ms"
        );
    }

    #[test]
    fn invalid_network_socket_path_states_the_limit() {
        let error =
            Error::InvalidNetworkSocketPath(std::path::PathBuf::from("/very/long/net.sock"));
        assert_eq!(
            error.to_string(),
            "the network socket path `/very/long/net.sock` exceeds the host address limit"
        );
    }

    #[test]
    fn network_proxy_startup_timeout_states_the_duration() {
        let error = Error::NetworkProxyStartupTimeout(Duration::from_millis(30));
        assert_eq!(
            error.to_string(),
            "the guest network proxy did not become ready within 30 ms"
        );
    }
}
