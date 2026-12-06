//! VM errors.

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
    /// A disk id is used more than once.
    #[error("the VM configuration uses the disk id `{id}` more than once")]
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
    /// The control timeout does not fit in the libkrun API.
    #[error(
        "the control timeout is too large: {} ms, but the maximum is {} ms",
        .0.as_millis(),
        u32::MAX
    )]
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
    WorkerSpawn(std::io::Error),
    /// The guest process signal pipe failed.
    #[error("the guest process signal pipe returned an error: {0}")]
    SignalWrite(std::io::Error),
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
    #[error("the guest control channel returned an error: {0}")]
    Control(#[from] krun_init_blob::ControlError),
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
            | Self::Config(_) => 2,
            _ => 1,
        }
    }
}

/// Format an exit status without Rust debug syntax.
fn exit_status_text(status: &ExitStatus) -> String {
    if let Some(signal) = status.signal() {
        format!("signal {signal}")
    } else if let Some(code) = status.code() {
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
    use std::time::Duration;

    use super::Error;

    #[test]
    fn codes_are_unique() {
        let codes = [
            "vm.missing_root_disk",
            "vm.non_utf8_path",
            "vm.invalid_vcpus",
            "vm.invalid_memory",
            "vm.empty_idle",
            "vm.missing_control",
            "vm.missing_worker_stdin",
            "vm.missing_worker_config",
            "vm.disk_id_empty",
            "vm.disk_id_is_root",
            "vm.duplicate_disk_id",
            "vm.missing_disk",
            "vm.invalid_timeout",
            "vm.invalid_state",
            "vm.io",
            "vm.config",
            "vm.worker_spawn",
            "vm.signal_write",
            "vm.invalid_signal",
            "vm.already_waited",
            "vm.wait_task_ended",
            "vm.worker_startup",
            "vm.worker_exited_before_start",
            "vm.startup_timeout",
            "vm.worker_exit",
            "vm.krun",
            "vm.init",
            "vm.apply",
            "vm.control",
        ];
        let unique: BTreeSet<_> = codes.iter().collect();
        assert_eq!(unique.len(), codes.len());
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
        assert!(error.to_string().contains("4294967295"));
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
}
