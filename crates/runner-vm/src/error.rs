//! VM errors.

use std::path::PathBuf;
use std::process::ExitStatus;
use std::time::Duration;

use crate::state::VmState;

/// An error from booting or controlling a VM.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The root disk path does not name a regular file.
    #[error("the root disk does not exist: {0}")]
    MissingRootDisk(PathBuf),
    /// A path is not valid UTF-8.
    #[error("the path is not valid UTF-8: {0}")]
    NonUtf8Path(PathBuf),
    /// The configuration is not usable.
    #[error("invalid VM configuration: {0}")]
    InvalidConfiguration(&'static str),
    /// A disk attachment is not usable.
    #[error("invalid disk attachment: {0}")]
    InvalidDisk(String),
    /// The control timeout does not fit in the libkrun API.
    #[error("the control timeout is too large: {0:?}")]
    InvalidTimeout(Duration),
    /// The VM is in the wrong state for this operation.
    #[error("invalid VM state: expected {expected}, found {actual:?}")]
    InvalidState {
        /// The state the operation requires.
        expected: &'static str,
        /// The current state.
        actual: VmState,
    },
    /// I/O failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The worker configuration could not be serialized or parsed.
    #[error("worker configuration: {0}")]
    Config(#[from] serde_json::Error),
    /// The VM worker could not start.
    #[error("could not start the VM worker: {0}")]
    Spawn(std::io::Error),
    /// The guest process signal pipe failed.
    #[error("could not signal the guest process: {0}")]
    Signal(std::io::Error),
    /// The signal number does not fit in the control protocol.
    #[error("invalid signal number: {0}")]
    InvalidSignal(i32),
    /// The guest process was already waited for.
    #[error("the guest process was already waited for")]
    ProcessExited,
    /// The guest process wait task failed.
    #[error("the guest process wait task failed")]
    ProcessWait,
    /// The worker failed while preparing the VM.
    #[error("the VM worker failed during startup: {0}")]
    WorkerStartup(String),
    /// The worker exited before it reported a startup status.
    #[error("the VM worker exited before reporting readiness: {0:?}")]
    WorkerExitedBeforeStart(ExitStatus),
    /// The worker did not report a startup status in time.
    #[error("the VM worker did not report readiness in time")]
    StartupTimeout,
    /// The worker exited unsuccessfully.
    #[error("the VM worker exited with {0:?}")]
    WorkerExit(ExitStatus),
    /// The libkrun VM failed.
    #[error("libkrun: {0}")]
    Krun(#[from] krun::VmmError),
    /// The guest init configuration failed.
    #[error("guest init: {0}")]
    Init(#[from] krun_init_blob::ConfigError),
    /// The guest init overlay failed.
    #[error("guest init overlay: {0}")]
    Apply(#[from] krun_init_blob::ApplyError),
    /// The guest control channel failed.
    #[error("guest control: {0}")]
    Control(#[from] krun_init_blob::ControlError),
    /// The control thread panicked.
    #[error("the guest control thread panicked")]
    WorkerPanicked,
}

/// The result type for this crate.
pub type Result<T> = std::result::Result<T, Error>;
