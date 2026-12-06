//! VM lifecycle state.

use std::fmt;

/// The lifecycle state of a running VM handle.
///
/// The enum is `#[non_exhaustive]` so checkpoint states can be added later.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum VmState {
    /// The VM is running.
    Running,
    /// The VM is paused.
    Paused,
    /// The VM has stopped.
    Stopped,
}

impl fmt::Display for VmState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Running => formatter.write_str("running"),
            Self::Paused => formatter.write_str("paused"),
            Self::Stopped => formatter.write_str("stopped"),
        }
    }
}
