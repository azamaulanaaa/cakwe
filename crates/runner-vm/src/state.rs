//! VM lifecycle state.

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
