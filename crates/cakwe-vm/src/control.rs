//! Host control endpoints for the guest.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// The host endpoint for guest control.
///
/// The enum is `#[non_exhaustive]` so another transport can be added later.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Control {
    /// A Unix domain socket.
    ///
    /// libkrun maps the guest control vsock port to this host path. The
    /// caller creates the parent directory and removes a stale socket before
    /// starting the VM.
    UnixSocket(PathBuf),
}

impl Control {
    /// Use a Unix domain socket.
    pub fn unix_socket(path: impl Into<PathBuf>) -> Self {
        Self::UnixSocket(path.into())
    }
}
