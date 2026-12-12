//! Host control endpoints for the guest.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// The host endpoint for guest control.
///
/// The enum is `#[non_exhaustive]` so another transport can be added later.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Control {
    /// An AF_UNIX domain socket.
    ///
    /// libkrun maps the guest control vsock port to this host path: a
    /// Unix socket on Unix hosts, a WinSock AF_UNIX socket on Windows
    /// hosts (Windows 10 1809+). The caller creates the parent
    /// directory and removes a stale socket before starting the VM.
    /// The path must fit the host socket address (at most 107 bytes);
    /// see [`crate::ConfigError::InvalidControlPath`].
    UnixSocket(PathBuf),
}

impl Control {
    /// Use a Unix domain socket.
    pub fn unix_socket(path: impl Into<PathBuf>) -> Self {
        Self::UnixSocket(path.into())
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    assert_send_sync::<Control>();
};
