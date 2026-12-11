//! The guest network proxy process for one VM.
//!
//! On Unix hosts the supervisor spawns `gvproxy` before the worker starts.
//! The worker attaches a virtio-net device backed by the proxy vfkit
//! socket. The guest then has a real network interface, and the monitor
//! reads its counters from the guest. Dropping the guard kills the proxy.
//! The proxy output goes to the null device. Nobody reads a pipe.
//! A full log pipe would stall a long-lived proxy network thread.

#[cfg(unix)]
use std::net::TcpListener;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::process::Child;
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use crate::error::{Error, Result};

/// The environment variable that names the network proxy binary.
#[cfg(unix)]
pub(crate) const PROXY_ENV: &str = "CAKWE_GVPROXY_BIN";

/// The file name of the network proxy binary on this host.
#[cfg(unix)]
const PROXY_FILE_NAME: &str = "gvproxy";

/// The time the proxy may take to create its socket.
#[cfg(unix)]
const READY_TIMEOUT: Duration = Duration::from_secs(10);

/// The gap between two readiness checks for the proxy socket.
#[cfg(unix)]
const READY_POLL: Duration = Duration::from_millis(5);

/// One running network proxy process and its socket directory.
///
/// The supervisor spawns the proxy only on Unix hosts. On Windows the
/// field stays empty and no proxy exists.
pub(crate) struct NetworkProxy {
    child: Child,
    #[cfg_attr(
        windows,
        expect(dead_code, reason = "the proxy socket is only read on Unix hosts")
    )]
    socket_path: PathBuf,
    _directory: tempfile::TempDir,
}

#[cfg(unix)]
impl NetworkProxy {
    /// Spawn the network proxy. Wait for its vfkit socket.
    ///
    /// The binary is `binary` when the caller set one. The binary is the
    /// file named by [`PROXY_ENV`] next. The last resort is a binary named
    /// `gvproxy` on `PATH`.
    /// # Errors
    ///
    /// Returns [`crate::Error::MissingNetworkProxy`] when no binary exists.
    /// Returns [`crate::Error::NetworkProxySpawn`] when the binary does not start.
    /// Returns [`crate::Error::NetworkProxyExited`] when the binary exits first.
    /// Returns [`crate::Error::NetworkProxyStartupTimeout`] when the socket does
    /// not appear in time.
    /// Returns [`crate::Error::NonUtf8Path`] when the socket path is not UTF-8.
    /// Returns [`crate::Error::Io`] when the temporary directory cannot be
    /// created. Returns [`crate::Error::Io`] when no loopback port can be bound.
    pub(crate) fn spawn(binary: Option<&Path>) -> Result<Self> {
        let binary = resolve_binary(binary)?;
        let directory = tempfile::tempdir()?;
        let socket_path = directory.path().join("net.sock");
        let socket_text = socket_path
            .to_str()
            .ok_or_else(|| Error::NonUtf8Path(socket_path.clone()))?;
        let port = free_port()?;
        let mut child = Command::new(&binary)
            .arg("-listen-vfkit")
            .arg(format!("unixgram://{socket_text}"))
            .arg("-ssh-port")
            .arg(port.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(Error::NetworkProxySpawn)?;
        wait_ready(&mut child, &socket_path)?;
        Ok(Self {
            child,
            socket_path,
            _directory: directory,
        })
    }

    /// Return the vfkit socket path of the proxy.
    pub(crate) fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

impl Drop for NetworkProxy {
    fn drop(&mut self) {
        // The guard owns one proxy for one VM. Dropping it ends the proxy
        // on every exit path, including a failed worker start.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Return the network proxy binary for `binary`, the environment, or `PATH`.
///
/// # Errors
///
/// Returns [`crate::Error::MissingNetworkProxy`] when no candidate is a file.
#[cfg(unix)]
fn resolve_binary(binary: Option<&Path>) -> Result<PathBuf> {
    // An explicit path is authoritative. A wrong path must fail at once
    // instead of silently spawning a different proxy binary.
    if let Some(path) = binary {
        return path
            .is_file()
            .then(|| path.to_path_buf())
            .ok_or(Error::MissingNetworkProxy);
    }
    if let Some(path) = std::env::var_os(PROXY_ENV) {
        let path = PathBuf::from(path);
        return path
            .is_file()
            .then_some(path)
            .ok_or(Error::MissingNetworkProxy);
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for directory in std::env::split_paths(&paths) {
            let candidate = directory.join(PROXY_FILE_NAME);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err(Error::MissingNetworkProxy)
}

/// Return one free TCP port on the loopback address.
///
/// The listener closes before the caller passes the port to the proxy.
/// Another process can take the port in between. The proxy then exits at
/// once and the caller reports the exit instead of a silent hang.
#[cfg(unix)]
fn free_port() -> Result<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let address = listener.local_addr()?;
    Ok(address.port())
}

/// Wait until the proxy socket exists or the proxy exits.
///
/// On timeout the function kills the proxy child.
///
/// # Errors
///
/// Returns [`crate::Error::NetworkProxyExited`] when the proxy exits first.
/// Returns [`crate::Error::NetworkProxyStartupTimeout`] after [`READY_TIMEOUT`].
/// Returns [`crate::Error::Io`] when the proxy status cannot be read.
#[cfg(unix)]
fn wait_ready(child: &mut Child, socket: &Path) -> Result<()> {
    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        if socket.exists() {
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            return Err(Error::NetworkProxyExited(status));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::NetworkProxyStartupTimeout(READY_TIMEOUT));
        }
        std::thread::sleep(READY_POLL);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_free_port_is_not_zero() -> std::result::Result<(), Box<dyn std::error::Error>> {
        assert_ne!(free_port()?, 0, "the port must name a real listener slot");
        Ok(())
    }

    #[test]
    fn a_missing_explicit_binary_reports_the_proxy_as_missing()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let error = NetworkProxy::spawn(Some(Path::new("/nonexistent/cakwe-gvproxy-test")))
            .err()
            .ok_or("the spawn must fail")?;
        assert_eq!(error.code(), "vm.missing_network_proxy");
        Ok(())
    }
}
