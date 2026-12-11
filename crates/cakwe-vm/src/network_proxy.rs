//! The guest network proxy process for one VM.
//!
//! The supervisor spawns `gvproxy` before the worker starts. The worker
//! attaches a virtio-net device backed by the proxy socket. The guest
//! then has a real network interface, and the monitor reads its
//! counters from the guest. Dropping the guard kills the proxy.
//! The proxy output goes to the null device. Nobody reads a pipe.
//! A full log pipe would stall a long-lived proxy network thread.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::config::MAX_SOCKET_PATH_BYTES;
use crate::error::{Error, Result};

/// The environment variable that names the network proxy binary.
pub(crate) const PROXY_ENV: &str = "CAKWE_GVPROXY_BIN";

/// The file name of the network proxy binary on this host.
#[cfg(windows)]
const PROXY_FILE_NAME: &str = "gvproxy.exe";
/// The file name of the network proxy binary on this host.
#[cfg(not(windows))]
const PROXY_FILE_NAME: &str = "gvproxy";

/// The time the proxy may take to create its socket.
const READY_TIMEOUT: Duration = Duration::from_secs(10);

/// The gap between two readiness checks for the proxy socket.
const READY_POLL: Duration = Duration::from_millis(5);

/// One running network proxy process and its socket directory.
pub(crate) struct NetworkProxy {
    child: Child,
    socket_path: PathBuf,
    _directory: tempfile::TempDir,
}

impl NetworkProxy {
    /// Spawn the network proxy. Wait for its socket.
    ///
    /// The binary is `binary` when the caller set one. The binary is the
    /// file named by [`PROXY_ENV`] next. The last resort is a binary named
    /// `gvproxy` on `PATH`. The binary is `gvproxy.exe` on Windows.
    /// # Errors
    ///
    /// Returns [`crate::Error::MissingNetworkProxy`] when no binary exists.
    /// Returns [`crate::Error::NetworkProxySpawn`] when the binary does not start.
    /// Returns [`crate::Error::NetworkProxyExited`] when the binary exits first.
    /// Returns [`crate::Error::NetworkProxyStartupTimeout`] when the socket does
    /// not appear in time.
    /// Returns [`crate::Error::NonUtf8Path`] when the socket path is not UTF-8.
    /// Returns [`crate::Error::InvalidNetworkSocketPath`] when the socket
    /// path exceeds the host socket address limit.
    /// Returns [`crate::Error::Io`] when the temporary directory cannot be
    /// created. Returns [`crate::Error::Io`] when no loopback port can be bound.
    /// Returns [`crate::Error::Io`] when the proxy status cannot be read.
    pub(crate) fn spawn(binary: Option<&Path>) -> Result<Self> {
        let binary = resolve_binary(binary)?;
        let directory = tempfile::tempdir()?;
        let socket_path = directory.path().join("net.sock");
        let socket_text = validate_socket_path(&socket_path)?;
        let port = free_port()?;
        let mut command = Command::new(&binary);
        #[cfg(windows)]
        command
            .arg("-listen-qemu")
            .arg(format!("unix:///{}", socket_text.replace('\\', "/")));
        #[cfg(not(windows))]
        command
            .arg("-listen-vfkit")
            .arg(format!("unixgram://{socket_text}"));
        let mut child = command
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

    /// Return the proxy socket path.
    pub(crate) fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Freeze the proxy process. The guest keeps its address. No frame
    /// crosses the proxy until [`Self::resume`] runs.
    ///
    /// Frames the guest sends while frozen stay in the host socket
    /// buffer. The buffer is bounded by the host socket limit.
    /// # Errors
    ///
    /// Returns [`crate::Error::Io`] when the freeze call fails.
    pub(crate) fn freeze(&self) -> Result<()> {
        #[cfg(unix)]
        {
            signal_process(self.child.id(), nix::sys::signal::Signal::SIGSTOP, "freeze")
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::{AsHandle, AsRawHandle};

            crate::suspend::suspend_process(self.child.as_handle().as_raw_handle())
        }
        #[cfg(not(any(unix, windows)))]
        {
            Ok(())
        }
    }

    /// Resume the proxy process after [`Self::freeze`].
    ///
    /// Frames queued during the freeze cross the proxy again.
    /// # Errors
    ///
    /// Returns [`crate::Error::Io`] when the resume call fails.
    pub(crate) fn resume(&self) -> Result<()> {
        #[cfg(unix)]
        {
            signal_process(self.child.id(), nix::sys::signal::Signal::SIGCONT, "resume")
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::{AsHandle, AsRawHandle};

            crate::suspend::resume_process(self.child.as_handle().as_raw_handle())
        }
        #[cfg(not(any(unix, windows)))]
        {
            Ok(())
        }
    }
}

/// Send one signal to one proxy child process.
///
/// # Errors
///
/// Returns [`crate::Error::Io`] when the signal fails.
#[cfg(unix)]
fn signal_process(pid: u32, signal: nix::sys::signal::Signal, action: &str) -> Result<()> {
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), signal).map_err(|error| {
        Error::Io(std::io::Error::other(format!(
            "the network proxy {action} signal failed: {error}"
        )))
    })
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

/// Return the socket path as text. Check the host address length limit.
///
/// # Errors
///
/// Returns [`crate::Error::NonUtf8Path`] when the socket path is not UTF-8.
/// Returns [`crate::Error::InvalidNetworkSocketPath`] when the path is
/// longer than [`MAX_SOCKET_PATH_BYTES`] bytes.
fn validate_socket_path(path: &Path) -> Result<&str> {
    let text = path
        .to_str()
        .ok_or_else(|| Error::NonUtf8Path(path.to_path_buf()))?;
    if text.len() > MAX_SOCKET_PATH_BYTES {
        return Err(Error::InvalidNetworkSocketPath(path.to_path_buf()));
    }
    Ok(text)
}

#[cfg(test)]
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

    #[test]
    fn a_short_socket_path_is_valid() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let text = validate_socket_path(Path::new("/tmp/net.sock"))?;
        assert_eq!(text, "/tmp/net.sock");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn resume_continues_a_frozen_child() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let child = Command::new("sleep").arg("30").spawn()?;
        let pid = child.id();
        let proxy = NetworkProxy {
            child,
            socket_path: PathBuf::from("/tmp/net.sock"),
            _directory: tempfile::tempdir()?,
        };
        // Signal delivery is asynchronous. Poll the child state with
        // a deadline instead of reading it once.
        let is_stopped = |pid: u32| -> std::result::Result<bool, Box<dyn std::error::Error>> {
            let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
            let line = status
                .lines()
                .find(|line| line.starts_with("State:"))
                .ok_or("the child status must name a state")?;
            Ok(line.contains("\tT"))
        };
        let wait_stopped =
            |pid: u32, want: bool| -> std::result::Result<(), Box<dyn std::error::Error>> {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
                while is_stopped(pid)? != want {
                    if std::time::Instant::now() >= deadline {
                        return Err(format!("the child state must reach stopped={want}").into());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Ok(())
            };
        proxy.freeze()?;
        wait_stopped(pid, true)?;
        proxy.resume()?;
        wait_stopped(pid, false)?;
        Ok(())
    }

    #[test]
    fn a_long_socket_path_is_rejected() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let long = format!("/{}.sock", "x".repeat(108));
        let error = validate_socket_path(Path::new(&long))
            .err()
            .ok_or("the long path must fail")?;
        assert_eq!(error.code(), "vm.invalid_network_socket_path");
        Ok(())
    }
}
