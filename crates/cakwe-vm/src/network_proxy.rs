//! The guest network proxy process for one VM.
//!
//! The supervisor spawns `gvproxy` before the worker starts. The worker
//! attaches a virtio-net device backed by the proxy socket. The guest
//! then has a real network interface, and the monitor reads its
//! counters from the guest. Dropping the guard kills the proxy process
//! group on Unix or the proxy process on Windows, then reaps it. Windows
//! does not yet clean up descendant processes. The proxy output goes to
//! the null device. Nobody reads a pipe. A full log pipe would stall a
//! long-lived proxy network thread.

use std::net::TcpListener;
#[cfg(unix)]
use std::os::unix::process::CommandExt as _;
#[cfg(windows)]
use std::os::windows::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::config::MAX_SOCKET_PATH_BYTES;
use crate::process_group::ChildProcess;

/// A result with [`NetworkProxyError`] as the error type.
pub(crate) type Result<T> = std::result::Result<T, NetworkProxyError>;

/// An error from the guest network proxy.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NetworkProxyError {
    /// The guest network proxy binary is missing.
    #[error("the guest network proxy `gvproxy` is missing")]
    MissingNetworkProxy,
    /// The guest network proxy could not start.
    #[error("the guest network proxy could not start: {0}")]
    NetworkProxySpawn(#[source] std::io::Error),
    /// The guest network proxy exited before it was ready.
    #[error("the guest network proxy exited before it was ready: {}", crate::vm::exit_status_text(.0))]
    NetworkProxyExited(std::process::ExitStatus),
    /// The guest network proxy did not become ready in time.
    #[error("the guest network proxy did not become ready within {} ms", .0.as_millis())]
    NetworkProxyStartupTimeout(Duration),
    /// The network socket path is too long for the host socket address.
    #[error("the network socket path `{0}` exceeds the host address limit")]
    InvalidNetworkSocketPath(PathBuf),
    /// A path is not valid UTF-8.
    #[error("the path is not valid UTF-8: `{0}`")]
    NonUtf8Path(PathBuf),
    /// A file read or write failed.
    #[error("the VM worker could not read or write a file: {0}")]
    Io(#[from] std::io::Error),
}

impl NetworkProxyError {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingNetworkProxy => "vm.missing_network_proxy",
            Self::NetworkProxySpawn(_) => "vm.network_proxy_spawn",
            Self::NetworkProxyExited(_) => "vm.network_proxy_exited",
            Self::NetworkProxyStartupTimeout(_) => "vm.network_proxy_startup_timeout",
            Self::InvalidNetworkSocketPath(_) => "vm.invalid_network_socket_path",
            Self::NonUtf8Path(_) => "vm.non_utf8_path",
            Self::Io(_) => "vm.io",
        }
    }

    /// Return the process exit code for this error.
    ///
    /// The missing proxy and the long socket path use code 2. Other
    /// errors use code 1.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::MissingNetworkProxy | Self::InvalidNetworkSocketPath(_) => 2,
            Self::NetworkProxySpawn(_)
            | Self::NetworkProxyExited(_)
            | Self::NetworkProxyStartupTimeout(_)
            | Self::NonUtf8Path(_)
            | Self::Io(_) => 1,
        }
    }
}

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
    /// Returns [`crate::NetworkProxyError::MissingNetworkProxy`] when no binary exists.
    /// Returns [`crate::NetworkProxyError::NetworkProxySpawn`] when the binary does not start.
    /// Returns [`crate::NetworkProxyError::NetworkProxyExited`] when the binary exits first.
    /// Returns [`crate::NetworkProxyError::NetworkProxyStartupTimeout`] when the socket does
    /// not appear in time.
    /// Returns [`crate::NetworkProxyError::NonUtf8Path`] when the socket path is not UTF-8.
    /// Returns [`crate::NetworkProxyError::InvalidNetworkSocketPath`] when the socket
    /// path exceeds the host socket address limit.
    /// Returns [`crate::NetworkProxyError::Io`] when the temporary directory cannot be
    /// created. Returns [`crate::NetworkProxyError::Io`] when no loopback port can be bound.
    /// Returns [`crate::NetworkProxyError::Io`] when the proxy status cannot be read.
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
        // The proxy runs in its own process group. A terminal
        // Ctrl+C then reaches the supervisor only. The supervisor
        // owns the proxy lifetime through the drop guard.
        #[cfg(unix)]
        command.process_group(0);
        #[cfg(windows)]
        command.creation_flags(0x0000_0200);
        let mut child = command
            .arg("-ssh-port")
            .arg(port.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(NetworkProxyError::NetworkProxySpawn)?;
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
    /// On Unix the call freezes the proxy process group. On Windows it
    /// freezes the proxy process only.
    ///
    /// Frames the guest sends while frozen stay in the host socket
    /// buffer. The buffer is bounded by the host socket limit.
    /// # Errors
    ///
    /// Returns [`crate::NetworkProxyError::Io`] when the freeze call fails.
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
            Err(NetworkProxyError::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "freezing the network proxy is not supported on this platform",
            )))
        }
    }

    /// Resume the proxy process after [`Self::freeze`].
    ///
    /// Frames queued during the freeze cross the proxy again.
    ///
    /// On Unix the call resumes the proxy process group. On Windows it
    /// resumes the proxy process only.
    /// # Errors
    ///
    /// Returns [`crate::NetworkProxyError::Io`] when the resume call fails.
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
            Err(NetworkProxyError::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "resuming the network proxy is not supported on this platform",
            )))
        }
    }
}

/// Send one signal to one proxy child process group.
///
/// # Errors
///
/// Returns [`crate::NetworkProxyError::Io`] when the signal fails.
#[cfg(unix)]
fn signal_process(pid: u32, signal: nix::sys::signal::Signal, action: &str) -> Result<()> {
    crate::process_group::signal_group(pid, signal).map_err(|error| {
        NetworkProxyError::Io(std::io::Error::other(format!(
            "the network proxy {action} signal failed: {error}"
        )))
    })
}

impl Drop for NetworkProxy {
    fn drop(&mut self) {
        // The guard owns one proxy for one VM. Dropping it ends the proxy
        // process group on Unix or the proxy process on Windows on every
        // exit path, including a failed worker start.
        let _ = crate::process_group::kill_and_reap(&mut self.child);
    }
}

/// Return the network proxy binary for `binary`, the environment, or `PATH`.
///
/// # Errors
///
/// Returns [`crate::NetworkProxyError::MissingNetworkProxy`] when no candidate is a file.
fn resolve_binary(binary: Option<&Path>) -> Result<PathBuf> {
    // An explicit path is authoritative. A wrong path must fail at once
    // instead of silently spawning a different proxy binary.
    if let Some(path) = binary {
        return path
            .is_file()
            .then(|| path.to_path_buf())
            .ok_or(NetworkProxyError::MissingNetworkProxy);
    }
    if let Some(path) = std::env::var_os(PROXY_ENV) {
        let path = PathBuf::from(path);
        return path
            .is_file()
            .then_some(path)
            .ok_or(NetworkProxyError::MissingNetworkProxy);
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for directory in std::env::split_paths(&paths) {
            let candidate = directory.join(PROXY_FILE_NAME);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err(NetworkProxyError::MissingNetworkProxy)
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
/// On timeout the function kills the proxy child group and reaps the
/// child. A child exit status reaps the child. Another wait error kills
/// and reaps the child before the error returns.
///
/// # Errors
///
/// Returns [`crate::NetworkProxyError::NetworkProxyExited`] when the proxy exits first.
/// Returns [`crate::NetworkProxyError::NetworkProxyStartupTimeout`] after [`READY_TIMEOUT`].
/// Returns [`crate::NetworkProxyError::Io`] when the proxy status cannot be read.
fn wait_ready(child: &mut impl ChildProcess, socket: &Path) -> Result<()> {
    wait_ready_with_timeout(child, socket, READY_TIMEOUT)
}

/// Wait up to `timeout` for the proxy socket or an exited proxy child.
fn wait_ready_with_timeout(
    child: &mut impl ChildProcess,
    socket: &Path,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if socket.exists() {
            return Ok(());
        }
        match child.try_wait() {
            Ok(Some(status)) => return Err(NetworkProxyError::NetworkProxyExited(status)),
            Ok(None) => {}
            Err(error) => {
                let _ = crate::process_group::kill_and_reap(child);
                return Err(NetworkProxyError::Io(error));
            }
        }
        if Instant::now() >= deadline {
            let _ = crate::process_group::kill_and_reap(child);
            return Err(NetworkProxyError::NetworkProxyStartupTimeout(timeout));
        }
        std::thread::sleep(READY_POLL);
    }
}

/// Return the socket path as text. Check the host address length limit.
///
/// # Errors
///
/// Returns [`crate::NetworkProxyError::NonUtf8Path`] when the socket path is not UTF-8.
/// Returns [`crate::NetworkProxyError::InvalidNetworkSocketPath`] when the path is
/// longer than [`MAX_SOCKET_PATH_BYTES`] bytes.
fn validate_socket_path(path: &Path) -> Result<&str> {
    let text = path
        .to_str()
        .ok_or_else(|| NetworkProxyError::NonUtf8Path(path.to_path_buf()))?;
    if text.len() > MAX_SOCKET_PATH_BYTES {
        return Err(NetworkProxyError::InvalidNetworkSocketPath(
            path.to_path_buf(),
        ));
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::process::ExitStatus;

    use super::*;
    use crate::process_group::ChildProcess;
    #[cfg(unix)]
    use crate::process_group::kill_and_reap;

    struct FakeProxyChild {
        try_wait: VecDeque<std::io::Result<Option<ExitStatus>>>,
        wait: VecDeque<std::io::Result<ExitStatus>>,
        kill_fails: bool,
        kill_calls: usize,
        wait_calls: usize,
        try_wait_calls: usize,
    }

    impl FakeProxyChild {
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

    impl ChildProcess for FakeProxyChild {
        fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
            self.try_wait_calls += 1;
            match self.try_wait.pop_front() {
                Some(result) => result,
                None => Ok(None),
            }
        }

        fn kill(&mut self) -> std::io::Result<()> {
            self.kill_calls += 1;
            if self.kill_fails {
                Err(std::io::Error::other("injected proxy kill failure"))
            } else {
                Ok(())
            }
        }

        fn wait(&mut self) -> std::io::Result<ExitStatus> {
            self.wait_calls += 1;
            match self.wait.pop_front() {
                Some(result) => result,
                None => Err(std::io::Error::other(
                    "the fake proxy child has no wait result",
                )),
            }
        }
    }

    fn exited_status() -> std::result::Result<ExitStatus, Box<dyn std::error::Error>> {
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

    #[test]
    fn wait_ready_timeout_kills_and_reaps_the_proxy_child()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("net.sock");
        let mut child = FakeProxyChild::new();
        child.wait.push_back(Ok(exited_status()?));
        let timeout = Duration::from_millis(20);

        let error = wait_ready_with_timeout(&mut child, &socket, timeout)
            .err()
            .ok_or("the silent proxy must time out")?;

        assert!(matches!(
            error,
            NetworkProxyError::NetworkProxyStartupTimeout(value) if value == timeout
        ));
        assert_eq!(child.kill_calls, 1, "the timeout must kill the proxy child");
        assert_eq!(child.wait_calls, 1, "the timeout must reap the proxy child");
        Ok(())
    }

    #[test]
    fn wait_ready_status_error_kills_and_reaps_the_proxy_child()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("net.sock");
        let mut child = FakeProxyChild::new();
        child
            .try_wait
            .push_back(Err(std::io::Error::other("injected try_wait failure")));
        child.wait.push_back(Ok(exited_status()?));

        let error = wait_ready_with_timeout(&mut child, &socket, Duration::from_secs(1))
            .err()
            .ok_or("the failed status read must fail startup")?;

        assert!(matches!(error, NetworkProxyError::Io(_)));
        assert!(
            error.to_string().contains("injected try_wait failure"),
            "the status error must stay visible: {error}"
        );
        assert_eq!(
            child.kill_calls, 1,
            "the status error must kill the proxy child"
        );
        assert_eq!(
            child.wait_calls, 1,
            "the status error must reap the proxy child"
        );
        Ok(())
    }

    #[test]
    fn wait_ready_exited_proxy_is_reaped_without_another_kill()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("net.sock");
        let mut child = FakeProxyChild::new();
        child.try_wait.push_back(Ok(Some(exited_status()?)));

        let error = wait_ready_with_timeout(&mut child, &socket, Duration::from_secs(1))
            .err()
            .ok_or("the exited proxy must fail startup")?;

        assert!(matches!(error, NetworkProxyError::NetworkProxyExited(_)));
        assert_eq!(child.kill_calls, 0, "a reaped proxy must get no signal");
        assert_eq!(child.wait_calls, 0, "a reaped proxy must get no wait");
        Ok(())
    }

    #[test]
    fn wait_ready_success_keeps_the_proxy_child_alive()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("net.sock");
        std::fs::write(&socket, [])?;
        let mut child = FakeProxyChild::new();

        wait_ready_with_timeout(&mut child, &socket, Duration::from_millis(20))?;

        assert_eq!(child.try_wait_calls, 0);
        assert_eq!(child.kill_calls, 0, "a ready proxy must stay alive");
        assert_eq!(child.wait_calls, 0, "a ready proxy stays unreaped");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn wait_ready_success_keeps_a_real_proxy_child_running()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("net.sock");
        std::fs::write(&socket, [])?;
        let mut command = Command::new("sleep");
        command
            .arg("30")
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = command.spawn()?;

        let result = wait_ready_with_timeout(&mut child, &socket, Duration::from_secs(1));

        let still_running = child.try_wait()?.is_none();
        let _ = kill_and_reap(&mut child);
        result?;
        assert!(still_running, "a ready proxy child must not be killed");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn resume_continues_a_frozen_child() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut command = Command::new("sleep");
        command
            .arg("30")
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = command.spawn()?;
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

#[cfg(test)]
mod error_tests {
    use std::collections::BTreeSet;
    use std::process::{Command, ExitStatus, Stdio};
    use std::time::Duration;

    use super::NetworkProxyError;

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

    fn all_errors() -> Result<Vec<NetworkProxyError>, Box<dyn std::error::Error>> {
        Ok(vec![
            NetworkProxyError::MissingNetworkProxy,
            NetworkProxyError::NetworkProxySpawn(std::io::Error::other("test failure")),
            NetworkProxyError::NetworkProxyExited(exited_status()?),
            NetworkProxyError::NetworkProxyStartupTimeout(Duration::from_secs(1)),
            NetworkProxyError::InvalidNetworkSocketPath(std::path::PathBuf::from("net.sock")),
            NetworkProxyError::NonUtf8Path(std::path::PathBuf::from("path")),
            NetworkProxyError::Io(std::io::Error::other("test failure")),
        ])
    }

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<NetworkProxyError>();
    }

    #[test]
    fn codes_are_unique() -> Result<(), Box<dyn std::error::Error>> {
        let errors = all_errors()?;
        assert_eq!(errors.len(), 7);
        let codes: BTreeSet<_> = errors.iter().map(NetworkProxyError::code).collect();
        assert_eq!(codes.len(), errors.len());
        Ok(())
    }

    #[test]
    fn messages_have_no_semicolon_or_trailing_period() -> Result<(), Box<dyn std::error::Error>> {
        for error in all_errors()? {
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
    fn invalid_network_socket_path_states_the_limit() {
        let error = NetworkProxyError::InvalidNetworkSocketPath(std::path::PathBuf::from(
            "/very/long/net.sock",
        ));
        assert_eq!(
            error.to_string(),
            "the network socket path `/very/long/net.sock` exceeds the host address limit"
        );
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn network_proxy_startup_timeout_states_the_duration() {
        let error = NetworkProxyError::NetworkProxyStartupTimeout(Duration::from_millis(30));
        assert_eq!(
            error.to_string(),
            "the guest network proxy did not become ready within 30 ms"
        );
    }
}
