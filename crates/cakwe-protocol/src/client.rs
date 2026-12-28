// SPDX-License-Identifier: MIT OR Apache-2.0
//! Host-side guest control client for every host.
//!
//! The client opens an AF_UNIX stream with `socket2`. On Unix hosts the path
//! is the libkrun vsock mapping. On Windows hosts libkrun's vsock proxy
//! exposes the same mapping over WinSock AF_UNIX.
//!
//! Stdio relay uses threads on every host, so Windows does not need poll.
//! One thread writes queued frames. One thread reads stdin with credit. One
//! thread forwards signal bytes when present. The calling thread reads guest
//! responses.
//!
//! Error messages use lowercase problem text with no trailing period. A
//! wrapped I/O error keeps its own text. A guest failure keeps the guest
//! message.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::protocol::{
    self as control, ExecSpec, ExitStatus, IO_CHUNK_LEN, Request, Response, STDIN_WINDOW,
};
use socket2::{Domain, SockAddr, Socket, Type};

/// How long to wait between connect retries while the guest starts.
const RETRY_INTERVAL: Duration = Duration::from_millis(50);

/// The guest signal number for `SIGKILL`.
const GUEST_SIGKILL: i32 = 9;

/// The smallest socket timeout that is positive on every supported host.
const MIN_SOCKET_TIMEOUT: Duration = Duration::from_millis(1);

/// An error from the guest control channel.
///
/// Each variant has one stable [`code`](Self::code).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ControlError {
    /// I/O error talking to the control socket.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// The guest control server did not reply before the deadline.
    #[error("the guest control server did not reply before the deadline")]
    Timeout,
    /// The guest answered something unexpected.
    #[error("control protocol error: {0}")]
    Protocol(Box<str>),
    /// The executable does not exist in the guest.
    #[error("{0}")]
    ExecutableNotFound(Box<str>),
    /// The guest could not start the process for another reason.
    #[error("{0}")]
    SpawnFailed(Box<str>),
    /// The guest refused the request.
    #[error("{0}")]
    Rejected(Box<str>),
    /// The connection ended before the process did.
    #[error("the connection to the guest control server was lost")]
    Disconnected,
    /// The caller already waited for the guest process.
    #[error("the caller already waited for the guest process")]
    AlreadyWaited,
}

impl ControlError {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "protocol.io",
            Self::Timeout => "protocol.timeout",
            Self::Protocol(_) => "protocol.protocol",
            Self::ExecutableNotFound(_) => "protocol.executable_not_found",
            Self::SpawnFailed(_) => "protocol.spawn_failed",
            Self::Rejected(_) => "protocol.rejected",
            Self::Disconnected => "protocol.disconnected",
            Self::AlreadyWaited => "protocol.already_waited",
        }
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static>() {}
    assert_send_sync::<ControlError>();
};

impl From<control::Failure> for ControlError {
    fn from(failure: control::Failure) -> Self {
        Self::Rejected(failure.message.into())
    }
}

/// The control server of a running guest, reached over AF_UNIX.
///
/// Each operation opens its own connection, so one controller serves any
/// number of processes.
#[derive(Debug)]
pub struct Controller {
    socket_path: PathBuf,
    timeout: Duration,
}

impl Controller {
    /// Reach the control server behind `socket_path`, the AF_UNIX path
    /// the VMM maps to the guest control vsock port. Waits up to
    /// `timeout_ms` for the guest to start listening, and every later
    /// operation waits the same way.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Timeout`] when the guest does not answer
    /// before the deadline. Returns [`ControlError::Io`] when the socket
    /// operation fails. Returns [`ControlError::Protocol`] when the hello
    /// reply is unexpected or has a different version. Returns
    /// [`ControlError::Rejected`] when the guest refuses the hello.
    pub fn open(socket_path: &str, timeout_ms: u32) -> Result<Self, ControlError> {
        let controller = Self {
            socket_path: PathBuf::from(socket_path),
            timeout: Duration::from_millis(u64::from(timeout_ms)),
        };
        drop(controller.connect()?);
        Ok(controller)
    }

    /// Deliver `signal` to the guest's main workload.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Io`] when the connection or frame fails.
    /// Returns [`ControlError::Protocol`] when the guest reply is
    /// unexpected. Returns [`ControlError::Rejected`] when the guest
    /// refuses the signal.
    pub fn signal_entrypoint(&self, signal: i32) -> Result<(), ControlError> {
        let mut stream = self.connect()?;
        control::write(&mut stream, &Request::SignalEntrypoint { signal })?;
        match control::read::<Response>(&mut stream)? {
            Response::Ok => Ok(()),
            Response::Failed(failure) => Err(failure.into()),
            _ => Err(ControlError::Protocol(
                "the guest sent an unexpected reply to the signal request".into(),
            )),
        }
    }

    /// Start a process with its stdio connected to the given streams.
    ///
    /// The streams are owned by the returned [`Process`] and relayed
    /// while [`Process::wait`] runs. Pass `None` stdin for an empty one.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Io`] when the connection or frame fails.
    /// Returns [`ControlError::Protocol`] when the guest reply is
    /// unexpected. Returns [`ControlError::ExecutableNotFound`] when the
    /// guest reports a missing executable. Returns
    /// [`ControlError::SpawnFailed`] when the guest cannot start the
    /// process for another reason.
    pub fn exec_pipes(
        &self,
        request: &ExecSpec,
        stdin: Option<Box<dyn Read + Send>>,
        stdout: Box<dyn Write + Send>,
        stderr: Box<dyn Write + Send>,
    ) -> Result<Process, ControlError> {
        let mut stream = self.connect()?;
        control::write(&mut stream, &Request::Exec(request.clone()))?;
        let pid = match control::read::<Response>(&mut stream)? {
            Response::Started { pid } => pid,
            Response::Failed(failure) if failure.errno == libc::ENOENT => {
                return Err(ControlError::ExecutableNotFound(failure.message.into()));
            }
            Response::Failed(failure) => {
                return Err(ControlError::SpawnFailed(failure.message.into()));
            }
            _ => {
                return Err(ControlError::Protocol(
                    "the guest sent an unexpected reply to the exec request".into(),
                ));
            }
        };
        let abort_socket = stream.try_clone()?;
        Ok(Process {
            pid,
            session: Mutex::new(Some(Session {
                stream,
                stdin,
                stdout,
                stderr,
            })),
            abort: ProcessAbort {
                socket: Arc::new(abort_socket),
            },
        })
    }

    /// Connect to the guest control server and complete the Hello exchange.
    ///
    /// The whole attempt (AF_UNIX connect plus Hello) retries until the
    /// deadline while the guest is still booting. The VMM accepts the
    /// AF_UNIX connection at once, so until the guest listens the reset
    /// appears during Hello, not during connect.
    fn connect(&self) -> Result<Socket, ControlError> {
        let deadline = Instant::now() + self.timeout;
        loop {
            match self.try_connect(deadline) {
                Ok(stream) => return Ok(stream),
                Err(TryConnectError::Io(error)) if not_ready_yet(&error) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(ControlError::Timeout);
                    }
                    std::thread::sleep(remaining.min(RETRY_INTERVAL));
                }
                Err(TryConnectError::Io(error)) => return Err(error.into()),
                Err(TryConnectError::Control(error)) => return Err(error),
            }
        }
    }

    /// Make one connect attempt with the AF_UNIX connect and Hello exchange.
    fn try_connect(&self, deadline: Instant) -> std::result::Result<Socket, TryConnectError> {
        if Instant::now() >= deadline {
            return Err(ControlError::Timeout.into());
        }
        let mut stream = connect_once(&self.socket_path, deadline).map_err(TryConnectError::Io)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ControlError::Timeout.into());
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(TryConnectError::Io)?;
        hello(&mut stream)?;
        stream.set_read_timeout(None).map_err(TryConnectError::Io)?;
        Ok(stream)
    }
}

/// Why one connect attempt failed.
///
/// `Io` keeps the raw `io::Error` so the caller can classify it before
/// [`ControlError::Io`] flattens it to a message. `Control` holds a complete
/// control error that a retry cannot fix.
#[derive(Debug)]
enum TryConnectError {
    Io(std::io::Error),
    Control(ControlError),
}

impl From<ControlError> for TryConnectError {
    fn from(error: ControlError) -> Self {
        Self::Control(error)
    }
}

/// Complete the Hello exchange on an already connected stream.
fn hello(stream: &mut Socket) -> std::result::Result<(), TryConnectError> {
    control::write(
        stream,
        &Request::Hello {
            version: control::PROTOCOL_VERSION,
        },
    )
    .map_err(TryConnectError::Io)?;
    match control::read::<Response>(stream).map_err(TryConnectError::Io)? {
        Response::Hello { version } if version == control::PROTOCOL_VERSION => Ok(()),
        Response::Hello { version } => Err(ControlError::Protocol(
            format!("the guest uses control protocol version {version}").into(),
        )
        .into()),
        Response::Failed(failure) => Err(ControlError::from(failure).into()),
        _ => Err(ControlError::Protocol(
            "the guest sent an unexpected reply to the hello request".into(),
        )
        .into()),
    }
}

/// Make one AF_UNIX connect attempt with a deadline-bounded wait.
fn connect_once(path: &Path, deadline: Instant) -> std::io::Result<Socket> {
    let addr = SockAddr::unix(path)?;
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    socket.connect_timeout(&addr, remaining)?;
    Ok(socket)
}

/// WSA `ECONNRESET`: the VMM accepted the connection and reset it
/// because the guest control server is not listening yet.
const WSAECONNRESET: i32 = 10054;

/// Return `true` when the error means the guest is not listening yet.
///
/// The set covers absent-socket errors and reset errors from a failed Hello.
/// `WSAECONNRESET` is also checked as a raw OS error because a reset during
/// Hello can arrive with a kind the set does not cover on every WinSock
/// version.
fn not_ready_yet(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
    ) || matches!(error.raw_os_error(), Some(code) if code == WSAECONNRESET)
}

/// A process started in the guest.
///
/// Its I/O is only relayed while [`wait`](Self::wait) runs.
pub struct Process {
    pid: i32,
    session: Mutex<Option<Session>>,
    abort: ProcessAbort,
}

/// A cloneable handle that aborts one process control connection.
#[derive(Clone)]
pub struct ProcessAbort {
    socket: Arc<Socket>,
}

impl std::fmt::Debug for ProcessAbort {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProcessAbort")
            .finish_non_exhaustive()
    }
}

impl ProcessAbort {
    /// Shut down both directions of the process control connection.
    ///
    /// An already closed connection is ignored.
    pub fn abort(&self) {
        let _ = self.socket.shutdown(std::net::Shutdown::Both);
    }
}

struct Session {
    stream: Socket,
    stdin: Option<Box<dyn Read + Send>>,
    stdout: Box<dyn Write + Send>,
    stderr: Box<dyn Write + Send>,
}

impl std::fmt::Debug for Process {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Process")
            .field("pid", &self.pid)
            .finish_non_exhaustive()
    }
}

impl Process {
    /// Pid of the process inside the guest.
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Return a handle that shuts down this process control connection.
    ///
    /// Shutting down the connection unblocks a relay wait that is still
    /// reading from the guest control server.
    pub fn abort_handle(&self) -> ProcessAbort {
        self.abort.clone()
    }

    /// Relay stdio until the process exits and return its exit code as a
    /// shell reports it (128 plus the signal number when it was killed).
    ///
    /// The `signals` receiver delivers one signal number per byte during
    /// the relay. Each byte becomes one signal request to the guest
    /// process. Pass `None` when no signal source exists.
    ///
    /// # Errors
    ///
    /// Returns an error from [`wait_status`](Self::wait_status).
    pub fn wait(&mut self, signals: Option<mpsc::Receiver<u8>>) -> Result<i32, ControlError> {
        Ok(self.wait_status(signals)?.shell_code())
    }

    /// Relay stdio until the process exits and return its exit status.
    ///
    /// The `signals` receiver delivers one signal number per byte during
    /// the relay. Each byte becomes one signal request to the guest
    /// process. Pass `None` when no signal source exists.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::AlreadyWaited`] when the caller waits on
    /// the same process again. Returns [`ControlError::Disconnected`]
    /// when the guest connection ends first. Returns
    /// [`ControlError::Protocol`] when the guest sends an unexpected
    /// response. Returns [`ControlError::Io`] when a relay read or write
    /// fails.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal; resuming on poisoned state can lose the session"
    )]
    pub fn wait_status(
        &mut self,
        signals: Option<mpsc::Receiver<u8>>,
    ) -> Result<ExitStatus, ControlError> {
        let mut locked = self
            .session
            .lock()
            .expect("the guest control session lock is poisoned");
        let session = locked.take().ok_or(ControlError::AlreadyWaited)?;
        let result = session.run(signals);
        // The waited session must not leave the abort clone open.
        self.abort.abort();
        result
    }

    /// Send `SIGKILL` and wait for the process status within `timeout`.
    ///
    /// The method consumes the process and uses the owned control connection
    /// directly. It starts no relay threads. It discards output and stdin
    /// credit responses until the guest reports the exit status. On timeout
    /// or protocol failure it drops the connection.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::AlreadyWaited`] when the caller already waited.
    /// Returns [`ControlError::Timeout`] when the deadline expires.
    /// Returns [`ControlError::Disconnected`] when the connection ends before
    /// the exit status.
    /// Returns [`ControlError::Protocol`] when the guest sends an unexpected
    /// response.
    /// Returns [`ControlError::Rejected`] when the guest reports a failure.
    /// Returns [`ControlError::Io`] when a socket or lock operation fails.
    pub fn kill_and_wait_within(self, timeout: Duration) -> Result<ExitStatus, ControlError> {
        let mut locked = self.session.lock().map_err(|_| {
            ControlError::Io(std::io::Error::other(
                "the guest control session lock is poisoned",
            ))
        })?;
        let Some(mut session) = locked.take() else {
            return Err(ControlError::AlreadyWaited);
        };
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(ControlError::Timeout)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining < MIN_SOCKET_TIMEOUT {
            return Err(ControlError::Timeout);
        }
        session
            .stream
            .set_write_timeout(Some(remaining))
            .map_err(ControlError::Io)?;
        control::write(
            &mut session.stream,
            &Request::Signal {
                signal: GUEST_SIGKILL,
            },
        )
        .map_err(direct_wait_error)?;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining < MIN_SOCKET_TIMEOUT {
                return Err(ControlError::Timeout);
            }
            session
                .stream
                .set_read_timeout(Some(remaining))
                .map_err(ControlError::Io)?;
            match control::read::<Response>(&mut session.stream) {
                Ok(Response::Exited(status)) => return Ok(status),
                Ok(Response::Failed(failure)) => return Err(failure.into()),
                Ok(Response::Stdout(_) | Response::Stderr(_) | Response::StdinCredit(_)) => {}
                Ok(_) => {
                    return Err(ControlError::Protocol(
                        "unexpected message during kill wait".into(),
                    ));
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(direct_wait_error(error)),
            }
        }
    }
}

/// Map one direct wait socket error to a control error.
fn direct_wait_error(error: std::io::Error) -> ControlError {
    match error.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => ControlError::Timeout,
        std::io::ErrorKind::UnexpectedEof => ControlError::Disconnected,
        _ => ControlError::Io(error),
    }
}

/// Guest stdin credit shared between the reader and stdin threads.
struct Credit {
    state: Mutex<CreditState>,
    changed: Condvar,
}

struct CreditState {
    available: usize,
    closed: bool,
}

impl Credit {
    fn new(initial: usize) -> Self {
        Self {
            state: Mutex::new(CreditState {
                available: initial,
                closed: false,
            }),
            changed: Condvar::new(),
        }
    }

    /// Add guest-granted stdin credit.
    fn grant(&self, amount: usize) {
        if let Ok(mut state) = self.state.lock() {
            state.available = state.available.saturating_add(amount);
            self.changed.notify_all();
        }
    }

    /// Close the credit window so a blocked stdin thread wakes and exits.
    fn close(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.closed = true;
            self.changed.notify_all();
        }
    }

    /// Wait for credit and reserve up to `max` bytes. Returns `None` when
    /// the window is closed (the session has ended).
    fn reserve(&self, max: usize) -> Option<usize> {
        let Ok(mut state) = self.state.lock() else {
            return None;
        };
        loop {
            if state.closed {
                return None;
            }
            if state.available > 0 {
                let taken = state.available.min(max);
                state.available -= taken;
                return Some(taken);
            }
            state = match self.changed.wait(state) {
                Ok(guard) => guard,
                Err(_) => return None,
            };
        }
    }
}

impl Session {
    /// Relay stdio until the guest reports the process exit.
    fn run(mut self, signals: Option<mpsc::Receiver<u8>>) -> Result<ExitStatus, ControlError> {
        let (writer_tx, writer_rx) = mpsc::channel::<Vec<u8>>();
        let mut write_stream = self.stream.try_clone()?;
        std::thread::spawn(move || {
            for message in writer_rx {
                if write_stream.write_all(&message).is_err() {
                    break;
                }
            }
        });

        if let Some(signal_rx) = signals {
            let signal_tx = writer_tx.clone();
            std::thread::spawn(move || {
                for signal in signal_rx {
                    let request = Request::Signal {
                        signal: i32::from(signal),
                    };
                    if signal_tx.send(control::encode(&request)).is_err() {
                        break;
                    }
                }
            });
        }

        let credit = Arc::new(Credit::new(STDIN_WINDOW));
        match self.stdin.take() {
            Some(mut stdin) => {
                let stdin_credit = Arc::clone(&credit);
                let stdin_tx = writer_tx.clone();
                std::thread::spawn(move || {
                    let mut buffer = vec![0_u8; IO_CHUNK_LEN];
                    while let Some(limit) = stdin_credit.reserve(buffer.len()) {
                        match stdin.read(&mut buffer[..limit]) {
                            Ok(0) => {
                                let _ = stdin_tx.send(control::encode(&Request::StdinEof));
                                break;
                            }
                            Ok(read) => {
                                let request = Request::Stdin(buffer[..read].to_vec());
                                if stdin_tx.send(control::encode(&request)).is_err() {
                                    break;
                                }
                            }
                            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                            Err(_) => {
                                let _ = stdin_tx.send(control::encode(&Request::StdinEof));
                                break;
                            }
                        }
                    }
                });
            }
            None => {
                let _ = writer_tx.send(control::encode(&Request::StdinEof));
            }
        }

        let result = self.relay_responses(&credit);
        credit.close();
        result
    }

    /// Read guest responses, writing stdout/stderr and granting stdin
    /// credit, until the process exit or a protocol failure.
    fn relay_responses(&mut self, credit: &Credit) -> Result<ExitStatus, ControlError> {
        loop {
            let response = match control::read::<Response>(&mut self.stream) {
                Ok(response) => response,
                Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Err(ControlError::Disconnected);
                }
                Err(error) => return Err(error.into()),
            };
            match response {
                Response::Stdout(bytes) => self.stdout.write_all(&bytes)?,
                Response::Stderr(bytes) => self.stderr.write_all(&bytes)?,
                Response::StdinCredit(amount) => credit.grant(amount as usize),
                Response::Exited(status) => return Ok(status),
                Response::Failed(_) => {
                    return Err(ControlError::Protocol(
                        "guest reported failure during session".into(),
                    ));
                }
                _ => {
                    return Err(ControlError::Protocol(
                        "unexpected message during session".into(),
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credit_reserves_up_to_the_limit() {
        let credit = Credit::new(10);
        assert_eq!(
            credit.reserve(4),
            Some(4),
            "first reserve takes from the window"
        );
        assert_eq!(
            credit.reserve(100),
            Some(6),
            "second reserve drains the window"
        );
    }

    #[test]
    fn credit_grants_extend_the_window() {
        let credit = Credit::new(0);
        credit.grant(8);
        assert_eq!(
            credit.reserve(100),
            Some(8),
            "granted credit becomes reservable"
        );
    }

    #[test]
    fn credit_closed_window_reserves_nothing() {
        let credit = Credit::new(10);
        credit.close();
        assert_eq!(credit.reserve(1), None, "a closed window reserves nothing");
    }

    #[test]
    fn not_ready_yet_covers_absent_socket_and_hello_reset() {
        let error = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert!(not_ready_yet(&error), "missing socket must be retryable");
        for kind in [
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::UnexpectedEof,
        ] {
            let error = std::io::Error::from(kind);
            assert!(not_ready_yet(&error), "{kind:?} must be retryable");
        }
        let other = std::io::Error::other("boom");
        assert!(!not_ready_yet(&other), "unrelated errors must stay fatal");
    }

    fn all_errors() -> Vec<ControlError> {
        vec![
            ControlError::Io(std::io::Error::other("test failure")),
            ControlError::Timeout,
            ControlError::Protocol("test protocol detail".into()),
            ControlError::ExecutableNotFound("test missing".into()),
            ControlError::SpawnFailed("test spawn".into()),
            ControlError::Rejected("test rejected".into()),
            ControlError::Disconnected,
            ControlError::AlreadyWaited,
        ]
    }

    #[test]
    fn error_codes_are_unique() {
        let errors = all_errors();
        let codes: std::collections::BTreeSet<_> = errors.iter().map(ControlError::code).collect();
        assert_eq!(
            codes.len(),
            errors.len(),
            "each error variant needs a unique code"
        );
    }

    #[test]
    fn error_messages_have_no_semicolon_or_trailing_period() {
        for error in all_errors() {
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
    }

    #[test]
    fn error_messages_are_exact() {
        let messages: Vec<String> = all_errors().iter().map(ToString::to_string).collect();
        assert_eq!(
            messages,
            [
                "test failure",
                "the guest control server did not reply before the deadline",
                "control protocol error: test protocol detail",
                "test missing",
                "test spawn",
                "test rejected",
                "the connection to the guest control server was lost",
                "the caller already waited for the guest process",
            ]
        );
    }

    #[test]
    fn error_codes_are_exact() {
        let codes: Vec<&str> = all_errors().iter().map(ControlError::code).collect();
        assert_eq!(
            codes,
            [
                "protocol.io",
                "protocol.timeout",
                "protocol.protocol",
                "protocol.executable_not_found",
                "protocol.spawn_failed",
                "protocol.rejected",
                "protocol.disconnected",
                "protocol.already_waited",
            ]
        );
    }
}
