//! Host-side guest control client for Windows hosts.
//!
//! Upstream `krun-init-blob`'s host controller is `#[cfg(unix)]`: it talks
//! to the guest control server through `std::os::unix::net::UnixStream`
//! and relays stdio with `poll(2)` over raw file descriptors. Neither
//! exists on Windows. This module speaks the same private wire protocol
//! (`krun-init-common`'s `control` module, protocol version shared with
//! the guest init binary) over a `socket2` AF_UNIX stream: WinSock has
//! had AF_UNIX since Windows 10 1809, and libkrun's Windows vsock proxy
//! already maps the guest control vsock port to that same AF_UNIX path.
//!
//! Stdio relay differs from the Unix `poll` loop: Windows cannot poll
//! arbitrary pipe/file handles, so stdin, signal, and socket-write each
//! get a thread and the response reader runs on the calling thread.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use krun_init_common::control::{self, ExitStatus, IO_CHUNK_LEN, Request, Response, STDIN_WINDOW};
use socket2::{Domain, SockAddr, Socket, Type};

use crate::exec::ExecRequest;

/// How long to wait between connect retries while the guest starts.
const RETRY_INTERVAL: Duration = Duration::from_millis(50);

/// An error from the guest control channel on a Windows host.
///
/// The variants mirror upstream's `ControlError` so callers see the same
/// shapes on every host.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ControlError {
    /// I/O error talking to the control socket.
    #[error("{0}")]
    Io(Box<str>),
    /// The guest did not answer before the timeout expired.
    #[error("the guest control server did not answer in time")]
    Timeout(),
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
    #[error("connection to the guest lost")]
    Disconnected(),
    /// The process was already waited for.
    #[error("the process has already been waited for")]
    AlreadyWaited(),
}

impl From<std::io::Error> for ControlError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string().into())
    }
}

impl From<control::Failure> for ControlError {
    fn from(failure: control::Failure) -> Self {
        Self::Rejected(failure.message.into())
    }
}

/// The control server of a running guest init, reached over AF_UNIX.
///
/// Each operation opens its own connection, so one controller serves any
/// number of processes. This is the Windows counterpart of upstream's
/// Unix-only `Controller`.
pub struct Controller {
    socket_path: PathBuf,
    timeout: Duration,
}

impl Controller {
    /// Reach the control server behind `socket_path`, the AF_UNIX path
    /// the VMM maps to the guest control vsock port. Waits up to
    /// `timeout_ms` for the guest to start listening, and every later
    /// operation waits the same way.
    pub fn open(socket_path: &str, timeout_ms: u32) -> Result<Self, ControlError> {
        let controller = Self {
            socket_path: PathBuf::from(socket_path),
            timeout: Duration::from_millis(u64::from(timeout_ms)),
        };
        drop(controller.connect()?);
        Ok(controller)
    }

    /// Deliver `signal` to the guest's main workload.
    pub fn signal_entrypoint(&self, signal: i32) -> Result<(), ControlError> {
        let mut stream = self.connect()?;
        control::write(&mut stream, &Request::SignalEntrypoint { signal })?;
        match control::read::<Response>(&mut stream)? {
            Response::Ok => Ok(()),
            Response::Failed(failure) => Err(failure.into()),
            _ => Err(ControlError::Protocol(
                "unexpected reply to signal request".into(),
            )),
        }
    }

    /// Start `request` with its stdio connected to the given streams.
    ///
    /// The streams are owned by the returned [`Process`] and relayed
    /// while [`Process::wait`] runs. Pass `None` stdin for an empty one.
    pub fn exec_pipes(
        &self,
        request: &ExecRequest,
        stdin: Option<Box<dyn Read + Send>>,
        stdout: Box<dyn Write + Send>,
        stderr: Box<dyn Write + Send>,
    ) -> Result<Process, ControlError> {
        let mut stream = self.connect()?;
        control::write(&mut stream, &Request::Exec(request.to_spec()))?;
        let pid = match control::read::<Response>(&mut stream)? {
            Response::Started { pid } => pid,
            Response::Failed(failure) if failure.errno == libc::ENOENT => {
                return Err(ControlError::ExecutableNotFound(failure.message.into()));
            }
            Response::Failed(failure) => return Err(failure.into()),
            _ => {
                return Err(ControlError::Protocol(
                    "unexpected reply to exec request".into(),
                ));
            }
        };
        Ok(Process {
            pid,
            session: Some(Session {
                stream,
                stdin,
                stdout,
                stderr,
            }),
        })
    }

    /// Connect to the guest control server and complete the Hello exchange.
    fn connect(&self) -> Result<Socket, ControlError> {
        let deadline = Instant::now() + self.timeout;
        let mut stream = connect_with_retry(&self.socket_path, deadline)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ControlError::Timeout());
        }
        stream.set_read_timeout(Some(remaining))?;
        hello(&mut stream)?;
        stream.set_read_timeout(None)?;
        Ok(stream)
    }
}

/// Complete the Hello exchange on an already connected stream.
fn hello(stream: &mut Socket) -> Result<(), ControlError> {
    control::write(
        stream,
        &Request::Hello {
            version: control::PROTOCOL_VERSION,
        },
    )?;
    match control::read::<Response>(stream)? {
        Response::Hello { version } if version == control::PROTOCOL_VERSION => Ok(()),
        Response::Hello { version } => Err(ControlError::Protocol(
            format!("guest speaks control protocol {version}").into(),
        )),
        Response::Failed(failure) => Err(failure.into()),
        _ => Err(ControlError::Protocol("unexpected reply to hello".into())),
    }
}

/// Connect to the AF_UNIX socket at `path`, retrying absent-socket errors
/// until `deadline` (the VMM accepts the connection and resets it until
/// the guest listens, mirroring upstream's `not_ready_yet` set).
fn connect_with_retry(path: &Path, deadline: Instant) -> Result<Socket, ControlError> {
    loop {
        if Instant::now() >= deadline {
            return Err(ControlError::Timeout());
        }
        match connect_once(path, deadline) {
            Ok(stream) => return Ok(stream),
            Err(error) if is_absent(&error) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(ControlError::Timeout());
                }
                std::thread::sleep(remaining.min(RETRY_INTERVAL));
            }
            Err(error) => return Err(error.into()),
        }
    }
}

/// One connect attempt with a deadline-bounded wait.
fn connect_once(path: &Path, deadline: Instant) -> std::io::Result<Socket> {
    let addr = SockAddr::unix(path)?;
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    socket.connect_timeout(&addr, remaining)?;
    Ok(socket)
}

/// WSA `ECONNRESET`: the VMM accepted the connection and reset it
/// because the guest control server is not listening yet. WinSock
/// reports it as a raw OS error, unlike the `ErrorKind` values above.
const WSAECONNRESET: i32 = 10054;

/// Return `true` when the error means the guest is not listening yet.
fn is_absent(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound
            | std::io::ErrorKind::ConnectionRefused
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
    session: Option<Session>,
}

struct Session {
    stream: Socket,
    stdin: Option<Box<dyn Read + Send>>,
    stdout: Box<dyn Write + Send>,
    stderr: Box<dyn Write + Send>,
}

impl Process {
    /// Pid of the process inside the guest.
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Relay stdio until the process exits and return its exit code as a
    /// shell reports it (128 plus the signal number when it was killed).
    ///
    /// `signals`, if given, delivers signal numbers as single bytes from
    /// its [`Receiver`] while the relay runs; each byte becomes one
    /// signal request to the guest process.
    pub fn wait(&mut self, signals: Option<mpsc::Receiver<u8>>) -> Result<i32, ControlError> {
        let session = self.session.take().ok_or(ControlError::AlreadyWaited())?;
        Ok(session.run(signals)?.shell_code())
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
                    loop {
                        let Some(limit) = stdin_credit.reserve(buffer.len()) else {
                            break;
                        };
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
                    return Err(ControlError::Disconnected());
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
    fn absent_errors_cover_a_missing_socket() {
        let error = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert!(is_absent(&error));
        let other = std::io::Error::other("boom");
        assert!(!is_absent(&other));
    }
}
