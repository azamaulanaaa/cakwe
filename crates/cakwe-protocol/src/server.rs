// SPDX-License-Identifier: MIT OR Apache-2.0
#![expect(
    unsafe_code,
    reason = "the guest control server needs Linux vsock, pidfd, fork, exec, and pty FFI calls"
)]
//! Guest-side control server for cakwe.
//!
//! The server listens on a vsock port and accepts connections only from the
//! host CID. One connection carries one operation. A hello probe, a signal to
//! the entrypoint, or one exec session uses its own connection.
//!
//! Process creation uses a short-lived helper child and a double fork. The
//! helper opens a pidfd for the workload and passes that pidfd and the wait
//! status to the server over a Unix status socket. The helper reaps the
//! workload. The server never waits on or reaps any child process.
//!
//! The server is Linux-specific. Unsafe code in this file stays inside the
//! Linux socket, pidfd, fork, exec, terminal, and syscall calls that the
//! control protocol needs.

use std::ffi::{CString, c_char, c_int, c_void};
use std::io::{self, Read, Write};
use std::mem::{self, size_of};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::protocol::{
    self, ExecSpec, ExitStatus, Failure, IO_CHUNK_LEN, PROTOCOL_VERSION, Request, Response,
    STDIN_WINDOW, WindowSize,
};

/// The vsock port backlog that queues host connections before the accept thread starts.
const LISTEN_BACKLOG: c_int = 16;

/// The pause after a transient accept failure before the listener accepts again.
const ACCEPT_RETRY_INTERVAL: Duration = Duration::from_millis(100);

/// The noun name of the accept thread that init sees in the guest.
const ACCEPT_THREAD_NAME: &str = "cakwe-protocol";

/// The byte count of the workload pid in the helper status message.
const PID_MESSAGE_BYTES: usize = size_of::<c_int>();

/// The byte count of the raw wait status in the helper status message.
const WAIT_STATUS_BYTES: usize = size_of::<c_int>();

/// The byte count of the child exec error report `[step, errno]`.
const ERROR_REPORT_BYTES: usize = 1 + size_of::<c_int>();

// SAFETY: `__errno_location` is the libc accessor for the thread-local
// `errno` value. The declaration matches the C signature
// `int *__errno_location(void)` and has no caller precondition.
unsafe extern "C" {
    /// Return the address of the thread-local `errno` value on Linux.
    #[link_name = "__errno_location"]
    fn linux_errno_location() -> *mut c_int;
}

/// Read the current thread-local `errno` value.
///
/// This call is async-signal-safe after a fork in the helper and workload
/// children. The symbol is present in glibc and musl Linux C libraries.
fn current_errno() -> i32 {
    // SAFETY: `__errno_location` returns a valid pointer into the current
    // thread's thread-local storage for the life of the thread.
    unsafe { *linux_errno_location() }
}

/// Return the plain OS message for `errno` without the Rust code suffix.
fn os_error_text(errno: i32) -> String {
    let text = io::Error::from_raw_os_error(errno).to_string();
    let suffix = format!(" (os error {errno})");
    match text.strip_suffix(&suffix) {
        Some(plain) => plain.to_owned(),
        None => text,
    }
}

/// Build a wire failure from one context and one errno.
fn failure_from_errno(context: &str, errno: i32) -> Failure {
    Failure {
        errno,
        message: format!("{context}: {}", os_error_text(errno)),
    }
}

/// Build a wire failure from one context and one I/O error.
fn failure_from_io(context: &str, error: &io::Error) -> Failure {
    failure_from_errno(context, error.raw_os_error().unwrap_or(libc::EIO))
}

/// Build an internal invalid-data error with one exact message.
fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Test-only storage for emitted log lines.
#[cfg(test)]
static TEST_LOG_LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Emit one server log line to standard error.
fn emit_log(message: String) {
    #[cfg(test)]
    {
        if let Ok(mut lines) = TEST_LOG_LINES.lock() {
            lines.push(message);
        }
    }
    #[cfg(not(test))]
    {
        eprintln!("{message}");
    }
}

/// Return and clear the log lines collected in tests.
#[cfg(test)]
fn take_test_logs() -> Vec<String> {
    TEST_LOG_LINES
        .lock()
        .map(|mut lines| mem::take(&mut *lines))
        .unwrap_or_default()
}

/// Log one failed accept call.
fn log_accept_error(error: &io::Error) {
    emit_log(format!("cakwe-agent: control server: accept: {error}"));
}

/// Log one failed connection handler.
fn log_connection_error(error: &io::Error) {
    emit_log(format!("cakwe-agent: control server: {error}"));
}

/// The guest side of the control protocol listener.
#[derive(Debug)]
pub struct Server {
    listener: OwnedFd,
}

impl Server {
    /// Bind and listen on `port` before the workload fork so early host
    /// connections queue.
    ///
    /// # Errors
    ///
    /// Returns an error when the vsock socket cannot be created, bound, or put
    /// in the listening state.
    pub fn bind(port: u32) -> io::Result<Self> {
        let socket = unsafe {
            // SAFETY: `socket` opens a new descriptor and returns it or a
            // negative error value.
            libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
        };
        if socket < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `socket` returned a fresh nonnegative descriptor that this
        // function now owns.
        let listener = unsafe { OwnedFd::from_raw_fd(socket) };

        // SAFETY: `sockaddr_vm` is a plain C data structure and an all-zero
        // value is valid before the fields fill.
        let mut address: libc::sockaddr_vm = unsafe { mem::zeroed() };
        address.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        address.svm_port = port;
        address.svm_cid = libc::VMADDR_CID_ANY;
        let address_len = size_of::<libc::sockaddr_vm>() as libc::socklen_t;
        let bound = unsafe {
            // SAFETY: `address` is a valid `sockaddr_vm` and `address_len`
            // matches its byte size.
            libc::bind(
                listener.as_raw_fd(),
                ptr::addr_of!(address).cast::<libc::sockaddr>(),
                address_len,
            )
        };
        if bound < 0 {
            return Err(io::Error::last_os_error());
        }
        let listening = unsafe {
            // SAFETY: `listener` is a live socket descriptor.
            libc::listen(listener.as_raw_fd(), LISTEN_BACKLOG)
        };
        if listening < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { listener })
    }

    /// Start the accept thread after the workload fork so init forks while
    /// single-threaded. Only the host CID is accepted.
    ///
    /// # Errors
    ///
    /// Returns an error when the workload pidfd cannot be opened or the accept
    /// thread cannot start.
    pub fn start(self, workload: i32) -> io::Result<()> {
        let workload_pidfd = open_pidfd(workload)?;
        let shared_pidfd = Arc::new(workload_pidfd);
        let Self { listener } = self;
        let builder = thread::Builder::new().name(ACCEPT_THREAD_NAME.to_owned());
        let _accept_thread = builder.spawn(move || accept_loop(listener, Some(shared_pidfd)))?;
        Ok(())
    }
}

/// Open a pidfd for `pid` without waiting on the process.
fn open_pidfd(pid: i32) -> io::Result<OwnedFd> {
    let result = unsafe {
        // SAFETY: `pidfd_open` takes two integer arguments and returns a new
        // descriptor or a negative error value.
        libc::syscall(libc::SYS_pidfd_open, pid as libc::c_long, 0 as libc::c_long)
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = result as RawFd;
    // SAFETY: the successful syscall returned a fresh descriptor that this
    // function now owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Send `signal` to the process behind `pidfd`.
fn send_pidfd_signal(pidfd: RawFd, signal: i32) -> io::Result<()> {
    let result = unsafe {
        // SAFETY: the null `siginfo_t` pointer is allowed by
        // `pidfd_send_signal` for a plain signal.
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd as libc::c_long,
            signal as libc::c_long,
            ptr::null_mut::<libc::siginfo_t>(),
            0 as libc::c_long,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Return `true` when `address` names a vsock peer at the host CID.
fn is_host_peer(address: &libc::sockaddr_vm) -> bool {
    address.svm_family == libc::AF_VSOCK as libc::sa_family_t
        && address.svm_cid == libc::VMADDR_CID_HOST
}

/// Return `true` when the accepted peer is the host CID.
fn peer_is_host(fd: RawFd) -> bool {
    // SAFETY: `sockaddr_vm` is a plain C data structure and an all-zero value
    // is valid before `getpeername` fills it.
    let mut address: libc::sockaddr_vm = unsafe { mem::zeroed() };
    let mut length = size_of::<libc::sockaddr_vm>() as libc::socklen_t;
    let result = unsafe {
        // SAFETY: `address` and `length` are valid writable pointers for the
        // duration of this call.
        libc::getpeername(
            fd,
            ptr::addr_of_mut!(address).cast::<libc::sockaddr>(),
            &mut length,
        )
    };
    if result < 0 {
        return false;
    }
    is_host_peer(&address)
}

/// Accept connections until the listener becomes unusable.
fn accept_loop(listener: OwnedFd, workload: Option<Arc<OwnedFd>>) {
    accept_loop_until(listener, workload, peer_is_host, || false);
}

/// Accept connections with a peer admission check and a test stop condition.
fn accept_loop_until<F, S>(listener: OwnedFd, workload: Option<Arc<OwnedFd>>, mut admit: F, stop: S)
where
    F: FnMut(RawFd) -> bool,
    S: Fn() -> bool,
{
    loop {
        if stop() {
            return;
        }
        let accepted = unsafe {
            // SAFETY: `listener` is a live socket descriptor. Null address
            // pointers mean the peer address is read later.
            libc::accept4(
                listener.as_raw_fd(),
                ptr::null_mut(),
                ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if accepted < 0 {
            let error = io::Error::last_os_error();
            let errno = error.raw_os_error().unwrap_or(0);
            if errno == libc::EINTR || errno == libc::ECONNABORTED {
                continue;
            }
            log_accept_error(&error);
            if matches!(
                errno,
                libc::EBADF | libc::EINVAL | libc::ENOTSOCK | libc::EOPNOTSUPP
            ) {
                return;
            }
            thread::sleep(ACCEPT_RETRY_INTERVAL);
            continue;
        }
        // SAFETY: `accept4` returned a fresh nonnegative descriptor that this
        // loop now owns.
        let connection_fd = unsafe { OwnedFd::from_raw_fd(accepted) };
        if !admit(connection_fd.as_raw_fd()) {
            drop(connection_fd);
            continue;
        }
        let connection = Arc::new(Connection::new(connection_fd));
        let workload_for_connection = workload.as_ref().map(Arc::clone);
        let _connection_thread = thread::Builder::new().spawn(move || {
            if let Err(error) = serve_connection(connection, workload_for_connection) {
                log_connection_error(&error);
            }
        });
    }
}

/// One framed response serializer for a control connection.
#[derive(Debug)]
struct Connection {
    fd: OwnedFd,
    writer: Mutex<WriterState>,
}

/// The write state that stops responses after the exit frame.
#[derive(Debug)]
struct WriterState {
    closed: bool,
}

impl Connection {
    /// Wrap `fd` as a serialized control connection.
    fn new(fd: OwnedFd) -> Self {
        Self {
            fd,
            writer: Mutex::new(WriterState { closed: false }),
        }
    }

    /// Return the underlying control socket descriptor.
    fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Read one framed request from the host.
    fn read_request(&self) -> io::Result<Request> {
        let mut reader = FdReader::new(self.raw_fd());
        protocol::read(&mut reader)
    }

    /// Write one response frame while no other thread writes a frame.
    fn write_response(&self, response: &Response) -> io::Result<()> {
        let state = self.writer.lock();
        let Ok(state) = state else {
            return Err(io::Error::other("the control writer lock is poisoned"));
        };
        if state.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the control response stream is closed",
            ));
        }
        let mut writer = FdWriter::new(self.raw_fd());
        protocol::write(&mut writer, response)
    }

    /// Write the final exit frame and stop further response frames.
    fn write_exited(&self, status: ExitStatus) -> io::Result<()> {
        let state = self.writer.lock();
        let Ok(mut state) = state else {
            return Err(io::Error::other("the control writer lock is poisoned"));
        };
        if state.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the control response stream is closed",
            ));
        }
        state.closed = true;
        let mut writer = FdWriter::new(self.raw_fd());
        protocol::write(&mut writer, &Response::Exited(status))
    }

    /// Half-close the write side of the control socket.
    fn shutdown_write(&self) {
        let _result = unsafe {
            // SAFETY: `fd` is a live socket descriptor owned by this
            // connection.
            libc::shutdown(self.raw_fd(), libc::SHUT_WR)
        };
    }
}

/// A blocking reader that retries `EINTR` around `read`.
struct FdReader {
    fd: RawFd,
}

impl FdReader {
    /// Borrow `fd` for reading.
    fn new(fd: RawFd) -> Self {
        Self { fd }
    }
}

impl Read for FdReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        read_fd_once(self.fd, buffer)
    }
}

/// A blocking writer that retries `EINTR` around `write`.
struct FdWriter {
    fd: RawFd,
}

impl FdWriter {
    /// Borrow `fd` for writing.
    fn new(fd: RawFd) -> Self {
        Self { fd }
    }
}

impl Write for FdWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        write_fd_once(self.fd, buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Read once from `fd` and retry `EINTR`.
fn read_fd_once(fd: RawFd, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        let count = unsafe {
            // SAFETY: `buffer` is valid for writes of its full length and `fd`
            // is a descriptor supplied by the caller.
            libc::read(fd, buffer.as_mut_ptr().cast::<c_void>(), buffer.len())
        };
        if count < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(error);
        }
        return Ok(count as usize);
    }
}

/// Write once to `fd` and retry `EINTR`.
fn write_fd_once(fd: RawFd, buffer: &[u8]) -> io::Result<usize> {
    loop {
        let count = unsafe {
            // SAFETY: `buffer` is valid for reads of its full length and `fd`
            // is a descriptor supplied by the caller.
            libc::write(fd, buffer.as_ptr().cast::<c_void>(), buffer.len())
        };
        if count < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(error);
        }
        return Ok(count as usize);
    }
}

/// Serve one admitted control connection.
fn serve_connection(connection: Arc<Connection>, workload: Option<Arc<OwnedFd>>) -> io::Result<()> {
    let first = connection.read_request()?;
    match first {
        Request::Hello { version } => {
            if version != PROTOCOL_VERSION {
                let failure = failure_from_errno("protocol version", libc::EPROTONOSUPPORT);
                connection.write_response(&Response::Failed(failure))?;
                return Ok(());
            }
            connection.write_response(&Response::Hello {
                version: PROTOCOL_VERSION,
            })?;
        }
        _ => return Err(invalid_data("expected hello")),
    }

    let next = match connection.read_request() {
        Ok(request) => request,
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
        Err(error) => return Err(error),
    };

    match next {
        Request::SignalEntrypoint { signal } => {
            handle_signal_entrypoint(&connection, workload.as_ref(), signal)
        }
        Request::Exec(spec) => handle_exec(connection, spec),
        _ => Err(invalid_data("expected an exec or signal request")),
    }
}

/// Handle one signal request for the entrypoint workload.
fn handle_signal_entrypoint(
    connection: &Connection,
    workload: Option<&Arc<OwnedFd>>,
    signal: i32,
) -> io::Result<()> {
    let response = match workload {
        Some(pidfd) => match send_pidfd_signal(pidfd.as_raw_fd(), signal) {
            Ok(()) => Response::Ok,
            Err(error) => Response::Failed(failure_from_io("signal workload", &error)),
        },
        None => Response::Failed(failure_from_errno("workload pid unknown", libc::ESRCH)),
    };
    connection.write_response(&response)
}

/// Spawn the process for one exec request and relay its session.
fn handle_exec(connection: Arc<Connection>, spec: ExecSpec) -> io::Result<()> {
    let spawned = match spawn_process(spec) {
        Ok(spawned) => spawned,
        Err(failure) => return connection.write_response(&Response::Failed(failure)),
    };
    run_exec_session(connection, spawned)
}

/// The server side of one started exec process.
struct SpawnedProcess {
    pid: i32,
    pidfd: Arc<OwnedFd>,
    status_socket: OwnedFd,
    input: InputChannel,
    stdout: Option<Arc<OwnedFd>>,
    stderr: Option<Arc<OwnedFd>>,
}

/// The server-side input sink of one exec process.
enum InputChannel {
    Pipe(OwnedFd),
    Terminal(Arc<OwnedFd>),
    Closed,
}

impl InputChannel {
    /// Return the input sink descriptor when one exists.
    fn raw_fd(&self) -> Option<RawFd> {
        match self {
            Self::Pipe(fd) => Some(fd.as_raw_fd()),
            Self::Terminal(master) => Some(master.as_raw_fd()),
            Self::Closed => None,
        }
    }

    /// Return `true` when the input sink is a terminal master.
    fn is_terminal(&self) -> bool {
        matches!(self, Self::Terminal(_))
    }

    /// End the input sink without signaling the workload.
    fn end(&mut self) {
        if !matches!(self, Self::Closed) {
            *self = Self::Closed;
        }
    }

    /// Write pending bytes once to the input sink.
    fn write_nonblocking(&self, bytes: &[u8]) -> io::Result<usize> {
        let Some(fd) = self.raw_fd() else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the stdin input is closed",
            ));
        };
        write_fd_once(fd, bytes)
    }

    /// Apply a terminal window size when the input sink is a terminal master.
    fn resize(&self, window: WindowSize) {
        if let Self::Terminal(master) = self {
            let size = libc::winsize {
                ws_row: window.rows,
                ws_col: window.cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            let _result = unsafe {
                // SAFETY: `master` is a live terminal master descriptor and
                // `size` is a valid `winsize` for the ioctl request.
                libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, ptr::addr_of!(size))
            };
        }
    }
}

/// End the input sink and send `SIGHUP` to the workload.
fn hang_up(input: &mut InputChannel, pidfd: &OwnedFd) {
    input.end();
    let _result = send_pidfd_signal(pidfd.as_raw_fd(), libc::SIGHUP);
}

/// Run the started session: input relay thread plus output relay on this thread.
fn run_exec_session(connection: Arc<Connection>, spawned: SpawnedProcess) -> io::Result<()> {
    let SpawnedProcess {
        pid,
        pidfd,
        status_socket,
        mut input,
        mut stdout,
        mut stderr,
    } = spawned;

    if let Err(error) = connection.write_response(&Response::Started { pid }) {
        hang_up(&mut input, &pidfd);
        return Err(error);
    }

    let input_connection = Arc::clone(&connection);
    let input_pidfd = Arc::clone(&pidfd);
    let input_thread = match thread::Builder::new().spawn(move || {
        run_stdin_relay(input_connection, input_pidfd, input);
    }) {
        Ok(handle) => handle,
        Err(error) => {
            let _result = send_pidfd_signal(pidfd.as_raw_fd(), libc::SIGHUP);
            return Err(error);
        }
    };

    let relay_result = forward_output(&connection, status_socket, &mut stdout, &mut stderr);
    connection.shutdown_write();
    let _join_result = input_thread.join();
    relay_result
}

/// Relay host stdin requests to the child input until the host hangs up.
fn run_stdin_relay(connection: Arc<Connection>, pidfd: Arc<OwnedFd>, input: InputChannel) {
    let mut relay = StdinRelay {
        connection,
        pidfd,
        input,
        pending: Vec::new(),
        eof_seen: false,
        eof_applied: false,
    };
    relay.run();
}

/// State for the stdin credit and request relay thread.
struct StdinRelay {
    connection: Arc<Connection>,
    pidfd: Arc<OwnedFd>,
    input: InputChannel,
    pending: Vec<u8>,
    eof_seen: bool,
    eof_applied: bool,
}

impl StdinRelay {
    /// End input and send `SIGHUP` to the workload.
    fn hang_up(&mut self) {
        self.input.end();
        let _result = send_pidfd_signal(self.pidfd.as_raw_fd(), libc::SIGHUP);
    }

    /// Run the stdin request loop.
    fn run(&mut self) {
        loop {
            if self.eof_seen && self.pending.is_empty() && !self.eof_applied {
                self.input.end();
                self.eof_applied = true;
            }
            if self.input.raw_fd().is_none() {
                self.pending.clear();
            }

            let input_fd = self.input.raw_fd();
            let monitor_input = input_fd.is_some() && !self.pending.is_empty();
            let mut fds = [libc::pollfd {
                fd: -1,
                events: 0,
                revents: 0,
            }; 2];
            fds[0] = libc::pollfd {
                fd: self.connection.raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            if let Some(fd) = input_fd
                && monitor_input
            {
                fds[1] = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
            }
            let count = if monitor_input { 2 } else { 1 };

            let poll_result = loop {
                let result = unsafe {
                    // SAFETY: `fds` has `count` initialized entries.
                    libc::poll(fds.as_mut_ptr(), count, -1)
                };
                if result < 0 {
                    let error = io::Error::last_os_error();
                    if error.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    break result;
                }
                break result;
            };
            if poll_result < 0 {
                self.hang_up();
                return;
            }

            if count == 2 {
                let revents = fds[1].revents;
                if revents != 0 {
                    if revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                        self.input.end();
                        self.pending.clear();
                    } else {
                        let write_result = self.input.write_nonblocking(&self.pending);
                        match write_result {
                            Ok(0) => {}
                            Ok(written) => {
                                let written = written.min(self.pending.len());
                                self.pending.drain(..written);
                                let credit = Response::StdinCredit(written as u32);
                                if self.connection.write_response(&credit).is_err() {
                                    self.hang_up();
                                    return;
                                }
                            }
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                            Err(_) => {
                                self.input.end();
                                self.pending.clear();
                                continue;
                            }
                        }
                    }
                }
            }

            if fds[0].revents == 0 {
                continue;
            }
            let request = match self.connection.read_request() {
                Ok(request) => request,
                Err(_) => {
                    self.hang_up();
                    return;
                }
            };
            self.dispatch(request);
        }
    }

    /// Handle one host request during the stdin relay.
    fn dispatch(&mut self, request: Request) {
        match request {
            Request::Stdin(data) => {
                if self.eof_seen {
                    return;
                }
                if data.len() > STDIN_WINDOW.saturating_sub(self.pending.len()) {
                    self.hang_up();
                    return;
                }
                self.pending.extend_from_slice(&data);
            }
            Request::StdinEof => {
                if self.eof_seen {
                    return;
                }
                self.eof_seen = true;
                if self.input.is_terminal() {
                    self.pending.clear();
                    self.hang_up();
                    self.eof_applied = true;
                }
            }
            Request::Resize(window) => self.input.resize(window),
            Request::Signal { signal } => {
                let _result = send_pidfd_signal(self.pidfd.as_raw_fd(), signal);
            }
            Request::Hello { .. } | Request::Exec(_) | Request::SignalEntrypoint { .. } => {}
        }
    }
}

/// The result of one output source read.
enum OutputRead {
    Data(Vec<u8>),
    End,
    WouldBlock,
}

/// Read one output chunk from a stdout or stderr source.
fn read_output_once(fd: RawFd, buffer: &mut [u8]) -> io::Result<OutputRead> {
    match read_fd_once(fd, buffer) {
        Ok(0) => Ok(OutputRead::End),
        Ok(count) => Ok(OutputRead::Data(buffer[..count].to_vec())),
        Err(error) if error.raw_os_error() == Some(libc::EIO) => Ok(OutputRead::End),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(OutputRead::WouldBlock),
        Err(error) => Err(error),
    }
}

/// Make `fd` nonblocking and return the OS error if either fcntl fails.
fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe {
        // SAFETY: `fd` is a live descriptor owned by the caller.
        libc::fcntl(fd, libc::F_GETFL)
    };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let result = unsafe {
        // SAFETY: `fd` is a live descriptor owned by the caller and the flags
        // value came from `F_GETFL`.
        libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK)
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Drain every currently available byte from one output source.
fn drain_output_source(
    connection: &Connection,
    source: &mut Option<Arc<OwnedFd>>,
    stdout: bool,
    buffer: &mut [u8],
) -> io::Result<()> {
    let Some(handle) = source.as_ref() else {
        return Ok(());
    };
    let fd = handle.as_raw_fd();
    set_nonblocking(fd)?;
    loop {
        match read_output_once(fd, buffer)? {
            OutputRead::Data(bytes) => {
                let response = if stdout {
                    Response::Stdout(bytes)
                } else {
                    Response::Stderr(bytes)
                };
                connection.write_response(&response)?;
            }
            OutputRead::End => {
                *source = None;
                break;
            }
            OutputRead::WouldBlock => break,
        }
    }
    Ok(())
}

/// Read, relay, and drain the process output until its wait status arrives.
fn forward_output(
    connection: &Connection,
    status_socket: OwnedFd,
    stdout: &mut Option<Arc<OwnedFd>>,
    stderr: &mut Option<Arc<OwnedFd>>,
) -> io::Result<()> {
    const OUTPUT_EVENTS: libc::c_short = libc::POLLIN | libc::POLLHUP | libc::POLLERR;

    let mut buffer = vec![0_u8; IO_CHUNK_LEN];
    loop {
        let mut fds = [libc::pollfd {
            fd: -1,
            events: 0,
            revents: 0,
        }; 3];
        let mut count = 0_usize;

        let status_slot = count;
        fds[status_slot] = libc::pollfd {
            fd: status_socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        count += 1;

        let stdout_slot = if let Some(handle) = stdout.as_ref() {
            let slot = count;
            fds[slot] = libc::pollfd {
                fd: handle.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            count += 1;
            Some(slot)
        } else {
            None
        };

        let stderr_slot = if let Some(handle) = stderr.as_ref() {
            let slot = count;
            fds[slot] = libc::pollfd {
                fd: handle.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            count += 1;
            Some(slot)
        } else {
            None
        };

        let polled = loop {
            let result = unsafe {
                // SAFETY: `fds` has `count` initialized entries.
                libc::poll(fds.as_mut_ptr(), count as libc::nfds_t, -1)
            };
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break result;
            }
            break result;
        };
        if polled < 0 {
            return Err(io::Error::last_os_error());
        }
        if polled == 0 {
            continue;
        }

        if let Some(slot) = stdout_slot
            && fds[slot].revents & OUTPUT_EVENTS != 0
            && let Some(handle) = stdout.as_ref()
        {
            let fd = handle.as_raw_fd();
            match read_output_once(fd, &mut buffer)? {
                OutputRead::Data(bytes) => {
                    connection.write_response(&Response::Stdout(bytes))?;
                }
                OutputRead::End => *stdout = None,
                OutputRead::WouldBlock => {}
            }
        }

        if let Some(slot) = stderr_slot
            && fds[slot].revents & OUTPUT_EVENTS != 0
            && let Some(handle) = stderr.as_ref()
        {
            let fd = handle.as_raw_fd();
            match read_output_once(fd, &mut buffer)? {
                OutputRead::Data(bytes) => {
                    connection.write_response(&Response::Stderr(bytes))?;
                }
                OutputRead::End => *stderr = None,
                OutputRead::WouldBlock => {}
            }
        }

        if fds[status_slot].revents != 0 {
            let status = read_wait_status(status_socket.as_raw_fd());
            drain_output_source(connection, stdout, true, &mut buffer)?;
            drain_output_source(connection, stderr, false, &mut buffer)?;
            connection.write_exited(status)?;
            return Ok(());
        }
    }
}

/// Read and decode one raw wait status from the helper status socket.
fn read_wait_status(fd: RawFd) -> ExitStatus {
    let mut bytes = [0_u8; WAIT_STATUS_BYTES];
    let mut reader = FdReader::new(fd);
    if reader.read_exact(&mut bytes).is_err() {
        return ExitStatus::Exited(125);
    }
    decode_wait_status(c_int::from_ne_bytes(bytes))
}

/// Decode one raw wait status into the protocol exit status.
fn decode_wait_status(status: c_int) -> ExitStatus {
    if libc::WIFEXITED(status) {
        ExitStatus::Exited(libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        ExitStatus::Signaled(libc::WTERMSIG(status))
    } else {
        ExitStatus::Exited(125)
    }
}

/// The prepared, async-signal-safe data for the first child and workload.
#[derive(Clone, Copy)]
struct ChildPlan {
    terminal_slave: Option<RawFd>,
    child_stdin: RawFd,
    child_stdout: RawFd,
    child_stderr: RawFd,
    report_write: RawFd,
    helper_socket: RawFd,
    program: *const c_char,
    argv: *const *const c_char,
    envp: *const *const c_char,
    cwd: *const c_char,
    umask: Option<libc::mode_t>,
    identity_changes: bool,
    groups: *const libc::gid_t,
    groups_len: usize,
    gid: Option<libc::gid_t>,
    uid: Option<libc::uid_t>,
}

/// The C strings and pointer arrays that must stay alive across the fork.
struct PreparedExec {
    program: CString,
    _args: Vec<CString>,
    argv: Vec<*const c_char>,
    _env: Vec<CString>,
    envp: Vec<*const c_char>,
    cwd: Option<CString>,
    groups: Vec<libc::gid_t>,
    uid: Option<libc::uid_t>,
    gid: Option<libc::gid_t>,
    umask: Option<libc::mode_t>,
    tty: Option<WindowSize>,
}

/// Validate and convert an exec specification before any descriptor or fork.
fn prepare_exec(spec: ExecSpec) -> Result<PreparedExec, Failure> {
    if spec.uid == Some(u32::MAX) || spec.gid == Some(u32::MAX) {
        return Err(failure_from_errno("uid or gid", libc::EINVAL));
    }

    let program =
        CString::new(spec.program).map_err(|_| failure_from_errno("program path", libc::EINVAL))?;

    let mut args = Vec::new();
    if spec.args.is_empty() {
        args.push(program.clone());
    } else {
        for argument in spec.args {
            let argument = CString::new(argument.into_bytes())
                .map_err(|_| failure_from_errno("argument", libc::EINVAL))?;
            args.push(argument);
        }
    }

    let mut env = Vec::new();
    for entry in spec.env {
        let entry = CString::new(entry.into_bytes())
            .map_err(|_| failure_from_errno("environment variable", libc::EINVAL))?;
        env.push(entry);
    }

    let cwd = match spec.cwd {
        Some(bytes) => Some(
            CString::new(bytes)
                .map_err(|_| failure_from_errno("working directory", libc::EINVAL))?,
        ),
        None => None,
    };

    let mut argv: Vec<*const c_char> = args.iter().map(|arg| arg.as_ptr()).collect();
    argv.push(ptr::null());
    let mut envp: Vec<*const c_char> = env.iter().map(|entry| entry.as_ptr()).collect();
    envp.push(ptr::null());

    Ok(PreparedExec {
        program,
        _args: args,
        argv,
        _env: env,
        envp,
        cwd,
        groups: spec.additional_gids,
        uid: spec.uid,
        gid: spec.gid,
        umask: spec.umask,
        tty: spec.tty,
    })
}

/// The pre-fork descriptors owned by the server and the child sides.
struct Descriptors {
    report_read: OwnedFd,
    report_write: OwnedFd,
    status_server: OwnedFd,
    status_helper: OwnedFd,
    child_stdio: Vec<OwnedFd>,
    input: InputChannel,
    stdout: Arc<OwnedFd>,
    stderr: Option<Arc<OwnedFd>>,
    child_stdin: RawFd,
    child_stdout: RawFd,
    child_stderr: RawFd,
    terminal_slave: Option<RawFd>,
}

/// Allocate all descriptors for one spawn before the first fork.
fn allocate_descriptors(tty: Option<WindowSize>) -> Result<Descriptors, Failure> {
    let (report_read, report_write) =
        allocate_pipe().map_err(|error| failure_from_io("pipe", &error))?;
    let (status_server, status_helper) =
        allocate_socketpair().map_err(|error| failure_from_io("socketpair", &error))?;

    match tty {
        None => {
            let (stdin_read, stdin_write) =
                allocate_pipe().map_err(|error| failure_from_io("pipe", &error))?;
            let (stdout_read, stdout_write) =
                allocate_pipe().map_err(|error| failure_from_io("pipe", &error))?;
            let (stderr_read, stderr_write) =
                allocate_pipe().map_err(|error| failure_from_io("pipe", &error))?;
            let child_stdin = stdin_read.as_raw_fd();
            let child_stdout = stdout_write.as_raw_fd();
            let child_stderr = stderr_write.as_raw_fd();
            Ok(Descriptors {
                report_read,
                report_write,
                status_server,
                status_helper,
                child_stdio: vec![stdin_read, stdout_write, stderr_write],
                input: InputChannel::Pipe(stdin_write),
                stdout: Arc::new(stdout_read),
                stderr: Some(Arc::new(stderr_read)),
                child_stdin,
                child_stdout,
                child_stderr,
                terminal_slave: None,
            })
        }
        Some(window) => {
            let (master, slave) =
                allocate_pty(window).map_err(|error| failure_from_io("openpty", &error))?;
            let slave_fd = slave.as_raw_fd();
            let master = Arc::new(master);
            Ok(Descriptors {
                report_read,
                report_write,
                status_server,
                status_helper,
                child_stdio: vec![slave],
                input: InputChannel::Terminal(Arc::clone(&master)),
                stdout: master,
                stderr: None,
                child_stdin: slave_fd,
                child_stdout: slave_fd,
                child_stderr: slave_fd,
                terminal_slave: Some(slave_fd),
            })
        }
    }
}

/// Create one close-on-exec pipe.
fn allocate_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0_i32; 2];
    let result = unsafe {
        // SAFETY: `fds` is a valid two-element writable array.
        libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC)
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both descriptors are fresh and exclusively owned here.
    let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: both descriptors are fresh and exclusively owned here.
    let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((read, write))
}

/// Create one close-on-exec Unix stream socket pair.
fn allocate_socketpair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0_i32; 2];
    let result = unsafe {
        // SAFETY: `fds` is a valid two-element writable array.
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both descriptors are fresh and exclusively owned here.
    let server = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: both descriptors are fresh and exclusively owned here.
    let helper = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((server, helper))
}

/// Create one pseudo-terminal with close-on-exec on both ends.
fn allocate_pty(window: WindowSize) -> io::Result<(OwnedFd, OwnedFd)> {
    let mut master_fd = -1;
    let mut slave_fd = -1;
    let size = libc::winsize {
        ws_row: window.rows,
        ws_col: window.cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let result = unsafe {
        // SAFETY: all pointers are valid and the optional name and termios
        // pointers are null.
        libc::openpty(
            &mut master_fd,
            &mut slave_fd,
            ptr::null_mut(),
            ptr::null(),
            &size,
        )
    };
    if result != 0 {
        let error = io::Error::last_os_error();
        for fd in [master_fd, slave_fd] {
            if fd >= 0 {
                let _closed = unsafe {
                    // SAFETY: `openpty` created this descriptor before it
                    // reported a failure.
                    libc::close(fd)
                };
            }
        }
        return Err(error);
    }
    if master_fd < 0 || slave_fd < 0 {
        for fd in [master_fd, slave_fd] {
            if fd >= 0 {
                let _closed = unsafe {
                    // SAFETY: `openpty` created this descriptor.
                    libc::close(fd)
                };
            }
        }
        return Err(io::Error::from_raw_os_error(libc::EIO));
    }
    // SAFETY: `openpty` returned fresh nonnegative descriptors that this
    // function now owns.
    let master = unsafe { OwnedFd::from_raw_fd(master_fd) };
    // SAFETY: `openpty` returned fresh nonnegative descriptors that this
    // function now owns.
    let slave = unsafe { OwnedFd::from_raw_fd(slave_fd) };
    set_cloexec(master.as_raw_fd())?;
    set_cloexec(slave.as_raw_fd())?;
    Ok((master, slave))
}

/// Set `FD_CLOEXEC` on one descriptor.
fn set_cloexec(fd: RawFd) -> io::Result<()> {
    let result = unsafe {
        // SAFETY: `fd` is a live descriptor owned by the caller.
        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC)
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Build the copy-only child plan from validated data and allocated fds.
fn build_child_plan(prepared: &PreparedExec, descriptors: &Descriptors) -> ChildPlan {
    let cwd = prepared
        .cwd
        .as_ref()
        .map_or(ptr::null(), |path| path.as_ptr());
    let groups = if prepared.groups.is_empty() {
        ptr::null()
    } else {
        prepared.groups.as_ptr()
    };
    ChildPlan {
        terminal_slave: descriptors.terminal_slave,
        child_stdin: descriptors.child_stdin,
        child_stdout: descriptors.child_stdout,
        child_stderr: descriptors.child_stderr,
        report_write: descriptors.report_write.as_raw_fd(),
        helper_socket: descriptors.status_helper.as_raw_fd(),
        program: prepared.program.as_ptr(),
        argv: prepared.argv.as_ptr(),
        envp: prepared.envp.as_ptr(),
        cwd,
        umask: prepared.umask,
        identity_changes: prepared.uid.is_some()
            || prepared.gid.is_some()
            || !prepared.groups.is_empty(),
        groups,
        groups_len: prepared.groups.len(),
        gid: prepared.gid,
        uid: prepared.uid,
    }
}

/// Spawn one workload through the helper and collect its server-side channels.
fn spawn_process(spec: ExecSpec) -> Result<SpawnedProcess, Failure> {
    let prepared = prepare_exec(spec)?;
    let descriptors = allocate_descriptors(prepared.tty)?;
    let plan = build_child_plan(&prepared, &descriptors);

    let first_fork = unsafe {
        // SAFETY: all strings, pointer arrays, and descriptors stay alive in
        // this frame across the fork. The child branch enters only
        // async-signal-safe code and calls `_exit`.
        libc::fork()
    };
    if first_fork < 0 {
        return Err(failure_from_io("fork", &io::Error::last_os_error()));
    }
    if first_fork == 0 {
        // SAFETY: `plan` points into data and descriptors kept alive in this
        // parent frame at the fork, and this process is the first child.
        unsafe { run_helper_child(plan) };
    }

    let Descriptors {
        report_read,
        report_write,
        status_server,
        status_helper,
        child_stdio,
        input,
        stdout,
        stderr,
        child_stdin: _,
        child_stdout: _,
        child_stderr: _,
        terminal_slave: _,
    } = descriptors;
    drop(report_write);
    drop(status_helper);
    drop(child_stdio);

    let (workload_pid, pidfd) = match receive_status_message(status_server.as_raw_fd()) {
        Ok(received) => received,
        Err(error) => return Err(failure_from_io("receive pidfd", &error)),
    };

    let mut report_reader = FdReader::new(report_read.as_raw_fd());
    let mut report = [0_u8; ERROR_REPORT_BYTES];
    if report_reader.read_exact(&mut report).is_ok() {
        let step = report[0];
        let mut errno_bytes = [0_u8; size_of::<c_int>()];
        errno_bytes.copy_from_slice(&report[1..ERROR_REPORT_BYTES]);
        let errno = c_int::from_ne_bytes(errno_bytes);
        let context = match step {
            1 => "chdir",
            2 => "set credentials",
            _ => "execve",
        };
        return Err(failure_from_errno(context, errno));
    }
    drop(report_read);

    if let Some(fd) = input.raw_fd()
        && let Err(error) = set_nonblocking(fd)
    {
        return Err(failure_from_io("fcntl", &error));
    }

    Ok(SpawnedProcess {
        pid: workload_pid,
        pidfd: Arc::new(pidfd),
        status_socket: status_server,
        input,
        stdout: Some(stdout),
        stderr,
    })
}

/// Recv the workload pid and pidfd sent by the helper.
fn receive_status_message(socket_fd: RawFd) -> io::Result<(i32, OwnedFd)> {
    let mut payload = [0_u8; PID_MESSAGE_BYTES];
    let mut control = [0_usize; CMSG_SPACE_PIDFD.div_ceil(size_of::<usize>())];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast::<c_void>(),
        iov_len: payload.len(),
    };
    // SAFETY: `msghdr` is a plain C structure and an all-zero value is valid
    // before the fields fill.
    let mut message: libc::msghdr = unsafe { mem::zeroed() };
    message.msg_iov = ptr::addr_of_mut!(iov);
    message.msg_iovlen = 1;

    let received = loop {
        message.msg_control = control.as_mut_ptr().cast::<c_void>();
        message.msg_controllen = CMSG_SPACE_PIDFD;
        message.msg_flags = 0;
        let result = unsafe {
            // SAFETY: the message, iovec, and control buffer are valid
            // writable storage for this call.
            libc::recvmsg(socket_fd, &mut message, libc::MSG_CMSG_CLOEXEC)
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(error);
        }
        break result;
    };

    if received != PID_MESSAGE_BYTES as isize {
        close_received_control_fds(&message);
        return Err(invalid_data("helper exited before starting the process"));
    }

    let invalid = |message: &libc::msghdr| {
        close_received_control_fds(message);
        invalid_data("helper sent no pidfd")
    };
    if message.msg_flags & libc::MSG_CTRUNC != 0 {
        return Err(invalid(&message));
    }
    if message.msg_controllen < CMSG_LEN_PIDFD {
        return Err(invalid(&message));
    }
    let cmsg = unsafe {
        // SAFETY: `message` holds the control buffer filled by `recvmsg`.
        libc::CMSG_FIRSTHDR(&message)
    };
    if cmsg.is_null() {
        return Err(invalid_data("helper sent no pidfd"));
    }
    // SAFETY: `CMSG_FIRSTHDR` returned a non-null header inside the control
    // buffer.
    let (cmsg_len, cmsg_level, cmsg_type) =
        unsafe { ((*cmsg).cmsg_len, (*cmsg).cmsg_level, (*cmsg).cmsg_type) };
    if cmsg_len != CMSG_LEN_PIDFD || cmsg_level != libc::SOL_SOCKET || cmsg_type != libc::SCM_RIGHTS
    {
        return Err(invalid(&message));
    }
    let pidfd = unsafe {
        // SAFETY: the validated SCM_RIGHTS header contains one descriptor in
        // its aligned data slot.
        ptr::read(libc::CMSG_DATA(cmsg).cast::<RawFd>())
    };
    if pidfd < 0 {
        return Err(invalid(&message));
    }
    // SAFETY: the kernel installed this descriptor with `MSG_CMSG_CLOEXEC`
    // and this function now owns it.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
    Ok((i32::from_ne_bytes(payload), pidfd))
}

/// Close any descriptor slots the kernel installed in a rejected message.
fn close_received_control_fds(message: &libc::msghdr) {
    let cmsg = unsafe {
        // SAFETY: `message` holds the control buffer filled by `recvmsg`.
        libc::CMSG_FIRSTHDR(message)
    };
    if cmsg.is_null() {
        return;
    }
    // SAFETY: the header pointer points inside the received control buffer.
    let (cmsg_len, level, kind) =
        unsafe { ((*cmsg).cmsg_len, (*cmsg).cmsg_level, (*cmsg).cmsg_type) };
    if level != libc::SOL_SOCKET || kind != libc::SCM_RIGHTS {
        return;
    }
    let available = cmsg_len.min(message.msg_controllen);
    if available <= CMSG_DATA_OFFSET {
        return;
    }
    let data = unsafe {
        // SAFETY: the header passed the length check and points into the
        // buffer owned by the caller.
        libc::CMSG_DATA(cmsg)
    };
    let count = (available - CMSG_DATA_OFFSET) / size_of::<RawFd>();
    for index in 0..count {
        let fd = unsafe {
            // SAFETY: `index` stays within the received descriptor slots.
            ptr::read_unaligned(data.add(index * size_of::<RawFd>()).cast::<RawFd>())
        };
        if fd >= 0 {
            let _closed = unsafe {
                // SAFETY: the kernel installed this descriptor for this
                // process and it is not used after rejection.
                libc::close(fd)
            };
        }
    }
}

/// Run inside the first child: second fork, pidfd transfer, wait, and status.
///
/// # Safety
///
/// The plan must point to valid prepared strings, pointer arrays, and open
/// descriptors inherited from the parent. The caller must be the forked child
/// and must not hold allocator or lock state.
unsafe fn run_helper_child(plan: ChildPlan) -> ! {
    let workload = unsafe {
        // SAFETY: this process is single-threaded after the first fork and
        // the child branch uses only async-signal-safe calls.
        libc::fork()
    };
    if workload < 0 {
        unsafe {
            // SAFETY: `_exit` ends this child without running destructors.
            libc::_exit(127);
        }
    }
    if workload == 0 {
        unsafe {
            // SAFETY: the workload child receives the same prepared plan.
            setup_workload(plan);
        }
    }

    let pidfd = unsafe {
        // SAFETY: `pidfd_open` takes integer arguments and returns a fresh
        // descriptor or a negative error value.
        libc::syscall(
            libc::SYS_pidfd_open,
            workload as libc::c_long,
            0 as libc::c_long,
        ) as c_int
    };
    if pidfd < 0 {
        unsafe {
            // SAFETY: `workload` is the child created above.
            libc::kill(workload, libc::SIGKILL);
            // SAFETY: `_exit` ends this helper without destructors.
            libc::_exit(127);
        }
    }

    let sent = unsafe {
        // SAFETY: the helper socket and pidfd are valid descriptors inherited
        // or opened in this child.
        send_status_message(plan.helper_socket, workload, pidfd)
    };
    let _closed = unsafe {
        // SAFETY: the helper opened `pidfd` and no longer needs it.
        libc::close(pidfd)
    };
    if !sent {
        unsafe {
            // SAFETY: `workload` is the child created above.
            libc::kill(workload, libc::SIGKILL);
            // SAFETY: `_exit` ends this helper without destructors.
            libc::_exit(127);
        }
    }

    unsafe {
        // SAFETY: the helper socket is valid and all other descriptors above
        // fd 2 must be closed before waiting.
        close_inherited_descriptors(plan.helper_socket);
    }

    let mut status: c_int = 0;
    loop {
        let result = unsafe {
            // SAFETY: `workload` is this helper's child and `status` is a
            // valid writable pointer.
            libc::waitpid(workload, &mut status, 0)
        };
        if result < 0 {
            let errno = current_errno();
            if errno == libc::EINTR {
                continue;
            }
            status = 0;
        }
        break;
    }

    let bytes = status.to_ne_bytes();
    let _written = unsafe {
        // SAFETY: `plan.helper_socket` is open and `bytes` is a valid
        // four-byte buffer.
        libc::write(
            plan.helper_socket,
            bytes.as_ptr().cast::<c_void>(),
            bytes.len(),
        )
    };
    unsafe {
        // SAFETY: `_exit` ends the helper without destructors.
        libc::_exit(0);
    }
}

/// Send the workload pid and pidfd in one helper status message.
///
/// # Safety
///
/// `socket` must be an open Unix stream socket and `pidfd` must be an open
/// descriptor for `pid`.
unsafe fn send_status_message(socket: RawFd, pid: i32, pidfd: RawFd) -> bool {
    let mut control = [0_usize; CMSG_SPACE_PIDFD.div_ceil(size_of::<usize>())];
    let control_bytes = control.as_mut_ptr().cast::<u8>();
    let header = control_bytes.cast::<libc::cmsghdr>();
    unsafe {
        // SAFETY: `control` is zero-initialized, aligned storage large enough
        // for one `cmsghdr` plus one descriptor slot.
        (*header).cmsg_len = CMSG_LEN_PIDFD as _;
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        let slot = libc::CMSG_DATA(header).cast::<RawFd>();
        ptr::write(slot, pidfd);
    }

    let mut payload = pid.to_ne_bytes();
    let iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast::<c_void>(),
        iov_len: payload.len(),
    };
    let mut message: libc::msghdr = unsafe {
        // SAFETY: `msghdr` is a plain C structure and an all-zero value is
        // valid before the fields fill.
        mem::zeroed()
    };
    message.msg_iov = ptr::addr_of!(iov).cast_mut();
    message.msg_iovlen = 1;
    message.msg_control = control_bytes.cast::<c_void>();
    message.msg_controllen = CMSG_SPACE_PIDFD;
    let sent = unsafe {
        // SAFETY: the message points to valid stack storage and the open
        // helper socket.
        libc::sendmsg(socket, &message, 0)
    };
    sent == payload.len() as isize
}

/// Close every descriptor above fd 2 except `helper_socket`.
///
/// # Safety
///
/// This must run only in the forked helper before any other descriptor is
/// opened. It uses raw syscalls only.
unsafe fn close_inherited_descriptors(helper_socket: RawFd) {
    let socket = helper_socket as u32;
    let first_last = socket.wrapping_sub(1);
    let second_first = socket.wrapping_add(1);
    let _first = unsafe {
        // SAFETY: `close_range` is a raw descriptor syscall with integer
        // arguments.
        libc::syscall(
            libc::SYS_close_range,
            3 as libc::c_long,
            first_last as libc::c_long,
            0 as libc::c_long,
        )
    };
    let _second = unsafe {
        // SAFETY: `close_range` is a raw descriptor syscall with integer
        // arguments.
        libc::syscall(
            libc::SYS_close_range,
            second_first as libc::c_long,
            u32::MAX as libc::c_long,
            0 as libc::c_long,
        )
    };
}

/// Run the child workload setup and exec without returning.
///
/// # Safety
///
/// The plan must point to valid prepared strings, pointer arrays, and open
/// descriptors inherited from the parent. The caller must be the forked
/// workload child.
unsafe fn setup_workload(plan: ChildPlan) -> ! {
    if let Some(slave) = plan.terminal_slave {
        let _session = unsafe {
            // SAFETY: the workload child is single-threaded and raw terminal
            // setup is required before controlling-terminal acquisition.
            libc::setsid()
        };
        let _ctty = unsafe {
            // SAFETY: `slave` is the open PTY slave descriptor assigned to
            // this workload.
            libc::ioctl(slave, libc::TIOCSCTTY, 0)
        };
    }

    let _stdin = unsafe {
        // SAFETY: `child_stdin` is an open descriptor prepared for this child.
        libc::dup2(plan.child_stdin, libc::STDIN_FILENO)
    };
    let _stdout = unsafe {
        // SAFETY: `child_stdout` is an open descriptor prepared for this child.
        libc::dup2(plan.child_stdout, libc::STDOUT_FILENO)
    };
    let _stderr = unsafe {
        // SAFETY: `child_stderr` is an open descriptor prepared for this child.
        libc::dup2(plan.child_stderr, libc::STDERR_FILENO)
    };

    let _pipe_signal = unsafe {
        // SAFETY: `signal` is an async-signal-safe libc call in this child.
        libc::signal(libc::SIGPIPE, libc::SIG_DFL)
    };

    // SAFETY: `sigset_t` is a plain C data structure and an all-zero value is
    // a valid empty signal set before `sigemptyset` fills it.
    let mut mask: libc::sigset_t = unsafe { mem::zeroed() };
    let _empty = unsafe {
        // SAFETY: `mask` is valid writable storage for `sigemptyset`.
        libc::sigemptyset(&mut mask)
    };
    let _masked = unsafe {
        // SAFETY: `mask` is an initialized empty signal set.
        libc::sigprocmask(libc::SIG_SETMASK, &mask, ptr::null_mut())
    };

    if !plan.cwd.is_null() {
        let result = unsafe {
            // SAFETY: the non-null `cwd` pointer is a valid NUL-terminated
            // string from the prepared plan.
            libc::chdir(plan.cwd)
        };
        if result < 0 {
            let errno = current_errno();
            unsafe {
                // SAFETY: the report descriptor is open in this child.
                report_exec_error(plan.report_write, 1, errno);
            }
        }
    }

    if let Some(mode) = plan.umask {
        let _previous = unsafe {
            // SAFETY: `umask` is an async-signal-safe libc call.
            libc::umask(mode)
        };
    }

    if plan.identity_changes {
        let groups_result = unsafe {
            // SAFETY: `groups` points to `groups_len` valid gid values from
            // the prepared plan.
            libc::setgroups(plan.groups_len, plan.groups)
        };
        if groups_result < 0 {
            let errno = current_errno();
            unsafe {
                // SAFETY: the report descriptor is open in this child.
                report_exec_error(plan.report_write, 2, errno);
            }
        }

        if let Some(gid) = plan.gid {
            let gid_result = unsafe {
                // SAFETY: `setresgid` takes three gid values.
                libc::setresgid(gid, gid, gid)
            };
            if gid_result < 0 {
                let errno = current_errno();
                unsafe {
                    // SAFETY: the report descriptor is open in this child.
                    report_exec_error(plan.report_write, 2, errno);
                }
            }
        }

        if let Some(uid) = plan.uid {
            let uid_result = unsafe {
                // SAFETY: `setresuid` takes three uid values.
                libc::setresuid(uid, uid, uid)
            };
            if uid_result < 0 {
                let errno = current_errno();
                unsafe {
                    // SAFETY: the report descriptor is open in this child.
                    report_exec_error(plan.report_write, 2, errno);
                }
            }
        }
    }

    let _exec = unsafe {
        // SAFETY: the program, argv, and envp pointers are prepared
        // NUL-terminated C data from the parent.
        libc::execve(plan.program, plan.argv, plan.envp)
    };
    let errno = current_errno();
    unsafe {
        // SAFETY: the report descriptor is open in this child.
        report_exec_error(plan.report_write, 3, errno);
    }
}

/// Write the five-byte step report and exit the child with status 127.
///
/// # Safety
///
/// `report_fd` must be an open writable descriptor from the prepared plan.
unsafe fn report_exec_error(report_fd: RawFd, step: u8, errno: i32) -> ! {
    let mut report = [0_u8; ERROR_REPORT_BYTES];
    let errno_bytes = errno.to_ne_bytes();
    unsafe {
        // SAFETY: both writes stay inside the five-byte stack array.
        *report.as_mut_ptr() = step;
        ptr::copy_nonoverlapping(
            errno_bytes.as_ptr(),
            report.as_mut_ptr().add(1),
            size_of::<c_int>(),
        );
        let _written = libc::write(report_fd, report.as_ptr().cast::<c_void>(), report.len());
        // SAFETY: `_exit` ends the workload without destructors.
        libc::_exit(127);
    }
}

/// The size of the aligned `cmsghdr` prefix in the control buffer.
const CMSG_DATA_OFFSET: usize = align_usize(size_of::<libc::cmsghdr>());

/// The control length for one `SCM_RIGHTS` descriptor.
const CMSG_LEN_PIDFD: usize = CMSG_DATA_OFFSET + size_of::<RawFd>();

/// The control buffer space for one `SCM_RIGHTS` descriptor.
const CMSG_SPACE_PIDFD: usize = CMSG_DATA_OFFSET + align_usize(size_of::<RawFd>());

/// Round `value` up to the alignment of `usize`, matching Linux `CMSG_ALIGN`.
const fn align_usize(value: usize) -> usize {
    let alignment = size_of::<usize>();
    (value + alignment - 1) & !(alignment - 1)
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "tests fail with a panic when a fixture or assertion breaks"
    )]

    use super::*;
    use std::collections::BTreeSet;
    use std::ffi::OsString;
    use std::fs;
    use std::io::ErrorKind;
    use std::os::fd::IntoRawFd;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::os::unix::process::ExitStatusExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command};
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Instant;

    #[cfg(feature = "client")]
    use crate::client::{ControlError, Controller};

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    static LOG_GUARD: Mutex<()> = Mutex::new(());

    fn temp_root(tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "cakwe-protocol-test-{}-{tag}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            Self(temp_root(tag))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn wait_thread<T: Send + 'static>(handle: thread::JoinHandle<T>, timeout: Duration) -> T {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let result = handle.join();
            let _ = tx.send(result);
        });
        rx.recv_timeout(timeout)
            .expect("thread did not finish before the timeout")
            .expect("thread panicked")
    }

    fn wait_until<F>(timeout: Duration, mut condition: F) -> bool
    where
        F: FnMut() -> bool,
    {
        let started = Instant::now();
        while started.elapsed() < timeout {
            if condition() {
                return true;
            }
            thread::sleep(Duration::from_millis(5));
        }
        condition()
    }

    fn existing_program(candidates: &[&str]) -> String {
        candidates
            .iter()
            .find(|path| Path::new(path).exists())
            .copied()
            .expect("a required system program must exist")
            .to_owned()
    }

    fn client_pair() -> (UnixStream, OwnedFd) {
        let (client_fd, server_fd) = allocate_socketpair().unwrap();
        let stream = UnixStream::from(client_fd);
        stream.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
        stream.set_write_timeout(Some(TEST_TIMEOUT)).unwrap();
        (stream, server_fd)
    }

    fn serve_pair(
        workload: Option<Arc<OwnedFd>>,
    ) -> (UnixStream, thread::JoinHandle<io::Result<()>>) {
        let (stream, server_fd) = client_pair();
        let connection = Arc::new(Connection::new(server_fd));
        let handle = thread::spawn(move || serve_connection(connection, workload));
        (stream, handle)
    }

    fn send_request(stream: &mut UnixStream, request: &Request) {
        protocol::write(stream, request).unwrap();
    }

    fn recv_response(stream: &mut UnixStream) -> io::Result<Response> {
        protocol::read(stream)
    }

    fn expect_response(stream: &mut UnixStream) -> Response {
        recv_response(stream).unwrap()
    }

    fn hello(stream: &mut UnixStream) {
        send_request(
            stream,
            &Request::Hello {
                version: PROTOCOL_VERSION,
            },
        );
        match expect_response(stream) {
            Response::Hello { version } => assert_eq!(version, PROTOCOL_VERSION),
            other => panic!("expected hello response, got {other:?}"),
        }
    }

    fn program_spec(program: &str, args: &[&str]) -> ExecSpec {
        ExecSpec {
            program: program.as_bytes().to_vec(),
            args: args.iter().map(|argument| (*argument).to_owned()).collect(),
            ..ExecSpec::default()
        }
    }

    fn shell_spec(script: &str) -> ExecSpec {
        program_spec("/bin/sh", &["sh", "-c", script])
    }

    fn with_tty(mut spec: ExecSpec, rows: u16, cols: u16) -> ExecSpec {
        spec.tty = Some(WindowSize { rows, cols });
        spec
    }

    fn start_direct_server(
        spec: ExecSpec,
    ) -> (UnixStream, thread::JoinHandle<io::Result<()>>, i32) {
        let (mut stream, handle) = serve_pair(None);
        hello(&mut stream);
        send_request(&mut stream, &Request::Exec(spec));
        match expect_response(&mut stream) {
            Response::Started { pid } => (stream, handle, pid),
            other => panic!("expected started response, got {other:?}"),
        }
    }

    #[derive(Default)]
    struct Captured {
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        credits: u64,
        exit: Option<ExitStatus>,
    }

    fn collect_until_exit(stream: &mut UnixStream) -> Captured {
        let mut captured = Captured::default();
        loop {
            match recv_response(stream).unwrap() {
                Response::Stdout(bytes) => {
                    assert!(!bytes.is_empty(), "an empty stdout response is not allowed");
                    captured.stdout.extend_from_slice(&bytes);
                }
                Response::Stderr(bytes) => {
                    assert!(!bytes.is_empty(), "an empty stderr response is not allowed");
                    captured.stderr.extend_from_slice(&bytes);
                }
                Response::StdinCredit(amount) => {
                    captured.credits += u64::from(amount);
                }
                Response::Exited(status) => {
                    captured.exit = Some(status);
                    break;
                }
                other => panic!("unexpected session response: {other:?}"),
            }
        }
        captured
    }

    fn finish_ok(stream: UnixStream, handle: thread::JoinHandle<io::Result<()>>) {
        drop(stream);
        wait_thread(handle, TEST_TIMEOUT).unwrap();
    }

    fn run_exec_to_exit(spec: ExecSpec) -> Captured {
        let (mut stream, handle, pid) = start_direct_server(spec);
        assert!(pid > 0, "started pid must be positive");
        let captured = collect_until_exit(&mut stream);
        finish_ok(stream, handle);
        captured
    }

    fn exec_failure(spec: ExecSpec) -> Failure {
        let (mut stream, handle) = serve_pair(None);
        hello(&mut stream);
        send_request(&mut stream, &Request::Exec(spec));
        let failure = match expect_response(&mut stream) {
            Response::Failed(failure) => failure,
            other => panic!("expected failed response, got {other:?}"),
        };
        finish_ok(stream, handle);
        failure
    }

    fn os_message(errno: i32) -> String {
        os_error_text(errno)
    }

    fn duplicate_fd(fd: RawFd) -> OwnedFd {
        let duplicate = unsafe {
            // SAFETY: `fd` is a live descriptor and `F_DUPFD_CLOEXEC` returns
            // a fresh descriptor or a negative value.
            libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0)
        };
        assert!(
            duplicate >= 0,
            "duplicate failed: {}",
            io::Error::last_os_error()
        );
        // SAFETY: `F_DUPFD_CLOEXEC` returned a fresh descriptor owned here.
        unsafe { OwnedFd::from_raw_fd(duplicate) }
    }

    fn wait_status_fd(fd: RawFd, timeout: Duration) -> ExitStatus {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                panic!("status socket did not become readable");
            }
            let millis = c_int::try_from(remaining.as_millis()).unwrap_or(c_int::MAX);
            let mut pollfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let result = unsafe {
                // SAFETY: `pollfd` is one initialized poll entry.
                libc::poll(&mut pollfd, 1, millis)
            };
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                panic!("status poll failed: {error}");
            }
            if result == 0 {
                panic!("status socket timed out");
            }
            return read_wait_status(fd);
        }
    }

    struct ExternalChild {
        child: Child,
        reaped: bool,
    }

    impl ExternalChild {
        fn spawn(program: &str, args: &[&str]) -> Self {
            let child = Command::new(program).args(args).spawn().unwrap();
            Self {
                child,
                reaped: false,
            }
        }

        fn pid(&self) -> i32 {
            self.child.id() as i32
        }

        fn try_wait(&mut self) -> Option<std::process::ExitStatus> {
            let status = self.child.try_wait().unwrap();
            if status.is_some() {
                self.reaped = true;
            }
            status
        }

        fn wait_timeout(&mut self, timeout: Duration) -> std::process::ExitStatus {
            let deadline = Instant::now() + timeout;
            loop {
                if let Some(status) = self.try_wait() {
                    return status;
                }
                assert!(
                    Instant::now() < deadline,
                    "external child did not exit before the timeout"
                );
                thread::sleep(Duration::from_millis(5));
            }
        }
    }

    impl Drop for ExternalChild {
        fn drop(&mut self) {
            if !self.reaped && self.child.try_wait().ok().flatten().is_none() {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
    }

    fn nonblocking_listener_owned(listener: UnixListener) -> OwnedFd {
        let raw = listener.into_raw_fd();
        // SAFETY: `into_raw_fd` transfers ownership of the listener fd.
        unsafe { OwnedFd::from_raw_fd(raw) }
    }

    fn test_vsock_port(offset: u32) -> u32 {
        0x4341_0000 | (((std::process::id() & 0x3fff) as u32) << 2) | offset
    }

    // ---- Listener, accept loop, and API ----

    #[test]
    fn accept_loop_keeps_listening_after_transient_error() {
        let _log_guard = LOG_GUARD.lock().unwrap();
        let _ = take_test_logs();
        let dir = TempDir::new("a1");
        let path = dir.path().join("listener.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let listener_fd = nonblocking_listener_owned(listener);
        let workload = Some(Arc::new(open_pidfd(std::process::id() as i32).unwrap()));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            accept_loop_until(
                listener_fd,
                workload,
                |_| true,
                move || stop_flag.load(Ordering::SeqCst),
            );
        });
        thread::sleep(ACCEPT_RETRY_INTERVAL * 3);
        assert!(
            !handle.is_finished(),
            "the accept loop must survive transient EAGAIN errors"
        );
        stop.store(true, Ordering::SeqCst);
        wait_thread(handle, Duration::from_secs(2));
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn accept_loop_stops_when_listener_is_unusable() {
        let _log_guard = LOG_GUARD.lock().unwrap();
        let _ = take_test_logs();
        let (pipe_read, _pipe_write) = allocate_pipe().unwrap();
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            accept_loop_until(pipe_read, None, |_| true, || false);
            let _ = tx.send(());
        });
        rx.recv_timeout(Duration::from_secs(3))
            .expect("the accept loop must return promptly on a non-socket listener");
        wait_thread(handle, Duration::from_secs(2));
    }

    #[test]
    fn accepted_peer_cid_admission_admits_host_and_drops_others() {
        let _log_guard = LOG_GUARD.lock().unwrap();
        let _ = take_test_logs();
        let dir = TempDir::new("a3");
        let path = dir.path().join("listener.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let listener_fd = nonblocking_listener_owned(listener);
        let admitted = Arc::new(AtomicUsize::new(0));
        let admitted_counter = Arc::clone(&admitted);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            accept_loop_until(
                listener_fd,
                None,
                move |_| admitted_counter.fetch_add(1, Ordering::SeqCst) == 0,
                move || stop_flag.load(Ordering::SeqCst),
            );
        });

        let mut host_peer = UnixStream::connect(&path).unwrap();
        host_peer.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
        hello(&mut host_peer);
        drop(host_peer);

        let mut dropped_peer = UnixStream::connect(&path).unwrap();
        dropped_peer.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
        let mut byte = [0_u8; 1];
        let result = dropped_peer.read(&mut byte);
        assert!(
            matches!(result, Ok(0)) || result.is_err(),
            "a non-host peer must be dropped without a response"
        );
        drop(dropped_peer);

        stop.store(true, Ordering::SeqCst);
        let _unblock = UnixStream::connect(&path);
        wait_thread(handle, Duration::from_secs(2));

        let mut family = unsafe {
            // SAFETY: `sockaddr_vm` is a plain C structure where all-zero is
            // valid before the fields fill.
            mem::zeroed::<libc::sockaddr_vm>()
        };
        family.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        family.svm_cid = libc::VMADDR_CID_HOST;
        assert!(is_host_peer(&family), "host CID must be admitted");
        family.svm_cid = libc::VMADDR_CID_HOST + 1;
        assert!(!is_host_peer(&family), "a non-host CID must be rejected");
        family.svm_family = libc::AF_UNIX as libc::sa_family_t;
        assert!(
            !is_host_peer(&family),
            "a non-vsock family must be rejected"
        );
    }

    #[test]
    fn bind_and_start_errors_keep_raw_os_errors() {
        let port = test_vsock_port(1);
        match Server::bind(port) {
            Ok(server) => {
                let second = Server::bind(port).expect_err("the port must be occupied");
                assert_eq!(
                    second.raw_os_error(),
                    Some(libc::EADDRINUSE),
                    "a second bind must fail with EADDRINUSE"
                );
                drop(server);
                let server = Server::bind(port).unwrap();
                let error = server.start(-1).expect_err("an invalid pid must fail");
                assert!(error.raw_os_error().is_some(), "start must keep raw errno");
                let rebound = Server::bind(port).expect("a failed start must release the port");
                drop(rebound);
            }
            Err(error) => {
                assert!(
                    error.raw_os_error().is_some(),
                    "bind must return a raw OS error: {error}"
                );
            }
        }

        let dir = TempDir::new("a4");
        let path = dir.path().join("listener.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let listener_fd = nonblocking_listener_owned(listener);
        let server = Server {
            listener: listener_fd,
        };
        let error = server.start(-1).expect_err("an invalid pid must fail");
        assert!(error.raw_os_error().is_some(), "start must keep raw errno");
        assert!(
            UnixStream::connect(&path).is_err(),
            "a failed start must drop the listener"
        );

        let mut dead = ExternalChild::spawn("/bin/true", &[]);
        let dead_pid = dead.pid();
        let _ = dead.wait_timeout(TEST_TIMEOUT);
        let path2 = dir.path().join("listener2.sock");
        let listener2 = UnixListener::bind(&path2).unwrap();
        let server2 = Server {
            listener: nonblocking_listener_owned(listener2),
        };
        let dead_error = server2.start(dead_pid).expect_err("a dead pid must fail");
        assert_eq!(
            dead_error.raw_os_error(),
            Some(libc::ESRCH),
            "a reaped pid must return ESRCH"
        );
    }

    #[test]
    fn start_names_the_accept_thread_and_keeps_it_detached() {
        let dir = TempDir::new("a5");
        let path = dir.path().join("listener.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = Server {
            listener: nonblocking_listener_owned(listener),
        };
        server.start(std::process::id() as i32).unwrap();
        let found = wait_until(Duration::from_secs(2), || {
            let Ok(entries) = fs::read_dir("/proc/self/task") else {
                return false;
            };
            entries.flatten().any(|entry| {
                fs::read_to_string(entry.path().join("comm"))
                    .is_ok_and(|name| name.trim() == "cakwe-protocol")
            })
        });
        assert!(found, "the accept thread must be named cakwe-protocol");
    }

    #[test]
    fn bind_before_start_queues_early_host_connections() {
        let _log_guard = LOG_GUARD.lock().unwrap();
        let _ = take_test_logs();
        let dir = TempDir::new("a6");
        let path = dir.path().join("listener.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let listener_fd = nonblocking_listener_owned(listener);

        let mut early_client = UnixStream::connect(&path).unwrap();
        early_client.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
        send_request(
            &mut early_client,
            &Request::Hello {
                version: PROTOCOL_VERSION,
            },
        );

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            accept_loop_until(
                listener_fd,
                None,
                |_| true,
                move || stop_flag.load(Ordering::SeqCst),
            );
        });
        match expect_response(&mut early_client) {
            Response::Hello { version } => assert_eq!(version, PROTOCOL_VERSION),
            other => panic!("early connection must complete hello, got {other:?}"),
        }
        drop(early_client);
        stop.store(true, Ordering::SeqCst);
        let _unblock = UnixStream::connect(&path);
        wait_thread(handle, Duration::from_secs(2));
    }

    // ---- Hello and invalid sequences ----

    #[test]
    fn successful_hello_replies_with_protocol_version() {
        let (mut stream, handle) = serve_pair(None);
        hello(&mut stream);
        finish_ok(stream, handle);
    }

    #[test]
    fn wrong_protocol_version_is_rejected() {
        let (mut stream, handle) = serve_pair(None);
        send_request(
            &mut stream,
            &Request::Hello {
                version: PROTOCOL_VERSION + 1,
            },
        );
        match expect_response(&mut stream) {
            Response::Failed(failure) => {
                assert_eq!(failure.errno, libc::EPROTONOSUPPORT);
                assert_eq!(
                    failure.message,
                    format!("protocol version: {}", os_message(libc::EPROTONOSUPPORT))
                );
            }
            other => panic!("expected failed response, got {other:?}"),
        }
        let mut byte = [0_u8; 1];
        let result = stream.read(&mut byte);
        assert!(
            matches!(result, Ok(0)) || result.is_err(),
            "the wrong-version connection must close"
        );
        finish_ok(stream, handle);
    }

    #[test]
    fn a_non_hello_first_request_is_an_error() {
        let (mut stream, handle) = serve_pair(None);
        send_request(&mut stream, &Request::StdinEof);
        drop(stream);
        let error =
            wait_thread(handle, TEST_TIMEOUT).expect_err("a non-hello first request must fail");
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "expected hello");
    }

    #[test]
    fn hanging_up_after_hello_is_not_an_error() {
        let (mut stream, handle) = serve_pair(None);
        hello(&mut stream);
        drop(stream);
        wait_thread(handle, TEST_TIMEOUT).unwrap();
    }

    #[test]
    fn truncated_or_malformed_first_frames_propagate_protocol_errors() {
        let cases: Vec<(Vec<u8>, ErrorKind)> = vec![
            (Vec::new(), ErrorKind::UnexpectedEof),
            (vec![0], ErrorKind::UnexpectedEof),
            (
                u32::try_from(crate::protocol::MAX_MESSAGE_LEN + 1)
                    .unwrap()
                    .to_be_bytes()
                    .to_vec(),
                ErrorKind::InvalidData,
            ),
            (0_u32.to_be_bytes().to_vec(), ErrorKind::InvalidData),
            (
                {
                    let mut bytes = 1_u32.to_be_bytes().to_vec();
                    bytes.push(0xff);
                    bytes
                },
                ErrorKind::InvalidData,
            ),
        ];
        for (bytes, expected_kind) in cases {
            let (mut stream, handle) = serve_pair(None);
            stream.write_all(&bytes).unwrap();
            drop(stream);
            let error = wait_thread(handle, TEST_TIMEOUT).expect_err("a bad first frame must fail");
            assert_eq!(error.kind(), expected_kind, "bytes {bytes:?}");
        }
    }

    #[test]
    fn invalid_second_requests_are_rejected_without_a_response() {
        let invalid_requests = [
            Request::Hello {
                version: PROTOCOL_VERSION,
            },
            Request::Stdin(b"data".to_vec()),
            Request::StdinEof,
            Request::Resize(WindowSize { rows: 24, cols: 80 }),
            Request::Signal { signal: 15 },
        ];
        for request in invalid_requests {
            let (mut stream, handle) = serve_pair(None);
            hello(&mut stream);
            send_request(&mut stream, &request);
            drop(stream);
            let error =
                wait_thread(handle, TEST_TIMEOUT).expect_err("an invalid second request must fail");
            assert_eq!(error.kind(), ErrorKind::InvalidData);
            assert_eq!(error.to_string(), "expected an exec or signal request");
        }
    }

    #[test]
    fn clean_eof_and_truncated_second_frames_after_hello_are_clean_hangs() {
        for truncated in [false, true] {
            let (mut stream, handle) = serve_pair(None);
            hello(&mut stream);
            if truncated {
                stream.write_all(&[0, 0]).unwrap();
            }
            drop(stream);
            wait_thread(handle, TEST_TIMEOUT).unwrap();
        }
    }

    // ---- Exec core behavior ----

    #[test]
    fn exec_relays_output_env_cwd_and_exit_code() {
        let mut spec = shell_spec("pwd; echo $FOO; echo err >&2; exit 7");
        spec.env = vec!["FOO=bar".to_owned()];
        spec.cwd = Some(b"/tmp".to_vec());
        let captured = run_exec_to_exit(spec);
        assert_eq!(captured.exit, Some(ExitStatus::Exited(7)));
        assert_eq!(captured.stdout, b"/tmp\nbar\n");
        assert_eq!(captured.stderr, b"err\n");
    }

    #[test]
    fn exec_uses_non_utf8_program_and_working_directory() {
        let dir = TempDir::new("e2");
        let work_name = OsString::from_vec(b"work-\xff".to_vec());
        let work_path = dir.path().join(work_name);
        fs::create_dir(&work_path).unwrap();
        let shell_name = OsString::from_vec(b"sh-\xfe".to_vec());
        let shell_path = dir.path().join(shell_name);
        std::os::unix::fs::symlink("/bin/sh", &shell_path).unwrap();
        let expected = fs::canonicalize(&work_path).unwrap();
        let mut spec = program_spec(
            shell_path.to_str().unwrap_or("/bin/sh"),
            &["sh", "-c", "pwd -P"],
        );
        spec.program = shell_path.as_os_str().as_bytes().to_vec();
        spec.cwd = Some(work_path.as_os_str().as_bytes().to_vec());
        let captured = run_exec_to_exit(spec);
        assert_eq!(captured.exit, Some(ExitStatus::Exited(0)));
        assert!(captured.stderr.is_empty());
        let without_newline = captured
            .stdout
            .strip_suffix(b"\n")
            .expect("pwd output ends with newline");
        assert_eq!(without_newline, expected.as_os_str().as_bytes());
    }

    #[test]
    fn exec_relays_all_output_to_nonblocking_pipe() {
        let (mut stream, handle, pid) = start_direct_server(shell_spec("printf '%131072s' x"));
        assert!(pid > 0);
        let size: c_int = 4096;
        let result = unsafe {
            // SAFETY: the socket option buffer points to a valid `c_int`.
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                ptr::addr_of!(size).cast::<c_void>(),
                size_of::<c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(result, 0, "shrinking the receive buffer must succeed");
        thread::sleep(Duration::from_millis(100));
        let captured = collect_until_exit(&mut stream);
        assert_eq!(captured.exit, Some(ExitStatus::Exited(0)));
        assert_eq!(captured.stdout.len(), 131_072);
        assert_eq!(captured.stdout.last(), Some(&b'x'));
        assert!(captured.stderr.is_empty());
        finish_ok(stream, handle);
    }

    #[test]
    fn exec_forwards_stdin_until_eof() {
        let (mut stream, handle, _) = start_direct_server(program_spec("/bin/cat", &["cat"]));
        send_request(&mut stream, &Request::Stdin(b"ping".to_vec()));
        send_request(&mut stream, &Request::StdinEof);
        let captured = collect_until_exit(&mut stream);
        assert_eq!(captured.exit, Some(ExitStatus::Exited(0)));
        assert_eq!(captured.stdout, b"ping");
        assert!(captured.stderr.is_empty());
        assert!(captured.credits > 0 && captured.credits <= 4);
        finish_ok(stream, handle);
    }

    #[test]
    fn exec_without_stdin_receives_eof() {
        let (mut stream, handle, _) = start_direct_server(program_spec("/bin/cat", &["cat"]));
        send_request(&mut stream, &Request::StdinEof);
        let mut signal_stream = stream.try_clone().unwrap();
        signal_stream.set_write_timeout(Some(TEST_TIMEOUT)).unwrap();
        let signal_thread = thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            let _ = protocol::write(
                &mut signal_stream,
                &Request::Signal {
                    signal: libc::SIGTERM,
                },
            );
        });
        let captured = collect_until_exit(&mut stream);
        assert_eq!(captured.exit, Some(ExitStatus::Exited(0)));
        assert!(captured.stdout.is_empty());
        assert!(captured.stderr.is_empty());
        signal_thread.join().unwrap();
        finish_ok(stream, handle);
    }

    #[test]
    fn exec_rejects_setresuid_and_setresgid_sentinels() {
        for spec in [
            {
                let mut spec = program_spec("/bin/sh", &["sh", "-c", "id -u"]);
                spec.uid = Some(u32::MAX);
                spec
            },
            {
                let mut spec = program_spec("/bin/sh", &["sh", "-c", "id -u"]);
                spec.gid = Some(u32::MAX);
                spec
            },
        ] {
            let failure = exec_failure(spec);
            assert_eq!(failure.errno, libc::EINVAL);
            assert_eq!(failure.message, "uid or gid: Invalid argument");
        }
    }

    #[test]
    fn exec_reports_a_missing_executable() {
        let failure = exec_failure(program_spec("/nonexistent/binary", &["missing"]));
        assert_eq!(failure.errno, libc::ENOENT);
        assert_eq!(
            failure.message,
            format!("execve: {}", os_message(libc::ENOENT))
        );
    }

    #[test]
    fn invalid_exec_inputs_report_exact_failures() {
        let nul_program = ExecSpec {
            program: b"/bin/sh\0".to_vec(),
            ..ExecSpec::default()
        };
        let failure = exec_failure(nul_program);
        assert_eq!(failure.errno, libc::EINVAL);
        assert_eq!(failure.message, "program path: Invalid argument");

        let nul_argument = ExecSpec {
            program: b"/bin/sh".to_vec(),
            args: vec!["sh\0".to_owned()],
            ..ExecSpec::default()
        };
        let failure = exec_failure(nul_argument);
        assert_eq!(failure.errno, libc::EINVAL);
        assert_eq!(failure.message, "argument: Invalid argument");

        let nul_env = ExecSpec {
            program: b"/bin/sh".to_vec(),
            args: vec!["sh".to_owned()],
            env: vec!["A=B\0".to_owned()],
            ..ExecSpec::default()
        };
        let failure = exec_failure(nul_env);
        assert_eq!(failure.errno, libc::EINVAL);
        assert_eq!(failure.message, "environment variable: Invalid argument");

        let nul_cwd = ExecSpec {
            program: b"/bin/sh".to_vec(),
            cwd: Some(b"/tmp\0".to_vec()),
            ..ExecSpec::default()
        };
        let failure = exec_failure(nul_cwd);
        assert_eq!(failure.errno, libc::EINVAL);
        assert_eq!(failure.message, "working directory: Invalid argument");

        let mut missing_cwd = shell_spec("true");
        missing_cwd.cwd = Some(b"/nonexistent-cakwe-cwd".to_vec());
        let failure = exec_failure(missing_cwd);
        assert_eq!(failure.errno, libc::ENOENT);
        assert_eq!(
            failure.message,
            format!("chdir: {}", os_message(libc::ENOENT))
        );

        let dir = TempDir::new("e8");
        let file_path = dir.path().join("not-a-dir");
        fs::write(&file_path, b"content").unwrap();
        let mut not_dir_cwd = shell_spec("true");
        not_dir_cwd.cwd = Some(file_path.as_os_str().as_bytes().to_vec());
        let failure = exec_failure(not_dir_cwd);
        assert_eq!(failure.errno, libc::ENOTDIR);
        assert_eq!(
            failure.message,
            format!("chdir: {}", os_message(libc::ENOTDIR))
        );

        let directory_program = ExecSpec {
            program: dir.path().as_os_str().as_bytes().to_vec(),
            ..ExecSpec::default()
        };
        let failure = exec_failure(directory_program);
        assert_eq!(failure.errno, libc::EACCES);
        assert_eq!(
            failure.message,
            format!("execve: {}", os_message(libc::EACCES))
        );

        let non_exec = dir.path().join("plain");
        fs::write(&non_exec, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();
        let failure = exec_failure(ExecSpec {
            program: non_exec.as_os_str().as_bytes().to_vec(),
            ..ExecSpec::default()
        });
        assert_eq!(failure.errno, libc::EACCES);
        assert_eq!(
            failure.message,
            format!("execve: {}", os_message(libc::EACCES))
        );

        let malformed = dir.path().join("malformed");
        fs::write(&malformed, b"not an executable format\n").unwrap();
        fs::set_permissions(&malformed, fs::Permissions::from_mode(0o755)).unwrap();
        let failure = exec_failure(ExecSpec {
            program: malformed.as_os_str().as_bytes().to_vec(),
            ..ExecSpec::default()
        });
        assert_eq!(failure.errno, libc::ENOEXEC);
        assert_eq!(
            failure.message,
            format!("execve: {}", os_message(libc::ENOEXEC))
        );

        let child_under_file = file_path.join("child");
        let failure = exec_failure(ExecSpec {
            program: child_under_file.as_os_str().as_bytes().to_vec(),
            ..ExecSpec::default()
        });
        assert_eq!(failure.errno, libc::ENOTDIR);
        assert_eq!(
            failure.message,
            format!("execve: {}", os_message(libc::ENOTDIR))
        );
    }

    #[test]
    fn exec_argv_env_and_cwd_semantics_match_the_spec() {
        let dir = TempDir::new("e9");
        let link = dir.path().join("shell-link");
        std::os::unix::fs::symlink("/bin/sh", &link).unwrap();
        let shell_program = link.as_os_str().as_bytes().to_vec();
        let (mut stream, handle, _) = start_direct_server(ExecSpec {
            program: shell_program,
            ..ExecSpec::default()
        });
        send_request(&mut stream, &Request::Stdin(b"echo \"$0\"\n".to_vec()));
        send_request(&mut stream, &Request::StdinEof);
        let captured = collect_until_exit(&mut stream);
        assert_eq!(captured.exit, Some(ExitStatus::Exited(0)));
        let mut expected = link.as_os_str().as_bytes().to_vec();
        expected.push(b'\n');
        assert_eq!(captured.stdout, expected);
        finish_ok(stream, handle);

        let captured = run_exec_to_exit(program_spec(
            "/bin/sh",
            &["custom-name", "-c", "echo \"$0\""],
        ));
        assert_eq!(captured.exit, Some(ExitStatus::Exited(0)));
        assert_eq!(captured.stdout, b"custom-name\n");

        let env_program = existing_program(&["/usr/bin/env", "/bin/env"]);
        let env_spec = ExecSpec {
            program: env_program.as_bytes().to_vec(),
            args: vec!["env".to_owned()],
            env: vec!["ONLY=one".to_owned(), "SECOND=two".to_owned()],
            cwd: Some(dir.path().as_os_str().as_bytes().to_vec()),
            ..ExecSpec::default()
        };
        let captured = run_exec_to_exit(env_spec);
        assert_eq!(captured.exit, Some(ExitStatus::Exited(0)));
        assert_eq!(captured.stdout, b"ONLY=one\nSECOND=two\n");
        assert!(captured.stderr.is_empty());

        let empty_env_spec = ExecSpec {
            program: env_program.as_bytes().to_vec(),
            args: vec!["env".to_owned()],
            ..ExecSpec::default()
        };
        let captured = run_exec_to_exit(empty_env_spec);
        assert_eq!(captured.exit, Some(ExitStatus::Exited(0)));
        assert!(captured.stdout.is_empty());

        let mut cwd_spec = shell_spec("pwd -P");
        cwd_spec.cwd = Some(dir.path().as_os_str().as_bytes().to_vec());
        let captured = run_exec_to_exit(cwd_spec);
        assert_eq!(captured.exit, Some(ExitStatus::Exited(0)));
        let mut expected = fs::canonicalize(dir.path())
            .unwrap()
            .as_os_str()
            .as_bytes()
            .to_vec();
        expected.push(b'\n');
        assert_eq!(captured.stdout, expected);
    }

    #[test]
    fn exec_reports_exit_codes_and_signals() {
        for code in [0, 7, 255] {
            let captured = run_exec_to_exit(shell_spec(&format!("exit {code}")));
            assert_eq!(captured.exit, Some(ExitStatus::Exited(code)));
        }
        for signal in [libc::SIGTERM, libc::SIGKILL, libc::SIGHUP] {
            let script = format!("kill -{signal} $$");
            let captured = run_exec_to_exit(shell_spec(&script));
            assert_eq!(captured.exit, Some(ExitStatus::Signaled(signal)));
        }

        assert_eq!(decode_wait_status(0), ExitStatus::Exited(0));
        assert_eq!(decode_wait_status(7 << 8), ExitStatus::Exited(7));
        assert_eq!(decode_wait_status(255 << 8), ExitStatus::Exited(255));
        assert_eq!(
            decode_wait_status(libc::SIGTERM),
            ExitStatus::Signaled(libc::SIGTERM)
        );
        assert_eq!(
            decode_wait_status((libc::SIGSTOP << 8) | 0x7f),
            ExitStatus::Exited(125)
        );
        assert_eq!(decode_wait_status(0xffff), ExitStatus::Exited(125));

        for prefix in [&[][..], &[0, 0][..]] {
            let (server, helper) = allocate_socketpair().unwrap();
            let mut helper = UnixStream::from(helper);
            helper.write_all(prefix).unwrap();
            drop(helper);
            assert_eq!(
                read_wait_status(server.as_raw_fd()),
                ExitStatus::Exited(125)
            );
        }
        let (server, helper) = allocate_socketpair().unwrap();
        let mut helper = UnixStream::from(helper);
        helper.write_all(&(7_i32 << 8).to_ne_bytes()).unwrap();
        drop(helper);
        assert_eq!(read_wait_status(server.as_raw_fd()), ExitStatus::Exited(7));
    }

    #[test]
    fn concurrent_connections_run_independently() {
        let mut sessions = Vec::new();
        for index in 1..=3 {
            let script = format!("printf 'stream-{index}\\n'; sleep 0.3; exit {index}");
            sessions.push(start_direct_server(shell_spec(&script)));
        }
        let pids: BTreeSet<i32> = sessions.iter().map(|(_, _, pid)| *pid).collect();
        assert_eq!(pids.len(), 3, "each connection must have its own process");
        for (index, (mut stream, handle, _)) in sessions.into_iter().enumerate() {
            let expected_code = (index + 1) as i32;
            let captured = collect_until_exit(&mut stream);
            assert_eq!(captured.exit, Some(ExitStatus::Exited(expected_code)));
            assert_eq!(
                captured.stdout,
                format!("stream-{}\n", index + 1).as_bytes()
            );
            assert!(captured.stderr.is_empty());
            finish_ok(stream, handle);
        }
    }

    // ---- Stdin, credit, EOF, and blocking behavior ----

    fn exec_streaming_input(spec: ExecSpec, input: Vec<u8>, chunk_size: usize) -> Captured {
        let (mut stream, handle, _) = start_direct_server(spec);
        let mut writer = stream.try_clone().unwrap();
        writer.set_write_timeout(Some(TEST_TIMEOUT)).unwrap();
        let (credit_tx, credit_rx) = mpsc::channel::<usize>();
        let input_len = input.len();
        let writer_handle = thread::spawn(move || {
            let mut available = STDIN_WINDOW;
            let mut offset = 0_usize;
            while offset < input_len {
                while available == 0 {
                    match credit_rx.recv() {
                        Ok(amount) => available += amount,
                        Err(_) => return,
                    }
                }
                let take = chunk_size.min(available).min(input_len - offset);
                let request = Request::Stdin(input[offset..offset + take].to_vec());
                if protocol::write(&mut writer, &request).is_err() {
                    return;
                }
                offset += take;
                available -= take;
            }
            let _ = protocol::write(&mut writer, &Request::StdinEof);
        });
        let mut captured = Captured::default();
        loop {
            match recv_response(&mut stream).unwrap() {
                Response::Stdout(bytes) => {
                    assert!(!bytes.is_empty());
                    captured.stdout.extend_from_slice(&bytes);
                }
                Response::Stderr(bytes) => {
                    assert!(!bytes.is_empty());
                    captured.stderr.extend_from_slice(&bytes);
                }
                Response::StdinCredit(amount) => {
                    captured.credits += u64::from(amount);
                    let _ = credit_tx.send(amount as usize);
                }
                Response::Exited(status) => {
                    captured.exit = Some(status);
                    break;
                }
                other => panic!("unexpected session response: {other:?}"),
            }
        }
        drop(credit_tx);
        writer_handle.join().unwrap();
        finish_ok(stream, handle);
        captured
    }

    #[test]
    fn exec_rejects_stdin_beyond_credit_window() {
        let sleep = existing_program(&["/bin/sleep", "/usr/bin/sleep"]);
        let (mut stream, handle, _) = start_direct_server(program_spec(&sleep, &["sleep", "30"]));
        send_request(&mut stream, &Request::Stdin(vec![b'x'; STDIN_WINDOW + 1]));
        let captured = collect_until_exit(&mut stream);
        assert_eq!(
            captured.exit,
            Some(ExitStatus::Signaled(libc::SIGHUP)),
            "overflowing the stdin window must hang up the workload"
        );
        finish_ok(stream, handle);
    }

    #[test]
    fn exec_forwards_stdin_larger_than_window() {
        let wc = existing_program(&["/usr/bin/wc", "/bin/wc"]);
        let spec = program_spec(&wc, &["wc", "-c"]);
        let input = vec![b'x'; 1024 * 1024];
        let captured = exec_streaming_input(spec, input, IO_CHUNK_LEN);
        assert_eq!(captured.exit, Some(ExitStatus::Exited(0)));
        assert_eq!(captured.stdout, b"1048576\n");
        assert!(captured.stderr.is_empty());
        assert_eq!(captured.credits, 1024 * 1024);
    }

    #[test]
    fn exec_flushes_queued_stdin_before_eof() {
        let (mut stream, handle, _) = start_direct_server(shell_spec("sleep 0.2; cat"));
        let input = vec![b'q'; 128 * 1024];
        send_request(&mut stream, &Request::Stdin(input.clone()));
        send_request(&mut stream, &Request::StdinEof);
        let captured = collect_until_exit(&mut stream);
        assert_eq!(captured.exit, Some(ExitStatus::Exited(0)));
        assert_eq!(captured.stdout, input);
        assert!(captured.credits > 0);
        assert!(captured.credits <= input.len() as u64);
        finish_ok(stream, handle);
    }

    #[test]
    fn stdin_eof_duplicates_after_eof_and_full_window_are_handled() {
        let (mut stream, handle, _) = start_direct_server(shell_spec("sleep 0.3; cat"));
        let input = vec![b'z'; STDIN_WINDOW];
        send_request(&mut stream, &Request::Stdin(Vec::new()));
        send_request(&mut stream, &Request::Stdin(input.clone()));
        send_request(&mut stream, &Request::StdinEof);
        send_request(&mut stream, &Request::StdinEof);
        send_request(&mut stream, &Request::Stdin(b"ignored".to_vec()));
        send_request(&mut stream, &Request::Signal { signal: 0 });
        send_request(
            &mut stream,
            &Request::Resize(WindowSize { rows: 24, cols: 80 }),
        );
        let captured = collect_until_exit(&mut stream);
        assert_eq!(captured.exit, Some(ExitStatus::Exited(0)));
        assert_eq!(captured.stdout, input);
        assert!(captured.stderr.is_empty());
        assert_eq!(captured.credits, input.len() as u64);
        finish_ok(stream, handle);
    }

    #[test]
    fn exec_forwards_signal_while_stdin_is_blocked() {
        let sleep = existing_program(&["/bin/sleep", "/usr/bin/sleep"]);
        let spec = shell_spec(&format!("exec {sleep} 3"));
        let (mut stream, handle, _) = start_direct_server(spec);
        let mut writer_stream = stream.try_clone().unwrap();
        writer_stream.set_write_timeout(Some(TEST_TIMEOUT)).unwrap();
        let mut signal_stream = stream.try_clone().unwrap();
        signal_stream.set_write_timeout(Some(TEST_TIMEOUT)).unwrap();
        let filled = Arc::new(AtomicBool::new(false));
        let filled_writer = Arc::clone(&filled);
        let (filled_tx, filled_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let writer_handle = thread::spawn(move || {
            for _ in 0..(STDIN_WINDOW / IO_CHUNK_LEN) {
                let request = Request::Stdin(vec![b'w'; IO_CHUNK_LEN]);
                protocol::write(&mut writer_stream, &request).unwrap();
            }
            filled_writer.store(true, Ordering::SeqCst);
            let _ = filled_tx.send(());
            let _ = release_rx.recv();
        });
        let signal_handle = thread::spawn(move || {
            filled_rx.recv().unwrap();
            thread::sleep(Duration::from_millis(100));
            protocol::write(
                &mut signal_stream,
                &Request::Signal {
                    signal: libc::SIGTERM,
                },
            )
            .unwrap();
        });
        assert!(
            wait_until(Duration::from_secs(2), || filled.load(Ordering::SeqCst)),
            "the stdin writer must fill the window"
        );
        let captured = collect_until_exit(&mut stream);
        assert_eq!(
            captured.exit,
            Some(ExitStatus::Signaled(libc::SIGTERM)),
            "SIGTERM must reach the process while stdin is blocked"
        );
        drop(release_tx);
        writer_handle.join().unwrap();
        signal_handle.join().unwrap();
        finish_ok(stream, handle);
    }

    #[test]
    fn exec_forwards_signals_from_the_signal_fd() {
        let sleep = existing_program(&["/bin/sleep", "/usr/bin/sleep"]);
        let (mut stream, handle, _) = start_direct_server(program_spec(&sleep, &["sleep", "30"]));
        send_request(
            &mut stream,
            &Request::Signal {
                signal: libc::SIGTERM,
            },
        );
        let captured = collect_until_exit(&mut stream);
        assert_eq!(captured.exit, Some(ExitStatus::Signaled(libc::SIGTERM)));
        finish_ok(stream, handle);
    }

    #[test]
    fn failed_stdin_credit_hangs_up_process() {
        let sleep = existing_program(&["/bin/sleep", "/usr/bin/sleep"]);
        let spawned = spawn_process(program_spec(&sleep, &["sleep", "30"])).unwrap();
        let SpawnedProcess {
            pidfd,
            status_socket,
            input,
            stdout,
            stderr,
            ..
        } = spawned;
        drop(stdout);
        drop(stderr);
        let (host_fd, server_fd) = allocate_socketpair().unwrap();
        let mut host = UnixStream::from(host_fd);
        host.set_write_timeout(Some(TEST_TIMEOUT)).unwrap();
        send_request(&mut host, &Request::Stdin(b"x".to_vec()));
        drop(host);
        let connection = Arc::new(Connection::new(server_fd));
        let relay_pidfd = Arc::clone(&pidfd);
        let relay_handle = thread::spawn(move || {
            run_stdin_relay(connection, relay_pidfd, input);
        });
        wait_thread(relay_handle, TEST_TIMEOUT);
        let status = wait_status_fd(status_socket.as_raw_fd(), TEST_TIMEOUT);
        assert_eq!(status, ExitStatus::Signaled(libc::SIGHUP));
    }

    #[test]
    fn failed_started_response_hangs_up_process() {
        let sleep = existing_program(&["/bin/sleep", "/usr/bin/sleep"]);
        let spawned = spawn_process(program_spec(&sleep, &["sleep", "30"])).unwrap();
        let status_inspect = duplicate_fd(spawned.status_socket.as_raw_fd());
        let (host_fd, server_fd) = allocate_socketpair().unwrap();
        drop(host_fd);
        let connection = Arc::new(Connection::new(server_fd));
        let error = run_exec_session(connection, spawned)
            .expect_err("writing started to a closed peer must fail");
        assert_eq!(
            error.raw_os_error(),
            Some(libc::EPIPE),
            "a closed host must yield EPIPE"
        );
        let status = wait_status_fd(status_inspect.as_raw_fd(), TEST_TIMEOUT);
        assert_eq!(status, ExitStatus::Signaled(libc::SIGHUP));
    }

    #[test]
    fn host_disconnect_during_session_hangs_up_process() {
        let sleep = existing_program(&["/bin/sleep", "/usr/bin/sleep"]);
        let spec = program_spec(&sleep, &["sleep", "30"]);

        let spawned = spawn_process(spec.clone()).unwrap();
        let SpawnedProcess {
            pidfd,
            status_socket,
            input,
            stdout,
            stderr,
            ..
        } = spawned;
        drop(stdout);
        drop(stderr);
        let (host_fd, server_fd) = allocate_socketpair().unwrap();
        let host = UnixStream::from(host_fd);
        let connection = Arc::new(Connection::new(server_fd));
        let relay_pidfd = Arc::clone(&pidfd);
        let relay_handle = thread::spawn(move || {
            run_stdin_relay(connection, relay_pidfd, input);
        });
        drop(host);
        wait_thread(relay_handle, TEST_TIMEOUT);
        let status = wait_status_fd(status_socket.as_raw_fd(), TEST_TIMEOUT);
        assert_eq!(status, ExitStatus::Signaled(libc::SIGHUP));

        let spawned = spawn_process(spec).unwrap();
        let (host_fd, server_fd) = allocate_socketpair().unwrap();
        let mut host = UnixStream::from(host_fd);
        host.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
        let connection = Arc::new(Connection::new(server_fd));
        let session_handle = thread::spawn(move || run_exec_session(connection, spawned));
        match expect_response(&mut host) {
            Response::Started { pid } => assert!(pid > 0),
            other => panic!("expected started, got {other:?}"),
        }
        drop(host);
        let result = wait_thread(session_handle, TEST_TIMEOUT);
        assert!(
            result.is_err(),
            "a disconnected host must end the connection in an error"
        );
    }

    #[test]
    fn malformed_session_frames_hang_up_the_workload() {
        let sleep = existing_program(&["/bin/sleep", "/usr/bin/sleep"]);
        let spec = program_spec(&sleep, &["sleep", "30"]);
        let mut stream_session = start_direct_server(spec.clone());
        let oversized = u32::try_from(crate::protocol::MAX_MESSAGE_LEN + 1)
            .unwrap()
            .to_be_bytes();
        stream_session.0.write_all(&oversized).unwrap();
        let captured = collect_until_exit(&mut stream_session.0);
        assert_eq!(captured.exit, Some(ExitStatus::Signaled(libc::SIGHUP)));
        finish_ok(stream_session.0, stream_session.1);

        let (mut stream, handle, _) = start_direct_server(spec);
        let partial = [0_u8, 0, 0, 10, 0x08, 0x01];
        stream.write_all(&partial).unwrap();
        let result = unsafe {
            // SAFETY: `stream` is a live socket descriptor.
            libc::shutdown(stream.as_raw_fd(), libc::SHUT_WR)
        };
        assert_eq!(result, 0, "host half-close must succeed");
        let captured = collect_until_exit(&mut stream);
        assert_eq!(captured.exit, Some(ExitStatus::Signaled(libc::SIGHUP)));
        finish_ok(stream, handle);
    }

    #[test]
    fn input_write_error_and_poll_hup_do_not_signal_hangup() {
        let sleep = existing_program(&["/bin/sleep", "/usr/bin/sleep"]);
        for use_full_device in [false, true] {
            let mut child = ExternalChild::spawn(&sleep, &["30"]);
            let pidfd = Arc::new(open_pidfd(child.pid()).unwrap());
            let input = if use_full_device {
                let file = fs::OpenOptions::new()
                    .write(true)
                    .open("/dev/full")
                    .unwrap();
                InputChannel::Pipe(file.into())
            } else {
                let (pipe_read, pipe_write) = allocate_pipe().unwrap();
                drop(pipe_read);
                InputChannel::Pipe(pipe_write)
            };
            let (mut host, server_fd) = client_pair();
            let connection = Arc::new(Connection::new(server_fd));
            let relay_handle = thread::spawn(move || {
                run_stdin_relay(connection, pidfd, input);
            });
            send_request(&mut host, &Request::Stdin(b"x".to_vec()));
            thread::sleep(Duration::from_millis(100));
            assert!(
                child.try_wait().is_none(),
                "an input sink failure must not send SIGHUP"
            );
            send_request(
                &mut host,
                &Request::Signal {
                    signal: libc::SIGTERM,
                },
            );
            let status = child.wait_timeout(TEST_TIMEOUT);
            assert_eq!(status.signal(), Some(libc::SIGTERM));
            drop(host);
            wait_thread(relay_handle, TEST_TIMEOUT);
        }
    }

    #[test]
    fn receive_status_handshake_errors_are_invalid_data() {
        let (server, helper) = allocate_socketpair().unwrap();
        let mut helper_stream = UnixStream::from(helper);
        helper_stream.write_all(&[1, 2]).unwrap();
        drop(helper_stream);
        let error = receive_status_message(server.as_raw_fd()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert_eq!(
            error.to_string(),
            "helper exited before starting the process"
        );
        let failure = failure_from_io("receive pidfd", &error);
        assert_eq!(failure.errno, libc::EIO);
        assert_eq!(failure.message, "receive pidfd: Input/output error");

        let (server, helper) = allocate_socketpair().unwrap();
        let mut helper_stream = UnixStream::from(helper);
        helper_stream.write_all(&42_i32.to_ne_bytes()).unwrap();
        drop(helper_stream);
        let error = receive_status_message(server.as_raw_fd()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "helper sent no pidfd");
        let failure = failure_from_io("receive pidfd", &error);
        assert_eq!(failure.errno, libc::EIO);
        assert_eq!(failure.message, "receive pidfd: Input/output error");
    }

    #[test]
    fn poisoned_writer_lock_and_post_exit_writes_become_io_errors() {
        let (server, peer) = allocate_socketpair().unwrap();
        let connection = Arc::new(Connection::new(server));
        let poison_connection = Arc::clone(&connection);
        let poison_thread = thread::spawn(move || {
            let _guard = poison_connection.writer.lock().unwrap();
            panic!("poison the writer lock");
        });
        let _ = poison_thread.join();
        let error = connection.write_response(&Response::Ok).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Other);
        assert_eq!(error.to_string(), "the control writer lock is poisoned");
        let error = connection.write_exited(ExitStatus::Exited(0)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Other);
        assert_eq!(error.to_string(), "the control writer lock is poisoned");
        drop(peer);

        let (server, peer) = allocate_socketpair().unwrap();
        let connection = Connection::new(server);
        connection.write_exited(ExitStatus::Exited(0)).unwrap();
        let error = connection.write_response(&Response::Ok).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::BrokenPipe);
        drop(peer);
    }

    // ---- TTY behavior ----

    #[derive(Debug, PartialEq, Eq)]
    struct TermiosSnapshot {
        iflag: libc::tcflag_t,
        oflag: libc::tcflag_t,
        cflag: libc::tcflag_t,
        lflag: libc::tcflag_t,
        cc: [libc::cc_t; libc::NCCS],
    }

    fn termios_snapshot(fd: RawFd) -> TermiosSnapshot {
        let mut termios = unsafe {
            // SAFETY: `termios` is plain data and all-zero is valid before
            // `tcgetattr` fills it.
            mem::zeroed::<libc::termios>()
        };
        let result = unsafe {
            // SAFETY: `termios` is a valid writable pointer and `fd` is open.
            libc::tcgetattr(fd, &mut termios)
        };
        assert_eq!(
            result,
            0,
            "tcgetattr failed: {}",
            io::Error::last_os_error()
        );
        TermiosSnapshot {
            iflag: termios.c_iflag,
            oflag: termios.c_oflag,
            cflag: termios.c_cflag,
            lflag: termios.c_lflag,
            cc: termios.c_cc,
        }
    }

    #[test]
    fn exec_on_a_tty_gets_the_requested_size() {
        let (local_master, local_slave) = allocate_pty(WindowSize { rows: 1, cols: 1 }).unwrap();
        let before = termios_snapshot(local_slave.as_raw_fd());
        let spec = with_tty(shell_spec("tty >/dev/null && stty size"), 24, 80);
        let captured = run_exec_to_exit(spec);
        assert_eq!(captured.exit, Some(ExitStatus::Exited(0)));
        assert!(captured.stderr.is_empty());
        assert_eq!(String::from_utf8_lossy(&captured.stdout).trim(), "24 80");
        let after = termios_snapshot(local_slave.as_raw_fd());
        assert_eq!(before, after, "the local PTY termios must not change");
        drop(local_master);
        drop(local_slave);
    }

    #[test]
    fn tty_stdin_eof_hangs_up_child() {
        let spec = with_tty(program_spec("/bin/cat", &["cat"]), 24, 80);
        let (mut stream, handle, _) = start_direct_server(spec);
        send_request(&mut stream, &Request::StdinEof);
        let captured = collect_until_exit(&mut stream);
        assert_eq!(captured.exit, Some(ExitStatus::Signaled(libc::SIGHUP)));
        finish_ok(stream, handle);
    }

    #[test]
    fn tty_stdin_eof_hangs_up_with_pending_input() {
        let sleep = existing_program(&["/bin/sleep", "/usr/bin/sleep"]);
        let mut child = ExternalChild::spawn(&sleep, &["30"]);
        let pidfd = Arc::new(open_pidfd(child.pid()).unwrap());
        let (master, _slave) = allocate_pty(WindowSize { rows: 24, cols: 80 }).unwrap();
        set_nonblocking(master.as_raw_fd()).unwrap();
        let input = InputChannel::Terminal(Arc::new(master));
        let (mut host, server_fd) = client_pair();
        let connection = Arc::new(Connection::new(server_fd));
        let relay_handle = thread::spawn(move || {
            run_stdin_relay(connection, pidfd, input);
        });
        send_request(&mut host, &Request::Stdin(vec![b't'; STDIN_WINDOW / 2]));
        send_request(&mut host, &Request::StdinEof);
        let status = child.wait_timeout(Duration::from_secs(3));
        assert_eq!(status.signal(), Some(libc::SIGHUP));
        drop(host);
        wait_thread(relay_handle, TEST_TIMEOUT);
    }

    #[test]
    fn tty_write_error_stops_polling_input() {
        let sleep = existing_program(&["/bin/sleep", "/usr/bin/sleep"]);
        let mut child = ExternalChild::spawn(&sleep, &["30"]);
        let pidfd = Arc::new(open_pidfd(child.pid()).unwrap());
        let (master, slave) = allocate_pty(WindowSize { rows: 24, cols: 80 }).unwrap();
        set_nonblocking(master.as_raw_fd()).unwrap();
        let master = Arc::new(master);
        let weak = Arc::downgrade(&master);
        let input = InputChannel::Terminal(master);
        drop(slave);
        let (mut host, server_fd) = client_pair();
        let connection = Arc::new(Connection::new(server_fd));
        let relay_handle = thread::spawn(move || {
            run_stdin_relay(connection, pidfd, input);
        });
        send_request(&mut host, &Request::Stdin(b"x".to_vec()));
        assert!(
            wait_until(Duration::from_secs(3), || weak.upgrade().is_none()),
            "the input channel must drop its terminal reference on write error"
        );
        assert!(
            child.try_wait().is_none(),
            "a terminal write error must not send SIGHUP"
        );
        drop(host);
        wait_thread(relay_handle, TEST_TIMEOUT);
        let status = child.wait_timeout(TEST_TIMEOUT);
        assert_eq!(status.signal(), Some(libc::SIGHUP));
    }

    #[test]
    fn resize_updates_the_pty_window() {
        let spec = with_tty(shell_spec("read line; stty size"), 24, 80);
        let (mut stream, handle, _) = start_direct_server(spec);
        send_request(
            &mut stream,
            &Request::Resize(WindowSize { rows: 33, cols: 99 }),
        );
        send_request(&mut stream, &Request::Stdin(b"x\n".to_vec()));
        let captured = collect_until_exit(&mut stream);
        assert_eq!(captured.exit, Some(ExitStatus::Exited(0)));
        assert!(captured.stderr.is_empty());
        assert!(captured.credits > 0);
        let text = String::from_utf8_lossy(&captured.stdout);
        assert!(
            text.contains("33 99"),
            "the resized size must show in output: {text:?}"
        );
        finish_ok(stream, handle);
    }

    #[test]
    fn tty_output_is_relayed_once_and_eio_is_eof() {
        let spec = with_tty(shell_spec("printf hello-out"), 24, 80);
        let captured = run_exec_to_exit(spec);
        assert_eq!(captured.exit, Some(ExitStatus::Exited(0)));
        assert_eq!(captured.stdout, b"hello-out");
        assert!(captured.stderr.is_empty());
    }

    #[test]
    fn tty_stdin_after_child_exit_has_no_credit_or_hangup() {
        let spec = with_tty(shell_spec("sleep 0.2"), 24, 80);
        let (mut stream, handle, _) = start_direct_server(spec);
        let captured = collect_until_exit(&mut stream);
        assert_eq!(captured.exit, Some(ExitStatus::Exited(0)));
        send_request(&mut stream, &Request::Stdin(b"late".to_vec()));
        thread::sleep(Duration::from_millis(100));
        assert!(
            !handle.is_finished(),
            "the connection must remain until the host closes"
        );
        drop(stream);
        wait_thread(handle, TEST_TIMEOUT).unwrap();
    }

    // ---- SignalEntrypoint and workload pidfd behavior ----

    #[test]
    fn signal_entrypoint_targets_the_workload_pid() {
        let sleep = existing_program(&["/bin/sleep", "/usr/bin/sleep"]);
        let mut child = ExternalChild::spawn(&sleep, &["30"]);
        let pidfd = Arc::new(open_pidfd(child.pid()).unwrap());
        let (mut stream, handle) = serve_pair(Some(pidfd));
        hello(&mut stream);
        send_request(
            &mut stream,
            &Request::SignalEntrypoint {
                signal: libc::SIGTERM,
            },
        );
        match expect_response(&mut stream) {
            Response::Ok => {}
            other => panic!("expected ok, got {other:?}"),
        }
        finish_ok(stream, handle);
        let status = child.wait_timeout(TEST_TIMEOUT);
        assert_eq!(status.signal(), Some(libc::SIGTERM));
    }

    #[test]
    fn signal_entrypoint_rejects_exited_workload() {
        let mut child = ExternalChild::spawn("/bin/true", &[]);
        let pid = child.pid();
        let pidfd = Arc::new(open_pidfd(pid).unwrap());
        let status = child.wait_timeout(TEST_TIMEOUT);
        assert!(status.success());
        let (mut stream, handle) = serve_pair(Some(pidfd));
        hello(&mut stream);
        send_request(
            &mut stream,
            &Request::SignalEntrypoint {
                signal: libc::SIGTERM,
            },
        );
        match expect_response(&mut stream) {
            Response::Failed(failure) => {
                assert_eq!(failure.errno, libc::ESRCH);
                assert_eq!(
                    failure.message,
                    format!("signal workload: {}", os_message(libc::ESRCH))
                );
            }
            other => panic!("expected failure, got {other:?}"),
        }
        finish_ok(stream, handle);
    }

    #[test]
    fn signal_entrypoint_without_workload_is_rejected() {
        let (mut stream, handle) = serve_pair(None);
        hello(&mut stream);
        send_request(
            &mut stream,
            &Request::SignalEntrypoint {
                signal: libc::SIGTERM,
            },
        );
        match expect_response(&mut stream) {
            Response::Failed(failure) => {
                assert_eq!(failure.errno, libc::ESRCH);
                assert_eq!(
                    failure.message,
                    format!("workload pid unknown: {}", os_message(libc::ESRCH))
                );
            }
            other => panic!("expected failure, got {other:?}"),
        }
        finish_ok(stream, handle);
    }

    #[test]
    fn signal_entrypoint_signal_zero_and_invalid_signals() {
        let sleep = existing_program(&["/bin/sleep", "/usr/bin/sleep"]);
        let mut child = ExternalChild::spawn(&sleep, &["30"]);
        let pidfd = Arc::new(open_pidfd(child.pid()).unwrap());
        let (mut stream, handle) = serve_pair(Some(Arc::clone(&pidfd)));
        hello(&mut stream);
        send_request(&mut stream, &Request::SignalEntrypoint { signal: 0 });
        match expect_response(&mut stream) {
            Response::Ok => {}
            other => panic!("expected ok, got {other:?}"),
        }
        finish_ok(stream, handle);
        assert!(
            child.try_wait().is_none(),
            "signal zero must leave the workload alive"
        );
        for signal in [-1, 9999] {
            let (mut stream, handle) = serve_pair(Some(Arc::clone(&pidfd)));
            hello(&mut stream);
            send_request(&mut stream, &Request::SignalEntrypoint { signal });
            match expect_response(&mut stream) {
                Response::Failed(failure) => {
                    assert_eq!(failure.errno, libc::EINVAL);
                    assert_eq!(
                        failure.message,
                        format!("signal workload: {}", os_message(libc::EINVAL))
                    );
                }
                other => panic!("expected failure, got {other:?}"),
            }
            finish_ok(stream, handle);
        }
    }

    #[test]
    fn signal_entrypoint_probe_and_send_failure_do_not_panic() {
        let (mut stream, handle) = serve_pair(None);
        hello(&mut stream);
        drop(stream);
        wait_thread(handle, TEST_TIMEOUT).unwrap();

        let (mut stream, handle) = serve_pair(None);
        hello(&mut stream);
        send_request(
            &mut stream,
            &Request::SignalEntrypoint {
                signal: libc::SIGTERM,
            },
        );
        drop(stream);
        if let Err(error) = wait_thread(handle, TEST_TIMEOUT) {
            assert!(error.raw_os_error().is_some());
        }
    }

    // ---- Lifecycle, shutdown, and logging ----

    #[test]
    fn relay_keeps_the_read_side_open_until_the_host_closes() {
        let (mut stream, handle) = serve_pair(None);
        hello(&mut stream);
        send_request(&mut stream, &Request::Exec(shell_spec("exit 0")));
        match expect_response(&mut stream) {
            Response::Started { .. } => {}
            other => panic!("expected started, got {other:?}"),
        }
        let captured = collect_until_exit(&mut stream);
        assert_eq!(captured.exit, Some(ExitStatus::Exited(0)));
        send_request(&mut stream, &Request::StdinEof);
        thread::sleep(Duration::from_millis(50));
        assert!(
            !handle.is_finished(),
            "the server must stay open until the host closes"
        );
        drop(stream);
        wait_thread(handle, TEST_TIMEOUT).unwrap();
    }

    #[test]
    fn signal_connection_sends_only_ok_and_closes() {
        let pidfd = Arc::new(open_pidfd(std::process::id() as i32).unwrap());
        let (mut stream, handle) = serve_pair(Some(pidfd));
        hello(&mut stream);
        send_request(&mut stream, &Request::SignalEntrypoint { signal: 0 });
        match expect_response(&mut stream) {
            Response::Ok => {}
            other => panic!("expected ok, got {other:?}"),
        }
        thread::sleep(Duration::from_millis(50));
        let mut byte = [0_u8; 1];
        assert!(matches!(stream.read(&mut byte), Ok(0) | Err(_)));
        wait_thread(handle, TEST_TIMEOUT).unwrap();
    }

    #[test]
    fn half_close_keeps_read_side_usable_without_reset() {
        let (mut stream, handle) = serve_pair(None);
        hello(&mut stream);
        send_request(&mut stream, &Request::Exec(shell_spec("exit 0")));
        match expect_response(&mut stream) {
            Response::Started { .. } => {}
            other => panic!("expected started, got {other:?}"),
        }
        let captured = collect_until_exit(&mut stream);
        assert_eq!(captured.exit, Some(ExitStatus::Exited(0)));
        let mut byte = [0_u8; 1];
        assert_eq!(
            stream.read(&mut byte).unwrap(),
            0,
            "SHUT_WR must make host reads return clean EOF"
        );
        send_request(&mut stream, &Request::StdinEof);
        thread::sleep(Duration::from_millis(50));
        assert!(!handle.is_finished());
        drop(stream);
        wait_thread(handle, TEST_TIMEOUT).unwrap();
    }

    fn wait_log_line<F>(predicate: F, timeout: Duration) -> Option<String>
    where
        F: Fn(&str) -> bool,
    {
        let started = Instant::now();
        loop {
            {
                let lines = super::TEST_LOG_LINES.lock().unwrap();
                if let Some(line) = lines.iter().find(|line| predicate(line)) {
                    return Some(line.clone());
                }
            }
            if started.elapsed() >= timeout {
                return None;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn logging_formats_and_normal_cases_match_the_contract() {
        let _log_guard = LOG_GUARD.lock().unwrap();
        let _ = take_test_logs();
        log_accept_error(&io::Error::from_raw_os_error(libc::EMFILE));
        assert_eq!(
            take_test_logs(),
            [format!(
                "cakwe-agent: control server: accept: {}",
                io::Error::from_raw_os_error(libc::EMFILE)
            )]
        );
        log_connection_error(&io::Error::new(ErrorKind::InvalidData, "expected hello"));
        assert_eq!(
            take_test_logs(),
            ["cakwe-agent: control server: expected hello"]
        );

        let dir = TempDir::new("l4");
        let nonblocking_path = dir.path().join("nonblocking.sock");
        let listener = UnixListener::bind(&nonblocking_path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let accept_handle = thread::spawn(move || {
            accept_loop_until(
                nonblocking_listener_owned(listener),
                None,
                |_| true,
                move || stop_flag.load(Ordering::SeqCst),
            );
        });
        let line = wait_log_line(
            |line| line.starts_with("cakwe-agent: control server: accept: "),
            Duration::from_secs(2),
        )
        .expect("a transient accept error must log");
        assert!(line.starts_with("cakwe-agent: control server: accept: "));
        stop.store(true, Ordering::SeqCst);
        wait_thread(accept_handle, Duration::from_secs(2));
        let _ = take_test_logs();

        let invalid_path = dir.path().join("invalid.sock");
        let listener = UnixListener::bind(&invalid_path).unwrap();
        let first = Arc::new(AtomicBool::new(true));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let accept_handle = thread::spawn(move || {
            accept_loop_until(
                nonblocking_listener_owned(listener),
                None,
                move |_| first.swap(false, Ordering::SeqCst),
                move || stop_flag.load(Ordering::SeqCst),
            );
        });
        let mut client = UnixStream::connect(&invalid_path).unwrap();
        send_request(&mut client, &Request::StdinEof);
        drop(client);
        assert_eq!(
            wait_log_line(
                |line| line == "cakwe-agent: control server: expected hello",
                Duration::from_secs(2)
            ),
            Some("cakwe-agent: control server: expected hello".to_owned())
        );
        stop.store(true, Ordering::SeqCst);
        let _unblock = UnixStream::connect(&invalid_path);
        wait_thread(accept_handle, Duration::from_secs(2));
        let _ = take_test_logs();

        let normal_path = dir.path().join("normal.sock");
        let listener = UnixListener::bind(&normal_path).unwrap();
        let first = Arc::new(AtomicBool::new(true));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let accept_handle = thread::spawn(move || {
            accept_loop_until(
                nonblocking_listener_owned(listener),
                None,
                move |_| first.swap(false, Ordering::SeqCst),
                move || stop_flag.load(Ordering::SeqCst),
            );
        });
        let mut client = UnixStream::connect(&normal_path).unwrap();
        client.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
        hello(&mut client);
        drop(client);
        thread::sleep(Duration::from_millis(100));
        assert!(take_test_logs().is_empty(), "a normal probe must not log");
        stop.store(true, Ordering::SeqCst);
        let _unblock = UnixStream::connect(&normal_path);
        wait_thread(accept_handle, Duration::from_secs(2));
    }

    #[test]
    fn large_output_drain_precedes_exit_under_backpressure() {
        let (mut stream, handle, _) = start_direct_server(shell_spec("printf '%300000s' m"));
        let size: c_int = 4096;
        let result = unsafe {
            // SAFETY: the socket option buffer points to a valid `c_int`.
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                ptr::addr_of!(size).cast::<c_void>(),
                size_of::<c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(result, 0);
        thread::sleep(Duration::from_millis(50));
        let captured = collect_until_exit(&mut stream);
        assert_eq!(captured.exit, Some(ExitStatus::Exited(0)));
        assert_eq!(captured.stdout.len(), 300_000);
        assert!(captured.stdout[..299_999].iter().all(|byte| *byte == b' '));
        assert_eq!(captured.stdout.last(), Some(&b'm'));
        let mut byte = [0_u8; 1];
        assert_eq!(stream.read(&mut byte).unwrap(), 0);
        finish_ok(stream, handle);
    }

    #[test]
    fn exit_does_not_wait_for_a_descendant_holding_stdout() {
        let started = Instant::now();
        let (mut stream, handle, _) = start_direct_server(shell_spec("sleep 2 & exit 0"));
        let captured = collect_until_exit(&mut stream);
        assert_eq!(captured.exit, Some(ExitStatus::Exited(0)));
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "the session must not wait for the background descendant"
        );
        finish_ok(stream, handle);
    }

    // ---- Host client integration (requires the client feature) ----

    #[cfg(feature = "client")]
    fn serve_unix_connections(
        listener: UnixListener,
        count: usize,
        workload: Option<Arc<OwnedFd>>,
    ) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            let mut handles = Vec::new();
            for _ in 0..count {
                let (stream, _) = listener.accept().unwrap();
                let raw = stream.into_raw_fd();
                // SAFETY: `into_raw_fd` transfers ownership of the accepted
                // descriptor.
                let owned = unsafe { OwnedFd::from_raw_fd(raw) };
                let connection = Arc::new(Connection::new(owned));
                let workload_for_connection = workload.as_ref().map(Arc::clone);
                handles.push(thread::spawn(move || {
                    let _ = serve_connection(connection, workload_for_connection);
                }));
            }
            for handle in handles {
                let _ = handle.join();
            }
        })
    }

    #[cfg(feature = "client")]
    #[derive(Clone)]
    struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

    #[cfg(feature = "client")]
    impl SharedBuffer {
        fn new() -> Self {
            Self(Arc::new(Mutex::new(Vec::new())))
        }

        fn contents(&self) -> Vec<u8> {
            self.0.lock().unwrap().clone()
        }
    }

    #[cfg(feature = "client")]
    impl Write for SharedBuffer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[cfg(feature = "client")]
    fn path_text(path: &Path) -> &str {
        path.to_str().expect("test paths must be UTF-8")
    }

    #[cfg(feature = "client")]
    #[test]
    fn client_hello_opens_a_controller() {
        let dir = TempDir::new("client-h1");
        let path = dir.path().join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = serve_unix_connections(listener, 1, None);
        let controller = Controller::open(path_text(&path), 2000).unwrap();
        drop(controller);
        wait_thread(server, TEST_TIMEOUT);
    }

    #[cfg(feature = "client")]
    #[test]
    fn client_exec_relays_output_env_cwd_and_exit_code() {
        let dir = TempDir::new("client-e1");
        let path = dir.path().join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = serve_unix_connections(listener, 2, None);
        let controller = Controller::open(path_text(&path), 2000).unwrap();
        let mut spec = shell_spec("pwd; echo $FOO; echo err >&2; exit 7");
        spec.env = vec!["FOO=bar".to_owned()];
        spec.cwd = Some(b"/tmp".to_vec());
        let stdout = SharedBuffer::new();
        let stderr = SharedBuffer::new();
        let mut process = controller
            .exec_pipes(
                &spec,
                None,
                Box::new(stdout.clone()),
                Box::new(stderr.clone()),
            )
            .unwrap();
        assert!(process.pid() > 0);
        assert_eq!(process.wait(None).unwrap(), 7);
        assert_eq!(stdout.contents(), b"/tmp\nbar\n");
        assert_eq!(stderr.contents(), b"err\n");
        wait_thread(server, TEST_TIMEOUT);
    }

    #[cfg(feature = "client")]
    #[test]
    fn client_exec_maps_spawn_failures() {
        let dir = TempDir::new("client-e6");
        let path = dir.path().join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = serve_unix_connections(listener, 2, None);
        let controller = Controller::open(path_text(&path), 2000).unwrap();
        let failure = controller
            .exec_pipes(
                &program_spec("/nonexistent/binary", &["missing"]),
                None,
                Box::new(SharedBuffer::new()),
                Box::new(SharedBuffer::new()),
            )
            .expect_err("missing executable must fail");
        match failure {
            ControlError::ExecutableNotFound(message) => {
                assert!(message.contains("No such file"), "{message}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        wait_thread(server, TEST_TIMEOUT);

        let path = dir.path().join("control-sentinel.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = serve_unix_connections(listener, 2, None);
        let controller = Controller::open(path_text(&path), 2000).unwrap();
        let mut spec = program_spec("/bin/sh", &["sh", "-c", "id -u"]);
        spec.uid = Some(u32::MAX);
        let failure = controller
            .exec_pipes(
                &spec,
                None,
                Box::new(SharedBuffer::new()),
                Box::new(SharedBuffer::new()),
            )
            .expect_err("sentinel credentials must fail");
        match failure {
            ControlError::SpawnFailed(message) => {
                assert!(message.contains("Invalid argument"), "{message}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        wait_thread(server, TEST_TIMEOUT);
    }

    #[cfg(feature = "client")]
    #[test]
    fn client_signal_entrypoint_targets_workload_and_rejects_without_one() {
        let sleep = existing_program(&["/bin/sleep", "/usr/bin/sleep"]);
        let mut child = ExternalChild::spawn(&sleep, &["30"]);
        let pidfd = Arc::new(open_pidfd(child.pid()).unwrap());
        let dir = TempDir::new("client-g1");
        let path = dir.path().join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = serve_unix_connections(listener, 2, Some(Arc::clone(&pidfd)));
        let controller = Controller::open(path_text(&path), 2000).unwrap();
        controller.signal_entrypoint(libc::SIGTERM).unwrap();
        wait_thread(server, TEST_TIMEOUT);
        let status = child.wait_timeout(TEST_TIMEOUT);
        assert_eq!(status.signal(), Some(libc::SIGTERM));

        let path = dir.path().join("control-empty.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = serve_unix_connections(listener, 2, None);
        let controller = Controller::open(path_text(&path), 2000).unwrap();
        let error = controller
            .signal_entrypoint(libc::SIGTERM)
            .expect_err("signaling without a workload must fail");
        match error {
            ControlError::Rejected(message) => {
                assert!(message.contains("No such process"), "{message}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        wait_thread(server, TEST_TIMEOUT);
    }

    #[cfg(feature = "client")]
    #[test]
    fn client_exec_relays_output_through_a_small_host_pipe() {
        let dir = TempDir::new("client-e3");
        let path = dir.path().join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = serve_unix_connections(listener, 2, None);
        let controller = Controller::open(path_text(&path), 2000).unwrap();
        let (pipe_read, pipe_write) = allocate_pipe().unwrap();
        let resized = unsafe {
            // SAFETY: `pipe_write` is a valid pipe write descriptor and
            // `F_SETPIPE_SZ` takes an integer size.
            libc::fcntl(pipe_write.as_raw_fd(), libc::F_SETPIPE_SZ, 4096)
        };
        assert!(resized >= 0, "shrinking the host pipe must succeed");
        let reader_handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            let mut file = std::fs::File::from(pipe_read);
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).unwrap();
            bytes
        });
        let spec = shell_spec("printf '%131072s' x");
        let mut process = controller
            .exec_pipes(
                &spec,
                None,
                Box::new(std::fs::File::from(pipe_write)),
                Box::new(SharedBuffer::new()),
            )
            .unwrap();
        assert_eq!(process.wait(None).unwrap(), 0);
        let bytes = reader_handle.join().unwrap();
        assert_eq!(bytes.len(), 131_072);
        assert_eq!(bytes.last(), Some(&b'x'));
        wait_thread(server, TEST_TIMEOUT);
    }

    #[cfg(feature = "client")]
    #[test]
    fn client_signal_receiver_forwards_a_signal() {
        let sleep = existing_program(&["/bin/sleep", "/usr/bin/sleep"]);
        let dir = TempDir::new("client-s6");
        let path = dir.path().join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = serve_unix_connections(listener, 2, None);
        let controller = Controller::open(path_text(&path), 2000).unwrap();
        let spec = program_spec(&sleep, &["sleep", "30"]);
        let mut process = controller
            .exec_pipes(
                &spec,
                None,
                Box::new(SharedBuffer::new()),
                Box::new(SharedBuffer::new()),
            )
            .unwrap();
        let (signal_tx, signal_rx) = mpsc::channel();
        let signal_thread = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            let _ = signal_tx.send(libc::SIGTERM as u8);
        });
        let status = process.wait_status(Some(signal_rx)).unwrap();
        assert_eq!(status, ExitStatus::Signaled(libc::SIGTERM));
        signal_thread.join().unwrap();
        wait_thread(server, TEST_TIMEOUT);
    }

    #[cfg(feature = "client")]
    #[test]
    fn client_exec_on_a_tty_preserves_the_host_pty_termios() {
        let (master, slave) = allocate_pty(WindowSize { rows: 1, cols: 1 }).unwrap();
        let before = termios_snapshot(slave.as_raw_fd());
        let stdin_file = std::fs::File::from(duplicate_fd(slave.as_raw_fd()));
        let stdout_file = std::fs::File::from(duplicate_fd(slave.as_raw_fd()));
        let stderr_file = std::fs::File::from(duplicate_fd(slave.as_raw_fd()));
        let dir = TempDir::new("client-t1");
        let path = dir.path().join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = serve_unix_connections(listener, 2, None);
        let controller = Controller::open(path_text(&path), 2000).unwrap();
        let spec = with_tty(shell_spec("tty >/dev/null && stty size"), 24, 80);
        let mut process = controller
            .exec_pipes(
                &spec,
                Some(Box::new(stdin_file)),
                Box::new(stdout_file),
                Box::new(stderr_file),
            )
            .unwrap();
        assert_eq!(process.wait(None).unwrap(), 0);
        let mut master_file = std::fs::File::from(master);
        let mut buffer = [0_u8; 256];
        let count = master_file.read(&mut buffer).unwrap();
        let text = String::from_utf8_lossy(&buffer[..count]);
        assert_eq!(text.trim(), "24 80");
        let after = termios_snapshot(slave.as_raw_fd());
        assert_eq!(before, after, "the local PTY termios must not change");
        drop(master_file);
        drop(slave);
        wait_thread(server, TEST_TIMEOUT);
    }
}
