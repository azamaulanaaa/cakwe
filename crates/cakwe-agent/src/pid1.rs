//! The PID 1 personality of the agent.
//!
//! The kernel runs this binary as PID 1 only when the host sets
//! `init=/init.cakwe` and supplies this binary as the init program.
//! The worker supplies this binary as the init program. The worker
//! sets `init=/init.cakwe` at boot.
//!
//! This module contains unsafe code.
//! The crate lint set denies unsafe code. Each item that uses
//! unsafe code carries an `unsafe_code` expectation.
//! Audit scope:
//! the stdio constructor, the environment application, the
//! controlling-terminal ioctl, the interface ioctls, the
//! device-bound socket option, the netlink socket and messages,
//! the `pipe2` pipe setup, the helper, renewer, and workload
//! forks, the completion poll, the pipe reads and writes, the
//! helper kill, the descriptor close, the `_exit` calls, the
//! child stderr write, the exec, the stdio redirects, and the
//! sync and reboot calls in this file.
//!
//! The personality does not set the hostname. The
//! personality does not apply rlimits. The personality does not
//! switch the working directory. The personality mounts no tmpfs
//! from the configuration. The host sets none of these today.
//! The personality does not report the exit code to the virtiofs
//! device. The block-root delivery makes that report a no-op.
//! The personality configures the guest network interface with
//! DHCP when the configuration asks for it. A forked renewer
//! child keeps a finite lease alive. The initial installation
//! is fresh-boot only. A renewal adds or replaces and removes
//! nothing. A changed address, gateway, or route set can leave
//! the old address and routes installed beside the new ones. A
//! failed route add can leave the new address and earlier routes
//! installed. On NAK the renewer child exits with the address
//! still installed. The child does not rediscover. A network
//! helper that does not finish in 30 seconds gets `SIGKILL`. The
//! boot continues and releases the workload.

use std::ffi::{CString, c_char};
use std::io::{self, Read as _};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use crate::mounts;
use cakwe_protocol::server::Server;

/// Ensure that stdin, stdout, and stderr are open.
///
/// The kernel hands init closed standard descriptors when the
/// console is not registered yet at the exec. Rust std aborts on
/// closed standard descriptors before `main` runs. The constructor
/// runs before `main`. The constructor opens the console. The
/// constructor opens `/dev/null` when the console open fails. The
/// constructor duplicates the open descriptor onto each closed
/// standard descriptor.
#[expect(
    unsafe_code,
    reason = "the constructor opens and duplicates standard descriptors through libc"
)]
extern "C" fn ensure_stdio() {
    let mut missing: Vec<i32> = Vec::new();
    for fd in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        // SAFETY: `fd` is 0, 1, or 2. The call only reads the
        // descriptor flags.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
            missing.push(fd);
        }
    }
    if missing.is_empty() {
        return;
    }

    let _created = std::fs::create_dir_all("/dev");
    let _mounted = rustix::mount::mount(
        c"devtmpfs",
        c"/dev",
        c"devtmpfs",
        rustix::mount::MountFlags::RELATIME,
        None::<&std::ffi::CStr>,
    );
    let console = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/console")
    {
        Ok(file) => file,
        Err(_) => match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
        {
            Ok(file) => file,
            Err(_) => return,
        },
    };
    let console_fd = console.into_raw_fd();
    for fd in missing {
        // SAFETY: `console_fd` is open. `fd` is a missing stdio
        // descriptor. The call duplicates the console descriptor
        // onto `fd`.
        let _duped = unsafe { libc::dup2(console_fd, fd) };
    }
    if console_fd > libc::STDERR_FILENO {
        // SAFETY: `console_fd` is open. No stdio slot owns it after
        // the duplication loop.
        let _closed = unsafe { libc::close(console_fd) };
    }
}

/// The stdio constructor entry for the linker init array.
#[expect(
    unsafe_code,
    reason = "the static places the stdio constructor in the linker init array"
)]
#[used]
#[unsafe(link_section = ".init_array")]
static ENSURE_STDIO: extern "C" fn() = ensure_stdio;

/// Run the PID 1 personality.
///
/// The function never returns. The function exits the process with
/// the workload exit code after a reboot attempt. A boot failure
/// before the fork exits the process with code 1. A failed reboot
/// leaves an exiting PID 1. An exiting PID 1 panics the guest
/// kernel.
#[expect(
    unsafe_code,
    reason = "the function syncs and reboots the guest through libc"
)]
pub(crate) fn run() -> ! {
    let code = match boot_and_serve() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("cakwe-agent: {error}");
            1
        }
    };
    // SAFETY: `sync` and `reboot` take no pointers. `reboot`
    // returns only on failure.
    unsafe {
        libc::sync();
        let _rebooted = libc::reboot(libc::LINUX_REBOOT_CMD_RESTART);
    }
    std::process::exit(code);
}

/// Boot the guest and serve the workload until it exits.
///
/// The function mounts the boot filesystems. The function reads
/// the guest configuration. The function applies the configuration
/// environment. The function mounts the block root and pivots into
/// it. The function starts the guest network setup, binds the control
/// server, forks the workload behind a gate, waits for the network
/// setup, releases the workload, and starts the control server with
/// the workload pid. The control server starts only after the network
/// setup finishes, so a step cannot reach the network before DHCP
/// readiness. The function reaps children until the workload
/// exits. The function returns the workload exit code. A workload
/// that ends by signal gives `128 + signal`. A fork failure gives
/// code 125. No configured control port uses the default vsock
/// port.
///
/// # Errors
///
/// Returns an error when a boot mount or the pivot fails. A
/// refused control bind is not an error. The function logs the
/// refusal and continues without a control server.
#[expect(
    unsafe_code,
    reason = "the function claims the controlling terminal through libc"
)]
fn boot_and_serve() -> io::Result<i32> {
    crate::step("mount the boot filesystems", mounts::mount_filesystems())?;

    let config = crate::guest_config::load(crate::guest_config::CONFIG_PATH);
    apply_env(&config.env);

    crate::step("mount the block root", mounts::mount_block_root())?;

    let _session = rustix::process::setsid();
    // SAFETY: the stdio constructor opens each missing standard
    // descriptor before `main`. Rust std aborts on a closed
    // standard descriptor before `main`. Nothing between the
    // constructor and this call closes fd 0. The ioctl requests
    // the controlling terminal for the session.
    let _ctty = unsafe { libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY, 1) };

    let args = workload_args(&config.args, &command_line_args());
    let port = config
        .control_vsock_port
        .unwrap_or(cakwe_protocol::DEFAULT_VSOCK_PORT);

    // Run the blocking DHCP setup in a helper process while the
    // parent binds the control listener and forks the workload. The
    // workload waits on a gate and the control server starts only
    // after the network helper finishes, so a step cannot reach the
    // network before DHCP readiness. Both forks happen while the
    // parent has no threads, so forking stays safe.
    let network = begin_network_setup(&config);
    let server = match Server::bind(port) {
        Ok(server) => Some(server),
        Err(error) => {
            eprintln!("cakwe-agent: cannot bind the control server on port `{port}`: {error}");
            None
        }
    };

    let mut workload = match fork_workload(&args) {
        Ok(workload) => workload,
        Err(error) => {
            network.wait();
            eprintln!("cakwe-agent: cannot fork the workload: {error}");
            return Ok(125);
        }
    };
    network.wait();
    workload.release();
    if let Some(server) = server
        && let Err(error) = server.start(workload.pid())
    {
        eprintln!("cakwe-agent: cannot start the control server: {error}");
    }

    Ok(wait_for_workload(workload.pid()))
}

/// Apply the selected configuration environment entries.
///
/// The caller reads the current environment with `std::env::var`.
/// A name with a non-Unicode value counts as unset. Entries with a
/// NUL byte in the name or value do not set.
#[expect(
    unsafe_code,
    reason = "the function sets the process environment before threads start"
)]
fn apply_env(entries: &[String]) {
    for (name, value) in
        crate::guest_config::env_to_set(entries, |name| std::env::var(name).is_ok())
    {
        // SAFETY: the personality is single-threaded at this
        // point. No thread reads the environment while the entries
        // apply.
        unsafe { std::env::set_var(name, value) };
    }
}

/// Return the kernel command line arguments after the program name.
///
/// A non-Unicode argument converts lossily. The function never
/// panics on an argument value.
fn command_line_args() -> Vec<String> {
    std::env::args_os()
        .skip(1)
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect()
}

/// Resolve the workload argument list.
///
/// A non-empty configuration list wins. A non-empty command line
/// list is next. The fallback is `/bin/sh` alone.
#[must_use]
fn workload_args(config_args: &[String], command_line_args: &[String]) -> Vec<String> {
    if !config_args.is_empty() {
        return config_args.to_vec();
    }
    if !command_line_args.is_empty() {
        return command_line_args.to_vec();
    }
    vec!["/bin/sh".to_owned()]
}

/// Create one close-on-exec pipe.
#[expect(
    unsafe_code,
    reason = "the function creates and owns pipe descriptors through libc"
)]
fn allocate_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0_i32; 2];
    // SAFETY: `fds` is a valid two-element writable array.
    let result = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both descriptors are fresh and exclusively owned here.
    let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: both descriptors are fresh and exclusively owned here.
    let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((read, write))
}

/// Run the network setup in a helper child and return its completion.
///
/// A non-DHCP configuration runs inline and returns a completed setup.
/// A DHCP configuration forks a single-threaded helper that runs
/// [`setup_network`], including the renewer fork, and writes one status
/// byte when it returns. The helper passes the completion write
/// descriptor to the renewer fork. The renewer closes that descriptor
/// before it starts its loop, so a killed helper still gives the parent
/// end-of-file on the completion pipe. A failed helper fork logs the
/// failure and falls back to inline setup. A helper that does not
/// finish within [`NETWORK_SETUP_TIMEOUT`] gets `SIGKILL`. The boot
/// continues and releases the workload.
#[expect(
    unsafe_code,
    reason = "the function forks the network helper and exits the child through libc"
)]
fn begin_network_setup(config: &crate::guest_config::GuestConfig) -> NetworkSetup {
    if !config.dhcp {
        setup_network(config, None);
        return NetworkSetup::completed();
    }
    let (read, write) = match allocate_pipe() {
        Ok(pipe) => pipe,
        Err(error) => {
            eprintln!("cakwe-agent: cannot create the network readiness pipe: {error}");
            setup_network(config, None);
            return NetworkSetup::completed();
        }
    };
    // SAFETY: no thread runs at this point. The caller runs single
    // threaded before the control server starts. The child only calls
    // the network setup, writes one byte, and exits. The calling
    // thread holds no allocator, environment, or stderr lock.
    let pid = unsafe { libc::fork() };
    match pid {
        0 => {
            drop(read);
            let _caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                setup_network(config, Some(write.as_raw_fd()));
            }));
            let byte = [1_u8];
            // SAFETY: `write` is open in this child and holds one byte
            // for the call.
            let _written = unsafe { libc::write(write.as_raw_fd(), byte.as_ptr().cast(), 1) };
            drop(write);
            // SAFETY: `_exit` takes no pointers and never returns.
            unsafe { libc::_exit(0) };
        }
        -1 => {
            let error = io::Error::last_os_error();
            drop(write);
            drop(read);
            eprintln!("cakwe-agent: cannot fork the DHCP setup: {error}");
            setup_network(config, None);
            NetworkSetup::completed()
        }
        child => {
            drop(write);
            NetworkSetup {
                signal: Some(wait_signal_handle(read)),
                child: Some(child),
            }
        }
    }
}

/// The maximum wait for the network helper completion signal.
///
/// The DHCP client retries each phase for 8 seconds. The 30 second
/// bound leaves time for both phases and the lease apply.
const NETWORK_SETUP_TIMEOUT: Duration = Duration::from_secs(30);

/// The outcome of a bounded wait on the network completion pipe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompletionResult {
    /// The helper wrote its completion byte.
    Signaled,
    /// The pipe reached end-of-file before a byte arrived.
    Closed,
    /// The deadline passed before the helper signaled.
    TimedOut,
}

/// Wait for one completion byte on `fd` within `timeout`.
///
/// # Errors
///
/// Returns an error when the poll or the read fails.
#[expect(unsafe_code, reason = "the function polls one descriptor through libc")]
fn wait_for_signal(fd: i32, timeout: Duration) -> io::Result<CompletionResult> {
    wait_for_signal_with(fd, timeout, |poll_fd, timeout_ms| {
        // SAFETY: `poll_fd` points to one initialized descriptor and
        // stays valid for the call. `poll` only reads the descriptor
        // for the call.
        let result = unsafe { libc::poll(poll_fd, 1, timeout_ms) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(result)
    })
}

/// Wait for one completion byte with a poll function.
///
/// The loop calculates the remaining time from one deadline. An
/// interrupted poll retries until the deadline passes.
///
/// # Errors
///
/// Returns an error when the poll or the read fails.
#[expect(
    unsafe_code,
    reason = "the function reads the completion pipe through libc"
)]
fn wait_for_signal_with(
    fd: i32,
    timeout: Duration,
    mut poll_events: impl FnMut(&mut libc::pollfd, libc::c_int) -> io::Result<libc::c_int>,
) -> io::Result<CompletionResult> {
    let Some(deadline) = Instant::now().checked_add(timeout) else {
        return Ok(CompletionResult::TimedOut);
    };
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(CompletionResult::TimedOut);
        }
        let timeout_ms = poll_timeout_millis(remaining);
        let mut poll_fd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        match poll_events(&mut poll_fd, timeout_ms) {
            Ok(0) => continue,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
        if poll_fd.revents & libc::POLLNVAL != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the network completion descriptor is not open",
            ));
        }
        if poll_fd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0 {
            continue;
        }
        let mut byte = [0_u8; 1];
        // SAFETY: `byte` is a valid one-byte writable buffer and `fd`
        // stays open for the call.
        let count = unsafe { libc::read(fd, byte.as_mut_ptr().cast(), 1) };
        if count > 0 {
            return Ok(CompletionResult::Signaled);
        }
        if count == 0 {
            return Ok(CompletionResult::Closed);
        }
        let error = io::Error::last_os_error();
        if matches!(
            error.kind(),
            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
        ) {
            continue;
        }
        return Err(error);
    }
}

/// Convert a remaining wait to a poll timeout in milliseconds.
fn poll_timeout_millis(remaining: Duration) -> libc::c_int {
    let millis = remaining.as_millis();
    if millis == 0 {
        return 1;
    }
    match libc::c_int::try_from(millis) {
        Ok(value) => value,
        Err(_) => libc::c_int::MAX,
    }
}

/// A completion signal backed by one pipe read end.
struct CompletionSignal(Option<OwnedFd>);

impl CompletionSignal {
    /// Create a completion signal from one read end.
    fn new(read: OwnedFd) -> Self {
        Self(Some(read))
    }

    /// Wait until the signal byte arrives, the pipe closes, or the
    /// timeout passes.
    fn wait_with_timeout(mut self, timeout: Duration) -> io::Result<CompletionResult> {
        let Some(read) = self.0.take() else {
            return Ok(CompletionResult::Closed);
        };
        wait_for_signal(read.as_raw_fd(), timeout)
    }
}

/// Wrap one pipe read end as a completion signal.
fn wait_signal_handle(read: OwnedFd) -> CompletionSignal {
    CompletionSignal::new(read)
}

/// The overlapped network setup for one guest boot.
struct NetworkSetup {
    signal: Option<CompletionSignal>,
    child: Option<i32>,
}

impl NetworkSetup {
    /// Return a setup that already completed inline.
    fn completed() -> Self {
        Self {
            signal: None,
            child: None,
        }
    }

    /// Wait for the network helper and reap it.
    ///
    /// A helper that does not finish within [`NETWORK_SETUP_TIMEOUT`]
    /// gets `SIGKILL`. The caller logs the timeout and continues the
    /// boot. Every path reaps the helper at most one time.
    fn wait(self) {
        self.wait_with_timeout(NETWORK_SETUP_TIMEOUT);
    }

    /// Wait for the network helper with a timeout and reap it.
    fn wait_with_timeout(mut self, timeout: Duration) {
        let signal = self.signal.take();
        let Some(child) = self.child.take() else {
            return;
        };
        let result = match signal {
            Some(signal) => signal.wait_with_timeout(timeout),
            None => Ok(CompletionResult::Signaled),
        };
        match result {
            Ok(CompletionResult::Signaled | CompletionResult::Closed) => reap_child(child),
            Ok(CompletionResult::TimedOut) => {
                eprintln!(
                    "cakwe-agent: the DHCP setup helper timed out after {} seconds: kill the helper and continue boot",
                    timeout.as_secs()
                );
                kill_and_reap_child(child);
            }
            Err(error) => {
                eprintln!(
                    "cakwe-agent: cannot wait for the DHCP setup helper completion: {error}: kill the helper and continue boot"
                );
                kill_and_reap_child(child);
            }
        }
    }
}

/// Kill one known helper child with `SIGKILL` and reap it.
fn kill_and_reap_child(child: i32) {
    let Some(pid) = rustix::process::Pid::from_raw(child) else {
        return;
    };
    let _killed = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
    reap_child(child);
}

/// Reap one known helper child.
///
/// An interrupted wait retries. A missing child returns. Any other
/// wait failure logs the error and returns.
fn reap_child(child: i32) {
    let Some(pid) = rustix::process::Pid::from_raw(child) else {
        return;
    };
    loop {
        match rustix::process::waitpid(Some(pid), rustix::process::WaitOptions::empty()) {
            Ok(Some(_)) => return,
            Ok(None) => {
                eprintln!("cakwe-agent: cannot reap child `{child}`: wait returned no status");
                return;
            }
            Err(error) if error == rustix::io::Errno::INTR => continue,
            Err(error) if error == rustix::io::Errno::CHILD => return,
            Err(error) => {
                eprintln!("cakwe-agent: cannot reap child `{child}`: {error}");
                return;
            }
        }
    }
}

/// One started workload child and its readiness gate.
struct Workload {
    pid: i32,
    gate: Option<OwnedFd>,
}

impl Workload {
    /// Return the workload process id.
    fn pid(&self) -> i32 {
        self.pid
    }

    /// Open the gate so the workload can enter its program.
    fn release(&mut self) {
        if let Some(gate) = self.gate.take() {
            let byte = [1_u8];
            let _written = write_gate(gate.as_raw_fd(), &byte);
        }
    }
}

impl Drop for Workload {
    fn drop(&mut self) {
        // Dropping the write end closes the gate. The child then sees
        // end of file and starts instead of blocking forever.
        self.release();
    }
}

/// Write one readiness byte to the gate descriptor.
#[expect(unsafe_code, reason = "the function writes one gate byte through libc")]
fn write_gate(fd: i32, byte: &[u8; 1]) -> io::Result<()> {
    loop {
        // SAFETY: `byte` is a valid one-byte readable buffer and `fd`
        // stays open for the call.
        let count = unsafe { libc::write(fd, byte.as_ptr().cast(), 1) };
        if count >= 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Wait for the parent workload gate before executing the workload.
#[expect(unsafe_code, reason = "the function reads one gate byte through libc")]
fn wait_for_gate(fd: i32) {
    let mut byte = [0_u8; 1];
    loop {
        // SAFETY: `byte` is a valid one-byte writable buffer and `fd`
        // stays open for the call.
        let count = unsafe { libc::read(fd, byte.as_mut_ptr().cast(), 1) };
        if count >= 0 {
            return;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return;
        }
    }
}

/// The cap of the lease renewal backoff.
const RENEW_BACKOFF_MAX: std::time::Duration = std::time::Duration::from_secs(60);

/// The buffer size of one netlink message.
const NETLINK_BUFFER_SIZE: usize = 4096;

/// The metric of a DHCP route.
const ROUTE_METRIC: u32 = 1;
/// The metric of the connected route for the leased prefix.
const CONNECTED_ROUTE_METRIC: u32 = ROUTE_METRIC + 1;
/// The size of one netlink message header in bytes.
const NLMSG_HEADER_LEN: usize = 16;
/// The size of one address message body in bytes.
///
/// The layout matches the upstream `IfAddrMsg` struct.
const ADDRESS_BODY_LEN: usize = 8;
/// The size of one route message body in bytes.
///
/// The layout matches the upstream `RtMsg` struct.
const ROUTE_BODY_LEN: usize = 12;
/// The size of one link message body in bytes.
///
/// The layout matches the upstream `IfInfoMsg` struct.
const LINK_BODY_LEN: usize = 16;
/// The address route priority attribute type.
///
/// The value 9 names the upstream `IFA_RT_PRIORITY` attribute.
const IFA_RT_PRIORITY: u16 = 9;

/// Set up the guest network from the configuration.
///
/// The function brings the loopback interface up. A `dhcp` false
/// configuration stops there. A `dhcp` true configuration runs
/// DHCP on `eth0`. A missing `eth0` interface is silent. A DHCP
/// failure does not stop the boot. The guest still boots.
/// `completion_write` is the helper completion write descriptor. A
/// forked renewer closes it before the renew loop.
/// A failure before the address add leaves no configuration. A
/// failure during the apply can leave the address and earlier
/// routes installed.
fn setup_network(config: &crate::guest_config::GuestConfig, completion_write: Option<RawFd>) {
    set_interface_up("lo");
    if !config.dhcp {
        return;
    }
    if let Err(error) = configure_dhcp(completion_write) {
        eprintln!("cakwe-agent: DHCP configuration for `eth0` failed: {error}");
    }
}

/// Run DHCP on `eth0` and apply the lease.
///
/// `completion_write` is the helper completion write descriptor. A
/// forked renewer closes it before the renew loop.
/// # Errors
///
/// Returns an error when the hardware address read, the DHCP
/// socket setup, the transaction, or a netlink apply step fails.
fn configure_dhcp(completion_write: Option<RawFd>) -> io::Result<()> {
    if !interface_exists("eth0") {
        return Ok(());
    }
    set_interface_up("eth0");
    let mac = interface_mac("eth0")?;
    let xid = transaction_id()?;
    let socket = dhcp_socket("eth0")?;
    let Some(lease) = crate::dhcp::run(&socket, xid, mac)? else {
        return Ok(());
    };
    apply_dhcp_config("eth0", &lease)?;
    if lease_is_finite(&lease) {
        let _renewer = spawn_renewer(socket, mac, lease, completion_write);
    }
    Ok(())
}

/// Read a fresh DHCP transaction identifier.
///
/// # Errors
///
/// Returns an error when `/dev/urandom` does not open or does not
/// give four bytes.
fn transaction_id() -> io::Result<u32> {
    let mut bytes = [0u8; 4];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(u32::from_ne_bytes(bytes))
}

/// Bind the DHCP client socket to `interface`.
///
/// # Errors
///
/// Returns an error when the bind or the device binding fails.
#[expect(
    unsafe_code,
    reason = "the function binds the DHCP socket to the device through libc"
)]
fn dhcp_socket(interface: &str) -> io::Result<std::net::UdpSocket> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:68")?;
    socket.set_broadcast(true)?;
    let name = crate::cstring(interface)?;
    // SAFETY: `name` stays alive for the call. The length includes
    // the trailing NUL byte.
    let bound = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            (name.count_bytes() + 1) as libc::socklen_t,
        )
    };
    if bound < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

/// Apply one DHCP lease to `interface`.
///
/// The function adds the leased address. The function adds each
/// route in order. Link routes come first in the list. The
/// initial installation is fresh-boot only. A renewal
/// installation adds or replaces and removes nothing. A route
/// failure can leave the new address and earlier routes
/// installed. The MTU failure is silent. An MTU set failure does
/// not undo the lease.
///
/// # Errors
///
/// Returns an error when the interface index lookup, the netlink
/// socket setup, the address add, or a route add fails.
fn apply_dhcp_config(interface: &str, lease: &crate::dhcp::LeaseConfig) -> io::Result<()> {
    let index = interface_index(interface)?;
    let netlink = open_netlink()?;
    let socket = netlink.as_raw_fd();
    crate::step("add the DHCP address", add_address(socket, index, lease))?;
    for route in &lease.routes {
        let step_name = format!("add route `{}/{}`", route.destination, route.prefix_len);
        crate::step(&step_name, add_route(socket, index, route))?;
    }
    let _mtu = set_mtu(socket, index, u32::from(lease.mtu));
    Ok(())
}

/// Return `true` when `lease` has a finite duration.
///
/// A duration of 0 or `u32::MAX` needs no renewal.
#[must_use]
fn lease_is_finite(lease: &crate::dhcp::LeaseConfig) -> bool {
    lease.lease_secs > 0 && lease.lease_secs != u32::MAX
}

/// Fork the DHCP renewer child for a finite lease.
///
/// The child never returns to the boot flow. The child renews
/// the lease until the guest reboots or the server rejects it.
/// The network helper does not reap the renewer. The helper exits
/// after it writes the completion byte. PID 1 then reaps the
/// reparented renewer in [`wait_for_workload`]. The child closes
/// `completion_write` before the renew loop when the helper has a
/// completion pipe. The parent copy of the socket drops when this
/// function returns. The child is the sole owner of the bound
/// socket after the fork. A failed fork only loses the renewal. The
/// lease still expires on schedule.
///
/// Returns the renewer process id in the helper parent. Returns
/// `None` when the fork fails.
#[expect(
    unsafe_code,
    reason = "the function forks the renewer child and exits it through libc"
)]
fn spawn_renewer(
    socket: std::net::UdpSocket,
    mac: [u8; 6],
    lease: crate::dhcp::LeaseConfig,
    completion_write: Option<RawFd>,
) -> Option<i32> {
    // SAFETY: no thread runs inside the network helper at this point.
    // The helper is single threaded. The parent process has started no
    // server thread before the workload fork. Allocations in the child
    // are safe for the same reason as the workload fork. The calling
    // thread holds no allocator, environment, or stderr lock at the
    // fork call.
    let pid = unsafe { libc::fork() };
    match pid {
        0 => {
            if let Some(fd) = completion_write {
                // SAFETY: the renewer child inherited `fd` from the
                // helper. The child never returns to the helper stack,
                // so it closes the inherited copy before the loop.
                let _closed = unsafe { libc::close(fd) };
            }
            let _caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                renew_loop(&socket, mac, lease);
            }));
            // SAFETY: `_exit` takes no pointers and never returns.
            unsafe { libc::_exit(0) };
        }
        -1 => {
            eprintln!(
                "cakwe-agent: cannot fork the DHCP renewer: {}",
                io::Error::last_os_error()
            );
            None
        }
        child => Some(child),
    }
}

/// Renew one lease until the server rejects it or the guest ends.
///
/// The loop sleeps until the renew time. The loop then sends
/// unicast REQUEST attempts to the issuing server until the
/// rebind time. An unspecified server identifier uses broadcast
/// for the renew attempts as well. A renew time past the rebind
/// time saturates the unicast window to zero. The loop then
/// sends broadcast REQUEST attempts with a doubling sleep,
/// capped at 60 seconds, until a reply arrives. An
/// acknowledgement with a changed address, prefix, routes, or
/// MTU reapplies through netlink. An unchanged acknowledgement
/// only refreshes the timers. A failed reapply keeps the old
/// lease as the baseline. A later acknowledgement reapplies the
/// new configuration. A renewed lease without a finite duration
/// ends the loop.
fn renew_loop(socket: &std::net::UdpSocket, mac: [u8; 6], mut lease: crate::dhcp::LeaseConfig) {
    'renew: loop {
        std::thread::sleep(std::time::Duration::from_secs(u64::from(
            lease.renew_secs.max(1),
        )));
        let server = if lease.server_id.is_unspecified() {
            std::net::Ipv4Addr::BROADCAST
        } else {
            lease.server_id
        };
        let unicast_end = std::time::Instant::now()
            + std::time::Duration::from_secs(u64::from(
                lease.rebind_secs.saturating_sub(lease.renew_secs),
            ));
        loop {
            match renew_attempt(socket, mac, &lease, server) {
                Some(crate::dhcp::RenewReply::Ack(new_lease)) => {
                    if apply_renewal(&lease, &new_lease) {
                        lease = new_lease;
                        if !lease_is_finite(&lease) {
                            return;
                        }
                    }
                    continue 'renew;
                }
                Some(crate::dhcp::RenewReply::Nak) => return,
                None => {}
            }
            if std::time::Instant::now() >= unicast_end {
                break;
            }
            std::thread::sleep(crate::dhcp::RENEW_WAIT);
        }

        let mut backoff = crate::dhcp::RENEW_WAIT;
        loop {
            match renew_attempt(socket, mac, &lease, std::net::Ipv4Addr::BROADCAST) {
                Some(crate::dhcp::RenewReply::Ack(new_lease)) => {
                    if apply_renewal(&lease, &new_lease) {
                        lease = new_lease;
                        if !lease_is_finite(&lease) {
                            return;
                        }
                    }
                    continue 'renew;
                }
                Some(crate::dhcp::RenewReply::Nak) => return,
                None => {
                    std::thread::sleep(backoff);
                    backoff = (backoff * 2).min(RENEW_BACKOFF_MAX);
                }
            }
        }
    }
}

/// Send one renewal REQUEST to `destination` and return the reply.
///
/// A missing reply gives `None`. A transaction identifier failure
/// only writes to standard error and gives `None`.
fn renew_attempt(
    socket: &std::net::UdpSocket,
    mac: [u8; 6],
    lease: &crate::dhcp::LeaseConfig,
    destination: std::net::Ipv4Addr,
) -> Option<crate::dhcp::RenewReply> {
    let xid = match transaction_id() {
        Ok(xid) => xid,
        Err(error) => {
            eprintln!("cakwe-agent: cannot read a DHCP transaction identifier: {error}");
            return None;
        }
    };
    match crate::dhcp::renew_once(
        socket,
        xid,
        mac,
        lease.address,
        std::net::SocketAddr::from((destination, crate::dhcp::SERVER_PORT)),
        crate::dhcp::RENEW_WAIT,
    ) {
        Ok(reply) => reply,
        Err(error) => {
            eprintln!("cakwe-agent: the DHCP renewal attempt failed: {error}");
            None
        }
    }
}

/// Apply a renewed lease when its configuration changed.
///
/// An unchanged address, prefix, routes, and MTU need no netlink
/// work. A changed configuration reapplies through netlink. The
/// reapply adds or replaces and removes nothing. A changed
/// address, gateway, or route set can leave the old address and
/// routes installed beside the new ones. A failed route add can
/// leave the new address and earlier routes installed.
///
/// Return `true` when the new lease counts as installed. An
/// unchanged lease counts as installed. Return `false` when the
/// reapply fails. The caller keeps the old lease as the
/// baseline after a failure. A later acknowledgement reapplies
/// the new configuration.
fn apply_renewal(old: &crate::dhcp::LeaseConfig, new: &crate::dhcp::LeaseConfig) -> bool {
    if old.address == new.address
        && old.prefix_len == new.prefix_len
        && old.routes == new.routes
        && old.mtu == new.mtu
    {
        return true;
    }
    match apply_dhcp_config("eth0", new) {
        Ok(()) => true,
        Err(error) => {
            eprintln!("cakwe-agent: cannot apply the renewed DHCP lease: {error}");
            false
        }
    }
}

/// Return `true` when `interface` exists.
#[expect(
    unsafe_code,
    reason = "the function reads the interface flags through libc"
)]
fn interface_exists(interface: &str) -> bool {
    let Ok(socket) = interface_socket() else {
        return false;
    };
    let Ok(mut request) = ifreq_for(interface) else {
        return false;
    };
    // SAFETY: the request buffer lives for the ioctl call. The
    // socket stays open for the call.
    let result = unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut request) };
    result == 0
}

/// Bring `interface` up.
///
/// A failed socket or ioctl is silent. The guest still boots
/// without the interface.
#[expect(
    unsafe_code,
    reason = "the function sets the interface flags through libc"
)]
fn set_interface_up(interface: &str) {
    let Ok(socket) = interface_socket() else {
        return;
    };
    let Ok(mut request) = ifreq_for(interface) else {
        return;
    };
    // SAFETY: the request buffer lives for the ioctl calls. The
    // socket stays open for the calls.
    unsafe {
        let _flags = libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut request);
        request.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
        let _set = libc::ioctl(socket.as_raw_fd(), libc::SIOCSIFFLAGS as _, &request);
    }
}

/// Read the hardware address of `interface`.
///
/// # Errors
///
/// Returns an error when the ioctl fails.
#[expect(
    unsafe_code,
    reason = "the function reads the interface hardware address through libc"
)]
fn interface_mac(interface: &str) -> io::Result<[u8; 6]> {
    let socket = interface_socket()?;
    let mut request = ifreq_for(interface)?;
    // SAFETY: the request buffer lives for the ioctl call. The
    // socket stays open for the call.
    let result = unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFHWADDR as _, &mut request) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful ioctl filled the hardware address
    // union member.
    let data = unsafe { request.ifr_ifru.ifru_hwaddr.sa_data };
    Ok([
        data[0] as u8,
        data[1] as u8,
        data[2] as u8,
        data[3] as u8,
        data[4] as u8,
        data[5] as u8,
    ])
}

/// Open one datagram socket for interface ioctls.
///
/// # Errors
///
/// Returns an error when the socket creation fails.
#[expect(
    unsafe_code,
    reason = "the function creates an interface socket through libc"
)]
fn interface_socket() -> io::Result<OwnedFd> {
    // SAFETY: the call creates a new descriptor, or returns an
    // error without creating one.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a fresh open descriptor. The returned
    // handle owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Build one interface request for `interface`.
///
/// # Errors
///
/// Returns an error when `interface` contains a NUL byte.
#[expect(
    unsafe_code,
    reason = "the function zeroes and fills an interface request for libc"
)]
fn ifreq_for(interface: &str) -> io::Result<libc::ifreq> {
    // SAFETY: `ifreq` is plain data. The zeroed value is valid
    // before the name copy below.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    let _name = crate::cstring(interface)?;
    let bytes = interface.as_bytes();
    let copied = bytes.len().min(libc::IFNAMSIZ - 1);
    // SAFETY: the `cstring` check above rejects a NUL byte in
    // `interface`. The zeroed request keeps a NUL terminator
    // after the copied prefix. The copy fits the fixed-size name
    // field.
    unsafe {
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr().cast::<libc::c_char>(),
            request.ifr_name.as_mut_ptr(),
            copied,
        );
    }
    Ok(request)
}

/// Return the index of `interface`.
///
/// # Errors
///
/// Returns an error when `interface` contains a NUL byte, when
/// the interface has no index, or when the index does not fit an
/// `i32`.
#[expect(
    unsafe_code,
    reason = "the function reads the interface index through libc"
)]
fn interface_index(interface: &str) -> io::Result<i32> {
    let name = crate::cstring(interface)?;
    // SAFETY: `name` is NUL terminated and stays alive for the
    // call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no such interface `{interface}`"),
        ));
    }
    i32::try_from(index).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("the index of interface `{interface}` is too large"),
        )
    })
}

/// Open one netlink route socket and bind it.
///
/// # Errors
///
/// Returns an error when the socket creation or the bind fails.
#[expect(
    unsafe_code,
    reason = "the function creates and binds a netlink socket through libc"
)]
fn open_netlink() -> io::Result<OwnedFd> {
    // SAFETY: the call creates a new descriptor, or returns an
    // error without creating one.
    let raw = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the address buffer is zeroed plain data. The bind
    // call reads it while it stays alive.
    let bound = unsafe {
        let mut address: libc::sockaddr_nl = std::mem::zeroed();
        address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        address.nl_pid = rustix::process::getpid().as_raw_pid() as u32;
        libc::bind(
            raw,
            &address as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of_val(&address) as u32,
        )
    };
    if bound < 0 {
        let error = io::Error::last_os_error();
        // SAFETY: `raw` is open and no handle owns it yet.
        let _closed = unsafe { libc::close(raw) };
        return Err(error);
    }
    // SAFETY: `raw` is a fresh open descriptor. The returned
    // handle owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Add the leased address to `interface` over netlink.
///
/// # Errors
///
/// Returns an error when the send, the receive, or the
/// acknowledgement check fails.
fn add_address(netlink: i32, index: i32, lease: &crate::dhcp::LeaseConfig) -> io::Result<()> {
    netlink_request(netlink, &build_address_message(index, lease))
}

/// Build the netlink message that adds the leased address.
fn build_address_message(index: i32, lease: &crate::dhcp::LeaseConfig) -> Vec<u8> {
    let mut buf = [0u8; NETLINK_BUFFER_SIZE];
    let base = NLMSG_HEADER_LEN + ADDRESS_BODY_LEN;
    let mut msg_len = base;
    write_netlink_header(
        &mut buf,
        base,
        libc::RTM_NEWADDR,
        (libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_REPLACE) as u16,
    );
    buf[NLMSG_HEADER_LEN] = libc::AF_INET as u8;
    buf[NLMSG_HEADER_LEN + 1] = lease.prefix_len;
    buf[NLMSG_HEADER_LEN + 3] = libc::RT_SCOPE_UNIVERSE;
    buf[NLMSG_HEADER_LEN + 4..NLMSG_HEADER_LEN + 8].copy_from_slice(&(index as u32).to_ne_bytes());
    let address = lease.address.octets();
    add_attribute(&mut buf, &mut msg_len, libc::IFA_LOCAL, &address);
    add_attribute(&mut buf, &mut msg_len, libc::IFA_ADDRESS, &address);
    add_attribute(
        &mut buf,
        &mut msg_len,
        IFA_RT_PRIORITY,
        &CONNECTED_ROUTE_METRIC.to_ne_bytes(),
    );
    buf[..msg_len].to_vec()
}

/// Add one route to `interface` over netlink.
///
/// # Errors
///
/// Returns an error when the send, the receive, or the
/// acknowledgement check fails.
fn add_route(netlink: i32, index: i32, route: &crate::dhcp::Route4) -> io::Result<()> {
    netlink_request(netlink, &build_route_message(index, route))
}

/// Build the netlink message that adds one route.
fn build_route_message(index: i32, route: &crate::dhcp::Route4) -> Vec<u8> {
    let mut buf = [0u8; NETLINK_BUFFER_SIZE];
    let base = NLMSG_HEADER_LEN + ROUTE_BODY_LEN;
    let mut msg_len = base;
    write_netlink_header(
        &mut buf,
        base,
        libc::RTM_NEWROUTE,
        (libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_REPLACE) as u16,
    );
    buf[NLMSG_HEADER_LEN] = libc::AF_INET as u8;
    buf[NLMSG_HEADER_LEN + 1] = route.prefix_len;
    buf[NLMSG_HEADER_LEN + 4] = libc::RT_TABLE_MAIN;
    buf[NLMSG_HEADER_LEN + 5] = libc::RTPROT_BOOT;
    buf[NLMSG_HEADER_LEN + 6] = if route.gateway.is_some() {
        libc::RT_SCOPE_UNIVERSE
    } else {
        libc::RT_SCOPE_LINK
    };
    buf[NLMSG_HEADER_LEN + 7] = libc::RTN_UNICAST;
    add_attribute(
        &mut buf,
        &mut msg_len,
        libc::RTA_OIF,
        &(index as u32).to_ne_bytes(),
    );
    add_attribute(
        &mut buf,
        &mut msg_len,
        libc::RTA_DST,
        &route.destination.octets(),
    );
    if let Some(gateway) = route.gateway {
        add_attribute(&mut buf, &mut msg_len, libc::RTA_GATEWAY, &gateway.octets());
    }
    add_attribute(
        &mut buf,
        &mut msg_len,
        libc::RTA_PRIORITY,
        &ROUTE_METRIC.to_ne_bytes(),
    );
    buf[..msg_len].to_vec()
}

/// Set the MTU of `interface` over netlink.
///
/// # Errors
///
/// Returns an error when the send, the receive, or the
/// acknowledgement check fails.
fn set_mtu(netlink: i32, index: i32, mtu: u32) -> io::Result<()> {
    netlink_request(netlink, &build_mtu_message(index, mtu))
}

/// Build the netlink message that sets the interface MTU.
fn build_mtu_message(index: i32, mtu: u32) -> Vec<u8> {
    let mut buf = [0u8; NETLINK_BUFFER_SIZE];
    let base = NLMSG_HEADER_LEN + LINK_BODY_LEN;
    let mut msg_len = base;
    write_netlink_header(
        &mut buf,
        base,
        libc::RTM_NEWLINK,
        (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16,
    );
    buf[NLMSG_HEADER_LEN] = libc::AF_UNSPEC as u8;
    buf[NLMSG_HEADER_LEN + 2..NLMSG_HEADER_LEN + 4]
        .copy_from_slice(&libc::ARPHRD_ETHER.to_ne_bytes());
    buf[NLMSG_HEADER_LEN + 4..NLMSG_HEADER_LEN + 8].copy_from_slice(&index.to_ne_bytes());
    add_attribute(&mut buf, &mut msg_len, libc::IFLA_MTU, &mtu.to_ne_bytes());
    buf[..msg_len].to_vec()
}

/// Write one netlink message header into `buf`.
///
/// # Panics
///
/// Panics when `buf` holds fewer than 16 bytes. Callers pass a
/// [`NETLINK_BUFFER_SIZE`]-byte buffer.
fn write_netlink_header(buf: &mut [u8], msg_len: usize, msg_type: u16, flags: u16) {
    buf[0..4].copy_from_slice(&(msg_len as u32).to_ne_bytes());
    buf[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    buf[6..8].copy_from_slice(&flags.to_ne_bytes());
    buf[8..12].copy_from_slice(&1u32.to_ne_bytes());
    buf[12..16].copy_from_slice(
        &rustix::process::getpid()
            .as_raw_pid()
            .cast_unsigned()
            .to_ne_bytes(),
    );
}

/// Append one routing attribute to a netlink message in `buf`.
///
/// # Panics
///
/// Panics when the attribute data does not fit the attribute
/// length field. Panics when the attribute does not fit in `buf`.
/// Callers pass fixed small attributes and a [`NETLINK_BUFFER_SIZE`]-byte buffer.
fn add_attribute(buf: &mut [u8], msg_len: &mut usize, attr_type: u16, data: &[u8]) {
    assert!(
        data.len() <= usize::from(u16::MAX) - 4,
        "the netlink attribute data is too large: `{}` bytes",
        data.len()
    );
    let attr_len = (4 + data.len()) as u16;
    let aligned_start = (*msg_len + 3) & !3;
    let end = aligned_start + ((usize::from(attr_len) + 3) & !3);
    assert!(
        end <= buf.len(),
        "the netlink buffer is too small: end `{end}` exceeds buffer `{}` bytes",
        buf.len()
    );
    if aligned_start > *msg_len {
        buf[*msg_len..aligned_start].fill(0);
    }

    buf[aligned_start..aligned_start + 2].copy_from_slice(&attr_len.to_ne_bytes());
    buf[aligned_start + 2..aligned_start + 4].copy_from_slice(&attr_type.to_ne_bytes());
    buf[aligned_start + 4..aligned_start + 4 + data.len()].copy_from_slice(data);
    buf[aligned_start + 4 + data.len()..end].fill(0);

    *msg_len = end;
    buf[0..4].copy_from_slice(&(*msg_len as u32).to_ne_bytes());
}

/// Send one netlink request and check its acknowledgement.
///
/// # Errors
///
/// Returns an error when the send, the receive, or the
/// acknowledgement check fails.
fn netlink_request(socket: i32, buf: &[u8]) -> io::Result<()> {
    send_netlink(socket, buf)?;
    let mut response = [0u8; NETLINK_BUFFER_SIZE];
    let len = recv_netlink(socket, &mut response)?;
    check_netlink_ack(&response, len)
}

/// Send one netlink message.
///
/// # Errors
///
/// Returns an error when the send fails.
#[expect(
    unsafe_code,
    reason = "the function sends one netlink message through libc"
)]
fn send_netlink(socket: i32, buf: &[u8]) -> io::Result<()> {
    // SAFETY: the address, message, and iovec values stay alive
    // until `sendmsg` returns. `sendmsg` reads `buf` synchronously
    // during the call. The `cast_mut` only drops the shared
    // reference for the C call. The buffer is not used through a
    // Rust reference during the call. The caller owns the socket
    // descriptor for the call duration. The zeroed message header
    // covers platform padding fields that a struct literal cannot
    // name.
    unsafe {
        let mut address: libc::sockaddr_nl = std::mem::zeroed();
        address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let mut data = libc::iovec {
            iov_base: buf.as_ptr().cast_mut().cast::<std::ffi::c_void>(),
            iov_len: buf.len(),
        };
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_name = &address as *const libc::sockaddr_nl as *mut libc::c_void;
        message.msg_namelen = std::mem::size_of_val(&address) as u32;
        message.msg_iov = &mut data;
        message.msg_iovlen = 1;
        if libc::sendmsg(socket, &message, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Receive one netlink reply.
///
/// # Errors
///
/// Returns an error when the receive fails.
#[expect(
    unsafe_code,
    reason = "the function receives one netlink reply through libc"
)]
fn recv_netlink(socket: i32, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: the address, message, and iovec values stay alive
    // until `recvmsg` returns. `recvmsg` writes the address and
    // the buffer within the stated lengths during the
    // synchronous call. The caller owns the socket descriptor
    // for the call duration and lends the buffer mutably. The
    // zeroed message header covers platform padding fields that
    // a struct literal cannot name.
    let received = unsafe {
        let mut address: libc::sockaddr_nl = std::mem::zeroed();
        let mut data = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_name = &mut address as *mut libc::sockaddr_nl as *mut libc::c_void;
        message.msg_namelen = std::mem::size_of_val(&address) as u32;
        message.msg_iov = &mut data;
        message.msg_iovlen = 1;
        libc::recvmsg(socket, &mut message, 0)
    };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(received as usize)
}

/// Check one netlink acknowledgement reply.
///
/// # Errors
///
/// Returns an error when the reply is too short, when the reply
/// is not an acknowledgement, or when the acknowledgement carries
/// an errno.
fn check_netlink_ack(buf: &[u8], len: usize) -> io::Result<()> {
    if len > buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the netlink reply length exceeds the buffer",
        ));
    }
    if len < 20 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the netlink reply is too short",
        ));
    }
    let buf = &buf[..len];
    let msg_type = u16::from_ne_bytes([buf[4], buf[5]]);
    if msg_type != libc::NLMSG_ERROR as u16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected a netlink acknowledgement, got type `{msg_type}`"),
        ));
    }
    let error = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
    if error < 0 {
        return Err(match error.checked_neg() {
            Some(code) => io::Error::from_raw_os_error(code),
            None => io::Error::new(
                io::ErrorKind::InvalidData,
                "the netlink reply has an invalid error code",
            ),
        });
    }
    if error > 0 {
        return Err(io::Error::from_raw_os_error(error));
    }
    Ok(())
}

/// Fork the workload process.
///
/// The child never returns from this function. The child waits on
/// a readiness gate, then redirects the standard descriptors and
/// executes the workload. The parent releases the gate after the
/// network setup completes. An empty `args` list or a failed standard
/// descriptor redirect exits the child with code 125. A NUL byte in
/// an argument exits the child with code 126. A failed exec exits
/// the child with code 126 or 127. A missing virtio-ports directory
/// exits the child with code 125.
///
/// # Errors
///
/// Returns an error when the fork fails.
#[expect(
    unsafe_code,
    reason = "the function forks the workload child through libc"
)]
fn fork_workload(args: &[String]) -> io::Result<Workload> {
    let (gate_read, gate_write) = allocate_pipe()?;
    // SAFETY: no thread runs at this point. The control listener
    // exists but no server thread started yet. `Server::start`
    // spawns the server thread and the caller runs it only after
    // this fork. No server thread may start before this fork. The
    // calling thread holds no allocator, environment, or stderr
    // lock at the fork call. The child allocations in the exec
    // path are therefore safe.
    let pid = unsafe { libc::fork() };
    match pid {
        -1 => Err(io::Error::last_os_error()),
        0 => {
            drop(gate_write);
            wait_for_gate(gate_read.as_raw_fd());
            drop(gate_read);
            exec_workload(args)
        }
        pid => {
            drop(gate_read);
            Ok(Workload {
                pid,
                gate: Some(gate_write),
            })
        }
    }
}

/// Write one message to standard error and exit one forked child.
///
/// The helper runs only in a forked child. The helper writes the
/// message with `write` and ignores a write failure. The helper exits
/// with `libc::_exit`, so it does not run inherited `atexit`
/// handlers or flush inherited stdio buffers.
#[expect(
    unsafe_code,
    reason = "the function exits the forked child through libc"
)]
fn exit_child(code: i32, message: std::fmt::Arguments<'_>) -> ! {
    let line = format!("cakwe-agent: {message}\n");
    write_stderr(line.as_bytes());
    // SAFETY: `_exit` takes no pointers and never returns.
    unsafe { libc::_exit(code) };
}

/// Write bytes to standard error in one forked child.
///
/// The function ignores a write error.
#[expect(
    unsafe_code,
    reason = "the function writes to standard error through libc"
)]
fn write_stderr(mut bytes: &[u8]) {
    while !bytes.is_empty() {
        // SAFETY: `bytes` is a readable slice and `STDERR_FILENO`
        // stays open for the call.
        let count = unsafe { libc::write(libc::STDERR_FILENO, bytes.as_ptr().cast(), bytes.len()) };
        if count > 0 {
            bytes = &bytes[count.cast_unsigned()..];
            continue;
        }
        if count < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return;
    }
}

/// Redirect the standard descriptors and execute the workload.
///
/// The function never returns. An empty `args` list exits the child
/// with code 125. A NUL byte in an argument exits the child with
/// code 126. A failed exec exits the child with code 126 or 127.
#[expect(
    unsafe_code,
    reason = "the function replaces the child process through libc"
)]
fn exec_workload(args: &[String]) -> ! {
    let Some(program) = args.first() else {
        exit_child(
            125,
            format_args!("cannot execute the workload: the argument list is empty"),
        );
    };
    let arguments: Vec<CString> = match args
        .iter()
        .map(|argument| CString::new(argument.as_str()))
        .collect::<Result<Vec<CString>, _>>()
    {
        Ok(arguments) => arguments,
        Err(_) => {
            exit_child(
                126,
                format_args!("cannot execute `{program}`: an argument contains a NUL byte"),
            );
        }
    };
    let Some(executable) = arguments.first() else {
        exit_child(
            125,
            format_args!("cannot execute `{program}`: the argument list is empty"),
        );
    };
    setup_redirects();
    let mut pointers: Vec<*const c_char> = arguments
        .iter()
        .map(|argument| argument.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();

    // SAFETY: `executable` and every pointer in `pointers` come from
    // live `CString` values. The list ends with a null pointer.
    // `execvp` returns only on failure.
    let _failed = unsafe { libc::execvp(executable.as_ptr(), pointers.as_mut_ptr()) };

    let error = io::Error::last_os_error();
    let code = if error.raw_os_error() == Some(libc::ENOENT) {
        127
    } else {
        126
    };
    exit_child(code, format_args!("cannot execute `{program}`: {error}"));
}

/// Point the standard descriptors at the virtio ports.
///
/// The function reads `/sys/class/virtio-ports`. The port names
/// `krun-stdin`, `krun-stdout`, and `krun-stderr` select the
/// standard descriptor for each port. A missing ports directory or
/// a failed `dup2` exits the child with code 125.
fn setup_redirects() {
    let ports = match std::fs::read_dir("/sys/class/virtio-ports") {
        Ok(ports) => ports,
        Err(error) => {
            exit_child(
                125,
                format_args!("cannot open `/sys/class/virtio-ports`: {error}"),
            );
        }
    };
    for entry in ports.flatten() {
        let Ok(port_name) = std::fs::read_to_string(entry.path().join("name")) else {
            continue;
        };
        let name = port_name.trim_end_matches('\n');
        let (fd, read_only, target) = match name {
            "krun-stdin" => (libc::STDIN_FILENO, true, "stdin"),
            "krun-stdout" => (libc::STDOUT_FILENO, false, "stdout"),
            "krun-stderr" => (libc::STDERR_FILENO, false, "stderr"),
            _ => continue,
        };
        let device = format!("/dev/{}", entry.file_name().to_string_lossy());
        let mut options = std::fs::OpenOptions::new();
        if read_only {
            options.read(true);
        } else {
            options.write(true);
        }
        let Ok(port) = options.open(&device) else {
            continue;
        };
        let port_fd = port.as_raw_fd();
        if port_fd == fd {
            // The port opened directly onto the standard
            // descriptor. The drop must not close it.
            std::mem::forget(port);
            continue;
        }
        if let Err(error) = duplicate_fd(port_fd, fd) {
            exit_child(
                125,
                format_args!("cannot redirect `{name}` to {target}: {error}"),
            );
        }
    }
}

/// Duplicate the `source` descriptor onto the `target` descriptor.
///
/// # Errors
///
/// Returns an error when `dup2` fails.
#[expect(
    unsafe_code,
    reason = "the function duplicates one descriptor through libc"
)]
fn duplicate_fd(source: i32, target: i32) -> io::Result<()> {
    // SAFETY: `dup2` takes integer descriptor values and only changes
    // the descriptor table in this process. Both values stay valid
    // for the call.
    let result = unsafe { libc::dup2(source, target) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Wait until the workload child exits.
///
/// The function reaps every other child and keeps waiting. A
/// workload that exits normally gives its exit code. A workload
/// that ends by signal gives `128 + signal`. A wait with no
/// children left gives 125. An unexpected wait result logs the
/// error and gives 125. Only an interrupted wait retries.
fn wait_for_workload(child: i32) -> i32 {
    loop {
        match rustix::process::wait(rustix::process::WaitOptions::empty()) {
            Ok(Some((pid, status))) => {
                if pid.as_raw_pid() != child {
                    continue;
                }
                if let Some(code) = status.exit_status() {
                    return code;
                }
                if let Some(signal) = status.terminating_signal() {
                    return signal + 128;
                }
                return 125;
            }
            Ok(None) => {
                eprintln!(
                    "cakwe-agent: wait for the workload returned no child status: return failure code 125"
                );
                return 125;
            }
            Err(error) if error == rustix::io::Errno::INTR => continue,
            Err(error) if error == rustix::io::Errno::CHILD => return 125,
            Err(error) => {
                eprintln!(
                    "cakwe-agent: cannot wait for the workload: {error}: return failure code 125"
                );
                return 125;
            }
        }
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "the tests check known error replies")]
mod tests {
    use super::{
        CompletionResult, CompletionSignal, NetworkSetup, add_attribute, allocate_pipe,
        build_address_message, build_mtu_message, build_route_message, check_netlink_ack,
        duplicate_fd, exec_workload, exit_child, lease_is_finite, reap_child, wait_for_gate,
        wait_for_signal, wait_for_signal_with, wait_for_workload, wait_signal_handle,
        workload_args, write_gate, write_netlink_header,
    };
    use crate::guest_config::GuestConfig;
    use std::sync::{Mutex, MutexGuard};

    /// Serialize tests that fork child processes.
    static CHILD_LOCK: Mutex<()> = Mutex::new(());

    /// Hold the child process test lock.
    fn lock_children() -> MutexGuard<'static, ()> {
        CHILD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Run the empty workload path in one child process.
    fn empty_workload() -> ! {
        exec_workload(&[])
    }

    /// Run the NUL argument workload path in one child process.
    fn nul_workload() -> ! {
        let args = vec!["/bin/true\u{0}".to_owned()];
        exec_workload(&args)
    }

    /// Exit one child process through the child exit helper.
    fn failing_child() -> ! {
        exit_child(125, format_args!("test child failure"))
    }

    /// Run one child action and return its exit code and stderr text.
    #[expect(
        unsafe_code,
        reason = "the test forks and redirects the child through libc"
    )]
    fn capture_child(action: fn() -> !) -> (i32, String) {
        use std::io::Read as _;
        use std::os::fd::AsRawFd;

        let Ok((read, write)) = allocate_pipe() else {
            return (-1, "cannot create the test pipe".to_owned());
        };
        // SAFETY: the caller holds the child lock. The child redirects
        // its stderr, runs the action, and exits. The parent waits for
        // the child and reads the error pipe.
        let child = unsafe { libc::fork() };
        if child == 0 {
            drop(read);
            // SAFETY: `write` is open in the child and `STDERR_FILENO`
            // is a standard descriptor.
            let _duped = unsafe { libc::dup2(write.as_raw_fd(), libc::STDERR_FILENO) };
            drop(write);
            action();
        }
        assert!(child > 0, "the child fork failed: {child}");
        drop(write);
        let mut stderr = String::new();
        let mut file = std::fs::File::from(read);
        let read_result = file.read_to_string(&mut stderr);
        assert!(
            read_result.is_ok(),
            "cannot read the child stderr: {read_result:?}"
        );
        let pid = rustix::process::Pid::from_raw(child);
        let code = match rustix::process::waitpid(pid, rustix::process::WaitOptions::empty()) {
            Ok(Some((_, status))) => status.exit_status().unwrap_or(-1),
            _ => -1,
        };
        (code, stderr)
    }

    #[test]
    fn the_workload_gate_blocks_until_release() {
        use std::os::fd::AsRawFd;
        use std::sync::mpsc;
        use std::time::Duration;

        let (read, write) = allocate_pipe().unwrap();
        let (ready_tx, ready_rx) = mpsc::channel::<()>();
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let handle = std::thread::spawn(move || {
            let _sent = ready_tx.send(());
            wait_for_gate(read.as_raw_fd());
            drop(read);
            let _sent = done_tx.send(());
        });
        let ready = ready_rx.recv_timeout(Duration::from_secs(5));
        assert!(ready.is_ok(), "the gate reader did not start: {ready:?}");
        assert!(
            done_rx.try_recv().is_err(),
            "the workload must stay gated before release"
        );

        let written = write_gate(write.as_raw_fd(), &[1]);
        assert!(written.is_ok(), "the gate write failed: {written:?}");
        let done = done_rx.recv_timeout(Duration::from_secs(5));
        assert!(done.is_ok(), "the gate reader did not wake: {done:?}");
        let joined = handle.join();
        assert!(joined.is_ok(), "the gate reader thread failed");
    }

    #[test]
    fn the_network_completion_signal_waits_for_the_helper_byte() {
        use std::os::fd::AsRawFd;
        use std::sync::mpsc;
        use std::time::Duration;

        let (read, write) = allocate_pipe().unwrap();
        let (ready_tx, ready_rx) = mpsc::channel::<()>();
        let (done_tx, done_rx) = mpsc::channel::<bool>();
        let handle = std::thread::spawn(move || {
            let _sent = ready_tx.send(());
            let woke = matches!(
                wait_signal_handle(read).wait_with_timeout(Duration::from_secs(5)),
                Ok(CompletionResult::Signaled)
            );
            let _sent = done_tx.send(woke);
        });
        let ready = ready_rx.recv_timeout(Duration::from_secs(5));
        assert!(
            ready.is_ok(),
            "the completion reader did not start: {ready:?}"
        );
        assert!(
            done_rx.try_recv().is_err(),
            "the network setup must stay pending before the helper writes"
        );

        let written = write_gate(write.as_raw_fd(), &[1]);
        assert!(written.is_ok(), "the signal write failed: {written:?}");
        let done = done_rx.recv_timeout(Duration::from_secs(5));
        assert!(
            matches!(done, Ok(true)),
            "the completion reader did not wake: {done:?}"
        );
        let joined = handle.join();
        assert!(joined.is_ok(), "the completion reader thread failed");
    }

    #[test]
    fn the_network_completion_signal_ends_when_the_helper_closes_the_pipe() {
        use std::sync::mpsc;
        use std::time::Duration;

        let (read, write) = allocate_pipe().unwrap();
        let (ready_tx, ready_rx) = mpsc::channel::<()>();
        let (done_tx, done_rx) = mpsc::channel::<bool>();
        let handle = std::thread::spawn(move || {
            let _sent = ready_tx.send(());
            let woke = matches!(
                wait_signal_handle(read).wait_with_timeout(Duration::from_secs(5)),
                Ok(CompletionResult::Closed)
            );
            let _sent = done_tx.send(woke);
        });
        let ready = ready_rx.recv_timeout(Duration::from_secs(5));
        assert!(
            ready.is_ok(),
            "the completion reader did not start: {ready:?}"
        );
        assert!(
            done_rx.try_recv().is_err(),
            "the network setup must wait while the helper pipe stays open"
        );
        drop(write);
        let done = done_rx.recv_timeout(Duration::from_secs(5));
        assert!(
            matches!(done, Ok(true)),
            "the completion reader did not wake on close: {done:?}"
        );
        let joined = handle.join();
        assert!(joined.is_ok(), "the completion reader thread failed");
    }

    #[test]
    fn wait_for_signal_times_out_with_an_open_writer() {
        use std::os::fd::AsRawFd;
        use std::time::Duration;

        let (read, _write) = allocate_pipe().unwrap();
        let started = std::time::Instant::now();
        let result = wait_for_signal(read.as_raw_fd(), Duration::from_millis(100));
        let elapsed = started.elapsed();
        assert!(
            matches!(&result, Ok(CompletionResult::TimedOut)),
            "unexpected completion result: {result:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "the timeout took too long: {elapsed:?}"
        );
    }

    #[test]
    fn wait_for_signal_returns_success_for_a_completion_byte() {
        use std::os::fd::AsRawFd;
        use std::time::Duration;

        let (read, write) = allocate_pipe().unwrap();
        let written = write_gate(write.as_raw_fd(), &[1]);
        assert!(written.is_ok(), "the signal write failed: {written:?}");
        let result = wait_for_signal(read.as_raw_fd(), Duration::from_secs(1));
        assert!(
            matches!(&result, Ok(CompletionResult::Signaled)),
            "unexpected completion result: {result:?}"
        );
    }

    #[test]
    fn wait_for_signal_returns_closed_for_pipe_eof() {
        use std::os::fd::AsRawFd;
        use std::time::Duration;

        let (read, write) = allocate_pipe().unwrap();
        drop(write);
        let result = wait_for_signal(read.as_raw_fd(), Duration::from_secs(1));
        assert!(
            matches!(&result, Ok(CompletionResult::Closed)),
            "unexpected completion result: {result:?}"
        );
    }

    #[test]
    fn wait_for_signal_retries_an_interrupted_poll() {
        use std::io;
        use std::os::fd::AsRawFd;
        use std::time::Duration;

        let (read, write) = allocate_pipe().unwrap();
        let written = write_gate(write.as_raw_fd(), &[1]);
        assert!(written.is_ok(), "the signal write failed: {written:?}");
        let mut calls = 0_u32;
        let result = wait_for_signal_with(
            read.as_raw_fd(),
            Duration::from_secs(1),
            |poll_fd, _timeout_ms| {
                calls += 1;
                if calls == 1 {
                    return Err(io::Error::from_raw_os_error(libc::EINTR));
                }
                poll_fd.revents = libc::POLLIN;
                Ok(1)
            },
        );
        assert!(
            matches!(&result, Ok(CompletionResult::Signaled)),
            "unexpected completion result: {result:?}"
        );
        assert_eq!(calls, 2, "the interrupted poll did not retry");
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the test forks, pauses, and signals the helper through libc"
    )]
    fn the_network_setup_timeout_kills_and_reaps_the_helper() {
        use std::time::Duration;

        let _lock = lock_children();
        let (read, write) = allocate_pipe().unwrap();
        // SAFETY: the test holds the child lock. The child keeps the
        // pipe write end open and pauses until the parent kills it.
        let child = unsafe { libc::fork() };
        if child == 0 {
            drop(read);
            let _held_write = write;
            loop {
                // SAFETY: `pause` takes no pointers and only waits.
                let _paused = unsafe { libc::pause() };
            }
        }
        assert!(child > 0, "the helper fork failed: {child}");
        drop(write);
        let started = std::time::Instant::now();
        let setup = NetworkSetup {
            signal: Some(CompletionSignal::new(read)),
            child: Some(child),
        };
        setup.wait_with_timeout(Duration::from_millis(100));
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "the timeout took too long: {elapsed:?}"
        );
        // SAFETY: `child` is the helper pid from the fork above.
        let alive = unsafe { libc::kill(child, 0) };
        assert_eq!(alive, -1, "the helper must not stay alive");
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH),
            "the helper must be reaped"
        );
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the test forks, pauses, writes, and signals the helper through libc"
    )]
    fn the_renewer_closes_the_completion_pipe_before_the_helper_is_killed() {
        use std::io::Read as _;
        use std::net::{Ipv4Addr, UdpSocket};
        use std::os::fd::AsRawFd;
        use std::sync::mpsc;
        use std::time::Duration;

        struct ChildKiller(i32);

        impl Drop for ChildKiller {
            #[expect(unsafe_code, reason = "the cleanup kills the child through libc")]
            fn drop(&mut self) {
                // SAFETY: `self.0` is a child pid in this test.
                let _ = unsafe { libc::kill(self.0, libc::SIGKILL) };
            }
        }

        let _lock = lock_children();
        let (completion_read, completion_write) = allocate_pipe().unwrap();
        let (ready_read, ready_write) = allocate_pipe().unwrap();
        let lease = crate::dhcp::LeaseConfig {
            address: Ipv4Addr::new(192, 0, 2, 10),
            prefix_len: 24,
            routes: Vec::new(),
            mtu: 1500,
            lease_secs: 3600,
            server_id: Ipv4Addr::new(192, 0, 2, 1),
            renew_secs: 3600,
            rebind_secs: 3150,
        };
        // SAFETY: the test process has no thread that uses the helper
        // resources at this fork. The helper only forks the renewer,
        // writes one pid, and pauses.
        let helper = unsafe { libc::fork() };
        if helper == 0 {
            drop(completion_read);
            drop(ready_read);
            let Ok(socket) = UdpSocket::bind("127.0.0.1:0") else {
                // SAFETY: `_exit` takes no pointers and never returns.
                unsafe { libc::_exit(2) }
            };
            let Some(renewer) =
                super::spawn_renewer(socket, [0; 6], lease, Some(completion_write.as_raw_fd()))
            else {
                // SAFETY: `_exit` takes no pointers and never returns.
                unsafe { libc::_exit(3) }
            };
            let bytes = renewer.to_ne_bytes();
            // SAFETY: `bytes` is readable and `ready_write` stays open.
            let _written =
                unsafe { libc::write(ready_write.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
            loop {
                // SAFETY: `pause` takes no pointers and only waits.
                let _paused = unsafe { libc::pause() };
            }
        }
        assert!(helper > 0, "the helper fork failed: {helper}");
        let helper_killer = ChildKiller(helper);
        drop(completion_write);
        drop(ready_write);

        let mut ready = std::fs::File::from(ready_read);
        let mut bytes = [0_u8; 4];
        let read = ready.read_exact(&mut bytes);
        assert!(
            read.is_ok(),
            "the helper did not report the renewer: {read:?}"
        );
        let renewer = i32::from_ne_bytes(bytes);
        let renewer_killer = ChildKiller(renewer);

        // SAFETY: `helper` is the child pid from the fork above.
        let killed = unsafe { libc::kill(helper, libc::SIGKILL) };
        assert_eq!(
            killed, 0,
            "the helper must be killed before it writes status"
        );
        super::reap_child(helper);
        drop(helper_killer);

        let (done_tx, done_rx) = mpsc::channel::<()>();
        let handle = std::thread::spawn(move || {
            let _outcome =
                wait_signal_handle(completion_read).wait_with_timeout(Duration::from_secs(5));
            let _sent = done_tx.send(());
        });
        let done = done_rx.recv_timeout(Duration::from_secs(2));
        drop(renewer_killer);
        assert!(
            done.is_ok(),
            "the completion pipe must reach end-of-file without the renewer"
        );
        let joined = handle.join();
        assert!(joined.is_ok(), "the completion reader thread failed");
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the test forks, exits, and signals the child through libc"
    )]
    fn reap_child_reaps_an_exited_child_and_returns_on_a_missing_child() {
        use std::time::Duration;

        let _lock = lock_children();
        // SAFETY: the test holds the child lock. The child exits
        // immediately with `_exit`.
        let child = unsafe { libc::fork() };
        if child == 0 {
            // SAFETY: `_exit` takes no pointers and never returns.
            unsafe { libc::_exit(0) };
        }
        assert!(child > 0, "the child fork failed: {child}");
        reap_child(child);
        // SAFETY: `child` is the child pid from the fork above.
        let alive = unsafe { libc::kill(child, 0) };
        assert_eq!(alive, -1, "the child must be reaped");
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH),
            "the child must be gone"
        );
        let started = std::time::Instant::now();
        reap_child(child);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "reaping a missing child must not block"
        );
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the test forks and exits the child through libc"
    )]
    fn wait_for_workload_returns_the_exit_code() {
        let _lock = lock_children();
        // SAFETY: the test holds the child lock. The child exits
        // immediately with `_exit`.
        let child = unsafe { libc::fork() };
        if child == 0 {
            // SAFETY: `_exit` takes no pointers and never returns.
            unsafe { libc::_exit(7) };
        }
        assert!(child > 0, "the workload fork failed: {child}");
        assert_eq!(wait_for_workload(child), 7);
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the test forks, pauses, and signals the child through libc"
    )]
    fn wait_for_workload_returns_the_signal_code() {
        let _lock = lock_children();
        // SAFETY: the test holds the child lock. The child pauses until
        // the parent sends `SIGTERM`.
        let child = unsafe { libc::fork() };
        if child == 0 {
            loop {
                // SAFETY: `pause` takes no pointers and only waits.
                let _paused = unsafe { libc::pause() };
            }
        }
        assert!(child > 0, "the workload fork failed: {child}");
        // SAFETY: `child` is the workload pid from the fork above.
        let signaled = unsafe { libc::kill(child, libc::SIGTERM) };
        assert_eq!(signaled, 0, "cannot signal the workload child");
        assert_eq!(wait_for_workload(child), 128 + libc::SIGTERM);
    }

    #[test]
    fn wait_for_workload_returns_125_without_children() {
        use std::time::Duration;

        let _lock = lock_children();
        let started = std::time::Instant::now();
        let code = wait_for_workload(i32::MAX);
        assert_eq!(code, 125, "a missing child must give code 125");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "a missing child must not spin"
        );
    }

    #[test]
    fn exit_child_writes_the_message_and_exits_with_the_code() {
        let _lock = lock_children();
        let (code, stderr) = capture_child(failing_child);
        assert_eq!(code, 125, "stderr: {stderr:?}");
        assert_eq!(stderr, "cakwe-agent: test child failure\n");
    }

    #[test]
    fn exec_workload_exits_with_125_for_an_empty_argument_list() {
        let _lock = lock_children();
        let (code, stderr) = capture_child(empty_workload);
        assert_eq!(code, 125, "stderr: {stderr:?}");
        assert!(
            stderr.contains("the argument list is empty"),
            "unexpected stderr: {stderr:?}"
        );
    }

    #[test]
    fn exec_workload_exits_with_126_for_a_nul_argument() {
        let _lock = lock_children();
        let (code, stderr) = capture_child(nul_workload);
        assert_eq!(code, 126, "stderr: {stderr:?}");
        assert!(
            stderr.contains("an argument contains a NUL byte"),
            "unexpected stderr: {stderr:?}"
        );
    }

    #[test]
    fn duplicate_fd_reports_a_failed_duplicate() {
        let result = duplicate_fd(-1, libc::STDOUT_FILENO);
        assert!(
            matches!(&result, Err(error) if error.raw_os_error() == Some(libc::EBADF)),
            "unexpected duplicate result: {result:?}"
        );
    }

    #[test]
    fn workload_args_prefers_the_configuration_list() {
        let config = vec!["/bin/app".to_owned()];
        let command_line = vec!["/bin/sh".to_owned()];
        assert_eq!(workload_args(&config, &command_line), config);
    }

    #[test]
    fn workload_args_uses_the_command_line_list_next() {
        let command_line = vec!["/bin/app".to_owned(), "arg".to_owned()];
        assert_eq!(workload_args(&[], &command_line), command_line);
    }

    #[test]
    fn workload_args_falls_back_to_the_shell() {
        let config = GuestConfig::default();
        assert_eq!(workload_args(&config.args, &[]), vec!["/bin/sh".to_owned()]);
    }

    /// Build one acknowledgement reply buffer with errno `error`.
    fn ack_reply(error: i32) -> Vec<u8> {
        let mut buf = vec![0u8; 36];
        buf[0..4].copy_from_slice(&36u32.to_ne_bytes());
        buf[4..6].copy_from_slice(&(libc::NLMSG_ERROR as u16).to_ne_bytes());
        buf[16..20].copy_from_slice(&error.to_ne_bytes());
        buf
    }

    #[test]
    fn check_netlink_ack_accepts_a_success_reply() {
        let reply = ack_reply(0);
        assert!(
            check_netlink_ack(&reply, reply.len()).is_ok(),
            "input {reply:?}"
        );
    }

    #[test]
    fn check_netlink_ack_rejects_a_short_reply() {
        let reply = ack_reply(0);
        let error = check_netlink_ack(&reply, 10).unwrap_err();
        assert_eq!(error.to_string(), "the netlink reply is too short");
        let error = check_netlink_ack(&reply, reply.len() + 1).unwrap_err();
        assert_eq!(
            error.to_string(),
            "the netlink reply length exceeds the buffer"
        );
    }

    #[test]
    fn check_netlink_ack_rejects_a_wrong_reply_type() {
        let mut reply = ack_reply(0);
        reply[4..6].copy_from_slice(&20u16.to_ne_bytes());
        let error = check_netlink_ack(&reply, reply.len()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "expected a netlink acknowledgement, got type `20`"
        );
    }

    #[test]
    fn check_netlink_ack_maps_the_errno() {
        let reply = ack_reply(-101);
        let error = check_netlink_ack(&reply, reply.len()).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(101), "input {reply:?}");
    }

    #[test]
    fn check_netlink_ack_rejects_the_minimum_errno() {
        let reply = ack_reply(i32::MIN);
        let error = check_netlink_ack(&reply, reply.len()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "the netlink reply has an invalid error code"
        );
    }

    #[test]
    fn add_attribute_updates_the_length_and_aligns() {
        let mut buf = [0u8; 64];
        let mut msg_len = 28usize;
        add_attribute(&mut buf, &mut msg_len, 4, &[1, 2, 3]);
        assert_eq!(msg_len, 36, "input {buf:?}");
        assert_eq!(&buf[0..4], &36u32.to_ne_bytes(), "input {buf:?}");
        assert_eq!(&buf[28..30], &7u16.to_ne_bytes(), "input {buf:?}");
        assert_eq!(&buf[30..32], &4u16.to_ne_bytes(), "input {buf:?}");
        assert_eq!(&buf[32..35], &[1, 2, 3], "input {buf:?}");
        assert_eq!(buf[35], 0, "input {buf:?}");
    }

    #[test]
    fn add_attribute_zeroes_the_alignment_gap() {
        let mut buf = [0xffu8; 64];
        let mut msg_len = 29usize;
        add_attribute(&mut buf, &mut msg_len, 4, &[9]);
        assert_eq!(&buf[29..32], &[0, 0, 0], "input {buf:?}");
        assert_eq!(msg_len, 40, "input {buf:?}");
    }

    #[test]
    fn build_address_message_carries_the_address_in_network_order() {
        let lease = crate::dhcp::LeaseConfig {
            address: std::net::Ipv4Addr::new(192, 168, 127, 3),
            prefix_len: 24,
            routes: Vec::new(),
            mtu: 1500,
            lease_secs: 3600,
            server_id: std::net::Ipv4Addr::new(192, 168, 127, 1),
            renew_secs: 1800,
            rebind_secs: 3150,
        };
        let message = build_address_message(3, &lease);
        assert_eq!(&message[4..6], &20u16.to_ne_bytes(), "input {message:?}");
        assert_eq!(
            &message[6..8],
            &((libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_REPLACE)
                as u16)
                .to_ne_bytes(),
            "input {message:?}"
        );
        assert_eq!(message[17], 24, "input {message:?}");
        // IFA_LOCAL attribute data starts after the header, the
        // 8-byte body, and the 4-byte attribute header.
        assert_eq!(&message[28..32], &[192, 168, 127, 3], "input {message:?}");
    }

    #[test]
    fn build_route_message_carries_destination_and_gateway() {
        let route = crate::dhcp::Route4 {
            destination: std::net::Ipv4Addr::UNSPECIFIED,
            prefix_len: 0,
            gateway: Some(std::net::Ipv4Addr::new(192, 168, 127, 1)),
        };
        let message = build_route_message(3, &route);
        assert_eq!(&message[4..6], &24u16.to_ne_bytes(), "input {message:?}");
        assert_eq!(
            &message[6..8],
            &((libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_REPLACE)
                as u16)
                .to_ne_bytes(),
            "input {message:?}"
        );
        assert!(
            message.windows(4).any(|bytes| bytes == [192, 168, 127, 1]),
            "input {message:?}"
        );
    }

    #[test]
    fn build_mtu_message_carries_the_mtu_value() {
        let message = build_mtu_message(3, 1500);
        assert_eq!(&message[4..6], &16u16.to_ne_bytes(), "input {message:?}");
        assert!(
            message
                .windows(2)
                .any(|bytes| bytes == 1500u16.to_ne_bytes()),
            "input {message:?}"
        );
    }

    #[test]
    fn lease_is_finite_only_for_a_bounded_positive_lease() {
        let lease_with_secs = |lease_secs: u32| crate::dhcp::LeaseConfig {
            address: std::net::Ipv4Addr::new(192, 168, 127, 3),
            prefix_len: 24,
            routes: Vec::new(),
            mtu: 1500,
            lease_secs,
            server_id: std::net::Ipv4Addr::new(192, 168, 127, 1),
            renew_secs: 1800,
            rebind_secs: 3150,
        };
        assert!(lease_is_finite(&lease_with_secs(3600)));
        assert!(!lease_is_finite(&lease_with_secs(0)));
        assert!(!lease_is_finite(&lease_with_secs(u32::MAX)));
    }

    #[test]
    fn write_netlink_header_writes_each_field() {
        let mut buf = [0u8; 64];
        write_netlink_header(&mut buf, 28, 20, 0x401);
        assert_eq!(&buf[0..4], &28u32.to_ne_bytes(), "input {buf:?}");
        assert_eq!(&buf[4..6], &20u16.to_ne_bytes(), "input {buf:?}");
        assert_eq!(&buf[6..8], &0x401u16.to_ne_bytes(), "input {buf:?}");
        assert_eq!(&buf[8..12], &1u32.to_ne_bytes(), "input {buf:?}");
        let pid = rustix::process::getpid().as_raw_pid();
        assert_eq!(
            &buf[12..16],
            &pid.cast_unsigned().to_ne_bytes(),
            "input {buf:?}"
        );
    }
}
