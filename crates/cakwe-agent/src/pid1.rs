//! The PID 1 personality of the agent.
//!
//! The kernel runs this binary as PID 1 only when the host sets
//! `init=/init.krun` and supplies this binary as the init program.
//! The worker supplies this binary as the init program. The worker
//! sets `init=/init.krun` at boot.
//!
//! This module is the one place in this crate with unsafe code.
//! The crate lint set denies unsafe code. The inner attribute
//! below turns that deny off for this file only. Audit scope:
//! the stdio constructor, the environment application, the
//! controlling-terminal ioctl, the interface ioctls, the
//! device-bound socket option, the netlink socket and messages,
//! the renewer fork, the workload fork, the exec, the stdio
//! redirects, and the sync and reboot calls in this file.
//!
//! The personality does not read `KRUN_INIT`. The host never sets
//! `KRUN_INIT`. The personality does not set the hostname. The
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
//! still installed. The child does not rediscover.
#![allow(unsafe_code)]

use std::ffi::{CString, c_char};
use std::io::{self, Read as _};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};

use krun_init_common::server::Server;

use crate::mounts;

/// Ensure that stdin, stdout, and stderr are open.
///
/// The kernel hands init closed standard descriptors when the
/// console is not registered yet at the exec. Rust std aborts on
/// closed standard descriptors before `main` runs. The constructor
/// runs before `main`. The constructor opens the console. The
/// constructor opens `/dev/null` when the console open fails. The
/// constructor duplicates the open descriptor onto each closed
/// standard descriptor.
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
/// it. The function sets up the guest network. The function binds
/// the control server. The function forks
/// the workload. The function starts the control server with the
/// workload pid. The function reaps children until the workload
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

    setup_network(&config);

    let args = workload_args(&config.args, &command_line_args());
    let port = config
        .control_vsock_port
        .unwrap_or(krun_init_common::control::DEFAULT_VSOCK_PORT);
    let server = match Server::bind(port) {
        Ok(server) => Some(server),
        Err(error) => {
            eprintln!("cakwe-agent: cannot bind the control server on port `{port}`: {error}");
            None
        }
    };

    let child = match fork_workload(&args) {
        Ok(child) => child,
        Err(error) => {
            eprintln!("cakwe-agent: cannot fork the workload: {error}");
            return Ok(125);
        }
    };
    if let Some(server) = server
        && let Err(error) = server.start(child)
    {
        eprintln!("cakwe-agent: cannot start the control server: {error}");
    }

    Ok(wait_for_workload(child))
}

/// Apply the selected configuration environment entries.
///
/// The caller reads the current environment with `std::env::var`.
/// A name with a non-Unicode value counts as unset.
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
/// A failure before the address add leaves no configuration. A
/// failure during the apply can leave the address and earlier
/// routes installed.
fn setup_network(config: &crate::guest_config::GuestConfig) {
    set_interface_up("lo");
    if !config.dhcp {
        return;
    }
    if let Err(error) = configure_dhcp() {
        eprintln!("cakwe-agent: DHCP configuration for `eth0` failed: {error}");
    }
}

/// Run DHCP on `eth0` and apply the lease.
///
/// # Errors
///
/// Returns an error when the hardware address read, the DHCP
/// socket setup, the transaction, or a netlink apply step fails.
fn configure_dhcp() -> io::Result<()> {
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
        spawn_renewer(socket, mac, lease);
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
/// PID 1 reaps the child when it exits. The parent copy of the
/// socket drops when this function returns. The child is the
/// sole owner of the bound socket after the fork. A failed fork
/// only loses the renewal. The lease still expires on schedule.
fn spawn_renewer(socket: std::net::UdpSocket, mac: [u8; 6], lease: crate::dhcp::LeaseConfig) {
    // SAFETY: no thread runs at this point. The caller runs single
    // threaded before the control bind and before the workload
    // fork. The child only calls the renew loop below. Allocations
    // in the child are safe for the same reason as the workload
    // fork. The calling thread holds no allocator, environment,
    // or stderr lock at the fork call.
    let pid = unsafe { libc::fork() };
    match pid {
        0 => {
            let _caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                renew_loop(&socket, mac, lease);
            }));
            // SAFETY: `_exit` takes no pointers and never returns.
            unsafe { libc::_exit(0) };
        }
        -1 => eprintln!(
            "cakwe-agent: cannot fork the DHCP renewer: {}",
            io::Error::last_os_error()
        ),
        _ => {}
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
/// `args` must be non-empty. The caller guarantees the
/// precondition through [`workload_args`]. The child never
/// returns from this function. The child redirects the standard
/// descriptors and executes the workload. A missing virtio-ports
/// directory exits the child with code 125. A failed exec exits
/// the child with code 126 or 127.
///
/// # Errors
///
/// Returns an error when the fork fails.
///
/// # Panics
///
/// The child exec path indexes the first argument. An empty
/// `args` list panics in the child.
fn fork_workload(args: &[String]) -> io::Result<i32> {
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
        0 => exec_workload(args),
        pid => Ok(pid),
    }
}

/// Redirect the standard descriptors and execute the workload.
///
/// The function never returns.
///
/// # Panics
///
/// The function panics when `args` is empty. The caller resolves an
/// empty list to `/bin/sh` before the fork.
fn exec_workload(args: &[String]) -> ! {
    setup_redirects();

    let program = &args[0];
    let arguments: Vec<CString> = match args
        .iter()
        .map(|argument| CString::new(argument.as_str()))
        .collect::<Result<Vec<CString>, _>>()
    {
        Ok(arguments) => arguments,
        Err(_) => {
            eprintln!("cakwe-agent: cannot execute `{program}`: an argument contains a NUL byte");
            std::process::exit(126);
        }
    };
    let mut pointers: Vec<*const c_char> = arguments
        .iter()
        .map(|argument| argument.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();

    // SAFETY: `program` and every pointer in `pointers` come from
    // live `CString` values. The list ends with a null pointer.
    // `execvp` returns only on failure.
    let _failed = unsafe { libc::execvp(arguments[0].as_ptr(), pointers.as_mut_ptr()) };

    let error = io::Error::last_os_error();
    eprintln!("cakwe-agent: cannot execute `{program}`: {error}");
    let code = if error.raw_os_error() == Some(libc::ENOENT) {
        127
    } else {
        126
    };
    std::process::exit(code);
}

/// Point the standard descriptors at the virtio ports.
///
/// The function reads `/sys/class/virtio-ports`. The port names
/// `krun-stdin`, `krun-stdout`, and `krun-stderr` select the
/// standard descriptor for each port. A missing ports directory
/// exits the child with code 125.
fn setup_redirects() {
    let ports = match std::fs::read_dir("/sys/class/virtio-ports") {
        Ok(ports) => ports,
        Err(error) => {
            eprintln!("cakwe-agent: cannot open `/sys/class/virtio-ports`: {error}");
            std::process::exit(125);
        }
    };
    for entry in ports.flatten() {
        let Ok(port_name) = std::fs::read_to_string(entry.path().join("name")) else {
            continue;
        };
        let (fd, read_only) = match port_name.trim_end_matches('\n') {
            "krun-stdin" => (libc::STDIN_FILENO, true),
            "krun-stdout" => (libc::STDOUT_FILENO, false),
            "krun-stderr" => (libc::STDERR_FILENO, false),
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
        // SAFETY: `port_fd` is open. `fd` is a stdio descriptor.
        let _duped = unsafe { libc::dup2(port_fd, fd) };
    }
}

/// Wait until the workload child exits.
///
/// The function reaps every other child and keeps waiting. A
/// workload that exits normally gives its exit code. A workload
/// that ends by signal gives `128 + signal`. A wait with no
/// children left gives 125.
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
            Ok(None) => continue,
            Err(error) if error.raw_os_error() == rustix::io::Errno::CHILD.raw_os_error() => {
                return 125;
            }
            Err(_) => continue,
        }
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "the tests check known error replies")]
mod tests {
    use super::{
        add_attribute, build_address_message, build_mtu_message, build_route_message,
        check_netlink_ack, lease_is_finite, workload_args, write_netlink_header,
    };
    use crate::guest_config::GuestConfig;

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
