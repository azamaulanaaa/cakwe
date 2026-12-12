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
//! controlling-terminal ioctl, the fork, the exec, the stdio
//! redirects, the loopback ioctl, and the sync and reboot calls
//! in this file.
//!
//! The personality does not read `KRUN_INIT`. The host never sets
//! `KRUN_INIT`. The personality does not set the hostname. The
//! personality does not apply rlimits. The personality does not
//! switch the working directory. The personality mounts no tmpfs
//! from the configuration. The host sets none of these today.
//! The personality does not report the exit code to the virtiofs
//! device. The block-root delivery makes that report a no-op.
//! DHCP on the guest network interface lands in a later cycle.
#![allow(unsafe_code)]

use std::ffi::{CString, c_char};
use std::io;
use std::os::fd::{AsRawFd, IntoRawFd};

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
/// it. The function binds the control server. The function forks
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

    bring_up_loopback();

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
fn workload_args(config_args: &[String], command_line_args: &[String]) -> Vec<String> {
    if !config_args.is_empty() {
        return config_args.to_vec();
    }
    if !command_line_args.is_empty() {
        return command_line_args.to_vec();
    }
    vec!["/bin/sh".to_owned()]
}

/// Bring up the loopback interface.
///
/// A failed socket or ioctl is silent. The guest still boots
/// without a loopback route.
fn bring_up_loopback() {
    // SAFETY: the request buffer lives for the ioctl call. The
    // name copy fits the fixed-size name field. The socket closes
    // before the function returns.
    unsafe {
        let socket = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        if socket < 0 {
            return;
        }
        let mut request: libc::ifreq = std::mem::zeroed();
        let name = b"lo\0";
        std::ptr::copy_nonoverlapping(
            name.as_ptr().cast::<libc::c_char>(),
            request.ifr_name.as_mut_ptr(),
            name.len(),
        );
        request.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
        let _flags = libc::ioctl(socket, libc::SIOCSIFFLAGS as _, &request);
        let _closed = libc::close(socket);
    }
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
mod tests {
    use super::workload_args;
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
}
