//! The supervised VMM worker process.
//!
//! The parent re-execs the current binary with `WORKER_ENV` set. The worker
//! reads a serialized [`VmConfig`] from `CONFIG_ENV`, drives libkrun, and
//! reads `pause`/`resume` commands from stdin. A command line is limited
//! to [`MAX_COMMAND_BYTES`] bytes. A longer line is discarded through its
//! newline and ignored.
//!
//! The worker reports startup through the file named by `STATUS_ENV`. The
//! parent reads that file while it waits for the worker, so a setup failure
//! returns at once instead of burning the control timeout.

use std::io::{BufRead, ErrorKind, Write as _};
#[cfg(unix)]
use std::os::fd::AsFd;
#[cfg(windows)]
use std::os::windows::io::AsHandle;
use std::path::Path;

use crate::config::VmConfig;
use crate::control::Control;
use crate::vm::WorkerError;
use krun::{
    BlockDevice, ConsoleDevice, DeviceManager as _, DiskFormat, FsDevice, FsOverlay,
    MmioDeviceManager, NetDevice, NetFlags, Payload, TsiFlags, VmmBuilder, VmmHandle, VsockDevice,
};

/// A result with [`WorkerError`] as the error type.
type Result<T> = std::result::Result<T, WorkerError>;

/// The environment variable that selects worker mode.
pub(crate) const WORKER_ENV: &str = "CAKWE_VM_WORKER";

/// The environment variable that names the worker configuration file.
pub(crate) const CONFIG_ENV: &str = "CAKWE_VM_CONFIG";

/// The environment variable that names the startup status file.
pub(crate) const STATUS_ENV: &str = "CAKWE_VM_STATUS";

/// The largest status line the worker writes.
const MAX_STATUS_CHARS: usize = 1024;

/// The largest command line the worker accepts from the parent.
///
/// The cap counts line bytes without the line terminator. A longer line
/// is discarded through its newline and ignored. The longest valid
/// command is `resume`, so 64 bytes keep the buffer small and leave
/// room for surrounding whitespace.
const MAX_COMMAND_BYTES: usize = 64;

/// The vsock CID for a single-job VM.
const VSOCK_CID: u64 = 3;

/// The device name for the root disk.
const ROOT_DEVICE: &str = "/dev/vda";

/// The guest init path inside the initial root.
const INIT_PATH: &str = "/init.cakwe";

/// The kernel command line argument that selects the guest init.
const KERNEL_INIT_ARG: &str = "init=/init.cakwe";

/// Return `true` when the current process should run as a worker.
pub fn is_worker() -> bool {
    std::env::var_os(WORKER_ENV).is_some()
}

/// Run the worker mode selected by [`is_worker`].
///
/// The function reads the configuration file named by `CONFIG_ENV`, boots
/// the VM, and runs until it exits. Startup failures are written to the status
/// file before the error is returned.
///
/// libkrun reports some setup failures by panicking instead of returning
/// an error (for example, creating the KVM object when `/dev/kvm` is
/// unusable). Those panics are caught and reported through the same
/// status file as a typed startup failure, so the parent sees the cause
/// instead of a bare process exit.
/// # Errors
///
/// Returns [`crate::WorkerError::MissingWorkerConfig`] when the config path is missing.
/// Returns [`crate::WorkerError::Io`] when the config file cannot be read.
/// Returns [`crate::WorkerError::Config`] when the config file is not valid JSON.
/// Returns [`crate::WorkerError::WorkerStartup`] when libkrun panics during setup.
/// Returns the validation and startup errors from the worker run.
pub fn worker_main() -> std::result::Result<(), WorkerError> {
    match worker_start() {
        Ok(()) => Ok(()),
        Err(error) => {
            report(&format!("failed {}: {error}", error.code()));
            Err(error)
        }
    }
}

/// Read the configuration and run the worker.
fn worker_start() -> Result<()> {
    let path = std::env::var_os(CONFIG_ENV).ok_or(WorkerError::MissingWorkerConfig)?;
    let bytes = std::fs::read(path)?;
    let config: VmConfig = serde_json::from_slice(&bytes)?;

    catch_startup_panic(|| run(config))
}

/// Run `work`, converting a libkrun panic into a typed startup failure.
///
/// The panic is reported with code `vm.krun`, the same code the worker
/// uses for errors returned from libkrun calls, and its message text is
/// kept in the report. The worker process exits right after reporting,
/// so unwinding through half-built VMM state cannot leak into a later
/// run: this process only ever builds one VM.
///
/// Recent Rust versions give `panic!` an opaque payload type that cannot
/// be downcast to `&str`/`String`, so the message is captured through a
/// panic hook installed on first use: the hook records the panic message
/// for the panicking thread, then chains to the previous hook so the
/// usual stderr report (and test output) is unchanged.
fn catch_startup_panic(work: impl FnOnce() -> Result<()>) -> Result<()> {
    install_panic_capture();
    LAST_PANIC_MESSAGE.with(|slot| *slot.borrow_mut() = None);
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)) {
        Ok(result) => result,
        Err(_) => Err(WorkerError::WorkerStartup {
            code: "vm.krun".to_owned(),
            message: format!(
                "libkrun panicked during VM startup: {}",
                LAST_PANIC_MESSAGE
                    .with(|slot| slot.borrow_mut().take())
                    .unwrap_or_else(|| "unknown panic payload".to_owned())
            ),
        }),
    }
}

// The last panic message recorded on this thread by the capture hook.
thread_local! {
    static LAST_PANIC_MESSAGE: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

/// Install the panic-message capture hook exactly once per process.
fn install_panic_capture() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            // The Display form is `panicked at <location>:\n<message>`;
            // keep only the message. Parsing the rendered form instead
            // of `payload_as_str` (stable in 1.91) keeps the crate's
            // 1.89 MSRV.
            let rendered = info.to_string();
            let message = match rendered.split_once(":\n") {
                Some((_, message)) => message.to_owned(),
                None => rendered,
            };
            LAST_PANIC_MESSAGE.with(|slot| *slot.borrow_mut() = Some(message));
            previous(info);
        }));
    });
}

/// Build and run the VMM on the current thread.
fn run(config: VmConfig) -> Result<()> {
    config.validate()?;
    let agent_bin = config
        .agent_bin
        .as_deref()
        .ok_or(WorkerError::Validation(crate::ConfigError::MissingAgentBin))?;
    let agent = read_agent(agent_bin)?;

    // Windows worker logging. Libkrun writes log records to stderr.
    // The parent sends the worker stderr to the guest console file.
    // The default level is Error. A caller sets `RUST_LOG=debug` in
    // the environment to get libkrun debug records (for example vCPU
    // exit handling) in that file when a boot fails. The guest boot
    // log is enabled with `loglevel=8` in `apply_init`. Upstream
    // libkrun gates `init_log` behind its `ffi` feature at this
    // revision. This code sets the same logging defaults with
    // `env_logger` directly.
    #[cfg(windows)]
    let _ = env_logger::Builder::from_env(
        env_logger::Env::new()
            .default_filter_or("error")
            .default_write_style_or("never"),
    )
    .format_timestamp_micros()
    .try_init();

    let socket = match &config.control {
        Control::UnixSocket(path) => path.as_path(),
    };
    let idle: Vec<&str> = config.idle.iter().map(String::as_str).collect();

    let mut payload = Payload::load_krunfw()?;
    // On aarch64 Linux the guest boots fast and quietly: the default
    // cmdline carries `quiet`, and early output goes nowhere (the virtio
    // console registers late), so a boot hang or panic leaves an empty
    // console tail. Raise the log level for every boot, and register the
    // PL011 serial console below for pre-console output.
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    payload.append_cmdline("loglevel=8");
    // The vsock device carries the guest control channel only. Guest
    // networking goes through the virtio-net device below, backed by
    // the supervisor-spawned network proxy.
    let network_socket = config.network_socket.as_deref();
    let mut vsock = VsockDevice::new(VSOCK_CID, TsiFlags::empty())?;

    let guest_config = guest_config_json(&idle, &config.dns_servers, network_socket.is_some())?;

    let mut overlay = FsOverlay::new();
    add_mount_points(&mut overlay)?;
    apply_init(
        &mut overlay,
        &mut payload,
        &mut vsock,
        &guest_config,
        socket,
        &agent,
    )?;

    let mut init_fs = FsDevice::new_null("/dev/root")?;
    init_fs.set_overlay(overlay);

    let root = BlockDevice::new("vda", &config.root_disk, DiskFormat::Qcow2)?;
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();

    let mut devices = MmioDeviceManager::new();
    devices.add(init_fs);
    devices.add(root);

    for disk in &config.disks {
        let mut device = BlockDevice::new(disk.id(), disk.path(), DiskFormat::Qcow2)?;
        device.set_read_only(disk.is_read_only());
        devices.add(device);
    }

    let mut console = ConsoleDevice::builder();
    #[cfg(unix)]
    console.add_default_console(None, Some(stdout.as_fd()), Some(stderr.as_fd()))?;
    #[cfg(windows)]
    console.add_default_console(None, Some(stdout.as_handle()), Some(stderr.as_handle()))?;
    let console = console.build()?;

    devices.add(console);
    devices.add(vsock);

    if let Some(net_path) = network_socket {
        let mac = guest_mac(
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos() as u64),
        );
        #[cfg(windows)]
        let net = NetDevice::new_unixstream_path("net0", net_path, mac, 0, NetFlags::empty())?;
        #[cfg(not(windows))]
        let net = NetDevice::new_unixgram_path("net0", net_path, mac, 0, NetFlags::VFKIT)?;
        devices.add(net);
    }

    let mut vmm_builder = VmmBuilder::new();
    vmm_builder
        .vcpus(config.vcpus)?
        .ram_mib(config.memory_mib)?
        .payload(payload)
        .devices(devices);
    // Register the aarch64 PL011 serial console fed by the same stdout
    // as the virtio console. libkrun adds `earlycon=pl011,mmio32,<addr>`
    // to the cmdline, so guest output from the first instructions lands
    // in the console stream instead of vanishing before hvc0 registers.
    // The primary console stays hvc0; step output is unchanged.
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    vmm_builder.add_serial_console(None, Some(stdout.as_fd()))?;
    let vmm = vmm_builder.build()?;

    let handle = vmm.handle()?;
    let _command_thread = std::thread::Builder::new()
        .name("cakwe-vm-command".to_owned())
        .spawn(move || command_loop(handle))
        .map_err(WorkerError::Io)?;
    report("ready");

    match vmm.run_and_exit() {
        Ok(never) => match never {},
        Err(error) => Err(error.into()),
    }
}

/// The VMM operations the parent can request.
///
/// Pause and resume are fire-and-forget. A failure is reported on
/// stderr. The command loop keeps running.
trait VmmControl {
    fn pause(&mut self);
    fn resume(&mut self);
}

impl VmmControl for VmmHandle {
    fn pause(&mut self) {
        if let Err(error) = VmmHandle::pause(self) {
            eprintln!("cakwe-vm worker: failed to pause the VM: {error}");
        }
    }

    fn resume(&mut self) {
        if let Err(error) = VmmHandle::resume(self) {
            eprintln!("cakwe-vm worker: failed to resume the VM: {error}");
        }
    }
}

/// Why the command loop stopped.
#[derive(Debug, PartialEq, Eq)]
enum End {
    /// The parent closed the command pipe.
    SupervisorGone,
    /// The command pipe could not be read.
    ReadFailed,
}

/// One command line read from the parent.
enum CommandLine {
    /// A line within the size cap.
    Complete,
    /// A line past the size cap that was discarded through its newline.
    Oversized,
    /// The pipe reached end of file at the start of a line.
    Eof,
}

/// Apply commands until the parent closes the pipe.
///
/// Unknown command lines are ignored. A line longer than
/// [`MAX_COMMAND_BYTES`] bytes is discarded through its newline and
/// ignored. A line at end of file without a newline is still applied.
/// The parent is the same binary, so a known command set reaches this
/// loop.
fn drive(reader: &mut impl BufRead, control: &mut impl VmmControl) -> End {
    let mut line = Vec::with_capacity(MAX_COMMAND_BYTES);
    loop {
        match read_command_line(reader, &mut line) {
            Ok(CommandLine::Complete) => match std::str::from_utf8(&line) {
                Ok(text) => match text.trim() {
                    "pause" => control.pause(),
                    "resume" => control.resume(),
                    _ => {}
                },
                Err(_) => return End::ReadFailed,
            },
            Ok(CommandLine::Oversized) => {}
            Ok(CommandLine::Eof) => return End::SupervisorGone,
            Err(_) => return End::ReadFailed,
        }
    }
}

/// Read one bounded command line from `reader` into `line`.
///
/// The function fills at most [`MAX_COMMAND_BYTES`] bytes. A longer line
/// stays oversized until its newline or end of file. An interrupted read
/// retries without clearing the partial line or the oversized state.
fn read_command_line(
    reader: &mut impl BufRead,
    line: &mut Vec<u8>,
) -> std::io::Result<CommandLine> {
    line.clear();
    let mut oversized = false;
    loop {
        let available = match reader.fill_buf() {
            Ok(available) => available,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if available.is_empty() {
            return Ok(if oversized {
                CommandLine::Oversized
            } else if line.is_empty() {
                CommandLine::Eof
            } else {
                CommandLine::Complete
            });
        }
        let newline = available.iter().position(|&byte| byte == b'\n');
        let content_len = newline.unwrap_or(available.len());
        let total_len = available.len();
        if !oversized {
            if line.len().saturating_add(content_len) > MAX_COMMAND_BYTES {
                oversized = true;
                line.clear();
            } else {
                line.extend_from_slice(&available[..content_len]);
            }
        }
        match newline {
            Some(index) => {
                reader.consume(index + 1);
                return Ok(if oversized {
                    CommandLine::Oversized
                } else {
                    CommandLine::Complete
                });
            }
            None => reader.consume(total_len),
        }
    }
}

/// Directories the guest init creates before it pivots to the block root.
///
/// A null virtiofs device rejects `mkdir` with `ENOSYS`, so these mount points
/// must already exist in the overlay. Without them the init fails at its first
/// `create_dir_all("/dev")` and the VM never reaches the control socket.
const INIT_MOUNT_POINTS: [&str; 4] = ["dev", "proc", "sys", "newroot"];

/// Add the directories the guest init expects on the initial root.
fn add_mount_points(overlay: &mut FsOverlay<'_>) -> Result<()> {
    for dir in INIT_MOUNT_POINTS {
        overlay.add_dir(dir.as_bytes(), 0o040_755)?;
    }
    Ok(())
}

/// Read the guest agent file and reject an empty file.
///
/// # Errors
///
/// Returns [`WorkerError::ReadAgent`] when the file cannot be read.
/// Returns [`WorkerError::EmptyAgent`] when the file is empty.
fn read_agent(path: &Path) -> Result<Vec<u8>> {
    let bytes = std::fs::read(path).map_err(|source| WorkerError::ReadAgent {
        path: path.to_path_buf(),
        source,
    })?;
    if bytes.is_empty() {
        return Err(WorkerError::EmptyAgent(path.to_path_buf()));
    }
    Ok(bytes)
}

/// Apply the guest init to the initial root.
///
/// The function maps the control vsock port to the host socket. On
/// a Windows host, libkrun's vsock proxy binds that socket with
/// WinSock AF_UNIX. The function adds the guest agent bytes at
/// [`INIT_PATH`]. The function adds the guest configuration file.
/// The function appends the init kernel argument. A Windows host
/// also gets `loglevel=8` for the guest boot log. The default
/// `quiet` cmdline hides early boot failures.
fn apply_init<'a>(
    overlay: &mut FsOverlay<'a>,
    payload: &mut Payload,
    vsock: &mut VsockDevice,
    guest_config: &'a [u8],
    socket: &Path,
    agent: &'a [u8],
) -> Result<()> {
    vsock.add_unix_port(cakwe_protocol::DEFAULT_VSOCK_PORT, socket, true);
    overlay.add_file(INIT_PATH.as_bytes(), agent, 0o755, true)?;
    overlay.add_file(b"/.cakwe_config.json", guest_config, 0o644, true)?;
    payload.append_cmdline(KERNEL_INIT_ARG);
    #[cfg(windows)]
    payload.append_cmdline("loglevel=8");
    Ok(())
}

/// Build the guest config JSON for the worker path.
///
/// The JSON sets the workload as the process args. The JSON sets
/// the root disk remount env for `/dev/vda` with ext4. The JSON
/// sets the control server on the default vsock port. The guest
/// init binds the control server. When the server list is not
/// empty, the JSON adds the servers as one env entry. When `dhcp`
/// is `true`, the JSON sets `dhcp` to `true`.
fn guest_config_json(
    idle: &[&str],
    dns_servers: &[std::net::IpAddr],
    dhcp: bool,
) -> Result<Vec<u8>> {
    let mut env = vec![
        format!("CAKWE_BLOCK_ROOT_DEVICE={ROOT_DEVICE}"),
        "CAKWE_BLOCK_ROOT_FSTYPE=ext4".to_owned(),
    ];
    if !dns_servers.is_empty() {
        let joined = dns_servers
            .iter()
            .map(std::net::IpAddr::to_string)
            .collect::<Vec<_>>()
            .join(",");
        env.push(format!("CAKWE_DNS_SERVERS={joined}"));
    }
    let mut json = serde_json::json!({
        "process": {
            "args": idle,
            "env": env,
        },
    });
    json["control_server"] = serde_json::json!({
        "vsock_port": cakwe_protocol::DEFAULT_VSOCK_PORT,
    });
    if dhcp {
        json["dhcp"] = serde_json::json!(true);
    }
    Ok(serde_json::to_vec(&json)?)
}

/// Read pause/resume commands from the parent.
///
/// The parent owns the write end of the command pipe for the worker's whole
/// life. When it dies, the read returns EOF. The worker must not outlive its
/// supervisor: an orphan would keep guest RAM, vCPUs, and disk descriptors
/// alive forever, so the process exits instead.
fn command_loop(mut handle: VmmHandle) {
    let mut reader = std::io::BufReader::new(std::io::stdin());
    let end = drive(&mut reader, &mut handle);

    match end {
        End::SupervisorGone => {
            eprintln!("cakwe-vm worker: the supervisor closed the command pipe, stopping the VM");
            std::process::exit(0);
        }
        End::ReadFailed => {
            eprintln!("cakwe-vm worker: the command pipe could not be read, stopping the VM");
            std::process::exit(1);
        }
    }
}

/// Write one status line to the parent, best effort.
fn report(line: &str) {
    let Some(path) = std::env::var_os(STATUS_ENV) else {
        return;
    };
    let _ = write_status(Path::new(&path), line);
}

/// Replace the status file with one line.
///
/// The parent reads the file until it sees the trailing newline, so a partial
/// write is never mistaken for the final status.
fn write_status(path: &Path, line: &str) -> std::io::Result<()> {
    let text = status_line(line);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)?;
    file.write_all(text.as_bytes())?;
    file.flush()
}

/// Return `line` as one bounded, single-line status line.
fn status_line(line: &str) -> String {
    let mut text: String = line
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(MAX_STATUS_CHARS)
        .collect();
    text.push('\n');
    text
}

/// Build the guest network address from a process id and a nonce.
///
/// The first three bytes stay fixed. The local bit in the first byte is
/// set. The address is locally administered unicast. The last three
/// bytes mix the process id and the nonce. Two VMs then do not share an
/// address in the common case. The proxy keys its address lease by
/// this value.
fn guest_mac(pid: u32, nonce: u64) -> [u8; 6] {
    let mixed = nonce ^ u64::from(pid).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mixed = mixed ^ (mixed >> 32);
    [
        0x5a,
        0x94,
        0xef,
        (mixed & 0xff) as u8,
        ((mixed >> 8) & 0xff) as u8,
        ((mixed >> 16) & 0xff) as u8,
    ]
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::{BufReader, Cursor, Read};

    use super::*;

    struct Recorder {
        commands: Vec<&'static str>,
    }

    impl VmmControl for Recorder {
        fn pause(&mut self) {
            self.commands.push("pause");
        }

        fn resume(&mut self) {
            self.commands.push("resume");
        }
    }

    #[test]
    fn guest_mac_prefix_is_local_unicast() {
        let mac = guest_mac(1234, 987_654_321);
        assert_eq!(&mac[..3], &[0x5a, 0x94, 0xef], "the prefix stays fixed");
        assert_eq!(mac[0] & 0x03, 0x02, "the local unicast bits must be set");
    }

    #[test]
    fn guest_mac_varies_with_process_and_nonce() {
        assert_ne!(
            guest_mac(1234, 987_654_321),
            guest_mac(1234, 987_654_322),
            "the nonce must change the address"
        );
        assert_ne!(
            guest_mac(1, 7),
            guest_mac(2, 7),
            "the process id must change the address"
        );
    }

    #[test]
    fn overlay_accepts_the_init_mount_points() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let mut overlay = FsOverlay::new();
        add_mount_points(&mut overlay)?;
        for directory in INIT_MOUNT_POINTS {
            let probe = format!("{directory}/probe");
            overlay.add_file(probe.as_bytes(), b"", 0o644, false)?;
        }
        Ok(())
    }

    #[test]
    fn reads_the_agent_file_and_rejects_missing_or_empty_files()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let agent = directory.path().join("cakwe-agent");
        std::fs::write(&agent, b"agent bytes")?;
        assert_eq!(read_agent(&agent)?, b"agent bytes");

        let missing = directory.path().join("missing-agent");
        let error = read_agent(&missing).err().ok_or("the read must fail")?;
        assert!(
            error.to_string().contains("missing-agent"),
            "the error must name the path: {error}"
        );

        let empty = directory.path().join("empty-agent");
        std::fs::write(&empty, [])?;
        let error = read_agent(&empty).err().ok_or("the empty file must fail")?;
        assert!(
            error.to_string().contains("empty-agent"),
            "the error must name the path: {error}"
        );
        Ok(())
    }

    #[test]
    fn applies_commands_until_the_parent_closes_the_pipe() {
        let mut reader = Cursor::new(b"pause\nresume\nignored\n".to_vec());
        let mut control = Recorder {
            commands: Vec::new(),
        };

        assert_eq!(drive(&mut reader, &mut control), End::SupervisorGone);
        assert_eq!(control.commands, ["pause", "resume"]);
    }

    enum ScriptStep {
        Data(Vec<u8>),
        Interrupted,
    }

    struct ScriptedReader {
        steps: VecDeque<ScriptStep>,
    }

    impl Read for ScriptedReader {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if buffer.is_empty() {
                return Ok(0);
            }
            loop {
                let Some(step) = self.steps.pop_front() else {
                    return Ok(0);
                };
                match step {
                    ScriptStep::Interrupted => {
                        return Err(std::io::Error::new(
                            ErrorKind::Interrupted,
                            "injected command read interrupt",
                        ));
                    }
                    ScriptStep::Data(data) => {
                        if data.is_empty() {
                            continue;
                        }
                        let count = data.len().min(buffer.len());
                        buffer[..count].copy_from_slice(&data[..count]);
                        if count < data.len() {
                            self.steps
                                .push_front(ScriptStep::Data(data[count..].to_vec()));
                        }
                        return Ok(count);
                    }
                }
            }
        }
    }

    struct FailingReader;

    impl Read for FailingReader {
        fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "injected command read failure",
            ))
        }
    }

    #[test]
    fn ignores_oversized_command_lines_across_buffers()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut input = b"x".repeat(MAX_COMMAND_BYTES + 1);
        input.extend_from_slice(b"\npause\n");
        input.extend_from_slice(&b"y".repeat(MAX_COMMAND_BYTES * 4));
        input.extend_from_slice(b"\nresume");
        let mut reader = BufReader::with_capacity(7, Cursor::new(input));
        let mut control = Recorder {
            commands: Vec::new(),
        };

        assert_eq!(drive(&mut reader, &mut control), End::SupervisorGone);
        assert_eq!(control.commands, ["pause", "resume"]);
        Ok(())
    }

    #[test]
    fn ignores_an_oversized_pause_line_and_keeps_the_next_command()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut input = b"pause".to_vec();
        input.extend_from_slice(&[b' '; MAX_COMMAND_BYTES]);
        input.extend_from_slice(b"\r\nresume\r\n");
        let mut reader = Cursor::new(input);
        let mut control = Recorder {
            commands: Vec::new(),
        };

        assert_eq!(drive(&mut reader, &mut control), End::SupervisorGone);
        assert_eq!(control.commands, ["resume"]);
        Ok(())
    }

    #[test]
    fn accepts_a_command_line_at_the_byte_cap()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut input = b"pause".to_vec();
        input.resize(MAX_COMMAND_BYTES, b' ');
        input.push(b'\n');
        let mut reader = Cursor::new(input);
        let mut control = Recorder {
            commands: Vec::new(),
        };

        assert_eq!(drive(&mut reader, &mut control), End::SupervisorGone);
        assert_eq!(control.commands, ["pause"]);
        Ok(())
    }

    #[test]
    fn trims_whitespace_and_crlf_around_commands()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut reader = Cursor::new(b"  pause  \r\n\tresume\t\r\n".to_vec());
        let mut control = Recorder {
            commands: Vec::new(),
        };

        assert_eq!(drive(&mut reader, &mut control), End::SupervisorGone);
        assert_eq!(control.commands, ["pause", "resume"]);
        Ok(())
    }

    #[test]
    fn applies_a_final_command_without_a_newline()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut reader = Cursor::new(b"pause".to_vec());
        let mut control = Recorder {
            commands: Vec::new(),
        };

        assert_eq!(drive(&mut reader, &mut control), End::SupervisorGone);
        assert_eq!(control.commands, ["pause"]);
        Ok(())
    }

    #[test]
    fn continues_after_an_interrupted_read() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let source = ScriptedReader {
            steps: VecDeque::from([
                ScriptStep::Interrupted,
                ScriptStep::Data(b"pause\nresume\n".to_vec()),
            ]),
        };
        let mut reader = BufReader::with_capacity(16, source);
        let mut control = Recorder {
            commands: Vec::new(),
        };

        assert_eq!(drive(&mut reader, &mut control), End::SupervisorGone);
        assert_eq!(control.commands, ["pause", "resume"]);
        Ok(())
    }

    #[test]
    fn keeps_a_partial_command_line_across_an_interrupt()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let source = ScriptedReader {
            steps: VecDeque::from([
                ScriptStep::Data(b"pa".to_vec()),
                ScriptStep::Interrupted,
                ScriptStep::Data(b"use\n".to_vec()),
            ]),
        };
        let mut reader = BufReader::with_capacity(16, source);
        let mut control = Recorder {
            commands: Vec::new(),
        };

        assert_eq!(drive(&mut reader, &mut control), End::SupervisorGone);
        assert_eq!(
            control.commands,
            ["pause"],
            "the partial line must continue after the interrupt"
        );
        Ok(())
    }

    #[test]
    fn keeps_an_oversized_line_discarded_across_an_interrupt()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let source = ScriptedReader {
            steps: VecDeque::from([
                ScriptStep::Data(vec![b'x'; MAX_COMMAND_BYTES + 1]),
                ScriptStep::Interrupted,
                ScriptStep::Data(b"resume\npause\n".to_vec()),
            ]),
        };
        let mut reader = BufReader::with_capacity(16, source);
        let mut control = Recorder {
            commands: Vec::new(),
        };

        assert_eq!(drive(&mut reader, &mut control), End::SupervisorGone);
        assert_eq!(
            control.commands,
            ["pause"],
            "the oversized line suffix must stay discarded"
        );
        Ok(())
    }

    #[test]
    fn reports_a_command_read_failure() {
        let mut reader = BufReader::new(FailingReader);
        let mut control = Recorder {
            commands: Vec::new(),
        };

        assert_eq!(drive(&mut reader, &mut control), End::ReadFailed);
        assert!(
            control.commands.is_empty(),
            "a failed read applies no command"
        );
    }

    #[test]
    fn a_long_command_line_keeps_the_buffer_bounded()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let input = vec![b'x'; MAX_COMMAND_BYTES * 100];
        let mut reader = Cursor::new(input);
        let mut line = Vec::with_capacity(MAX_COMMAND_BYTES);

        assert!(matches!(
            read_command_line(&mut reader, &mut line)?,
            CommandLine::Oversized
        ));
        assert!(line.is_empty(), "an oversized line keeps no bytes");
        assert!(
            line.capacity() <= MAX_COMMAND_BYTES,
            "the command line buffer stays bounded at {} bytes",
            line.capacity()
        );
        Ok(())
    }

    #[test]
    fn status_line_is_bounded_and_single_line() {
        let line = status_line(&format!("failed: a\nb\tc{}", "x".repeat(MAX_STATUS_CHARS)));

        assert_eq!(line.chars().count(), MAX_STATUS_CHARS + 1);
        assert!(line.starts_with("failed: a b c"));
        assert!(line.ends_with('\n'));
        assert!(!line.trim_end().contains('\n'));
    }

    #[test]
    fn guest_config_carries_idle_root_and_control() -> Result<()> {
        let dns_servers = [
            std::net::IpAddr::from([1, 1, 1, 1]),
            std::net::IpAddr::from([8, 8, 8, 8]),
        ];
        let bytes = guest_config_json(&["/bin/sh", "-c", "exec sleep 3600"], &dns_servers, true)?;
        let value: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(
            value["process"]["args"][0], "/bin/sh",
            "idle program is the first arg"
        );
        assert_eq!(
            value["process"]["args"][2], "exec sleep 3600",
            "idle command is the third arg"
        );
        assert_eq!(
            value["process"]["env"][0],
            format!("CAKWE_BLOCK_ROOT_DEVICE={ROOT_DEVICE}"),
            "root disk remount env names the root device"
        );
        assert_eq!(
            value["process"]["env"][1], "CAKWE_BLOCK_ROOT_FSTYPE=ext4",
            "root disk remount env names the filesystem"
        );
        assert_eq!(
            value["process"]["env"][2], "CAKWE_DNS_SERVERS=1.1.1.1,8.8.8.8",
            "the DNS servers join into one env entry"
        );
        assert_eq!(
            value["control_server"]["vsock_port"],
            cakwe_protocol::DEFAULT_VSOCK_PORT,
            "control server listens on the default vsock port"
        );
        assert_eq!(value["dhcp"], true, "the virtio-net interface uses DHCP");

        let bytes = guest_config_json(&["/bin/sh"], &[], false)?;
        let value: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert!(
            value.get("dhcp").is_none(),
            "no dhcp key without guest networking"
        );
        Ok(())
    }

    #[test]
    fn writes_the_status_file() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let file = tempfile::NamedTempFile::new()?;

        write_status(file.path(), "ready")?;

        assert_eq!(std::fs::read_to_string(file.path())?, "ready\n");
        Ok(())
    }

    // These tests panic on purpose: the guard under test converts panics.
    #[expect(
        clippy::panic,
        reason = "the guard under test converts panics to errors"
    )]
    #[test]
    fn startup_panic_becomes_a_typed_startup_error() {
        let result = catch_startup_panic(|| {
            std::panic::panic_any("Error creating the Kvm object: Error(19)")
        });

        assert!(matches!(
            result,
            Err(WorkerError::WorkerStartup { ref code, ref message })
                if code == "vm.krun" && message.contains("Error creating the Kvm object")
        ));
    }

    #[expect(
        clippy::panic,
        reason = "the guard under test converts panics to errors"
    )]
    #[test]
    fn startup_panic_keeps_string_payloads() {
        let result = catch_startup_panic(|| std::panic::panic_any("owned failure".to_owned()));

        assert!(matches!(
            result,
            Err(WorkerError::WorkerStartup { ref message, .. }) if message.contains("owned failure")
        ));
    }

    #[test]
    fn startup_results_pass_through_the_guard() {
        assert!(catch_startup_panic(|| Ok(())).is_ok());

        let missing = catch_startup_panic(|| Err(WorkerError::MissingWorkerConfig));
        assert!(matches!(missing, Err(WorkerError::MissingWorkerConfig)));
    }
}
