//! The supervised VMM worker process.
//!
//! The parent re-execs the current binary with `WORKER_ENV` set. The worker
//! reads a serialized [`VmConfig`] from `CONFIG_ENV`, drives libkrun, and
//! reads `pause`/`resume` commands from stdin.
//!
//! The worker reports startup through the file named by `STATUS_ENV`. The
//! parent reads that file while it waits for the worker, so a setup failure
//! returns at once instead of burning the control timeout.

use std::io::{BufRead, ErrorKind, Write as _};
use std::os::fd::AsFd;
use std::path::Path;

use krun::{
    BlockDevice, ConsoleDevice, DiskFormat, FsDevice, FsOverlay, MmioDeviceManager, Payload,
    TsiFlags, VmmBuilder, VmmHandle, VsockDevice,
};
use krun_init_blob::Config as InitConfig;

use crate::config::VmConfig;
use crate::control::Control;
use crate::error::{Error, Result};

/// The environment variable that selects worker mode.
pub(crate) const WORKER_ENV: &str = "RUNNER_VM_WORKER";

/// The environment variable that names the worker configuration file.
pub(crate) const CONFIG_ENV: &str = "RUNNER_VM_CONFIG";

/// The environment variable that names the startup status file.
pub(crate) const STATUS_ENV: &str = "RUNNER_VM_STATUS";

/// The largest status line the worker writes.
const MAX_STATUS_CHARS: usize = 1024;

/// The vsock CID for a single-job VM.
const VSOCK_CID: u64 = 3;

/// The device name for the root disk.
const ROOT_DEVICE: &str = "/dev/vda";

/// Return `true` when the current process should run as a worker.
pub fn is_worker() -> bool {
    std::env::var_os(WORKER_ENV).is_some()
}

/// Run the worker mode selected by [`is_worker`].
///
/// The function reads the configuration file named by `CONFIG_ENV`, boots
/// the VM, and runs until it exits. Startup failures are written to the status
/// file before the error is returned.
/// # Errors
///
/// Returns [`crate::Error::MissingWorkerConfig`] when the config path is missing.
/// Returns [`crate::Error::Io`] when the config file cannot be read.
/// Returns [`crate::Error::Config`] when the config file is not valid JSON.
/// Returns the validation and startup errors from the worker run.
pub fn worker_main() -> Result<()> {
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
    let path = std::env::var_os(CONFIG_ENV).ok_or(Error::MissingWorkerConfig)?;
    let bytes = std::fs::read(path)?;
    let config: VmConfig = serde_json::from_slice(&bytes)?;

    run(config)
}

/// Build and run the VMM on the current thread.
fn run(config: VmConfig) -> Result<()> {
    config.validate()?;

    let root_disk = path_str(&config.root_disk)?;
    let socket = match &config.control {
        Control::UnixSocket(path) => path_str(path)?,
    };
    let idle: Vec<&str> = config.idle.iter().map(String::as_str).collect();

    let mut payload = Payload::load_krunfw()?;
    let mut vsock = VsockDevice::new(
        VSOCK_CID,
        if config.network {
            TsiFlags::HIJACK_INET
        } else {
            TsiFlags::empty()
        },
    )?;

    let init = InitConfig::builder()
        .args(&idle)
        .control_socket(socket)
        .set_root_disk_remount(ROOT_DEVICE, Some("ext4"), None)
        .build();

    let mut overlay = FsOverlay::new();
    add_mount_points(&mut overlay)?;
    init.apply_with_vsock(&mut overlay, &mut payload, &mut vsock)?;

    let mut init_fs = FsDevice::new_null("/dev/root")?;
    init_fs.set_overlay(overlay);

    let root = BlockDevice::new("vda", root_disk, DiskFormat::Qcow2)?;
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();

    let mut devices = MmioDeviceManager::new();
    devices.add(init_fs);
    devices.add(root);

    for disk in &config.disks {
        let path = path_str(disk.path())?;
        let mut device = BlockDevice::new(disk.id(), path, DiskFormat::Qcow2)?;
        device.set_read_only(disk.is_read_only());
        devices.add(device);
    }

    let mut console = ConsoleDevice::builder();
    console.add_default_console(None, Some(stdout.as_fd()), Some(stderr.as_fd()))?;
    let console = console.build()?;

    devices.add(console);
    devices.add(vsock);

    let vmm = VmmBuilder::new()
        .vcpus(config.vcpus)?
        .ram_mib(config.memory_mib)?
        .payload(payload)
        .devices(devices)
        .build()?;

    let handle = vmm.handle()?;
    report("ready");

    std::thread::spawn(move || command_loop(handle));

    vmm.run();
    Ok(())
}

/// The VMM operations the parent can request.
trait VmmControl {
    fn pause(&mut self);
    fn resume(&mut self);
}

impl VmmControl for VmmHandle {
    fn pause(&mut self) {
        let _ = VmmHandle::pause(self);
    }

    fn resume(&mut self) {
        let _ = VmmHandle::resume(self);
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

/// Apply commands until the parent closes the pipe.
fn drive(reader: &mut impl BufRead, control: &mut impl VmmControl) -> End {
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => return End::SupervisorGone,
            Ok(_) => match line.trim() {
                "pause" => control.pause(),
                "resume" => control.resume(),
                _ => {}
            },
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(_) => return End::ReadFailed,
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
        overlay.add_dir(dir, 0o040_755)?;
    }
    Ok(())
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
            eprintln!("runner-vm worker: the supervisor closed the command pipe, stopping the VM");
            std::process::exit(0);
        }
        End::ReadFailed => {
            eprintln!("runner-vm worker: the command pipe could not be read, stopping the VM");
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

/// Return a path as UTF-8.
fn path_str(path: &std::path::Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Error::NonUtf8Path(path.to_owned()))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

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
    fn overlay_declares_the_init_mount_points()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut overlay = FsOverlay::new();
        add_mount_points(&mut overlay)?;

        let names: Vec<String> = overlay
            .into_entries()
            .into_iter()
            .map(|entry| entry.name.to_string_lossy().into_owned())
            .collect();

        assert_eq!(names, INIT_MOUNT_POINTS);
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

    #[test]
    fn status_line_is_bounded_and_single_line() {
        let line = status_line(&format!("failed: a\nb\tc{}", "x".repeat(MAX_STATUS_CHARS)));

        assert_eq!(line.chars().count(), MAX_STATUS_CHARS + 1);
        assert!(line.starts_with("failed: a b c"));
        assert!(line.ends_with('\n'));
        assert!(!line.trim_end().contains('\n'));
    }

    #[test]
    fn writes_the_status_file() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let file = tempfile::NamedTempFile::new()?;

        write_status(file.path(), "ready")?;

        assert_eq!(std::fs::read_to_string(file.path())?, "ready\n");
        Ok(())
    }
}
