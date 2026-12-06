//! The supervised VMM worker process.
//!
//! The parent re-execs the current binary with [`WORKER_ENV`] set. The worker
//! reads a serialized [`VmConfig`] from [`CONFIG_ENV`], drives libkrun, and
//! reads `pause`/`resume` commands from stdin.

use std::io::BufRead;
use std::os::fd::AsFd;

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
/// The function reads the configuration file named by [`CONFIG_ENV`], boots
/// the VM, and runs until it exits.
pub fn worker_main() -> Result<()> {
    let path = std::env::var_os(CONFIG_ENV)
        .ok_or(Error::InvalidConfiguration("worker config path is missing"))?;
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
    std::thread::spawn(move || command_loop(handle));

    vmm.run();
    Ok(())
}

/// Read pause/resume commands from the parent.
fn command_loop(handle: VmmHandle) {
    let mut reader = std::io::BufReader::new(std::io::stdin());
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => match line.trim() {
                "pause" => {
                    let _ = handle.pause();
                }
                "resume" => {
                    let _ = handle.resume();
                }
                _ => {}
            },
        }
    }
}

/// Return a path as UTF-8.
fn path_str(path: &std::path::Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Error::NonUtf8Path(path.to_owned()))
}
