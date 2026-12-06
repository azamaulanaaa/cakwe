//! Build, boot, and control a job VM.

use std::io::Write;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::mpsc;
use std::thread::JoinHandle;

use krun::{
    BlockDevice, ConsoleDevice, DiskFormat, FsDevice, FsOverlay, MmioDeviceManager, Payload,
    TsiFlags, VmmBuilder, VmmHandle, VsockDevice,
};
use krun_init_blob::Config as InitConfig;
use krun_init_blob::{Controller, ExecRequest, Process};

use crate::config::{VmBuilder, VmConfig};
use crate::control::Control;
use crate::error::{Error, Result};

/// The vsock CID for a single-job VM.
const VSOCK_CID: u64 = 3;

/// The device name for the root disk.
const ROOT_DEVICE: &str = "/dev/vda";

/// A running job VM.
///
/// The VM thread owns libkrun for the lifetime of the VM. The handle exposes
/// guest command execution and, where libkrun supports it, pause/resume.
///
/// Dropping a running [`Vm`] signals the idle workload. Call [`Vm::stop`] when
/// the caller must wait for the VM to exit.
pub struct Vm {
    controller: Controller,
    handle: VmmHandle,
    thread: Option<JoinHandle<()>>,
    stopped: bool,
}

impl Vm {
    /// Boot a VM from `config`.
    ///
    /// The function returns after the guest control socket answers. The VM
    /// thread keeps running until [`Vm::stop`] or the idle workload exits.
    pub fn start(config: VmConfig) -> Result<Self> {
        validate(&config)?;

        let socket = match &config.control {
            Control::UnixSocket(path) => path_str(path)?.to_owned(),
        };
        let timeout_ms = u32::try_from(config.control_timeout.as_millis())
            .map_err(|_| Error::InvalidTimeout(config.control_timeout))?;

        let (ready_tx, ready_rx) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("runner-vm".to_owned())
            .spawn(move || boot(config, ready_tx))
            .map_err(Error::Spawn)?;

        let handle = match ready_rx.recv() {
            Ok(Ok(handle)) => handle,
            Ok(Err(error)) => return Err(error),
            Err(_) => return Err(Error::WorkerPanicked),
        };

        let controller = Controller::open(&socket, timeout_ms)?;

        Ok(Self {
            controller,
            handle,
            thread: Some(thread),
            stopped: false,
        })
    }

    /// Return the guest controller.
    pub fn controller(&self) -> &Controller {
        &self.controller
    }

    /// Start a guest process with pipe stdio.
    ///
    /// The returned [`GuestProcess`] carries a signal pipe. Use
    /// [`GuestProcess::signaler`] from another thread to deliver `SIGINT` or
    /// another signal while [`GuestProcess::wait`] is running.
    pub fn exec(
        &self,
        request: &ExecRequest,
        stdin: Option<BorrowedFd<'_>>,
        stdout: BorrowedFd<'_>,
        stderr: BorrowedFd<'_>,
    ) -> Result<GuestProcess> {
        let (signals, sender) = UnixStream::pair().map_err(Error::Signal)?;
        let process = self.controller.exec_pipes(request, stdin, stdout, stderr)?;

        Ok(GuestProcess {
            process,
            signals,
            sender,
            waited: false,
        })
    }

    /// Deliver `signal` to the guest's idle workload.
    ///
    /// This stops the VM when the idle workload handles the signal. To signal a
    /// step process, use [`GuestProcess::signal`] instead.
    pub fn signal_entrypoint(&self, signal: i32) -> Result<()> {
        Ok(self.controller.signal_entrypoint(signal)?)
    }

    /// Pause the VM.
    ///
    /// Returns [`Error::Krun`] with
    /// [`krun::VmmError::FeatureDisabled`] where libkrun does not support it.
    pub fn pause(&self) -> Result<()> {
        Ok(self.handle.pause()?)
    }

    /// Resume a paused VM.
    ///
    /// Returns [`Error::Krun`] with
    /// [`krun::VmmError::FeatureDisabled`] where libkrun does not support it.
    pub fn resume(&self) -> Result<()> {
        Ok(self.handle.resume()?)
    }

    /// Signal the idle workload and wait for the VM to exit.
    pub fn stop(mut self) -> Result<()> {
        self.controller.signal_entrypoint(libc::SIGTERM)?;
        self.stopped = true;
        self.join()
    }

    /// Wait for the VM to exit without sending a signal.
    pub fn wait(mut self) -> Result<()> {
        self.stopped = true;
        self.join()
    }

    /// Join the VM thread.
    fn join(&mut self) -> Result<()> {
        if let Some(thread) = self.thread.take() {
            thread.join().map_err(|_| Error::WorkerPanicked)?;
        }
        Ok(())
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        if !self.stopped {
            let _ = self.controller.signal_entrypoint(libc::SIGTERM);
        }
    }
}

/// A process started in the guest.
///
/// Signal delivery happens while [`wait`](GuestProcess::wait) is running.
/// Clone a [`Signaler`] from another thread to deliver a signal.
pub struct GuestProcess {
    process: Process,
    signals: UnixStream,
    sender: UnixStream,
    waited: bool,
}

impl GuestProcess {
    /// Return the guest PID.
    pub fn pid(&self) -> i32 {
        self.process.pid()
    }

    /// Return a cloneable handle for sending signals.
    pub fn signaler(&self) -> Result<Signaler> {
        Ok(Signaler {
            sender: self.sender.try_clone().map_err(Error::Signal)?,
        })
    }

    /// Send `signal` to this process.
    ///
    /// The signal is delivered while [`wait`](Self::wait) runs.
    pub fn signal(&self, signal: i32) -> Result<()> {
        if self.waited {
            return Err(Error::ProcessExited);
        }
        write_signal(&self.sender, signal)
    }

    /// Send `SIGINT` to this process.
    pub fn interrupt(&self) -> Result<()> {
        self.signal(libc::SIGINT)
    }

    /// Send `SIGTERM` to this process.
    pub fn terminate(&self) -> Result<()> {
        self.signal(libc::SIGTERM)
    }

    /// Relay stdio and wait for the process to exit.
    ///
    /// Returns the shell-style exit code: the exit status, or `128 + signal`
    /// when the guest process was killed by a signal.
    pub fn wait(&mut self) -> Result<i32> {
        if self.waited {
            return Err(Error::ProcessExited);
        }
        self.waited = true;
        Ok(self.process.wait(Some(self.signals.as_fd()))?)
    }
}

/// A cloneable handle for signaling a [`GuestProcess`].
pub struct Signaler {
    sender: UnixStream,
}

impl Signaler {
    /// Send `signal` to the process.
    pub fn signal(&self, signal: i32) -> Result<()> {
        write_signal(&self.sender, signal)
    }

    /// Send `SIGINT` to the process.
    pub fn interrupt(&self) -> Result<()> {
        self.signal(libc::SIGINT)
    }

    /// Send `SIGTERM` to the process.
    pub fn terminate(&self) -> Result<()> {
        self.signal(libc::SIGTERM)
    }
}

/// Write one signal number to the process signal pipe.
fn write_signal(mut stream: &UnixStream, signal: i32) -> Result<()> {
    let signal = u8::try_from(signal).map_err(|_| Error::InvalidSignal(signal))?;
    stream.write_all(&[signal]).map_err(Error::Signal)
}

impl VmBuilder {
    /// Build the configuration and boot the VM.
    pub fn start(self) -> Result<Vm> {
        Vm::start(self.build()?)
    }
}

/// Boot a VM, run `session`, and shut the VM down.
///
/// This is a convenience wrapper around [`Vm::start`]. The session receives a
/// [`Controller`] for the guest. When the session returns, [`run`] signals the
/// idle workload, which stops the VM.
///
/// The function blocks until the VM exits. Call it from a dedicated thread if
/// the caller must remain responsive.
pub fn run<T>(config: &VmConfig, session: impl FnOnce(&Controller) -> Result<T>) -> Result<T> {
    let vm = Vm::start(config.clone())?;
    let result = session(vm.controller());
    let stopped = vm.stop();

    match result {
        Ok(value) => {
            stopped?;
            Ok(value)
        }
        Err(error) => {
            let _ = stopped;
            Err(error)
        }
    }
}

/// Build the VM and run it on the current thread.
///
/// The function sends the VMM handle to [`Vm::start`] before entering the
/// libkrun event loop.
fn boot(config: VmConfig, ready: mpsc::Sender<Result<VmmHandle>>) {
    let result = (|| -> Result<()> {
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

        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        let stderr = std::io::stderr();
        let mut console = ConsoleDevice::builder();
        console.add_default_console(
            Some(stdin.as_fd()),
            Some(stdout.as_fd()),
            Some(stderr.as_fd()),
        )?;
        let console = console.build()?;

        let mut devices = MmioDeviceManager::new();
        devices.add(init_fs);
        devices.add(root);
        devices.add(console);
        devices.add(vsock);

        let vmm = VmmBuilder::new()
            .vcpus(config.vcpus)?
            .ram_mib(config.memory_mib)?
            .payload(payload)
            .devices(devices)
            .build()?;

        let handle = vmm.handle()?;
        if ready.send(Ok(handle)).is_err() {
            return Ok(());
        }

        vmm.run();
        Ok(())
    })();

    if let Err(error) = result {
        let _ = ready.send(Err(error));
    }
}

/// Check the configuration before touching the VM.
fn validate(config: &VmConfig) -> Result<()> {
    if config.vcpus == 0 {
        return Err(Error::InvalidConfiguration(
            "vcpus must be greater than zero",
        ));
    }
    if config.memory_mib == 0 {
        return Err(Error::InvalidConfiguration(
            "memory_mib must be greater than zero",
        ));
    }
    if config.idle.is_empty() {
        return Err(Error::InvalidConfiguration("idle command is empty"));
    }
    if !config.root_disk.is_file() {
        return Err(Error::MissingRootDisk(config.root_disk.clone()));
    }

    Ok(())
}

/// Return a path as UTF-8.
fn path_str(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Error::NonUtf8Path(path.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_a_missing_root_disk() {
        let config = VmConfig::new("/missing/job.qcow2", "/tmp/runner.sock");
        assert!(matches!(validate(&config), Err(Error::MissingRootDisk(_))));
    }

    #[test]
    fn rejects_zero_vcpus() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let file = tempfile::NamedTempFile::new()?;
        let config = VmConfig::new(file.path(), "/tmp/runner.sock").vcpus(0);
        assert!(matches!(
            validate(&config),
            Err(Error::InvalidConfiguration(
                "vcpus must be greater than zero"
            ))
        ));
        Ok(())
    }

    #[test]
    fn rejects_an_empty_idle_command() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let file = tempfile::NamedTempFile::new()?;
        let config = VmConfig::new(file.path(), "/tmp/runner.sock").idle(Vec::<String>::new());
        assert!(matches!(
            validate(&config),
            Err(Error::InvalidConfiguration("idle command is empty"))
        ));
        Ok(())
    }
}
