//! Build, boot, and control a supervised job VM.

use std::io::Write;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use krun_init_blob::{Controller, ExecRequest, Process};

use crate::config::{VmBuilder, VmConfig};
use crate::console::ConsoleOutput;
use crate::control::Control;
use crate::error::{Error, Result};
use crate::state::VmState;
use crate::worker::{CONFIG_ENV, WORKER_ENV};

/// A running job VM.
///
/// The VM runs in a supervised worker process. The parent owns the worker's
/// stdin, the guest controller, and the lifecycle state.
///
/// Dropping a running [`Vm`] kills the worker. Call [`Vm::stop`] for a
/// graceful guest shutdown and to observe the exit.
pub struct Vm {
    controller: Controller,
    child: Child,
    command: ChildStdin,
    state: VmState,
    shutdown_timeout: Duration,
}

impl Vm {
    /// Start a supervised VM from `config`.
    ///
    /// The current executable is re-executed in worker mode. The binary must
    /// dispatch [`crate::worker_main`] when [`crate::is_worker`] is true.
    pub fn start(config: VmConfig) -> Result<Self> {
        config.validate()?;

        let socket = match &config.control {
            Control::UnixSocket(path) => path_str(path)?.to_owned(),
        };
        let timeout_ms = u32::try_from(config.control_timeout.as_millis())
            .map_err(|_| Error::InvalidTimeout(config.control_timeout))?;
        let shutdown_timeout = config.shutdown_timeout;
        let json = serde_json::to_vec(&config)?;

        let config_file = tempfile::NamedTempFile::new()?;
        std::fs::write(config_file.path(), json)?;

        let executable = std::env::current_exe()?;
        let mut child = Command::new(executable)
            .env(WORKER_ENV, "1")
            .env(CONFIG_ENV, config_file.path())
            .stdin(Stdio::piped())
            .stdout(console_stdio(config.console.stdout_output())?)
            .stderr(console_stdio(config.console.stderr_output())?)
            .spawn()
            .map_err(Error::Spawn)?;

        let Some(command) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::InvalidConfiguration("worker stdin is unavailable"));
        };

        let controller = match Controller::open(&socket, timeout_ms) {
            Ok(controller) => controller,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error.into());
            }
        };

        drop(config_file);

        Ok(Self {
            controller,
            child,
            command,
            state: VmState::Running,
            shutdown_timeout,
        })
    }

    /// Return the current lifecycle state.
    pub fn state(&self) -> VmState {
        self.state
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
        self.ensure(VmState::Running, "running")?;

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
        self.ensure_live("running or paused")?;
        Ok(self.controller.signal_entrypoint(signal)?)
    }

    /// Pause the live VM.
    ///
    /// This stops the guest vCPUs but keeps the worker process and guest RAM
    /// alive. It does not create a durable checkpoint. If the worker exits or
    /// the host reboots, the paused state is lost.
    pub fn pause(&mut self) -> Result<()> {
        self.ensure(VmState::Running, "running")?;
        self.write_command("pause")?;
        self.state = VmState::Paused;
        Ok(())
    }

    /// Resume a live-paused VM.
    ///
    /// This continues the same worker process. It does not restore a durable
    /// checkpoint.
    pub fn resume(&mut self) -> Result<()> {
        self.ensure(VmState::Paused, "paused")?;
        self.write_command("resume")?;
        self.state = VmState::Running;
        Ok(())
    }

    /// Signal the idle workload, then wait for the worker to exit.
    ///
    /// If the worker does not exit within the configured shutdown timeout, it
    /// is killed.
    pub fn stop(mut self) -> Result<()> {
        self.ensure_live("running or paused")?;

        if self.state == VmState::Paused {
            let _ = self.write_command("resume");
            self.state = VmState::Running;
        }

        let _ = self.controller.signal_entrypoint(libc::SIGTERM);
        let result = self.shutdown();
        self.state = VmState::Stopped;
        result
    }

    /// Wait for the worker to exit without sending a signal.
    pub fn wait(mut self) -> Result<()> {
        self.ensure_live("running or paused")?;
        let result = self.wait_for_worker();
        self.state = VmState::Stopped;
        result
    }

    /// Ensure the VM is in `expected`.
    fn ensure(&self, expected: VmState, name: &'static str) -> Result<()> {
        if self.state == expected {
            Ok(())
        } else {
            Err(Error::InvalidState {
                expected: name,
                actual: self.state,
            })
        }
    }

    /// Ensure the VM has not stopped.
    fn ensure_live(&self, name: &'static str) -> Result<()> {
        if self.state == VmState::Stopped {
            Err(Error::InvalidState {
                expected: name,
                actual: self.state,
            })
        } else {
            Ok(())
        }
    }

    /// Send a worker command.
    fn write_command(&mut self, command: &str) -> Result<()> {
        self.command.write_all(command.as_bytes())?;
        self.command.write_all(b"\n")?;
        self.command.flush()?;
        Ok(())
    }

    /// Stop the worker with a bounded grace period, then kill it.
    fn shutdown(&mut self) -> Result<()> {
        let deadline = Instant::now() + self.shutdown_timeout;

        loop {
            if let Some(status) = self.child.try_wait()? {
                return check_status(status);
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        let _ = self.child.kill();
        let status = self.child.wait()?;
        check_status(status)
    }

    /// Wait for the worker without killing it.
    fn wait_for_worker(&mut self) -> Result<()> {
        let status = self.child.wait()?;
        check_status(status)
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        if self.state != VmState::Stopped {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

impl VmBuilder {
    /// Build the configuration and start the supervised VM.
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

/// Check a worker exit status.
fn check_status(status: ExitStatus) -> Result<()> {
    if status.success() {
        Ok(())
    } else {
        Err(Error::WorkerExit(status))
    }
}

/// Convert a console destination into a worker stdio handle.
fn console_stdio(output: &ConsoleOutput) -> Result<Stdio> {
    match output {
        ConsoleOutput::Inherit => Ok(Stdio::inherit()),
        ConsoleOutput::Null => Ok(Stdio::null()),
        ConsoleOutput::File(path) => {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)?;
            Ok(Stdio::from(file))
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

/// Return a path as UTF-8.
fn path_str(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Error::NonUtf8Path(path.to_owned()))
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;

    #[test]
    fn writes_signal_bytes() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (mut reader, writer) = UnixStream::pair()?;
        write_signal(&writer, libc::SIGINT)?;

        let mut byte = [0_u8; 1];
        reader.read_exact(&mut byte)?;
        assert_eq!(byte[0], libc::SIGINT as u8);
        Ok(())
    }

    #[test]
    fn rejects_signal_outside_the_wire_range() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let (_reader, writer) = UnixStream::pair()?;
        assert!(matches!(
            write_signal(&writer, 300),
            Err(Error::InvalidSignal(300))
        ));
        Ok(())
    }
}
