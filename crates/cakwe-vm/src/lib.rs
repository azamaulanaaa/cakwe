//! Boot and control a libkrun virtual machine.
//!
//! The crate wraps one job VM:
//!
//! - the root disk is a local qcow2 image
//! - libkrun's init blob runs as the guest init
//! - a vsock control socket starts processes inside the guest
//!
//! The caller supplies the qcow2 path. Building the base disk and the job
//! overlay is [`cakwe_disk`](https://docs.rs/cakwe-disk)'s job.
//!
//! # Example
//!
//! ```no_run
//! # #[cfg(unix)]
//! # fn example() -> Result<(), cakwe_vm::VmError> {
//! use std::os::fd::AsFd;
//! use std::time::Duration;
//!
//! use cakwe_vm::{Control, ExecRequest, VmBuilder};
//!
//! let socket = std::path::PathBuf::from("/tmp/cakwe.sock");
//! let builder = VmBuilder::new("/work/job.qcow2")
//!     .control(Control::unix_socket(socket))
//!     .vcpus(2)
//!     .memory_mib(2048)
//!     .control_timeout(Duration::from_secs(30));
//! let vm = builder.start()?;
//!
//! // The first argument is `argv[0]`; without one, the program path is used.
//! let mut request = ExecRequest::new("/bin/echo");
//! request = request.arg("echo").arg("hello");
//! let stdout = std::io::stdout();
//! let stderr = std::io::stderr();
//! let mut process = vm.exec(&request, None, stdout.as_fd(), stderr.as_fd())?;
//! process.wait()?;
//!
//! vm.stop()?;
//! # Ok(())
//! # }
//! # #[cfg(not(unix))]
//! # fn example() -> Result<(), cakwe_vm::VmError> { Ok(()) }
//! ```
//!
//! # Control endpoint
//!
//! [`Control`] has one variant, [`Control::UnixSocket`]: libkrun maps
//! the guest control vsock port to an AF_UNIX socket on the host. On
//! Unix hosts that is a real Unix socket; on Windows hosts it is a
//! WinSock AF_UNIX socket (Windows 10 1809+), which upstream libkrun's
//! Windows vsock proxy binds and connects with the same path string.
//! The type is `#[non_exhaustive]`, so another transport can be added
//! without breaking callers.
//!
//! Use [`VmBuilder::new`] with [`VmBuilder::control`] to choose the
//! control endpoint. The builder is transport-agnostic.
//!
//! The host client behind [`Vm::exec`] differs by host: on Unix it is
//! upstream's `krun-init-blob` controller; on Windows it is this
//! crate's own client speaking the same wire protocol over `socket2`
//! AF_UNIX, because upstream's controller is `#[cfg(unix)]`. Both are
//! re-exported as [`Controller`], and [`ExecRequest`] is this crate's
//! own type on every host.
//!
//! # Lifecycle
//!
//! [`VmBuilder::start`] boots the VM and returns a [`Vm`] handle. The handle
//! exposes [`Vm::exec`], [`Vm::pause`], [`Vm::resume`], [`Vm::stop`], and
//! [`Vm::wait`].
//!
//! The VM runs in a supervised worker process. The current binary must dispatch
//! [`worker_main`] when [`is_worker`] is true. The `cakwe` binary does this.
//! [`Vm::stop`] signals the guest, waits for a bounded grace period, then kills
//! the worker if necessary. Dropping a running [`Vm`] kills the worker.
//!
//! The worker reports startup through a status file. [`VmBuilder::start`] waits
//! for that report, so a worker that fails while building the VMM returns its
//! error immediately instead of holding the caller for the control timeout.
//!
//! The parent owns the worker's command pipe. When the parent process exits or
//! crashes, the pipe reaches EOF and the worker exits instead of leaving an
//! orphaned VM behind.
//!
//! [`Vm::exec`] returns a [`GuestProcess`]. Clone its [`Signaler`] to deliver
//! `SIGINT` or another signal while the process is waited on.
//!
//! [`GuestProcess::wait_timeout`] bounds the wait. When the deadline expires,
//! the guest process receives `SIGKILL` and the call returns
//! [`GuestExit::TimedOut`]. [`Vm::probe`] checks that the entrypoint is alive
//! without running a guest binary, so it works on images without a shell.
//!
//! [`Vm`] validates lifecycle transitions: commands require `Running`,
//! `resume` requires `Paused`, and stopped VMs reject further operations.
//!
//! # Durable pause
//!
//! [`Vm::pause`] and [`Vm::resume`] are live operations: they keep the worker
//! and guest RAM in memory. A durable checkpoint that survives worker exit or
//! host reboot is a separate future subsystem. It is intentionally not modeled
//! by the current [`VmState`] transitions.
//!
//! [`run`] is a convenience wrapper for short-lived sessions. It starts a VM,
//! runs the closure, signals the guest init, and waits for the VM to exit.
//!
//! The worker keeps running until it is stopped. If the guest never exposes
//! the control socket, it keeps running until the idle command exits. Set
//! [`VmBuilder::idle`] to a bounded command when the caller needs a watchdog.
//!
//! # Requirements
//!
//! The host needs KVM and `libkrunfw` on Linux, or HVF on macOS. Windows builds
//! with a warning. Windows support is experimental. The VM boots under WHP on
//! x86_64 with the `windows-gnu` target and runs steps. The `windows-msvc`
//! targets are unsupported. They have never been built. Whether libkrunfw
//! works there is unknown.
//! The guest image must contain
//! the idle command, by default `/bin/sh` and `sleep`.
//!
//! This crate does not build or embed libkrunfw. The host needs a compatible
//! libkrunfw, or the application can call [`VmBuilder::library_dir`] with a
//! directory that holds the library. The worker then gets that directory on
//! its loader search path. The `cakwe` CLI owns the bundled copy and passes
//! the directory through the builder.
//!
//! # Terms
//!
//! - A *VM* is one virtual machine with its own guest kernel.
//! - A *vCPU* is one virtual CPU that the VM can run on.
//! - *libkrun* is the library that runs the VM.
//! - *virtio* is the device interface for guest disks and consoles.
//! - A *worker* is the child process that runs libkrun.
//! - An *entrypoint* is the idle process that keeps the guest alive.
//! - *vsock* is the virtual socket that carries guest control messages.

/// The build-time libkrunfw platform status.
///
/// See the status table in `crates/cakwe-vm/build.rs`. The value is one of
/// `tested`, `experimental`, `blocked`, or `unsupported`.
pub const LIBKRUNFW_PLATFORM_STATUS: &str = match option_env!("CAKWE_LIBKRUNFW_PLATFORM_STATUS") {
    Some(status) => status,
    None => "unknown",
};

/// The static guest agent binary for the build target.
///
/// The build script builds the agent for the musl target of the host
/// architecture. Set `CAKWE_AGENT_BIN` at build time to embed a
/// different static binary. A docs.rs build without `CAKWE_AGENT_BIN`
/// embeds an empty file.
pub const AGENT_BINARY: &[u8] = include_bytes!(env!("CAKWE_AGENT_BIN"));

pub(crate) mod config;
pub(crate) mod console;
pub(crate) mod control;
pub(crate) mod disk;
pub(crate) mod exec;
mod network_proxy;
pub(crate) mod state;
#[cfg(windows)]
mod suspend;
pub(crate) mod vm;
#[cfg(windows)]
pub(crate) mod winclient;
pub(crate) mod worker;

pub use config::ConfigError;
pub use config::{Network, VmBuilder, VmConfig};
pub use console::{Console, ConsoleOutput};
pub use control::Control;
pub use disk::DiskAttachment;
pub use exec::{ExecRequest, OutputSink, OutputStream, WindowSize};
#[cfg(unix)]
pub use krun_init_blob::ControlError as ControllerError;
#[cfg(unix)]
pub use krun_init_blob::Controller;
pub use network_proxy::NetworkProxyError;
pub use state::VmState;
pub use vm::{
    CaptureOptions, ExecCapture, GuestExit, GuestProcess, Signaler, Vm, WaitOptions,
    exec_capture_with, exec_capture_with_output, run,
};
pub use vm::{Result, VmError, WorkerError};
#[cfg(windows)]
pub use winclient::ControlError as ControllerError;
#[cfg(windows)]
pub use winclient::Controller;
pub use worker::{is_worker, worker_main};
