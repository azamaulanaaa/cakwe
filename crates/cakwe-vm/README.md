# cakwe-vm

This crate boots and controls one libkrun virtual machine with a supervised worker and a vsock control channel.

The crate wraps one job VM:

- the root disk is a local qcow2 image
- the guest agent from the caller-supplied path runs as PID 1
- a vsock control socket starts processes inside the guest

The caller supplies the qcow2 path.
`cakwe-core` builds the base disk and the job overlay.

## Main API

- `VmBuilder` configures and starts a VM with `build` or `start`.
- `VmConfig` and `ConfigError` hold and validate the VM configuration.
- `Vm` controls a running VM with `exec`, `exec_capture_with_output`, `probe`, `pause`, `resume`, `stop`, and `wait`.
- `VmState` is the lifecycle state.
- `Control` selects the host control endpoint with `Control::unix_socket`.
- `ExecRequest`, `GuestProcess`, `GuestExit`, `Signaler`, `ExecCapture`, `CaptureOptions`, `WaitOptions`, and `StreamingProcess` control guest processes.
- `Console`, `ConsoleOutput`, and `DiskAttachment` configure console output and extra disks.
- `VmError`, `KrunError`, `WorkerError`, and `Result` are the error types.
- `Controller` and `ControllerError` are re-exported from `cakwe-protocol` for the control channel.
- `is_worker`, `worker_main`, and `run` support the supervised worker and short-lived sessions.
- `LIBKRUNFW_PLATFORM_STATUS` is the build-time libkrunfw platform status.

## Usage

```rust
#[cfg(unix)]
use std::os::fd::AsFd;
use std::time::Duration;

use cakwe_vm::{Control, ExecRequest, VmBuilder};

#[cfg(unix)]
fn example() -> Result<(), cakwe_vm::VmError> {
    let socket = std::path::PathBuf::from("/tmp/cakwe.sock");
    let vm = VmBuilder::new()
        .vcpus(2)
        .memory_mib(2048)
        .control_timeout(Duration::from_secs(30))
        .start(
            "/work/job.qcow2",
            Control::unix_socket(socket),
            "/path/to/cakwe-agent",
        )?;

    let request = ExecRequest::new("/bin/echo").arg("echo").arg("hello");
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let mut process = vm.exec(&request, None, stdout.as_fd(), stderr.as_fd())?;
    process.wait()?;

    vm.stop()?;
    Ok(())
}
```

On Windows, `Vm::exec` takes owned stdio readers and writers instead of borrowed file descriptors.

The executable must check `is_worker()` and call `worker_main()` in the worker process.
The `cakwe` binary does this dispatch.

## Features and platforms

The crate has no Cargo features.

The supported hosts follow the build script status:

- Tested: `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` with KVM.
- Tested: `x86_64-pc-windows-gnu` with WHP.
- Experimental: `aarch64-apple-darwin` with HVF. No successful macOS-host build or runtime test exists yet.
- Experimental: `aarch64-pc-windows-gnu`. Runtime is untested.
- Blocked: static musl hosts (`x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`) cannot load libkrunfw with `dlopen`.
- Unsupported: `windows-msvc` targets.

The guest is always Linux.
The host needs a compatible libkrunfw or a directory passed to `VmBuilder::library_dir`.
The crate does not build or bundle libkrunfw or the guest agent.
The caller passes the static guest agent file to `VmBuilder::build` or `VmBuilder::start`.

Guest network access needs a gvproxy binary from `VmBuilder::network_proxy`, `CAKWE_GVPROXY_BIN`, or `PATH`.
The default idle command is `["/bin/sh", "-c", "exec sleep 3600"]`.
Set `VmBuilder::idle` when the image has no shell.

See [Supported platforms](../../docs/development.md#supported-platforms).

## Documentation

- [Documentation index](../../docs/README.md)
- [Rust SDK](../../docs/sdk.md)
- [Configuration](../../docs/configuration.md)

## License

This crate is dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for third-party notices.
