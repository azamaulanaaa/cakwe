# cakwe-core

This crate runs cakwe jobs and manages images, base disks, volumes, snapshots, and VM sessions.

`cakwe-core` is the layer between a job description and a booted VM.
It pulls the image, builds the base disk once, creates a fresh job disk, boots the VM, runs each step, and collects the outcome.
It also exposes the image, volume, snapshot, and VM session lifecycle.

## Main API

- `CakweBuilder` builds one `Cakwe` manager with `prepare(store_source, cache_dir, agent_bin)`.
- `Cakwe` runs jobs and manages resources. It provides `pull`, `pull_with`, `image`, `images`, `remove_image`, `remove_all_images`, `stats`, `volume`, `volumes`, `create_volume`, `remove_volume`, `boot`, `run`, `run_with`, and `shutdown`.
- `StoreSource` selects a caller-supplied `Store` or a local object store directory.
- `Job`, `Step`, `Resources`, `VolumeMount`, and `SnapshotMount` describe the work.
- `RunOptions` selects callbacks, progress reporting, cancellation, and image id.
- `PullOptions` selects the platform and the layer download bound.
- `Outcome`, `StepResult`, `FinishedStep`, `StartedStep`, and `BootReport` hold results and timing data.
- `VmSession` controls one booted VM with `exec`, `pause`, `resume`, `stop`, and `delete`.
- `AsyncVmSession` wraps a session with async `exec`, `stop`, `delete`, and `call`.
- `Store`, `Image`, `ImageId`, `Volume`, `VolumeName`, `BaseDisk`, and `Stats` name stored resources.
- `AdmissionPolicy`, `AdmissionMode`, `HostInfo`, and `CancelToken` control host admission and cancellation.
- `spool_dir` and `spool_dir_with_progress` spool a host directory into a snapshot tar file.
- `Error`, `HostError`, `GuestError`, `InputError`, `ResourceError`, `DiskError`, and `ImageError` group the error types.

The crate re-exports platform, progress, VM, ext4, and object store types at the crate root.
The re-exported `is_worker` and `worker_main` functions support the VM worker process.

## Usage

The executable must dispatch the worker before it starts a Tokio runtime.
The caller supplies a static guest agent file.
The caller also supplies a Tokio runtime in the application.

```rust
use cakwe_core::{CakweBuilder, Job, Step, StoreSource, is_worker, worker_main};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if is_worker() {
        worker_main()?;
        return Ok(());
    }

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run())
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let manager = CakweBuilder::new().prepare(
        StoreSource::Directory("./store".into()),
        "./cache",
        "/path/to/cakwe-agent",
    )?;
    let job = Job::new("alpine:3.20").step(Step::sh("echo hello"));
    let outcome = manager.run(&job).await?;
    for step in &outcome.steps {
        println!("{} -> {}", step.result.program, step.result.code);
    }
    Ok(())
}
```

Step failures are part of the `Outcome`.
Only setup failures from the image, disk, or VM stages return an `Error`.

## Features and platforms

The crate has no Cargo features.

The crate supports the same VM hosts as `cakwe-vm`:

- Tested: `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` with KVM.
- Tested: `x86_64-pc-windows-gnu` with WHP.
- Experimental: `aarch64-apple-darwin` with HVF.
- Experimental: `aarch64-pc-windows-gnu`. Runtime is untested.
- Blocked: static musl hosts (`x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`) cannot load libkrunfw at runtime.
- Unsupported: `windows-msvc` targets.

The guest is always Linux.
The application supplies the static guest agent file to `CakweBuilder::prepare`.
`cakwe-core` does not build or bundle the agent, qemu, libkrunfw, or gvproxy.

For a foreign-architecture workload, supply a qemu-user directory with `CakweBuilder::qemu_dir` or the environment variables.
For guest network access, supply a gvproxy binary with `CakweBuilder::gvproxy_bin` or the environment.
For a runtime libkrunfw, add its directory with `CakweBuilder::library_dir`.

See [Supported platforms](../../docs/development.md#supported-platforms) and [Foreign-architecture workloads](../../docs/configuration.md#foreign-architecture-workloads).

## Documentation

- [Documentation index](../../docs/README.md)
- [Rust SDK](../../docs/sdk.md)
- [Configuration](../../docs/configuration.md)
- [Server mode](../../docs/server.md)

## License

This crate is dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
