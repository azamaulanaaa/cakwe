# Rust SDK

The workspace crates are libraries too. `cakwe-agent` builds both the guest agent binary and a library helper that returns its package source directory, package version, and package license. The root `cakwe` CLI bundles the static guest agent with the `bundle-agent` feature and resolves an external agent file without it. The `cakwe-vm` and `cakwe-core` libraries do not bundle the agent. The application supplies the agent file to `CakweBuilder::prepare`, `VmBuilder::build`, or `VmBuilder::start`. cakwe-core runs a job against one store and one cache.

## Crate guides

- [cakwe-agent](../crates/cakwe-agent/README.md): guest agent binary and package metadata helpers.
- [cakwe-core](../crates/cakwe-core/README.md): job orchestration, images, volumes, snapshots, and VM sessions.
- [cakwe-ext4](../crates/cakwe-ext4/README.md): basic ext4 image writer and reader.
- [cakwe-platform](../crates/cakwe-platform/README.md): platform parsing and workload classification.
- [cakwe-progress](../crates/cakwe-progress/README.md): progress events, sinks, and throttling.
- [cakwe-protocol](../crates/cakwe-protocol/README.md): guest control protocol, host client, and guest server.
- [cakwe-versions](../crates/cakwe-versions/README.md): pin file parser, license metadata, and bundled payloads.
- [cakwe-vm](../crates/cakwe-vm/README.md): libkrun VM boot and control.
- [cakwe-clang](../crates/cakwe-clang/README.md): clang, LLD, and LLVM toolchain helper.
- [cakwe-libkrunfw](../crates/cakwe-libkrunfw/README.md): libkrunfw build driver.

## Orchestration example

```rust
use cakwe_core::{CakweBuilder, Job, RunOptions, Step, StoreSource};

async fn example() -> Result<(), Box<dyn std::error::Error>> {
    let manager = CakweBuilder::new().prepare(
        StoreSource::Directory("./store".into()),
        "./cache",
        "/path/to/cakwe-agent",
    )?;
    let job = Job::new("alpine:3.22").step(Step::sh("echo hello"));

    // Run with the defaults.
    let _ = manager.run(&job).await?;

    // Or select callbacks and a progress sink with one options value.
    let options = RunOptions::new().on_step(|finished| {
        println!("{} -> {}", finished.result.program, finished.result.code);
    });
    let outcome = manager.run_with(&job, options).await?;

    for step in &outcome.steps {
        println!("{}: {}", step.result.program, step.result.code);
    }
    Ok(())
}
```

- RunOptions methods: image_id (run an indexed image), on_step_start, on_step, on_boot, on_sample, on_output, on_queued, progress, cancel_token. A new option is one method.
- on_boot receives BootEvent::Started before boot work and the final BootReport on success, failure, and cancel. The final report carries the boot outcome, total time, and completed phase times.
- The standalone builders are consuming: setters take ownership and return it. Each terminal method takes ownership too. The terminal methods include `build`, `prepare`, `resolve`, `start`, and `pull`. A builder cannot run its terminal method twice. Construct a new builder to retry. Chain the calls, or reassign a named binding. The resulting manager is reusable: its pull and run methods take &self.
- Errors are split per module under composing root errors per crate (VmError in cakwe-vm, DiskError, ImageError, ResolveError, DigestError, and StoreError in cakwe-core, and Error in the root CLI config module). Each type's rustdoc lists its error variants and messages.
- `CakweBuilder::prepare`, `VmBuilder::build`, and `VmBuilder::start` take the static guest agent file as a required parameter. The manager reads the file to build the agent layer at `/.cakwe/agent`, and the VM worker reads the same file at VM start for `/init.cakwe`. A missing, unreadable, or empty agent file fails with an error that names the path. The `cakwe` CLI extracts a bundled agent payload when `bundle-agent` is enabled, or uses `CAKWE_AGENT_BIN` or an executable-adjacent `cakwe-agent` file otherwise, and passes the path to `CakweBuilder::prepare`; the manager forwards the same path to `VmBuilder::start` for each VM.
- Debug output shows environment keys only, never values.
- For a custom progress sink, implement the report method. Progress::noop() drops every event; Progress::from_closure wraps a function.
- with_progress returns a manager with another progress sink.
- Outcome.steps holds one FinishedStep per step, with its result and optional measured report.
- Outcome.boot_report holds the measured pre-step boot report for a completed run. Its value is Some(BootReport) and matches the final report from the on_boot callback.
- The `root`, `monitor`, `mounts`, and `network` boot phases also count in `JobReport.time_taken`. The `disk`, `vm`, and `guest` boot phases do not count in `JobReport.time_taken`. Do not add `BootReport.time_taken` to `JobReport.time_taken`.
- boot is async and returns a VmSession for manual control whose methods block — run them on a blocking thread. into_async wraps it in an AsyncVmSession whose exec, stop, and delete methods each run on a blocking thread; call runs any other session method.

Run cargo doc --open for the full API.

