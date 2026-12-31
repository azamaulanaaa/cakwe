# cakwe

Fast, ephemeral CI jobs in lightweight VMs — from the OCI images you already use.

Define a job once in YAML, or run a single command. Run it on your laptop with one binary and no daemon, or submit the same job to the same binary running as a server on your CI machines. There is no cluster and no separate agent to install and operate.

Every run starts clean, isolated from your host and from the previous run. The job saves the named volumes you choose — your build caches — after every job.

## Quickstart

New to cakwe? Follow the [Getting started guide](docs/getting-started.md).

- Tested platforms: x86_64 Linux (GNU) and aarch64 Linux (GNU) with KVM, plus x86_64 Windows (GNU) under WHP. On Linux your user needs access to `/dev/kvm`.
- Experimental host: arm64 macOS — see [Supported platforms](docs/development.md#supported-platforms).
- The guest OS is always Linux; only the host varies.

Build first (see [Development](docs/development.md) for prerequisites, including installing the versioned tools with mise). A default build bundles no payloads. Build with the payload features you want, or supply the external files:

```sh
cargo build --release   # default: no bundled payloads
cargo build --release --features bundle-libkrunfw,bundle-qemu,bundle-gvproxy,bundle-agent
./target/release/cakwe run alpine:3.20 echo hello from the guest
./target/release/cakwe run --run 'echo hello' alpine:3.20   # shell script; the image must contain /bin/sh
```

Global options go before the subcommand — for example, set a store and cache directory, then run. The full list is in the [Command reference](docs/cli.md).

## Features

- **A clean run, every time.** Each job starts fresh. The job discards its other changes when it ends. Leftover files from the last run cannot affect the next one. The job saves named volumes after every job.
- **CI-shaped jobs.** Run a single command, or a multi-step YAML pipeline whose steps run in order and stop at the first failure. Exit codes propagate (124 after a timeout), and each step can have its own timeout (300s, 5m, 1h).
- **Deploys in minutes.** One binary, no daemon for local runs, no cluster to operate. The same binary is the CLI and the optional job server, so scaling out is just more machines running the same binary.
- **Fast repeat runs.** Images are pulled and prepared once and reused across jobs, so repeat runs skip straight to starting your job.
- **Build caches between jobs.** Named volumes carry caches (Cargo, npm, build directories, …) between jobs. A job saves its cache when it ends. A failed job saves its partial writes too. Set `fresh: true` on the mount for a guaranteed clean cache.
- **Bring your code, keep your host clean.** A directory snapshot is taken as the job starts and mounted writable inside the job — builds and code generators can write freely, but nothing ever writes back to your host directory.
- **Works with minimal images.** The injected agent runs as the guest PID 1, so distroless and shell-less images work out of the box; only a shell-script step needs a shell in the image.
- **Test on the other architecture.** Run an arm64 image on an x86_64 host to smoke-test multi-arch builds without separate hardware. See [Foreign-architecture workloads](docs/configuration.md#foreign-architecture-workloads).
- **Hermetic when you want it.** Layered environments (image → job → step) plus per-job or per-server network-off switches for offline, reproducible runs.

## Documentation

- [Documentation index](docs/README.md)
- [Getting started](docs/getting-started.md): installation, first local command, first YAML job, and server quickstart.
- [LLM getting started](docs/getting-started.llm.md): compact reference for AI coding assistants.
- [Jobs and configuration](docs/configuration.md): jobs, steps, environments, resources, volumes, snapshots, caches, and `.cakweignore`.
- [Server mode](docs/server.md): remote job submission and server behavior.
- [Command reference](docs/cli.md): global options, output, commands, and options for `run`.
- [Rust SDK](docs/sdk.md): the workspace libraries, builders, callbacks, and outcomes.
- [Development](docs/development.md): contributing, prerequisites, builds, publishing, checks, internals, and supported platforms.
- [Third-party licenses](THIRD_PARTY_LICENSES.md)

## License

- This project is dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option. See [LICENSE](LICENSE) for details.
- The libkrunfw library, the `cakwe-libkrunfw` Rust build driver, and the `cakwe-clang` toolchain helper are LGPL-2.1-only.
- The guest kernel inside the CLI's bundled libkrunfw, and the separate `cakwe-kernel` payload bundled with `bundle-kernel`, are GPL-2.0-only.
- qemu-user is in the GPL-2.0 family:
  - The CLI bundles one qemu-user binary for the opposite architecture when `bundle-qemu` is enabled.
  - A release that ships it must include the qemu source and license for the exact version.
- gvproxy is Apache-2.0:
  - The CLI bundles one pinned gvproxy binary for the build target when `bundle-gvproxy` is enabled.
- The CLI bundles the guest agent built from the `cakwe-agent` source when `bundle-agent` is enabled. `cakwe-agent` is MIT OR Apache-2.0. An aarch64 Linux agent statically links libunwind 1.8.3, licensed under MIT.
- `cakwe-protocol`, including the guest control protocol, the host client, and the guest server, is MIT OR Apache-2.0. The guest control protocol uses a protobuf schema and a cakwe-owned guest server.
- The cakwe-vm and cakwe-core libraries do not bundle libkrunfw, the guest kernel, qemu, gvproxy, or the guest agent.
- See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
