# cakwe-agent

This crate builds the static guest agent and PID 1 for cakwe virtual machines.

The `cakwe-agent` binary runs inside the guest.
It composes the overlay root, mounts volumes, serves the guest control channel, reports monitor statistics, and keeps the VM alive.
The agent uses no shell and no guest tools, so it works in distroless images.

The crate also exports helpers for the root `cakwe` build script.
The helpers return the package source directory, package version, and package license.

## Main API

The library exports three functions:

- `source_dir()` returns the directory that holds `Cargo.toml` and `src/`.
- `package_version()` returns the package version text.
- `package_license()` returns the package license expression text.

The manager invokes the binary at `/.cakwe/agent` with one subcommand.
When the kernel starts the binary as PID 1, the binary runs with no arguments and uses the built-in init path.
The main subcommands are:

- `mount <device> <path> [--read-only] [--fresh] [--overlay]` mounts one block device.
- `umount <path>` unmounts one mount point.
- `compose-root --lower <device>...` merges the lower disks and pivots to the merged root.
- `idle` keeps the process alive until the VM stops.
- `serve` binds the guest control server and keeps the process alive.
- `stats [paths...]` prints one JSON monitor snapshot.
- `watch-stats [--interval-ms N] [paths...]` prints one JSON snapshot per interval.
- `reset-peaks` clears the cgroup peak files.
- `binfmt register` and `binfmt status` manage qemu-user `binfmt_misc` entries.

## Usage

Use the library helpers from a build script:

```rust
fn main() {
    let source = cakwe_agent::source_dir();
    println!("source: {}", source.display());
    println!("version: {}", cakwe_agent::package_version());
    println!("license: {}", cakwe_agent::package_license());
}
```

The `cakwe` CLI and `cakwe-core` start the binary as the guest PID 1.
You normally do not run the agent directly.
Run it inside a Linux guest when you debug a guest boot.

## Features and platforms

The crate has no Cargo features.

The agent binary targets Linux guests.
It uses Linux mounts, vsock, pidfd, and cgroup files.
The guest can run any Linux distribution, including a distroless image.

An `aarch64-unknown-linux-gnu` agent build prepares a static libunwind compatibility directory.
The first such build needs clang and network access when the cache is empty.
See [Development](../../docs/development.md#prerequisites-mise-first).

## Documentation

- [Documentation index](../../docs/README.md)
- [Rust SDK](../../docs/sdk.md)
- [Development and supported platforms](../../docs/development.md#supported-platforms)

## License

This crate is dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for third-party notices.
