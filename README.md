# cakwe

Run OCI images and multi-step jobs in lightweight libkrun VMs, locally or through a `cakwe serve` server, with a Docker-style CLI.

Each job boots one virtual machine (libkrun/KVM) from an OCI image. The steps run in order inside that machine. Local runs need no daemon. The same binary provides the CLI and local execution. The binary can also run as a gRPC server. Other cakwe clients send jobs to that server.

## Features

- **One-shot or multi-step runs.** You can run a single command directly. You can also run a YAML job with steps that run in order in one VM boot. The steps stop at the first failure. The process then exits with the failing step's code, or 124 after a timeout.
- **Cached images and disks.** Cakwe pulls each layer once into a SHA-256 content-addressed store. Cakwe builds a base qcow2 disk once for each image. Each job runs on a fresh overlay disk over that base.
- **Volumes.** You give each volume a name. A volume holds a build cache between jobs. A successful job saves its volume changes. A failed or timed-out job discards its volume changes.
- **Data disks.** You create each data disk once from a tarball. Mount the disk read-only by default. A job can instead get a private writable copy. Cakwe never saves the changes back to the stored disk.
- **Layered environments.** Env layers apply in this order: image, job, then step. A higher layer replaces the value below it. `env_unset` removes a name at the job or step layer. Step variables apply to one step only.
- **Step timeouts and network control.** Step timeouts use values such as `300s`, `5m`, and `1h`. You can disable guest networking per job or for the whole server with `--no-network`.
- **Distroless-friendly.** Cakwe injects a statically linked agent into every base image. The agent mounts volumes and keeps the VM alive. Guest images need no shell and no mount tools. A shell-script step is the exception. That step needs `/bin/sh` in the image.
- **Local or remote.** By default, cakwe runs jobs in its own process against local directories. With `--server`, cakwe sends the same commands to a `cakwe serve` server over gRPC. You can protect the server with a bearer token.

## Requirements

- Your host must run Linux (x86_64 or arm64) with KVM, macOS (arm64) with HVF, or Windows (x86_64 or arm64) with the Windows Hypervisor Platform (Windows support is compile-checked; the VM layer follows smolvm's approach of AF_UNIX over WinSock). Builds embed libkrunfw by default. The build downloads the pinned library for your target. The download is SHA-256 verified. Set `CAKWE_LIBKRUNFW_BIN=/path/to/libkrunfw` to embed a locally built library instead. Build all variants from source with `scripts/build-libkrunfw.sh`. With either setting, cakwe embeds the library — no system libkrunfw needed at runtime.
- You need Rust 1.89 or newer to build cakwe.
- Add the musl target for the embedded guest agent: `rustup target add x86_64-unknown-linux-musl`.
- Use your host architecture in the target name.
- Or set `CAKWE_AGENT_BIN` to a prebuilt static agent binary. That setting skips the nested agent build.

### The embedded libkrunfw library

Every build embeds a libkrunfw library. Docs.rs builds are the only exception. Docs.rs has no network access. The build downloads the pinned library for your target by default. The build verifies the SHA-256 sum before it embeds the library. A mismatch fails the build.

Pinned artifacts exist for these targets:

- Linux x86_64 (`libkrunfw-x86_64-linux.so.6.0.0`)
- Linux arm64 (`libkrunfw-aarch64-linux.so.6.0.0`)
- Windows x86_64 (`libkrunfw-x86_64-windows.dll`)
- Windows arm64 (`libkrunfw-aarch64-windows.dll`)
- macOS arm64 (`libkrunfw-aarch64-macos.dylib`)

Set `CAKWE_LIBKRUNFW_BIN=/path/to/libkrunfw` to embed a locally built library instead. Set `CAKWE_LIBKRUNFW_URL_BASE` to download from a mirror. The mirror must serve the exact file names above.

Build all variants from source with the helper script:

```sh
git clone https://github.com/containers/libkrunfw libkrunfw
LIBKRUNFW_DIR=./libkrunfw ./scripts/build-libkrunfw.sh
```

The script writes the artifacts to `dist/libkrunfw/`. It also writes `dist/libkrunfw/SHA256SUMS`. Publish the artifacts at the download location. Update the pinned hashes in `crates/cakwe-vm/build.rs`. The script needs a kernel build toolchain. It needs GCC for the kernel builds. It needs mingw-w64 for the Windows x86_64 link. It needs clang and lld for the arm64 and macOS links.

## Quickstart

```sh
cargo build --release

# Run one command in an image (no shell involved):
./target/release/cakwe run alpine:3.20 echo hello from the guest

# Or run a shell script (the image must contain /bin/sh):
./target/release/cakwe run --run 'echo hello' alpine:3.20
```

Put global options before the subcommand. Global options are `--store-dir`, `--cache-dir`, `--server`, and `--token`. For example: `cakwe --store-dir ./store --cache-dir ./cache run ...`.

## Configuration files

For multi-step jobs, use a YAML file (version `1`):

```yaml
version: "1"
image: alpine:3.20
env:                    # job-level environment, applied to every step
  CI: "true"
timeout: "600s"         # default per-step timeout
steps:
  - name: test
    run: cargo test --locked        # shell script via /bin/sh -c, or use cmd:
    timeout: "300s"
    volumes:
      - name: cargo-cache
        path: /root/.cargo/registry
  - name: lint
    cmd: ["cargo", "clippy", "--", "-D", "warnings"]
```

The referenced volume must exist first. Create it with `cakwe volume create cargo-cache` (see below). Each step sets exactly one of `run` or `cmd`.

The `run` field holds a shell script. The `cmd` field holds an argument list. The name of the program is the first element. Steps may also set `env`, `env_unset`, `cwd`, `timeout`, and `volumes`.

The job level may also set `env_unset` and `data_disks`. Each data disk sets `name`, `path`, and optionally `read_only`. The default value of `read_only` is `true`.

```sh
cakwe validate cakwe.yaml        # check a file without running it ('-' reads stdin)
cakwe run --file cakwe.yaml      # run it
```

**Note:** Do not combine `--file` mode with ad-hoc run options. The `resources.network: false` setting works in file mode. Cakwe currently rejects non-default `resources.vcpus` (default 2) and `resources.memory_mib` (default 2048) values instead of applying them.

## Volumes and data disks

```sh
cakwe volume create cargo-cache --size 8GiB   # default 1GiB, in multiples of 128MiB
cakwe volume ls
cakwe volume rm cargo-cache
cakwe volume export cargo-cache cargo-cache.tar.gz   # write the volume as a tar archive
# With --server the archive streams from the server to this host.

cakwe data-disk create fixtures fixtures.tar.gz   # plain, gzip or zstd tar, or '-' for stdin
cakwe run --data fixtures:/data alpine:3.20 ls /data
```

Mount a volume for one step with `-v NAME:/path`. Mount a data disk for the whole job with `--data NAME:/path[:ro|:rw]`. The default mode is `ro`.

## Server mode

```sh
# Terminal 1: start the server (defaults to 127.0.0.1:50051)
cakwe serve --listen 127.0.0.1:50051 --token secret

# Terminal 2: use it through the same CLI
cakwe --server http://127.0.0.1:50051 --token secret run --file cakwe.yaml
```

The token can also come from the `CAKWE_TOKEN` environment variable. Set the token with the global `--token` option or with `serve --token`. If you set both options, the values must match. Cakwe refuses a non-loopback listen address with no token. `cakwe validate` always runs locally. Add `--no-network` to `serve` to disable guest networking for every job that server runs.

## Command reference

Global options: `--store-dir` (`CAKWE_STORE_DIR`, default `~/.local/share/cakwe/store`), `--cache-dir` (`CAKWE_CACHE_DIR`, default `~/.cache/cakwe/cache`), `--server URL` (`CAKWE_SERVER`), `--token TOKEN` (`CAKWE_TOKEN`), `-q`/`--quiet`, `--verbose`.

Pull and first-run preparation print progress lines to standard error. Each layer shows one status line with its state, percent, and sizes. A terminal updates the active layer line in place. A pipe or CI log shows finished lines only. Standard output keeps the result lines. Use `-q` to hide progress. Use `--verbose` to show cached layers and disk details.

| Command | Purpose |
|---|---|
| `run [-f FILE \| IMAGE [COMMAND...]]` | Run a config file, a `--run` script, or one command in an image |
| `pull IMAGE` | Pull an OCI image into the store |
| `images`, `image ls\|inspect\|rm` | List, inspect (by manifest-digest ID), or remove images |
| `prune` | Remove base disks that no indexed image needs |
| `stats` | Print store and cache usage |
| `volume create\|ls\|inspect\|rm\|export`, `volumes` | Manage durable volumes |
| `data-disk create\|ls\|inspect\|rm` | Manage tarball-backed data disks |
| `validate FILE` | Check a configuration file and run no job (`-` reads stdin) |
| `serve [--listen ADDR] [--no-network] [--token TOKEN]` | Start the gRPC server (default `127.0.0.1:50051`) |
| `completions SHELL` | Print a shell completion script for `SHELL` to standard output |

Options for ad-hoc `run`: `--run SCRIPT` (via `/bin/sh -c`), `-e`/`--env NAME=value` (repeatable), `--env-unset NAME`, `-w`/`--workdir PATH`, `--timeout DURATION`, `-v`/`--volume NAME:/path`, `--data NAME:/path[:ro|:rw]`, `--network`/`--no-network` (network is on by default).

## How it works

1. Pull the OCI image's manifest, config, and layers into the content-addressed store. Skip layers that the store already has.
2. Build a base disk in qcow2 format that the guest can boot. Cache the base disk per image. The build uses pure Rust ext4 and qcow2 code. It calls no `qemu-img` and no `mke2fs`.
3. Create a per-job qcow2 overlay. Attach the volumes and data disks for the job. Boot one libkrun VM in a supervised worker process.
4. Run the steps in order over the guest control channel. Capture stdout, stderr, and each exit code. The injected agent mounts the disks. The agent also acts as the idle entrypoint when the job needs one.
5. Stop the VM. Keep volume changes only after a successful job. Discard the per-job overlay.

## Workspace layout

- `src/` — the `cakwe` binary: CLI, config conversion, and the local/remote gRPC modes
- `crates/cakwe-core/` — job orchestration: images → disks → booted VMs, plus the resource lifecycle
- `crates/cakwe-config/` — YAML job configuration types and validation
- `crates/cakwe-proto/` — the `cakwe.v1` gRPC wire protocol
- `crates/cakwe-vm/` — libkrun VM boot, supervised worker, and in-guest exec
- `crates/cakwe-disk/` — builds ext4 and qcow2 disks from OCI layers in pure Rust, plus overlays, cache disks, and data disks
- `crates/cakwe-image/` — OCI reference resolution and layer pulling
- `crates/cakwe-progress/` — progress events for pull, rootfs build, and cache steps
- `crates/cakwe-store/` — object store keyed by SHA-256 digest
- `crates/cakwe-agent/` — static in-guest agent for mounting volumes and idling

## Development

```sh
cargo fmt
cargo clippy --all-targets --all-features -- -D warnings
cargo test --workspace   # a few registry tests are ignored without network access
```

## License

This project is dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option. See [LICENSE](LICENSE) for details.
