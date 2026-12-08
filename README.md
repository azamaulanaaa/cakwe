# cakwe

Run OCI images and multi-step jobs in lightweight libkrun VMs, locally or through a `cakwe serve` server, with a Docker-style CLI.

Each job boots one virtual machine (libkrun/KVM) from an OCI image. The steps run in order inside that machine. Local runs need no daemon. The same binary provides the CLI and local execution. The binary can also run as a gRPC server. Other cakwe clients send jobs to that server.

## Features

- **One-shot or multi-step runs.** You can run a single command directly. You can also run a YAML job with steps that run in order in one VM boot. The steps stop at the first failure. The process then exits with the failing step's code, or 124 after a timeout.
- **Cached images and disks.** Cakwe pulls each layer once into a SHA-256 content-addressed store. Cakwe builds a base qcow2 disk once for each image. Each job runs on a fresh overlay disk over that base.
- **Volumes.** You give each volume a name. A volume holds a build cache between jobs. A successful job saves its volume changes. A failed or timed-out job discards its volume changes. A missing volume is created on first use. A mount can set the volume size.
- **Directory snapshots.** You name a host directory in the job configuration or with `--data-dir`. Cakwe spools the directory before the job starts. The guest sees the spool-time content at the mount path. The mount is always writable in the guest. The writable disk is a private per-job copy. Cakwe discards guest writes at the end of the job. Guest writes never return to the host directory.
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
volumes:                # job-level volumes, mounted for the whole job
  - name: cargo-cache
    path: /root/.cargo/registry
    size: 8GiB          # optional, used when the volume is created
data:
  - dir: ./fixtures     # host directory, resolved against this file
    path: /data         # guest mount path, mounted for the whole job
steps:
  - name: test
    run: cargo test --locked        # shell script via /bin/sh -c, or use cmd:
    timeout: "300s"
    volumes:            # step-level volumes, mounted for this step
      - name: target-cache
        path: /work/target
  - name: lint
    cmd: ["cargo", "clippy", "--", "-D", "warnings"]
```

A missing volume is created automatically before the job starts. The optional `size` sets the virtual size of a new volume. An existing volume with a different size is an error. Each step sets exactly one of `run` or `cmd`.

The `run` field holds a shell script. The `cmd` field holds an argument list. The name of the program is the first element. Steps may also set `env`, `env_unset`, `cwd`, `timeout`, and `volumes`.

The job level may also set `cwd`, `env_unset`, `data`, and `volumes`. A job-level `cwd` is the default working directory for every step that sets no `cwd`. Each `data` entry sets `dir` and `path`. The `dir` value is a host directory. The `path` value is the absolute guest mount path. A relative `dir` resolves against the directory that contains the configuration file. For `--file -`, a relative `dir` resolves against the current directory. An absolute `dir` is valid. The snapshot mount is always writable in the guest.

**Breaking change:** in version `1`, `data` entries set `dir` and `path` only. The old `name` and `read_only` fields are errors. The `data-disk` command and the `--data` option no longer exist. `volume export` writes a directory. The export no longer writes a tar archive file.

```sh
cakwe validate cakwe.yaml        # check a file without running it ('-' reads stdin)
cakwe run --file cakwe.yaml      # run it
```

**Note:** Do not combine `--file` mode with ad-hoc run options. The `resources.network` setting works in file mode. `resources.vcpus` and `resources.memory_mib` set the VM limits.

## Volumes and snapshots

```sh
cakwe volume create cargo-cache --size 8GiB   # optional: a run creates a missing volume
cakwe volume ls
cakwe volume rm cargo-cache
cakwe volume export cargo-cache ./cache-out   # write the volume as a directory
# With --server the volume content streams from the server to this host.
# This host extracts the stream into the target directory.

cakwe run --data-dir ./fixtures:/data alpine:3.20 ls /data
```

Mount a volume for one step with `-v NAME:/path`. Mount a snapshot for the whole job with `--data-dir HOSTDIR:/path`. Repeat `--data-dir` for more directories. The host directory resolves against the current directory.

### Snapshot semantics

A snapshot is not a live mount and not a bind mount. Cakwe spools the host directory before the job starts. The guest sees the spool-time content. Host changes after the spool step are not visible in the guest.

The snapshot mount is always writable in the guest. A formatter, a code generator, or a build tool can write in the working copy. The writable disk is a private per-job copy. Cakwe discards guest writes at the end of the job. Guest writes never return to the host directory. Writable does not mean write-back. To return data to the host, write the data to a volume in the job. Export the volume to a directory after the job.

A snapshot has no name. Cakwe builds the snapshot disk directly for the job. Cakwe never stores the snapshot in the store.

### The `.cakweignore` file

Put a `.cakweignore` file at the root of the snapshot directory to exclude paths from the snapshot. Cakwe reads the file at the root only. The file never enters the guest.

Each line holds one pattern:

- A blank line matches nothing. A line that starts with `#` is a comment.
- A pattern that starts with `!` includes a match. The last matching pattern decides.
- A trailing `/` matches directories only.
- A leading `/` anchors the pattern at the snapshot root. A pattern with a `/` in the middle also anchors at the root.
- A pattern without a `/` matches the basename at any depth.
- `*` and `?` do not cross `/`. `**` crosses `/`. A character class such as `[a-z]` matches one character in the class.
- A backslash before a leading `#` or `!` removes the special meaning.

Cakwe does not descend into an excluded directory. A negation therefore cannot include a file inside an excluded directory.

The spool step preserves empty directories, dotfiles, file modes (masked to `0o777`), and modification times. The spool step preserves symlinks as symlinks and never follows them. A FIFO, a socket, or a device file in the snapshot directory is an error. The error names the relative path. Add the path to `.cakweignore` to exclude the file.

## Base disk cache

Cakwe builds one bootable base disk for each image manifest and agent version. Every job from that image starts a private overlay over the base. The base is reused, so a later job does not extract the layers again.

```sh
cakwe cache ls        # KEY REFERENCE STORED_SIZE
cakwe cache rm KEY    # remove one disk
cakwe cache prune     # remove disks that no indexed image needs
```

`cache rm` refuses a disk that an indexed image uses. Remove the image first. `cakwe prune` is the full sweep. It removes orphaned base disks and store objects. The store sweep is skipped while a pull runs.

Do not remove a base disk while a job from that image runs. The running overlay reads the base disk.

## Server mode

```sh
# Terminal 1: start the server (defaults to 127.0.0.1:50051)
cakwe serve --listen 127.0.0.1:50051 --token secret

# Terminal 2: use it through the same CLI
cakwe --server http://127.0.0.1:50051 --token secret run --file cakwe.yaml
```

The address can also come from the `CAKWE_ADDR` environment variable. The token can also come from the `CAKWE_TOKEN` environment variable. Set the token with the global `--token` option or with `serve --token`. If you set both options, the values must match. Cakwe refuses a non-loopback listen address with no token. `cakwe validate` always runs locally. Add `--no-network` to `serve` to disable guest networking for every job that server runs.

## Command reference

Global options: `--store-dir` (`CAKWE_STORE_DIR`, default `~/.local/share/cakwe/store`), `--cache-dir` (`CAKWE_CACHE_DIR`, default `~/.cache/cakwe/cache`), `--server URL` (`CAKWE_ADDR`), `--token TOKEN` (`CAKWE_TOKEN`), `-q`/`--quiet`, `--verbose`.

Pull and first-run preparation print progress lines to standard error. Each layer shows one status line with its state, percent, and sizes. A terminal updates the active layer line in place. A pipe or CI log shows finished lines only. Standard output keeps the result lines. Use `-q` to hide progress. Use `--verbose` to show cached layers and disk details.

| Command | Purpose |
|---|---|
| `run [-f FILE \| IMAGE [COMMAND...]]` | Run a config file, a `--run` script, or one command in an image |
| `pull IMAGE` | Pull an OCI image into the store |
| `image ls\|inspect\|rm` | List, inspect (by manifest-digest ID), or remove images |
| `prune` | Remove base disks and store objects that no image needs |
| `stats` | Stream realtime stats from the active server job (needs a server) |
| `volume create\|ls\|inspect\|rm\|export` | Manage durable volumes |
| `cache ls\|rm\|prune` | List, remove, or prune the prepared base disk cache |
| `validate FILE` | Check a configuration file and run no job (`-` reads stdin) |
| `serve [--listen ADDR] [--no-network] [--token TOKEN]` | Start the gRPC server (default `127.0.0.1:50051`) |
| `completions SHELL` | Print a shell completion script for `SHELL` to standard output |

Options for ad-hoc `run`: `--run SCRIPT` (via `/bin/sh -c`), `-e`/`--env NAME=value` (repeatable), `--env-file FILE` (repeatable), `--env-unset NAME`, `-w`/`--workdir PATH`, `--timeout DURATION`, `-v`/`--volume NAME:/path`, `--data-dir HOSTDIR:/path` (repeatable), `--network`/`--no-network` (network is on by default).

## How it works

1. Pull the OCI image's manifest, config, and layers into the content-addressed store. Skip layers that the store already has.
2. Build a base disk in qcow2 format that the guest can boot. Cache the base disk per image. The build uses pure Rust ext4 and qcow2 code. It calls no `qemu-img` and no `mke2fs`.
3. Spool each snapshot directory to a tar file. Create a per-job qcow2 overlay. Attach the volumes for the job. Build each snapshot disk from its spool file into the per-session slot. Boot one libkrun VM in a supervised worker process.
4. Run the steps in order over the guest control channel. Capture stdout, stderr, and each exit code. The injected agent mounts the disks. The agent also acts as the idle entrypoint when the job needs one.
5. Stop the VM. Keep volume changes only after a successful job. Discard the per-job overlay.

## Rust SDK

The workspace crates are libraries too. `cakwe-core` runs a job against one store and one cache:

```rust
use cakwe_core::{Cakwe, Job, RunOptions, Step};

async fn example() -> Result<(), Box<dyn std::error::Error>> {
    let manager = Cakwe::builder()
        .store_dir("./store")
        .cache_dir("./cache")
        .build()?;
    let job = Job::new("alpine:3.22").step(Step::sh("echo hello"));

    // Run with the defaults.
    let _ = manager.run(&job).await?;

    // Or select callbacks and a progress sink with one options value.
    let outcome = manager
        .run_with(
            &job,
            RunOptions::new().on_step(|finished| {
                println!("{} -> {}", finished.result.program, finished.result.code);
            }),
        )
        .await?;

    for step in &outcome.steps {
        println!("{}: {}", step.result.program, step.result.code);
    }
    Ok(())
}
```

- `RunOptions` has `image_id` to run an indexed image, plus `on_step`, `on_sample`, `on_output`, and `progress`. A new option is one method.
- `Cakwe::with_progress` returns a manager with another progress sink.
- `Outcome.steps` holds one `FinishedStep` per step, with the result and the measured report.
- `Cakwe::boot` returns a blocking `VmSession` for manual control. Run its methods on a blocking thread. `VmSession::into_async` wraps it in an `AsyncVmSession`, whose `exec`, `stop`, and `delete` methods run each call on a blocking thread. `AsyncVmSession::call` runs any other session method.

Run `cargo doc --open` for the full API.

## Workspace layout

- `src/` — the `cakwe` binary: CLI, config conversion, and the local/remote gRPC modes
- `crates/cakwe-core/` — job orchestration: images → disks → booted VMs, plus the resource lifecycle
- `crates/cakwe-config/` — YAML job configuration types and validation
- `crates/cakwe-proto/` — the `cakwe.v1` gRPC wire protocol
- `crates/cakwe-vm/` — libkrun VM boot, supervised worker, and in-guest exec
- `crates/cakwe-disk/` — builds ext4 and qcow2 disks from OCI layers in pure Rust, plus overlays, cache disks, directory snapshots, and volume export to a directory
- `crates/cakwe-image/` — OCI reference resolution and layer pulling
- `crates/cakwe-progress/` — progress events for pull, rootfs build, and cache steps
- `crates/cakwe-store/` — object store keyed by SHA-256 digest
- `crates/cakwe-agent/` — static in-guest agent for mounting volumes and idling

## Development

```sh
cargo fmt
cargo clippy --all-targets --all-features -- -D warnings
cargo test --workspace   # a few registry tests are ignored without network access
cargo deny check         # advisories, bans, licenses, and sources with all features
```

## License

This project is dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option. See [LICENSE](LICENSE) for details.
