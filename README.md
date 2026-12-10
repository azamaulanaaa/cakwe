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
- **Foreign-architecture workloads.** An x86_64 host can run a `linux/arm64` image, and an arm64 host can run `linux/amd64`. The CLI embeds the static qemu-user binary for the opposite architecture. The manager injects it and registers `binfmt_misc` before the first step.
- **Local or remote.** By default, cakwe runs jobs in its own process against local directories. With `--server`, cakwe sends the same commands to a `cakwe serve` server over gRPC. You can protect the server with a bearer token.

## Requirements

- Your host must run Linux (x86_64 or arm64) with KVM, or macOS (arm64) with HVF. AArch64 Linux and Windows build with a warning; their VMs do not reach the guest control server. On Windows, the ext4 formatter cannot build the root disk: it treats the root path component as a child name and stops with `the ext4 formatter stopped with an error: / not found`. The libkrun/WHP VM path also does not boot a guest: the guest never reaches the agent and the control channel is reset with `An existing connection was forcibly closed by the remote host. (os error 10054)`. The Windows libkrunfw artifacts are not published either. The `cakwe` CLI build embeds libkrunfw. Set `CAKWE_LIBKRUNFW_BIN=/path/to/libkrunfw` to embed a given library. Otherwise the build runs `zig build -Dlibkrunfw-target=<name>` for every known target. The build cross-builds from an x86_64 Linux host; any other host needs `CAKWE_LIBKRUNFW_BIN`. With either path, the CLI embeds the library, so no system libkrunfw is needed at runtime. The `cakwe-vm` and `cakwe-core` libraries do not build or embed libkrunfw. They load the system library or a runtime directory that the application sets.
- You need Rust 1.89 or newer to build cakwe.
- Add the musl target for the embedded guest agent: `rustup target add x86_64-unknown-linux-musl`.
- Use your host architecture in the target name.
- Or set `CAKWE_AGENT_BIN` to a prebuilt static agent binary. That setting skips the nested agent build.

The CLI also embeds a static qemu-user binary for the opposite architecture. The
first x86_64 or aarch64 build downloads and verifies the pinned Debian
`qemu-user-static` package under the Cargo target directory
(`target/qemu-cache` by default). Set `CAKWE_QEMU_<TARGET>_BIN` or
`CAKWE_QEMU_DIR` to use a local binary instead. See
[Foreign-architecture workloads](#foreign-architecture-workloads).

### The embedded libkrunfw library

The `cakwe` CLI embeds a libkrunfw library. The `cakwe-vm` and `cakwe-core` libraries do not. They load the system libkrunfw or a directory that the application sets. Docs.rs builds are the only CLI exception: they build documentation only and embed no libkrunfw.

The CLI build takes the library from one of two sources:

1. `CAKWE_LIBKRUNFW_BIN=/path/to/libkrunfw` embeds that file.
2. Otherwise, for a known target on an x86_64 Linux host, the build runs `zig build -Dlibkrunfw-target=<name>`. It compiles the guest kernel and the libkrunfw ABI from source with Zig, then caches the result under `target/libkrunfw-zig/`.

To build a library yourself and pass it in:

```sh
zig build --build-file tools/libkrunfw-zig/build.zig \
  -Dlibkrunfw-target=linux-aarch64 --prefix dist/libkrunfw
CAKWE_LIBKRUNFW_BIN=dist/libkrunfw/lib/libkrunfw-aarch64-linux.so.6.0.0 \
  cargo build --release
```

The Zig driver writes the library to `<prefix>/lib/`. It needs an x86_64 Linux host, because every variant is cross-built there.

### Zig source build (all targets)

`tools/libkrunfw-zig/build.zig` is the default source build. Run it from the repository root with `--build-file`, or from its directory. It drives the Zig library in `tools/libkrunfw-zig`: Kbuild compiles the guest kernel, and Zig links the libkrunfw ABI. It builds x86_64 Linux and Windows, plus experimental arm64 Linux, Windows, and macOS libraries. It needs Zig 0.17.x, the kernel build tools (`make`, `gcc`, `bison`, `flex`, `bc`, `libelf-dev`, `libssl-dev`), binutils (`nm`, `objcopy`, `objdump`, `readelf`, `strip`), and `aarch64-linux-gnu` binutils for the arm64 targets. Every variant is cross-built from an x86_64 Linux host.

The build runs automatically when `CAKWE_LIBKRUNFW_BIN` is unset. To build it explicitly and reuse it:

```sh
mise install
zig build --build-file tools/libkrunfw-zig/build.zig
CAKWE_LIBKRUNFW_BIN=zig-out/lib/libkrunfw.so.6.0.0 \
  cargo build --release
```

The driver caches the kernel image and the library. Set `FORCE=1` to rebuild. Kbuild still uses system binutils, and Zig 0.17 cannot parse `-fpatchable-function-entry=N,M`, so call padding is disabled.

Select another target with `-Dlibkrunfw-target`:

```sh
zig build --build-file tools/libkrunfw-zig/build.zig -Dlibkrunfw-target=windows
zig build --build-file tools/libkrunfw-zig/build.zig -Dlibkrunfw-target=linux-aarch64
zig build --build-file tools/libkrunfw-zig/build.zig -Dlibkrunfw-target=windows-aarch64
zig build --build-file tools/libkrunfw-zig/build.zig -Dlibkrunfw-target=macos-aarch64
zig build --build-file tools/libkrunfw-zig/build.zig -Dlibkrunfw-target=all
```

`all` builds the kernel once per target. The first build for a target takes several minutes; later builds reuse the cache. No bash script is part of the build. Kbuild still runs through `make`, whose recipes use `/bin/sh`.

The arm64 targets are experimental: the libraries compile and export ABI 6, but no VM boot has been validated. AArch64 Linux, macOS, and Windows are experimental warnings; see Cross-compiling for the test results.

## Cross-compiling

Cross-builds use `cargo zigbuild` from an x86_64 Linux host. `mise install` provides `cargo-zigbuild` together with Rust and Zig.

| Target | Build | Runtime |
|---|---|---|
| x86_64 Linux, glibc | Works | Tested (VM boot) |
| Linux musl host targets | Blocked at compile time | Not applicable |
| arm64 Linux, glibc | Experimental warning; nested linker below | Fails: control server did not answer, even with a 600s timeout |
| arm64 macOS | Experimental warning; build on macOS | Not tested; no build or runtime success yet |
| x86_64 Windows | Experimental warning | Fails at VM start (`os error 10054`) with WHP enabled |
| arm64 Windows | Experimental warning | Not tested |

Musl host targets are blocked in `crates/cakwe-vm/build.rs`. The default musl target is fully static, and libkrun loads libkrunfw with `dlopen`; static musl does not support dynamic loading. Alpine OCI images are unaffected: cakwe still injects a static musl agent into the guest. A dynamic musl host build was verified experimentally, but it is not a supported target.

A successful build is not runtime validation. x86_64 Linux glibc boots and passes the examples. On a real aarch64 host, the glibc build starts the VM, but the guest control server never answers; a build with a 600-second control timeout failed the same way. On a real Windows host with WHP enabled, the build pulls the image, then fails at VM start with `os error 10054`; the guest console produced no output. macOS has no successful build or runtime test yet and must be built on a Mac.

```sh
cargo zigbuild --target x86_64-unknown-linux-gnu
```

The arm64 glibc cross-build also builds static arm64-musl guest helpers inside `cakwe-core` and `krun-init-blob`. Point their linker and compiler at the musl wrapper that `cargo-zigbuild` generates:

```sh
cargo zigbuild --target aarch64-unknown-linux-musl -p cakwe-agent   # generates the wrapper
w=$(find ~/.cache/cargo-zigbuild -name 'zigcc-aarch64-unknown-linux-musl-*.sh' -print -quit)
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=$w \
  CC_aarch64_unknown_linux_musl=$w \
  AR_aarch64_unknown_linux_musl="zig ar" \
  cargo zigbuild --target aarch64-unknown-linux-gnu
```

The wrapper path is local to the cargo-zigbuild cache and version. Rerun the musl helper build after upgrading cargo-zigbuild.

### macOS

Build cakwe on an arm64 macOS host. A Linux host cannot resolve the `Hypervisor` framework that `libkrun` links. The libkrunfw dylib itself is cross-built on Linux:

```sh
zig build --build-file tools/libkrunfw-zig/build.zig \
  -Dlibkrunfw-target=macos-aarch64 --prefix dist/libkrunfw
```

Copy `dist/libkrunfw/lib/libkrunfw-aarch64-macos.dylib` to the Mac, then build there:

```sh
CAKWE_LIBKRUNFW_BIN=/path/to/libkrunfw-aarch64-macos.dylib cargo build --release
```

The libkrunfw source build only runs on x86_64 Linux hosts. That is why the Mac build uses a prebuilt library instead of `zig build`.

macOS remains an experimental warning: no macOS build or runtime has succeeded yet.

### Windows

Windows builds with a warning. The libkrun/WHP guest path does not boot a guest, so do not treat a Windows binary as usable.

On a real Windows host, the build pulls the image, then fails at VM start with `An existing connection was forcibly closed by the remote host. (os error 10054)`. The failure is in the WHP guest path, not in packaging or permissions.

The test host had Windows Hypervisor Platform enabled (`HypervisorPlatform` enabled, `HypervisorPresent` true, `hypervisorlaunchtype` Auto). The failure still occurred with WHP enabled, and the guest console produced no output. This rules out host virtualization configuration as the cause. No cakwe-side fix is applied or known; the remaining work is in the libkrun/WHP guest boot path.

## Foreign-architecture workloads

A job can run the userland of another architecture. For example, an x86_64
host can run a `linux/arm64` image. The guest kernel stays native, because
libkrun uses KVM or HVF and has no TCG. cakwe injects a static qemu-user
binary and registers it with `binfmt_misc` before the first step. Every step
then runs the foreign programs under qemu-user.

Select the platform in the configuration file:

```yaml
version: "1"
image: alpine:3.22
platform: linux/arm64
steps:
  - name: machine
    cmd: ["uname", "-m"]
```

Or use `--platform` with an ad-hoc run:

```sh
cakwe run --platform linux/arm64 alpine:3.22 uname -m
```

`cakwe pull --platform linux/arm64 alpine:3.22` indexes the foreign manifest.
The same reference can stay indexed for more than one platform.

cakwe looks for the qemu binary in this order:

1. `--qemu-dir` or `CAKWE_QEMU_DIR`.
2. The qemu binary embedded in the CLI for the opposite architecture.
3. `CAKWE_QEMU_<TARGET>_BIN`, for example `CAKWE_QEMU_AARCH64_BIN`.
4. `CAKWE_QEMU_BIN`.
5. `qemu-<target>-static` in `/usr/bin`, `/usr/local/bin`, `/bin`, or `PATH`.
6. The object store.

The `cakwe` CLI embeds one static qemu-user binary. An x86_64 build embeds
`qemu-aarch64-static` and an aarch64 build embeds `qemu-x86_64-static`. The
embedded binary has the CLI architecture, because it runs in the guest kernel.
The target name only selects the emulated architecture. An explicit
`--qemu-dir` or `CAKWE_QEMU_DIR` wins over the embedded copy.

At build time, set `CAKWE_QEMU_<TARGET>_BIN`, for example
`CAKWE_QEMU_AARCH64_BIN`, or put `qemu-<target>-static` in `CAKWE_QEMU_DIR`.
Without either source, the build downloads the pinned Debian
`qemu-user-static` package, checks its SHA-256, and caches the package and the
binary under the Cargo target directory (`target/qemu-cache` by default). The
pinned package is
`qemu-user-static_7.2+dfsg-7+deb12u18+b3` from Debian bookworm. Debian 13 made
`qemu-user-static` a transitional package with only symlinks, so the build does
not use it.

An x86_64 or aarch64 build fails when it cannot obtain qemu. The `cakwe-vm` and
`cakwe-core` libraries never build or bundle qemu. A release that ships qemu
must include its GPL notice and source offer.

Every architecture with a qemu-user target is accepted. cakwe tests amd64 and
arm64 by default. The embedded copy covers only the opposite architecture. For
another target, provide the interpreter with `--qemu-dir`,
`CAKWE_QEMU_<TARGET>_BIN`, or `qemu-<target>-static`. If the interpreter is
missing, the job fails with `core.missing_emulator`.

Use the target-specific variable when one server runs more than one foreign
platform. The global variable applies to one target at a time.

The binary must be statically linked and built for the guest architecture.
For an x86_64 guest that runs an arm64 workload, use a Linux x86_64
`qemu-aarch64-static`. Do not use the foreign `qemu-aarch64` package from the
foreign image. That package needs the emulation that it provides.

Limits:

- Expect a slowdown of 5 to 20 times. Use a cross toolchain for pure builds.
- qemu-user does not emulate every kernel feature. Setuid and file
  capabilities, some `ptrace` and `io_uring` cases, and kernel modules are
  unreliable.
- The guest kernel is always Linux. A foreign workload on a macOS host still
  needs a Linux guest binary, and the macOS guest path is not working yet.

## Quickstart

```sh
cargo build --release

# Run one command in an image (no shell involved):
./target/release/cakwe run alpine:3.20 echo hello from the guest

# Or run a shell script (the image must contain /bin/sh):
./target/release/cakwe run --run 'echo hello' alpine:3.20
```

Put global options before the subcommand. Global options are `--store-dir`, `--cache-dir`, `--qemu-dir`, `--server`, and `--token`. For example: `cakwe --store-dir ./store --cache-dir ./cache run ...`.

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

Global options: `--store-dir` (`CAKWE_STORE_DIR`, default `~/.local/share/cakwe/store`), `--cache-dir` (`CAKWE_CACHE_DIR`, default `~/.cache/cakwe/cache`), `--qemu-dir DIR` (`CAKWE_QEMU_DIR`), `--server URL` (`CAKWE_ADDR`), `--token TOKEN` (`CAKWE_TOKEN`), `-q`/`--quiet`, `--verbose`.

Pull and first-run preparation print progress lines to standard error. Each layer shows one status line with its state, percent, and sizes. A terminal updates the active layer line in place. A pipe or CI log shows finished lines only. Standard output keeps the result lines. Use `-q` to hide progress. Use `--verbose` to show cached layers and disk details.

| Command | Purpose |
|---|---|
| `run [-f FILE \| IMAGE [COMMAND...]]` | Run a config file, a `--run` script, or one command in an image |
| `pull [--platform OS/ARCH] IMAGE` | Pull an OCI image into the store |
| `image ls\|inspect\|rm` | List, inspect (by manifest-digest ID), or remove images |
| `prune` | Remove base disks and store objects that no image needs |
| `stats` | Stream realtime stats from the active server job (needs a server) |
| `volume create\|ls\|inspect\|rm\|export` | Manage durable volumes |
| `cache ls\|rm\|prune` | List, remove, or prune the prepared base disk cache |
| `validate FILE` | Check a configuration file and run no job (`-` reads stdin) |
| `serve [--listen ADDR] [--no-network] [--token TOKEN]` | Start the gRPC server (default `127.0.0.1:50051`) |
| `completions SHELL` | Print a shell completion script for `SHELL` to standard output |

Options for ad-hoc `run`: `--run SCRIPT` (via `/bin/sh -c`), `-e`/`--env NAME=value` (repeatable), `--env-file FILE` (repeatable), `--env-unset NAME`, `-w`/`--workdir PATH`, `--timeout DURATION`, `-v`/`--volume NAME:/path`, `--data-dir HOSTDIR:/path` (repeatable), `--platform OS/ARCH`, `--network`/`--no-network` (network is on by default).

## How it works

1. Pull the OCI image's manifest, config, and layers into the content-addressed store. Skip layers that the store already has.
2. Build a base disk in qcow2 format that the guest can boot. Cache the base disk per image. The build uses pure Rust ext4 and qcow2 code. It calls no `qemu-img` and no `mke2fs`.
3. Spool each snapshot directory to a tar file. Create a per-job qcow2 overlay. Attach the volumes for the job. Build each snapshot disk from its spool file into the per-session slot. Boot one libkrun VM in a supervised worker process.
4. Run the steps in order over the guest control channel. Capture stdout, stderr, and each exit code. The injected agent mounts the disks. The agent also acts as the idle entrypoint when the job needs one. For a foreign platform, the manager injects the embedded qemu binary and registers `binfmt_misc` before the first step.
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

- `RunOptions` has `image_id` to run an indexed image, plus `on_step_start`, `on_step`, `on_sample`, `on_output`, and `progress`. A new option is one method.
- `Cakwe::with_progress` returns a manager with another progress sink.
- `Outcome.steps` holds one `FinishedStep` per step, with the result and the measured report.
- `Cakwe::boot` returns a blocking `VmSession` for manual control. Run its methods on a blocking thread. `VmSession::into_async` wraps it in an `AsyncVmSession`, whose `exec`, `stop`, and `delete` methods run each call on a blocking thread. `AsyncVmSession::call` runs any other session method.

Run `cargo doc --open` for the full API.

## Workspace layout

- `src/` — the `cakwe` binary: CLI, config conversion, embedded payloads, and the local/remote gRPC modes
- `crates/cakwe-core/` — job orchestration: images → disks → booted VMs, plus the resource lifecycle
- `crates/cakwe-config/` — YAML job configuration types and validation
- `crates/cakwe-proto/` — the `cakwe.v1` gRPC wire protocol
- `crates/cakwe-vm/` — libkrun VM boot, supervised worker, and in-guest exec
- `crates/cakwe-disk/` — builds ext4 and qcow2 disks from OCI layers in pure Rust, plus overlays, cache disks, directory snapshots, and volume export to a directory
- `crates/cakwe-platform/` — OCI platforms, qemu-user targets, and binfmt entries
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

The first x86_64 or aarch64 build downloads the pinned qemu package unless
`CAKWE_QEMU_<TARGET>_BIN`, `CAKWE_QEMU_DIR`, or the matching
`target/qemu-cache` entry is present. The build fails when it cannot obtain
qemu.

## License

This project is dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option. See [LICENSE](LICENSE) for details.

The libkrunfw library and the Zig build driver are LGPL-2.1-only. The guest kernel inside the CLI's bundled libkrunfw is GPL-2.0-only. qemu-user is in the GPL-2.0 family. The `cakwe` CLI embeds one qemu-user binary for the opposite architecture; a release that ships it must include the qemu source and license for the exact version. The `cakwe-vm` and `cakwe-core` libraries do not embed libkrunfw, the guest kernel, or qemu. See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
