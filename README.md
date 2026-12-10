# cakwe

Fast, ephemeral CI jobs in lightweight microVMs — from the OCI images you already use.

Define a job once in YAML. Cakwe boots a fresh microVM for it, runs your steps in order, and tears the VM down when the job ends. Run it on your laptop with a single binary and no daemon, or run the same binary as a server on your CI machines and submit jobs to it with the same CLI. Cakwe is designed to deploy fast: there is no cluster, daemon-of-daemons, or separate agent to install and operate.

Every run starts clean. Each job gets its own microVM and guest kernel — stronger isolation than a container — and its writable disk is discarded when the job finishes. Only named volumes (your build caches) carry over, and only after a successful job.

## Quickstart

Tested platform: Linux x86_64 with KVM — your user needs access to `/dev/kvm`. Arm64 Linux and macOS (arm64) hosts are experimental; see [platform support](#cross-compiling-and-platform-support).

Build it (install the prerequisites in Development first, including `mise install`, which provides `cargo-zigbuild`), then run one command or a shell script in an image:

```sh
# cargo-zigbuild: with an explicit --target, Zig (zig cc/lld) is the linker
# and C compiler — one toolchain for every target, no per-target gcc/sysroots.
cargo-zigbuild build --release   # first build also compiles the guest kernel

./target/release/cakwe run alpine:3.20 echo hello from the guest
./target/release/cakwe run --run 'echo hello' alpine:3.20   # shell script; the image must contain /bin/sh
```

Put global options before the subcommand: `cakwe --store-dir ./store --cache-dir ./cache run ...`. Global options are `--store-dir`, `--cache-dir`, `--qemu-dir`, `--server`, and `--token`, plus `-q`/`--quiet` and `--verbose` (see Command reference).

## Features

- **MicroVM isolation, ephemeral by default.** Each job boots its own lightweight microVM and runs in a fresh guest kernel. When the job ends, the VM and its writable disk are gone — no leftover state from the last run.
- **CI-shaped jobs.** Run a single command, or a multi-step YAML pipeline whose steps run in order and stop at the first failure. Exit codes propagate (124 after a timeout), and each step can have its own timeout (`300s`, `5m`, `1h`).
- **Designed to deploy fast.** One binary, no daemon for local runs, no cluster to operate. The same binary is the CLI and the optional job server (`cakwe serve`), so scaling out is just more machines running the same binary.
- **Fast repeat runs.** Images are pulled and prepared once and reused across jobs, so repeat runs skip straight to booting the VM.
- **Build caches without polluting them.** Named volumes carry caches (Cargo, npm, build directories, …) between jobs. A successful job saves its cache; a failed or timed-out job discards it.
- **Bring your code, keep your host clean.** A directory snapshot (`--data-dir` or the job's `data:`) is taken as the job starts and mounted writable inside the VM — builds and code generators can write freely, but nothing ever writes back to your host directory.
- **Works with minimal images.** Distroless and shell-less images work out of the box; only a shell-script step needs `/bin/sh` in the image.
- **Test on the other architecture.** Run an arm64 image on an x86_64 host to smoke-test multi-arch builds without separate hardware (arm64 hosts are experimental; see platform support in Development). See [Foreign-architecture workloads](#foreign-architecture-workloads).
- **Hermetic when you want it.** Layered environments (image → job → step) plus per-job or per-server `--no-network` for offline, reproducible runs.

## Jobs and configuration

For multi-step jobs, use a YAML file (version `1`). This example is taken directly from the proven job in `examples/zig/cakwe.yaml` — it builds a small Zig program inside the guest:

```yaml
version: "1"
image: alpine:3.22
cwd: /work
timeout: "600s"
env:
  CI: "true"
  ZIG_GLOBAL_CACHE_DIR: "/zig-cache"
data:
  - dir: .
    path: /work
steps:
  - name: install-zig
    cmd: ["apk", "add", "--no-cache", "zig"]
  - name: version
    cmd: ["zig", "version"]
  - name: fmt
    cmd: ["zig", "build", "fmt"]
  # Keep this step's local cache separate. Zig 0.14.1 can leave the
  # shared local cache in a state that the next `zig build` step fails
  # to open.
  - name: test
    cmd: ["zig", "build", "--cache-dir", "/tmp/zig-test-cache", "test"]
    timeout: "300s"
    volumes:
      - name: zig-cache
        path: /zig-cache
  - name: build
    cmd: ["zig", "build", "-Doptimize=ReleaseSafe"]
    volumes:
      - name: zig-cache
        path: /zig-cache
  # Emit docs only in this step. Zig 0.14.1 can fail a build that
  # emits docs with a FileNotFound on the global cache `b/<hash>`
  # directory: the docs copy races the builtin.zig write. See README.md.
  - name: docs
    run: zig build -Ddocs docs && test -f zig-out/docs/index.html && ls zig-out/docs
    volumes:
      - name: zig-cache
        path: /zig-cache
  - name: run
    cmd: ["/work/zig-out/bin/cakwe_zig_example"]
```

```sh
cakwe validate examples/zig/cakwe.yaml        # check a file without running it ('-' reads stdin)
cakwe run --file examples/zig/cakwe.yaml      # run it
```

Run these from the repository root. The job's `data: .` entry snapshots the directory containing the YAML file (`examples/zig/`), so copy that whole directory — not just the YAML — when adapting the example. The docs step's “See README.md” comment refers to `examples/zig/README.md`.

Each step sets exactly one of `run` (a shell script) or `cmd` (an argument list; the program is the first element). Steps may also set `env`, `env_unset`, `cwd`, `timeout`, and `volumes`. The job level may also set `cwd` (the default for steps without one), `env_unset`, `data`, and `volumes`. A missing volume is created before the job starts; `size` sets a new volume's virtual size, and an existing volume with a different size is an error.

Each `data` entry sets `dir` (a host directory) and `path` (an absolute guest mount path). A relative `dir` resolves against the configuration file's directory — against the current directory with `--file -`; an absolute `dir` is valid.

In version `1`, `data` entries set `dir` and `path` only.

Do not combine `--file` mode with ad-hoc run options. In file mode, `resources.network` works, and `resources.vcpus`, `resources.memory_mib`, and `resources.disk_mib` (minimum writable upper-disk size in MiB) set the VM limits. For `disk_mib`, `0` uses the rootfs base size; a nonzero value rounds up to a whole 128 MiB group, and the larger of the base size and that minimum wins. It never changes the cached base disk — see [Base disk cache](#base-disk-cache).

## Volumes, snapshots, and caches

```sh
cakwe volume create cargo-cache --size 8GiB   # optional: a run creates a missing volume
cakwe volume ls
cakwe volume rm cargo-cache
cakwe volume export cargo-cache ./cache-out   # write the volume as a directory
# With --server the volume content streams from the server to this host,
# and this host extracts the stream into the target directory.

cakwe run --data-dir ./fixtures:/data alpine:3.20 ls /data
```

Mount a volume for one step with `-v NAME:/path`, or a snapshot for the whole job with `--data-dir HOSTDIR:/path` (repeatable; the host directory resolves against the current directory).

### Snapshot semantics

A snapshot is not a live mount and not a bind mount. Cakwe spools the host directory before the job starts; the guest sees the spool-time content, and later host changes are invisible. The mount is always writable in the guest (for formatters, code generators, and build tools), but the writable disk is a private per-job copy: guest writes are discarded at the end of the job and never return to the host directory. To return data to the host, write it to a volume and export the volume afterwards. A snapshot has no name; its disk is built directly for the job and never stored.

### The `.cakweignore` file

Put `.cakweignore` at the root of the snapshot directory to exclude paths. It is read at the root only and never enters the guest. Each line is one pattern:

- Blank lines match nothing; `#` starts a comment. A pattern starting with `!` negates a match; the last matching pattern decides.
- A trailing `/` matches directories only. A leading `/`, or a `/` in the middle, anchors at the snapshot root; a pattern without `/` matches the basename at any depth.
- `*` and `?` do not cross `/`; `**` crosses `/`; `[a-z]` is a character class. A backslash before a leading `#` or `!` removes the special meaning.
- Cakwe does not descend into an excluded directory, so a negation cannot include a file inside one.

The spool step preserves empty directories, dotfiles, file modes (masked to `0o777`), and modification times, and keeps symlinks as symlinks without following them. A FIFO, socket, or device file in the snapshot directory is an error naming the relative path; add the path to `.cakweignore` to exclude it.

### Base disk cache

Cakwe builds one cached rootfs (base) disk per image manifest digest and injected-layer digest — the agent, plus the qemu-user binary for a foreign platform — under the current planner size policy. The base disk holds the extracted image layers at the planned size, so later jobs do not extract them again. Neither its key nor its size includes a job's `resources.disk_mib`: jobs from the same image share one base disk even when they ask for different writable capacities.

No job boots a qcow2 overlay over the base disk. Each job gets a fresh blank upper disk carrying the injected agent layer and boots it as `vda`. The agent then mounts the base disk read-only as a lower disk, merges it under the upper disk with overlayfs, and pivots to the merged root. Reads fall through to the base disk; new files, edits (copy-up), and deletions (whiteouts) land on the upper disk and are discarded with the job. The upper disk is sized to the larger of the base size and `disk_mib` rounded up to a 128 MiB group (`0` = base size), so a larger `disk_mib` gives the job more writable room without a rootfs rebuild.

```sh
cakwe cache ls        # KEY REFERENCE STORED_SIZE
cakwe cache rm KEY    # remove one disk
cakwe cache prune     # remove disks that no indexed image needs
```

`cache rm` refuses a disk that an indexed image uses — remove the image first. `cakwe prune` is the full sweep: orphaned base disks and store objects (the store sweep is skipped while a pull runs). Do not remove a base disk while a job from that image runs: the VM has it attached read-only as its lower root disk.

## Foreign-architecture workloads

Test your multi-arch builds without matching hardware: an x86_64 host can run a `linux/arm64` image, and an arm64 host can run `linux/amd64`. Cakwe runs the foreign image inside the same microVM and transparently emulates its programs, so your steps work unchanged.

```yaml
version: "1"
image: alpine:3.22
platform: linux/arm64
steps:
  - name: machine
    cmd: ["uname", "-m"]
```

```sh
cakwe run --platform linux/arm64 alpine:3.22 uname -m
cakwe pull --platform linux/arm64 alpine:3.22   # the same reference can stay indexed for more than one platform
```

The qemu binary is located in this order:

1. `--qemu-dir` or `CAKWE_QEMU_DIR`
2. The binary embedded in the CLI for the opposite architecture
3. `CAKWE_QEMU_<TARGET>_BIN` (for example `CAKWE_QEMU_AARCH64_BIN`)
4. `CAKWE_QEMU_BIN`
5. `qemu-<target>-static` in `/usr/bin`, `/usr/local/bin`, `/bin`, or `PATH`
6. The object store

The CLI embeds one qemu-user binary for the opposite architecture (an x86_64 build embeds `qemu-aarch64-static`; an arm64 build embeds `qemu-x86_64-static`). An explicit `--qemu-dir`/`CAKWE_QEMU_DIR` wins over the embedded copy. Use the target-specific variable when one server runs several foreign platforms; the global variable applies to one target at a time.

Every architecture with a qemu-user target is accepted; amd64 and arm64 workloads are tested on x86_64 hosts. The embedded copy covers only the opposite architecture — for another target, provide the interpreter as above, or the job fails with `core.missing_emulator`. The binary must be statically linked and built for the guest architecture.

Limits:

- Expect a slowdown of 5 to 20 times. Use a cross toolchain for pure builds.
- qemu-user does not emulate every kernel feature: setuid and file capabilities, some `ptrace` and `io_uring` cases, and kernel modules are unreliable.
- The guest kernel is always Linux. A foreign workload on a macOS host still needs a Linux guest binary, and the macOS guest path is not working yet.

## Server mode

Run the same binary as a server on your CI machines or workstations, and submit jobs to it from any cakwe CLI with `--server`, optionally protected with a bearer token:

```sh
# Terminal 1: start the server (defaults to 127.0.0.1:50051)
cakwe serve --listen 127.0.0.1:50051 --token secret

# Terminal 2: use it through the same CLI
cakwe --server http://127.0.0.1:50051 --token secret run --file examples/zig/cakwe.yaml
```

The address can also come from `CAKWE_ADDR`, the token from `CAKWE_TOKEN`. Set the token with the global `--token` or with `serve --token`; if both are set, the values must match. Cakwe refuses a non-loopback listen address with no token. `cakwe validate` always runs locally. Add `--no-network` to `serve` to disable guest networking for every job that server runs.

## Command reference

Global options: `--store-dir` (`CAKWE_STORE_DIR`, default `~/.local/share/cakwe/store`), `--cache-dir` (`CAKWE_CACHE_DIR`, default `~/.cache/cakwe/cache`), `--qemu-dir DIR` (`CAKWE_QEMU_DIR`), `--server URL` (`CAKWE_ADDR`), `--token TOKEN` (`CAKWE_TOKEN`), `-q`/`--quiet`, `--verbose`.

Pull and first-run preparation print progress to standard error: each layer shows one status line (state, percent, sizes), updated in place on a terminal and shown as finished lines only in a pipe or CI log. Standard output keeps the result lines. Use `-q` to hide progress and `--verbose` to show cached layers and disk details.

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
| `serve [--listen ADDR] [--no-network] [--token TOKEN]` | Start the job server (default `127.0.0.1:50051`) |
| `completions SHELL` | Print a shell completion script for `SHELL` to standard output |

Options for ad-hoc `run`: `--run SCRIPT` (via `/bin/sh -c`), `-e`/`--env NAME=value` (repeatable), `--env-file FILE` (repeatable), `--env-unset NAME`, `-w`/`--workdir PATH`, `--timeout DURATION`, `-v`/`--volume NAME:/path`, `--data-dir HOSTDIR:/path` (repeatable), `--platform OS/ARCH`, `--network`/`--no-network` (network is on by default).

## Development

Everything below is only for building cakwe from source, embedding a libkrunfw library, or using the Rust libraries.

### Reference system

| Item | Value |
|---|---|
| Base image | `debian:13-slim` (= `debian:trixie-slim`): Debian 13 "trixie", slim variant |
| Not this | `debian:stable-slim`: a rolling alias whose apt suite is `stable`, not `trixie`. Use the pinned `13-slim` image above. |
| libkrunfw source host | Any host; native or cross-built by the Zig driver, no host gate |

The `apt` package names below are Debian 13 names. Debian 13 is the reference system for the instructions below.

**Zig in the build.**

- Use `cargo-zigbuild` instead of `cargo` for every compiling command you run (`build`, `test`, `clippy`, `doc`, …). No `.cargo/config` enforces this; the command choice is the policy.
- With an explicit `--target`, it puts Zig (`zig cc` and `zig ld.lld`) in as the linker and C compiler for that target — one Zig toolchain covers every cross-build, with no per-target gcc or sysroots. That is also the only way Zig reaches `libkrun` itself, which cakwe consumes as a Rust crate whose build script only sets link arguments.
- Without `--target`, `cargo-zigbuild` delegates to plain `cargo build` and Zig is not engaged, so native commands behave as before.
- The guest kernel inside `libkrunfw` always builds with Zig (see below). `cargo-zigbuild` builds the Rust crates only; it does not build `libkrunfw` or its guest kernel — that remains the separate `zig build` driver. Nested musl guest builds (the agent and `krun-init`) are internal `cargo build` invocations spawned by build scripts, not commands you run.
- `cargo fmt` and `cargo deny` stay plain `cargo`: they do not compile or link, and `cargo-zigbuild` has no such subcommands.

### Prerequisites: system packages for libkrunfw

`cargo-zigbuild build --release` automatically compiles libkrunfw from source: `build.rs` runs `zig build -Dlibkrunfw-target=<name>`, which compiles the guest kernel with Kbuild (`make`, with `gcc` as `HOSTCC`) and links the libkrunfw ABI with Zig. The source build has no host gate: it runs natively or cross-building from any host. The kernel toolchain must therefore be installed **before** the first build, or the build stops with `MissingTool`. Inside `debian:13-slim` (running as root):

```sh
apt-get update
apt-get install -y --no-install-recommends \
  bc bison build-essential ca-certificates curl flex git libelf-dev \
  libssl-dev musl-tools perl pkg-config tar xz-utils zstd

# arm64 libkrunfw targets only, when cross-built from x86_64 (linux-aarch64, windows-aarch64, macos-aarch64):
apt-get install -y --no-install-recommends gcc-aarch64-linux-gnu
```

On a Debian 13 host instead, run the same `apt-get` commands with `sudo`. On another distribution, install the same binaries: `make`, `gcc`, and binutils (`nm`, `objcopy`, `objdump`, `readelf`, `strip`) for Kbuild and the kernel build; `bc`, `bison`, `flex`, and `perl` for Kbuild; `curl`, `tar`, and `git` to fetch the pinned kernel tarball and libkrunfw checkout; and the libelf/OpenSSL development headers the kernel host tools compile against. Arm64 targets cross-built from x86_64 additionally need the `aarch64-linux-gnu-` prefixed binutils; a native build uses the host's unprefixed binutils.

Then install the versioned tools. `mise install` provides them from `mise.toml`: Rust stable, Zig 0.17.1, `cargo-zigbuild`, and `cargo-deny`.

```sh
mise install
rustup target add x86_64-unknown-linux-musl   # musl target for the embedded guest agent; use your host architecture in the name
```

Or set `CAKWE_AGENT_BIN` to a prebuilt static agent binary to skip the nested agent build. You need Rust 1.89 or newer. No system `protoc` is needed (the build uses a vendored one), and neither is `qemu-img` or `mke2fs`.

Runtime requirements are the same as in the [Quickstart](#quickstart): Linux with KVM, or macOS with HVF. The `cakwe-vm` and `cakwe-core` libraries do not build or embed libkrunfw; they load the system library or a runtime directory the application sets.

### Build the CLI and embed libkrunfw

```sh
# On the x86_64 Linux reference host: zig cc/lld as linker and C compiler
cargo-zigbuild build --release --target x86_64-unknown-linux-gnu
```

The CLI embeds a libkrunfw library (and, on x86_64/arm64, the opposite architecture's qemu-user binary, as described under [Foreign-architecture workloads](#foreign-architecture-workloads)). For qemu, set `CAKWE_QEMU_<TARGET>_BIN` or put `qemu-<target>-static` in `CAKWE_QEMU_DIR`; without either, the build downloads the pinned Debian `qemu-user-static_7.2+dfsg-7+deb12u18+b3` (bookworm) package, checks its SHA-256, and caches it under `target/qemu-cache` (Debian 13's `qemu-user-static` is a transitional symlink-only package, so it is not used). An x86_64 or arm64 build fails when it cannot obtain qemu; the `cakwe-vm` and `cakwe-core` libraries never bundle qemu, and any release that ships qemu must include its GPL notice and source offer.

For libkrunfw, the library comes from one of two sources:

1. `CAKWE_LIBKRUNFW_BIN=/path/to/libkrunfw` embeds that file (an ABI 6 library for the target).
2. Otherwise, the build runs `zig build -Dlibkrunfw-target=<name>` — natively or cross-building, from any host; there is no host gate. The Zig driver runs Kbuild through `make` with `zig cc`, `zig ld.lld`, and `zig ar` as the target toolchain (`gcc` still builds the kernel host tools, and system binutils still run), links the libkrunfw ABI with `zig build-lib`, then caches the result under `target/libkrunfw-zig/`. The first build for a target takes several minutes; later builds reuse the cache. Set `FORCE=1` to rebuild. Experimental and blocked targets keep their status warning on native and cross builds alike; the warning prints, but nothing is blocked.

A machine without the kernel toolchain above can instead set `CAKWE_LIBKRUNFW_BIN`. With either path, the CLI embeds the library, so no system libkrunfw is needed at runtime. Docs.rs builds are the only exception: they build documentation only and embed no libkrunfw (an explicit `CAKWE_LIBKRUNFW_BIN` still wins there).

To build a library yourself, run the Zig driver from the repository root (or from `tools/libkrunfw-zig/`). Without `--prefix` it installs under `zig-out/lib/`; with `--prefix` it installs to `<prefix>/lib/`:

```sh
zig build --build-file tools/libkrunfw-zig/build.zig \
  -Dlibkrunfw-target=linux-aarch64 --prefix dist/libkrunfw
CAKWE_LIBKRUNFW_BIN=dist/libkrunfw/lib/libkrunfw-aarch64-linux.so.6.0.0 \
  cargo-zigbuild build --release --target aarch64-unknown-linux-gnu
```

Targets: `linux` (the default on x86_64 Linux), `linux-aarch64`, `windows`, `windows-aarch64`, `macos-aarch64`, and `all` (builds the kernel once per target). No bash script is part of the build; Kbuild still runs through `make`, whose recipes use `/bin/sh`.

### Cross-compiling and platform support

Cross-builds use `cargo-zigbuild build` with an explicit `--target`, from any host (the reference host is x86_64 Linux). `mise install` provides `cargo-zigbuild` together with Rust and Zig 0.17.1, so both must be on `PATH`. `cargo-zigbuild` generates `zig cc` wrapper scripts that translate the Rust target triple to a Zig target, and uses them as the linker and as `CC`/`CXX`/`AR` for the target — including C code compiled by build scripts. That is the reason for choosing it: one Zig toolchain cross-builds every target, with no per-target gcc or sysroot to install. Add the target stdlib first:

```sh
rustup target add aarch64-unknown-linux-gnu
cargo-zigbuild build --release --target aarch64-unknown-linux-gnu   # zig cc/lld do the linking (build only; see table below)
```

For a glibc target, Zig links against the glibc version bundled with that Zig release, not the host's glibc. To require a specific minimum glibc version, append it to the target, for example `--target x86_64-unknown-linux-gnu.2.28`.

| Target | Build | Runtime |
|---|---|---|
| x86_64 Linux, glibc | Works | Tested (VM boot) |
| Linux musl host targets | Build allowed with warning | Not applicable: static musl cannot `dlopen` libkrunfw, so the VM cannot start |
| arm64 Linux, glibc | Experimental warning; nested linker below | Fails: control server did not answer, even with a 600s timeout |
| arm64 macOS | Experimental warning; build on macOS | Not tested; no build or runtime success yet |
| x86_64 Windows | Experimental warning | Fails at VM start (`os error 10054`) with WHP enabled |
| arm64 Windows | Experimental warning | Not tested |

A successful build is not runtime validation (see the table above). macOS to date has no successful build or runtime test: build it on an arm64 Mac (a Linux host cannot resolve the `Hypervisor` framework that libkrun links), using a dylib cross-built on Linux:

```sh
zig build --build-file tools/libkrunfw-zig/build.zig \
  -Dlibkrunfw-target=macos-aarch64 --prefix dist/libkrunfw
# copy dist/libkrunfw/lib/libkrunfw-aarch64-macos.dylib to the Mac, then:
CAKWE_LIBKRUNFW_BIN=/path/to/libkrunfw-aarch64-macos.dylib cargo-zigbuild build --release
```

Musl host targets are blocked in `crates/cakwe-vm/build.rs`: the default musl target is fully static, and libkrun loads libkrunfw with `dlopen`, which static musl does not support. Alpine OCI images are unaffected — cakwe still injects a static musl agent into the guest. A dynamic musl host build was verified experimentally but is not a supported target.

Also, on Windows the ext4 formatter cannot build the root disk: it treats the root path component as a child name and stops with `the ext4 formatter stopped with an error: / not found`. The Windows libkrunfw artifacts are not published either.

The arm64 glibc cross-build also builds static arm64-musl guest helpers inside `cakwe-core` and `krun-init-blob`. Point their linker and compiler at the musl wrapper that `cargo-zigbuild` generates (the path is local to the cargo-zigbuild cache and version; rerun the musl helper build after upgrading cargo-zigbuild):

```sh
cargo-zigbuild build --target aarch64-unknown-linux-musl -p cakwe-agent   # generates the wrapper
w=$(find ~/.cache/cargo-zigbuild -name 'zigcc-aarch64-unknown-linux-musl-*.sh' -print -quit)
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=$w \
  CC_aarch64_unknown_linux_musl=$w \
  AR_aarch64_unknown_linux_musl="zig ar" \
  cargo-zigbuild build --target aarch64-unknown-linux-gnu
```

### How it works

1. Pull the OCI image's manifest, config, and layers into the content-addressed store, skipping layers the store already has.
2. Build a cached rootfs (base) disk in qcow2 format per image manifest and injected layer, at the planner size only — `resources.disk_mib` is not part of its key or its size. The build uses pure Rust ext4 and qcow2 code; it calls no `qemu-img` and no `mke2fs`.
3. Spool each snapshot directory to a tar file, create a fresh blank per-job upper disk, attach the base disk read-only as the lower root disk along with the job's volumes, and build each snapshot disk from its spool file into the per-session slot. Boot one libkrun VM in a supervised worker process, with the upper disk as `vda`.
4. Compose the guest root before the first step: the injected agent mounts the base disk read-only, mounts overlayfs with the upper disk as the writable layer, and pivots to the merged root. It then mounts the job's volumes and snapshots and acts as the idle entrypoint when the job needs one. Run the steps in order over the guest control channel, capturing stdout, stderr, and each exit code. For a foreign platform, the injected layer also carries the embedded qemu binary; the manager registers `binfmt_misc` after composing the root and before the first step.
5. Stop the VM, keep volume changes only after a successful job, and discard the per-job upper disk.

### Rust SDK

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
- `Cakwe::boot` returns a blocking `VmSession` for manual control; run its methods on a blocking thread. `VmSession::into_async` wraps it in an `AsyncVmSession`, whose `exec`, `stop`, and `delete` methods each run on a blocking thread; `AsyncVmSession::call` runs any other session method.

Run `cargo-zigbuild doc --open` for the full API.

### Workspace layout

- `src/` — the `cakwe` binary: CLI, config conversion, embedded payloads, and the local/remote gRPC modes
- `crates/cakwe-core/` — job orchestration: images → disks → booted VMs, plus the resource lifecycle
- `crates/cakwe-config/` — YAML job configuration types and validation
- `crates/cakwe-proto/` — the `cakwe.v1` gRPC wire protocol
- `crates/cakwe-vm/` — libkrun VM boot, supervised worker, and in-guest exec
- `crates/cakwe-disk/` — builds ext4 and qcow2 disks from OCI layers in pure Rust, assembles the guest root from a blank upper disk over read-only lower disks, plus cache disks, directory snapshots, and volume export to a directory
- `crates/cakwe-platform/` — OCI platforms, qemu-user targets, and binfmt entries
- `crates/cakwe-image/` — OCI reference resolution and layer pulling
- `crates/cakwe-progress/` — progress events for pull, rootfs build, and cache steps
- `crates/cakwe-store/` — object store keyed by SHA-256 digest
- `crates/cakwe-agent/` — static in-guest agent for mounting volumes and idling

### Checks

```sh
cargo fmt                          # no compile/link step: plain cargo (cargo-zigbuild has no fmt)
cargo-zigbuild clippy --all-targets --all-features -- -D warnings
cargo-zigbuild test --workspace   # a few registry tests are ignored without network access
cargo deny check                  # advisories, bans, licenses, and sources with all features
```

The first x86_64 or aarch64 build downloads the pinned qemu package unless `CAKWE_QEMU_<TARGET>_BIN`, `CAKWE_QEMU_DIR`, or the matching `target/qemu-cache` entry is present; the build fails when it cannot obtain qemu.

## License

This project is dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option. See [LICENSE](LICENSE) for details.

The libkrunfw library and the Zig build driver are LGPL-2.1-only. The guest kernel inside the CLI's bundled libkrunfw is GPL-2.0-only. qemu-user is in the GPL-2.0 family. The `cakwe` CLI embeds one qemu-user binary for the opposite architecture; a release that ships it must include the qemu source and license for the exact version. The `cakwe-vm` and `cakwe-core` libraries do not embed libkrunfw, the guest kernel, or qemu. See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
