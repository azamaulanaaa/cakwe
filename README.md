# cakwe

Fast, ephemeral CI jobs in lightweight VMs — from the OCI images you already use.

Define a job once in YAML, or run a single command. Run it on your laptop with one binary and no daemon, or submit the same job to the same binary running as a server on your CI machines. There is no cluster and no separate agent to install and operate.

Every run starts clean, isolated from your host and from the previous run. Only the named volumes you choose — your build caches — carry over, and only after a successful job.

## Quickstart

Tested platform: `x86_64-unknown-linux-gnu` with KVM — your user needs access to `/dev/kvm`. The `aarch64-unknown-linux-gnu` and `aarch64-apple-darwin` hosts are experimental; see [Supported platforms](#supported-platforms). The guest OS is always Linux; only the host varies.

Build it first (see [Development](#development) for the prerequisites, including `mise install`, which provides `cargo-zigbuild`), then run one command or a shell script in an image:

```sh
# cargo-zigbuild: with an explicit --target, Zig (zig cc/lld) is the linker
# and C compiler for the outer Rust build — no per-target gcc/sysroot to install for it.
cargo-zigbuild build --release   # first build also compiles the guest kernel

./target/release/cakwe run alpine:3.20 echo hello from the guest
./target/release/cakwe run --run 'echo hello' alpine:3.20   # shell script; the image must contain /bin/sh
```

Put global options before the subcommand: `cakwe --store-dir ./store --cache-dir ./cache run ...`. Global options are `--store-dir`, `--cache-dir`, `--qemu-dir`, `--server`, and `--token`, plus `--verbose` (see Command reference).

## Features

- **A clean run, every time.** Each job starts fresh, and its changes are thrown away when the job ends — leftover files from the last run cannot affect the next one. Only named volumes carry over, and only after a successful job.
- **CI-shaped jobs.** Run a single command, or a multi-step YAML pipeline whose steps run in order and stop at the first failure. Exit codes propagate (124 after a timeout), and each step can have its own timeout (`300s`, `5m`, `1h`).
- **Deploys in minutes.** One binary, no daemon for local runs, no cluster to operate. The same binary is the CLI and the optional job server (`cakwe serve`), so scaling out is just more machines running the same binary.
- **Fast repeat runs.** Images are pulled and prepared once and reused across jobs, so repeat runs skip straight to starting your job.
- **Build caches without polluting them.** Named volumes carry caches (Cargo, npm, build directories, …) between jobs. A successful job saves its cache; a failed or timed-out job discards it.
- **Bring your code, keep your host clean.** A directory snapshot (`--data-dir` or the job's `data:`) is taken as the job starts and mounted writable inside the job — builds and code generators can write freely, but nothing ever writes back to your host directory.
- **Works with minimal images.** The injected agent runs as the guest PID 1, so distroless and shell-less images work out of the box; only a shell-script step needs `/bin/sh` in the image.
- **Test on the other architecture.** Run an arm64 image on an x86_64 host to smoke-test multi-arch builds without separate hardware (arm64 hosts are experimental; see [Supported platforms](#supported-platforms)). See [Foreign-architecture workloads](#foreign-architecture-workloads).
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
cakwe config check examples/zig/cakwe.yaml   # check a file without running it ('-' reads stdin)
cakwe config fmt examples/zig/cakwe.yaml     # format a file in place
cakwe run --file examples/zig/cakwe.yaml     # run it
```

Run these from the repository root. The job's `data: .` entry snapshots the directory containing the YAML file (`examples/zig/`), so copy that whole directory — not just the YAML — when adapting the example. The docs step's “See README.md” comment refers to `examples/zig/README.md`.

Each step sets exactly one of `run` (a shell script) or `cmd` (an argument list; the program is the first element). Steps may also set `env`, `env_unset`, `cwd`, `timeout`, `volumes`, and `network`. A step `network` value overrides the job network state for that step only. The next step receives the job value again. The job level may also set `cwd` (the default for steps without one), `env_unset`, `data`, and `volumes`. A missing volume is created before the job starts; `size` sets a new volume's virtual size, and an existing volume with a different size is an error. A mount path with a `.` or `..` segment is rejected.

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

Mount a volume for one step with `-v NAME:/path`, or a snapshot for the whole job with `--data-dir HOSTDIR:/path` (repeatable; the host directory resolves against the current directory). `volume export` fails on an entry with a non-UTF-8 name or link target instead of renaming it lossily.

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

Cakwe prepares each image once and reuses the prepared disk for later jobs, so repeat runs do not extract the image again.

```sh
cakwe cache ls        # KEY REFERENCE STORED_SIZE
cakwe cache rm KEY    # remove one disk
cakwe cache prune     # remove disks that no indexed image needs
```

`cache rm` refuses a disk that an indexed image uses — remove the image first. `cakwe prune` is the full sweep: orphaned base disks and store objects (the store sweep is skipped while a pull runs). Do not remove a base disk while a job from that image runs: the VM has it attached read-only as its lower root disk.

For how the prepared disk, the per-job writable disk, and volumes fit together, see [How it works](#how-it-works-behind-the-curtain).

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
3. `CAKWE_QEMU_<ARCH>_BIN`, where `<ARCH>` is the qemu architecture in uppercase (for example `CAKWE_QEMU_AARCH64_BIN`)
4. `CAKWE_QEMU_BIN`
5. `qemu-<arch>-static` in `/usr/bin`, `/usr/local/bin`, `/bin`, or `PATH`
6. The object store

The CLI embeds one qemu-user binary for the opposite architecture (an `x86_64-*` Rust build embeds `qemu-aarch64-static`; an `aarch64-*` Rust build embeds `qemu-x86_64-static`). An explicit `--qemu-dir`/`CAKWE_QEMU_DIR` wins over the embedded copy. Use the architecture-specific variable when one server runs several foreign guest architectures; the global variable applies to one qemu architecture at a time.

Every guest architecture with a qemu-user binary is accepted; amd64 and arm64 workloads are tested on x86_64 hosts. The embedded copy covers only the opposite architecture — for another guest architecture, provide the interpreter as above, or the job fails with `core.missing_emulator`. The binary must be statically linked and built for the guest architecture.

Limits:

- Expect a slowdown of 5 to 20 times. Use a cross toolchain for pure builds.
- qemu-user does not emulate every kernel feature: setuid and file capabilities, some `ptrace` and `io_uring` cases, and kernel modules are unreliable.
- The guest is always Linux, on every host — there is no macOS or Windows guest. macOS, Windows, and Linux differ only as hosts (the hypervisor: HVF, WHP, KVM). A job on a macOS host still runs a Linux guest, and that macOS-host runtime path is not tested yet (see [Supported platforms](#supported-platforms)).

## Server mode

Run the same binary as a server on your CI machines or workstations, and submit jobs to it from any cakwe CLI with `--server`, optionally protected with a bearer token:

```sh
# Terminal 1: start the server (defaults to 127.0.0.1:50051)
cakwe serve --listen 127.0.0.1:50051 --token secret

# Terminal 2: use it through the same CLI
cakwe --server http://127.0.0.1:50051 --token secret run --file examples/zig/cakwe.yaml
```

The address can also come from `CAKWE_ADDR`, the token from `CAKWE_TOKEN`. Set the token with the global `--token` or with `serve --token`; if both are set, the values must match. Cakwe refuses a non-loopback listen address with no token. The token travels in cleartext, so use it only on trusted networks or through a loopback tunnel. `cakwe config check` and `cakwe config fmt` always run locally. Add `--no-network` to `serve` to disable guest networking for every job that server runs.

Admission uses the host CPU and memory budget. A job that exceeds the budget fails at once. A job that fits later waits with no timeout. A job also waits while another job holds a named volume. Use `--max-vcpus`, `--max-memory-mib`, `--max-jobs`, and `--max-queued-jobs` to set operator limits. Use `--admission-mode fail-fast` to return an error instead of a wait. Use `--admission-mode unlimited` to skip admission. The server default allows one concurrent job. Volume export still fails at once when a job holds the volume.

The client shows the wait when admission queues a job. The line names the reason, the elapsed wait, and the queue position. The client prints one final line when the job starts or ends. Local runs show the same queued lines.

The server writes one log line per event to standard error. Each line holds a timestamp, a level, a target, an event name, and `key=value` fields. The event names are stable: `server_started`, `rpc_finished`, `snapshot_receive_finished`, and the progress and step events of each job. No event holds a token value. The default level is `info`. `--verbose` sets the level to `debug`. Byte progress and RPC starts appear at that level. `RUST_LOG` sets the filter as given. `RUST_LOG=warn` keeps warnings and errors only. `RUST_LOG=info,cakwe::ui=warn` keeps server events. The same value drops progress and step lines. Set `CAKWE_LOG_FORMAT=json` to write one JSON object per event instead of the text line. Repeated token rejections print at most one warning per minute. The warning carries a `suppressed` count for the hidden rejections since the previous warning.

## Command reference

Global options: `--store-dir` (`CAKWE_STORE_DIR`, default `~/.local/share/cakwe/store`), `--cache-dir` (`CAKWE_CACHE_DIR`, default `~/.cache/cakwe/cache`), `--qemu-dir DIR` (`CAKWE_QEMU_DIR`), `--server URL` (`CAKWE_ADDR`), `--token TOKEN` (`CAKWE_TOKEN`), `--verbose`.

Pull and first-run preparation print progress to standard error: each layer shows one status line (state, byte counts), updated in place on a terminal and shown as finished lines only in a pipe or CI log. On a terminal, each animated bar shows the done and total byte counts after the bar. Standard output keeps the result lines. The pull finish status comes from the downloaded and cached layer counts; without `--verbose` only the digest line pins at finish, and cached-layer lines stay hidden. Active bars clear before the result or error line. Download, rootfs build, disk conversion, and volume export each pin start and finish lines in a pipe; byte progress pins a plain line only when the throttle is due and the percent decile changes. Use `--verbose` to show cached layers and disk details.

The client writes each app line to standard error with the `[cakwe]` prefix. Guest output and result lines stay on standard output. `RUST_LOG` sets the diagnostic filter: the client default is `warn`. A client `RUST_LOG` value with no `cakwe::ui` directive gains `cakwe::ui=trace`, so the app lines stay. Set `cakwe::ui=off` in `RUST_LOG` to hide the app lines. Set `cakwe::ui=error` to show errors only. The server uses `RUST_LOG` as set, with no added directive.

| Command | Purpose |
|---|---|
| `run [-f FILE \| IMAGE [COMMAND...]]` | Run a config file, a `--run` script, or one command in an image |
| `pull [--platform OS/ARCH] IMAGE` | Pull an OCI image into the store |
| `image ls\|inspect\|rm` | List, inspect (by manifest-digest ID), or remove images |
| `prune` | Remove base disks and store objects that no image needs |
| `stats` | Stream realtime stats from the active server job (needs a server) |
| `volume create\|ls\|inspect\|rm\|export` | Manage durable volumes |
| `cache ls\|rm\|prune` | List, remove, or prune the prepared base disk cache |
| `config check FILE` | Check a configuration file and run no job (`-` reads stdin) |
| `config fmt [--check] FILE...` | Format configuration files in place (`-` writes formatted text to standard output) |
| `serve [--listen ADDR] [--no-network] [--token TOKEN] [--max-vcpus N] [--max-memory-mib MIB] [--max-jobs N] [--max-queued-jobs N] [--admission-mode MODE]` | Start the job server (default `127.0.0.1:50051`) |
| `version` | Print this binary's version and embedded payload versions (libkrunfw, guest kernel, qemu-user, gvproxy) with licenses and provenance; with `--server`, also print the server block (`--version` prints the long form) |
| `completions SHELL` | Print a shell completion script for `SHELL` to standard output |

Options for ad-hoc `run`: `--run SCRIPT` (via `/bin/sh -c`), `-e`/`--env NAME=value` (repeatable), `--env-file FILE` (repeatable), `--env-unset NAME`, `-w`/`--workdir PATH`, `--timeout DURATION`, `-v`/`--volume NAME:/path`, `--data-dir HOSTDIR:/path` (repeatable), `--platform OS/ARCH`, `--network`/`--no-network` (network is on by default).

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

- `RunOptions` setters are methods: `image_id` to run an indexed image, plus `on_step_start`, `on_step`, `on_sample`, `on_output`, `on_queued`, `progress`, and `cancel_token`. A new option is one method.
- Builder setters consume the builder and return it, and `build`/`start` consume the builder, so a builder cannot build twice. Chain the calls on one expression, or reassign a named binding (`builder = builder.store_dir(...)`).
- Each crate split its single error enum into per-module errors under one composing root error (`cakwe_vm::VmError`, `cakwe_disk::DiskError`, `cakwe_config::Error`, `cakwe_image::ResolveError`/`PullError`, `cakwe_store::DigestError`/`StoreError`); the rustdoc of each type lists its stable `code()` strings. Debug output shows environment keys only, never values.
- Implement `ProgressSink::report` for a custom sink. `Progress::noop()` drops every event, and `Progress::from_closure` wraps a function.
- `Cakwe::with_progress` returns a manager with another progress sink.
- `Outcome.steps` holds one `FinishedStep` per step, with the result and the measured report.
- `Cakwe::boot` returns a blocking `VmSession` for manual control; run its methods on a blocking thread. `VmSession::into_async` wraps it in an `AsyncVmSession`, whose `exec`, `stop`, and `delete` methods each run on a blocking thread; `AsyncVmSession::call` runs any other session method.

Run `cargo-zigbuild doc --open` for the full API.

## Contributing

Contributions are welcome as issues and pull requests on GitHub.

Before you open a pull request:

- Run the checks listed under [Checks](#checks), and make sure they pass.
- For a configuration change, check the examples with `cakwe config check` and format them with `cakwe config fmt`.
- If your change touches a build or runtime target, say which target you tested on, and update [Supported platforms](#supported-platforms) if its status changes.

To build cakwe from source, follow [Development](#development) below.

## Development

Everything below is only for building cakwe from source or embedding a libkrunfw library. For the Rust libraries, see [Rust SDK](#rust-sdk) above.

### Reference system

| Item | Value |
|---|---|
| Base image | `debian:13-slim` (= `debian:trixie-slim`): Debian 13 "trixie", slim variant |
| Not this | `debian:stable-slim`: a rolling alias whose apt suite is `stable`, not `trixie`. Use the pinned `13-slim` image above. |
| libkrunfw source-build host | Exercised on the `x86_64-unknown-linux-gnu` reference host; the build scripts have no host gate, and a build is native or cross depending on whether `HOST` matches `--target` |

The `apt` package names below are Debian 13 names. Debian 13 is the reference system for the instructions below.

**Zig in the build.**

- Use `cargo-zigbuild` instead of `cargo` for every compiling command you run (`build`, `test`, `clippy`, `doc`, …). No `.cargo/config` enforces this; the command choice is the policy.
- With an explicit `--target <rust-triple>`, it puts Zig (`zig cc` and `zig ld.lld`) in as the linker and C compiler for the Rust crates in that outer build — one Zig toolchain covers those cross-builds, with no per-target gcc or sysroot to install for the outer build. That is also the way Zig reaches `libkrun` itself, which cakwe consumes as an external Rust crate whose build script only sets link arguments.
- Without `--target`, `cargo-zigbuild` delegates to plain `cargo build` for the implicit host triple and Zig is not engaged for the Rust crates, so a native (host-triple) build behaves as plain `cargo`.
- `cargo-zigbuild` builds the Rust crates only; it does not build `libkrunfw` or its guest kernel — that remains the separate `zig build` driver (see below). In that driver, Kbuild/`make` compiles the guest kernel through a Zig dispatcher (`cc`/`ld`/`ar` plus the `nm`/`objcopy`/`objdump`/`readelf`/`strip` binutils roles), while `gcc` builds the kernel host tools. The guest agent is the exception to the outer-build rule: the `cakwe-vm` build script spawns a nested `cargo build` invocation for it, for the `{target-arch}-unknown-linux-musl` guest target. You normally do not run those nested builds yourself — the exception is the wrapper-generation recipe for the `aarch64-unknown-linux-gnu` cross-build below.
- `cargo fmt` and `cargo deny` stay plain `cargo`: they do not compile or link, and `cargo-zigbuild` has no such subcommands.

### Prerequisites: system packages for libkrunfw

`cargo-zigbuild build --release` automatically compiles libkrunfw from source: `build.rs` runs `zig build -Dlibkrunfw-target=<rust-target>` with the Rust `TARGET` triple. The Zig driver compiles the guest kernel with Kbuild (`make`, with `gcc` as `HOSTCC` for host tools and a Zig dispatcher for the kernel `cc`/`ld`/`ar` and the binutils operations), then links the libkrunfw ABI with Zig. The build scripts have no host gate; the exercised build host is the `x86_64-unknown-linux-gnu` reference host, and a build is native when `HOST` matches `TARGET`, cross otherwise. The kernel toolchain must therefore be installed **before** the first build, or the build stops with `MissingTool`. Inside `debian:13-slim` (running as root):

```sh
apt-get update
apt-get install -y --no-install-recommends \
  bc bison build-essential ca-certificates curl flex git libelf-dev \
  libssl-dev musl-tools perl pkg-config tar xz-utils zstd
```

On a Debian 13 host instead, run the same `apt-get` commands with `sudo`. On another distribution, install the same binaries: `make` and `gcc` for Kbuild and its host tools (`HOSTCC`); `bc`, `bison`, `flex`, and `perl` for Kbuild; `curl`, `tar`, and `git` to fetch the pinned kernel tarball and libkrunfw checkout; and the libelf/OpenSSL development headers the kernel host tools compile against. The binutils operations the kernel build needs (`nm`, `objcopy`, `objdump`, `readelf`, `strip`) come from the Zig dispatcher, so no host or cross binutils package is required for them. Toolchain note: Zig — not gcc and not a cross binutils package — is the target compiler, linker, and archiver for the kernel build in every variant (`CC`/`LD`/`AR` are the Zig `cc`/`ld`/`ar` dispatcher; `gcc` only builds kernel host tools as `HOSTCC`). Do not install an aarch64 gcc or cross-binutils toolchain package for this build; the host `make`/`gcc` from the apt block above are the system tools the driver uses.

Then install the versioned tools. `mise install` provides them from `mise.toml`: Rust stable, Zig 0.17.1, `cargo-zigbuild`, and `cargo-deny`.

```sh
mise install
rustup target add x86_64-unknown-linux-musl   # guest agent target; replace x86_64 with the arch of your --target triple
```

That install is for the nested guest build, not for the outer host target: `crates/cakwe-vm/build.rs` builds the guest agent for `{target-arch}-unknown-linux-musl` — so even a plain `x86_64-unknown-linux-gnu` build asks for the `x86_64-unknown-linux-musl` stdlib. This is the Rust stdlib install, separate from the `musl-tools` apt package above.

Or set `CAKWE_AGENT_BIN` to a prebuilt static agent binary to skip the nested agent build. You need Rust 1.89 or newer. No system `protoc` is needed (the build uses a vendored one), and neither is `qemu-img` or `mke2fs`.

Runtime requirements are the same as in the [Quickstart](#quickstart): Linux with KVM, or macOS with HVF. These name the host hypervisor, not the guest OS — the guest is always Linux. The `cakwe-vm` and `cakwe-core` libraries do not build or embed libkrunfw; they load the system library or a runtime directory the application sets. The `cakwe-vm` build script builds the static guest agent for `{target-arch}-unknown-linux-musl` and embeds it as `AGENT_BINARY`; `cakwe-core` reuses the same bytes for its agent layer (an empty file on docs.rs unless `CAKWE_AGENT_BIN` is set).

### Build the CLI and embed libkrunfw

```sh
# On the x86_64 Linux reference host: zig cc/lld as linker and C compiler
cargo-zigbuild build --release --target x86_64-unknown-linux-gnu
```

The CLI embeds a libkrunfw library (and, for Rust targets starting with `x86_64-` or `aarch64-`, the opposite architecture's qemu-user binary, as described under [Foreign-architecture workloads](#foreign-architecture-workloads)). For qemu, set `CAKWE_QEMU_<TARGET>_BIN` or put `qemu-<target>-static` in `CAKWE_QEMU_DIR`; without either, the build downloads the pinned Debian `qemu-user-static_7.2+dfsg-7+deb12u18+b3` (bookworm) package (pins in `versions.toml`), checks its SHA-256, and caches it under `target/qemu-cache` (Debian 13's `qemu-user-static` is a transitional symlink-only package, so it is not used). An `x86_64-*` or `aarch64-*` Rust build fails when it cannot obtain qemu; the `cakwe-vm` and `cakwe-core` libraries never bundle qemu, and any release that ships qemu must include its GPL notice and source offer.

The CLI also embeds the gvproxy network proxy for the build target (pinned `v0.9.1` in `versions.toml`). Set `CAKWE_GVPROXY_BIN` to embed a local binary instead. Without it, the build downloads the pinned release binary. The build checks its SHA-256. The build caches the binary under `target/gvproxy-cache`. A build for a mapped target fails when it cannot obtain gvproxy. The supervisor spawns gvproxy for each VM with guest networking enabled. The guest gets a virtio-net interface with DHCP from the proxy; the PID 1 agent applies the lease (address, routes, MTU) on `eth0` and renews a finite lease in a forked child. DHCP does not write `/etc/resolv.conf`; DNS stays the fixed public resolvers the host passes in the guest configuration. The step monitor reports real network counters.

For libkrunfw, the library comes from one of two sources:

1. `CAKWE_LIBKRUNFW_BIN=/path/to/libkrunfw` embeds that file (an ABI 6 library for the target).
2. Otherwise, the build runs `zig build -Dlibkrunfw-target=<rust-target>` with the Rust `TARGET` triple. The scripts have no host gate — the exercised build host is the `x86_64-unknown-linux-gnu` reference host — and the build is native when `HOST` matches `TARGET`, cross otherwise. The Zig driver runs Kbuild through `make` with `zig cc`, `zig ld.lld`, and `zig ar` as the target toolchain and the dispatcher's own `nm`/`objcopy`/`objdump`/`readelf`/`strip` for the binutils operations (`gcc` builds only the kernel host tools), links the libkrunfw ABI with `zig build-lib`, then caches the result under `target/libkrunfw-zig/`. The first build for a target takes several minutes; later builds reuse the cache. Set `FORCE=1` to rebuild. Two trackers warn here and neither warning stops its own build: `crates/cakwe-vm/build.rs` by Rust `TARGET` triple, and the Zig driver by libkrunfw variant. The CLI source build itself still rejects Rust targets outside the supported list below, and a missing kernel tool still fails the build.

A machine without the kernel toolchain above can instead set `CAKWE_LIBKRUNFW_BIN`. With either path, the CLI embeds the library, so no system libkrunfw is needed at runtime. Docs.rs builds are the only exception: they build documentation only and embed no libkrunfw (an explicit `CAKWE_LIBKRUNFW_BIN` still wins there).

To build a library yourself, run the Zig driver from the repository root (or from `tools/libkrunfw-zig/`). Without `--prefix` it installs under `zig-out/lib/`; with `--prefix` it installs to `<prefix>/lib/`:

```sh
zig build --build-file tools/libkrunfw-zig/build.zig \
  -Dlibkrunfw-target=aarch64-unknown-linux-gnu --prefix dist/libkrunfw
CAKWE_LIBKRUNFW_BIN=dist/libkrunfw/lib/libkrunfw-aarch64-linux.so.6.0.0 \
  cargo-zigbuild build --release --target aarch64-unknown-linux-gnu
```

Rust triples in root `build.rs`'s libkrunfw source-build list (an acceptance list, not a runtime-support claim) are `x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-gnu`, `aarch64-unknown-linux-musl`, `aarch64-apple-darwin`, `x86_64-pc-windows-gnu`, `x86_64-pc-windows-msvc`, `aarch64-pc-windows-gnu`, and `aarch64-pc-windows-msvc`. The driver maps the gnu/musl (Linux) and gnu/msvc (Windows) envs onto the same five libkrunfw host variants — x86_64 Linux host, aarch64 Linux host, x86_64 Windows host, aarch64 Windows host, and aarch64 macOS host — and `all` builds all five variants. Every variant compiles the same Linux guest kernel; the variant only changes which host the libkrunfw wrapper links for. The Windows variants always link as `windows-gnu` (`x86_64-windows-gnu` / `aarch64-windows-gnu`): both `*-pc-windows-gnu` and `*-pc-windows-msvc` Rust triples map to them. The msvc triples are on the acceptance list only — they have never been built, and it is unknown whether the Zig-built `windows-gnu` libkrunfw can be used from an MSVC target (different C runtime and ABI). The short driver names (`linux`, `linux-aarch64`, `windows`, `windows-aarch64`, `macos-aarch64`) still work as aliases. No bash script is part of the build; Kbuild still runs through `make`, whose recipes use `/bin/sh`.

### Workspace layout

- `src/` — the `cakwe` binary: CLI, config conversion, embedded payloads, and the local/remote gRPC modes
- `crates/cakwe-core/` — job orchestration: images → disks → booted VMs, plus the resource lifecycle
- `crates/cakwe-config/` — YAML job configuration types and validation
- `crates/cakwe-proto/` — the `cakwe.v1` gRPC wire protocol (generated types under `pb::`; common tonic/prost types re-exported at the root)
- `crates/cakwe-vm/` — libkrun VM boot, supervised worker that overlays the embedded agent as the guest init (`init=/init.krun`), and in-guest exec through one AF_UNIX control client on every host
- `crates/cakwe-disk/` — builds ext4 disks with `cakwe-ext4` and qcow2 disks from OCI layers in pure Rust, assembles the guest root from a blank upper disk over read-only lower disks, plus cache disks, directory snapshots, and volume export to a directory
- `crates/cakwe-ext4/` — pure-Rust ext4 subset for one image file: validated reader and writer with indexed directories, extent trees, inline file data, and flexible block groups (block sizes 1024/2048/4096; no journal, 64-bit block addresses, or metadata checksums — the reader rejects unsupported features)
- `crates/cakwe-platform/` — OCI platforms, qemu-user targets, and binfmt entries
- `crates/cakwe-image/` — OCI reference resolution and layer pulling
- `crates/cakwe-progress/` — progress events for pull, rootfs build, and cache steps
- `crates/cakwe-store/` — object store keyed by SHA-256 digest
- `crates/cakwe-agent/` — static in-guest agent: PID 1 guest init (boot mounts, block-root pivot, DHCP on `eth0`), `compose-root`, volume mounts, and the guest control server

### Checks

```sh
cargo fmt                          # no compile/link step: plain cargo (cargo-zigbuild has no fmt)
cargo-zigbuild clippy --all-targets --all-features -- -D warnings
cargo-zigbuild test --workspace   # a few registry tests are ignored without network access
cargo deny check                  # advisories, bans, licenses, and sources with all features
```

The first `x86_64-*` or `aarch64-*` Rust build downloads the pinned qemu package (pins in `versions.toml`) unless `CAKWE_QEMU_<TARGET>_BIN` (where `<TARGET>` is the qemu architecture, `X86_64` or `AARCH64`), `CAKWE_QEMU_DIR`, or the matching `target/qemu-cache` entry is present; the build fails when it cannot obtain qemu. The first build for a mapped target likewise downloads the pinned gvproxy binary unless `CAKWE_GVPROXY_BIN` or the matching `target/gvproxy-cache` entry is present. The build fails when it cannot obtain gvproxy.

### How it works (behind the curtain)

Everything in this section is implementation detail. You do not need it to use cakwe.

1. Pull the OCI image's manifest, config, and layers into the content-addressed store, skipping layers the store already has.
2. Build a cached rootfs (base) disk in qcow2 format per image manifest and injected layer, at the planner size only — `resources.disk_mib` is not part of its key or its size. The build uses pure Rust ext4 (the workspace `cakwe-ext4` crate) and qcow2 code; it calls no `qemu-img` and no `mke2fs`. A POSIX pax sparse layer entry is an error; GNU sparse entries are expanded.
3. Spool each snapshot directory to a tar file, create a fresh blank per-job upper disk, attach the base disk read-only as the lower root disk along with the job's volumes, and build each snapshot disk from its spool file into the per-session slot. Boot one libkrun VM in a supervised worker process, with the upper disk as `vda`. The worker overlays the embedded agent at `/init.krun` with a hand-built guest configuration at `/.krun_config.json` on the initial root, appends `init=/init.krun` to the kernel command line, and maps the guest control vsock port to a host socket.
4. Boot the guest root before the first step: the agent PID 1 personality mounts the boot filesystems, reads `/.krun_config.json`, applies its environment, mounts `vda` and pivots into it, mounts the standard filesystems again, sets up the guest network (DHCP on `eth0` when the configuration asks for it), binds the guest control server, and forks the idle workload (the injected agent at `/.cakwe/agent idle` by default). The host then drives `compose-root` over the control channel: the agent mounts each lower disk read-only, mounts overlayfs with the current upper root as the writable layer, and pivots to the merged root. It then mounts the job's volumes and snapshots. Run the steps in order over the guest control channel, capturing stdout, stderr, and each exit code. For a foreign platform, the injected layer also carries the embedded qemu binary; the manager registers `binfmt_misc` after composing the root and before the first step.
5. Stop the VM, keep volume changes only after a successful job, and discard the per-job upper disk.

Cakwe builds one cached rootfs (base) disk per image manifest digest and injected-layer digest — the agent, plus the qemu-user binary for a foreign platform — under the current planner size policy. The base disk holds the extracted image layers at the planned size, so later jobs do not extract them again. Neither its key nor its size includes a job's `resources.disk_mib`: jobs from the same image share one base disk even when they ask for different writable capacities.

No job boots a qcow2 overlay over the base disk. Each job gets a fresh blank upper disk carrying the injected agent layer and boots it as `vda`. The agent runs as PID 1 first: it pivots to that upper disk, binds the control server, and forks the idle workload. The host then drives `compose-root`: the agent mounts the base disk read-only as a lower disk, merges it under the upper disk with overlayfs, and pivots to the merged root. Reads fall through to the base disk; new files, edits (copy-up), and deletions (whiteouts) land on the upper disk and are discarded with the job. The upper disk is sized to the larger of the base size and `disk_mib` rounded up to a 128 MiB group (`0` = base size), so a larger `disk_mib` gives the job more writable room without a rootfs rebuild.

## Supported platforms

> **Tested today:** `x86_64-unknown-linux-gnu` with KVM. Windows `x86_64` (gnu target) also boots and completes the `examples/zig` job. Everything else below is experimental or blocked — a successful build is not a tested runtime. **The guest is always Linux**, whichever host you run on: macOS, Windows, and Linux in the table below are host targets, never guests.

Here “cross-build” means the `--target` Rust triple differs from the build machine's `HOST` triple; the same command with `--target` equal to `HOST` is a native build (it still uses the Zig wrappers). The exercised build host is the `x86_64-unknown-linux-gnu` reference host; the scripts impose no host gate. Cross-builds use `cargo-zigbuild build` with an explicit `--target` (a Rust target triple). `mise install` provides `cargo-zigbuild` together with Rust and Zig 0.17.1, so both must be on `PATH`. `cargo-zigbuild` generates `zig cc` wrapper scripts for the requested Rust target and uses them as the linker and as `CC`/`CXX`/`AR` for the target — including C code compiled by build scripts. That is the reason for choosing it: one Zig toolchain covers every outer cross-build in this section, with no per-target gcc or sysroot to install. Add the target stdlib first:

```sh
rustup target add aarch64-unknown-linux-gnu
cargo-zigbuild build --release --target aarch64-unknown-linux-gnu   # zig cc/lld do the linking (build only; see table below)
```

For a glibc target, Zig links against the glibc version bundled with that Zig release, not the host's glibc. To require a specific minimum glibc version, append it to the cargo-zigbuild `--target` value (not to the `rustup target` name), for example `--target x86_64-unknown-linux-gnu.2.28`.

Statuses are tracked by Rust target triple. The Build column follows `crates/cakwe-vm/build.rs`, which warns for every non-tested `TARGET` and whose status does not stop that build; the Runtime column records exercised results. (The Zig driver keeps a separate per-variant tracker — its Windows variants are the “blocked” ones there.) The CLI libkrunfw source build (root `build.rs`) accepts the triples in the rows below, and rejects any other Rust target unless `CAKWE_LIBKRUNFW_BIN` is set.

| Rust target | Build | Runtime |
|---|---|---|
| `x86_64-unknown-linux-gnu` | Tested | Tested, working (VM boot) |
| `x86_64-unknown-linux-musl` | Blocked warning; build proceeds | Cannot start with the default static musl build: libkrun loads libkrunfw dynamically, which static musl cannot `dlopen` |
| `aarch64-unknown-linux-gnu` | Experimental warning; nested linker below | Guest control server did not answer, cross-built and native alike (600s timeout also failed); workers now surface the early guest boot log (PL011 serial + `loglevel=8`) in the failure tail |
| `aarch64-unknown-linux-musl` | Blocked warning; build proceeds | Cannot start with the default static musl build: libkrun loads libkrunfw dynamically, which static musl cannot `dlopen` |
| `aarch64-apple-darwin` | Experimental warning; the libkrunfw dylib cross-builds on Linux (driver-level, verified), but no full macOS-host build has run on a Mac | Not tested; no successful macOS-host runtime test yet — the guest would still be Linux |
| `x86_64-pc-windows-gnu` | Experimental warning | Working: boots under WHP and completes the `examples/zig` job (2026-12-11). Guest networking now uses virtio-net through gvproxy. That path is not yet re-verified on a Windows host |
| `x86_64-pc-windows-msvc` | Unsupported warning (`cakwe-vm`); on the CLI source-build acceptance list, but never built | Unknown; never tested. The driver builds an `x86_64-windows-gnu` DLL — whether libkrunfw can be used from an MSVC target (different C runtime and ABI) is unproven |
| `aarch64-pc-windows-gnu` | Experimental warning; compiles from a cross-build | Not tested |
| `aarch64-pc-windows-msvc` | Unsupported warning (`cakwe-vm`); on the CLI source-build acceptance list, but never built | Unknown; never tested — same MSVC/libkrunfw question as x86_64 above |
| Any other Rust target | Unsupported warning; no libkrunfw source build | No source build or runtime support |

A successful build is not runtime validation (see the table above). The `aarch64-apple-darwin` dylib cross-builds on Linux at the driver level (verified with a masked clean-cache build), but no full macOS-host `cakwe` build has run on a Mac yet, so it stays experimental. The untried route is to build it on an `aarch64-apple-darwin` Mac (a Linux host cannot resolve the `Hypervisor` framework that libkrun links), using a dylib cross-built on Linux:

```sh
zig build --build-file tools/libkrunfw-zig/build.zig \
  -Dlibkrunfw-target=aarch64-apple-darwin --prefix dist/libkrunfw
# copy dist/libkrunfw/lib/libkrunfw-aarch64-macos.dylib to the Mac, then:
CAKWE_LIBKRUNFW_BIN=/path/to/libkrunfw-aarch64-macos.dylib \
  cargo-zigbuild build --release --target aarch64-apple-darwin
```

In driver terms, that Linux step is still a Linux-target kernel build: every variant compiles the kernel with an `aarch64-linux-musl` Zig `cc` target, and only the final libkrunfw wrapper links for a macOS host (`aarch64-macos`). Calling the whole dylib “cross-built on Linux” is correct for the driver/library, not component-by-component.

The musl host targets `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` are in the libkrunfw source-build list and are marked blocked by `crates/cakwe-vm/build.rs` — the build warns and proceeds. They cannot run as the default static musl build: libkrun loads libkrunfw dynamically with `dlopen`, and a fully static musl binary cannot load a shared library that way, so the VM cannot start. That block is about musl for the *host* binary only. Musl is still required for the *guest binary*: `crates/cakwe-vm/build.rs` builds the guest agent for `{target-arch}-unknown-linux-musl`. The agent is a static guest binary that never loads libkrunfw. Alpine OCI images are unaffected. A dynamic musl host build was verified experimentally, but it is not a supported runtime target in the table above.

The Windows libkrunfw artifacts are not published either.

The `aarch64-unknown-linux-gnu` cross-build (exercised from the `x86_64-unknown-linux-gnu` reference host) also triggers a nested build of the static `aarch64-unknown-linux-musl` guest agent (spawned by `crates/cakwe-vm/build.rs`). Point that nested build's linker and compiler at the musl wrapper that `cargo-zigbuild` generates (the path is local to the cargo-zigbuild cache and version; rerun the musl wrapper build after upgrading cargo-zigbuild):

```sh
cargo-zigbuild build --target aarch64-unknown-linux-musl -p cakwe-agent   # generates the wrapper
w=$(find ~/.cache/cargo-zigbuild -name 'zigcc-aarch64-unknown-linux-musl-*.sh' -print -quit)
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=$w \
  CC_aarch64_unknown_linux_musl=$w \
  AR_aarch64_unknown_linux_musl="zig ar" \
  cargo-zigbuild build --target aarch64-unknown-linux-gnu
```

## License

This project is dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option. See [LICENSE](LICENSE) for details.

The libkrunfw library and the Zig build driver are LGPL-2.1-only. The guest kernel inside the CLI's bundled libkrunfw is GPL-2.0-only. qemu-user is in the GPL-2.0 family. The `cakwe` CLI embeds one qemu-user binary for the opposite architecture; a release that ships it must include the qemu source and license for the exact version. gvproxy is Apache-2.0. The CLI embeds one pinned gvproxy binary for the build target. The guest control protocol (`krun-init-common`: host client in `cakwe-vm`, guest server in `cakwe-agent`) is Apache-2.0. The `cakwe-vm` and `cakwe-core` libraries do not embed libkrunfw, the guest kernel, qemu, or gvproxy. See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
