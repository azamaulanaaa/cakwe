# cakwe

Fast, ephemeral CI jobs in lightweight VMs — from the OCI images you already use.

Define a job once in YAML, or run a single command. Run it on your laptop with one binary and no daemon, or submit the same job to the same binary running as a server on your CI machines. There is no cluster and no separate agent to install and operate.

Every run starts clean, isolated from your host and from the previous run. The job saves the named volumes you choose — your build caches — after every job.

## Quickstart

- Tested platforms: x86_64 Linux (GNU) and aarch64 Linux (GNU) with KVM, plus x86_64 Windows (GNU) under WHP. On Linux your user needs access to `/dev/kvm`.
- Experimental host: arm64 macOS — see [Supported platforms](#supported-platforms).
- The guest OS is always Linux; only the host varies.

Build first (see [Development](#development) for prerequisites, including installing the versioned tools with mise). A default build bundles no payloads. Build with the payload features you want, or supply the external files described in [Bundled payload features](#bundled-payload-features):

```sh
cargo build --release   # default: no bundled payloads
cargo build --release --features bundle-libkrunfw,bundle-qemu,bundle-gvproxy,bundle-agent
./target/release/cakwe run alpine:3.20 echo hello from the guest
./target/release/cakwe run --run 'echo hello' alpine:3.20   # shell script; the image must contain /bin/sh
```

Global options go before the subcommand — for example, set a store and cache directory, then run. The full list is in the [Command reference](#command-reference).

## Features

- **A clean run, every time.** Each job starts fresh. The job discards its other changes when it ends. Leftover files from the last run cannot affect the next one. The job saves named volumes after every job.
- **CI-shaped jobs.** Run a single command, or a multi-step YAML pipeline whose steps run in order and stop at the first failure. Exit codes propagate (124 after a timeout), and each step can have its own timeout (300s, 5m, 1h).
- **Deploys in minutes.** One binary, no daemon for local runs, no cluster to operate. The same binary is the CLI and the optional job server, so scaling out is just more machines running the same binary.
- **Fast repeat runs.** Images are pulled and prepared once and reused across jobs, so repeat runs skip straight to starting your job.
- **Build caches between jobs.** Named volumes carry caches (Cargo, npm, build directories, …) between jobs. A job saves its cache when it ends. A failed job saves its partial writes too. Set `fresh: true` on the mount for a guaranteed clean cache.
- **Bring your code, keep your host clean.** A directory snapshot is taken as the job starts and mounted writable inside the job — builds and code generators can write freely, but nothing ever writes back to your host directory.
- **Works with minimal images.** The injected agent runs as the guest PID 1, so distroless and shell-less images work out of the box; only a shell-script step needs a shell in the image.
- **Test on the other architecture.** Run an arm64 image on an x86_64 host to smoke-test multi-arch builds without separate hardware. See [Foreign-architecture workloads](#foreign-architecture-workloads).
- **Hermetic when you want it.** Layered environments (image → job → step) plus per-job or per-server network-off switches for offline, reproducible runs.

## Jobs and configuration

For multi-step jobs, use a YAML file (version 1). This example is taken from the proven job in examples/zig/cakwe.yaml (its header comments are omitted) — it builds a small Zig program inside the guest:

```yaml
version: "1"
image: alpine:3.22
cwd: /work
timeout: "600s"
env:
  CI: "true"
  ZIG_GLOBAL_CACHE_DIR: "/zig-cache"
# One CPU is plenty for this example.
resources:
  vcpus: 1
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
  # Tests keep their own local cache. A shared local cache can fail
  # the next plain build.
  - name: test
    cmd: ["zig", "build", "--cache-dir", "/tmp/zig-test-cache", "test"]
    timeout: "300s"
    volumes:
      - name: zig-cache
        path: /zig-cache
        size: 512MiB
  - name: build
    cmd: ["zig", "build", "-Doptimize=ReleaseSafe"]
    volumes:
      - name: zig-cache
        path: /zig-cache
        size: 512MiB
        fresh: true
      - name: zig-out
        path: /work/zig-out
        size: 128MiB
        fresh: true
  # Docs build twice. Zig 0.14.1 can race itself opening the cache
  # directory. The first build creates it, so the second passes.
  # See README.md.
  - name: docs
    run: zig build -Ddocs docs || zig build -Ddocs docs; test -f zig-out/docs/index.html && ls zig-out/docs
    volumes:
      - name: zig-cache
        path: /zig-cache
        size: 512MiB
      - name: zig-out
        path: /work/zig-out
        size: 128MiB
  - name: run
    cmd: ["/work/zig-out/bin/cakwe_zig_example"]
    volumes:
      - name: zig-out
        path: /work/zig-out
        size: 128MiB
```

```sh
cakwe config check examples/zig/cakwe.yaml   # check a file without running it ('-' reads stdin)
cakwe config fmt examples/zig/cakwe.yaml     # format a file in place
cakwe run --file examples/zig/cakwe.yaml     # run it
```

- Run these from the repository root.
- The data entry snapshots the directory containing the YAML file (examples/zig/), so copy that whole directory — not just the YAML — when adapting the example.
- The docs step's “See README.md” comment refers to examples/zig/README.md.

**Steps:**

- Each step sets exactly one command form:
  - run — a shell script.
  - cmd — an argument list; the program is the first element.
- Optional per step: env, env_unset, cwd, timeout, volumes, network.
- A step network value overrides the job value for that step only. The next step gets the job value again.

**Job level:**

- Optional: cwd (default for steps without one), env, env_unset, timeout, platform, resources, data, volumes.

**Volumes:**

- A missing volume is created before the job starts.
- size sets a new volume's virtual size.
- fresh: true wipes the volume contents at mount time.
- overlay: true mounts the volume as an overlay over the image directory instead of a plain directory.
- A writable volume mount uses ext4 discard, so ext4 reports freed blocks to the virtual disk as discard requests.
- When a named volume or cache saves a standalone snapshot-free qcow2 image, cakwe compacts it before zstd. A save skips compaction when the image has no zero mapping range to reclaim. A save reports volume compaction progress before the zstd save progress. A skipped or unsupported preflight reports no compact events. A compaction that stops early reports that it stopped. When the compacted file is smaller, it replaces the local working image before zstd to lower temporary disk use. The manager tries to remove the session hard link at volume handoff. When the removal succeeds, the replacement releases the old inode before zstd. A failed removal logs a warning and does not stop the save. Unreferenced and discarded clusters then leave the stored archive. The virtual disk size stays the same. Other qcow2 images are compressed unchanged. The stored archive format is zstd only. Older gzip cache archives are invalid. The manager replaces a corrupt stored volume copy with a fresh empty volume.
- An existing volume with a different size is an error.
- A mount path with a . or .. segment is rejected.

**Data entries:**

- dir is a host directory; path is an absolute guest mount path.
- A relative dir resolves against the configuration file's directory.
- With stdin input (-), a relative dir resolves against the current directory.
- An absolute dir is valid.
- In version 1, data entries set dir and path only.

**File mode and resources:**

- The `--env`, `--env-file`, `--env-unset`, `--vcpus`, `--memory-mib`, and `--disk-mib` options override the matching file values in file mode.
- The image name, the command, the `--run` option, and the other run options conflict with file mode.
- resources.network works in file mode.
- resources.vcpus, resources.memory_mib, and resources.disk_mib set the VM limits.
- resources.vcpus: 0 uses the executing host's vCPU budget, clamped to 255. An omitted value defaults to 2. A zero `--vcpus` flag is an error.
- disk_mib is the minimum writable upper-disk size in MiB:
  - 0 uses the rootfs base size.
  - A nonzero value rounds up to a whole 128 MiB group.
  - The larger of the base size and that minimum wins.
  - It never changes the cached base disk — see [Base disk cache](#base-disk-cache).
  - Before volume attach and VM start, the manager checks the cache filesystem free space against the upper disk size. A job fails with `core.insufficient_disk_space` when the filesystem has too little free space. A failed free-space check logs a warning and skips the check.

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

- Mount a volume for one step with -v NAME:/path.
- Mount a snapshot for the whole job with --data-dir HOSTDIR:/path:
  - Repeatable; the host directory resolves against the current directory.
- volume export fails on an entry with a non-UTF-8 name or link target, instead of renaming it lossily.

### Snapshot semantics

- A snapshot is not a live mount and not a bind mount.
- Cakwe spools the host directory before the job starts.
  - The guest sees the spool-time content.
  - Later host changes are invisible.
- The mount is always writable in the guest — formatters, code generators, and build tools can write freely.
- The writable disk is a private per-job copy:
  - Guest writes are discarded at the end of the job.
  - Nothing ever writes back to the host directory.
- To return data to the host, write it to a volume, then export the volume.
- A snapshot has no name; its disk is built directly for the job and never stored.

### The `.cakweignore` file

Put this file at the root of the snapshot directory to exclude paths:

- It is read at the root and in each subdirectory the walk enters.
- A nested file governs the subtree below its directory.
- A deeper file wins over a shallower file.
- A regular `.cakweignore` enters the guest as a regular file at any level; a symlink named `.cakweignore` is kept as a symlink and supplies no rules.
- Each line is one pattern.

Pattern rules:

- Blank lines match nothing. A # starts a comment.
- A pattern starting with ! negates a match. The last matching pattern decides.
- A trailing / matches directories only.
- A leading /, or a / in the middle, anchors at the directory that holds the file.
- A pattern without / matches the basename at any depth below that directory.
- Single-character wildcards do not cross /; a ** segment matches zero or more path segments; bracket expressions are character classes.
- A backslash before a leading # or ! removes the special meaning.
- Cakwe does not descend into an excluded directory, so a negation cannot include a file inside one.

Spooling:

- Preserves empty directories, dotfiles, file modes (masked to 0777), and modification times.
- Keeps symlinks as symlinks, without following them.
- A FIFO, socket, or device file is an error naming the relative path — add it to the ignore file to exclude it.

### Base disk cache

Cakwe prepares each image once and reuses the prepared disk for later jobs, so repeat runs do not extract the image again.

```sh
cakwe cache ls        # KEY REFERENCE STORED_SIZE
cakwe cache rm KEY    # remove one disk
cakwe cache rm --all  # remove every disk that no indexed image needs
```

- cache rm refuses a disk that an indexed image uses — remove the image first.
- cache rm --all removes every unreferenced disk and reports each referenced key as skipped.
- image rm removes the image record, its base disk, and every store object that no image needs. The object sweep is skipped while a pull runs.
- Do not remove a base disk while a job from that image runs: the VM has it attached read-only as its lower root disk.

For how the prepared disk, the per-job writable disk, and volumes fit together, see [How it works](#how-it-works-behind-the-curtain).

## Foreign-architecture workloads

- An x86_64 host can run a linux/arm64 image.
- An arm64 host can run a linux/amd64 image.
- The foreign image runs inside the same microVM, with its programs emulated transparently — your steps work unchanged.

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

**Where the qemu binary comes from:**

The CLI selects one qemu directory — the --qemu-dir option or the CAKWE_QEMU_DIR setting if set, else the bundled qemu cache directory when the CLI was built with `bundle-qemu`, else the qemu/ directory next to the executable if one exists, otherwise the directory containing the executable. An explicit directory that lacks the file does not fall back to the bundled copy. With that directory selection fixed, resolution continues in order:

1. qemu-<arch>-static in the selected qemu directory.
2. The architecture-specific setting (for example CAKWE_QEMU_AARCH64_BIN).
3. The CAKWE_QEMU_BIN setting.
4. A binary named qemu-<arch>-static in /usr/bin, /usr/local/bin, /bin, or PATH.
5. The object store.

**Bundled copy:**

- The `bundle-qemu` feature bundles the opposite-architecture qemu-user binary. The default build bundles no qemu payload and resolves an external binary as above.
- An explicit qemu directory is selected instead of the bundled copy; if it lacks the file, resolution continues with the architecture-specific setting instead of falling back to the bundled copy.
- Use the architecture-specific setting when one server runs several foreign guest architectures.
- The global setting applies to one qemu architecture at a time.

**Coverage and requirements:**

- Accepted guest architectures are amd64, arm64, arm, 386, riscv64, ppc64, ppc64le, and s390x (Linux only); any other architecture is rejected regardless of an external qemu binary.
- amd64 and arm64 workloads are tested on x86_64 hosts.
- The bundled copy covers only the opposite architecture.
- For another guest architecture, provide the interpreter as above, or the job fails with core.missing_emulator.
- The binary must be statically linked and built for the host architecture (the architecture the guest kernel runs on), not the emulated workload architecture — for example, qemu-aarch64-static on an x86_64 host is an x86_64 binary.

**Limits:**

- Expect a slowdown of 5 to 20 times. Use a cross toolchain for pure builds.
- qemu-user does not emulate every kernel feature: setuid and file capabilities, some ptrace and io_uring cases, and kernel modules are unreliable.
- The guest is always Linux, on every host — there is no macOS or Windows guest.
  - macOS, Windows, and Linux differ only as hosts (the hypervisor: HVF, WHP, KVM).
  - A job on a macOS host still runs a Linux guest, and that macOS-host runtime path is not tested yet (see [Supported platforms](#supported-platforms)).

## Server mode

Run the same binary as a server on your CI machines or workstations, and submit jobs to it from any cakwe CLI, optionally protected with a bearer token:

```sh
# Terminal 1: start the server (defaults to 127.0.0.1:50051)
cakwe serve --listen 127.0.0.1:50051 --token secret

# Terminal 2: use it through the same CLI
cakwe --server http://127.0.0.1:50051 --token secret run --file examples/zig/cakwe.yaml
```

**Address and token:**

- The token can come from CAKWE_TOKEN. CAKWE_ADDR sets only the client --server destination; it does not set the serve listen address, and serve refuses to run while --server/CAKWE_ADDR is set.
- Set the token with the global --token option or with serve --token. If both are set, the values must match.
- Cakwe refuses a non-loopback listen address with no token.
- The token travels in cleartext — use it only on trusted networks or through a loopback tunnel.
- config check and config fmt always run locally.
- Add --no-network to serve to disable guest networking for every job that server runs.

**Admission:**

- Admission uses the host CPU and memory budget.
- Jobs run concurrently while the host budget and volume locks allow it.
- A job over budget fails at once, except in unlimited mode, which skips admission entirely.
- A job that fits later waits with no timeout.
- A job also waits while another job holds a named volume.
- Before a job attaches volumes or starts its VM, cakwe checks the cache filesystem free space against the upper disk size. A job fails with `core.insufficient_disk_space` when the cache filesystem has too little space. A failed free-space check logs a warning and skips the check.
- Operator limits: --max-vcpus, --max-memory-mib, --max-jobs, --max-queued-jobs.
- --admission-mode fail-fast returns an error instead of a wait.
- --admission-mode unlimited skips admission.
- The server default sets no concurrent-job limit; --max-jobs N caps it.
- Volume export still fails at once when a job holds the volume.

**Disk diagnostics and temp cleanup:**

- The server start log includes `cache_available_bytes` when the cache filesystem reports free space.
- `cakwe --server URL version` prints a `server storage: <size> free` line when the server reports cache free space. An old server prints no storage line.
- At startup the server removes stale cakwe-owned temporary entries from the top level of the cache directory. The server removes only entries with the `cakwe-session-`, `cakwe-volume-`, `cakwe-snapshot-`, and `cakwe-export-` prefixes. A top-level symbolic link stays in place even when its name has an owned prefix. Removing an owned directory removes its nested entries without following symbolic link targets. Other entries stay. The server assumes it is the only owner of its cache directory.

**Display and logging:**

- Queued jobs show the wait reason, elapsed wait, and queue position. Local runs show the same.
- The server logs to standard error, one line per event. --verbose and RUST_LOG control the detail; CAKWE_LOG_FORMAT=json gives machine-readable lines.

## Command reference

**Global options** (put them before the subcommand):

| Option | Environment variable | Default |
|---|---|---|
| --store-dir | CAKWE_STORE_DIR | $XDG_DATA_HOME/cakwe/store, else ~/.local/share/cakwe/store (else a local .cakwe/cakwe/store when there is no home directory) |
| --cache-dir | CAKWE_CACHE_DIR | $XDG_CACHE_HOME/cakwe/cache, else ~/.cache/cakwe/cache (else a local .cakwe/cakwe/cache when there is no home directory) |
| --qemu-dir | CAKWE_QEMU_DIR | — |
| --server | CAKWE_ADDR | — |
| --token | CAKWE_TOKEN | — |
| --verbose | — | — |

**Output:**

- Progress and app lines go to standard error. Guest output and result lines stay on standard output.
- The display strips ANSI escape sequences from guest output. The display drops control bytes other than line feeds. Captured guest bytes stay exact.
- --verbose shows cached layers and disk details.
- RUST_LOG filters diagnostics (client default: warn).

| Command | Purpose |
|---|---|
| run [-f FILE \| IMAGE [COMMAND...]] | Run a config file, a --run script, or one command in an image |
| pull [--platform OS/ARCH] IMAGE | Pull an OCI image into the store |
| image ls\|inspect\|rm | List, inspect (by manifest-digest ID), or remove images. rm --all removes every image |
| stats | Stream realtime stats from the active server jobs (needs a server) |
| volume create\|ls\|inspect\|rm\|export | Manage durable volumes. rm --all removes every volume that no session holds |
| cache ls\|rm | List prepared base disks, or remove disks. rm --all removes every unreferenced disk |
| config check FILE | Check a configuration file and run no job (- reads stdin) |
| config fmt [--check] FILE... | Format configuration files in place (- without --check writes formatted text to standard output; - with --check writes nothing) |
| serve [--listen ADDR] [--no-network] [--token TOKEN] [--max-vcpus N] [--max-memory-mib MIB] [--max-jobs N] [--max-queued-jobs N] [--admission-mode MODE] | Start the job server (default 127.0.0.1:50051) |
| version | Print this binary's source-aware version, host platform, and bundled payload versions (libkrunfw, guest kernel, qemu-user, gvproxy) with licenses and provenance. An absent libkrunfw, qemu-user, or gvproxy payload prints as not embedded. The kernel line appears only when a kernel payload is bundled. The guest agent is not listed. With `--server`, also print the server block, the server storage free-space line when reported, and server platform. The `-V` and `--version` flags print only the plain clap version (`cakwe <version>`). The `version` command and the server block print the source-aware version. See **Version suffix** below. |
| completions SHELL | Print a shell completion script for SHELL to standard output |

**Options for run:**

In file mode, the env and resource options below override the matching file values. The other options apply to ad-hoc run only.

- --run SCRIPT — run a shell script (via /bin/sh -c).
- -e / --env NAME=value — set an environment variable (repeatable).
- --env-file FILE — load environment variables from a file (repeatable).
- --env-unset NAME — remove an environment variable.
- -w / --workdir PATH — set the working directory.
- --timeout DURATION — bound the run time.
- -v / --volume NAME:/path — mount a volume for one step.
- --data-dir HOSTDIR:/path — mount a snapshot for the whole job (repeatable).
- --platform OS/ARCH — select the workload platform.
- --vcpus N — set the VM vCPU count (default: 2, from 1 to 255).
- --memory-mib MIB — set the VM memory in MiB (default: 2048).
- --disk-mib MIB — set the minimum upper disk size in MiB (default: 0, the rootfs base size).
- --network — enable guest networking. Guest networking is disabled by default in ad-hoc run; pass --network to enable it.

## Rust SDK

The workspace crates are libraries too. `cakwe-agent` builds both the guest agent binary and a library helper that returns its package source directory, package version, and package license. The root `cakwe` CLI bundles the static guest agent with the `bundle-agent` feature and resolves an external agent file without it. The `cakwe-vm` and `cakwe-core` libraries do not bundle the agent. The application supplies the agent file through `CakweBuilder::agent_bin` or `VmBuilder::agent_bin`. cakwe-core runs a job against one store and one cache:

```rust
use cakwe_core::{CakweBuilder, Job, RunOptions, Step, StoreSource};

async fn example() -> Result<(), Box<dyn std::error::Error>> {
    let manager = CakweBuilder::new()
        .agent_bin("/path/to/cakwe-agent")
        .build(StoreSource::Directory("./store".into()), "./cache")?;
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

- RunOptions methods: image_id (run an indexed image), on_step_start, on_step, on_sample, on_output, on_queued, progress, cancel_token. A new option is one method.
- The standalone builders are consuming: setters take ownership and return it, and build, start, and pull take ownership too — so a builder cannot build or pull twice; construct a new builder to retry. Chain the calls, or reassign a named binding. The resulting manager is reusable: its pull and run methods take &self.
- Errors are split per module under composing root errors per crate (VmError in cakwe-vm, DiskError in cakwe-disk, Error in cakwe-config; cakwe-image has ResolveError and PullError, and cakwe-store has DigestError and StoreError). Each type's rustdoc lists its stable code strings.
- `CakweBuilder::agent_bin` and `VmBuilder::agent_bin` take the static guest agent file. The manager reads the file to build the agent layer at `/.cakwe/agent`, and the VM worker reads the same file at VM start for `/init.krun`. Without a path, the builder fails with an error that names `agent_bin`. A missing, unreadable, or empty agent file fails with an error that names the path. The `cakwe` CLI extracts a bundled agent payload when `bundle-agent` is enabled, or uses `CAKWE_AGENT_BIN` or an executable-adjacent `cakwe-agent` file otherwise, and passes the path to `CakweBuilder::agent_bin`; the manager forwards the same path to `VmBuilder::agent_bin` for each VM.
- Debug output shows environment keys only, never values.
- For a custom progress sink, implement the report method. Progress::noop() drops every event; Progress::from_closure wraps a function.
- with_progress returns a manager with another progress sink.
- Outcome.steps holds one FinishedStep per step, with its result and optional measured report.
- boot is async and returns a VmSession for manual control whose methods block — run them on a blocking thread. into_async wraps it in an AsyncVmSession whose exec, stop, and delete methods each run on a blocking thread; call runs any other session method.

Run cargo doc --open for the full API.

## Contributing

Contributions are welcome as issues and pull requests on GitHub.

Before you open a pull request:

- Run the checks listed under [Checks](#checks), and make sure they pass.
- For a configuration change, check the examples with cakwe config check and format them with cakwe config fmt.
- If your change touches a build or runtime target, say which target you tested on, and update [Supported platforms](#supported-platforms) if its status changes.

To build cakwe from source, follow [Development](#development) below.

## Development

Everything below is only for building cakwe from source or building with bundled payloads. For the Rust libraries, see [Rust SDK](#rust-sdk) above.

### Reference system

We use `debian:13-slim` on x86_64, also named `debian:trixie-slim`. That is the reference system for the instructions below. Do not use `debian:stable-slim`: it is a rolling alias, not Debian 13.

The apt package names below are Debian 13 names.

**Clang in the build:**

- Plain cargo builds every compiling command (build, test, clippy, doc, and so on).
- The checked-in wrappers in `tools/clang-linkers/` link the cross targets.
- `.cargo/config.toml` selects the wrappers for `aarch64-unknown-linux-gnu` and `x86_64-pc-windows-gnu`.
- The native target needs no wrapper.
- Clang and LLD also build the guest kernel, the guest agent, and the libkrunfw wrapper in the driver.
- A `bundle-agent` build uses the guest agent source build on a Linux host. The guest agent is built by a nested static GNU build from the root `cakwe` build script with generated clang wrappers on a Linux host.
- The root `cakwe` crate has a `cakwe-agent` build dependency with a version and a path. A packaged `cakwe` crate gets the `cakwe-agent` source from crates.io and builds the agent from that source when `bundle-agent` is enabled.
- The `cakwe-vm` and `cakwe-core` libraries do not build or bundle the guest agent. The application passes the agent file through `agent_bin`.
- You normally do not run the agent build yourself.
- cargo fmt and cargo deny stay plain cargo: they do not compile or link.

### Prerequisites: mise first

- A default build bundles no payloads. It needs no payload toolchain and no network access.
- A build with `bundle-libkrunfw` and no `CAKWE_LIBKRUNFW_BIN` compiles libkrunfw and the guest kernel from source. A build with `bundle-kernel` compiles the guest kernel from source. A `bundle-agent` build without `CAKWE_AGENT_BIN` compiles the guest agent from source and needs clang, `ld.lld`, `llvm-ar`, and the guest target's Rust stdlib. Install the toolchain below before such a build, or the build stops because a required tool is missing.
- Install the bootstrap items first: `curl`, `git`, `ca-certificates`, and `mise`. Inside debian:13-slim (running as root), the bootstrap install is:

```sh
apt-get update
apt-get install -y --no-install-recommends curl git ca-certificates
curl -fsSL https://mise.run | sh
```

- On a Debian 13 host, run the same apt-get command with sudo. Then run the same curl command.
- Then install every other tool from `mise.toml`:

```sh
mise install
rustup target add aarch64-unknown-linux-gnu x86_64-pc-windows-gnu
```

- `mise.toml` pins Rust 1.100 and cargo-deny. It also pins the full kernel and build toolchain from the conda backends: clang, LLD, and LLVM tools at 19.1.7, plus binutils, make, bc, bison, flex, perl, pkg-config, tar, xz, zstd, git, elfutils, openssl, ca-certificates, zlib, and the aarch64 cross gcc package (`conda:gcc_linux-aarch64`).
- `conda:llvm-tools` puts `llvm-ar` and the other `llvm-*` tools on PATH. `conda:llvmdev` does not.
- The 19.1.7 pin matches the clang version that built the guest kernel by hand.
- Newer majors are not tested with kernel 7.3.8 yet.
- Clang and LLD drive the kernel build, the guest agent build, and both cross links. The `[env]` section in `mise.toml` sets `CC` to clang and `CXX` to `clang++-19`. It also sets the x86_64 native linker to clang. Shell activation or `mise exec` applies those values. Plain cargo sets no native linker in `.cargo/config.toml`.
- The aarch64 library link needs no gcc driver invocation. The build locates `crtbeginS.o` and the libgcc archives from the conda cross gcc package in `mise.toml`. A clang query runs first. The known install locations give the directory when the query names no path.
- The Windows x86_64 library link also keeps three apt packages. `mingw-w64-x86-64-dev` provides the MinGW sysroot headers and libraries. `binutils-mingw-w64-x86-64` provides `dlltool`. `gcc-mingw-w64-x86-64` provides the libgcc archives. No conda package provides that sysroot today.

- The root `cakwe` build script builds the guest agent for the GNU target of the target arch as a static binary on a Linux host when `bundle-agent` is enabled.
- The build script generates its clang wrappers in the output directory and keeps the nested build artifacts under `OUT_DIR`.
- You do not install a musl target for the agent any more.
- Or set `CAKWE_AGENT_BIN` to a static agent binary to skip the nested agent build.
- A non-Linux `bundle-agent` build without `CAKWE_AGENT_BIN` stops with an error that names `CAKWE_AGENT_BIN` and a Linux build host.
- A `DOCS_RS` build with no `CAKWE_LIBKRUNFW_BIN` bundles no payloads, including no agent payload.
- `.cakwe/agent.yaml` builds one uncompressed static agent binary for one accepted target, `x86_64-unknown-linux-gnu` or `aarch64-unknown-linux-gnu`, into a fresh `cakwe-out-agent` volume. Export the binary and pass it through `CAKWE_AGENT_BIN` when a build must skip the source build. Do not commit the output.
- You need Rust 1.89 or newer. No system protoc, qemu-img, or mke2fs is needed.

### Build the CLI with bundled payloads

```sh
# On the x86_64 Linux reference host: plain cargo, native target
cargo build --release --target x86_64-unknown-linux-gnu

# Bundle all four runtime payloads, plus the optional kernel payload.
cargo build --release --features bundle-libkrunfw,bundle-qemu,bundle-gvproxy,bundle-agent,bundle-kernel
```

**Version suffix:**

- A normal build adds a source suffix to the version in `cakwe version` and in the server block.
- A clean git build adds `+git.<short commit>`.
- A dirty git build adds `.dirty` after the commit.
- A build with no git source adds `+nogit`.
- Set `CAKWE_PUBLISH=1` for a publish build.
- A publish build prints the plain version in the `version` command and in the server block.
- The `-V` and `--version` flags print the plain version always.
- An edit with no git command can leave a stale suffix.
- Commit the tree to refresh the suffix.
- Stage the tree with `git add` to refresh the suffix.
- Run `touch build.rs` to refresh the suffix.

#### Bundled payload features

- The root `cakwe` crate has `default = []`, so a default build bundles no payloads. Each payload has its own additive feature. There is no `bundle-all` feature.
- The build compresses each bundled payload with zstd level 19. Every bundled CLI payload uses the `cakwe-versions` `BundledPayload` container from the `bundle-prebuild` dependency feature, with paired version, SHA-256, and license metadata and zstd compression. The CLI keeps its versioned cache layout, owner-only directories, and quarantine behavior. It checks each extracted file against the bundled SHA-256, moves a mismatched file to `.bk`, extracts again, and prunes stale version directories.
- `bundle-libkrunfw` bundles libkrunfw as `cakwe-libkrunfw`. The build uses `CAKWE_LIBKRUNFW_BIN` when set. Otherwise it builds libkrunfw from source through the `cakwe-libkrunfw` build dependency and caches the build; set `FORCE=1` to rebuild. The build requires the `[libkrunfw]` ref, commit, and license pins and the `[kernel]` commit, sha256, and license pins in `versions.toml`. At runtime, a bundled record wins. Without one, runtime uses `CAKWE_LIBKRUNFW_BIN` when set (it must be a non-empty file, or the command fails; its basename must be the host library name, and its parent directory goes on the loader search path), else an executable-adjacent `libkrunfw.so.6` on Linux, `libkrunfw.6.dylib` on macOS, or `libkrunfw.dll` on Windows, else the system loader search path.
- `bundle-qemu` bundles the opposite-architecture qemu-user binary as `cakwe-qemu` with file name `qemu-<target>-static` for x86_64 and aarch64 targets. The build uses `CAKWE_QEMU_<TARGET>_BIN`, then `CAKWE_QEMU_DIR`, then a cached copy under `CAKWE_QEMU_CACHE_DIR` or the build cache (`target/qemu/<build target triple>/release`; `CARGO_TARGET_DIR` replaces `target`), else downloads the pinned package. The build requires the `[qemu]` version, amd64_sha256, arm64_sha256, and license pins in `versions.toml`. At runtime, `--qemu-dir` or `CAKWE_QEMU_DIR` wins over the bundled record; without either, a bundled record supplies the directory, else the executable-adjacent `qemu/` directory or executable directory. `cakwe-core` then checks `CAKWE_QEMU_<TARGET>_BIN`, `CAKWE_QEMU_BIN`, the standard directories, `PATH`, and the object store.
- `bundle-gvproxy` bundles gvproxy as `cakwe-gvproxy` with file name `gvproxy` or `gvproxy.exe`. The build uses `CAKWE_GVPROXY_BIN`, else a cached copy under `CAKWE_GVPROXY_CACHE_DIR` or the build cache (`target/gvproxy/<build target triple>/release`; `CARGO_TARGET_DIR` replaces `target`), else downloads the pinned release. The build requires the `[gvproxy]` version, all five asset SHA-256 pins, and license pins in `versions.toml`. At runtime, `CAKWE_GVPROXY_BIN` wins; otherwise a bundled record supplies the extracted binary, else an executable-adjacent `gvproxy` or `gvproxy.exe` is used. The VM supervisor falls back to `CAKWE_GVPROXY_BIN` and `PATH` itself. A missing gvproxy stays optional for offline and no-network jobs.
- `bundle-agent` bundles the static guest agent as `cakwe-agent`. The build uses `CAKWE_AGENT_BIN`, else builds the agent from the `cakwe-agent` package source on a Linux host. The metadata comes from the `cakwe-agent` package version and license, so this feature reads no root `versions.toml` pins. At runtime, a bundled record wins. Without one, runtime uses `CAKWE_AGENT_BIN` when set (it must be a non-empty file, or the command fails), else an executable-adjacent non-empty `cakwe-agent` file. If neither exists, the root CLI returns a clear error that names `cakwe-agent`, `CAKWE_AGENT_BIN`, and `bundle-agent`. The CLI extracts the bundled agent when it builds a manager and passes the resolved agent path to `CakweBuilder::agent_bin`. Before each job starts, it ensures each bundled payload the job needs is extracted and matches its hash: libkrunfw, the guest kernel, and the agent; qemu for a foreign workload; and gvproxy for a network-enabled job.
- `bundle-kernel` enables `cakwe-libkrunfw/bundle-kernel`, which enables `cakwe-versions/bundle-prebuild`. The `cakwe-libkrunfw` build script builds the pinned guest kernel and embeds it in its bundled kernel payload. The root build loads that payload with `cakwe_libkrunfw::BundledKernel` and bundles the kernel image as the `cakwe-kernel` CLI payload with the file name `kernel-image`. The payload carries the kernel commit version, the image SHA-256 value, and the kernel license from the bundled metadata. This feature reads no root `versions.toml` pins. It does not bundle libkrunfw unless `bundle-libkrunfw` is also enabled.
- The build reads `versions.toml` only when a pinned feature is enabled. `bundle-libkrunfw` requires `[libkrunfw]` and `[kernel]`, `bundle-qemu` requires `[qemu]`, and `bundle-gvproxy` requires `[gvproxy]`. `bundle-agent` and `bundle-kernel` read no root `versions.toml` pins. A default build needs no payload pins, payload toolchain, or network access. A `bundle-agent` build without `CAKWE_AGENT_BIN` needs clang, `ld.lld`, `llvm-ar`, and the guest target's Rust stdlib.
- The `bundle-kernel` build needs clang, LLD, the LLVM tools, `make`, `git`, `tar`, `bc`, `bison`, `flex`, `perl`, and network access. It downloads the pinned kernel tarball and checks out the pinned libkrunfw source.
- A `DOCS_RS` build with `CAKWE_LIBKRUNFW_BIN` unset skips every payload even when bundle features are enabled. `cakwe-libkrunfw` also skips its own `bundle-kernel` build on `DOCS_RS`. Setting `CAKWE_LIBKRUNFW_BIN` takes the normal build path for the other enabled payloads; with `bundle-kernel` also enabled on `DOCS_RS`, the root build fails because the driver has no kernel payload.
- Accepted source-build triples are the rows in [Supported platforms](#supported-platforms); other Rust targets are rejected unless `CAKWE_LIBKRUNFW_BIN` is set.
- Guest networking runs through gvproxy with DHCP in the guest. DNS is fixed public resolvers, isolated from your host resolver — host-only names will not resolve in the guest.

### Publishing to crates.io

Every workspace path dependency carries a version, so Cargo replaces
each path with the matching crates.io version. Publish in dependency order:

1. `cakwe-clang` and `cakwe-versions`: publish `cakwe-clang` with `cargo publish -p cakwe-clang` and `cakwe-versions` with `cargo publish -p cakwe-versions`.
2. `cakwe-libkrunfw` with `cargo publish -p cakwe-libkrunfw`.
3. The leaves: `cakwe-platform`, `cakwe-progress`, `cakwe-store`, `cakwe-ext4`, `cakwe-proto`, and `cakwe-protocol`.
4. `cakwe-config`, `cakwe-image`, and `cakwe-agent`.
5. `cakwe-disk` and `cakwe-vm`.
6. `cakwe-core`.
7. `cakwe`.

Use `cargo publish -p <name>` from the repository root for the workspace
crates. Each `cakwe-vm` package carries source only and has no prebuilt agent
files. The root `cakwe` package has all payload features off by default and
bundles no payloads. With `bundle-libkrunfw` enabled, it builds libkrunfw
through its `cakwe-libkrunfw` build dependency. With `bundle-agent` enabled,
it gets the `cakwe-agent` source through its versioned build dependency.
Publish `cakwe-agent` before the root `cakwe` crate.

### Checks

```sh
cargo fmt                          # no compile/link step: plain cargo
cargo clippy --workspace --all-targets -- -D warnings
DOCS_RS=1 cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace             # network and KVM boot tests are #[ignore]d; run them with --ignored (needs network/KVM)
cargo deny check                  # advisories, bans, licenses, and sources with all features
```

An all-features build includes `bundle-kernel`, so it needs the payload
toolchain and network access even when the other payloads come from cached
environment variables. Set `DOCS_RS=1` with no `CAKWE_LIBKRUNFW_BIN` to skip
the payload builds.

The remote checks run through `.cakwe/test.yaml`. `.cakwe/agent.yaml` builds one uncompressed static guest agent for `TARGET_PLATFORM` into the fresh `cakwe-out-agent` volume and reports its SHA-256. Export that binary and pass it through `CAKWE_AGENT_BIN` when a build must skip the agent source build. Do not commit the output.

### How it works (behind the curtain)

Cakwe pulls each image once and builds a reusable base disk from it. Every job then boots in a fresh microVM on a blank writable disk: the injected agent, running as the guest PID 1, merges the base disk underneath that writable layer, mounts the job's volumes and snapshots, and runs the steps. When the job ends, the manager discards the writable disk. Runs cannot pollute each other, the base disk, or your host. The job saves volume changes whatever the outcome. A foreign-architecture image runs in the same VM with its programs emulated.

That is the whole model; the rest is implementation. Disk layout, boot sequence, caching, and sizing rules live in the crate documentation and code — start there if you need them. You do not need any of it to use cakwe.

## Supported platforms

> **Tested today:** x86_64-unknown-linux-gnu and aarch64-unknown-linux-gnu with KVM. x86_64-pc-windows-gnu also boots under WHP and completes the examples/zig job. Everything else below is experimental, blocked, or unsupported — a successful build is not a tested runtime. **The guest is always Linux**, whichever host you run on: macOS, Windows, and Linux in the table below are host targets, never guests.

**Cross-builds:**

- Cross-build means the --target Rust triple differs from the build machine's HOST triple.
- The same command with --target equal to HOST is a native build.
- The exercised build host is the x86_64-unknown-linux-gnu reference host; the scripts impose no host gate for Linux and Windows targets.
- Cross-builds use plain cargo with an explicit --target (a Rust target triple).
- `.cargo/config.toml` selects the checked-in clang wrappers in `tools/clang-linkers/` as the linker for two cross targets: `aarch64-unknown-linux-gnu` and `x86_64-pc-windows-gnu`.
- Use target-specific flags such as `CARGO_TARGET_<TRIPLE>_RUSTFLAGS` or `[target.<triple>]` rustflags for cross builds. A global `RUSTFLAGS` also applies to host build dependencies, including `cakwe-libkrunfw`.
- Cargo resolves the relative wrapper paths against the workspace root that holds `.cargo`.
- The wrappers also serve as the C compiler for the target.
- Set `CC_<target>` and `AR_<target>` for C code in build scripts (for example ring).
- Add the target stdlib first, then build:

```sh
rustup target add aarch64-unknown-linux-gnu x86_64-pc-windows-gnu

CC_aarch64_unknown_linux_gnu=$PWD/tools/clang-linkers/aarch64-linux-gnu \
  AR_aarch64_unknown_linux_gnu=llvm-ar \
  cargo build --release --target aarch64-unknown-linux-gnu

CC_x86_64_pc_windows_gnu=$PWD/tools/clang-linkers/x86_64-w64-mingw32 \
  AR_x86_64_pc_windows_gnu=llvm-ar \
  cargo build --release --target x86_64-pc-windows-gnu
```

**glibc targets:**

- Clang links against the glibc in the sysroot on the build host.
- On Debian 13, that sysroot is the Debian 13 glibc.
- There is no target suffix for a minimum glibc version.
- A binary for an older glibc needs an older sysroot on the build host.

**How to read the table:**

- Statuses are tracked by Rust target triple.
- Build follows the cakwe-vm build script, which warns for every non-tested target; the warning does not stop that build.
- Runtime records exercised results.
- The libkrunfw driver keeps a separate per-variant tracker. Its Windows ARM variant is the “blocked” one there.
- The CLI libkrunfw source build accepts the triples in the rows below, and rejects any other Rust target unless CAKWE_LIBKRUNFW_BIN is set.

| Rust target | Build | Runtime |
|---|---|---|
| x86_64-unknown-linux-gnu | Tested | Tested, working (VM boot) |
| x86_64-unknown-linux-musl | Blocked warning; build proceeds | Cannot start with the default static musl build: libkrun loads libkrunfw dynamically, which static musl cannot dlopen |
| aarch64-unknown-linux-gnu | Tested | Tested, working (VM boot) |
| aarch64-unknown-linux-musl | Blocked warning; build proceeds | Cannot start with the default static musl build: libkrun loads libkrunfw dynamically, which static musl cannot dlopen |
| aarch64-apple-darwin | Experimental warning; build on a macOS host only (the driver fails on Linux before any fetch); no full macOS-host build has run on a Mac yet | Not tested; no successful macOS-host runtime test yet — the guest would still be Linux |
| x86_64-pc-windows-gnu | Tested | Tested, working (VM boot under WHP) |
| x86_64-pc-windows-msvc | Unsupported warning (cakwe-vm); on the CLI source-build acceptance list, but never built | Unknown; never tested. The driver builds an x86_64-windows-gnu DLL — whether libkrunfw can be used from an MSVC target (different C runtime and ABI) is unproven |
| aarch64-pc-windows-gnu | Experimental warning; compiles from a cross-build | Not tested |
| aarch64-pc-windows-msvc | Unsupported warning (cakwe-vm); on the CLI source-build acceptance list, but never built | Unknown; never tested — same MSVC/libkrunfw question as x86_64 above |
| Any other Rust target | Unsupported warning; no libkrunfw source build | No source build or runtime support |

**macOS host:**

- A successful build is not runtime validation (see the table above).
- A macOS library build needs a macOS host and its SDK.
- The driver fails on a Linux host before any fetch with `MacosBuildNeedsMacosHost`.
- Cross-building the root CLI or the dylib to macOS from Linux is not supported.
- Build it on an aarch64-apple-darwin Mac instead:

```sh
cargo build --release --target aarch64-apple-darwin
```

- On the Mac, the driver links the dylib with `clang -O2 -fvisibility=hidden -dynamiclib`. The native target takes no `--target` argument.
- A prebuilt dylib still works through `CAKWE_LIBKRUNFW_BIN` on the Mac.

**Musl host targets:**

- x86_64-unknown-linux-musl and aarch64-unknown-linux-musl are in the libkrunfw source-build list and marked blocked by the cakwe-vm build script — the build warns and proceeds.
- They cannot run as the default static musl build:
  - libkrun loads libkrunfw dynamically with dlopen.
  - A fully static musl binary cannot load a shared library that way, so the VM cannot start.
- That block is about musl for the host binary only.
- The guest agent no longer uses musl:
  - On a Linux host, the root `cakwe` build script builds the guest agent for the target-arch GNU target as a static binary from the `cakwe-agent` dependency source.
  - The nested build uses clang wrappers that the build script generates in its output directory and keeps its artifacts under `OUT_DIR`.
  - A non-Linux `bundle-agent` build needs `CAKWE_AGENT_BIN` with a static agent binary.
  - `.cakwe/agent.yaml` builds one uncompressed static agent binary for one accepted target. Do not commit the output.
  - The agent never loads libkrunfw, so a static glibc binary runs in any guest image.
- Alpine OCI images are unaffected.
- A dynamic musl host build was verified experimentally, but it is not a supported runtime target in the table above.

The Windows libkrunfw artifacts are not published.

**aarch64 Linux cross-build:**

- Exercised from the x86_64-unknown-linux-gnu reference host.
- A `bundle-agent` build also triggers a nested build of the static aarch64-unknown-linux-gnu guest agent, spawned by the root `cakwe` build script.
- The build script generates the clang wrappers for that nested build itself.
- No manual wrapper step is needed.
- The outer build uses the checked-in wrapper through `.cargo/config.toml`:

```sh
CC_aarch64_unknown_linux_gnu=$PWD/tools/clang-linkers/aarch64-linux-gnu \
  AR_aarch64_unknown_linux_gnu=llvm-ar \
  cargo build --release --target aarch64-unknown-linux-gnu
```

## License

- This project is dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option. See [LICENSE](LICENSE) for details.
- The libkrunfw library, the `cakwe-libkrunfw` Rust build driver, and the `cakwe-clang` toolchain helper are LGPL-2.1-only.
- The guest kernel inside the CLI's bundled libkrunfw, and the separate `cakwe-kernel` payload bundled with `bundle-kernel`, are GPL-2.0-only.
- qemu-user is in the GPL-2.0 family:
  - The CLI bundles one qemu-user binary for the opposite architecture when `bundle-qemu` is enabled.
  - A release that ships it must include the qemu source and license for the exact version.
- gvproxy is Apache-2.0:
  - The CLI bundles one pinned gvproxy binary for the build target when `bundle-gvproxy` is enabled.
- The CLI bundles the guest agent built from the `cakwe-agent` source when `bundle-agent` is enabled. `cakwe-agent` is MIT OR Apache-2.0.
- `cakwe-protocol`, including the guest control protocol, the host client, and the guest server file, is Apache-2.0 only. The guest server file is an adaptation of the libkrun init server.
- The cakwe-vm and cakwe-core libraries do not bundle libkrunfw, the guest kernel, qemu, gvproxy, or the guest agent.
- See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
