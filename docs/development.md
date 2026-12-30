# Developer guide

This document covers contributing, prerequisites, builds, publishing, checks, internals, and supported platforms.

## Contributing

Contributions are welcome as issues and pull requests on GitHub.

Before you open a pull request:

- Run the checks listed under [Checks](#checks), and make sure they pass.
- For a configuration change, check the examples with cakwe config check and format them with cakwe config fmt.
- If your change touches a build or runtime target, say which target you tested on, and update [Supported platforms](#supported-platforms) if its status changes.

To build cakwe from source, follow [Development](#development) below.

## Development

Everything below is only for building cakwe from source or building with bundled payloads. For the Rust libraries, see [Rust SDK](sdk.md).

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
- The `cakwe-vm` and `cakwe-core` libraries do not build or bundle the guest agent. The application passes the agent file as a required parameter to the terminal builder method.
- You normally do not run the agent build yourself.
- cargo fmt and cargo deny stay plain cargo: they do not compile or link.

### Prerequisites: mise first

- On x86_64 Linux, a default build for the host target bundles no payloads. It needs no payload toolchain and no network access.
- An aarch64 GNU target build always prepares a static libunwind compatibility directory. The first build downloads the pinned libunwind source tarball and caches it under the Cargo target directory. That build needs network access when the cache is empty.
- A build with `bundle-libkrunfw` and no `CAKWE_LIBKRUNFW_BIN` compiles libkrunfw and the guest kernel from source. A build with `bundle-kernel` compiles the guest kernel from source. Both paths reuse a valid kernel cache under `CAKWE_LIBKRUNFW_CACHE` when present. A `bundle-agent` build without `CAKWE_AGENT_BIN` compiles the guest agent from source and needs clang, `ld.lld`, `llvm-ar`, `llvm-ranlib`, and the guest target's Rust stdlib. An aarch64 GNU build also needs the aarch64 compiler-rt resource directory and a glibc sysroot. Install the toolchain below before such a build, or the build stops because a required tool is missing.
- Install the bootstrap items first: `curl`, `git`, `ca-certificates`, `e2fsprogs`, and `mise`. Inside debian:13-slim (running as root), the bootstrap install is:

```sh
apt-get update
apt-get install -y --no-install-recommends curl git ca-certificates e2fsprogs
curl -fsSL https://mise.run | sh
```

- On a Debian 13 host, run the same apt-get command with sudo. Then run the same curl command.
- Then install every other tool from `mise.toml`:

```sh
mise install
rustup target add aarch64-unknown-linux-gnu x86_64-pc-windows-gnu
```

- `mise.toml` pins Rust 1.100 and cargo-deny. It also pins the full kernel and build toolchain from the conda backends: clang, LLD, and LLVM tools at 19.1.7, plus binutils, make, bc, bison, flex, perl, pkg-config, tar, xz, zstd, git, elfutils, openssl, ca-certificates, zlib, the aarch64 compiler-rt runtime (`conda:compiler-rt_linux-aarch64`), and the aarch64 sysroot (`conda:sysroot_linux-aarch64`).
- `conda:llvm-tools` puts `llvm-ar` and the other `llvm-*` tools on PATH. `conda:llvmdev` does not.
- The 19.1.7 pin matches the clang version that builds the guest kernel.
- Newer majors are not tested with kernel 7.3.8 yet.
- Clang and LLD drive the kernel build, the guest agent build, and both cross links. The `[env]` section in `mise.toml` sets `CC` to clang and `CXX` to `clang++-19`. It also sets the x86_64 native linker to clang. Shell activation or `mise exec` applies those values. Plain cargo sets no native linker in `.cargo/config.toml`.
- The aarch64 library link uses clang with compiler-rt and the aarch64 sysroot. The build locates `libclang_rt.builtins-aarch64.a` and the `clang_rt.crt*` startup objects from the clang resource directory or the conda compiler-rt package in `mise.toml`. A conda sysroot package supplies `--sysroot`; on Debian the cross libc package lets clang find the target headers and libraries without it.
- An aarch64 guest agent build also builds a static MIT-licensed libunwind from a pinned source tarball. Static glibc and Rust `std` link against the `_Unwind_*` entry points, and compiler-rt provides the builtins but no unwinder. The build caches the compatibility directory and passes it to the link through a native link search path.
- The Windows x86_64 library link also keeps three apt packages. `mingw-w64-x86-64-dev` provides the MinGW sysroot headers and libraries. `binutils-mingw-w64-x86-64` provides `dlltool`. `gcc-mingw-w64-x86-64` provides the libgcc archives. No conda package provides that sysroot.

- The root `cakwe` build script builds the guest agent for the GNU target of the target arch as a static binary on a Linux host when `bundle-agent` is enabled.
- The build script generates its clang wrappers in the output directory and keeps the nested build artifacts under `OUT_DIR`.
- The build needs no musl target for the agent.
- Or set `CAKWE_AGENT_BIN` to a static agent binary to skip the nested agent build.
- A non-Linux `bundle-agent` build without `CAKWE_AGENT_BIN` stops with an error that names `CAKWE_AGENT_BIN` and a Linux build host.
- A `DOCS_RS` build with no `CAKWE_LIBKRUNFW_BIN` bundles no payloads, including no agent payload.
- `.cakwe/agent.yaml` builds one uncompressed static agent binary for one accepted target, `x86_64-unknown-linux-gnu` or `aarch64-unknown-linux-gnu`, into a fresh `cakwe-out-agent` volume. Export the binary and pass it through `CAKWE_AGENT_BIN` when a build must skip the source build. Do not commit the output.
- You need Rust 1.89 or newer. No system protoc, qemu-img, or mke2fs is needed.
- The ext4 `e2fsck` oracle tests need `e2fsprogs`. The oracle tests fail when `e2fsck` is absent. Set `CAKWE_EXT4_SKIP_E2FSCK_ORACLE=1` to skip the oracle tests on a host without `e2fsck`.

### Build the CLI with bundled payloads

```sh
# On the x86_64 Linux reference host: plain cargo, native target
cargo build --release --target x86_64-unknown-linux-gnu

# Bundle all four runtime payloads, plus the optional kernel payload.
cargo build --release --features bundle-libkrunfw,bundle-qemu,bundle-gvproxy,bundle-agent,bundle-kernel
```

#### Version suffix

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

### Publishing to crates.io

Every workspace path dependency carries a version, so Cargo replaces
each path with the matching crates.io version. Publish in dependency order:

1. `cakwe-clang` and `cakwe-versions`: publish `cakwe-clang` with `cargo publish -p cakwe-clang` and `cakwe-versions` with `cargo publish -p cakwe-versions`.
2. `cakwe-libkrunfw` with `cargo publish -p cakwe-libkrunfw`.
3. The leaves: `cakwe-platform`, `cakwe-progress`, `cakwe-ext4`, and `cakwe-protocol`.
4. `cakwe-agent`.
5. `cakwe-vm`.
6. `cakwe-core`.
7. `cakwe`.

Use `cargo publish -p <name>` from the repository root for the workspace
crates. Each `cakwe-vm` package carries source only and has no prebuilt agent
files. The root `cakwe` package has all payload features off by default and
bundles no payloads. With `bundle-libkrunfw` enabled, it builds libkrunfw
through its `cakwe-libkrunfw` build dependency. With `bundle-agent` enabled,
it gets the `cakwe-agent` source through its versioned build dependency.
Publish `cakwe-agent` before the root `cakwe` crate.

### Publishing GitHub releases

- The root `cakwe` package has the cargo-dist configuration in `dist-workspace.toml`.
- Push a tag named `v<version>` that matches the root `Cargo.toml` version to trigger `.github/workflows/release.yml`.
- The workflow builds `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, and `x86_64-pc-windows-gnu`.
- Each build uses the four bundle features `bundle-libkrunfw`, `bundle-qemu`, `bundle-gvproxy`, and `bundle-agent`.
- The build leaves `bundle-kernel` disabled.
- The workflow installs the pinned toolchain from `mise.toml` with the official mise GitHub Action and installs the MinGW packages for the Windows target.
- The workflow installs cargo-dist 0.34.0 with mise.
- The workflow uses the checked-in clang wrappers for cross builds.
- The workflow build uses `--locked` and the release profile.
- The workflow sets the payload cache environment variables and sets `CAKWE_PUBLISH=1` for a published release.
- Each release archive includes `LICENSE`, `LICENSE-APACHE`, `LICENSE-MIT`, `README.md`, and `THIRD_PARTY_LICENSES.md`.
- `.cakwe/release.yaml` remains the canonical cakwe build job. Keep its targets, features, toolchain, and environment in sync with the workflow and `dist-workspace.toml`.

### Checks

```sh
cargo fmt                          # no compile/link step: plain cargo
cargo clippy --workspace --all-targets -- -D warnings
DOCS_RS=1 cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace             # network and KVM boot tests are #[ignore]d; run them with --ignored (needs network/KVM)
cargo deny check                  # advisories, bans, licenses, and sources with all features
```

`cargo test --workspace` runs the ext4 `e2fsck` oracle tests. Install
`e2fsprogs` or set `CAKWE_EXT4_SKIP_E2FSCK_ORACLE=1` when the host has no
`e2fsck`. The oracle tests fail on a host without `e2fsck` when the variable
is unset.

An all-features build includes `bundle-kernel`, so it needs the payload
toolchain and network access even when the other payloads come from cached
environment variables. Set `DOCS_RS=1` with no `CAKWE_LIBKRUNFW_BIN` to skip
the payload builds.

The remote checks run through `.cakwe/test.yaml`. `.cakwe/agent.yaml` builds one uncompressed static guest agent for `TARGET_PLATFORM` into the fresh `cakwe-out-agent` volume and reports its SHA-256. Export that binary and pass it through `CAKWE_AGENT_BIN` when a build must skip the agent source build. Do not commit the output.

### How it works (behind the curtain)

Cakwe pulls each image once and builds a reusable base disk from it. Every job then boots in a fresh microVM on a blank writable disk: the injected agent, running as the guest PID 1, merges the base disk underneath that writable layer, mounts the job's volumes and snapshots, and runs the steps. When the job ends, the manager discards the writable disk. Runs cannot pollute each other, the base disk, or your host. The job saves volume changes whatever the outcome. A foreign-architecture image runs in the same VM with its programs emulated.

That is the whole model; the rest is implementation. Disk layout, boot sequence, caching, and sizing rules live in the crate documentation and code — start there if you need them. You do not need any of it to use cakwe.

## Supported platforms

> **Tested:** x86_64-unknown-linux-gnu and aarch64-unknown-linux-gnu with KVM. x86_64-pc-windows-gnu also boots under WHP and completes the examples/zig job. Everything else below is experimental, blocked, or unsupported — a successful build is not a tested runtime. **The guest is always Linux**, whichever host you run on: macOS, Windows, and Linux in the table below are host targets, never guests.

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
| aarch64-apple-darwin | Experimental warning; build on a macOS host only (the driver fails on Linux before any fetch); no full macOS-host build has run on a Mac yet | Not tested; no successful macOS-host runtime test yet — the guest is Linux |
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
- A prebuilt dylib works through `CAKWE_LIBKRUNFW_BIN` on the Mac.

**Musl host targets:**

- x86_64-unknown-linux-musl and aarch64-unknown-linux-musl are in the libkrunfw source-build list and marked blocked by the cakwe-vm build script — the build warns and proceeds.
- They cannot run as the default static musl build:
  - libkrun loads libkrunfw dynamically with dlopen.
  - A fully static musl binary cannot load a shared library that way, so the VM cannot start.
- That block is about musl for the host binary only.
- The guest agent build targets GNU:
  - On a Linux host, the root `cakwe` build script builds the guest agent for the target-arch GNU target as a static binary from the `cakwe-agent` dependency source.
  - The nested build uses clang wrappers that the build script generates in its output directory and keeps its artifacts under `OUT_DIR`.
  - A non-Linux `bundle-agent` build needs `CAKWE_AGENT_BIN` with a static agent binary.
  - `.cakwe/agent.yaml` builds one uncompressed static agent binary for one accepted target. Do not commit the output.
  - The agent never loads libkrunfw, so a static glibc binary runs in any guest image.
- Alpine OCI images are unaffected.
- A dynamic musl host build is experimental and is not a supported runtime target in the table above.

The Windows libkrunfw artifacts are not published.

**aarch64 Linux cross-build:**

- Exercised from the x86_64-unknown-linux-gnu reference host.
- A `bundle-agent` build also triggers a nested build of the static aarch64-unknown-linux-gnu guest agent, spawned by the root `cakwe` build script.
- The build script generates the clang wrappers for that nested build itself.
- The aarch64 GNU link uses clang compiler-rt and the aarch64 sysroot. It also builds a static libunwind compatibility directory from the pinned MIT source tarball, cached under the Cargo target directory.
- No manual wrapper step is needed.
- The outer build uses the checked-in wrapper through `.cargo/config.toml`:

```sh
CC_aarch64_unknown_linux_gnu=$PWD/tools/clang-linkers/aarch64-linux-gnu \
  AR_aarch64_unknown_linux_gnu=llvm-ar \
  cargo build --release --target aarch64-unknown-linux-gnu
```
