# libkrunfw Rust driver

The Rust driver for the libkrunfw source build.
The build flow has no bash scripts.
Kbuild runs through `make`.
Its recipes use `/bin/sh`, which is the only shell the build flow uses.

The root `build.rs` depends on this driver crate and calls its library.
The build passes the target, the pin file, the cache, and the output directory.
Run the driver manually from the workspace root:

```sh
cargo run --release --manifest-path crates/cakwe-libkrunfw/Cargo.toml -- --target linux-aarch64
```

The driver uses the sibling `cakwe-clang` crate as its toolchain helper.
The helper resolves clang, LLD, and LLVM tools.
It also runs commands, fetches verified downloads, hashes files, and links
the ABI wrapper.
The driver crate owns the libkrunfw build policy: the vanilla Linux
pin, the crate-owned kernel configs, Kbuild invocation, config
verification, the kernel bundle, and the ABI link wrapper.
Only Kbuild (`make`, `/bin/sh`, `bc`, `bison`, `flex`, `perl`),
`tar`, and `xz` remain external beside the LLVM tools.
Source downloads run in process through `ureq`.
The kernel stage needs eight LLVM tools: `clang`, `ld.lld`,
`llvm-ar`, `llvm-nm`, `llvm-objcopy`, `llvm-objdump`,
`llvm-readelf`, and `llvm-strip`.
Clang links the ABI wrapper.
A versioned name such as `clang-19` or `ld.lld-19` works when the
unprefixed name is absent.
On Debian, the apt packages `clang`, `lld`, and `llvm` provide the tools.
The aarch64 library link uses clang compiler-rt and a glibc sysroot.
On Debian, `clang`, `lld`, `llvm`, `libclang-rt-dev`, and
`libc6-dev-arm64-cross` provide the toolchain.
In `mise.toml`, `conda:compiler-rt_linux-aarch64` provides the aarch64
builtins and startup objects, and `conda:sysroot_linux-aarch64` provides
the glibc headers and libraries.

## Files

| File | Purpose |
|---|---|
| `src/main.rs` | Binary entry point. Prints one diagnostic line per known error. |
| `src/lib.rs` | Orchestration. Parses options and calls the builder. |
| `src/target.rs` | Target tags and config file stems. |
| `src/config.rs` | Merged config. One `Config` value holds the per-target sections and the typed pins from `versions.toml`. |
| `versions.toml` | Packaged pins for the bundled kernel build when `CAKWE_LIBKRUNFW_VERSIONS` is unset. It holds only the `[kernel]` section this crate uses. |
| `build.rs` | Optional bundled kernel build when the `bundle-kernel` feature is enabled. |
| `src/bundle.rs` | Bundled kernel payload wrapper over the zstd-compressed `cakwe-versions` bundled prebuild container behind the `bundle-kernel` feature. |
| `src/kernel_build.rs` | Shared explicit Kbuild arguments and environment helpers. |
| `src/kernel_cache.rs` | Shared kernel image cache, stamp check, and cache lock. |
| `src/bundle_format.rs` | Shared bundle format type used by the config parser and build script. |
| `../cakwe-clang/src/clang.rs` | Helper clang builder and LLVM tool resolution. The target defaults to the host target. |
| `src/cli.rs` | Clap options, checks, and spec output. |
| `src/builder.rs` | Build orchestration. Holds the merged config. Runs the stages. |
| `src/kernel.rs` | Kernel stage. Prepares the tree. Runs Kbuild. |
| `src/abi_link.rs` | Link wrapper. Copies `abi.c`. Links the library through the helper linker. |
| `../cakwe-clang/src/linker.rs` | Helper linker builder. Computes the per-target link flags. |
| `config/*.toml` | One config file per target. See the config section below. |
| `config/kernel-*.config` | Normalized vanilla Linux 7.3.8 seed kernel configs for x86_64 and aarch64. |
| `../cakwe-clang/src/downloader.rs` | Helper downloader builder. Kernel tarball over `ureq`. |
| `src/kernel_config.rs` | Kernel `.config` editor. |
| `src/kernel_bundle.rs` | Bundler builder and bundle stage. Checks the stamp. Writes `blob.bin` and `meta.h`. |
| `abi.c` | libkrunfw ABI 6 wrapper. Linked with clang. |
| `../cakwe-clang/src/exec.rs` | Helper process and output helpers. |
| `src/fsutil.rs` | Stage stamp helpers. Shared file helpers live in `../cakwe-clang/src/fsutil.rs`. |
| `../cakwe-clang/` | The clang, LLD, and LLVM toolchain helper crate. See [its README](../cakwe-clang/README.md). |
| `src/error.rs` | Error types and messages. |
| `examples/bundle.rs` | Bundle one image from the command line. The example exists for golden byte checks. |

## Usage

From the workspace root:

```sh
# Show one target's spec (no build)
cargo run --release --manifest-path crates/cakwe-libkrunfw/Cargo.toml -- --target linux-aarch64 --print-spec

# Build one target
cargo run --release --manifest-path crates/cakwe-libkrunfw/Cargo.toml -- --target linux-aarch64

# Use an already built library (no build)
cargo run --release --manifest-path crates/cakwe-libkrunfw/Cargo.toml -- --target linux-aarch64 --libkrunfw-bin target/libkrunfw/aarch64-unknown-linux-gnu/release/libkrunfw.so.6

# Rebuild one target from source
cargo run --release --manifest-path crates/cakwe-libkrunfw/Cargo.toml -- --target linux-aarch64 --force
```

`--target` accepts a target name or a Rust target triple.
The root build script passes the same triple it already uses.
`--libkrunfw-bin` installs a prebuilt library in the output directory.
The driver does not build from source for it.
`CAKWE_LIBKRUNFW_BIN` gives the same file.
Without the flag, the driver reuses the built library in the output
directory.
The driver builds from source only when no usable library exists.
Pass `--force` to rebuild from source.
The remaining inputs come from the environment: `JOBS`, `FORCE`,
`CAKWE_LIBKRUNFW_BIN`, and `CAKWE_LIBKRUNFW_CACHE`.
The optional bundled kernel build script also reads
`CAKWE_LIBKRUNFW_VERSIONS`.

## Optional bundled kernel feature

Enable the `bundle-kernel` feature to build the pinned guest kernel in
`build.rs` and bundle its bytes in this library:

```sh
cargo build -p cakwe-libkrunfw --features bundle-kernel
```

The feature enables the single `cakwe-versions` `bundle-prebuild` feature.
The build stores the zstd-compressed kernel image in a `BundledPayload`
container from `cakwe-versions`.
The container keeps metadata with the compressed image bytes: the pinned
kernel version, the logical image SHA-256 value, and the parsed license
expression.
The manifest SHA-256 value and the container metadata SHA-256 value are the
hashes of the logical raw kernel image, not the compressed bytes.
The build compresses the raw kernel image with zstd level 19 and writes the
payload and its manifest under `OUT_DIR`.
The build script uses the shared kernel cache under
`CAKWE_LIBKRUNFW_CACHE` when the variable is set.
A warm build script run reuses the cached `kernel-image` and skips Kbuild.
The build script and the driver share the same kernel stamp and cache lock.

The feature needs clang, LLD, the LLVM tools, `make`, `tar`, `xz`, `bc`,
`bison`, `flex`, `perl`, and network access. The build script runs Kbuild
with explicit flags and clears host environment variables except `PATH`,
`PKG_CONFIG_PATH`, and `LD_LIBRARY_PATH`.

The build reads the pin file from `CAKWE_LIBKRUNFW_VERSIONS` when the
variable is set. A relative path resolves against the crate root.
Without the variable, the build reads the packaged `versions.toml` in this
crate. The build fails when neither file exists. The build never fetches
newer pins from the network.

`BundledKernel::try_new()` reads the generated manifest and creates the
payload handle. When the manifest marks the payload as unavailable, the
handle holds no payload. `metadata()` returns `Some` payload metadata when
available and `None` otherwise, and `version()` returns `Some` pinned kernel
version or `None`. The `sha256()` accessor returns the logical raw
kernel image SHA-256 value, or an empty string when unavailable. `bytes()`
returns the stored zstd-compressed bytes, or an empty slice when unavailable.
`verify()` checks the stored bytes against the metadata. The
`BundledKernel::extract_to(path)` method delegates verification and
extraction to `BundledPayload`. The container verifies the logical SHA-256
value with decompression and writes the raw kernel image through a temporary
file.

A `DOCS_RS` build skips Kbuild and bundles no bytes. `is_available()` returns
false in that build.

## Config

One TOML file per target lives in `config/`.
The files are `linux-x86_64.toml`, `linux-aarch64.toml`,
`windows-x86_64.toml`, `windows-aarch64.toml`, and `macos-aarch64.toml`.
The driver parses the file for the requested target at runtime.
The merged loader also reads the pins in the resolved pin file.
The `cakwe-versions` crate is a generic section and key pin parser.
It stores every section and every key and requires none of them.
`cakwe-libkrunfw` requires only its own `[kernel]` pins: `version`, `sha256`,
and `license`.
The license pins parse through `Licenses` in `cakwe-versions`.
The packaged `versions.toml` has only the `[kernel]` section.
The root `versions.toml` also keeps the `[libkrunfw]` ref, commit, and license
for CLI ABI provenance. The kernel build does not read them.
The crate is pre-1.0. The public `Pins` field set can change in a minor release.
`cakwe-libkrunfw` ignores each unrelated section and key in a pin file.
The driver reads `<workspace>/versions.toml` by default, or the path passed
by a library caller. The optional bundled kernel build script reads
`CAKWE_LIBKRUNFW_VERSIONS` or the packaged `versions.toml`. One `Config`
value holds both inputs.
A bad file fails with `InvalidConfig`.
Each file starts with `schema = 1`.
The driver supports schema 1 only.

```toml
schema = 1

[driver]
out = "aarch64-unknown-linux-gnu/release"
status = "tested"

[kernel]
seed_config = "kernel-aarch64.config"
arch = "arm64"
cross_compile = "aarch64-linux-gnu-"
enable = [
    "NET",
    "INET",
    "UNIX",
    "BLK_DEV",
    "DEVTMPFS",
    "TMPFS",
    "VIRTIO",
    "VIRTIO_MMIO",
    "VIRTIO_BLK",
    "VIRTIO_NET",
    "VIRTIO_CONSOLE",
    "VSOCKETS",
    "VIRTIO_VSOCKETS",
    "DAX",
    "FUSE_FS",
    "VIRTIO_FS",
    "FUSE_DAX",
    "EXT4_FS",
    "OVERLAY_FS",
]
disable = ["HEADERS_INSTALL", "COMPAT_VDSO", "KVM", "MODULES"]

[bundle]
format = "raw"
input = "arch/arm64/boot/Image"
page_size = 65536

[link]
target = "aarch64-linux-gnu"
lib_name = "libkrunfw.so.6"
soname = "libkrunfw.so.6"
args = []
```

`driver.out` is the default output path under the cache.
`driver.status` is `tested`, `experimental`, `blocked`, or `unsupported`.
`driver.blocked_reason` is optional text that a blocked target prints in
its build warning.
The `seed_config` value names a file in the crate `config/` directory.
The two seed configs are normalized from the libkrunfw v6.1.1 configs
with `make olddefconfig` against the vanilla Linux 7.3.8 Kconfig.
The normalized files contain no undefined symbols.
The libkrun-only `CONFIG_TSI` symbol and the libkrun arm64
`CONFIG_ARM64_MEMORY_MODEL_CONTROL` and `CONFIG_ARM64_ACTLR_STATE` symbols
are absent.
Each target enables the required virtio, vsock, FUSE, DAX, ext4, and
overlayfs options and disables `MODULES`.
The `[kernel]` pin selects the upstream tarball
`https://cdn.kernel.org/pub/linux/kernel/v7.x/linux-7.3.8.tar.xz`.
`kernel.enable` and `kernel.disable` hold symbol names without the
`CONFIG_` prefix.
`HEADERS_INSTALL` and `MODULES` are in `disable` for every target.
The verify step checks the full change list.
A disabled symbol must be absent from `auto.conf`, and an enabled symbol must be present.
After configuration the driver applies the full disable list again.
`bundle.format` is `elf` or `raw`.
`link.target` is a stamp and print value.
Clang triple mapping stays in code in `src/target.rs` and the helper linker.
`link.soname` is optional.
The linker adds a soname argument only when `soname` is set.

The lists `enable`, `disable`, and `args` default to empty.
The field `soname` defaults to none.
The sections `driver`, `kernel`, `bundle`, and `link` are required.
The section `expected` is optional.
Unknown fields fail the parse.

### Expected kernel image hash

The optional `[expected]` section pins the built kernel image.
It holds `kernel_image_sha256`, `clang_version`, and `lld_version`.
The version values are normalized versions.
The driver extracts the first `X.Y.Z` text from the first line of each version output.
No stamp hashes the `[expected]` section.
Filling the section changes no stamp.
Filling the section triggers no rebuild.

A hash mismatch prints a warning and fails the build with `ChecksumMismatch`,
so a kernel that escaped the pin is not bundled.
The warning states the toolchain state.
A changed toolchain version points to a benign upgrade candidate.
An unchanged toolchain with a drifted hash means a tool, source, or
config input changed without a stamp change.
Update the `[expected]` values after you review and accept the change.

## Output layout

By default artifacts go to:

```text
target/libkrunfw/<triple>/release/<lib_name>
```

Set `--out-dir` to change it.

## Toolchain

The kernel stage always uses LLVM tools.
Kbuild gets `LLVM=1`, `ARCH=<arch>`, and
`CROSS_COMPILE=<arch>-linux-gnu-`.
Kbuild gets `CC`, `LD`, `AR`, `NM`, `OBJCOPY`, `OBJDUMP`, `READELF`,
and `STRIP` from the resolved LLVM tool set.
Kbuild gets `HOSTCC` from the resolved clang program too, so host tools
build with clang.
With `LLVM=1`, Kbuild passes `--target=<triple>` to clang itself.
The triple follows `ARCH` in `scripts/Makefile.clang`.
An explicit `CC=clang` needs no `--target` argument of its own.
The flag appears on the compile line with `make V=1`.

The driver resolves each tool by its unprefixed name first.
A versioned name such as `clang-19` wins next.
The host arch does not change the resolution.
The driver checks all eight tools before it fetches any source.
A missing tool error names the apt package for Debian:
`clang` for clang, `lld` for ld.lld, and `llvm` for the `llvm-*` tools.

The normalized clang and LLD versions enter the kernel stamp for both arches.
A clang or LLD change rebuilds the kernel once per arch.
The kernel config stays the same.
With clang 19, `CONFIG_ARM64_BTI_KERNEL=y` survives configuration
on arm64.
The clang kernel selects that symbol; no config change disables it.

The link step runs clang on a copy of `abi.c` in the output directory.
The copy sits next to `blob.bin` and `meta.h`.
The compiler working directory is the output directory.
The `.incbin` directive in `abi.c` finds `blob.bin` there.
The `meta.h` header holds the load and entry defines.
The link commands per target are:

- `linux_amd64`: `clang -O2 -fvisibility=hidden -shared` with `-Wl,-soname,libkrunfw.so.6`. The native target takes no `--target` argument.
- `linux_arm64`: `clang --target=aarch64-linux-gnu -O2 -fvisibility=hidden -fuse-ld=lld -resource-dir=<resource-dir> --rtlib=compiler-rt -shared` with the same soname.
  The resource dir holds `libclang_rt.builtins-aarch64.a` and the
  `clang_rt.crtbegin-aarch64.o` and `clang_rt.crtend-aarch64.o` startup objects.
  The probe asks clang for its resource directory first.
  The probe then searches the known install locations.
  No gcc driver runs at any step.
  A conda sysroot install gives a `--sysroot` argument from its sysroot tree.
  An explicit `--sysroot=/usr/aarch64-linux-gnu` breaks the link on Debian.
  The libc linker script under that sysroot names absolute paths.
  Debian clang finds the aarch64 headers and libraries without the sysroot.
- `windows_amd64`: `clang --target=x86_64-w64-mingw32 -O2 -fvisibility=hidden -fuse-ld=lld -shared`, plus `--sysroot=/usr/x86_64-w64-mingw32` and `-B`/`-L` for the libgcc directory when present.
  The export table holds `krunfw_get_kernel` and `krunfw_get_version`.
- `windows_arm64`: `clang --target=aarch64-w64-mingw32 -O2 -fvisibility=hidden -fuse-ld=lld -shared`, with the same sysroot and libgcc rules when present.
  The target is blocked.
- `macos_arm64`: `clang -O2 -fvisibility=hidden -dynamiclib` on a macOS host only. The native target takes no `--target` argument.

A macOS library build needs a macOS host.
The driver fails before any fetch on another host with
`MacosBuildNeedsMacosHost`.
A Linux host has no macOS SDK for the dylib link.
Cross-building a macOS library from Linux is not supported.
Build the root CLI for macOS on a Mac, or bundle a prebuilt library
with `CAKWE_LIBKRUNFW_BIN`.

## Caching

There is one stamp per stage: kernel, bundle, and library.
Each stage stamp hashes only the files that stage consumes.
Helper files live under the sibling `cakwe-clang` crate.
(`src/kernel.rs`, `src/kernel_build.rs`, `src/kernel_config.rs`,
`src/config.rs`, `../cakwe-clang/src/exec.rs`,
`../cakwe-clang/src/downloader.rs`, `../cakwe-clang/src/fsutil.rs`,
`src/fsutil.rs`, `src/target.rs`, `../cakwe-clang/src/clang.rs`,
`src/builder.rs`, `src/kernel_cache.rs`, and `build.rs` for the kernel;
`src/bundle.rs`, `src/bundle_format.rs`, `src/config.rs`,
`../cakwe-clang/src/fsutil.rs`, `src/fsutil.rs`, and `src/builder.rs` for
the bundle;
`abi.c`, `src/abi_link.rs`, `../cakwe-clang/src/linker.rs`, `src/config.rs`,
`src/kernel_build.rs`, `../cakwe-clang/src/fsutil.rs`, `src/fsutil.rs`,
`../cakwe-clang/src/exec.rs`, `src/target.rs`,
`../cakwe-clang/src/target.rs`, `../cakwe-clang/src/clang.rs`, and
`src/builder.rs` for the library), plus the
inputs that stage cannot see in its own files: the kernel config
content, the pinned versions, the target tag, the normalized clang
and LLD versions for every arch, and the previous
stage's stamp and output hash.

Each stamp also hashes the canonical JSON of one config section.
The kernel stamp hashes the `[kernel]` section only.
The bundle stamp hashes the `[bundle]` section only.
The library stamp hashes the `[link]` section only.
The `[expected]` section enters no stamp.
A link-only change moves the library stamp only.
A kernel change moves the kernel stamp.
A bundle change moves the bundle stamp only.
Later stamps include earlier stamps.
A kernel change cascades to a new bundle and library.
A bundler-only or wrapper-only change does not recompile the kernel.
Changes to files outside the stage input lists, such as `src/lib.rs`,
`src/cli.rs`, `src/main.rs`, and `src/error.rs`, rebuild nothing.

The built kernel image is preserved as `kernel-image` in the shared
kernel cache directory under `CAKWE_LIBKRUNFW_CACHE/kernel/<target>`,
outside the shared kernel tree that is deleted on every kernel rebuild.
The kernel cache directory holds `.kernel-stamp`, `kernel-image`, and
`kernel-version.txt` for each target.
The driver and the `bundle-kernel` build script share this directory.
The kernel stamp file records the SHA-256 of that image.
The bundle stamp file records the SHA-256 of `blob.bin`.
A damaged cached kernel image or blob is detected and rebuilt.
The bundle cache checks that `meta.h` exists.
The bundle cache does not hash `meta.h`.
The crate-owned kernel seed config content enters the kernel stamp through
its SHA-256.
The build does not use a libkrunfw checkout.
The pins in `versions.toml` (the kernel version and kernel SHA-256) enter
the kernel stamp. The root workspace build passes the root `versions.toml`.
The optional bundled build reads `CAKWE_LIBKRUNFW_VERSIONS` or the packaged
crate `versions.toml`.

The driver directory is explicit in every stamp.
It cannot accidentally walk the repository.

The driver and the build script take an exclusive lock on `.lock` in the
cache directory (default `target/libkrunfw/.lock`) around the whole build.
Two targets cannot delete each other's kernel tree, and the driver and the
build script cannot change the shared kernel cache at the same time.
The kernel tarball downloads to a temporary file, is SHA-256 verified,
then renamed.
The download runs in process through `ureq`.
The stamp is written to a temporary file, synced, then renamed.

## Errors

The driver prints one line for each known error:

```text
the build cannot find `ld.lld`. Install `lld` and run the build again.
```

The line holds the error message only.
Command-line and configuration errors exit with code 2; driver errors exit
with code 1.

## Documentation

- [Documentation index](../../docs/README.md)
- [Rust SDK](../../docs/sdk.md)
- [Supported platforms](../../docs/development.md#supported-platforms)

## License

The library code and this build driver are licensed under
**LGPL-2.1-only**, matching libkrunfw.
See [LICENSE](LICENSE).

The bundled guest kernel is **GPL-2.0-only**.
This library stores the kernel image but does not execute code from it,
so the library is not a derivative work of the kernel.

The Rust bundler in `src/kernel_bundle.rs` and the C wrapper in `abi.c`
are ports of the libkrunfw build code.
Keep the upstream attribution and license when you change them.

## Notes

- Requires clang, LLD, and the LLVM tools for the kernel and link steps.
- The source build has no host gate for Linux and Windows targets.
  It runs natively or cross-building from a Linux host.
  A macOS library build needs a macOS host and builds natively there.
- Kbuild needs `make` and `/bin/sh`.
  The build driver and its helpers are Rust.
