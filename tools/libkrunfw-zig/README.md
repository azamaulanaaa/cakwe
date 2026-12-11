# libkrunfw Zig orchestrator

The Zig driver for the libkrunfw source build. The build flow has no bash
scripts. Kbuild still runs through `make`, and its recipes use `/bin/sh`; that
is the only shell left.

The `build.zig` in this directory is the regular Zig front end. Run it from
this directory. It builds this driver, runs it for the selected target, and
installs the result under `zig-out/lib/`.

The driver is self-contained. The kernel bundler, the ABI wrapper, the kernel
type shims, the `.config` editor, and the Kbuild toolchain dispatcher all live
in this directory. Only Kbuild (`make`, `gcc`, `/bin/sh`, `bc`, `bison`,
`flex`, `perl`), `git`, `curl`, and `tar` remain external; the binutils
operations Kbuild needs come from the dispatcher, so no host or cross
binutils package is required for any variant.

## Files

| File | Purpose |
|---|---|
| `build.zig` | Regular Zig front end. Run it from this directory. |
| `orchestrate.zig` | Entry point. Parses options and calls the builder. |
| `target.zig` | Target matrix and quirks. The pinned versions live in `versions.toml` at the workspace root, parsed by `versions.zig`. |
| `cli.zig` | Options, usage text, and spec output. |
| `builder.zig` | Build orchestration: kernel stage, bundle stage, wrapper link. |
| `fetch.zig` | Source acquisition: pinned libkrunfw checkout, kernel tarball. |
| `toolchain.zig` | Dispatcher entry: `argv[0]` roles, `cc` flag translation, `ld`/`ar` forwarding. |
| `elf.zig` | ELF32/ELF64 reader shared by the binutils roles. |
| `nm.zig` | `nm` role: symbol listing for kallsyms, vDSO offsets, export symbols. |
| `readelf.zig` | `readelf` role: header/program/section/symbol/relocation/note dumps. |
| `objdump.zig` | `objdump` role: `-h` section dump; other modes delegate to `zig objdump`. |
| `objcopy.zig` | `objcopy`/`strip` roles: image extraction, section removal, prefix rewrites. |
| `config.zig` | Kernel `.config` editor. |
| `bundle.zig` | Kernel image bundler. |
| `abi.zig` | libkrunfw ABI 6 wrapper. |
| `include/` | Kernel type shims for Zig's NEON headers. |
| `exec.zig` | Process and output helpers. |
| `fsutil.zig` | File system and cache stamp helpers. |
| `errors.zig` | Error codes and messages. |

## Usage

From this directory:

```sh
cd tools/libkrunfw-zig

# Build the library the host can run.
zig build

# Build one target.
zig build -Dlibkrunfw-target=linux-aarch64

# Build all five variants.
zig build -Dlibkrunfw-target=all
```

Artifacts are installed under `zig-out/lib/`.

The lower-level driver is still available for debugging:

```sh
# Show one target's spec (no build)
zig run orchestrate.zig -- --target linux-aarch64 --print-spec

# Build a target
zig run orchestrate.zig -- --target linux-aarch64
```

`--target` accepts a target name or a Rust target triple, so `build.rs` can
pass the same triple it already uses. The remaining inputs come from the
environment: `JOBS`, `FORCE`, `ZIG`, `LIBKRUNFW_DIR`, and
`CAKWE_LIBKRUNFW_ZIG_CACHE`.

## Output layout

By default artifacts go to:

```text
target/libkrunfw-zig/zig/<default_out>/<lib_name>
```

Set `OUT_DIR` or `--out-dir` to change it.

The build also writes `toolchain` and
`bin/zig-{cc,ld,ar,nm,objcopy,objdump,readelf,strip}` under the output
directory. Kbuild invokes those links.

## Toolchain

`toolchain.zig` is compiled once per build. Kbuild then calls it as `CC`, `LD`,
`AR`, `NM`, `OBJCOPY`, `OBJDUMP`, `READELF`, and `STRIP`. The binutils roles
(`nm.zig`, `readelf.zig`, `objdump.zig`, `objcopy.zig`) implement the
operations this kernel build performs over `elf.zig` — symbol listing,
`-O binary` extraction, section removal/stripping, `--dump-section`,
`--prefix-symbols`/`--prefix-alloc-sections`, and the relocation/note dumps
behind the vDSO checks — so no host or cross binutils package is needed on
any host, native or cross-building. The `cc` role carries the compatibility
rules that the kernel build needs:

- translate `-march=armv8*` into Zig's `-mcpu` spelling with EL2/EL3 features
- preserve the `armv8.N` level as `+v8_Na`
- append EL2/EL3 features to an existing `-mcpu`
- forward `cc-option` probes untouched, so Kbuild sees Zig's real answers
- drop `-isystem include` when `-I include` already covers it
- drop `-fintegrated-as`
- drop `-fpatchable-function-entry=N,M`
- drop the `-Werror=…` flags Zig rejects
- synthesize the dep file for `-Wp,-MMD,<path>`
- disable Zig's default UBSan at `-O0`
- prepend the kernel type include directory

## Caching

There is one stamp per stage: kernel, bundle, and library. Each stage stamp
hashes only the driver files that stage consumes (`builder.zig`, `config.zig`,
`target.zig`, `toolchain.zig`, and `include/` for the kernel; `bundle.zig` for
the bundle; `abi.zig` for the library), plus the inputs that stage cannot see
in its own files: the kernel config content, the pinned versions, the target
dimensions, the exact Zig version, and the previous stage's stamp and output
hash. Later stamps include earlier stamps, so a kernel change still cascades
to a new bundle and library, but a bundler- or wrapper-only change does not
recompile the kernel. Changes to orchestration-only files (`cli.zig`,
`errors.zig`, logging, this documentation) rebuild nothing.

The built kernel image is preserved as `kernel-image` in the output
directory, outside the shared kernel tree that is deleted on every kernel
rebuild. The kernel and bundle stamp files also record the SHA-256 of that
image and of `blob.bin`, so a damaged cached artifact is detected and rebuilt
instead of silently reused. The libkrunfw checkout contributes only its
kernel config content to the stamps; its path, commit, and dirty state do not
invalidate anything (the checkout pin lives in `versions.toml` at the workspace root).

The driver directory is explicit in every stamp, so it cannot accidentally
walk the repository.

An upgrade from the old single-stamp cache misses once: the new stage stamps
do not exist yet, so the first build after this change is a full rebuild.

The driver takes an exclusive lock on `target/libkrunfw-zig/.lock` around the
whole build. Two targets cannot delete each other's kernel tree. The kernel
tarball downloads to a temporary file, is SHA-256 verified, then renamed. The
stamp is written to a temporary file, synced, then renamed.

The `zig build` step always runs the driver. The stamp decides whether the
kernel and library are rebuilt, so a changed tarball is still detected.

## Errors

The driver prints one line for each known error:

```text
CAKWE-E003 MissingTool: The build cannot find a required tool.
```

The line has three fields: the error code, the Zig error name, and the
message. Codes are stable. Names come from the Zig error tags.

## License

The library code and this build driver are licensed under
**LGPL-2.1-only**, matching libkrunfw. See `LICENSE`.

The bundled guest kernel is **GPL-2.0-only**. This library stores the kernel
image but does not execute code from it, so the library is not a derivative
work of the kernel.

`bundle.zig` and `abi.zig` are ports of the libkrunfw build code. Keep the
upstream attribution and license when you change them.

## Notes

- Requires Zig 0.17.x. The source build has no host gate: it runs
  natively or cross-building from any host.
- Kbuild needs `make` and `/bin/sh`. The build driver and its helpers are Zig.
