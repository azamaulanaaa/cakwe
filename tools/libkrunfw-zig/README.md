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
`flex`, `perl`), `git`, `curl`, and `tar` remain external.

## Files

| File | Purpose |
|---|---|
| `build.zig` | Regular Zig front end. Run it from this directory. |
| `orchestrate.zig` | Entry point. Parses options and calls the builder. |
| `target.zig` | Target matrix, quirks, and pinned versions. |
| `cli.zig` | Options, usage text, and spec output. |
| `builder.zig` | Build steps: kernel, bundle, and wrapper link. |
| `toolchain.zig` | Kbuild `cc`, `ld`, and `ar` dispatcher. |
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

The build also writes `toolchain` and `bin/zig-{cc,ld,ar}` under the output
directory. Kbuild invokes those links.

## Toolchain

`toolchain.zig` is compiled once per build. Kbuild then calls it as `CC`, `LD`,
and `AR`. The dispatcher carries the compatibility rules that the kernel build
needs:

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

The stamp hashes the driver build inputs: every file except Markdown, LICENSE,
NOTICE, and the generated `.zig-cache`, `zig-out`, and `target` directories. It
then hashes the selected kernel config, the libkrunfw commit and dirty state,
the target, page size, bundle format, and the pinned kernel tarball hash. The
driver directory is explicit, so the stamp cannot accidentally walk the
repository. Documentation, license, and local build-cache changes do not
rebuild the kernel.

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

- Requires Zig 0.17.x and an x86_64 Linux host.
- Kbuild needs `make` and `/bin/sh`. The build driver and its helpers are Zig.
