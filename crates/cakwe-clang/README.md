# cakwe-clang

Internal clang, LLD, and LLVM toolchain helper for cakwe.

The crate resolves one clang program for one target.
It finds the LLVM tools that the kernel build and link steps need.
It runs commands, fetches verified downloads, and hashes files and inputs.
It also links small C wrappers through clang and LLD.
For aarch64 Linux links it finds clang compiler-rt and the cross sysroot.
For static aarch64 Linux executables it can build a static libunwind
compatibility directory from a pinned source tarball.

This crate is not a generic C or C++ build system.
It is not a Make or CMake replacement.
It holds no kernel config, Kbuild flow, or bundle format.
Those rules live in the owning crate, such as `cakwe-libkrunfw`.

## Usage

Use the library:

```rust
use cakwe_clang::{ClangBuilder, LinkerBuilder};
use std::path::{Path, PathBuf};

fn example() -> Result<(), Box<dyn std::error::Error>> {
    // Host defaults: host target, resolved clang program.
    let clang = ClangBuilder::new().resolve()?;
    let linker = LinkerBuilder::new()
        .clang(clang)
        .sources(vec![PathBuf::from("foo.c")])
        .resolve("libfoo.so")?;
    let output = linker.link(Path::new("out"))?;
    println!("{}", output.display());
    Ok(())
}
```

Builder setters consume the builder and return it.
The target defaults to the host target everywhere.
The last call to one setter wins.
The crate has no Cargo features.

## Documentation

See the repository documentation for the documentation index and the Rust SDK.

## Files

| File | Purpose |
|---|---|
| `src/lib.rs` | Crate root and public re-exports. |
| `src/target.rs` | Architecture, operating system, target pair, and clang triples. |
| `src/clang.rs` | Clang builder, version capture, and LLVM tool resolution. |
| `src/linker.rs` | Small C link builder. Computes the per-target link flags. |
| `src/unwind.rs` | Builds the aarch64 static libunwind compatibility directory. |
| `src/downloader.rs` | Downloader builder. Verified file downloads. |
| `src/exec.rs` | Process and output helpers. |
| `src/fsutil.rs` | File system and stamp helpers. |

## License

The helper code is licensed under **LGPL-2.1-only**.
See [LICENSE](LICENSE).
