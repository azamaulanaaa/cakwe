# cakwe-clang

Build C and C++ code with clang from a TOML specification.

The toolkit is agnostic about what it builds.
One specification file names the target, the sources, and the output.
The toolkit resolves the clang program, fetches verified dependencies,
then compiles and links the output.

The libkrunfw driver in `crates/cakwe-libkrunfw/` is the first consumer.
It builds one shared library per target with this toolkit.
The toolkit stays usable alone for other C and C++ builds.

## Build specification

One TOML file describes one build.

```toml
schema = 1

[build]
target = "aarch64-linux-gnu"
kind = "shared-library"
output = "libfoo.so"
soname = "libfoo.so.6"
sources = ["src/foo.c", "src/bar.cc"]
include_dirs = ["include"]
defines = ["FOO=1"]
compile_args = ["-O2"]
link_args = ["-lm"]

[[dependencies]]
kind = "download"
name = "dep"
url = "https://example.invalid/dep.tar.gz"
sha256 = "3d87857ee9cb95bd621ee4a9f67486ecbf9eb13531cbf3ce1666bc56b420e74a"
dest = "deps/dep.tar.gz"

[[dependencies]]
kind = "git"
name = "dep2"
repository = "https://github.com/example/dep2"
reference = "v1.0.0"
commit = "0123456789abcdef0123456789abcdef01234567"
dest = "deps/dep2"
```

Rules:

- `schema` must be 1.
- `build.target` is a clang triple or an `arch-os` name. Omit it for the host target.
- `build.kind` is `shared-library`, `dynamic-library`, `executable`, or `object`.
- `build.output` is one plain file name.
- `build.sources` holds at least one source path.
- Relative paths resolve against the specification directory.
- A download dependency verifies the SHA-256 of the downloaded file.
- A git dependency clones the tree and checks out the pinned commit.
- `build.stamp` defaults to false. A build without a stamp is always dirty and recompiles and relinks on every run. Set `stamp = true` to write `.clang-rs-stamp` in the output directory and reuse the output while the specification values and source contents match.

## Usage

Run the binary:

```sh
cargo run --manifest-path crates/cakwe-clang/Cargo.toml -- build --spec build.toml --out-dir out
```

Use the library:

```rust
use cakwe_clang::{BuildSpec, ClangBuilder, LinkerBuilder};
use std::path::{Path, PathBuf};

fn example() -> Result<(), Box<dyn std::error::Error>> {
    // Host defaults: host target, resolved clang program.
    let clang = ClangBuilder::new().build()?;
    let linker = LinkerBuilder::new()
        .clang(clang)
        .output_name("libfoo.so")
        .sources(vec![PathBuf::from("foo.c")])
        .build()?;
    let output = linker.link(Path::new("out"))?;

    // Or run one specification file end to end.
    let spec = BuildSpec::read(Path::new("build.toml"))?;
    let output = spec.build(Path::new("."), Path::new("out"))?;
    println!("{}", output.display());
    Ok(())
}
```

Builder setters consume the builder and return it.
The target defaults to the host target everywhere.
The last call to one setter wins.

## Files

| File | Purpose |
|---|---|
| `src/main.rs` | Binary entry point. Prints one diagnostic line per known error. |
| `src/lib.rs` | Crate root and public re-exports. |
| `src/target.rs` | Architecture, operating system, target pair, and clang triples. |
| `src/clang.rs` | Clang builder, version capture, and LLVM tool resolution. |
| `src/linker.rs` | Link builder. Computes the per-target link flags. |
| `src/downloader.rs` | Downloader builder. Verified files and pinned git checkouts. |
| `src/spec.rs` | TOML build specification and the build runner. |
| `src/exec.rs` | Process and output helpers. |
| `src/fsutil.rs` | File system and cache stamp helpers. |

## License

The toolkit code is licensed under **LGPL-2.1-only**.
See `LICENSE`.
