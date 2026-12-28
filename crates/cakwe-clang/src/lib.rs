//! Internal clang, LLD, and LLVM toolchain helpers for cakwe.
//!
//! This crate resolves target metadata and LLVM tools.
//! It runs commands, fetches verified downloads, and hashes files and inputs.
//! It links small C wrappers through clang and LLD.
//!
//! This crate is not a generic C or C++ build system.
//! It does not own kernel configs, Kbuild, or bundling.
//! Callers such as `cakwe-libkrunfw` own the build policy.
//!
//! Resolve one clang program and link one shared library:
//!
//! ```text
//! let clang = ClangBuilder::new().build()?;
//! let linker = LinkerBuilder::new()
//!     .clang(clang)
//!     .output_name("libfoo.so")
//!     .sources(vec![PathBuf::from("foo.c")])
//!     .build()?;
//! let output = linker.link(Path::new("out"))?;
//! ```
//!
//! Module layout:
//!
//! - `target` holds the architecture, operating system, and target pair.
//! - `clang` holds the clang builder and LLVM tool resolution.
//! - `linker` holds the small C link builder.
//! - `unwind` holds the aarch64 static unwinder builder.
//! - `downloader` holds the verified download builder.
//! - `exec` holds the process helpers.
//! - `fsutil` holds the file system and stamp helpers.

pub mod clang;
pub mod downloader;
pub mod exec;
pub mod fsutil;
pub mod linker;
pub mod target;
pub mod unwind;

pub use clang::{Clang, ClangBuilder, ClangError, LlvmTools, check_tool, normalized_tool_version};
pub use downloader::{Downloader, DownloaderBuilder, DownloaderError, MAX_DOWNLOAD_BYTES};
pub use exec::{
    CAPTURE_LIMIT_BYTES, COMMAND_TIMEOUT_SECS, ExecError, PROBE_TIMEOUT_SECS, run, run_capture,
    run_capture_env_cleared, run_env_cleared, run_logged, run_logged_env_cleared,
};
pub use fsutil::{
    FsError, clang_stamp_inputs, downloader_stamp_inputs, exec_stamp_inputs, fsutil_stamp_inputs,
    hex_encode, linker_stamp_inputs, path_exists, read_file_limited, sha256_file_hex, sha256_hex,
    stamp_first_line_matches, stamp_inputs, stamp_matches, stamp_second_line_matches,
    target_stamp_inputs, write_atomic, write_stamp_atomic,
};
pub use linker::{
    LinkKind, Linker, LinkerBuilder, LinkerError, RuntimeDir, aarch64_runtime_dir, runtime_dir,
};
pub use target::{Arch, Os, Target};
pub use unwind::{UnwindError, prepare_unwind};
