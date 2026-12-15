//! Build C and C++ code with clang from a TOML specification.
//!
//! The toolkit resolves one clang program for one target.
//! The toolkit downloads verified dependencies.
//! The toolkit compiles sources and links one output.
//! One TOML specification file drives one build.
//!
//! Start from the host defaults:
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
//! Or run one specification file end to end:
//!
//! ```text
//! clang-rs build --spec build.toml --out-dir out
//! ```
//!
//! Module layout:
//!
//! - `target` holds the architecture, operating system, and target pair.
//! - `clang` holds the clang builder and the LLVM tool resolution.
//! - `linker` holds the link builder.
//! - `downloader` holds the verified download builder.
//! - `spec` holds the TOML build specification and its runner.
//! - `exec` holds the process helpers.
//! - `fsutil` holds the file system and stamp helpers.

pub mod clang;
pub mod downloader;
pub mod exec;
pub mod fsutil;
pub mod linker;
pub mod spec;
pub mod target;

pub use clang::{Clang, ClangBuilder, ClangError, LlvmTools, check_tool, normalized_tool_version};
pub use downloader::{
    Downloader, DownloaderBuilder, DownloaderError, MAX_DOWNLOAD_BYTES, SourceKind,
};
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
pub use linker::{LinkKind, Linker, LinkerBuilder, LinkerError, RuntimeDir, runtime_dir};
pub use spec::{BuildSection, BuildSpec, Dependency, SpecDetail, SpecError, SpecKind};
pub use target::{Arch, Os, Target};
