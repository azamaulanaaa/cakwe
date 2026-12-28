//! Build libkrunfw from source with the Rust driver.
//!
//! Kbuild still compiles the guest kernel.
//! The driver supplies the LLVM toolchain, the kernel bundle, and the
//! wrapper link.
//! Clang compiles and links the ABI wrapper.
//! The driver installs a named prebuilt library when one is given.
//! Otherwise the driver builds from source, reusing stage caches
//! only when the stage stamps match.
//!
//! Run from the repository root:
//!
//! ```text
//! cargo run --manifest-path crates/cakwe-libkrunfw/Cargo.toml -- --target linux-aarch64 --print-spec
//! cargo run --manifest-path crates/cakwe-libkrunfw/Cargo.toml -- --target linux-aarch64
//! ```
//!
//! Environment variables: `JOBS`, `FORCE`, `CAKWE_LIBKRUNFW_BIN`, and
//! `CAKWE_LIBKRUNFW_CACHE`.
//!
//! Module layout:
//!
//! - `target` holds the libkrunfw target tags.
//! - `config` holds the merged target config and the typed pins.
//! - `bundle` holds the kernel bundle builder and the bundle stage.
//! - `abi_link` holds the libkrunfw link wrapper over the `cakwe-clang` linker.
//! - `builder` holds the build orchestration.
//! - `kernel` holds the kernel stage.
//! - `kernel_cache` holds the shared kernel image cache.
//! - `kernel_config` holds the kernel `.config` editor.
//! - `cli` holds the clap options, the checks, and the output.
//! - `fsutil` holds the stage stamp helpers.
//! - `error` holds the top-level error type.
//!
//! The sibling `cakwe-clang` crate provides clang, linker, and downloader
//! helpers. The sibling `cakwe-versions` crate provides the pin parser, the
//! descriptive license model, and the bundled prebuild container.
//! This crate owns the libkrunfw build policy. This module stitches
//! plain values from the merged config into those helpers and the stages.
//! The public API re-exports each `cakwe-versions` type that it names.

pub(crate) mod config;
pub(crate) mod kernel_bundle;
pub(crate) mod target;

pub(crate) mod abi_link;
pub(crate) mod builder;
pub(crate) mod bundle_format;
pub(crate) mod cli;
pub(crate) mod error;
pub(crate) mod fsutil;
pub(crate) mod kernel;
pub(crate) mod kernel_build;
pub(crate) mod kernel_cache;
pub(crate) mod kernel_config;

#[cfg(feature = "bundle-kernel")]
mod bundle;

#[cfg(feature = "bundle-kernel")]
pub use bundle::{BundledKernel, BundledKernelError};

pub use builder::Rebuild;
pub use cakwe_clang::MAX_DOWNLOAD_BYTES as MAX_BUNDLE_INPUT_BYTES;
pub use cakwe_clang::fsutil::{FsError, read_file_limited, sha256_hex};
pub use cakwe_versions::{License, LicenseError, LicenseExpression, Licenses};
pub use cli::{Args, ArgsBuilder};
pub use kernel_bundle::{
    BundleError, BundleFormat, BundleOutput, Bundler, BundlerBuilder, bundle, parse_format,
};

#[cfg(feature = "bundle-kernel")]
pub use cakwe_versions::{BundledPayloadError, PayloadMetadata};
pub use config::{Config, ConfigError, Pins, Status};
pub use error::DriverError;
pub use kernel::KernelError;
pub use target::Target;

/// One failure of [`run_with_args`].
///
/// A parse failure is a command line problem.
/// A config failure is a config file problem.
/// A driver failure is a build problem.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RunError {
    /// A command line parse failure.
    #[error("{0}")]
    Parse(#[source] cli::CliError),
    /// A merged config failure.
    #[error("{0}")]
    Config(#[source] ConfigError),
    /// A build driver failure.
    #[error("{0}")]
    Driver(#[from] DriverError),
}

const _: () = {
    const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<RunError>();
};

use cakwe_clang::fsutil::{path_exists, write_atomic};
use std::path::{Path, PathBuf};

/// Return the directory that holds this crate's driver config files.
///
/// The root build script passes this directory explicitly.
#[must_use]
pub fn driver_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Run the driver with parsed command line options.
///
/// The function loads the merged target config and the pins.
/// The function prints the target status warning.
/// The function stops after the spec print when `--print-spec` is set.
/// The function installs a named prebuilt library and stops.
/// The function builds from source. Stage caches reuse outputs
/// only when the stage stamps match.
/// Pass `--force` or set `FORCE=1` to rebuild every stage.
///
/// # Errors
///
/// The function returns the error of the first failed step.
pub fn run_with_args(args: cli::Args) -> Result<(), RunError> {
    let target = args.target;

    let root = std::env::current_dir()
        .map_err(|source| FsError::WorkingDirectory { source })
        .map_err(DriverError::from)?;
    let driver_arg = match &args.driver_dir {
        Some(dir) => dir.clone(),
        None => detect_driver_dir(&root).map_err(RunError::Parse)?,
    };
    let driver = absolute_path(&root, &driver_arg);
    let workspace = match &args.workspace {
        Some(dir) => absolute_path(&root, dir),
        // The driver lives in crates/cakwe-libkrunfw in a source checkout.
        // Its cache and source tree belong to the workspace.
        None => workspace_root(&driver).unwrap_or_else(|| root.clone()),
    };
    let versions_path = match &args.versions {
        Some(path) => absolute_path(&root, path),
        None => workspace.join("versions.toml"),
    };

    let config = config::load_config(&driver, &versions_path, target).map_err(RunError::Config)?;

    if args.print_spec {
        cli::print_status(target, &config);
        cli::print_spec(target, &config);
        return Ok(());
    }

    // The status warning (experimental, blocked) prints for every build,
    // native and cross alike. Linux and Windows targets build natively
    // or cross-build from a Linux host. A macOS target builds only
    // natively on a macOS host.
    cli::print_status(target, &config);

    let cache = match &args.cache {
        Some(dir) => absolute_path(&workspace, dir),
        None => match std::env::var_os("CAKWE_LIBKRUNFW_CACHE").filter(|dir| !dir.is_empty()) {
            Some(dir) => absolute_path(&workspace, &PathBuf::from(dir)),
            None => workspace.join("target/libkrunfw"),
        },
    };
    // Keep the driver's artifacts under the cache by default. An explicit
    // --out-dir wins.
    let out = match &args.out_dir {
        Some(dir) => absolute_path(&root, dir),
        None => cache.join(&config.driver.out),
    };

    // A named prebuilt library wins.
    // The driver installs the file and stops.
    // The driver runs no tool check and no kernel build for it.
    if let Some(source) = prebuilt_library_path(args.libkrunfw_bin.as_deref(), &root) {
        cli::check_prebuilt_library(&source).map_err(RunError::Parse)?;
        let installed = install_prebuilt_library(&source, &out, &config.link.lib_name)?;
        println!("The driver uses the prebuilt library: {}", source.display());
        println!(
            "The driver installs the library at: {}",
            installed.display()
        );
        println!(
            "Set CAKWE_LIBKRUNFW_BIN={} to bundle it.",
            installed.display()
        );
        return Ok(());
    }

    let force = args.force || std::env::var("FORCE").is_ok_and(|value| value == "1");

    let src = cache.join("src");
    let jobs = match args.jobs {
        Some(jobs) => jobs,
        None => jobs_from_env().map_err(RunError::Parse)?,
    };
    if jobs == 0 {
        return Err(RunError::Parse(cli::CliError::InvalidNumber {
            value: "0".to_owned(),
        }));
    }
    let rebuild = if force {
        Rebuild::Force
    } else {
        Rebuild::Reuse
    };

    let driver = builder::DriverBuilder::new()
        .jobs(jobs)
        .rebuild(rebuild)
        .build(
            target,
            builder::Paths {
                cache,
                src,
                driver,
                out,
            },
            config,
        )?;
    driver.run()?;
    Ok(())
}

/// Return the absolute path of the named prebuilt library.
///
/// The flag gives the path first.
/// The `CAKWE_LIBKRUNFW_BIN` environment value gives the path second.
/// The function returns `None` when no source names a path.
/// The function makes a relative path absolute against `root`.
fn prebuilt_library_path(flag: Option<&Path>, root: &Path) -> Option<PathBuf> {
    let named = match flag {
        Some(path) => path.to_path_buf(),
        None => PathBuf::from(std::env::var_os("CAKWE_LIBKRUNFW_BIN")?),
    };
    Some(absolute_path(root, &named))
}

/// Install one prebuilt library file in the output directory.
///
/// The function creates the output directory.
/// The function removes stale library files from the directory.
/// The function copies the source file to the library name.
/// The function copies no file when the source is the installed file.
///
/// # Errors
///
/// The function returns the error of the first failed step.
fn install_prebuilt_library(
    source: &Path,
    out: &Path,
    lib_name: &str,
) -> Result<PathBuf, DriverError> {
    builder::create_dir_all(out)?;
    builder::remove_stale_libkrunfw_outputs(out, lib_name)?;
    let installed = out.join(lib_name);
    if same_file(source, &installed) {
        return Ok(installed);
    }
    let data = read_file_limited(source, MAX_BUNDLE_INPUT_BYTES)?;
    write_atomic(&installed, &data)?;
    Ok(installed)
}

/// Return true when two paths name the same file.
///
/// The function compares canonical paths first.
/// The function compares the given paths second.
fn same_file(left: &Path, right: &Path) -> bool {
    match (left.canonicalize(), right.canonicalize()) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}

/// Return the job count from `JOBS` or the CPU count.
///
/// # Errors
///
/// The function returns `InvalidNumber` for a bad or zero value.
fn jobs_from_env() -> Result<usize, cli::CliError> {
    if let Ok(value) = std::env::var("JOBS") {
        let jobs = value
            .parse::<usize>()
            .map_err(|_| cli::CliError::InvalidNumber {
                value: value.clone(),
            })?;
        if jobs < 1 {
            return Err(cli::CliError::InvalidNumber { value });
        }
        return Ok(jobs);
    }
    Ok(std::thread::available_parallelism().map_or(builder::DEFAULT_JOBS, |count| count.get()))
}

/// Return the absolute form of `path` against `cwd`.
fn absolute_path(cwd: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        return std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    }
    std::path::absolute(cwd.join(path)).unwrap_or_else(|_| cwd.join(path))
}

/// Return the workspace root for the conventional driver location.
///
/// The driver lives at `<workspace>/crates/cakwe-libkrunfw`.
/// Anything else keeps the caller directory as the root.
fn workspace_root(driver: &Path) -> Option<PathBuf> {
    if driver
        .file_name()
        .is_some_and(|name| name != "cakwe-libkrunfw")
    {
        return None;
    }
    let crates_dir = driver.parent()?;
    if crates_dir.file_name().is_some_and(|name| name != "crates") {
        return None;
    }
    crates_dir.parent().map(Path::to_path_buf)
}

/// Find the directory that holds the driver sources.
///
/// The compile time manifest directory is the first candidate.
/// The conventional crates location is the second candidate.
///
/// # Errors
///
/// The function returns `DriverDirNotFound` when no candidate holds the
/// driver sources.
fn detect_driver_dir(root: &Path) -> Result<PathBuf, cli::CliError> {
    let compiled = driver_dir();
    if is_driver_dir(&compiled) {
        return Ok(compiled);
    }
    let fallback = root.join("crates/cakwe-libkrunfw");
    if is_driver_dir(&fallback) {
        return Ok(fallback);
    }
    Err(cli::CliError::DriverDirNotFound {
        root: root.to_path_buf(),
    })
}

/// Return true when `dir` holds the driver sources.
fn is_driver_dir(dir: &Path) -> bool {
    path_exists(&dir.join("abi.c"))
}

#[cfg(test)]
mod tests {
    use super::{RunError, install_prebuilt_library, is_driver_dir, workspace_root};
    use crate::cli::CliError;
    use crate::config::ConfigError;
    use crate::error::DriverError;
    use crate::kernel::KernelError;
    use std::path::PathBuf;

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    /// Return one value per error variant.
    ///
    /// Add each new variant to this list.
    fn all_errors() -> Vec<RunError> {
        vec![
            RunError::Parse(CliError::InvalidNumber {
                value: "many".to_owned(),
            }),
            RunError::Config(ConfigError::InvalidVersionLine { line: 2 }),
            RunError::Driver(DriverError::Kernel(KernelError::MissingKernelVersion {
                path: PathBuf::from("/tmp/kernel-version.txt"),
            })),
        ]
    }

    #[test]
    fn error_messages_have_no_semicolon() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "error message contains a semicolon: {message}"
            );
        }
    }

    #[test]
    fn source_exposes_the_wrapped_error() {
        use std::error::Error;

        for error in all_errors() {
            assert!(error.source().is_some(), "error: {error}");
        }
    }

    #[test]
    fn parse_error_message_is_exact() {
        let error = RunError::Parse(CliError::InvalidNumber {
            value: "many".to_owned(),
        });
        assert_eq!(
            error.to_string(),
            "the value `many` is not a valid job count. \
             Set JOBS to a positive integer."
        );
    }

    #[test]
    fn config_error_message_is_exact() {
        let error = RunError::Config(ConfigError::InvalidVersionLine { line: 2 });
        assert_eq!(
            error.to_string(),
            "`versions.toml` line `2` is not a valid assignment. \
             Write the line as a section header or a quoted `key = \"value\"` assignment."
        );
    }

    #[test]
    fn driver_error_message_is_exact() {
        let error = RunError::Driver(DriverError::Kernel(KernelError::MissingKernelVersion {
            path: PathBuf::from("/tmp/kernel-version.txt"),
        }));
        assert_eq!(
            error.to_string(),
            "the build cannot read the guest kernel version from \
             `/tmp/kernel-version.txt`. Run the build again."
        );
    }

    fn temp_dir(label: &str) -> TestResult<PathBuf> {
        let dir = std::env::temp_dir().join(format!(
            "cakwe-libkrunfw-driver-lib-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn workspace_root_reads_the_conventional_location() {
        assert_eq!(
            workspace_root(&PathBuf::from("/ws/crates/cakwe-libkrunfw")),
            Some(PathBuf::from("/ws"))
        );
        assert_eq!(workspace_root(&PathBuf::from("/ws/somewhere-else")), None);
        assert_eq!(
            workspace_root(&PathBuf::from("/ws").join("tools").join("libkrunfw-rs")),
            None
        );
        assert_eq!(
            workspace_root(&PathBuf::from("/ws/cakwe-libkrunfw/crates")),
            None
        );
    }

    #[test]
    fn is_driver_dir_reads_the_abi_marker() {
        let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        assert!(is_driver_dir(&here));
        assert!(!is_driver_dir(&here.join("src")));
    }

    #[test]
    fn install_prebuilt_library_copies_to_the_lib_name() -> TestResult<()> {
        let dir = temp_dir("install")?;
        let source = dir.join("prebuilt.so");
        std::fs::write(&source, b"prebuilt bytes")?;
        let out = dir.join("out");
        std::fs::create_dir_all(&out)?;
        std::fs::write(out.join("libkrunfw.so.5"), b"stale")?;

        let installed = install_prebuilt_library(&source, &out, "libkrunfw.so.6")?;

        assert_eq!(installed, out.join("libkrunfw.so.6"));
        assert_eq!(std::fs::read(&installed)?, b"prebuilt bytes");
        assert!(
            !out.join("libkrunfw.so.5").exists(),
            "the stale library must go"
        );
        Ok(())
    }

    #[test]
    fn install_prebuilt_library_keeps_the_installed_file() -> TestResult<()> {
        let dir = temp_dir("install-same")?;
        let out = dir.join("out");
        std::fs::create_dir_all(&out)?;
        let installed = out.join("libkrunfw.so.6");
        std::fs::write(&installed, b"installed bytes")?;

        let result = install_prebuilt_library(&installed, &out, "libkrunfw.so.6")?;

        assert_eq!(result, installed);
        assert_eq!(std::fs::read(&installed)?, b"installed bytes");
        Ok(())
    }
}
