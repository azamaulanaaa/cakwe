//! Command line interface for the libkrunfw driver.
//!
//! Clap parses the command line.
//! The flags are the contract with the root build script.
//! The contract holds the target, the driver directory, and the output
//! directory.
//! A debug flag prints one target specification.
//! A prebuilt flag names an already built library.
//! The driver installs the prebuilt library and stops.
//! The driver reuses a built library in the output directory.
//! The driver builds from source only when no usable library exists.
//!
//! Progress print lines from stamped build modules live in this module by design.
//! The stage stamp inputs exclude this file.
//! A print wording change here keeps every stage stamp.
//! Build modules call the print helpers in this module.
//!
//! Error texts stay with the owner error type.
//! Change error texts in stamped files in one batch only.
//!
//! Everything else comes from the environment.
//! The environment holds `JOBS`, `FORCE`, `LIBKRUNFW_DIR`,
//! `CAKWE_LIBKRUNFW_BIN`, and `CAKWE_LIBKRUNFW_CACHE`.
//! The current directory gives the root as a fallback.

use crate::config::{Config, Status};
use crate::target::Target;
use clap::Parser;
use std::path::{Path, PathBuf};

/// One error of the command line interface.
///
/// A message states one problem.
/// A message states one fix.
/// A message ends with a period.
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    /// The driver cannot read a numeric option as a job count.
    #[error(
        "the value `{value}` is not a valid job count. \
         Set JOBS to a positive integer."
    )]
    InvalidNumber {
        /// The value text that the driver cannot read.
        value: String,
    },
    /// The prebuilt library file is missing or empty.
    #[error(
        "the prebuilt library `{path}` does not exist or holds no bytes. \
         Pass a libkrunfw shared library file with --libkrunfw-bin \
         or CAKWE_LIBKRUNFW_BIN."
    )]
    MissingPrebuiltLibrary {
        /// The prebuilt library path that the driver cannot use.
        path: PathBuf,
    },
    /// The driver sources are not found.
    #[error("the driver sources are not found under `{root}`. Pass --driver-dir.")]
    DriverDirNotFound {
        /// The directory under which the driver looked.
        root: PathBuf,
    },
}

impl CliError {
    /// Return the stable error name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::InvalidNumber { .. } => "InvalidNumber",
            Self::MissingPrebuiltLibrary { .. } => "MissingPrebuiltLibrary",
            Self::DriverDirNotFound { .. } => "DriverDirNotFound",
        }
    }
}

const _: () = {
    const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<CliError>();
};

/// Build the libkrunfw shared library for one target.
///
/// The driver reuses a prebuilt library or a built library.
/// The driver builds from source when no usable library exists.
#[derive(Clone, Debug, Eq, PartialEq, Parser)]
#[command(version)]
pub struct Args {
    /// The target name or a Rust triple.
    ///
    /// The value is required.
    /// Pass `linux-aarch64` or `aarch64-unknown-linux-gnu`.
    #[arg(long, required = true, value_name = "TARGET", value_parser = parse_target)]
    pub target: Target,
    /// The output directory.
    ///
    /// The default is the target output directory under the cache.
    /// The cache defaults to `target/libkrunfw` in the workspace.
    /// The last call wins.
    #[arg(long = "out-dir", value_name = "DIR")]
    pub out_dir: Option<PathBuf>,
    /// The driver source directory.
    ///
    /// The default detects the `crates/cakwe-libkrunfw` directory.
    /// The last call wins.
    #[arg(long = "driver-dir", value_name = "DIR")]
    pub driver_dir: Option<PathBuf>,
    /// The prebuilt libkrunfw library file.
    ///
    /// The driver installs the file in the output directory.
    /// The driver does not build from source.
    /// The `CAKWE_LIBKRUNFW_BIN` environment value gives the same file.
    /// The flag wins over the environment value.
    /// The last call wins.
    #[arg(long = "libkrunfw-bin", value_name = "FILE")]
    pub libkrunfw_bin: Option<PathBuf>,
    /// The parallel job count for the kernel build.
    ///
    /// The default is the CPU count.
    /// The default is 4 when the CPU count is not available.
    /// The `JOBS` environment value gives the same setting.
    /// The flag wins over the environment value.
    /// The last call wins.
    #[arg(long, value_name = "NUMBER")]
    pub jobs: Option<usize>,
    /// Rebuild the library from source.
    ///
    /// The driver ignores a built library in the output directory.
    /// The `FORCE=1` environment value gives the same setting.
    /// A prebuilt library flag still wins over the rebuild.
    #[arg(long)]
    pub force: bool,
    /// Print the target specification and stop.
    ///
    /// No build runs.
    #[arg(long = "print-spec")]
    pub print_spec: bool,
    /// The workspace root for a library caller.
    ///
    /// The CLI derives the workspace from `--driver-dir` and the current
    /// directory. The root build script passes the workspace explicitly.
    /// The last call wins.
    #[arg(skip)]
    pub workspace: Option<PathBuf>,
    /// The shared pin file for a library caller.
    ///
    /// The CLI reads `<workspace>/versions.toml`. The last call wins.
    #[arg(skip)]
    pub versions: Option<PathBuf>,
    /// The build cache root for a library caller.
    ///
    /// The default reads `CAKWE_LIBKRUNFW_CACHE`, then
    /// `<workspace>/target/libkrunfw`. The last call wins.
    #[arg(skip)]
    pub cache: Option<PathBuf>,
}

/// Read one target from a target name, an alias, or a Rust triple.
///
/// Clap calls the function for each `--target` value.
/// The function reads no external state.
///
/// # Errors
///
/// The function returns a problem and fix text for an unknown target name.
fn parse_target(text: &str) -> Result<Target, String> {
    Target::from_name_or_triple(text).ok_or_else(|| {
        format!(
            "the driver does not know the target `{text}`. \
             Pass a known target name or a rust triple with --target."
        )
    })
}

/// Check one prebuilt library file.
///
/// The function probes the file system.
/// The path must name a regular file.
/// The file must hold bytes.
///
/// # Errors
///
/// The function returns `MissingPrebuiltLibrary` for a missing path.
/// The function returns `MissingPrebuiltLibrary` for a non-file path.
/// The function returns `MissingPrebuiltLibrary` for an empty file.
pub fn check_prebuilt_library(path: &Path) -> Result<(), CliError> {
    let usable = std::fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() > 0);
    if usable {
        Ok(())
    } else {
        Err(CliError::MissingPrebuiltLibrary {
            path: path.to_path_buf(),
        })
    }
}

/// Print the status warning of one target.
///
/// The warning prints for every build.
/// Tested targets print nothing.
pub fn print_status(target: Target, config: &Config) {
    match config.driver.status {
        Status::Tested => {}
        Status::Experimental => {
            eprintln!("Warning: {} is experimental.", target.name());
        }
        Status::Blocked => {
            let reason = config
                .driver
                .blocked_reason
                .as_deref()
                .filter(|reason| !reason.is_empty())
                .unwrap_or("The target has a known limitation.");
            eprintln!("Warning: {} is blocked. {}", target.name(), reason);
        }
        Status::Unsupported => {
            eprintln!("Warning: {} is not supported.", target.name());
        }
    }
}

/// Return the specification text of one target.
#[must_use]
pub fn spec_text(target: Target, config: &Config) -> String {
    format!(
        "target:      {}\n\
         link target: {}\n\
         kernel arch: {}\n\
         bundle:      {} ({}-byte pages)\n\
         library:     {}\n\
         status:      {}\n\
         \n",
        target.name(),
        config.link.target,
        config.kernel.arch,
        config.bundle.format.name(),
        config.bundle.page_size,
        config.link.lib_name,
        config.driver.status.name(),
    )
}

/// Print the specification of one target.
pub fn print_spec(target: Target, config: &Config) {
    print!("{}", spec_text(target, config));
}

/// Print the cached kernel reuse line.
///
/// The line names the cached kernel image path.
pub fn print_cached_kernel(kernel_artifact: &Path) {
    println!(
        "The build reuses the cached kernel image: {}",
        kernel_artifact.display()
    );
}

/// Print the cached bundle reuse line.
///
/// The line names the cached bundle blob path.
pub fn print_cached_bundle(blob: &Path) {
    println!("The build reuses the cached bundle: {}", blob.display());
}

/// Print the cached library lines.
///
/// The first line names the cached library path.
/// The second line gives the `CAKWE_LIBKRUNFW_BIN` setting for the library.
pub fn print_cached_library(library: &Path) {
    println!("The build reuses the cached library: {}", library.display());
    print_bundle_hint(library);
}

/// Print the built library lines.
///
/// The first line names the built library path.
/// The second line gives the `CAKWE_LIBKRUNFW_BIN` setting for the library.
pub fn print_built_library(library: &Path) {
    println!("The build made the library: {}", library.display());
    print_bundle_hint(library);
}

/// Print the bundled report line.
///
/// The line starts with the bundled marker.
pub fn print_bundled(report_line: &str) {
    println!("bundled {report_line}");
}

/// Print the bundle hint line for one library.
///
/// The line names the `CAKWE_LIBKRUNFW_BIN` setting.
fn print_bundle_hint(library: &Path) {
    println!(
        "Set CAKWE_LIBKRUNFW_BIN={} to bundle it.",
        library.display()
    );
}

#[cfg(test)]
mod tests {
    use super::{Args, CliError, check_prebuilt_library, parse_target, spec_text};
    use crate::config::{Config, ConfigError, load_config};
    use crate::target::Target;
    use clap::Parser;
    use std::path::PathBuf;

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    fn config_of(target: Target) -> Result<Config, ConfigError> {
        let driver = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        load_config(&driver, &driver.join("tests/data/versions.toml"), target)
    }

    fn temp_dir(label: &str) -> TestResult<PathBuf> {
        let dir = std::env::temp_dir().join(format!(
            "cakwe-libkrunfw-driver-cli-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn args_reads_a_target_name() -> TestResult<()> {
        let opts = Args::try_parse_from(["driver", "--target", "linux-aarch64"])?;
        assert_eq!(opts.target, Target::Aarch64_Linux);
        Ok(())
    }

    #[test]
    fn args_reads_a_rust_triple() -> TestResult<()> {
        let opts = Args::try_parse_from(["driver", "--target", "x86_64-unknown-linux-gnu"])?;
        assert_eq!(opts.target, Target::X86_64_Linux);
        Ok(())
    }

    #[test]
    fn args_reads_the_dirs_jobs_and_flags() -> TestResult<()> {
        let opts = Args::try_parse_from([
            "driver",
            "--target",
            "linux",
            "--driver-dir",
            "/tmp/driver",
            "--out-dir",
            "/tmp/out",
            "--libkrunfw-bin",
            "/tmp/libkrunfw.so",
            "--jobs",
            "7",
            "--force",
            "--print-spec",
        ])?;
        assert_eq!(opts.driver_dir, Some(PathBuf::from("/tmp/driver")));
        assert_eq!(opts.out_dir, Some(PathBuf::from("/tmp/out")));
        assert_eq!(opts.libkrunfw_bin, Some(PathBuf::from("/tmp/libkrunfw.so")));
        assert_eq!(opts.jobs, Some(7));
        assert!(opts.force);
        assert!(opts.print_spec);
        Ok(())
    }

    #[test]
    fn args_with_no_options_gives_the_defaults() -> TestResult<()> {
        let opts = Args::try_parse_from(["driver", "--target", "linux-aarch64"])?;
        assert_eq!(opts.out_dir, None);
        assert_eq!(opts.driver_dir, None);
        assert_eq!(opts.libkrunfw_bin, None);
        assert_eq!(opts.jobs, None);
        assert!(!opts.force);
        assert!(!opts.print_spec);
        Ok(())
    }

    #[test]
    fn args_rejects_an_unknown_target() {
        let result = Args::try_parse_from(["driver", "--target", "plan9"]);
        assert!(result.is_err(), "an unknown target must fail");
        if let Err(error) = result {
            let text = error.to_string();
            assert!(
                text.contains(
                    "the driver does not know the target `plan9`. \
                     Pass a known target name or a rust triple with --target."
                ),
                "message: {text}"
            );
        }
    }

    #[test]
    fn args_rejects_a_missing_target() {
        let result = Args::try_parse_from(["driver"]);
        assert!(result.is_err(), "a missing target must fail");
    }

    #[test]
    fn args_rejects_a_missing_value() {
        let result = Args::try_parse_from(["driver", "--target"]);
        assert!(result.is_err(), "a missing value must fail");
    }

    #[test]
    fn args_rejects_an_unknown_argument() {
        let result = Args::try_parse_from(["driver", "--target", "linux", "--frobnicate"]);
        assert!(result.is_err(), "an unknown argument must fail");
    }

    #[test]
    fn help_text_lists_every_option() {
        let result = Args::try_parse_from(["driver", "--help"]);
        assert!(result.is_err(), "--help must stop the parse");
        if let Err(error) = result {
            assert_eq!(error.kind(), clap::error::ErrorKind::DisplayHelp);
            let text = error.to_string();
            for option in [
                "--target",
                "--out-dir",
                "--driver-dir",
                "--libkrunfw-bin",
                "--jobs",
                "--force",
                "--print-spec",
                "--help",
            ] {
                assert!(
                    text.contains(option),
                    "help text must list {option}: {text}"
                );
            }
        }
    }

    #[test]
    fn check_prebuilt_library_accepts_a_file_with_bytes() -> TestResult<()> {
        let dir = temp_dir("prebuilt-good")?;
        let path = dir.join("libkrunfw.so");
        std::fs::write(&path, b"library bytes")?;
        check_prebuilt_library(&path)?;
        Ok(())
    }

    #[test]
    fn check_prebuilt_library_rejects_a_missing_file() -> TestResult<()> {
        let dir = temp_dir("prebuilt-missing")?;
        let path = dir.join("absent.so");
        let result = check_prebuilt_library(&path);
        assert!(result.is_err(), "a missing prebuilt library must fail");
        if let Err(error) = result {
            assert!(matches!(error, CliError::MissingPrebuiltLibrary { .. }));
        }
        Ok(())
    }

    #[test]
    fn check_prebuilt_library_rejects_an_empty_file() -> TestResult<()> {
        let dir = temp_dir("prebuilt-empty")?;
        let path = dir.join("empty.so");
        std::fs::write(&path, b"")?;
        let result = check_prebuilt_library(&path);
        assert!(result.is_err(), "an empty prebuilt library must fail");
        if let Err(error) = result {
            assert!(matches!(error, CliError::MissingPrebuiltLibrary { .. }));
        }
        Ok(())
    }

    #[test]
    fn check_prebuilt_library_rejects_a_directory() -> TestResult<()> {
        let dir = temp_dir("prebuilt-dir")?;
        let result = check_prebuilt_library(&dir);
        assert!(result.is_err(), "a directory must fail");
        if let Err(error) = result {
            assert!(matches!(error, CliError::MissingPrebuiltLibrary { .. }));
        }
        Ok(())
    }

    #[test]
    fn spec_text_matches_the_clang_output_for_linux_arm64() -> TestResult<()> {
        let target = Target::Aarch64_Linux;
        let config = config_of(target)?;
        let text = spec_text(target, &config);
        assert_eq!(
            text,
            "target:      linux_arm64\n\
             link target: aarch64-linux-gnu\n\
             kernel arch: arm64\n\
             bundle:      raw (65536-byte pages)\n\
             library:     libkrunfw.so.6\n\
             status:      tested\n\
             \n"
        );
        Ok(())
    }

    #[test]
    fn spec_text_shows_the_arch_for_linux_amd64() -> TestResult<()> {
        let target = Target::X86_64_Linux;
        let config = config_of(target)?;
        let text = spec_text(target, &config);
        assert!(text.contains("kernel arch: x86_64\n"), "text: {text}");
        assert!(text.contains("bundle:      elf (65536-byte pages)\n"));
        Ok(())
    }

    #[test]
    fn parse_target_message_matches_the_exact_text() {
        let result = parse_target("plan9");
        assert!(result.is_err(), "an unknown target must fail");
        if let Err(text) = result {
            assert_eq!(
                text,
                "the driver does not know the target `plan9`. \
                 Pass a known target name or a rust triple with --target."
            );
        }
    }

    #[test]
    fn missing_prebuilt_library_message_matches_the_exact_text() {
        let error = CliError::MissingPrebuiltLibrary {
            path: PathBuf::from("/tmp/libkrunfw.so"),
        };
        assert_eq!(error.name(), "MissingPrebuiltLibrary");
        assert_eq!(
            error.to_string(),
            "the prebuilt library `/tmp/libkrunfw.so` does not exist or holds no bytes. \
             Pass a libkrunfw shared library file with --libkrunfw-bin \
             or CAKWE_LIBKRUNFW_BIN."
        );
    }

    fn all_errors() -> Vec<CliError> {
        vec![
            CliError::InvalidNumber {
                value: "many".to_owned(),
            },
            CliError::MissingPrebuiltLibrary {
                path: PathBuf::from("/tmp/libkrunfw.so"),
            },
            CliError::DriverDirNotFound {
                root: PathBuf::from("/tmp"),
            },
        ]
    }

    #[test]
    fn cli_error_names_are_unique() {
        let errors = all_errors();
        for (index, error) in errors.iter().enumerate() {
            for earlier in &errors[..index] {
                assert_ne!(
                    error.name(),
                    earlier.name(),
                    "duplicate name {}",
                    error.name()
                );
            }
        }
    }

    #[test]
    fn cli_error_messages_hold_no_semicolon() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message for {} holds a semicolon: {message}",
                error.name()
            );
        }
    }

    #[test]
    fn cli_error_messages_end_with_a_period() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                message.ends_with('.'),
                "the message for {} must end with a period: {message}",
                error.name()
            );
        }
    }
}
