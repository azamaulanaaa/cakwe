//! Cross-target unwinder support for static aarch64 GNU binaries.
//!
//! Compiler-rt provides the compiler builtins and the C runtime startup
//! objects for an aarch64 Linux target.
//! Compiler-rt does not provide the `_Unwind_*` unwinder entry points.
//! Static glibc links against those entry points.
//! This module builds a small static libunwind archive for the target.
//! It prepares a compatibility directory for the `-lgcc`, `-lgcc_eh`,
//! and `-lgcc_s` link arguments.
//!
//! The build downloads the pinned source tarball through [`crate::downloader::Downloader`].
//! The build runs the upstream configure script with a clang wrapper.
//! The build runs `make` for the source library.
//! The compatibility directory holds:
//!
//! - `libunwind.a`: the static unwinder archive.
//! - `libgcc_eh.a`: a copy of `libunwind.a`.
//! - `libgcc.a`: a copy of the target compiler-rt builtins archive.
//! - `libgcc_s.so`: a linker script that combines the unwinder and builtins.
//!
//! The module reads no driver config.
//!
//! The [`UnwindError`] messages state one lowercase problem with no trailing
//! period. A wrapped error keeps the message of the wrapped error.

use crate::clang::{Clang, ClangError, LlvmTools, tool_available};
use crate::downloader::{DownloaderBuilder, DownloaderError};
use crate::exec::{self, ExecError};
use crate::linker::aarch64_runtime_dir;
use crate::target::{Arch, Os, Target};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The pinned libunwind release version.
const LIBUNWIND_VERSION: &str = "1.8.3";
/// The pinned libunwind release tarball URL.
const LIBUNWIND_URL: &str =
    "https://github.com/libunwind/libunwind/releases/download/v1.8.3/libunwind-1.8.3.tar.gz";
/// The pinned SHA-256 of the libunwind release tarball.
const LIBUNWIND_SHA256: &str = "be30d910e67f58d82e753231f1357f326a1a088acf126b21ff77e60aab19b90b";
/// The interval between attempts to acquire the unwinder work-directory lock.
const LOCK_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// The maximum number of parallel jobs for the libunwind build.
const MAX_BUILD_JOBS: usize = 8;
/// The fallback job count when the build cannot query the CPU count.
const DEFAULT_BUILD_JOBS: usize = 4;

/// One error of the cross unwinder preparation.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UnwindError {
    /// A clang access error.
    #[error(transparent)]
    Clang(#[from] ClangError),
    /// A download error.
    #[error(transparent)]
    Download(#[from] DownloaderError),
    /// A process execution error.
    #[error(transparent)]
    Exec(#[from] ExecError),
    /// A file system error.
    #[error("the build cannot access `{path}`: {source}")]
    Io {
        /// The path that failed.
        path: PathBuf,
        /// The OS error.
        #[source]
        source: std::io::Error,
    },
    /// The target does not use the cross unwinder path.
    #[error("the target `{0}` does not use the aarch64 unwinder build")]
    UnsupportedTarget(String),
    /// A required built artifact is missing.
    #[error("the aarch64 unwinder build did not produce `{0}`")]
    MissingArtifact(PathBuf),
    /// No ranlib tool is available.
    #[error("the build cannot find `llvm-ranlib` or `ranlib`")]
    MissingRanlib,
}

impl UnwindError {
    /// Return the stable error code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Clang(_) => "clang.clang",
            Self::Download(_) => "clang.download",
            Self::Exec(_) => "clang.exec",
            Self::Io { .. } => "clang.io",
            Self::UnsupportedTarget(_) => "clang.unsupported_target",
            Self::MissingArtifact(_) => "clang.missing_artifact",
            Self::MissingRanlib => "clang.missing_ranlib",
        }
    }
}

const _: () = {
    const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<UnwindError>();
};

/// Prepare one aarch64 Linux unwinder compatibility directory.
///
/// The function uses the runtime resource directory and sysroot that
/// [`aarch64_runtime_dir`] finds for the target.
/// The function returns the compatibility directory.
/// The caller adds the directory to the linker search path.
/// A matching cached directory returns without rebuilding.
///
/// # Errors
///
/// The function returns `UnsupportedTarget` for a target outside aarch64 Linux.
/// The function returns a clang error when the runtime or sysroot is missing.
/// The function returns an LLVM tool error when a tool is missing.
/// The function returns `Download` when the libunwind download fails.
/// The function returns `Exec` when configure or make fails.
/// The function returns `Io` when a source or cache file operation fails.
/// The function returns `MissingArtifact` when the build result is absent.
/// The function returns `MissingRanlib` when no ranlib tool is available.
pub fn prepare_unwind(
    clang: &Clang,
    target: &Target,
    work_dir: &Path,
) -> Result<PathBuf, UnwindError> {
    if *target != Target::new(Arch::Aarch64, Os::Linux) {
        return Err(UnwindError::UnsupportedTarget(target.clang_triple()));
    }
    let runtime = aarch64_runtime_dir(clang)?;
    let tools = LlvmTools::resolve()?;
    let ranlib = resolve_ranlib().ok_or(UnwindError::MissingRanlib)?;
    let compatibility_dir = work_dir.join("compatibility");
    let stamp_path = work_dir.join("stamp");
    let stamp = format!(
        "{LIBUNWIND_VERSION}\n{LIBUNWIND_SHA256}\n{}\n{}\n",
        runtime.resource_dir(),
        runtime.sysroot().unwrap_or(""),
    );
    if stamp_matches(&stamp_path, &stamp) && compatibility_complete(&compatibility_dir) {
        return Ok(compatibility_dir);
    }

    create_dir_all(work_dir)?;
    let Some(_lock) = acquire_lock(work_dir, &stamp_path, &stamp, &compatibility_dir)? else {
        return Ok(compatibility_dir);
    };
    if stamp_matches(&stamp_path, &stamp) && compatibility_complete(&compatibility_dir) {
        return Ok(compatibility_dir);
    }
    let tarball = work_dir.join(format!("libunwind-{LIBUNWIND_VERSION}.tar.gz"));
    let downloader = DownloaderBuilder::new().build()?;
    downloader.ensure_tarball(&tarball, LIBUNWIND_URL, LIBUNWIND_SHA256)?;

    let source_root = work_dir.join("source");
    remove_dir_all_if_exists(&source_root)?;
    remove_dir_all_if_exists(&compatibility_dir)?;

    let file = std::fs::File::open(&tarball).map_err(|source| UnwindError::Io {
        path: tarball.clone(),
        source,
    })?;
    let decoder = flate2::read::GzDecoder::new(file);
    let mut archive = tar::Archive::new(decoder);
    archive.set_preserve_permissions(true);
    archive
        .unpack(&source_root)
        .map_err(|source| UnwindError::Io {
            path: source_root.clone(),
            source,
        })?;
    let source_dir = source_root.join(format!("libunwind-{LIBUNWIND_VERSION}"));

    let cc_wrapper = work_dir.join("configure-clang");
    let script = configure_wrapper(
        clang,
        target,
        runtime.resource_dir(),
        runtime.sysroot(),
        tools.ld(),
    );
    write_script(&cc_wrapper, &script)?;

    let prefix = work_dir.join("install");
    let configure_args = vec![
        "sh".to_owned(),
        "./configure".to_owned(),
        "--host=aarch64-linux-gnu".to_owned(),
        format!("--prefix={}", prefix.display()),
        "--enable-static".to_owned(),
        "--disable-shared".to_owned(),
        "--enable-cxx-exceptions".to_owned(),
        "--disable-coredump".to_owned(),
        "--disable-documentation".to_owned(),
        "--disable-tests".to_owned(),
        format!("CC={}", cc_wrapper.display()),
        format!("AR={}", tools.ar()),
        format!("RANLIB={ranlib}"),
        "CFLAGS=-O2 -fPIC".to_owned(),
    ];
    let configure_refs: Vec<&str> = configure_args.iter().map(String::as_str).collect();
    exec::run_in_dir(&configure_refs, &source_dir)?;

    let jobs_arg = format!("-j{}", jobs_count());
    exec::run_in_dir(&["make", "-C", "src", &jobs_arg], &source_dir)?;

    let built_unwind = source_dir.join("src/.libs/libunwind.a");
    if !built_unwind.is_file() {
        return Err(UnwindError::MissingArtifact(built_unwind));
    }
    let builtins =
        Path::new(runtime.resource_dir()).join("lib/linux/libclang_rt.builtins-aarch64.a");
    if !builtins.is_file() {
        return Err(UnwindError::MissingArtifact(builtins));
    }

    create_dir_all(&compatibility_dir)?;
    let compatibility_unwind = compatibility_dir.join("libunwind.a");
    let compatibility_gcc = compatibility_dir.join("libgcc.a");
    let compatibility_eh = compatibility_dir.join("libgcc_eh.a");
    copy_file(&built_unwind, &compatibility_unwind)?;
    copy_file(&built_unwind, &compatibility_eh)?;
    copy_file(&builtins, &compatibility_gcc)?;

    let unwind_abs =
        std::fs::canonicalize(&compatibility_unwind).map_err(|source| UnwindError::Io {
            path: compatibility_unwind.clone(),
            source,
        })?;
    let gcc_abs = std::fs::canonicalize(&compatibility_gcc).map_err(|source| UnwindError::Io {
        path: compatibility_gcc.clone(),
        source,
    })?;
    let script_text = format!(
        "INPUT(\"{}\" \"{}\")\n",
        unwind_abs.display(),
        gcc_abs.display()
    );
    let gcc_s = compatibility_dir.join("libgcc_s.so");
    std::fs::write(&gcc_s, script_text).map_err(|source| UnwindError::Io {
        path: gcc_s,
        source,
    })?;

    std::fs::write(&stamp_path, stamp).map_err(|source| UnwindError::Io {
        path: stamp_path,
        source,
    })?;
    Ok(compatibility_dir)
}

/// One lock guard for the unwinder work directory.
struct LockGuard(PathBuf);

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.0);
    }
}

/// Acquire the shared unwinder work-directory lock, or reuse a finished cache.
fn acquire_lock(
    work_dir: &Path,
    stamp_path: &Path,
    stamp: &str,
    compatibility_dir: &Path,
) -> Result<Option<LockGuard>, UnwindError> {
    let lock_dir = work_dir.join(".lock");
    loop {
        match std::fs::create_dir(&lock_dir) {
            Ok(()) => return Ok(Some(LockGuard(lock_dir))),
            Err(source) if source.kind() == std::io::ErrorKind::AlreadyExists => {
                if stamp_matches(stamp_path, stamp) && compatibility_complete(compatibility_dir) {
                    return Ok(None);
                }
                std::thread::sleep(LOCK_POLL_INTERVAL);
            }
            Err(source) => {
                return Err(UnwindError::Io {
                    path: lock_dir,
                    source,
                });
            }
        }
    }
}

/// Return true when `stamp_path` holds exactly `stamp`.
fn stamp_matches(stamp_path: &Path, stamp: &str) -> bool {
    std::fs::read_to_string(stamp_path).is_ok_and(|text| text == stamp)
}

/// Return true when every file in the compatibility directory exists.
fn compatibility_complete(compatibility_dir: &Path) -> bool {
    ["libunwind.a", "libgcc.a", "libgcc_eh.a", "libgcc_s.so"]
        .iter()
        .all(|name| compatibility_dir.join(name).is_file())
}

/// Return the jobs count for the libunwind build.
fn jobs_count() -> usize {
    if let Ok(value) = std::env::var("JOBS")
        && let Ok(jobs) = value.parse::<usize>()
        && jobs > 0
    {
        return jobs.min(MAX_BUILD_JOBS);
    }
    std::thread::available_parallelism()
        .map(|jobs| jobs.get().min(MAX_BUILD_JOBS))
        .unwrap_or(DEFAULT_BUILD_JOBS)
}

/// Resolve one ranlib command name.
fn resolve_ranlib() -> Option<String> {
    let mut candidates = vec!["llvm-ranlib".to_owned()];
    for version in [19_u32, 20, 21, 18, 17] {
        candidates.push(format!("llvm-ranlib-{version}"));
    }
    candidates.push("ranlib".to_owned());
    candidates.into_iter().find(|name| tool_available(name))
}

/// Return the clang wrapper for the libunwind configure script.
fn configure_wrapper(
    clang: &Clang,
    target: &Target,
    resource_dir: &str,
    sysroot: Option<&str>,
    ld: &str,
) -> String {
    let sysroot_arg = sysroot
        .map(|value| format!(" --sysroot={}", shell_quote(value)))
        .unwrap_or_default();
    format!(
        "#!/bin/sh\nexec {} --target={} {} -resource-dir={} --rtlib=compiler-rt -fuse-ld=lld --ld-path={} \"$@\"\n",
        shell_quote(&clang.program().display().to_string()),
        shell_quote(&target.clang_triple()),
        sysroot_arg,
        shell_quote(resource_dir),
        shell_quote(ld),
    )
}

/// Write one executable script.
fn write_script(path: &Path, text: &str) -> Result<(), UnwindError> {
    std::fs::write(path, text).map_err(|source| UnwindError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(path)
            .map_err(|source| UnwindError::Io {
                path: path.to_path_buf(),
                source,
            })?
            .permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(path, permissions).map_err(|source| UnwindError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

/// Create one directory and its parents.
fn create_dir_all(path: &Path) -> Result<(), UnwindError> {
    std::fs::create_dir_all(path).map_err(|source| UnwindError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Remove one directory when it exists.
fn remove_dir_all_if_exists(path: &Path) -> Result<(), UnwindError> {
    if !path.exists() {
        return Ok(());
    }
    std::fs::remove_dir_all(path).map_err(|source| UnwindError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Copy one file.
fn copy_file(from: &Path, to: &Path) -> Result<(), UnwindError> {
    std::fs::copy(from, to).map_err(|source| UnwindError::Io {
        path: to.to_path_buf(),
        source,
    })?;
    Ok(())
}

/// Return one shell-quoted string.
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::{UnwindError, shell_quote};
    use crate::clang::ClangError;
    use crate::downloader::DownloaderError;
    use crate::exec::ExecError;
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    fn test_io_error() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::NotFound, "test error")
    }

    fn all_errors() -> Vec<UnwindError> {
        vec![
            UnwindError::Clang(ClangError::MissingTool {
                tool: "clang".to_owned(),
                package: "clang".to_owned(),
            }),
            UnwindError::Download(DownloaderError::InvalidTimeout { seconds: 0 }),
            UnwindError::Exec(ExecError::CommandFailed {
                program: "make".to_owned(),
                status: "exit status: 2".to_owned(),
            }),
            UnwindError::Io {
                path: PathBuf::from("/tmp/unwind"),
                source: test_io_error(),
            },
            UnwindError::UnsupportedTarget("x86_64-unknown-linux-gnu".to_owned()),
            UnwindError::MissingArtifact(PathBuf::from("/tmp/libunwind.a")),
            UnwindError::MissingRanlib,
        ]
    }

    #[test]
    fn error_codes_are_unique() {
        let errors = all_errors();
        let codes: BTreeSet<_> = errors.iter().map(UnwindError::code).collect();
        assert_eq!(codes.len(), errors.len(), "each error code must be unique");
    }

    #[test]
    fn error_messages_have_no_semicolon() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message for {} holds a semicolon: {message}",
                error.code()
            );
        }
    }

    #[test]
    fn own_error_messages_match_the_exact_text() {
        let io_error = UnwindError::Io {
            path: PathBuf::from("/tmp/unwind"),
            source: test_io_error(),
        };
        assert_eq!(
            io_error.to_string(),
            "the build cannot access `/tmp/unwind`: test error",
            "the io message must state the path and cause"
        );
        assert_eq!(
            UnwindError::UnsupportedTarget("x86_64-unknown-linux-gnu".to_owned()).to_string(),
            "the target `x86_64-unknown-linux-gnu` does not use the aarch64 unwinder build",
            "the unsupported target message must name the target"
        );
        assert_eq!(
            UnwindError::MissingArtifact(PathBuf::from("/tmp/libunwind.a")).to_string(),
            "the aarch64 unwinder build did not produce `/tmp/libunwind.a`",
            "the missing artifact message must name the path"
        );
        assert_eq!(
            UnwindError::MissingRanlib.to_string(),
            "the build cannot find `llvm-ranlib` or `ranlib`",
            "the ranlib message must name the tools"
        );
    }

    #[test]
    fn shell_quote_wraps_plain_paths() {
        assert_eq!(
            shell_quote("/tmp/tool"),
            "'/tmp/tool'",
            "a plain path must be quoted"
        );
        assert_eq!(
            shell_quote("/tmp/a b"),
            "'/tmp/a b'",
            "a path with a space must be quoted"
        );
        assert_eq!(
            shell_quote("/tmp/a'b"),
            "'/tmp/a'\\''b'",
            "a quote in a path must be escaped"
        );
    }
}
