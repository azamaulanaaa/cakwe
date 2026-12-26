//! Shared Kbuild command and environment setup for the driver and build script.
//!
//! The module builds the explicit Kbuild arguments.
//! The module clears the host environment and keeps three allowlisted values.
//! The module checks the host build tools that Kbuild needs.
//! The module owns the expected kernel image hash warning.

use crate::target::{KBUILD_BUILD_HOST, KBUILD_BUILD_USER, KBUILD_TIMESTAMP};
use cakwe_clang::{ClangError, ExecError, LlvmTools, check_tool, run_logged_env_cleared};
use std::path::Path;

/// The fallback parallel job count when the CPU count is unavailable.
pub(crate) const DEFAULT_JOBS: usize = 4;

/// Return the default parallel job count.
///
/// The count is the CPU count.
/// The count is [`DEFAULT_JOBS`] when the CPU count is unavailable.
pub(crate) fn default_jobs() -> usize {
    std::thread::available_parallelism().map_or(DEFAULT_JOBS, |count| count.get())
}

/// The explicit values one Kbuild run needs.
pub(crate) struct KbuildSettings<'a> {
    /// The Kbuild `ARCH` value.
    pub(crate) arch: &'a str,
    /// The Kbuild `CROSS_COMPILE` prefix.
    pub(crate) cross_compile: &'a str,
    /// The parallel job count.
    pub(crate) jobs: usize,
    /// The clang program for `CC` and `HOSTCC`.
    pub(crate) clang_program: &'a Path,
    /// The resolved LLVM tools.
    pub(crate) tools: &'a LlvmTools,
}

/// Return the explicit Kbuild arguments for one kernel tree.
///
/// The arguments name the kernel tree, the architecture, the toolchain,
/// the fixed build identity, and the job count.
pub(crate) fn make_args(settings: &KbuildSettings<'_>, kernel_dir: &Path) -> Vec<String> {
    let clang = settings.clang_program.display().to_string();
    vec![
        "make".to_owned(),
        "-C".to_owned(),
        kernel_dir.display().to_string(),
        format!("ARCH={}", settings.arch),
        "LLVM=1".to_owned(),
        format!("CROSS_COMPILE={}", settings.cross_compile),
        format!("-j{}", settings.jobs),
        format!("CC={clang}"),
        format!("HOSTCC={clang}"),
        format!("LD={}", settings.tools.ld()),
        format!("AR={}", settings.tools.ar()),
        format!("NM={}", settings.tools.nm()),
        format!("OBJCOPY={}", settings.tools.objcopy()),
        format!("OBJDUMP={}", settings.tools.objdump()),
        format!("READELF={}", settings.tools.readelf()),
        format!("STRIP={}", settings.tools.strip()),
        format!("KBUILD_BUILD_TIMESTAMP={KBUILD_TIMESTAMP}"),
        format!("KBUILD_BUILD_USER={KBUILD_BUILD_USER}"),
        format!("KBUILD_BUILD_HOST={KBUILD_BUILD_HOST}"),
    ]
}

/// Return the explicit Kbuild arguments for `olddefconfig`.
pub(crate) fn olddefconfig_args(settings: &KbuildSettings<'_>, kernel_dir: &Path) -> Vec<String> {
    let mut args = make_args(settings, kernel_dir);
    args.push("olddefconfig".to_owned());
    args
}

/// Return the cleared environment allowlist for Kbuild.
///
/// Only `PATH`, `PKG_CONFIG_PATH`, and `LD_LIBRARY_PATH` cross into Kbuild.
pub(crate) fn environment() -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = Vec::new();
    if let Some(path) = std::env::var_os("PATH") {
        env.push(("PATH".to_owned(), path.to_string_lossy().into_owned()));
    }
    if let Some(path) = std::env::var_os("PKG_CONFIG_PATH").filter(|path| !path.is_empty()) {
        let value = path.to_string_lossy().into_owned();
        env.push(("PKG_CONFIG_PATH".to_owned(), value));
    }
    if let Some(path) = std::env::var_os("LD_LIBRARY_PATH").filter(|path| !path.is_empty()) {
        let value = path.to_string_lossy().into_owned();
        env.push(("LD_LIBRARY_PATH".to_owned(), value));
    }
    env
}

/// Run one Kbuild command with the cleared environment allowlist.
pub(crate) fn run_build_step(
    argv: &[String],
    log_path: &Path,
    env: &[(String, String)],
) -> Result<(), ExecError> {
    let arg_refs: Vec<&str> = argv.iter().map(String::as_str).collect();
    let env_refs: Vec<(&str, &str)> = env
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    run_logged_env_cleared(&arg_refs, log_path, &env_refs)
}

/// Require the host build tools that Kbuild needs beside the LLVM tools.
///
/// The binutils operations Kbuild needs come from the LLVM tool set.
/// Only the host-side build tools are checked here.
///
/// # Errors
///
/// The function returns `MissingTool` for the first missing tool.
pub(crate) fn require_build_tools() -> Result<(), ClangError> {
    for tool in ["make", "tar", "xz", "bc", "bison", "flex", "perl"] {
        check_tool(tool)?;
    }
    Ok(())
}

/// Return the expected-hash warning for one kernel image hash.
///
/// The function returns `None` with no expected hash.
/// The function returns `None` for a hash match.
/// The function returns one warning text for a hash mismatch.
///
/// The warning states the actual hash and the expected hash.
/// The warning states whether the toolchain changed.
/// A toolchain change is a benign upgrade candidate.
/// An unchanged toolchain with a drifted hash is a stamp escape.
/// The warning states the fix in each case.
/// The caller passes normalized actual and expected tool versions.
/// Each normalized version is the extracted `X.Y.Z` text.
pub(crate) fn expected_kernel_image_warning(
    actual: &str,
    expected: Option<&str>,
    expected_clang_version: Option<&str>,
    expected_lld_version: Option<&str>,
    actual_clang_version: &str,
    actual_lld_version: &str,
) -> Option<String> {
    let expected = expected?;
    if expected == actual {
        return None;
    }
    let clang_changed = expected_clang_version.is_some_and(|want| want != actual_clang_version);
    let lld_changed = expected_lld_version.is_some_and(|want| want != actual_lld_version);
    let mut warning = format!(
        "Warning: the kernel image hash `{actual}` does not match the expected hash `{expected}`. "
    );
    if clang_changed || lld_changed {
        warning.push_str("The toolchain changed. ");
        if let Some(want) = expected_clang_version {
            warning.push_str(&format!(
                "The expected clang version is `{want}`. \
                 The actual clang version is `{actual_clang_version}`. "
            ));
        }
        if let Some(want) = expected_lld_version {
            warning.push_str(&format!(
                "The expected LLD version is `{want}`. \
                 The actual LLD version is `{actual_lld_version}`. "
            ));
        }
        warning.push_str(
            "Review the new toolchain output. \
             If the change is intentional, update [expected] kernel_image_sha256, clang_version, and lld_version \
             in the target config file after you review the change.",
        );
    } else {
        warning.push_str(
            "The toolchain is unchanged. \
             Something escaped the cache stamp. \
             A tool, source, or config input changed without a stamp change. \
             Review the change. \
             If the change is intentional, set [expected] kernel_image_sha256 to the actual hash \
             in the target config file.",
        );
    }
    Some(warning)
}

#[cfg(test)]
mod tests {
    use super::{KbuildSettings, make_args, olddefconfig_args};
    use cakwe_clang::LlvmTools;
    use std::path::Path;

    fn tools() -> LlvmTools {
        LlvmTools::new(
            "ld.lld",
            "llvm-ar",
            "llvm-nm",
            "llvm-objcopy",
            "llvm-objdump",
            "llvm-readelf",
            "llvm-strip",
            "19.1.7",
        )
    }

    #[test]
    fn make_args_name_every_explicit_kbuild_input() {
        let tools = tools();
        let settings = KbuildSettings {
            arch: "arm64",
            cross_compile: "aarch64-linux-gnu-",
            jobs: 7,
            clang_program: Path::new("/usr/bin/clang"),
            tools: &tools,
        };
        let args = make_args(&settings, Path::new("/tmp/kernel"));
        assert_eq!(args[0], "make");
        assert_eq!(args[1], "-C");
        assert_eq!(args[2], "/tmp/kernel");
        for expected in [
            "ARCH=arm64",
            "LLVM=1",
            "CROSS_COMPILE=aarch64-linux-gnu-",
            "-j7",
            "CC=/usr/bin/clang",
            "HOSTCC=/usr/bin/clang",
            "LD=ld.lld",
            "AR=llvm-ar",
            "NM=llvm-nm",
            "OBJCOPY=llvm-objcopy",
            "OBJDUMP=llvm-objdump",
            "READELF=llvm-readelf",
            "STRIP=llvm-strip",
            "KBUILD_BUILD_TIMESTAMP=Wed Nov 25 03:57:23 PM CET 2026",
            "KBUILD_BUILD_USER=root",
            "KBUILD_BUILD_HOST=libkrunfw",
        ] {
            assert!(
                args.iter().any(|arg| arg == expected),
                "the arguments must hold `{expected}`: {args:?}"
            );
        }
    }

    #[test]
    fn olddefconfig_appends_the_target() {
        let tools = tools();
        let settings = KbuildSettings {
            arch: "x86_64",
            cross_compile: "x86_64-linux-gnu-",
            jobs: 2,
            clang_program: Path::new("/usr/bin/clang"),
            tools: &tools,
        };
        let args = olddefconfig_args(&settings, Path::new("/tmp/kernel"));
        assert_eq!(args.last().map(String::as_str), Some("olddefconfig"));
    }
}
