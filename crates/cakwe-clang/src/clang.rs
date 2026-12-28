//! Clang access for the cakwe-clang helper.
//!
//! The clang builder resolves the clang program.
//! The builder defaults the target to the build host target.
//! The builder defaults the program to the first clang name on PATH.
//! Callers set the target and the program only to change a default.
//! The built clang value answers the program, the target, and the version.
//! The linker and other builders read those answers.
//! This module also resolves the LLVM tools that Kbuild needs beside clang.
//! The module depends on the target tags only.
//! The module reads no driver config.

use crate::exec::{self, ExecError};
use crate::target::{Os, Target};
use std::path::{Path, PathBuf};

/// One error of the clang access.
#[derive(Debug, thiserror::Error)]
pub enum ClangError {
    /// A required tool is not available.
    #[error(
        "the build cannot find `{tool}`. \
         Install `{package}` and run the build again."
    )]
    MissingTool {
        /// The tool name that the build needs.
        tool: String,
        /// The package or install source that provides the tool.
        package: String,
    },
    /// A macOS library build runs on a non-macOS host.
    #[error(
        "a macOS library build needs a macOS host. \
         Run the build on a macOS host."
    )]
    MacosBuildNeedsMacosHost,
    /// The build cannot tell the host target.
    #[error(
        "the host `{host}` is not a known build host. \
         Set the target explicitly with the clang builder."
    )]
    HostTargetUnknown {
        /// The host architecture and operating system text.
        host: String,
    },
    /// A command execution error.
    #[error(transparent)]
    Exec(#[from] ExecError),
}

impl ClangError {
    /// Return the stable error name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::MissingTool { .. } => "MissingTool",
            Self::MacosBuildNeedsMacosHost => "MacosBuildNeedsMacosHost",
            Self::HostTargetUnknown { .. } => "HostTargetUnknown",
            Self::Exec(error) => error.name(),
        }
    }
}

const _: () = {
    const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<ClangError>();
};

/// The builder of one [`Clang`].
///
/// The target defaults to the build host target.
/// The program defaults to the first clang name on PATH.
/// Each setter consumes the builder and returns it.
/// The last call to one setter wins.
#[derive(Clone, Debug, Default, Hash, PartialEq, Eq)]
pub struct ClangBuilder {
    target: Option<Target>,
    program: Option<PathBuf>,
}

impl ClangBuilder {
    /// Build a clang builder with the default target and program.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the clang target.
    ///
    /// The default is the build host target.
    /// The last call wins.
    #[must_use]
    pub fn target(mut self, target: Target) -> Self {
        self.target = Some(target);
        self
    }

    /// Set the clang program.
    ///
    /// The default resolves the name `clang` on PATH.
    /// A versioned name such as `clang-19` works when the plain name is absent.
    /// A path with a directory separator must name an executable file.
    /// The last call wins.
    #[must_use]
    pub fn program(mut self, program: impl Into<PathBuf>) -> Self {
        self.program = Some(program.into());
        self
    }

    /// Build the clang value.
    ///
    /// The function resolves the target and the program.
    /// The function rejects a macOS target on a non-macOS host.
    /// The function captures the normalized clang version.
    ///
    /// # Errors
    ///
    /// The function returns `HostTargetUnknown` when no target is set and
    /// the host target is outside the matrix.
    /// The function returns `MacosBuildNeedsMacosHost` for a macOS target on
    /// another host.
    /// The function returns `MissingTool` for a missing clang program.
    /// The function returns the command error of the version probe.
    pub fn build(self) -> Result<Clang, ClangError> {
        let target = match self.target {
            Some(target) => target,
            None => Target::host().ok_or_else(|| ClangError::HostTargetUnknown {
                host: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
            })?,
        };
        // A macOS link needs a macOS host and its SDK.
        // The check runs before the program resolution.
        if target.os() == Os::Macos && std::env::consts::OS != "macos" {
            return Err(ClangError::MacosBuildNeedsMacosHost);
        }
        let program = resolve_program(self.program)?;
        let program_text = program.display().to_string();
        let version = normalized_tool_version(&exec::run_capture(&[&program_text, "--version"])?);
        Ok(Clang {
            program,
            target,
            version,
        })
    }
}

/// One resolved clang program with one target.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct Clang {
    program: PathBuf,
    target: Target,
    version: String,
}

impl Clang {
    /// Return the clang program path or name.
    #[must_use]
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Return the clang target.
    #[must_use]
    pub const fn target(&self) -> Target {
        self.target
    }

    /// Return the normalized clang version.
    ///
    /// The version is the first `X.Y.Z` text from the first line of the
    /// `clang --version` output.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Compile one source file to one object file.
    ///
    /// The function runs clang with the target preset and `-c`.
    /// The caller passes compile arguments such as defines and includes.
    ///
    /// # Errors
    ///
    /// The function returns the command error of a failed compile.
    pub fn compile(&self, source: &Path, output: &Path, args: &[String]) -> Result<(), ExecError> {
        let mut argv: Vec<String> = vec![
            self.program.display().to_string(),
            format!("--target={}", self.target.clang_triple()),
        ];
        if let Some(sysroot) = mingw_sysroot_for(self.target) {
            argv.push(format!("--sysroot={}", sysroot.display()));
        }
        argv.push("-c".to_owned());
        argv.extend(args.iter().cloned());
        argv.push("-o".to_owned());
        argv.push(output.display().to_string());
        argv.push(source.display().to_string());
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        exec::run(&refs)
    }

    /// Build one clang value from its parts.
    ///
    /// The constructor runs no tool check and no version probe.
    /// Callers that resolve the program themselves use this value.
    #[allow(dead_code)]
    pub(crate) fn new(
        program: impl Into<PathBuf>,
        target: Target,
        version: impl Into<String>,
    ) -> Self {
        Self {
            program: program.into(),
            target,
            version: version.into(),
        }
    }
}

/// Return the MinGW sysroot path for one Windows target, when one exists.
///
/// A Debian clang finds the directory by default.
/// A conda clang needs the explicit `--sysroot` argument.
/// The function returns `None` for a non-Windows target.
/// The function returns `None` when the directory holds no includes.
pub(crate) fn mingw_sysroot_for(target: Target) -> Option<PathBuf> {
    if target.os() != Os::Windows {
        return None;
    }
    let root = PathBuf::from("/usr/x86_64-w64-mingw32");
    if root.join("include").is_dir() {
        Some(root)
    } else {
        None
    }
}

/// Return the MinGW gcc library directory for one Windows target, when one exists.
///
/// The directory holds `libgcc.a` and `libgcc_s.a`.
/// A Debian clang finds the directory by default.
/// A conda clang needs the explicit `-B` and `-L` arguments.
/// The function returns `None` for a non-Windows target.
/// The function returns `None` when no version directory holds `libgcc.a`.
pub(crate) fn mingw_gcc_lib_dir_for(target: Target) -> Option<PathBuf> {
    if target.os() != Os::Windows {
        return None;
    }
    let root = PathBuf::from("/usr/lib/gcc/x86_64-w64-mingw32");
    let entries = std::fs::read_dir(&root).ok()?;
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.join("libgcc.a").is_file())
        .collect();
    dirs.sort();
    dirs.pop()
}

/// Resolve the clang program from the builder value.
fn resolve_program(program: Option<PathBuf>) -> Result<PathBuf, ClangError> {
    let Some(program) = program else {
        return resolve_tool_name("clang", tool_available).map(PathBuf::from);
    };
    let is_path = program.components().count() > 1;
    if is_path {
        if is_executable(&program) {
            return Ok(program);
        }
        return Err(ClangError::MissingTool {
            tool: program.display().to_string(),
            package: "clang".to_owned(),
        });
    }
    let name = program.display().to_string();
    resolve_tool_name(&name, tool_available).map(PathBuf::from)
}

/// Return true when `tool` resolves to an executable file.
///
/// A name with a slash must be an executable file.
/// A bare name must resolve on PATH.
pub(crate) fn tool_available(tool: &str) -> bool {
    if tool.contains('/') {
        return is_executable(Path::new(tool));
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = if dir.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            dir
        };
        if is_executable(&candidate.join(tool)) {
            return true;
        }
    }
    false
}

/// Return true when `path` is an executable file.
fn is_executable(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        return metadata.permissions().mode() & 0o111 != 0;
    }
    #[allow(unreachable_code)]
    true
}

/// Check one tool by name or by path.
///
/// The function probes the file system.
/// A name with a slash must be an executable file.
/// A bare name must resolve on PATH.
///
/// # Errors
///
/// The function returns `MissingTool` when the tool is unavailable.
/// The error names the tool as its own apt package.
pub fn check_tool(tool: &str) -> Result<(), ClangError> {
    if tool_available(tool) {
        return Ok(());
    }
    Err(ClangError::MissingTool {
        tool: tool.to_owned(),
        package: tool.to_owned(),
    })
}

/// Return the apt package that provides one LLVM tool.
fn llvm_package(tool: &str) -> &'static str {
    match tool {
        "clang" => "clang",
        "ld.lld" => "lld",
        _ => "llvm",
    }
}

/// Resolve one tool name.
///
/// An unprefixed name wins when present.
/// A versioned name wins next, such as `clang-19` or `ld.lld-19`.
///
/// # Errors
///
/// The function returns `MissingTool` with the unprefixed name.
/// The error names the apt package that provides the tool.
fn resolve_tool_name(name: &str, available: impl Fn(&str) -> bool) -> Result<String, ClangError> {
    let mut candidates: Vec<String> = vec![name.to_owned()];
    for version in [19_u32, 20, 21, 18, 17] {
        candidates.push(format!("{name}-{version}"));
    }
    for candidate in &candidates {
        if available(candidate) {
            return Ok(candidate.clone());
        }
    }
    Err(ClangError::MissingTool {
        tool: name.to_owned(),
        package: llvm_package(name).to_owned(),
    })
}

/// Return the normalized tool version of one version output text.
///
/// The function reads the first line.
/// The function trims the first line.
/// The function returns the first `X.Y.Z` text in the trimmed line.
/// The function returns the trimmed line with no `X.Y.Z` text.
/// The whole-line fallback is intentional.
/// A changed fallback text changes the stamp, so the build
/// rebuilds in the safe direction.
#[must_use]
pub fn normalized_tool_version(output: &str) -> String {
    let first = output.lines().next().unwrap_or("").trim();
    let bytes = first.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if !bytes[index].is_ascii_digit() {
            index += 1;
            continue;
        }
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index < bytes.len() && bytes[index] == b'.' {
            index += 1;
            let second_start = index;
            while index < bytes.len() && bytes[index].is_ascii_digit() {
                index += 1;
            }
            if index > second_start && index < bytes.len() && bytes[index] == b'.' {
                index += 1;
                let third_start = index;
                while index < bytes.len() && bytes[index].is_ascii_digit() {
                    index += 1;
                }
                if index > third_start {
                    return first[start..index].to_owned();
                }
            }
        }
        index = start + 1;
    }
    first.to_owned()
}

/// The LLVM tools that Kbuild needs beside clang.
///
/// The struct holds the linker and the binutils replacements.
/// The struct holds the normalized LLD version.
/// Clang itself lives in [`Clang`].
/// Callers pass each name to their build system.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct LlvmTools {
    ld: String,
    ar: String,
    nm: String,
    objcopy: String,
    objdump: String,
    readelf: String,
    strip: String,
    ld_version: String,
}

impl LlvmTools {
    /// Resolve the LLVM tools on the build host.
    ///
    /// An unprefixed name wins when present.
    /// A versioned name wins next, such as `ld.lld-19`.
    /// The host arch does not change the tool names.
    /// The function captures the normalized LLD version.
    ///
    /// # Errors
    ///
    /// The function returns `MissingTool` for the first missing tool.
    /// The error names the apt package that provides the tool.
    /// The function returns the command error of the version probe.
    pub fn resolve() -> Result<Self, ClangError> {
        let mut tools = resolve_llvm_tools(tool_available)?;
        tools.ld_version = normalized_tool_version(&exec::run_capture(&[&tools.ld, "--version"])?);
        Ok(tools)
    }

    /// Return the linker name.
    #[must_use]
    pub fn ld(&self) -> &str {
        &self.ld
    }

    /// Return the archiver name.
    #[must_use]
    pub fn ar(&self) -> &str {
        &self.ar
    }

    /// Return the symbol lister name.
    #[must_use]
    pub fn nm(&self) -> &str {
        &self.nm
    }

    /// Return the object copy name.
    #[must_use]
    pub fn objcopy(&self) -> &str {
        &self.objcopy
    }

    /// Return the object dump name.
    #[must_use]
    pub fn objdump(&self) -> &str {
        &self.objdump
    }

    /// Return the ELF reader name.
    #[must_use]
    pub fn readelf(&self) -> &str {
        &self.readelf
    }

    /// Return the strip name.
    #[must_use]
    pub fn strip(&self) -> &str {
        &self.strip
    }

    /// Return the normalized LLD version.
    ///
    /// The version is the first `X.Y.Z` text from the first line of the
    /// `ld.lld --version` output when [`LlvmTools::resolve`] captured it.
    #[must_use]
    pub fn ld_version(&self) -> &str {
        &self.ld_version
    }

    /// Build one tool set from names and one LLD version.
    #[expect(
        clippy::too_many_arguments,
        reason = "tool names are a flat list with no grouping type"
    )]
    pub fn new(
        ld: &str,
        ar: &str,
        nm: &str,
        objcopy: &str,
        objdump: &str,
        readelf: &str,
        strip: &str,
        ld_version: &str,
    ) -> Self {
        Self {
            ld: ld.to_owned(),
            ar: ar.to_owned(),
            nm: nm.to_owned(),
            objcopy: objcopy.to_owned(),
            objdump: objdump.to_owned(),
            readelf: readelf.to_owned(),
            strip: strip.to_owned(),
            ld_version: ld_version.to_owned(),
        }
    }
}

/// Resolve the seven LLVM tools beside clang.
///
/// # Errors
///
/// The function returns `MissingTool` for the first missing tool.
fn resolve_llvm_tools(available: impl Fn(&str) -> bool) -> Result<LlvmTools, ClangError> {
    Ok(LlvmTools {
        ld: resolve_tool_name("ld.lld", &available)?,
        ar: resolve_tool_name("llvm-ar", &available)?,
        nm: resolve_tool_name("llvm-nm", &available)?,
        objcopy: resolve_tool_name("llvm-objcopy", &available)?,
        objdump: resolve_tool_name("llvm-objdump", &available)?,
        readelf: resolve_tool_name("llvm-readelf", &available)?,
        strip: resolve_tool_name("llvm-strip", &available)?,
        ld_version: String::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::{ClangBuilder, ClangError, LlvmTools, normalized_tool_version, resolve_llvm_tools};
    use crate::exec::ExecError;
    use crate::target::{Arch, Os, Target};

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    #[test]
    fn normalized_tool_version_extracts_the_debian_clang_version() {
        assert_eq!(
            normalized_tool_version("Debian clang version 19.1.7 (3+b1)\ntarget: x86_64\n"),
            "19.1.7"
        );
    }

    #[test]
    fn normalized_tool_version_extracts_the_upstream_clang_version() {
        assert_eq!(normalized_tool_version("clang version 20.1.0"), "20.1.0");
    }

    #[test]
    fn normalized_tool_version_extracts_the_debian_lld_version() {
        assert_eq!(
            normalized_tool_version("Debian LLD 19.1.7 (compatible with GNU linkers)"),
            "19.1.7"
        );
    }

    #[test]
    fn normalized_tool_version_returns_the_trimmed_first_line_with_no_version() {
        assert_eq!(
            normalized_tool_version("  some tool version  \nsecond line 20.1.0\n"),
            "some tool version"
        );
        assert_eq!(normalized_tool_version(""), "");
        assert_eq!(normalized_tool_version("  \n20.1.0\n"), "");
    }

    #[test]
    fn resolve_llvm_tools_prefers_the_unprefixed_names() -> TestResult<()> {
        let tools = resolve_llvm_tools(|name| {
            [
                "ld.lld",
                "llvm-ar",
                "llvm-nm",
                "llvm-objcopy",
                "llvm-objdump",
                "llvm-readelf",
                "llvm-strip",
            ]
            .contains(&name)
        })?;
        assert_eq!(tools.ld(), "ld.lld");
        assert_eq!(tools.strip(), "llvm-strip");
        Ok(())
    }

    #[test]
    fn resolve_llvm_tools_falls_back_to_versioned_names() -> TestResult<()> {
        let versioned = [
            "ld.lld-19",
            "llvm-ar-19",
            "llvm-nm-19",
            "llvm-objcopy-19",
            "llvm-objdump-19",
            "llvm-readelf-19",
            "llvm-strip-19",
        ];
        let tools = resolve_llvm_tools(|name| versioned.contains(&name))?;
        assert_eq!(tools.ld(), "ld.lld-19");
        Ok(())
    }

    #[test]
    fn resolve_llvm_tools_reports_the_first_missing_tool() {
        let result = resolve_llvm_tools(|_| false);
        assert!(result.is_err(), "a missing ld.lld must fail");
        if let Err(error) = result {
            assert!(matches!(error, ClangError::MissingTool { .. }));
            assert!(error.to_string().contains("`ld.lld`"), "message: {error}");
            assert!(
                error
                    .to_string()
                    .contains("Install `lld` and run the build again."),
                "message: {error}"
            );
        }
    }

    #[test]
    fn clang_builder_defaults_to_no_target_and_no_program() {
        let builder = ClangBuilder::new();
        assert_eq!(builder.target, None);
        assert_eq!(builder.program, None);
    }

    #[test]
    fn clang_builder_target_setter_keeps_the_last_call() {
        let builder = ClangBuilder::new()
            .target(Target::new(Arch::X86_64, Os::Linux))
            .target(Target::new(Arch::Aarch64, Os::Linux));
        assert_eq!(builder.target, Some(Target::new(Arch::Aarch64, Os::Linux)));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn clang_builder_rejects_a_macos_target_on_this_host() {
        let result = ClangBuilder::new()
            .target(Target::new(Arch::Aarch64, Os::Macos))
            .build();
        assert!(result.is_err(), "a macOS target on this host must fail");
        if let Err(error) = result {
            assert!(matches!(error, ClangError::MacosBuildNeedsMacosHost));
            assert_eq!(error.name(), "MacosBuildNeedsMacosHost");
            assert_eq!(
                error.to_string(),
                "a macOS library build needs a macOS host. Run the build on a macOS host."
            );
        }
    }

    #[test]
    fn missing_tool_message_states_the_fix() {
        let error = ClangError::MissingTool {
            tool: "ld.lld".to_owned(),
            package: "lld".to_owned(),
        };
        assert_eq!(
            error.to_string(),
            "the build cannot find `ld.lld`. \
             Install `lld` and run the build again."
        );
    }

    fn test_io_error() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::NotFound, "test error")
    }

    fn all_errors() -> Vec<ClangError> {
        vec![
            ClangError::MissingTool {
                tool: "ld.lld".to_owned(),
                package: "lld".to_owned(),
            },
            ClangError::MacosBuildNeedsMacosHost,
            ClangError::HostTargetUnknown {
                host: "riscv64-freebsd".to_owned(),
            },
            ClangError::Exec(ExecError::CommandFailed {
                program: "clang".to_owned(),
                status: "exit status: 2".to_owned(),
            }),
            ClangError::Exec(ExecError::StartCommand {
                program: "clang".to_owned(),
                source: test_io_error(),
            }),
        ]
    }

    #[test]
    fn clang_error_names_are_unique() {
        let errors = all_errors();
        for (index, error) in errors.iter().enumerate() {
            for earlier in &errors[..index] {
                assert_ne!(
                    error.name(),
                    earlier.name(),
                    "duplicate name {} for {} and {}",
                    error.name(),
                    error.name(),
                    earlier.name()
                );
            }
        }
    }

    #[test]
    fn clang_error_messages_hold_no_semicolon() {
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
    fn llvm_tools_hold_names_and_the_ld_version() {
        let tools = LlvmTools::new(
            "ld.lld",
            "llvm-ar",
            "llvm-nm",
            "llvm-objcopy",
            "llvm-objdump",
            "llvm-readelf",
            "llvm-strip",
            "19.1.7",
        );
        assert_eq!(tools.ld(), "ld.lld");
        assert_eq!(tools.strip(), "llvm-strip");
        assert_eq!(tools.ld_version(), "19.1.7");
    }
}
