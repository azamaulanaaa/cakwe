//! Linker access for the clang toolkit.
//!
//! The linker builder holds the clang value and the link settings.
//! The builder defaults the target to the clang target.
//! The builder defaults the clang value to a fresh host clang value.
//! The builder defaults the kind to a shared library.
//! The built linker links the given sources in one clang invocation.
//! The clang triple and the per-target flag rules stay in code.
//! This module depends on the clang value and the target only.

use crate::clang::{Clang, ClangBuilder, ClangError, tool_available};
use crate::exec::{self, ExecError};
use crate::target::{Arch, Os, Target};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The kind of one link output.
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum LinkKind {
    /// A shared library with `-shared`.
    #[default]
    SharedLibrary,
    /// A dynamic library with `-dynamiclib`.
    DynamicLibrary,
    /// An executable with no kind flag.
    Executable,
}

impl LinkKind {
    /// Return the stable kind name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::SharedLibrary => "shared-library",
            Self::DynamicLibrary => "dynamic-library",
            Self::Executable => "executable",
        }
    }

    /// Read one kind from a name.
    ///
    /// The function returns `None` for a name outside the subset.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "shared-library" => Some(Self::SharedLibrary),
            "dynamic-library" => Some(Self::DynamicLibrary),
            "executable" => Some(Self::Executable),
            _ => None,
        }
    }
}

/// One error of the linker.
#[derive(Debug, thiserror::Error)]
pub enum LinkerError {
    /// The link step has no output name.
    #[error(
        "the link step has no output name. \
         Set the output name with the linker builder."
    )]
    MissingOutputName,
    /// The output name is not one plain file name.
    #[error(
        "the output name `{name}` is not one plain file name. \
         Pass one plain file name as the output name."
    )]
    InvalidOutputName {
        /// The output name value.
        name: String,
    },
    /// A clang error.
    #[error(transparent)]
    Clang(#[from] ClangError),
    /// A command execution error.
    #[error(transparent)]
    Exec(#[from] ExecError),
}

impl LinkerError {
    /// Return the stable error name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::MissingOutputName => "MissingOutputName",
            Self::InvalidOutputName { .. } => "InvalidOutputName",
            Self::Clang(error) => error.name(),
            Self::Exec(error) => error.name(),
        }
    }
}

const _: () = {
    const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<LinkerError>();
};

/// The builder of one [`Linker`].
///
/// The clang value defaults to a fresh host clang value.
/// The target defaults to the clang target.
/// The kind defaults to a shared library.
/// Each setter consumes the builder and returns it.
/// The last call to one setter wins.
#[derive(Clone, Debug, Default, Hash)]
pub struct LinkerBuilder {
    clang: Option<Clang>,
    target: Option<Target>,
    kind: LinkKind,
    output_name: Option<String>,
    soname: Option<String>,
    sources: Vec<PathBuf>,
    compile_args: Vec<String>,
    args: Vec<String>,
    gcc_dir: Option<String>,
}

impl LinkerBuilder {
    /// Build a linker builder with the default clang value and kind.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the clang value for the link.
    ///
    /// The default builds a host clang value.
    /// The last call wins.
    #[must_use]
    pub fn clang(mut self, clang: Clang) -> Self {
        self.clang = Some(clang);
        self
    }

    /// Set the link target.
    ///
    /// The default is the clang target.
    /// The last call wins.
    #[must_use]
    pub fn target(mut self, target: Target) -> Self {
        self.target = Some(target);
        self
    }

    /// Set the kind of the link output.
    ///
    /// The default is a shared library.
    /// The last call wins.
    #[must_use]
    pub fn kind(mut self, kind: LinkKind) -> Self {
        self.kind = kind;
        self
    }

    /// Set the output file name.
    ///
    /// The name must be one plain file name.
    /// The last call wins.
    #[must_use]
    pub fn output_name(mut self, output_name: impl Into<String>) -> Self {
        self.output_name = Some(output_name.into());
        self
    }

    /// Set the shared library soname.
    ///
    /// The default sets no soname.
    /// The last call wins.
    #[must_use]
    pub fn soname(mut self, soname: impl Into<String>) -> Self {
        self.soname = Some(soname.into());
        self
    }

    /// Set the source files for the link.
    ///
    /// The default holds no sources.
    /// The last call replaces the list.
    #[must_use]
    pub fn sources(mut self, sources: Vec<PathBuf>) -> Self {
        self.sources = sources;
        self
    }

    /// Set the compile arguments for the link invocation.
    ///
    /// The default holds no compile arguments.
    /// The last call replaces the list.
    #[must_use]
    pub fn compile_args(mut self, compile_args: Vec<String>) -> Self {
        self.compile_args = compile_args;
        self
    }

    /// Set the extra link arguments.
    ///
    /// The default holds no extra arguments.
    /// The soname argument is not in this list.
    /// The last call replaces the list.
    #[must_use]
    pub fn args(mut self, args: Vec<String>) -> Self {
        self.args = args;
        self
    }

    /// Set the GCC runtime directory for an aarch64 Linux link.
    ///
    /// The default probes the directory from the cross GCC tool.
    /// The last call wins.
    #[must_use]
    pub fn gcc_dir(mut self, gcc_dir: impl Into<String>) -> Self {
        self.gcc_dir = Some(gcc_dir.into());
        self
    }

    /// Build the linker.
    ///
    /// The function rejects a missing output name.
    /// The function rejects an output name with a directory segment.
    /// The function probes the GCC runtime directory for an aarch64 Linux
    /// target when the caller sets no directory.
    ///
    /// # Errors
    ///
    /// The function returns `MissingOutputName` with no output name.
    /// The function returns `InvalidOutputName` for a bad output name.
    /// The function returns `MissingTool` for a missing cross GCC tool.
    /// The function returns the clang error of a default clang build.
    pub fn build(self) -> Result<Linker, LinkerError> {
        let clang = match self.clang {
            Some(clang) => clang,
            None => ClangBuilder::new().build()?,
        };
        let target = self.target.unwrap_or_else(|| clang.target());
        let output_name = self.output_name.ok_or(LinkerError::MissingOutputName)?;
        validate_output_name(&output_name)?;
        let gcc_dir = if target == Target::new(Arch::Aarch64, Os::Linux) {
            match self.gcc_dir {
                Some(dir) => Some(dir),
                None => gcc_runtime_dir(&target)?,
            }
        } else {
            self.gcc_dir
        };
        Ok(Linker {
            clang,
            target,
            kind: self.kind,
            output_name,
            soname: self.soname,
            sources: self.sources,
            compile_args: self.compile_args,
            args: self.args,
            gcc_dir,
        })
    }
}

/// Return an error when `name` is not one plain file name.
fn validate_output_name(name: &str) -> Result<(), LinkerError> {
    let local = Path::new(name);
    let plain = !name.is_empty()
        && local.components().count() == 1
        && local.file_name().is_some_and(|file| file == name);
    if !plain {
        return Err(LinkerError::InvalidOutputName {
            name: name.to_owned(),
        });
    }
    Ok(())
}

/// One linker with fixed settings.
///
/// The linker holds the clang value and the link settings.
/// The link method takes the working directory it needs.
#[derive(Clone, Debug, Hash)]
pub struct Linker {
    clang: Clang,
    target: Target,
    kind: LinkKind,
    output_name: String,
    soname: Option<String>,
    sources: Vec<PathBuf>,
    compile_args: Vec<String>,
    args: Vec<String>,
    gcc_dir: Option<String>,
}

impl Linker {
    /// Return the clang value of this linker.
    #[must_use]
    pub fn clang(&self) -> &Clang {
        &self.clang
    }

    /// Return the link target.
    #[must_use]
    pub const fn target(&self) -> Target {
        self.target
    }

    /// Return the kind of the link output.
    #[must_use]
    pub const fn kind(&self) -> LinkKind {
        self.kind
    }

    /// Return the output file name.
    #[must_use]
    pub fn output_name(&self) -> &str {
        &self.output_name
    }

    /// Link the sources in `work_dir`.
    ///
    /// The output file lands in `work_dir` under the output name.
    /// The link runs in `work_dir`, so relative source paths and relative
    /// include paths resolve there.
    /// The function returns the output path.
    ///
    /// # Errors
    ///
    /// The function returns the error of the failed link command.
    pub fn link(&self, work_dir: &Path) -> Result<PathBuf, LinkerError> {
        let output = work_dir.join(&self.output_name);
        let argv = self.link_args(&output);
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        exec::run_in_dir(&refs, work_dir)?;
        Ok(output)
    }

    /// Return the clang link command for this linker.
    fn link_args(&self, output: &Path) -> Vec<String> {
        let mut args: Vec<String> = vec![
            self.clang.program().display().to_string(),
            format!("--target={}", self.target.clang_triple()),
        ];
        args.extend(self.compile_args.iter().cloned());
        // Per-target flag rules. An aarch64 Linux link needs the GCC cross
        // runtime directory. Windows links use LLD. macOS links use one
        // dynamic library flag. Other links keep the clang defaults.
        if self.target == Target::new(Arch::Aarch64, Os::Linux) {
            args.push("-fuse-ld=lld".to_owned());
            if let Some(dir) = &self.gcc_dir {
                args.push(format!("-B{dir}"));
            }
        } else if self.target.os() == Os::Windows {
            args.push("-fuse-ld=lld".to_owned());
        }
        match self.kind {
            LinkKind::SharedLibrary => {
                if self.target.os() == Os::Macos {
                    args.push("-dynamiclib".to_owned());
                } else {
                    args.push("-shared".to_owned());
                }
            }
            LinkKind::DynamicLibrary => args.push("-dynamiclib".to_owned()),
            LinkKind::Executable => {}
        }
        if let Some(soname) = &self.soname {
            args.push(format!("-Wl,-soname,{soname}"));
        }
        args.extend(self.args.iter().cloned());
        args.push("-o".to_owned());
        args.push(output.display().to_string());
        for source in &self.sources {
            args.push(source.display().to_string());
        }
        args
    }
}

/// Return the GCC runtime directory for `target`, if one is needed.
///
/// Only an aarch64 Linux target needs the directory.
/// The directory holds `crtbeginS.o` and the `libgcc` archives.
///
/// # Errors
///
/// The function returns `MissingTool` when the cross GCC tool is absent.
/// The function returns `MissingTool` when the tool names no object path.
pub fn gcc_runtime_dir(target: &Target) -> Result<Option<String>, ClangError> {
    if *target != Target::new(Arch::Aarch64, Os::Linux) {
        return Ok(None);
    }
    let tool = "aarch64-linux-gnu-gcc";
    if !tool_available(tool) {
        return Err(missing_aarch64_gcc());
    }
    let text = exec::run_capture(&[tool, "-print-file-name=crtbeginS.o"])?;
    gcc_lib_dir_from_crtbegin(&text)
        .map(Some)
        .ok_or_else(missing_aarch64_gcc)
}

/// Return the missing-tool error for the aarch64 cross GCC tool.
fn missing_aarch64_gcc() -> ClangError {
    ClangError::MissingTool {
        tool: "aarch64-linux-gnu-gcc".to_owned(),
        package: "gcc-aarch64-linux-gnu".to_owned(),
    }
}

/// Return the parent directory of one `crtbeginS.o` path.
///
/// The function returns `None` for a bare file name.
/// The function returns `None` for a path to another file.
fn gcc_lib_dir_from_crtbegin(text: &str) -> Option<String> {
    let path = Path::new(text.trim());
    if path.file_name().is_none_or(|name| name != "crtbeginS.o") {
        return None;
    }
    let parent = path.parent()?;
    if parent.as_os_str().is_empty() {
        return None;
    }
    Some(parent.display().to_string())
}

#[cfg(test)]
mod tests {
    use super::{LinkKind, LinkerBuilder, gcc_lib_dir_from_crtbegin, gcc_runtime_dir};
    use crate::clang::Clang;
    use crate::target::{Arch, Os, Target};
    use std::path::PathBuf;

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    fn linker_for(target: Target, output_name: &str) -> TestResult<super::Linker> {
        let clang = Clang::new("clang", target, "19.1.7");
        let mut builder = LinkerBuilder::new()
            .clang(clang)
            .output_name(output_name)
            .sources(vec![PathBuf::from("/tmp/out/foo.c")]);
        if target == Target::new(Arch::Aarch64, Os::Linux) {
            builder = builder.gcc_dir("/usr/lib/gcc-cross/aarch64-linux-gnu/14");
        }
        if output_name.ends_with(".so.6.0.0") {
            builder = builder.soname("libfoo.so.6");
        }
        Ok(builder.build()?)
    }

    fn args_of(target: Target, output_name: &str) -> TestResult<Vec<String>> {
        let linker = linker_for(target, output_name)?;
        let out = PathBuf::from("/tmp/out");
        Ok(linker.link_args(&out.join(output_name)))
    }

    #[test]
    fn link_args_for_windows_use_the_mingw_target() -> TestResult<()> {
        let args = args_of(Target::new(Arch::X86_64, Os::Windows), "libfoo.dll")?;
        assert_eq!(
            args,
            vec![
                "clang",
                "--target=x86_64-w64-mingw32",
                "-fuse-ld=lld",
                "-shared",
                "-o",
                "/tmp/out/libfoo.dll",
                "/tmp/out/foo.c",
            ]
        );
        Ok(())
    }

    #[test]
    fn link_args_for_macos_use_a_dynamiclib() -> TestResult<()> {
        let args = args_of(
            Target::new(Arch::Aarch64, Os::Macos),
            "libfoo-aarch64-macos.dylib",
        )?;
        assert_eq!(
            args,
            vec![
                "clang",
                "--target=arm64-apple-darwin",
                "-dynamiclib",
                "-o",
                "/tmp/out/libfoo-aarch64-macos.dylib",
                "/tmp/out/foo.c",
            ]
        );
        Ok(())
    }

    #[test]
    fn link_args_for_linux_amd64_use_a_shared_library() -> TestResult<()> {
        let args = args_of(Target::new(Arch::X86_64, Os::Linux), "libfoo.so.6.0.0")?;
        assert_eq!(
            args,
            vec![
                "clang",
                "--target=x86_64-linux-gnu",
                "-shared",
                "-Wl,-soname,libfoo.so.6",
                "-o",
                "/tmp/out/libfoo.so.6.0.0",
                "/tmp/out/foo.c",
            ]
        );
        Ok(())
    }

    #[test]
    fn link_args_for_linux_arm64_use_the_probed_gcc_dir() -> TestResult<()> {
        let args = args_of(
            Target::new(Arch::Aarch64, Os::Linux),
            "libfoo-aarch64-linux.so.6.0.0",
        )?;
        assert_eq!(
            args,
            vec![
                "clang",
                "--target=aarch64-linux-gnu",
                "-fuse-ld=lld",
                "-B/usr/lib/gcc-cross/aarch64-linux-gnu/14",
                "-shared",
                "-Wl,-soname,libfoo.so.6",
                "-o",
                "/tmp/out/libfoo-aarch64-linux.so.6.0.0",
                "/tmp/out/foo.c",
            ]
        );
        Ok(())
    }

    #[test]
    fn linker_builder_defaults_the_target_to_the_clang_target() -> TestResult<()> {
        let linker = linker_for(
            Target::new(Arch::Aarch64, Os::Linux),
            "libfoo-aarch64-linux.so.6.0.0",
        )?;
        assert_eq!(linker.target(), Target::new(Arch::Aarch64, Os::Linux));
        assert_eq!(linker.output_name(), "libfoo-aarch64-linux.so.6.0.0");
        assert_eq!(linker.kind(), LinkKind::SharedLibrary);
        Ok(())
    }

    #[test]
    fn linker_builder_rejects_a_missing_output_name() {
        let clang = Clang::new("clang", Target::new(Arch::X86_64, Os::Linux), "19.1.7");
        let result = LinkerBuilder::new().clang(clang).build();
        assert!(result.is_err(), "a missing output name must fail");
        if let Err(error) = result {
            assert_eq!(error.name(), "MissingOutputName");
            assert_eq!(
                error.to_string(),
                "the link step has no output name. \
                 Set the output name with the linker builder."
            );
        }
    }

    #[test]
    fn linker_builder_rejects_a_path_output_name() {
        let clang = Clang::new("clang", Target::new(Arch::X86_64, Os::Linux), "19.1.7");
        let result = LinkerBuilder::new()
            .clang(clang)
            .output_name("sub/libfoo.so")
            .build();
        assert!(result.is_err(), "a path output name must fail");
        if let Err(error) = result {
            assert_eq!(error.name(), "InvalidOutputName");
            assert!(
                error.to_string().contains("`sub/libfoo.so`"),
                "message: {error}"
            );
            assert!(!error.to_string().contains(';'), "message: {error}");
        }
    }

    #[test]
    fn gcc_runtime_dir_needs_no_probe_off_aarch64_linux() -> TestResult<()> {
        assert_eq!(
            gcc_runtime_dir(&Target::new(Arch::X86_64, Os::Linux))?,
            None
        );
        assert_eq!(
            gcc_runtime_dir(&Target::new(Arch::Aarch64, Os::Windows))?,
            None
        );
        Ok(())
    }

    #[test]
    fn gcc_lib_dir_from_crtbegin_reads_the_parent_directory() {
        assert_eq!(
            gcc_lib_dir_from_crtbegin("/usr/lib/gcc-cross/aarch64-linux-gnu/14/crtbeginS.o"),
            Some("/usr/lib/gcc-cross/aarch64-linux-gnu/14".to_owned())
        );
        assert_eq!(gcc_lib_dir_from_crtbegin("crtbeginS.o"), None);
        assert_eq!(gcc_lib_dir_from_crtbegin("/usr/lib/libgcc.a"), None);
    }
}
