//! Linker access for the cakwe-clang helper.
//!
//! The linker builder holds the clang value and the link settings.
//! The builder defaults the target to the clang target.
//! The builder defaults the clang value to a fresh host clang value.
//! The builder defaults the kind to a shared library.
//! The built linker links the given sources in one clang invocation.
//! The clang triple and the per-target flag rules stay in code.
//! This module depends on the clang value and the target only.

use crate::clang::{Clang, ClangBuilder, ClangError, mingw_gcc_lib_dir_for, mingw_sysroot_for};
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

/// The compiler-rt runtime directory for one aarch64 Linux link.
///
/// The resource directory holds the clang headers and the aarch64
/// compiler-rt builtins and startup objects.
/// The sysroot value holds the cross sysroot path for a conda sysroot
/// install. Other installs set no sysroot value.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct RuntimeDir {
    resource_dir: String,
    sysroot: Option<String>,
}

impl RuntimeDir {
    /// Create a runtime directory from its parts.
    #[must_use]
    pub fn new(resource_dir: impl Into<String>, sysroot: Option<String>) -> Self {
        Self {
            resource_dir: resource_dir.into(),
            sysroot,
        }
    }

    /// Return the clang resource directory.
    #[must_use]
    pub fn resource_dir(&self) -> &str {
        &self.resource_dir
    }

    /// Return the cross sysroot path, when the install sets one.
    #[must_use]
    pub fn sysroot(&self) -> Option<&str> {
        self.sysroot.as_deref()
    }
}

/// One error of the linker.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LinkerError {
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
/// The output name is a required parameter of [`LinkerBuilder::resolve`].
#[derive(Clone, Debug, Default, Hash)]
pub struct LinkerBuilder {
    clang: Option<Clang>,
    target: Option<Target>,
    kind: LinkKind,
    soname: Option<String>,
    sources: Vec<PathBuf>,
    compile_args: Vec<String>,
    args: Vec<String>,
    runtime_dir: Option<RuntimeDir>,
}

impl LinkerBuilder {
    /// Create a linker builder with the default clang value and kind.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the clang value for the link.
    ///
    /// The default resolves a host clang value.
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

    /// Set the runtime directory for an aarch64 Linux link.
    ///
    /// The default probes the directory from the clang query.
    /// The probe then searches the known install locations.
    /// The last call wins.
    #[must_use]
    pub fn runtime_dir(mut self, runtime_dir: RuntimeDir) -> Self {
        self.runtime_dir = Some(runtime_dir);
        self
    }

    /// Resolve the linker.
    ///
    /// The method takes the output file name as a required parameter.
    /// The name must be one plain file name.
    /// The function rejects an output name with a directory segment.
    /// The function resolves the host clang value and runs `clang --version`
    /// when the caller sets no clang value.
    /// The function probes the runtime directory for an aarch64 Linux
    /// target when the caller sets no directory. The probe runs
    /// `clang -print-resource-dir` and reads the filesystem.
    ///
    /// # Errors
    ///
    /// The function returns `InvalidOutputName` for a bad output name.
    /// The function returns `MissingTool` for a missing compiler-rt
    /// runtime or a missing cross sysroot.
    /// The function returns the clang error of a default clang resolve.
    pub fn resolve(self, output_name: impl Into<String>) -> Result<Linker, LinkerError> {
        let clang = match self.clang {
            Some(clang) => clang,
            None => ClangBuilder::new().resolve()?,
        };
        let target = self.target.unwrap_or_else(|| clang.target());
        let output_name = output_name.into();
        validate_output_name(&output_name)?;
        let runtime_dir = if target == Target::new(Arch::Aarch64, Os::Linux) {
            match self.runtime_dir {
                Some(dir) => Some(dir),
                None => runtime_dir(&clang, &target)?,
            }
        } else {
            self.runtime_dir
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
            runtime_dir,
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
    runtime_dir: Option<RuntimeDir>,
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
        let mut args: Vec<String> = vec![self.clang.program().display().to_string()];
        // A native link takes no `--target` argument. The clang default
        // triple already names the host. An explicit native triple can
        // select a broken toolchain candidate in a conda clang install.
        // A cross link always passes the target argument.
        if Target::host() != Some(self.target) {
            args.push(format!("--target={}", self.target.clang_triple()));
        }
        args.extend(self.compile_args.iter().cloned());
        // Per-target flag rules. An aarch64 Linux link uses compiler-rt
        // from the resource directory and the cross sysroot when set.
        // Windows links use LLD. macOS links use one dynamic library flag.
        // Other links keep the clang defaults.
        if self.target == Target::new(Arch::Aarch64, Os::Linux) {
            args.push("-fuse-ld=lld".to_owned());
            if let Some(runtime) = &self.runtime_dir {
                if let Some(sysroot) = runtime.sysroot() {
                    args.push(format!("--sysroot={sysroot}"));
                }
                args.push(format!("-resource-dir={}", runtime.resource_dir()));
                args.push("--rtlib=compiler-rt".to_owned());
            }
        } else if self.target.os() == Os::Windows {
            if let Some(sysroot) = mingw_sysroot_for(self.target) {
                args.push(format!("--sysroot={}", sysroot.display()));
            }
            args.push("-fuse-ld=lld".to_owned());
            if let Some(lib_dir) = mingw_gcc_lib_dir_for(self.target) {
                args.push(format!("-B{}", lib_dir.display()));
                args.push(format!("-L{}", lib_dir.display()));
            }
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

/// Return the compiler-rt runtime directory for `target`, if one is needed.
///
/// Only an aarch64 Linux target needs the directory.
/// The directory holds `libclang_rt.builtins-aarch64.a` and the
/// compiler-rt aarch64 startup objects.
/// The function asks clang for its resource directory first.
/// The function then searches the known install locations.
/// A conda sysroot package gives the `--sysroot` value when present.
///
/// # Errors
///
/// The function returns `MissingTool` when no install holds the
/// aarch64 compiler-rt runtime or a cross sysroot.
pub fn runtime_dir(clang: &Clang, target: &Target) -> Result<Option<RuntimeDir>, ClangError> {
    if *target != Target::new(Arch::Aarch64, Os::Linux) {
        return Ok(None);
    }
    aarch64_runtime_dir(clang).map(Some)
}

/// Return the required compiler-rt runtime directory for an aarch64 Linux target.
///
/// The function asks clang for its resource directory first.
/// The function then searches the known install locations.
/// A conda sysroot package gives the `--sysroot` value when present.
///
/// # Errors
///
/// The function returns `MissingTool` when no install holds the
/// aarch64 compiler-rt runtime or a cross sysroot.
pub fn aarch64_runtime_dir(clang: &Clang) -> Result<RuntimeDir, ClangError> {
    let resource_dir = find_resource_dir(clang).ok_or_else(missing_runtime_dir)?;
    let sysroot = find_sysroot();
    if sysroot.is_none() && !host_is_aarch64() && !debian_aarch64_sysroot_exists() {
        return Err(missing_sysroot());
    }
    Ok(RuntimeDir::new(
        resource_dir.display().to_string(),
        sysroot.map(|path| path.display().to_string()),
    ))
}

/// Return true when the build host is an aarch64 Linux host.
fn host_is_aarch64() -> bool {
    Target::host().is_some_and(|host| host.arch() == Arch::Aarch64 && host.os() == Os::Linux)
}

/// Return true when the Debian aarch64 cross sysroot is installed.
fn debian_aarch64_sysroot_exists() -> bool {
    Path::new("/usr/aarch64-linux-gnu/include/stdio.h").is_file()
        || Path::new("/usr/aarch64-linux-gnu/lib/libc.so").exists()
}

/// Return the clang resource directory that holds the aarch64 runtime.
fn find_resource_dir(clang: &Clang) -> Option<PathBuf> {
    let program = clang.program().display().to_string();
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(text) = exec::run_capture(&[&program, "-print-resource-dir"]) {
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            candidates.push(PathBuf::from(trimmed));
        }
    }
    if let Some(prefix) = clang.program().parent().and_then(Path::parent) {
        candidates.extend(resource_dirs_under(&prefix.join("lib/clang")));
    }
    if let Some(data_dir) = mise_data_dir() {
        for install in ["conda-compiler-rt-linux-aarch64", "conda-clang"] {
            let root = data_dir.join("installs").join(install);
            let Ok(entries) = std::fs::read_dir(root) else {
                continue;
            };
            for entry in entries.flatten() {
                candidates.extend(resource_dirs_under(&entry.path().join("lib/clang")));
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir("/usr/lib") {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with("llvm-") {
                candidates.extend(resource_dirs_under(&entry.path().join("lib/clang")));
            }
        }
    }
    let mut matching: Vec<PathBuf> = candidates
        .into_iter()
        .filter(|dir| has_aarch64_compiler_rt(dir))
        .collect();
    if matching.is_empty() {
        return None;
    }
    matching.sort();
    let major = clang.version().split('.').next().unwrap_or("");
    if let Some(dir) = matching
        .iter()
        .rev()
        .find(|dir| dir.file_name().and_then(|name| name.to_str()) == Some(major))
    {
        return Some(dir.clone());
    }
    matching.pop()
}

/// Return the immediate subdirectories of one clang resource root.
fn resource_dirs_under(root: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect()
}

/// Return true when `dir` holds the aarch64 compiler-rt runtime files.
fn has_aarch64_compiler_rt(dir: &Path) -> bool {
    let linux = dir.join("lib/linux");
    linux.join("libclang_rt.builtins-aarch64.a").is_file()
        && linux.join("clang_rt.crtbegin-aarch64.o").is_file()
        && linux.join("clang_rt.crtend-aarch64.o").is_file()
}

/// Return the conda aarch64 sysroot path, when installed.
fn find_sysroot() -> Option<PathBuf> {
    let data_dir = mise_data_dir()?;
    let root = data_dir.join("installs/conda-sysroot-linux-aarch64");
    let entries = std::fs::read_dir(root).ok()?;
    let mut candidates: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let sysroot = entry.path().join("aarch64-conda-linux-gnu/sysroot");
        if sysroot.join("usr/include/stdio.h").is_file() && sysroot.join("lib64/libc.a").exists() {
            candidates.push(sysroot);
        }
    }
    candidates.sort();
    candidates.pop()
}

/// Return the mise data directory, when the process can tell it.
fn mise_data_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("MISE_DATA_DIR")
        && !dir.is_empty()
    {
        return Some(PathBuf::from(dir));
    }
    let home = std::env::var_os("HOME")?;
    if home.is_empty() {
        return None;
    }
    Some(PathBuf::from(home).join(".local/share/mise"))
}

/// Return the missing-tool error for the aarch64 compiler-rt runtime.
fn missing_runtime_dir() -> ClangError {
    ClangError::MissingTool {
        tool: "libclang_rt.builtins-aarch64.a".to_owned(),
        package: "conda:compiler-rt_linux-aarch64 or libclang-rt-dev".to_owned(),
    }
}

/// Return the missing-tool error for the aarch64 cross sysroot.
fn missing_sysroot() -> ClangError {
    ClangError::MissingTool {
        tool: "aarch64-linux-gnu sysroot".to_owned(),
        package: "conda:sysroot_linux-aarch64 or libc6-dev-arm64-cross".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        LinkKind, LinkerBuilder, LinkerError, RuntimeDir, has_aarch64_compiler_rt,
        missing_runtime_dir, missing_sysroot, resource_dirs_under, runtime_dir,
    };
    use crate::clang::Clang;
    use crate::target::{Arch, Os, Target};
    use std::path::PathBuf;

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    fn linker_for(target: Target, output_name: &str) -> TestResult<super::Linker> {
        let clang = Clang::new("clang", target, "19.1.7");
        let mut builder = LinkerBuilder::new()
            .clang(clang)
            .sources(vec![PathBuf::from("/tmp/out/foo.c")]);
        if target == Target::new(Arch::Aarch64, Os::Linux) {
            builder = builder.runtime_dir(RuntimeDir::new(
                "/opt/clang/19",
                Some("/opt/sysroot".to_owned()),
            ));
        }
        if output_name.ends_with(".so.6.0.0") {
            builder = builder.soname("libfoo.so.6");
        }
        Ok(builder.resolve(output_name)?)
    }

    fn args_of(target: Target, output_name: &str) -> TestResult<Vec<String>> {
        let linker = linker_for(target, output_name)?;
        let out = PathBuf::from("/tmp/out");
        Ok(linker.link_args(&out.join(output_name)))
    }

    #[test]
    fn link_args_for_windows_use_the_mingw_target() -> TestResult<()> {
        let args = args_of(Target::new(Arch::X86_64, Os::Windows), "libfoo.dll")?;
        let mut expected = vec!["clang".to_owned(), "--target=x86_64-w64-mingw32".to_owned()];
        if std::path::Path::new("/usr/x86_64-w64-mingw32/include").is_dir() {
            expected.push("--sysroot=/usr/x86_64-w64-mingw32".to_owned());
        }
        expected.push("-fuse-ld=lld".to_owned());
        let gcc_root = std::path::Path::new("/usr/lib/gcc/x86_64-w64-mingw32");
        if let Ok(entries) = std::fs::read_dir(gcc_root) {
            let mut dirs: Vec<std::path::PathBuf> = entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.join("libgcc.a").is_file())
                .collect();
            dirs.sort();
            if let Some(dir) = dirs.pop() {
                expected.push(format!("-B{}", dir.display()));
                expected.push(format!("-L{}", dir.display()));
            }
        }
        expected.extend(
            ["-shared", "-o", "/tmp/out/libfoo.dll", "/tmp/out/foo.c"]
                .iter()
                .map(|arg| arg.to_string()),
        );
        assert_eq!(args, expected);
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
    fn link_args_for_linux_arm64_use_the_probed_runtime_dir() -> TestResult<()> {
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
                "--sysroot=/opt/sysroot",
                "-resource-dir=/opt/clang/19",
                "--rtlib=compiler-rt",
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
    fn linker_builder_rejects_a_path_output_name() {
        let clang = Clang::new("clang", Target::new(Arch::X86_64, Os::Linux), "19.1.7");
        let result = LinkerBuilder::new().clang(clang).resolve("sub/libfoo.so");
        assert!(result.is_err(), "a path output name must fail");
        if let Err(error) = result {
            assert!(matches!(error, LinkerError::InvalidOutputName { .. }));
            assert!(
                error.to_string().contains("`sub/libfoo.so`"),
                "message: {error}"
            );
            assert!(!error.to_string().contains(';'), "message: {error}");
        }
    }

    #[test]
    fn linker_builder_rejects_an_empty_output_name() {
        let clang = Clang::new("clang", Target::new(Arch::X86_64, Os::Linux), "19.1.7");
        let result = LinkerBuilder::new().clang(clang).resolve("");
        assert!(result.is_err(), "an empty output name must fail");
        if let Err(error) = result {
            assert!(matches!(error, LinkerError::InvalidOutputName { .. }));
            assert!(!error.to_string().contains(';'), "message: {error}");
        }
    }

    #[test]
    fn runtime_dir_needs_no_probe_off_aarch64_linux() -> TestResult<()> {
        let x86 = Clang::new("clang", Target::new(Arch::X86_64, Os::Linux), "19.1.7");
        assert_eq!(
            runtime_dir(&x86, &Target::new(Arch::X86_64, Os::Linux))?,
            None
        );
        let windows = Clang::new("clang", Target::new(Arch::Aarch64, Os::Windows), "19.1.7");
        assert_eq!(
            runtime_dir(&windows, &Target::new(Arch::Aarch64, Os::Windows))?,
            None
        );
        Ok(())
    }

    #[test]
    fn has_aarch64_compiler_rt_requires_the_three_runtime_files() -> TestResult<()> {
        let root = std::env::temp_dir().join(format!(
            "cakwe-clang-linker-compiler-rt-{}",
            std::process::id()
        ));
        let linux = root.join("lib/linux");
        std::fs::create_dir_all(&linux)?;
        std::fs::write(linux.join("libclang_rt.builtins-aarch64.a"), b"")?;
        std::fs::write(linux.join("clang_rt.crtbegin-aarch64.o"), b"")?;
        assert!(
            !has_aarch64_compiler_rt(&root),
            "the runtime must need all three files"
        );
        std::fs::write(linux.join("clang_rt.crtend-aarch64.o"), b"")?;
        assert!(
            has_aarch64_compiler_rt(&root),
            "the runtime must accept the three files"
        );
        Ok(())
    }

    #[test]
    fn resource_dirs_under_reads_the_version_directories() -> TestResult<()> {
        let root = std::env::temp_dir().join(format!(
            "cakwe-clang-linker-resource-root-{}",
            std::process::id()
        ));
        let version = root.join("19");
        std::fs::create_dir_all(&version)?;
        std::fs::write(root.join("not-a-directory"), b"")?;
        let found = resource_dirs_under(&root);
        assert_eq!(found, vec![version], "the search must find the version dir");
        Ok(())
    }

    #[test]
    fn missing_runtime_messages_name_the_install_source() {
        assert_eq!(
            missing_runtime_dir().to_string(),
            "the build cannot find `libclang_rt.builtins-aarch64.a`. \
             Install `conda:compiler-rt_linux-aarch64 or libclang-rt-dev` and run the build again.",
            "the runtime message must name the tool and install source"
        );
        assert_eq!(
            missing_sysroot().to_string(),
            "the build cannot find `aarch64-linux-gnu sysroot`. \
             Install `conda:sysroot_linux-aarch64 or libc6-dev-arm64-cross` and run the build again.",
            "the sysroot message must name the requirement and install source"
        );
    }
}

#[cfg(test)]
mod error_tests {
    use super::LinkerError;
    use crate::clang::ClangError;
    use crate::exec::ExecError;

    fn all_errors() -> Vec<LinkerError> {
        vec![
            LinkerError::InvalidOutputName {
                name: "sub/libfoo.so".to_owned(),
            },
            LinkerError::Clang(ClangError::MacosBuildNeedsMacosHost),
            LinkerError::Exec(ExecError::CommandFailed {
                program: "clang".to_owned(),
                status: "exit status: 1".to_owned(),
            }),
        ]
    }

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<LinkerError>();
    }

    #[test]
    fn all_errors_covers_each_variant() {
        assert_eq!(all_errors().len(), 3);
    }

    #[test]
    fn messages_have_no_semicolon() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
        }
    }

    #[test]
    fn invalid_output_name_states_the_fix() {
        let error = LinkerError::InvalidOutputName {
            name: "sub/libfoo.so".to_owned(),
        };
        assert_eq!(
            error.to_string(),
            "the output name `sub/libfoo.so` is not one plain file name. \
             Pass one plain file name as the output name."
        );
    }
}
