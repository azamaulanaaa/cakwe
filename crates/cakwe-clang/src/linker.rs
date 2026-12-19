//! Linker access for the clang toolkit.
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

/// The runtime directory for one aarch64 Linux link.
///
/// The library directory holds `crtbeginS.o` and the `libgcc` archives.
/// The sysroot value holds the cross sysroot path for a conda cross install.
/// Other installs set no sysroot value.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct RuntimeDir {
    lib_dir: String,
    sysroot: Option<String>,
}

impl RuntimeDir {
    /// Create a runtime directory from its parts.
    #[must_use]
    pub fn new(lib_dir: impl Into<String>, sysroot: Option<String>) -> Self {
        Self {
            lib_dir: lib_dir.into(),
            sysroot,
        }
    }

    /// Return the runtime library directory.
    #[must_use]
    pub fn lib_dir(&self) -> &str {
        &self.lib_dir
    }

    /// Return the cross sysroot path, when the install sets one.
    #[must_use]
    pub fn sysroot(&self) -> Option<&str> {
        self.sysroot.as_deref()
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
    runtime_dir: Option<RuntimeDir>,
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

    /// Build the linker.
    ///
    /// The function rejects a missing output name.
    /// The function rejects an output name with a directory segment.
    /// The function probes the runtime directory for an aarch64 Linux
    /// target when the caller sets no directory.
    ///
    /// # Errors
    ///
    /// The function returns `MissingOutputName` with no output name.
    /// The function returns `InvalidOutputName` for a bad output name.
    /// The function returns `MissingTool` for a missing runtime object.
    /// The function returns the clang error of a default clang build.
    pub fn build(self) -> Result<Linker, LinkerError> {
        let clang = match self.clang {
            Some(clang) => clang,
            None => ClangBuilder::new().build()?,
        };
        let target = self.target.unwrap_or_else(|| clang.target());
        let output_name = self.output_name.ok_or(LinkerError::MissingOutputName)?;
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
        // Per-target flag rules. An aarch64 Linux link needs the cross
        // runtime directory. Windows links use LLD. macOS links use one
        // dynamic library flag. Other links keep the clang defaults.
        if self.target == Target::new(Arch::Aarch64, Os::Linux) {
            args.push("-fuse-ld=lld".to_owned());
            if let Some(runtime) = &self.runtime_dir {
                if let Some(sysroot) = runtime.sysroot() {
                    args.push(format!("--sysroot={sysroot}"));
                }
                args.push(format!("-B{}", runtime.lib_dir()));
                args.push(format!("-L{}", runtime.lib_dir()));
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

/// Return the runtime directory for `target`, if one is needed.
///
/// Only an aarch64 Linux target needs the directory.
/// The directory holds `crtbeginS.o` and the `libgcc` archives.
/// The function asks clang for the object path first.
/// The function then searches the known install locations.
/// No gcc driver runs at any step.
///
/// # Errors
///
/// The function returns `MissingTool` when no install location holds the object.
pub fn runtime_dir(clang: &Clang, target: &Target) -> Result<Option<RuntimeDir>, ClangError> {
    if *target != Target::new(Arch::Aarch64, Os::Linux) {
        return Ok(None);
    }
    let program = clang.program().display().to_string();
    let target_arg = format!("--target={}", target.clang_triple());
    if let Ok(text) = exec::run_capture(&[&program, &target_arg, "-print-file-name=crtbeginS.o"])
        && let Some(dir) = lib_dir_from_crtbegin(&text)
    {
        return Ok(Some(runtime_dir_from_lib_dir(PathBuf::from(dir))));
    }
    find_runtime_dir(&runtime_search_roots(clang))
        .map(Some)
        .ok_or_else(missing_runtime_dir)
}

/// Build a runtime directory value from one library directory.
///
/// The function reads the sysroot value from the install layout.
/// A conda cross install holds the sysroot next to the library tree.
/// Other installs set no sysroot value.
fn runtime_dir_from_lib_dir(lib_dir: PathBuf) -> RuntimeDir {
    let sysroot = sysroot_for_lib_dir(&lib_dir);
    RuntimeDir::new(lib_dir.display().to_string(), sysroot)
}

/// Return the cross sysroot path for one library directory, when one exists.
///
/// The function walks the ancestors of the library directory.
/// An ancestor that holds `aarch64-conda-linux-gnu/sysroot` gives the path.
fn sysroot_for_lib_dir(lib_dir: &Path) -> Option<String> {
    for ancestor in lib_dir.ancestors() {
        let candidate = ancestor.join("aarch64-conda-linux-gnu/sysroot");
        if candidate.is_dir() {
            return Some(candidate.display().to_string());
        }
    }
    None
}

/// Return the search roots for one runtime directory probe.
///
/// The roots cover the Debian cross installs.
/// The roots cover the clang install tree.
/// The roots cover the mise conda cross installs.
fn runtime_search_roots(clang: &Clang) -> Vec<PathBuf> {
    let mut roots = vec![
        PathBuf::from("/usr/lib/gcc-cross/aarch64-linux-gnu"),
        PathBuf::from("/usr/lib/gcc/aarch64-linux-gnu"),
    ];
    if let Some(prefix) = clang.program().parent().and_then(Path::parent) {
        roots.push(prefix.join("lib/gcc/aarch64-conda-linux-gnu"));
        roots.push(prefix.join("lib/gcc/aarch64-linux-gnu"));
        roots.push(prefix.join("lib/gcc-cross/aarch64-linux-gnu"));
    }
    if let Some(data_dir) = mise_data_dir() {
        roots.extend(mise_runtime_roots(&data_dir));
    }
    roots
}

/// Return the runtime roots of the mise conda cross install.
///
/// Each root holds one version directory per installed tool version.
/// Each version directory holds the gcc library tree below it.
fn mise_runtime_roots(data_dir: &Path) -> Vec<PathBuf> {
    let installs = data_dir.join("installs/conda-gcc-linux-aarch64");
    let Ok(entries) = std::fs::read_dir(&installs) else {
        return Vec::new();
    };
    let mut roots = Vec::new();
    for entry in entries.flatten() {
        roots.push(entry.path().join("lib/gcc/aarch64-conda-linux-gnu"));
    }
    roots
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

/// Search the roots for one directory that holds `crtbeginS.o`.
///
/// Each root holds one version directory per install.
/// The function returns the newest matching version directory first.
/// Version directory names sort in reverse order for this search.
fn find_runtime_dir(roots: &[PathBuf]) -> Option<RuntimeDir> {
    for root in roots {
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        let mut dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.is_dir())
            .collect();
        dirs.sort();
        for dir in dirs.iter().rev() {
            if dir.join("crtbeginS.o").is_file() {
                return Some(runtime_dir_from_lib_dir(dir.clone()));
            }
        }
    }
    None
}

/// Return the missing-tool error for the aarch64 runtime object.
fn missing_runtime_dir() -> ClangError {
    ClangError::MissingTool {
        tool: "crtbeginS.o".to_owned(),
        package: "gcc-aarch64-linux-gnu or conda:gcc_linux-aarch64".to_owned(),
    }
}

/// Return the parent directory of one `crtbeginS.o` path.
///
/// The function returns `None` for a bare file name.
/// The function returns `None` for a path to another file.
fn lib_dir_from_crtbegin(text: &str) -> Option<String> {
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
    use super::{
        LinkKind, LinkerBuilder, RuntimeDir, find_runtime_dir, lib_dir_from_crtbegin, runtime_dir,
        sysroot_for_lib_dir,
    };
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
            builder = builder.runtime_dir(RuntimeDir::new(
                "/usr/lib/gcc-cross/aarch64-linux-gnu/14",
                None,
            ));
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
                "-B/usr/lib/gcc-cross/aarch64-linux-gnu/14",
                "-L/usr/lib/gcc-cross/aarch64-linux-gnu/14",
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
    fn lib_dir_from_crtbegin_reads_the_parent_directory() {
        assert_eq!(
            lib_dir_from_crtbegin("/usr/lib/gcc-cross/aarch64-linux-gnu/14/crtbeginS.o"),
            Some("/usr/lib/gcc-cross/aarch64-linux-gnu/14".to_owned())
        );
        assert_eq!(lib_dir_from_crtbegin("crtbeginS.o"), None);
        assert_eq!(lib_dir_from_crtbegin("/usr/lib/libgcc.a"), None);
    }

    #[test]
    fn find_runtime_dir_reads_the_version_directories() -> TestResult<()> {
        let root = std::env::temp_dir().join(format!(
            "cakwe-clang-rs-linker-runtime-{}",
            std::process::id()
        ));
        let version = root.join("14");
        std::fs::create_dir_all(&version)?;
        std::fs::write(version.join("crtbeginS.o"), b"")?;
        let found = find_runtime_dir(std::slice::from_ref(&root));
        assert_eq!(
            found.map(|dir| dir.lib_dir().to_owned()),
            Some(version.display().to_string()),
            "the search must read the version directory"
        );
        Ok(())
    }

    #[test]
    fn sysroot_for_lib_dir_reads_the_conda_sysroot() -> TestResult<()> {
        let prefix = std::env::temp_dir().join(format!(
            "cakwe-clang-rs-linker-sysroot-{}",
            std::process::id()
        ));
        let sysroot = prefix.join("aarch64-conda-linux-gnu/sysroot");
        std::fs::create_dir_all(&sysroot)?;
        let lib_dir = prefix.join("lib/gcc/aarch64-conda-linux-gnu/16");
        assert_eq!(
            sysroot_for_lib_dir(&lib_dir),
            Some(sysroot.display().to_string()),
            "the sysroot must sit next to the conda library tree"
        );
        assert_eq!(
            sysroot_for_lib_dir(PathBuf::from("/usr/lib/gcc-cross/aarch64-linux-gnu/14").as_path()),
            None,
            "a Debian library directory sets no sysroot value"
        );
        Ok(())
    }
}
