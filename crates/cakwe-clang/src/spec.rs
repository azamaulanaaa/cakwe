//! TOML build specification for the clang toolkit.
//!
//! One specification file describes one build.
//! The build section holds the target, the kind, the output, and the
//! sources. The dependency list holds download and git dependencies.
//! The builder in this module runs one specification end to end.
//! Relative paths resolve against the specification directory.
//! The output lands in the caller output directory.
//! A build is always dirty unless `build.stamp` is true. One stamped
//! build reuses its output while the spec and source contents match.

use crate::clang::{ClangBuilder, ClangError};
use crate::downloader::{DownloaderBuilder, DownloaderError, SourceKind};
use crate::exec::ExecError;
use crate::fsutil::{self, FsError};
use crate::linker::{LinkKind, LinkerBuilder, LinkerError};
use crate::target::Target;
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// The largest specification file that the toolkit reads, in bytes.
const MAX_SPEC_BYTES: u64 = 1 << 20;

/// The specification schema version that the toolkit supports.
const SUPPORTED_SCHEMA: u32 = 1;

/// One detail of an invalid build specification.
///
/// Each variant states the problem text that follows the
/// `is not valid:` clause of [`SpecError::InvalidSpec`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SpecDetail {
    /// Free-form detail text for a parse or path failure.
    #[error("{message}")]
    Message {
        /// The failure text from the TOML reader or a path check.
        message: String,
    },
    /// The schema version is not supported.
    #[error("unsupported schema version `{version}`. This toolkit supports schema 1")]
    UnsupportedSchema {
        /// The schema version from the specification.
        version: u32,
    },
    /// The build section holds no sources.
    #[error("`build.sources` must not be empty")]
    EmptySources,
    /// The output name is not one plain file name.
    #[error("`build.output` value `{value}` must be one plain file name")]
    BadOutputName {
        /// The output name value.
        value: String,
    },
    /// One dependency field is empty.
    #[error("the `{field}` value of dependency `{dependency}` must not be empty")]
    EmptyDependencyField {
        /// The field name.
        field: &'static str,
        /// The dependency name.
        dependency: String,
    },
}

const _: () = {
    const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<SpecDetail>();
};

/// One error of the build specification.
#[derive(Debug, thiserror::Error)]
pub enum SpecError {
    /// The specification file is not valid.
    #[error(
        "the build spec `{path}` is not valid: {source}. \
         Fix the build spec and run the build again."
    )]
    InvalidSpec {
        /// The specification file path.
        path: PathBuf,
        /// The structured parse or validation detail.
        #[source]
        source: SpecDetail,
    },
    /// The specification target text is not a known target.
    #[error(
        "the build spec target `{text}` is not a known target. \
         Pass a clang triple or an arch-os name as the target."
    )]
    InvalidTarget {
        /// The target text from the specification.
        text: String,
    },
    /// One source file does not exist.
    #[error("the source `{path}` does not exist")]
    MissingSource {
        /// The source path that does not exist.
        path: PathBuf,
    },
    /// A clang error.
    #[error(transparent)]
    Clang(#[from] ClangError),
    /// A linker error.
    #[error(transparent)]
    Linker(#[from] LinkerError),
    /// A downloader error.
    #[error(transparent)]
    Downloader(#[from] DownloaderError),
    /// A command execution error.
    #[error(transparent)]
    Exec(#[from] ExecError),
    /// A file system error.
    #[error(transparent)]
    Fs(#[from] FsError),
}

impl SpecError {
    /// Return the stable error name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::InvalidSpec { .. } => "InvalidSpec",
            Self::InvalidTarget { .. } => "InvalidTarget",
            Self::MissingSource { .. } => "MissingSource",
            Self::Clang(error) => error.name(),
            Self::Linker(error) => error.name(),
            Self::Downloader(error) => error.name(),
            Self::Exec(error) => error.name(),
            Self::Fs(error) => error.name(),
        }
    }
}

const _: () = {
    const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<SpecError>();
};

/// The kind of one specification build.
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum SpecKind {
    /// Link one shared library.
    #[default]
    SharedLibrary,
    /// Link one dynamic library.
    DynamicLibrary,
    /// Link one executable.
    Executable,
    /// Compile each source to one object file.
    Object,
}

impl SpecKind {
    /// Return the stable kind name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::SharedLibrary => "shared-library",
            Self::DynamicLibrary => "dynamic-library",
            Self::Executable => "executable",
            Self::Object => "object",
        }
    }
}

/// One build dependency.
#[derive(Clone, Debug, Hash, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Dependency {
    /// Download one verified file.
    Download {
        /// The dependency name.
        name: String,
        /// The download URL.
        url: String,
        /// The expected SHA-256 of the downloaded file.
        sha256: String,
        /// The destination path. Relative paths resolve against the
        /// specification directory.
        dest: String,
        /// Unknown field names captured for validation.
        ///
        /// Internally tagged variants cannot use
        /// `deny_unknown_fields`. The validation step rejects any
        /// captured name here.
        #[serde(flatten, default, deserialize_with = "collect_unknown_keys")]
        unknown_fields: Vec<String>,
    },
    /// Check out one pinned git tree.
    Git {
        /// The dependency name.
        name: String,
        /// The repository URL.
        repository: String,
        /// The branch or tag to clone and fetch.
        reference: String,
        /// The pinned commit.
        commit: String,
        /// The destination path. Relative paths resolve against the
        /// specification directory.
        dest: String,
        /// Unknown field names captured for validation.
        #[serde(flatten, default, deserialize_with = "collect_unknown_keys")]
        unknown_fields: Vec<String>,
    },
}

/// The build section of one specification.
#[derive(Clone, Debug, Default, Hash, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct BuildSection {
    /// The clang target triple or arch-os name. None builds for the host.
    #[serde(default)]
    pub target: Option<String>,
    /// The kind of the build output.
    #[serde(default)]
    pub kind: SpecKind,
    /// The output file name. For the object kind, objects land in the
    /// output directory under derived names.
    pub output: String,
    /// The source files. Relative paths resolve against the
    /// specification directory.
    #[serde(default)]
    pub sources: Vec<PathBuf>,
    /// The include directories.
    #[serde(default)]
    pub include_dirs: Vec<PathBuf>,
    /// The preprocessor defines.
    #[serde(default)]
    pub defines: Vec<String>,
    /// The extra compile arguments.
    #[serde(default)]
    pub compile_args: Vec<String>,
    /// The extra link arguments.
    #[serde(default)]
    pub link_args: Vec<String>,
    /// The shared library soname, if the link sets one.
    #[serde(default)]
    pub soname: Option<String>,
    /// Reuse the output when the stamp matches.
    ///
    /// The default is false. A spec build without a stamp is always dirty
    /// and recompiles and relinks on every run.
    /// Set true to stamp the spec and the source contents into
    /// `.clang-rs-stamp` in the output directory after a successful build.
    #[serde(default)]
    pub stamp: bool,
}

/// One parsed build specification.
#[derive(Clone, Debug, Default, Hash, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct BuildSpec {
    /// The specification schema version.
    ///
    /// The toolkit supports schema 1 only.
    pub schema: u32,
    /// The build section.
    pub build: BuildSection,
    /// The build dependencies.
    #[serde(default)]
    pub dependencies: Vec<Dependency>,
}

impl BuildSpec {
    /// Read and parse the specification file at `path`.
    ///
    /// # Errors
    ///
    /// The function returns `InvalidSpec` for a read or parse failure.
    /// The function returns `InvalidSpec` for a bad value.
    /// The function returns `InvalidTarget` for a bad target text.
    pub fn read(path: &Path) -> Result<Self, SpecError> {
        let data = fsutil::read_file_limited(path, MAX_SPEC_BYTES)
            .map_err(|error| invalid(path, &error.to_string()))?;
        let text = String::from_utf8(data).map_err(|error| invalid(path, &error.to_string()))?;
        Self::parse(&text, path)
    }

    /// Parse one specification text.
    ///
    /// `path` names the file in the error message only.
    /// The function reads no external state.
    ///
    /// # Errors
    ///
    /// The function returns `InvalidSpec` for a parse failure.
    /// The function returns `InvalidSpec` for a bad value.
    /// The function returns `InvalidTarget` for a bad target text.
    pub fn parse(text: &str, path: &Path) -> Result<Self, SpecError> {
        let spec: Self =
            toml::from_str(text).map_err(|error| invalid(path, error.to_string().trim()))?;
        if spec.schema != SUPPORTED_SCHEMA {
            return Err(invalid_spec(
                path,
                SpecDetail::UnsupportedSchema {
                    version: spec.schema,
                },
            ));
        }
        spec.validate(path)?;
        Ok(spec)
    }

    /// Build this specification.
    ///
    /// The function resolves each relative path against `spec_dir`.
    /// The function creates `out_dir` when absent.
    /// The function returns the output path. For the object kind the
    /// function returns `out_dir`.
    ///
    /// # Errors
    ///
    /// The function returns `MissingSource` for a missing source file.
    /// The function returns the error of the first failed step.
    pub fn build(&self, spec_dir: &Path, out_dir: &Path) -> Result<PathBuf, SpecError> {
        std::fs::create_dir_all(out_dir).map_err(|source| FsError::CreateDir {
            path: out_dir.to_path_buf(),
            source,
        })?;

        let mut sources: Vec<PathBuf> = Vec::with_capacity(self.build.sources.len());
        for source in &self.build.sources {
            let resolved = spec_dir.join(source);
            if !fsutil::path_exists(&resolved) {
                return Err(SpecError::MissingSource { path: resolved });
            }
            sources.push(resolved);
        }

        let stamp = if self.build.stamp {
            Some(self.compute_stamp(spec_dir, &sources)?)
        } else {
            None
        };
        if let Some(stamp_text) = &stamp
            && self.stamped_output_exists(out_dir, &sources)
        {
            let stamp_path = out_dir.join(".clang-rs-stamp");
            if fsutil::stamp_matches(&stamp_path, stamp_text) {
                let output = if self.build.kind == SpecKind::Object {
                    out_dir.to_path_buf()
                } else {
                    out_dir.join(&self.build.output)
                };
                println!("The build reuses the stamped output: {}", output.display());
                return Ok(output);
            }
        }

        let target_text = self.build.target.as_deref();
        let target = match target_text {
            Some(text) => Target::parse(text).ok_or_else(|| SpecError::InvalidTarget {
                text: text.to_owned(),
            })?,
            None => Target::host().ok_or_else(|| SpecError::InvalidTarget {
                text: "host".to_owned(),
            })?,
        };
        let clang = ClangBuilder::new().target(target).build()?;
        let downloader = DownloaderBuilder::new().build()?;

        for dependency in &self.dependencies {
            match dependency {
                Dependency::Download {
                    url, sha256, dest, ..
                } => {
                    let dest_path = spec_dir.join(dest);
                    downloader.download(url, &dest_path, sha256)?;
                }
                Dependency::Git {
                    repository,
                    reference,
                    commit,
                    dest,
                    ..
                } => {
                    let dest_path = spec_dir.join(dest);
                    downloader.ensure_git_checkout(
                        &dest_path,
                        repository,
                        reference,
                        commit,
                        SourceKind::Managed,
                    )?;
                }
            }
        }

        let mut compile_args: Vec<String> = Vec::new();
        for dir in &self.build.include_dirs {
            compile_args.push(format!("-I{}", spec_dir.join(dir).display()));
        }
        for define in &self.build.defines {
            compile_args.push(format!("-D{define}"));
        }
        compile_args.extend(self.build.compile_args.iter().cloned());

        if self.build.kind == SpecKind::Object {
            for (index, source) in sources.iter().enumerate() {
                let object = out_dir.join(object_file_name(source, index));
                clang.compile(source, &object, &compile_args)?;
            }
            if let Some(stamp_text) = &stamp {
                self.write_stamp(out_dir, stamp_text)?;
            }
            return Ok(out_dir.to_path_buf());
        }

        let kind = match self.build.kind {
            SpecKind::SharedLibrary => LinkKind::SharedLibrary,
            SpecKind::DynamicLibrary => LinkKind::DynamicLibrary,
            SpecKind::Executable => LinkKind::Executable,
            SpecKind::Object => LinkKind::Executable,
        };
        let mut builder = LinkerBuilder::new()
            .clang(clang)
            .target(target)
            .kind(kind)
            .output_name(self.build.output.clone())
            .sources(sources)
            .compile_args(compile_args)
            .args(self.build.link_args.clone());
        if let Some(soname) = &self.build.soname {
            builder = builder.soname(soname.clone());
        }
        let linker = builder.build()?;
        let output = linker.link(out_dir)?;
        if let Some(stamp_text) = &stamp {
            self.write_stamp(out_dir, stamp_text)?;
        }
        Ok(output)
    }

    /// Return true when every output of this build already exists.
    fn stamped_output_exists(&self, out_dir: &Path, sources: &[PathBuf]) -> bool {
        if self.build.kind == SpecKind::Object {
            return sources.iter().enumerate().all(|(index, source)| {
                fsutil::path_exists(&out_dir.join(object_file_name(source, index)))
            });
        }
        fsutil::path_exists(&out_dir.join(&self.build.output))
    }

    /// Write the stamp file of this build into `out_dir`.
    ///
    /// # Errors
    ///
    /// The function returns the file system error of the write.
    fn write_stamp(&self, out_dir: &Path, stamp_text: &str) -> Result<(), SpecError> {
        let stamp_path = out_dir.join(".clang-rs-stamp");
        fsutil::write_stamp_atomic(&stamp_path, &format!("{stamp_text}\n"))?;
        Ok(())
    }

    /// Compute the stamp text of this build from the spec and sources.
    ///
    /// The text hashes the target, the kind, the output, every source
    /// file content, the include dirs, the defines, the compile and link
    /// arguments, the soname, and each dependency field.
    ///
    /// # Errors
    ///
    /// The function returns the file system error of a source read.
    fn compute_stamp(&self, spec_dir: &Path, sources: &[PathBuf]) -> Result<String, SpecError> {
        let mut lines: Vec<String> = vec![
            self.build.target.as_deref().unwrap_or("host").to_owned(),
            self.build.kind.name().to_owned(),
            self.build.output.clone(),
            self.build.soname.as_deref().unwrap_or("").to_owned(),
        ];
        for (source, resolved) in self.build.sources.iter().zip(sources) {
            lines.push(format!(
                "{}:{}",
                source.display(),
                fsutil::sha256_file_hex(resolved)?
            ));
        }
        for dir in &self.build.include_dirs {
            lines.push(format!("-I{}", spec_dir.join(dir).display()));
        }
        for define in &self.build.defines {
            lines.push(format!("-D{define}"));
        }
        lines.extend(self.build.compile_args.iter().cloned());
        lines.extend(self.build.link_args.iter().cloned());
        for dependency in &self.dependencies {
            lines.push(match dependency {
                Dependency::Download {
                    name,
                    url,
                    sha256,
                    dest,
                    ..
                } => format!("download:{name}:{url}:{sha256}:{dest}"),
                Dependency::Git {
                    name,
                    repository,
                    reference,
                    commit,
                    dest,
                    ..
                } => format!("git:{name}:{repository}:{reference}:{commit}:{dest}"),
            });
        }
        Ok(fsutil::sha256_hex(lines.join("\n").as_bytes()))
    }

    /// Validate the specification values.
    ///
    /// # Errors
    ///
    /// The function returns `InvalidSpec` for the first bad value.
    /// The function returns `InvalidTarget` for a bad target text.
    fn validate(&self, path: &Path) -> Result<(), SpecError> {
        if self.build.sources.is_empty() {
            return Err(invalid_spec(path, SpecDetail::EmptySources));
        }
        validate_plain_name(&self.build.output, path)?;
        if let Some(text) = &self.build.target
            && Target::parse(text).is_none()
        {
            return Err(SpecError::InvalidTarget { text: text.clone() });
        }
        for dependency in &self.dependencies {
            match dependency {
                Dependency::Download {
                    name,
                    url,
                    sha256,
                    dest,
                    unknown_fields,
                } => {
                    validate_non_empty("url", url, name, path)?;
                    validate_non_empty("sha256", sha256, name, path)?;
                    validate_dest(dest, name, path)?;
                    validate_no_unknown(unknown_fields, name, path)?;
                }
                Dependency::Git {
                    name,
                    repository,
                    reference,
                    commit,
                    dest,
                    unknown_fields,
                } => {
                    validate_non_empty("repository", repository, name, path)?;
                    validate_non_empty("reference", reference, name, path)?;
                    validate_non_empty("commit", commit, name, path)?;
                    validate_dest(dest, name, path)?;
                    validate_no_unknown(unknown_fields, name, path)?;
                }
            }
        }
        Ok(())
    }
}

/// Build one invalid-spec error for `path` and one detail.
fn invalid_spec(path: &Path, source: SpecDetail) -> SpecError {
    SpecError::InvalidSpec {
        path: path.to_path_buf(),
        source,
    }
}

/// Build one invalid-spec error from free-form detail text.
fn invalid(path: &Path, detail: &str) -> SpecError {
    invalid_spec(
        path,
        SpecDetail::Message {
            message: detail.trim().to_owned(),
        },
    )
}

/// Return the object file name for one source at `index`.
fn object_file_name(source: &Path, index: usize) -> String {
    let stem = source
        .file_stem()
        .map_or("object", |name| name.to_str().unwrap_or("object"));
    format!("{stem}-{index}.o")
}

/// Validate one plain output name value.
fn validate_plain_name(value: &str, path: &Path) -> Result<(), SpecError> {
    let local = Path::new(value);
    let plain =
        local.components().count() == 1 && local.file_name().is_some_and(|name| name == value);
    if value.is_empty() || !plain {
        return Err(invalid_spec(
            path,
            SpecDetail::BadOutputName {
                value: value.to_owned(),
            },
        ));
    }
    Ok(())
}

/// Validate one dependency destination path.
///
/// The destination joins under the specification directory.
/// The value must stay relative with no parent segment, so a
/// dependency cannot escape the specification tree.
///
/// # Errors
///
/// The function returns `InvalidSpec` for an empty, absolute,
/// or parent-crossing value.
fn validate_dest(value: &str, dependency: &str, path: &Path) -> Result<(), SpecError> {
    validate_non_empty("dest", value, dependency, path)?;
    let local = Path::new(value);
    let escapes = local.is_absolute()
        || local
            .components()
            .any(|component| component == std::path::Component::ParentDir);
    if escapes {
        return Err(invalid(
            path,
            &format!(
                "the `dest` value `{value}` of dependency `{dependency}` must be a relative path with no parent segment"
            ),
        ));
    }
    Ok(())
}

/// Collect the field names of one unknown-field map.
///
/// The function backs the flattened `unknown_fields` capture on
/// each dependency variant. Values are ignored: validation needs
/// only the names to reject.
///
/// # Errors
///
/// The function returns the deserialization error of the map.
fn collect_unknown_keys<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct KeysVisitor;

    impl<'de> serde::de::Visitor<'de> for KeysVisitor {
        type Value = Vec<String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a map of unknown dependency fields")
        }

        fn visit_map<A>(self, mut access: A) -> Result<Vec<String>, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let mut keys: Vec<String> = Vec::new();
            while let Some((key, _)) = access.next_entry::<String, serde::de::IgnoredAny>()? {
                keys.push(key);
            }
            Ok(keys)
        }
    }

    deserializer.deserialize_map(KeysVisitor)
}

/// Reject unknown dependency fields captured during parsing.
///
/// # Errors
///
/// The function returns `InvalidSpec` for the first unknown field.
fn validate_no_unknown(
    unknown_fields: &[String],
    dependency: &str,
    path: &Path,
) -> Result<(), SpecError> {
    if let Some(field) = unknown_fields.first() {
        return Err(invalid(
            path,
            &format!("dependency `{dependency}` has an unknown field `{field}`"),
        ));
    }
    Ok(())
}

/// Validate one non-empty dependency field.
fn validate_non_empty(
    field: &'static str,
    value: &str,
    dependency: &str,
    path: &Path,
) -> Result<(), SpecError> {
    if value.is_empty() {
        return Err(invalid_spec(
            path,
            SpecDetail::EmptyDependencyField {
                field,
                dependency: dependency.to_owned(),
            },
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{BuildSpec, Dependency, SpecDetail, SpecError, SpecKind};
    use std::path::{Path, PathBuf};

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    const VALID_SPEC: &str = "\
        schema = 1\n\
        [build]\n\
        target = \"aarch64-linux-gnu\"\n\
        kind = \"shared-library\"\n\
        output = \"libfoo.so\"\n\
        sources = [\"src/foo.c\"]\n\
        include_dirs = [\"include\"]\n\
        defines = [\"FOO=1\"]\n\
        compile_args = [\"-O2\"]\n\
        link_args = [\"-lm\"]\n\
        soname = \"libfoo.so.6\"\n\
        [[dependencies]]\n\
        kind = \"download\"\n\
        name = \"dep\"\n\
        url = \"https://example.invalid/dep.tar.gz\"\n\
        sha256 = \"abc123\"\n\
        dest = \"deps/dep.tar.gz\"\n\
        [[dependencies]]\n\
        kind = \"git\"\n\
        name = \"dep2\"\n\
        repository = \"https://github.com/example/dep2\"\n\
        reference = \"v1.0.0\"\n\
        commit = \"0123456789abcdef0123456789abcdef01234567\"\n\
        dest = \"deps/dep2\"\n";

    #[test]
    fn parse_reads_a_valid_spec() -> TestResult<()> {
        let spec = BuildSpec::parse(VALID_SPEC, Path::new("/tmp/build.toml"))?;
        assert_eq!(spec.schema, 1);
        assert_eq!(spec.build.kind, SpecKind::SharedLibrary);
        assert_eq!(spec.build.output, "libfoo.so");
        assert_eq!(spec.build.sources, [PathBuf::from("src/foo.c")]);
        assert_eq!(spec.dependencies.len(), 2);
        assert!(matches!(
            &spec.dependencies[0],
            Dependency::Download { name, .. } if name == "dep"
        ));
        assert!(matches!(
            &spec.dependencies[1],
            Dependency::Git { name, .. } if name == "dep2"
        ));
        Ok(())
    }

    #[test]
    fn parse_rejects_schema_2() {
        let text = VALID_SPEC.replacen("schema = 1", "schema = 2", 1);
        let result = BuildSpec::parse(&text, Path::new("/tmp/build.toml"));
        assert!(result.is_err(), "schema 2 must fail");
        if let Err(error) = result {
            assert!(matches!(error, SpecError::InvalidSpec { .. }));
            assert!(
                error.to_string().contains("unsupported schema version `2`"),
                "message: {error}"
            );
            assert!(!error.to_string().contains(';'), "message: {error}");
        }
    }

    #[test]
    fn parse_rejects_empty_sources() {
        let text = VALID_SPEC.replace("sources = [\"src/foo.c\"]", "sources = []");
        let result = BuildSpec::parse(&text, Path::new("/tmp/build.toml"));
        assert!(result.is_err(), "empty sources must fail");
        if let Err(error) = result {
            assert!(
                error
                    .to_string()
                    .contains("`build.sources` must not be empty"),
                "message: {error}"
            );
        }
    }

    #[test]
    fn parse_rejects_a_bad_target() {
        let text = VALID_SPEC.replace("aarch64-linux-gnu", "riscv64-freebsd");
        let result = BuildSpec::parse(&text, Path::new("/tmp/build.toml"));
        assert!(result.is_err(), "a bad target must fail");
        if let Err(error) = result {
            assert!(matches!(error, SpecError::InvalidTarget { .. }));
            assert_eq!(error.name(), "InvalidTarget");
            assert_eq!(
                error.to_string(),
                "the build spec target `riscv64-freebsd` is not a known target. \
                 Pass a clang triple or an arch-os name as the target."
            );
        }
    }

    #[test]
    fn parse_rejects_a_path_output() {
        let text = VALID_SPEC.replace("output = \"libfoo.so\"", "output = \"sub/libfoo.so\"");
        let result = BuildSpec::parse(&text, Path::new("/tmp/build.toml"));
        assert!(result.is_err(), "a path output must fail");
        if let Err(error) = result {
            assert!(
                error.to_string().contains("`build.output`"),
                "message: {error}"
            );
        }
    }

    #[test]
    fn parse_rejects_an_escaping_dependency_dest() {
        for bad in ["../escape", "/abs/escape"] {
            let text =
                VALID_SPEC.replace("dest = \"deps/dep.tar.gz\"", &format!("dest = \"{bad}\""));
            let result = BuildSpec::parse(&text, Path::new("/tmp/build.toml"));
            assert!(result.is_err(), "an escaping dest must fail: {bad}");
            if let Err(error) = result {
                assert!(matches!(error, SpecError::InvalidSpec { .. }));
                assert_eq!(error.name(), "InvalidSpec");
                assert!(error.to_string().contains("`dest`"), "message: {error}");
                assert!(!error.to_string().contains(';'), "message: {error}");
            }
        }
        let git_bad = VALID_SPEC.replace("dest = \"deps/dep2\"", "dest = \"../escape\"");
        let result = BuildSpec::parse(&git_bad, Path::new("/tmp/build.toml"));
        assert!(result.is_err(), "an escaping git dest must fail");
    }

    #[test]
    fn parse_rejects_an_unknown_dependency_field() {
        let text = VALID_SPEC.replace(
            "dest = \"deps/dep.tar.gz\"",
            "dest = \"deps/dep.tar.gz\"\nbogus = 1",
        );
        let result = BuildSpec::parse(&text, Path::new("/tmp/build.toml"));
        assert!(result.is_err(), "an unknown dependency field must fail");
        if let Err(error) = result {
            assert!(matches!(error, SpecError::InvalidSpec { .. }));
        }
    }

    #[test]
    fn parse_rejects_an_unknown_field() {
        let text = VALID_SPEC.replace(
            "output = \"libfoo.so\"",
            "output = \"libfoo.so\"\nbogus = 1",
        );
        let result = BuildSpec::parse(&text, Path::new("/tmp/build.toml"));
        assert!(result.is_err(), "an unknown field must fail");
    }

    #[test]
    fn build_compiles_an_executable_when_clang_is_present() -> TestResult<()> {
        use crate::clang::ClangBuilder;

        // The compile step needs a real clang program. Skip the check on a
        // host without one instead of failing an unrelated unit run.
        if ClangBuilder::new().build().is_err() {
            return Ok(());
        }
        let dir = std::env::temp_dir().join(format!("clang-rs-spec-build-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("main.c"), "int main(void) { return 0; }\n")?;
        let text = "\
            schema = 1\n\
            [build]\n\
            kind = \"executable\"\n\
            output = \"hello\"\n\
            sources = [\"main.c\"]\n";
        let spec = BuildSpec::parse(text, &dir.join("build.toml"))?;
        let out = dir.join("out");
        let output = spec.build(&dir, &out)?;
        assert_eq!(output, out.join("hello"));
        assert!(output.is_file(), "the executable must exist");
        Ok(())
    }

    #[test]
    fn build_with_stamp_reuses_output_until_a_source_changes() -> TestResult<()> {
        use crate::clang::ClangBuilder;

        // The compile step needs a real clang program. Skip the check on a
        // host without one instead of failing an unrelated unit run.
        if ClangBuilder::new().build().is_err() {
            return Ok(());
        }
        let dir = std::env::temp_dir().join(format!("clang-rs-spec-stamp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("main.c"), "int main(void) { return 0; }\n")?;
        let text = "\
            schema = 1\n\
            [build]\n\
            kind = \"executable\"\n\
            output = \"hello\"\n\
            sources = [\"main.c\"]\n\
            stamp = true\n";
        let spec = BuildSpec::parse(text, &dir.join("build.toml"))?;
        let out = dir.join("out");
        let stamp_path = out.join(".clang-rs-stamp");

        spec.build(&dir, &out)?;
        let first_stamp = std::fs::read_to_string(&stamp_path)?;
        assert!(!first_stamp.trim().is_empty(), "the stamp must be written");

        spec.build(&dir, &out)?;
        let second_stamp = std::fs::read_to_string(&stamp_path)?;
        assert_eq!(
            second_stamp, first_stamp,
            "an unchanged build keeps its stamp"
        );

        std::fs::write(dir.join("main.c"), "int main(void) { return 1; }\n")?;
        spec.build(&dir, &out)?;
        let third_stamp = std::fs::read_to_string(&stamp_path)?;
        assert_ne!(third_stamp, first_stamp, "a source change moves the stamp");
        Ok(())
    }

    fn test_io_error() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::NotFound, "test error")
    }

    fn all_errors() -> Vec<SpecError> {
        vec![
            SpecError::InvalidSpec {
                path: PathBuf::from("/tmp/build.toml"),
                source: SpecDetail::Message {
                    message: "bad toml".to_owned(),
                },
            },
            SpecError::InvalidTarget {
                text: "plan9".to_owned(),
            },
            SpecError::MissingSource {
                path: PathBuf::from("/tmp/main.c"),
            },
            SpecError::Exec(crate::exec::ExecError::CommandFailed {
                program: "clang".to_owned(),
                status: "exit status: 2".to_owned(),
            }),
            SpecError::Fs(crate::fsutil::FsError::ReadFile {
                path: PathBuf::from("/tmp/input"),
                source: test_io_error(),
            }),
        ]
    }

    #[test]
    fn spec_error_names_are_unique() {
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
    fn spec_error_messages_hold_no_semicolon() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message for {} holds a semicolon: {message}",
                error.name()
            );
        }
    }
}
