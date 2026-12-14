//! Build orchestration for the libkrunfw driver.
//!
//! The stitch code in `lib` loads the merged config.
//! This module builds the clang value and the LLVM tools.
//! This module runs the kernel, bundle, and link stages.
//! Each stage reads plain values from the merged config.

use crate::abi_link::{lib_stamp_parts, link_libkrunfw};
use crate::bundle::BundlerBuilder;
use crate::cli::CliError;
use crate::config::{Config, KernelConfig, Versions};
use crate::error::DriverError;
use crate::fsutil::{Stage, stage_stamp};
use crate::kernel::KernelBuilder;
use crate::target::Target;
use clang_rs::clang::check_tool;
use clang_rs::fsutil::{
    FsError, path_exists, sha256_file_hex, stamp_first_line_matches, stamp_matches,
    stamp_second_line_matches, write_atomic,
};
use clang_rs::linker::gcc_runtime_dir;
use clang_rs::{
    Clang, ClangBuilder, Downloader, DownloaderBuilder, DownloaderError, LlvmTools, SourceKind,
};
use std::path::{Path, PathBuf};

/// The paths of one build.
#[derive(Debug)]
pub struct Paths {
    /// The cache directory that holds the sources and the outputs.
    pub cache: PathBuf,
    /// The libkrunfw source directory.
    pub src: PathBuf,
    /// The driver source directory.
    pub driver: PathBuf,
    /// The output directory of the target.
    pub out: PathBuf,
}

/// The fallback parallel job count when the CPU count is unavailable.
pub(crate) const DEFAULT_JOBS: usize = 4;

/// Return the default parallel job count.
///
/// The count is the CPU count.
/// The count is 4 when the CPU count is not available.
fn default_jobs() -> usize {
    std::thread::available_parallelism().map_or(DEFAULT_JOBS, |count| count.get())
}

/// Whether a build reuses stage caches or rebuilds every stage.
///
/// `Reuse` keeps the stamp checks.
/// `Force` rebuilds every stage.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Rebuild {
    /// Reuse cached stage outputs when the stamps match.
    #[default]
    Reuse,
    /// Rebuild every stage.
    Force,
}

impl Rebuild {
    /// Return true for a forced rebuild.
    #[must_use]
    pub const fn is_force(self) -> bool {
        matches!(self, Self::Force)
    }
}

/// The builder of one [`Driver`].
pub struct DriverBuilder {
    target: Target,
    paths: Paths,
    config: Config,
    jobs: usize,
    rebuild: Rebuild,
}

impl DriverBuilder {
    /// Build a driver builder for one target and one merged config.
    ///
    /// The job count defaults to the CPU count.
    /// The job count defaults to 4 when the CPU count is not available.
    /// The rebuild mode defaults to reuse.
    #[must_use]
    pub fn new(target: Target, paths: Paths, config: Config) -> Self {
        Self {
            target,
            paths,
            config,
            jobs: default_jobs(),
            rebuild: Rebuild::Reuse,
        }
    }

    /// Set the parallel job count for Kbuild.
    ///
    /// The last call wins.
    #[must_use]
    pub fn jobs(mut self, jobs: usize) -> Self {
        self.jobs = jobs;
        self
    }

    /// Set the rebuild mode.
    ///
    /// `Force` rebuilds every stage.
    /// The last call wins.
    #[must_use]
    pub fn rebuild(mut self, rebuild: Rebuild) -> Self {
        self.rebuild = rebuild;
        self
    }

    /// Build the driver for one target.
    ///
    /// The function rejects a zero job count.
    /// The function builds the clang value for the target.
    /// The function resolves the LLVM tools before any fetch.
    /// The function captures the clang and LLD versions.
    /// The function probes the aarch64 GCC directory for a Linux arm64 target.
    ///
    /// # Errors
    ///
    /// The function returns the error of the first failed step.
    pub fn build(self) -> Result<Driver, DriverError> {
        if self.jobs == 0 {
            return Err(CliError::InvalidNumber {
                value: "0".to_owned(),
            }
            .into());
        }

        let clang = ClangBuilder::new()
            .target(self.target.clang_target())
            .build()?;
        check_tool("git")?;
        let tools = LlvmTools::resolve()?;
        let downloader = DownloaderBuilder::new().build()?;
        // The aarch64 Linux link needs the GCC cross runtime directory.
        // Probe it here, before any fetch.
        // A missing cross GCC tool fails at once with its apt package name.
        let aarch64_gcc_dir = if self.target == Target::Aarch64_Linux {
            gcc_runtime_dir(&self.target.clang_target())?
        } else {
            None
        };

        Ok(Driver {
            target: self.target,
            config: self.config,
            paths: self.paths,
            jobs: self.jobs,
            rebuild: self.rebuild,
            clang,
            tools,
            downloader,
            aarch64_gcc_dir,
        })
    }
}

/// The driver of one libkrunfw build.
///
/// The driver holds the merged config and the resolved tools.
/// The stage methods take `&self`.
/// The stage outputs stay explicit parameters and return values.
#[derive(Debug)]
pub struct Driver {
    target: Target,
    config: Config,
    paths: Paths,
    jobs: usize,
    rebuild: Rebuild,
    clang: Clang,
    tools: LlvmTools,
    downloader: Downloader,
    aarch64_gcc_dir: Option<String>,
}

impl Driver {
    /// Build the target library.
    ///
    /// The function locks the cache for the whole build.
    /// The function fetches the libkrunfw source.
    /// The function reuses a cached kernel when the stamp matches.
    /// The function bundles the kernel and links the library.
    /// The function returns the library path.
    ///
    /// # Errors
    ///
    /// The function returns the error of the first failed step.
    pub fn run(&self) -> Result<PathBuf, DriverError> {
        // One driver at a time. Every target shares the kernel source tree.
        // The cache path can be a symlink. Accept an existing directory.
        if !path_exists(&self.paths.cache) {
            create_dir_all(&self.paths.cache)?;
        }
        let lock_path = self.paths.cache.join(".lock");
        let lock_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|source| FsError::ReadFile {
                path: lock_path.clone(),
                source,
            })?;
        lock_file.lock().map_err(|source| FsError::LockFailed {
            path: lock_path.clone(),
            source,
        })?;

        let kind = if std::env::var_os("LIBKRUNFW_DIR").is_some() {
            SourceKind::Explicit
        } else {
            SourceKind::Managed
        };
        if kind == SourceKind::Explicit {
            let makefile = self.paths.src.join("Makefile");
            if !path_exists(&makefile) {
                return Err(DownloaderError::InvalidCheckoutDir {
                    path: self.paths.src.clone(),
                }
                .into());
            }
        }
        self.downloader.ensure_git_checkout(
            &self.paths.src,
            "https://github.com/containers/libkrunfw",
            &self.config.versions.libkrunfw_ref,
            &self.config.versions.libkrunfw_commit,
            kind,
        )?;

        let config_path = self.paths.src.join(&self.config.kernel.seed_config);
        let config_hash = sha256_file_hex(&config_path)?;

        create_dir_all(&self.paths.out)?;

        // The clang and LLD versions are kernel inputs for every arch.

        let kernel_stamp_path = self.paths.out.join(".kernel-stamp");
        // The built kernel image, preserved outside the shared kernel tree. The
        // tree is deleted on every kernel rebuild, so without this copy a later
        // bundle-only or library-only change could not reuse the kernel.
        let kernel_artifact = self.paths.out.join("kernel-image");
        let kernel_version_path = self.paths.out.join("kernel-version.txt");

        let kernel_stamp = stage_stamp(
            &self.paths.driver,
            Stage::Kernel,
            &kernel_stamp_parts(
                &config_hash,
                &self.config.versions,
                self.target,
                &self.config.kernel,
                self.clang.version(),
                self.tools.ld_version(),
            )?,
        )?;

        let kernel_cached = kernel_is_cached(
            self.rebuild,
            &kernel_stamp_path,
            &kernel_stamp,
            &kernel_artifact,
        );

        let kernel_builder = KernelBuilder::new(
            &self.config,
            &self.clang,
            self.tools.ld_version(),
            &self.paths,
            &self.tools,
            self.jobs,
            &self.downloader,
        );

        let artifact_sha = match kernel_cached {
            Some(sha) => {
                println!(
                    "The build reuses the cached kernel image: {}",
                    kernel_artifact.display()
                );
                kernel_builder.check_expected_kernel_image(&sha)?;
                kernel_builder.ensure_kernel_version(&kernel_version_path)?;
                sha
            }
            None => kernel_builder.build_kernel(&kernel_stamp)?,
        };

        self.bundle_and_link(&artifact_sha, &kernel_stamp)
    }

    /// Bundle the kernel image and link the library, with caching.
    ///
    /// # Errors
    ///
    /// The function returns the error of the first failed step.
    fn bundle_and_link(
        &self,
        artifact_sha: &str,
        kernel_stamp: &str,
    ) -> Result<PathBuf, DriverError> {
        let paths = &self.paths;
        remove_stale_libkrunfw_outputs(&paths.out, &self.config.link.lib_name)?;
        let lib_path_buf = paths.out.join(&self.config.link.lib_name);
        let lib_path = &lib_path_buf;

        let bundler = BundlerBuilder::new()
            .format(self.config.bundle.format)
            .page_size(self.config.bundle.page_size)
            .input(self.config.bundle.input.clone())
            .build()?;
        let bundle_stamp = bundler.run_stage(
            &paths.driver,
            &paths.out,
            self.target,
            artifact_sha,
            self.rebuild,
        )?;

        let stamp_path = paths.out.join(".stamp");
        let link_canonical =
            String::from_utf8_lossy(&self.config.link.canonical_bytes()?).into_owned();
        let lib_stamp = stage_stamp(
            &paths.driver,
            Stage::Lib,
            &lib_stamp_parts(kernel_stamp, &bundle_stamp, artifact_sha, &link_canonical),
        )?;

        if lib_is_cached(self.rebuild, &stamp_path, &lib_stamp, lib_path) {
            println!(
                "The build reuses the cached library: {}",
                lib_path.display()
            );
            println!(
                "Set CAKWE_LIBKRUNFW_BIN={} to embed it.",
                lib_path.display()
            );
            return Ok(lib_path_buf);
        }

        let linked = link_libkrunfw(
            &self.clang,
            self.target,
            &self.config.link,
            &paths.driver,
            &paths.out,
            self.aarch64_gcc_dir.as_deref(),
        )?;

        write_atomic(&stamp_path, lib_stamp.as_bytes())?;
        println!("The build made the library: {}", linked.display());
        println!("Set CAKWE_LIBKRUNFW_BIN={} to embed it.", linked.display());
        Ok(linked)
    }
}

/// Return the extra stamp parts of the kernel stage, in stamp order.
///
/// The parts hold the seed config hash and the pins.
/// The parts hold the target tag and the canonical kernel section.
/// The parts hold the clang and LLD versions.
/// No part holds the bundle, link, or expected section.
fn kernel_stamp_parts(
    config_hash: &str,
    versions: &Versions,
    target: Target,
    kernel: &KernelConfig,
    clang_version: &str,
    ld_version: &str,
) -> Result<Vec<String>, DriverError> {
    Ok(vec![
        config_hash.to_owned(),
        versions.kernel_sha256.clone(),
        versions.kernel_commit.clone(),
        versions.libkrunfw_commit.clone(),
        target.name().to_owned(),
        String::from_utf8_lossy(&kernel.canonical_bytes()?).into_owned(),
        clang_version.to_owned(),
        ld_version.to_owned(),
    ])
}

/// Return the artifact SHA-256 when the cached kernel is reusable.
///
/// The function returns `None` on a forced build.
/// The function returns `None` on a stamp mismatch.
/// The function returns `None` on a damaged artifact.
fn kernel_is_cached(
    rebuild: Rebuild,
    stamp_path: &Path,
    kernel_stamp: &str,
    kernel_artifact: &Path,
) -> Option<String> {
    if rebuild.is_force() {
        return None;
    }
    if !stamp_first_line_matches(stamp_path, kernel_stamp) {
        return None;
    }
    if !path_exists(kernel_artifact) {
        return None;
    }
    let actual = sha256_file_hex(kernel_artifact).ok()?;
    if !stamp_second_line_matches(stamp_path, &actual) {
        return None;
    }
    Some(actual)
}

/// Return true when the cached library may be reused.
///
/// Reuse needs all three conditions. The build is not forced.
/// The lib stamp matches the stored stamp.
/// The library file exists.
/// A stamp mismatch proceeds to a rebuild even when a library
/// file already sits in the output directory.
fn lib_is_cached(rebuild: Rebuild, stamp_path: &Path, lib_stamp: &str, lib_path: &Path) -> bool {
    !rebuild.is_force() && stamp_matches(stamp_path, lib_stamp) && path_exists(lib_path)
}

/// Remove stale libkrunfw outputs from `out_dir`.
///
/// The function removes regular files whose name starts with
/// `libkrunfw` and differs from `keep_name`.
/// Directories and other files stay.
/// The root build script requires exactly one match, so a stale
/// library from an older name must not survive a rebuild.
///
/// # Errors
///
/// The function returns the file system error of the first
/// failed read or removal.
pub(crate) fn remove_stale_libkrunfw_outputs(
    out_dir: &Path,
    keep_name: &str,
) -> Result<(), DriverError> {
    let entries = std::fs::read_dir(out_dir).map_err(|source| FsError::ReadFile {
        path: out_dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| FsError::ReadFile {
            path: out_dir.to_path_buf(),
            source,
        })?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with("libkrunfw") || name == keep_name {
            continue;
        }
        let is_file = entry.file_type().is_ok_and(|kind| kind.is_file());
        if !is_file {
            continue;
        }
        std::fs::remove_file(entry.path()).map_err(|source| FsError::WriteFile {
            path: entry.path(),
            source,
        })?;
    }
    Ok(())
}

/// Create a directory and its parents.
///
/// # Errors
///
/// The function returns `CreateDir` for a create failure.
pub(crate) fn create_dir_all(path: &Path) -> Result<(), FsError> {
    std::fs::create_dir_all(path).map_err(|source| FsError::CreateDir {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::{DriverBuilder, Paths, kernel_stamp_parts};
    use crate::abi_link::lib_stamp_parts;
    use crate::bundle::{BundlerBuilder, bundle_stamp_parts};
    use crate::cli::CliError;
    use crate::config::{Config, Versions, load_config};
    use crate::error::DriverError;
    use crate::target::Target;
    use clang_rs::fsutil::write_stamp_atomic;
    use std::path::PathBuf;

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    fn test_paths() -> Paths {
        Paths {
            cache: PathBuf::from("/tmp/cache"),
            src: PathBuf::from("/tmp/src"),
            driver: PathBuf::from("/tmp/driver"),
            out: PathBuf::from("/tmp/out"),
        }
    }

    fn test_versions() -> Versions {
        Versions {
            kernel_sha256: "kernel-sha".to_owned(),
            kernel_commit: "kernel-commit".to_owned(),
            libkrunfw_commit: "libkrunfw-commit".to_owned(),
            ..Versions::default()
        }
    }

    fn linux_config() -> TestResult<Config> {
        let driver = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        Ok(load_config(
            &driver,
            &driver.join("../../versions.toml"),
            Target::X86_64_Linux,
        )?)
    }

    fn kernel_parts(config: &Config) -> Result<Vec<String>, DriverError> {
        kernel_stamp_parts(
            "config-hash",
            &test_versions(),
            Target::X86_64_Linux,
            &config.kernel,
            "19.1.7",
            "19.1.7",
        )
    }

    fn bundle_parts(config: &Config) -> Result<Vec<String>, DriverError> {
        let bundler = BundlerBuilder::new()
            .format(config.bundle.format)
            .page_size(config.bundle.page_size)
            .input(config.bundle.input.clone())
            .build()?;
        bundle_stamp_parts("artifact-sha", Target::X86_64_Linux, &bundler)
    }

    fn lib_parts(config: &Config) -> Result<Vec<String>, DriverError> {
        let canonical = String::from_utf8_lossy(&config.link.canonical_bytes()?).into_owned();
        Ok(lib_stamp_parts(
            "kernel-stamp",
            "bundle-stamp",
            "artifact-sha",
            &canonical,
        ))
    }

    #[test]
    fn kernel_stamp_parts_keep_the_clang_order() -> TestResult<()> {
        let config = linux_config()?;
        let parts = kernel_parts(&config)?;
        assert_eq!(parts.len(), 8);
        assert_eq!(parts[0], "config-hash");
        assert_eq!(parts[1], "kernel-sha");
        assert_eq!(parts[2], "kernel-commit");
        assert_eq!(parts[3], "libkrunfw-commit");
        assert_eq!(parts[4], "linux_amd64");
        assert!(parts[5].contains("\"arch\":\"x86_64\""), "parts: {parts:?}");
        assert_eq!(parts[6], "19.1.7");
        assert_eq!(parts[7], "19.1.7");
        Ok(())
    }

    #[test]
    fn stamp_parts_separate_the_config_sections() -> TestResult<()> {
        let base = linux_config()?;
        let base_kernel = kernel_parts(&base)?;
        let base_bundle = bundle_parts(&base)?;
        let base_lib = lib_parts(&base)?;

        // A link-only change moves the library stamp only.
        let mut link_changed = base.clone();
        link_changed.link.lib_name = "other.so.6.0.0".to_owned();
        assert_eq!(kernel_parts(&link_changed)?, base_kernel);
        assert_eq!(bundle_parts(&link_changed)?, base_bundle);
        assert_ne!(lib_parts(&link_changed)?, base_lib);

        // A kernel-only change moves the kernel stamp only.
        let mut kernel_changed = base.clone();
        kernel_changed.kernel.disable.push("KVM".to_owned());
        assert_ne!(kernel_parts(&kernel_changed)?, base_kernel);
        assert_eq!(bundle_parts(&kernel_changed)?, base_bundle);
        assert_eq!(lib_parts(&kernel_changed)?, base_lib);

        // A bundle-only change moves the bundle stamp only.
        let mut bundle_changed = base.clone();
        bundle_changed.bundle.page_size = 4096;
        assert_eq!(kernel_parts(&bundle_changed)?, base_kernel);
        assert_ne!(bundle_parts(&bundle_changed)?, base_bundle);
        assert_eq!(lib_parts(&bundle_changed)?, base_lib);

        // An expected-only change moves no stamp.
        let mut expected_changed = base.clone();
        expected_changed.expected.kernel_image_sha256 = Some("deadbeef".to_owned());
        expected_changed.expected.clang_version = Some("20.1.0".to_owned());
        expected_changed.expected.lld_version = Some("20.1.0".to_owned());
        assert_eq!(kernel_parts(&expected_changed)?, base_kernel);
        assert_eq!(bundle_parts(&expected_changed)?, base_bundle);
        assert_eq!(lib_parts(&expected_changed)?, base_lib);
        assert_eq!(expected_changed.canonical_bytes()?, base.canonical_bytes()?);
        Ok(())
    }

    #[test]
    fn driver_builder_defaults_to_the_cpu_count_and_no_force() -> TestResult<()> {
        let builder = DriverBuilder::new(Target::X86_64_Linux, test_paths(), linux_config()?);
        let expected =
            std::thread::available_parallelism().map_or(super::DEFAULT_JOBS, |count| count.get());
        assert_eq!(builder.jobs, expected);
        assert_eq!(builder.rebuild, super::Rebuild::Reuse);
        let builder = builder
            .jobs(2)
            .jobs(3)
            .rebuild(super::Rebuild::Force)
            .rebuild(super::Rebuild::Reuse);
        assert_eq!(builder.jobs, 3);
        assert_eq!(builder.rebuild, super::Rebuild::Reuse);
        Ok(())
    }

    #[test]
    fn remove_stale_libkrunfw_outputs_keeps_only_the_current_library() -> TestResult<()> {
        let dir = std::env::temp_dir().join(format!(
            "cakwe-libkrunfw-driver-stale-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("libkrunfw.so.5"), b"old")?;
        std::fs::write(dir.join("libkrunfw.so.6.0.0"), b"current")?;
        std::fs::write(dir.join("unrelated.txt"), b"keep")?;
        std::fs::create_dir(dir.join("libkrunfw-dir"))?;

        super::remove_stale_libkrunfw_outputs(&dir, "libkrunfw.so.6.0.0")?;

        assert!(
            !dir.join("libkrunfw.so.5").exists(),
            "the stale library must go"
        );
        assert!(
            dir.join("libkrunfw.so.6.0.0").is_file(),
            "the current library stays"
        );
        assert!(dir.join("unrelated.txt").is_file(), "unrelated files stay");
        assert!(dir.join("libkrunfw-dir").is_dir(), "directories stay");
        Ok(())
    }

    #[test]
    fn lib_is_cached_requires_a_stamp_match() -> TestResult<()> {
        let dir = std::env::temp_dir().join(format!(
            "cakwe-libkrunfw-driver-libcache-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let lib_path = dir.join("libkrunfw.so.6.0.0");
        std::fs::write(&lib_path, b"library bytes")?;
        let stamp_path = dir.join(".stamp");
        write_stamp_atomic(&stamp_path, "matching-stamp")?;

        assert!(
            super::lib_is_cached(
                super::Rebuild::Reuse,
                &stamp_path,
                "matching-stamp",
                &lib_path
            ),
            "a stamp match reuses the library"
        );
        assert!(
            !super::lib_is_cached(super::Rebuild::Reuse, &stamp_path, "stale-stamp", &lib_path),
            "a stamp mismatch rebuilds despite the existing library"
        );
        assert!(
            !super::lib_is_cached(
                super::Rebuild::Force,
                &stamp_path,
                "matching-stamp",
                &lib_path
            ),
            "a forced build never reuses"
        );
        Ok(())
    }

    #[test]
    fn driver_builder_rejects_a_zero_job_count() -> TestResult<()> {
        let builder =
            DriverBuilder::new(Target::X86_64_Linux, test_paths(), linux_config()?).jobs(0);
        let error = builder.build().err().ok_or("a zero job count must fail")?;
        assert!(matches!(
            error,
            DriverError::Cli(CliError::InvalidNumber { .. })
        ));
        assert_eq!(
            error.to_string(),
            "the value `0` is not a valid job count. Set JOBS to a positive integer."
        );
        Ok(())
    }
}
