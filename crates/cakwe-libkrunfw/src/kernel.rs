//! Kernel build stage for the libkrunfw driver.
//!
//! Kbuild compiles the guest kernel with the LLVM tools.
//! This module prepares the kernel tree and runs Kbuild.
//! The kernel config changes come from the merged config kernel section.
//! The clang value and the LLVM tools come from the clang module.
//! The downloader fetches the pinned kernel tarball.

use crate::builder::{Paths, create_dir_all};
use crate::config::{Config, kernel_tarball_url, seed_config_path};
use crate::error::DriverError;
use crate::kernel_build::{self, expected_kernel_image_warning};
use crate::kernel_cache;
use crate::kernel_config as kernel_editor;
use crate::target::{KERNEL_DIR, KERNEL_TARBALL};
use cakwe_clang::fsutil::{FsError, path_exists, read_file_limited, sha256_file_hex, write_atomic};
use cakwe_clang::{Clang, Downloader, DownloaderError, LlvmTools, run};
use std::path::{Path, PathBuf};

/// The read limit for small text inputs, in bytes.
const COPY_CHUNK_SIZE: usize = 1 << 20;

/// One error of the kernel stage.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KernelError {
    /// The build cannot read the guest kernel version.
    #[error(
        "the build cannot read the guest kernel version from `{path}`. \
         Run the build again."
    )]
    MissingKernelVersion {
        /// The file that should hold the version.
        path: PathBuf,
    },
    /// Kbuild did not write the auto configuration file.
    #[error("kbuild did not write `{path}`")]
    MissingAutoConf {
        /// The auto configuration file that kbuild did not write.
        path: PathBuf,
    },
}

const _: () = {
    const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<KernelError>();
};

/// The kernel stage context.
///
/// The stage holds the merged config and the resolved build inputs.
/// The kernel stage reads the kernel section from the config.
/// The kernel copy step reads the bundle input path from the config.
/// The expected-hash validation reads the expected section from the config.
pub struct KernelStage<'a> {
    config: &'a Config,
    clang: &'a Clang,
    lld_version: &'a str,
    paths: &'a Paths,
    tools: &'a LlvmTools,
    jobs: usize,
    downloader: &'a Downloader,
}

impl<'a> KernelStage<'a> {
    /// Create a kernel stage from the build inputs.
    pub fn new(
        config: &'a Config,
        clang: &'a Clang,
        lld_version: &'a str,
        paths: &'a Paths,
        tools: &'a LlvmTools,
        jobs: usize,
        downloader: &'a Downloader,
    ) -> Self {
        Self {
            config,
            clang,
            lld_version,
            paths,
            tools,
            jobs,
            downloader,
        }
    }

    /// Validate one kernel image hash against the expected hash.
    ///
    /// The function passes for a match and with no expected hash.
    ///
    /// # Errors
    ///
    /// The function returns `ChecksumMismatch` for a
    /// mismatch. The fail-closed validation stops the build instead of
    /// bundling a kernel that escaped the expected pin.
    pub fn validate_expected_kernel_image(&self, actual: &str) -> Result<(), DriverError> {
        let warning = expected_kernel_image_warning(
            actual,
            self.config.expected.kernel_image_sha256.as_deref(),
            self.config.expected.clang_version.as_deref(),
            self.config.expected.lld_version.as_deref(),
            self.clang.version(),
            self.lld_version,
        );
        if let Some(warning) = warning {
            eprintln!("{warning}");
            let expected = self
                .config
                .expected
                .kernel_image_sha256
                .as_deref()
                .unwrap_or_default();
            return Err(DownloaderError::ChecksumMismatch {
                actual: actual.to_owned(),
                expected: expected.to_owned(),
            }
            .into());
        }
        Ok(())
    }

    /// Keep the kernel version file on a cache hit.
    ///
    /// The function returns at once when the file holds a version.
    /// The function writes the cached version when the cache holds one.
    /// The function reads the version from the extracted tree when absent.
    ///
    /// # Errors
    ///
    /// The function returns `MissingKernelVersion` with no version source.
    pub fn ensure_kernel_version(
        &self,
        version_path: &Path,
        version_cache: &Path,
    ) -> Result<(), DriverError> {
        ensure_kernel_version(self.paths, version_path, version_cache)
    }

    /// Build the guest kernel with Kbuild and the LLVM tools.
    ///
    /// The function returns the SHA-256 of the cached kernel image.
    /// The function stores the image, the stamp, and the version in
    /// `kernel_cache_dir`.
    ///
    /// # Errors
    ///
    /// The function returns the error of the first failed step.
    pub fn build_kernel(
        &self,
        kernel_stamp: &str,
        kernel_cache_dir: &Path,
    ) -> Result<String, DriverError> {
        kernel_build::require_build_tools()?;

        let tarball = self.paths.src.join(KERNEL_TARBALL);
        let kernel_url = kernel_tarball_url(&self.config.pins.kernel_version);
        self.downloader
            .ensure_tarball(&tarball, &kernel_url, &self.config.pins.kernel_sha256)?;

        let kernel_dir = self.paths.src.join(KERNEL_DIR);
        self.prepare_kernel_tree()?;

        let settings = kernel_build::KbuildSettings {
            arch: &self.config.kernel.arch,
            cross_compile: &self.config.kernel.cross_compile,
            jobs: self.jobs,
            clang_program: self.clang.program(),
            tools: self.tools,
        };
        let make_args = kernel_build::make_args(&settings, &kernel_dir);

        // Kbuild runs with a cleared host environment. Host variables must
        // not leak into the kernel build as hidden inputs. Only PATH,
        // PKG_CONFIG_PATH, and LD_LIBRARY_PATH cross.
        let kbuild_env = kernel_build::environment();

        let olddef_log = self.paths.out.join("olddefconfig.log");
        let olddef_args = kernel_build::olddefconfig_args(&settings, &kernel_dir);
        kernel_build::run_build_step(&olddef_args, &olddef_log, &kbuild_env)?;

        // olddefconfig can reselect a disabled symbol.
        // Apply every kernel change again after configuration.
        let dot_config = kernel_dir.join(".config");
        kernel_editor::apply(&dot_config, &self.config.kernel.changes())?;

        let build_log = self.paths.out.join("kernel-build.log");
        kernel_build::run_build_step(&make_args, &build_log, &kbuild_env)?;

        // syncconfig can drop symbols that do not exist or lack dependencies.
        // Verify the final auto.conf before bundling a wrong kernel.
        // The disable list holds HEADERS_INSTALL for every target.
        let auto_conf = kernel_dir.join("include/config/auto.conf");
        if !path_exists(&auto_conf) {
            return Err(KernelError::MissingAutoConf { path: auto_conf }.into());
        }
        kernel_editor::verify(&auto_conf, &self.config.kernel.changes())?;

        let utsrelease = kernel_dir.join("include/generated/utsrelease.h");
        let kernel_version_text = read_kernel_version(&utsrelease)?;
        let kernel_version_file = self.paths.out.join(kernel_cache::KERNEL_VERSION_FILE);
        write_kernel_version(&kernel_version_file, &kernel_version_text)?;
        let kernel_version_cache = kernel_cache_dir.join(kernel_cache::KERNEL_VERSION_FILE);
        kernel_cache::write_version(&kernel_version_cache, &kernel_version_text)?;

        // Preserve the kernel image before the shared tree is deleted by the
        // next kernel rebuild. Later stages read only the cached copy.
        let built_kernel = kernel_dir.join(&self.config.bundle.input);
        let kernel_artifact = kernel_cache_dir.join(kernel_cache::KERNEL_IMAGE_FILE);
        std::fs::copy(&built_kernel, &kernel_artifact).map_err(|source| FsError::WriteFile {
            path: kernel_artifact.clone(),
            source,
        })?;
        let artifact_sha = sha256_file_hex(&kernel_artifact)?;
        self.validate_expected_kernel_image(&artifact_sha)?;
        let kernel_stamp_path = kernel_cache_dir.join(kernel_cache::KERNEL_STAMP_FILE);
        kernel_cache::write_stamp(&kernel_stamp_path, kernel_stamp, &artifact_sha)?;
        Ok(artifact_sha)
    }

    /// Extract the kernel tarball and seed its `.config`.
    ///
    /// The function deletes the shared kernel tree first.
    /// The function applies the kernel changes to the copied config.
    ///
    /// # Errors
    ///
    /// The function returns the error of the first failed step.
    pub fn prepare_kernel_tree(&self) -> Result<(), DriverError> {
        let kernel_dir = self.paths.src.join(KERNEL_DIR);
        let tarball = self.paths.src.join(KERNEL_TARBALL);
        if path_exists(&kernel_dir) {
            std::fs::remove_dir_all(&kernel_dir).map_err(|source| FsError::WriteFile {
                path: kernel_dir.clone(),
                source,
            })?;
        }
        create_dir_all(&self.paths.src)?;
        // The tarball SHA-256 is verified in the downloader before this
        // extraction. Containment then relies on GNU tar: modern
        // tar refuses `..` members, strips leading `/` from member
        // names, and blocks extraction through member symlinks.
        run(&[
            "tar",
            "--no-same-owner",
            "-xf",
            &tarball.display().to_string(),
            "-C",
            &self.paths.src.display().to_string(),
        ])?;
        let archive_dir = self
            .paths
            .src
            .join(format!("linux-{}", self.config.pins.kernel_version));
        if archive_dir != kernel_dir {
            std::fs::rename(&archive_dir, &kernel_dir).map_err(|source| FsError::WriteFile {
                path: kernel_dir.clone(),
                source,
            })?;
        }

        let config_path = seed_config_path(&self.paths.driver, &self.config.kernel.seed_config);
        let config_data = read_file_limited(&config_path, COPY_CHUNK_SIZE as u64)?;
        let dot_config = kernel_dir.join(".config");
        write_atomic(&dot_config, &config_data)?;

        kernel_editor::apply(&dot_config, &self.config.kernel.changes())?;
        Ok(())
    }
}

/// Keep the kernel version file on a cache hit.
///
/// The function returns at once when the file holds a version.
/// The function writes the cached version when the cache holds one.
/// The function reads the version from the extracted tree when absent.
///
/// # Errors
///
/// The function returns `MissingKernelVersion` with no version source.
fn ensure_kernel_version(
    paths: &Paths,
    version_path: &Path,
    version_cache: &Path,
) -> Result<(), DriverError> {
    if path_exists(version_path) {
        match read_file_limited(version_path, 4096) {
            Ok(data) => {
                let text = String::from_utf8_lossy(&data);
                if !text.trim_matches([' ', '\t', '\r', '\n']).is_empty() {
                    return Ok(());
                }
            }
            Err(_) => {
                return Err(KernelError::MissingKernelVersion {
                    path: version_path.to_path_buf(),
                }
                .into());
            }
        }
    }
    if let Some(version) = kernel_cache::read_version(version_cache) {
        write_kernel_version(version_path, &version)?;
        return Ok(());
    }
    let kernel_dir = paths.src.join(KERNEL_DIR);
    let utsrelease = kernel_dir.join("include/generated/utsrelease.h");
    let version = read_kernel_version(&utsrelease)?;
    write_kernel_version(version_path, &version)?;
    kernel_cache::write_version(version_cache, &version)?;
    Ok(())
}

/// Read the guest kernel version from one utsrelease.h file.
///
/// The function extracts the UTS_RELEASE text.
///
/// # Errors
///
/// The function returns `MissingKernelVersion` with no version text.
pub fn read_kernel_version(path: &Path) -> Result<String, KernelError> {
    let missing = || KernelError::MissingKernelVersion {
        path: path.to_path_buf(),
    };
    let data = read_file_limited(path, COPY_CHUNK_SIZE as u64).map_err(|_| missing())?;
    let text = String::from_utf8_lossy(&data);
    kernel_cache::parse_kernel_release(&text).ok_or_else(missing)
}

/// Write the guest kernel version to one file.
///
/// The function writes the version text plus one newline.
/// The write is atomic.
fn write_kernel_version(path: &Path, version: &str) -> Result<(), FsError> {
    kernel_cache::write_version(path, version)
}

#[cfg(test)]
mod tests {
    use super::{expected_kernel_image_warning, read_kernel_version};
    use std::path::PathBuf;

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    fn warn(
        actual: &str,
        expected: Option<&str>,
        expected_clang: Option<&str>,
        expected_lld: Option<&str>,
        actual_clang: &str,
        actual_lld: &str,
    ) -> Option<String> {
        expected_kernel_image_warning(
            actual,
            expected,
            expected_clang,
            expected_lld,
            actual_clang,
            actual_lld,
        )
    }

    #[test]
    fn expected_warning_is_silent_for_a_match() {
        assert_eq!(
            warn("abc123", Some("abc123"), None, None, "20.1.0", "20.1.0"),
            None
        );
        assert_eq!(
            warn(
                "abc123",
                Some("abc123"),
                Some("19.1.7"),
                Some("19.1.7"),
                "20.1.0",
                "20.1.0"
            ),
            None
        );
    }

    #[test]
    fn expected_warning_is_silent_with_no_expected_hash() {
        assert_eq!(warn("abc123", None, None, None, "19.1.7", "19.1.7"), None);
    }

    #[test]
    fn expected_warning_states_both_hashes_and_the_stamp_escape() {
        let warning = warn(
            "actual123",
            Some("expected456"),
            Some("19.1.7"),
            Some("19.1.7"),
            "19.1.7",
            "19.1.7",
        )
        .unwrap_or_default();
        assert!(warning.contains("`actual123`"), "warning: {warning}");
        assert!(warning.contains("`expected456`"), "warning: {warning}");
        assert!(
            warning.contains("toolchain is unchanged"),
            "warning: {warning}"
        );
        assert!(
            warning.contains("escaped the cache stamp"),
            "warning: {warning}"
        );
        assert!(
            warning.contains("changed without a stamp change"),
            "warning: {warning}"
        );
        assert!(warning.contains("Review the change"), "warning: {warning}");
        assert!(
            warning.contains("[expected] kernel_image_sha256"),
            "warning: {warning}"
        );
        assert!(!warning.contains(';'), "warning: {warning}");
    }

    #[test]
    fn expected_warning_with_no_toolchain_pin_treats_toolchain_as_unchanged() {
        let warning = warn(
            "actual123",
            Some("expected456"),
            None,
            None,
            "19.1.7",
            "19.1.7",
        )
        .unwrap_or_default();
        assert!(
            warning.contains("toolchain is unchanged"),
            "warning: {warning}"
        );
        assert!(
            warning.contains("escaped the cache stamp"),
            "warning: {warning}"
        );
    }

    #[test]
    fn expected_warning_states_toolchain_change_with_both_versions() {
        let warning = warn(
            "actual123",
            Some("expected456"),
            Some("19.1.7"),
            Some("19.1.7"),
            "20.1.0",
            "20.1.0",
        )
        .unwrap_or_default();
        assert!(warning.contains("`actual123`"), "warning: {warning}");
        assert!(warning.contains("`expected456`"), "warning: {warning}");
        assert!(warning.contains("toolchain changed"), "warning: {warning}");
        assert!(
            warning.contains("expected clang version is `19.1.7`"),
            "warning: {warning}"
        );
        assert!(
            warning.contains("actual clang version is `20.1.0`"),
            "warning: {warning}"
        );
        assert!(
            warning.contains("expected LLD version is `19.1.7`"),
            "warning: {warning}"
        );
        assert!(
            warning.contains("actual LLD version is `20.1.0`"),
            "warning: {warning}"
        );
        assert!(
            warning.contains("Review the new toolchain output"),
            "warning: {warning}"
        );
        assert!(
            warning.contains("[expected] kernel_image_sha256, clang_version, and lld_version"),
            "warning: {warning}"
        );
        assert!(
            !warning.contains("escaped the cache stamp"),
            "warning: {warning}"
        );
        assert!(!warning.contains(';'), "warning: {warning}");
    }

    #[test]
    fn expected_warning_states_toolchain_change_for_lld_only() {
        let warning = warn(
            "actual123",
            Some("expected456"),
            Some("19.1.7"),
            Some("19.1.7"),
            "19.1.7",
            "20.0.0",
        )
        .unwrap_or_default();
        assert!(warning.contains("toolchain changed"), "warning: {warning}");
        assert!(
            warning.contains("actual LLD version is `20.0.0`"),
            "warning: {warning}"
        );
    }

    #[test]
    fn validate_expected_kernel_image_fails_closed_on_a_mismatch() -> TestResult<()> {
        use crate::builder::Paths;
        use crate::config::load_config;
        use crate::error::DriverError;
        use crate::target::Target;
        use cakwe_clang::{ClangBuilder, DownloaderBuilder, DownloaderError, LlvmTools};
        use std::path::PathBuf;

        let driver = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let mut config = load_config(
            &driver,
            &driver.join("tests/data/versions.toml"),
            Target::X86_64_Linux,
        )?;
        config.expected.kernel_image_sha256 = Some("expected123".to_owned());
        let paths = Paths {
            cache: PathBuf::from("/tmp/cache"),
            src: PathBuf::from("/tmp/src"),
            driver: PathBuf::from("/tmp/driver"),
            out: PathBuf::from("/tmp/out"),
        };
        // The hash validation needs no tools. The version strings pass
        // literally below. Skip the check on a host without the
        // LLVM tools instead of failing an unrelated unit run.
        let tools = match LlvmTools::resolve() {
            Ok(tools) => tools,
            Err(_) => return Ok(()),
        };
        let clang = match ClangBuilder::new()
            .target(Target::X86_64_Linux.clang_target())
            .resolve()
        {
            Ok(clang) => clang,
            Err(_) => return Ok(()),
        };
        let downloader = DownloaderBuilder::new().build()?;
        let stage =
            super::KernelStage::new(&config, &clang, "20.1.0", &paths, &tools, 2, &downloader);

        assert!(stage.validate_expected_kernel_image("expected123").is_ok());
        let result = stage.validate_expected_kernel_image("actual999");
        match result {
            Err(DriverError::Downloader(DownloaderError::ChecksumMismatch {
                actual,
                expected,
            })) => {
                assert_eq!(actual, "actual999");
                assert_eq!(expected, "expected123");
            }
            other => assert!(other.is_err(), "a hash mismatch must fail closed"),
        }
        Ok(())
    }

    #[test]
    fn kernel_error_messages_hold_no_semicolon() {
        use super::KernelError;
        let errors = vec![
            KernelError::MissingKernelVersion {
                path: PathBuf::from("/tmp/kernel-version.txt"),
            },
            KernelError::MissingAutoConf {
                path: PathBuf::from("/tmp/auto.conf"),
            },
        ];
        for error in &errors {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message for {error} holds a semicolon: {message}"
            );
        }
    }

    #[test]
    fn read_kernel_version_extracts_the_uts_release_text() -> TestResult<()> {
        let dir = std::env::temp_dir().join(format!(
            "cakwe-libkrunfw-driver-kernel-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        let path: PathBuf = dir.join("utsrelease.h");
        std::fs::write(&path, "#define UTS_RELEASE \"7.3.8\"\n")?;
        assert_eq!(read_kernel_version(&path)?, "7.3.8");
        Ok(())
    }

    #[test]
    fn read_kernel_version_rejects_a_file_without_the_marker() -> TestResult<()> {
        let dir = std::env::temp_dir().join(format!(
            "cakwe-libkrunfw-driver-kernel-nomarker-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        let path: PathBuf = dir.join("utsrelease.h");
        std::fs::write(&path, "#define SOMETHING_ELSE 1\n")?;
        let result = read_kernel_version(&path);
        assert!(result.is_err(), "a missing marker must fail");
        Ok(())
    }
}
