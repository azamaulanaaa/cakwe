//! Kernel build stage for the libkrunfw driver.
//!
//! Kbuild compiles the guest kernel with the LLVM tools.
//! This module prepares the kernel tree and runs Kbuild.
//! The kernel config changes come from the merged config kernel section.
//! The clang value and the LLVM tools come from the clang module.
//! The downloader fetches the pinned kernel tarball.

use crate::builder::{Paths, create_dir_all};
use crate::config::Config;
use crate::error::DriverError;
use crate::kernel_config as kernel_editor;
use crate::target::{KBUILD_TIMESTAMP, KERNEL_DIR, KERNEL_TARBALL};
use cakwe_clang::fsutil::{
    FsError, path_exists, read_file_limited, sha256_file_hex, write_atomic, write_stamp_atomic,
};
use cakwe_clang::{
    Clang, ClangError, Downloader, DownloaderError, LlvmTools, check_tool, run,
    run_logged_env_cleared,
};
use std::path::{Path, PathBuf};

/// The read limit for small text inputs, in bytes.
const COPY_CHUNK_SIZE: usize = 1 << 20;

/// One error of the kernel stage.
#[derive(Debug, thiserror::Error)]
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

impl KernelError {
    /// Return the stable error name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::MissingKernelVersion { .. } => "MissingKernelVersion",
            Self::MissingAutoConf { .. } => "MissingAutoConf",
        }
    }
}

const _: () = {
    const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<KernelError>();
};

/// The kernel stage builder.
///
/// The builder holds the merged config.
/// The kernel stage reads the kernel section from the config.
/// The kernel copy step reads the bundle input path from the config.
/// The expected-hash check reads the expected section from the config.
pub struct KernelBuilder<'a> {
    config: &'a Config,
    clang: &'a Clang,
    lld_version: &'a str,
    paths: &'a Paths,
    tools: &'a LlvmTools,
    jobs: usize,
    downloader: &'a Downloader,
}

impl<'a> KernelBuilder<'a> {
    /// Build a kernel stage builder from the merged config.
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

    /// Check one kernel image hash against the expected hash.
    ///
    /// The function passes for a match and with no expected hash.
    ///
    /// # Errors
    ///
    /// The function returns `ChecksumMismatch` for a
    /// mismatch. The fail-closed check stops the build instead of
    /// embedding a kernel that escaped the expected pin.
    pub fn check_expected_kernel_image(&self, actual: &str) -> Result<(), DriverError> {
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
    /// The function reads the version from the extracted tree when absent.
    ///
    /// # Errors
    ///
    /// The function returns `MissingKernelVersion` with no version source.
    pub fn ensure_kernel_version(&self, version_path: &Path) -> Result<(), DriverError> {
        ensure_kernel_version(self.paths, version_path)
    }

    /// Build the guest kernel with Kbuild and the LLVM tools.
    ///
    /// The function returns the SHA-256 of the preserved kernel image.
    ///
    /// # Errors
    ///
    /// The function returns the error of the first failed step.
    pub fn build_kernel(&self, kernel_stamp: &str) -> Result<String, DriverError> {
        require_build_tools()?;

        let tarball = self.paths.src.join(KERNEL_TARBALL);
        let kernel_url = format!(
            "https://github.com/libkrun/linux/archive/{}.tar.gz",
            self.config.versions.kernel_commit
        );
        self.downloader.ensure_tarball(
            &tarball,
            &kernel_url,
            &self.config.versions.kernel_sha256,
        )?;

        let kernel_dir = self.paths.src.join(KERNEL_DIR);
        self.prepare_kernel_tree()?;

        let make_args: Vec<String> = vec![
            "make".to_owned(),
            "-C".to_owned(),
            kernel_dir.display().to_string(),
            format!("ARCH={}", self.config.kernel.arch),
            "LLVM=1".to_owned(),
            format!("CROSS_COMPILE={}", self.config.kernel.cross_compile),
            format!("-j{}", self.jobs),
            format!("CC={}", self.clang.program().display()),
            format!("HOSTCC={}", self.clang.program().display()),
            format!("LD={}", self.tools.ld()),
            format!("AR={}", self.tools.ar()),
            format!("NM={}", self.tools.nm()),
            format!("OBJCOPY={}", self.tools.objcopy()),
            format!("OBJDUMP={}", self.tools.objdump()),
            format!("READELF={}", self.tools.readelf()),
            format!("STRIP={}", self.tools.strip()),
            format!("KBUILD_BUILD_TIMESTAMP={KBUILD_TIMESTAMP}"),
            "KBUILD_BUILD_USER=root".to_owned(),
            "KBUILD_BUILD_HOST=libkrunfw".to_owned(),
        ];
        fn arg_refs(args: &[String]) -> Vec<&str> {
            args.iter().map(String::as_str).collect()
        }

        // Kbuild runs with a cleared host environment. Host variables must
        // not leak into the kernel build as hidden inputs. Only PATH,
        // PKG_CONFIG_PATH, and LD_LIBRARY_PATH cross. Tool names still
        // resolve. The libelf probe still resolves. Built host tools
        // still load the conda libelf library at run time. The mise
        // environment sets the last two variables.
        let mut kbuild_env: Vec<(String, String)> = Vec::new();
        if let Some(path) = std::env::var_os("PATH") {
            kbuild_env.push(("PATH".to_owned(), path.to_string_lossy().into_owned()));
        }
        if let Some(path) = std::env::var_os("PKG_CONFIG_PATH").filter(|path| !path.is_empty()) {
            let value = path.to_string_lossy().into_owned();
            kbuild_env.push(("PKG_CONFIG_PATH".to_owned(), value));
        }
        if let Some(path) = std::env::var_os("LD_LIBRARY_PATH").filter(|path| !path.is_empty()) {
            let value = path.to_string_lossy().into_owned();
            kbuild_env.push(("LD_LIBRARY_PATH".to_owned(), value));
        }
        let kbuild_env_refs: Vec<(&str, &str)> = kbuild_env
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();

        let olddef_log = self.paths.out.join("olddefconfig.log");
        let mut olddef_args = make_args.clone();
        olddef_args.push("olddefconfig".to_owned());
        run_logged_env_cleared(&arg_refs(&olddef_args), &olddef_log, &kbuild_env_refs)?;

        // olddefconfig can reselect a disabled symbol.
        // Apply every kernel change again after configuration.
        let dot_config = kernel_dir.join(".config");
        kernel_editor::apply(&dot_config, &self.config.kernel.changes())?;

        let build_log = self.paths.out.join("kernel-build.log");
        run_logged_env_cleared(&arg_refs(&make_args), &build_log, &kbuild_env_refs)?;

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
        let kernel_version_file = self.paths.out.join("kernel-version.txt");
        write_kernel_version(&kernel_version_file, &kernel_version_text)?;

        // Preserve the kernel image before the shared tree is deleted by the
        // next kernel rebuild. Later stages read only this copy.
        let built_kernel = kernel_dir.join(&self.config.bundle.input);
        let kernel_artifact = self.paths.out.join("kernel-image");
        std::fs::copy(&built_kernel, &kernel_artifact).map_err(|source| FsError::WriteFile {
            path: kernel_artifact.clone(),
            source,
        })?;
        let artifact_sha = sha256_file_hex(&kernel_artifact)?;
        self.check_expected_kernel_image(&artifact_sha)?;
        let kernel_stamp_path = self.paths.out.join(".kernel-stamp");
        write_atomic(
            &kernel_stamp_path,
            format!("{kernel_stamp}\n{artifact_sha}\n").as_bytes(),
        )?;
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
            .join(format!("linux-{}", self.config.versions.kernel_commit));
        if archive_dir != kernel_dir {
            std::fs::rename(&archive_dir, &kernel_dir).map_err(|source| FsError::WriteFile {
                path: kernel_dir.clone(),
                source,
            })?;
        }

        let config_path = self.paths.src.join(&self.config.kernel.seed_config);
        let config_data = read_file_limited(&config_path, COPY_CHUNK_SIZE as u64)?;
        let dot_config = kernel_dir.join(".config");
        write_atomic(&dot_config, &config_data)?;

        kernel_editor::apply(&dot_config, &self.config.kernel.changes())?;
        Ok(())
    }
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
pub fn expected_kernel_image_warning(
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

/// Keep the kernel version file on a cache hit.
///
/// The function returns at once when the file holds a version.
/// The function reads the version from the extracted tree when absent.
///
/// # Errors
///
/// The function returns `MissingKernelVersion` with no version source.
fn ensure_kernel_version(paths: &Paths, version_path: &Path) -> Result<(), DriverError> {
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
    let kernel_dir = paths.src.join(KERNEL_DIR);
    let utsrelease = kernel_dir.join("include/generated/utsrelease.h");
    let version = read_kernel_version(&utsrelease)?;
    write_kernel_version(version_path, &version)?;
    Ok(())
}

/// Require the host build tools that Kbuild needs beside the LLVM tools.
///
/// The binutils operations Kbuild needs come from the LLVM tool set.
/// Only the host-side build tools are checked here.
///
/// # Errors
///
/// The function returns `MissingTool` for the first missing tool.
fn require_build_tools() -> Result<(), ClangError> {
    for tool in ["make", "tar", "bc", "bison", "flex", "perl"] {
        check_tool(tool)?;
    }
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
    let marker_at = text.find("UTS_RELEASE").ok_or_else(missing)?;
    let after_marker = &text[marker_at + "UTS_RELEASE".len()..];
    let open_at = after_marker.find('"').ok_or_else(missing)?;
    let rest = &after_marker[open_at + 1..];
    let close_at = rest.find('"').ok_or_else(missing)?;
    let version = rest[..close_at].trim_matches([' ', '\t', '\r', '\n']);
    if version.is_empty() {
        return Err(missing());
    }
    Ok(version.to_owned())
}

/// Write the guest kernel version to one file.
///
/// The function writes the version text plus one newline.
/// The write is atomic.
fn write_kernel_version(path: &Path, version: &str) -> Result<(), FsError> {
    write_stamp_atomic(path, &format!("{version}\n"))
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
    fn check_expected_kernel_image_fails_closed_on_a_mismatch() -> TestResult<()> {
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
        // The hash check needs no tools. The version strings pass
        // literally below. Skip the check on a host without the
        // LLVM tools instead of failing an unrelated unit run.
        let tools = match LlvmTools::resolve() {
            Ok(tools) => tools,
            Err(_) => return Ok(()),
        };
        let clang = match ClangBuilder::new()
            .target(Target::X86_64_Linux.clang_target())
            .build()
        {
            Ok(clang) => clang,
            Err(_) => return Ok(()),
        };
        let downloader = DownloaderBuilder::new().build()?;
        let builder =
            super::KernelBuilder::new(&config, &clang, "20.1.0", &paths, &tools, 2, &downloader);

        assert!(builder.check_expected_kernel_image("expected123").is_ok());
        let result = builder.check_expected_kernel_image("actual999");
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
    fn kernel_error_names_are_unique() {
        use super::KernelError;
        let errors = vec![
            KernelError::MissingKernelVersion {
                path: PathBuf::from("/tmp/kernel-version.txt"),
            },
            KernelError::MissingAutoConf {
                path: PathBuf::from("/tmp/auto.conf"),
            },
        ];
        assert_ne!(errors[0].name(), errors[1].name());
        for error in &errors {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message for {} holds a semicolon: {message}",
                error.name()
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
        std::fs::write(&path, "#define UTS_RELEASE \"7.3.6\"\n")?;
        assert_eq!(read_kernel_version(&path)?, "7.3.6");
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
