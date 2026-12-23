//! Error type and shared constants for the libkrunfw Rust driver.
//!
//! The driver is a command line application.
//! A message states one problem.
//! A message can state one fix.
//! The message states a fix when the reader can act on the fix.
//! The message states the problem only when the reader cannot act.
//! A fix message ends with a period.
//! A problem only message carries no trailing period.
//! A message holds no semicolon.
//! A value that failed stands in backticks.
//!
//! Each module owns one sub-enum for the errors that the module raises.
//! The top-level enum wraps each sub-enum in a transparent variant.
//! The top-level `name` delegates to the sub-enum `name`.

use crate::cli::CliError;
use crate::config::ConfigError;
use crate::kernel::KernelError;
use crate::kernel_bundle::BundleError;
use crate::kernel_config::KernelConfigError;
use cakwe_clang::ClangError;
use cakwe_clang::DownloaderError;
use cakwe_clang::ExecError;
use cakwe_clang::LinkerError;
use cakwe_clang::fsutil::FsError;

/// One error of the libkrunfw driver.
#[derive(Debug, thiserror::Error)]
pub enum DriverError {
    /// A clang error.
    #[error(transparent)]
    Clang(#[from] ClangError),
    /// A kernel stage error.
    #[error(transparent)]
    Kernel(#[from] KernelError),
    /// A command line error.
    #[error(transparent)]
    Cli(#[from] CliError),
    /// A source download error.
    #[error(transparent)]
    Downloader(#[from] DownloaderError),
    /// A command execution error.
    #[error(transparent)]
    Exec(#[from] ExecError),
    /// A file system error.
    #[error(transparent)]
    Fs(#[from] FsError),
    /// A merged config error.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// A kernel config editor error.
    #[error(transparent)]
    KernelConfig(#[from] KernelConfigError),
    /// A library linker error.
    #[error(transparent)]
    Linker(#[from] LinkerError),
    /// A kernel bundle error.
    #[error(transparent)]
    Bundle(#[from] BundleError),
}

impl DriverError {
    /// Return the stable error name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Clang(error) => error.name(),
            Self::Kernel(error) => error.name(),
            Self::Cli(error) => error.name(),
            Self::Downloader(error) => error.name(),
            Self::Exec(error) => error.name(),
            Self::Fs(error) => error.name(),
            Self::Config(error) => error.name(),
            Self::KernelConfig(error) => error.name(),
            Self::Linker(error) => error.name(),
            Self::Bundle(error) => error.name(),
        }
    }
}

const _: () = {
    const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<DriverError>();
};

#[cfg(test)]
mod tests {
    use super::DriverError;
    use crate::cli::CliError;
    use crate::config::ConfigError;
    use crate::kernel::KernelError;
    use crate::kernel_bundle::BundleError;
    use crate::kernel_config::KernelConfigError;
    use cakwe_clang::ClangError;
    use cakwe_clang::DownloaderError;
    use cakwe_clang::ExecError;
    use cakwe_clang::LinkerError;
    use cakwe_clang::fsutil::FsError;
    use cakwe_versions::LicenseError;

    use std::path::PathBuf;

    fn test_io_error() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::NotFound, "test error")
    }

    /// Return one value per error variant.
    ///
    /// Add each new variant to this list.
    fn all_errors() -> Vec<DriverError> {
        vec![
            DriverError::Clang(ClangError::MissingTool {
                tool: "ld.lld".to_owned(),
                package: "lld".to_owned(),
            }),
            DriverError::Clang(ClangError::MacosBuildNeedsMacosHost),
            DriverError::Clang(ClangError::HostTargetUnknown {
                host: "riscv64-freebsd".to_owned(),
            }),
            DriverError::Kernel(KernelError::MissingKernelVersion {
                path: PathBuf::from("/tmp/kernel-version.txt"),
            }),
            DriverError::Kernel(KernelError::MissingAutoConf {
                path: PathBuf::from("/tmp/auto.conf"),
            }),
            DriverError::Cli(CliError::InvalidNumber {
                value: "many".to_owned(),
            }),
            DriverError::Cli(CliError::MissingPrebuiltLibrary {
                path: PathBuf::from("/tmp/libkrunfw.so"),
            }),
            DriverError::Cli(CliError::DriverDirNotFound {
                root: PathBuf::from("/tmp"),
            }),
            DriverError::Downloader(DownloaderError::InvalidCheckoutDir {
                path: PathBuf::from("/tmp/libkrunfw"),
            }),
            DriverError::Downloader(DownloaderError::CommitMismatch {
                actual: "aaaa".to_owned(),
                expected_ref: "v6.0.0".to_owned(),
                expected_commit: "bbbb".to_owned(),
            }),
            DriverError::Downloader(DownloaderError::ChecksumMismatch {
                actual: "aaaa".to_owned(),
                expected: "bbbb".to_owned(),
            }),
            DriverError::Downloader(DownloaderError::InvalidTimeout { seconds: 0 }),
            DriverError::Downloader(DownloaderError::DownloadFailed {
                url: "https://example.invalid/kernel.tar.gz".to_owned(),
                message: "test error".to_owned(),
            }),
            DriverError::Downloader(DownloaderError::DownloadTooLarge {
                url: "https://example.invalid/kernel.tar.gz".to_owned(),
            }),
            DriverError::Exec(ExecError::CommandFailed {
                program: "make".to_owned(),
                status: "exit status: 2".to_owned(),
            }),
            DriverError::Exec(ExecError::StartCommand {
                program: "make".to_owned(),
                source: test_io_error(),
            }),
            DriverError::Fs(FsError::ReadFile {
                path: PathBuf::from("/tmp/input"),
                source: test_io_error(),
            }),
            DriverError::Fs(FsError::WriteFile {
                path: PathBuf::from("/tmp/output"),
                source: test_io_error(),
            }),
            DriverError::Fs(FsError::CreateDir {
                path: PathBuf::from("/tmp/dir"),
                source: test_io_error(),
            }),
            DriverError::Fs(FsError::LockFailed {
                path: PathBuf::from("/tmp/.lock"),
                source: test_io_error(),
            }),
            DriverError::Fs(FsError::WorkingDirectory {
                source: test_io_error(),
            }),
            DriverError::Config(ConfigError::InvalidConfig {
                path: PathBuf::from("/tmp/config.toml"),
                detail: "bad toml".to_owned(),
            }),
            DriverError::Config(ConfigError::InvalidVersionLine { line: 2 }),
            DriverError::Config(ConfigError::MissingVersionValue {
                name: "kernel.sha256".to_owned(),
            }),
            DriverError::Config(ConfigError::InvalidLicense(LicenseError::EmptyLicense)),
            DriverError::KernelConfig(KernelConfigError::ConfigSymbolMissing {
                symbol: "KVM".to_owned(),
            }),
            DriverError::KernelConfig(KernelConfigError::ConfigSymbolKeptEnabled {
                symbol: "KVM".to_owned(),
            }),
            DriverError::KernelConfig(KernelConfigError::DuplicateChange {
                symbol: "KVM".to_owned(),
            }),
            DriverError::Linker(LinkerError::MissingOutputName),
            DriverError::Linker(LinkerError::InvalidOutputName {
                name: "a/b.so".to_owned(),
            }),
            DriverError::Bundle(BundleError::BundleBadFormat {
                value: "zip".to_owned(),
            }),
            DriverError::Bundle(BundleError::BundleBadPageSize { page_size: 1000 }),
            DriverError::Bundle(BundleError::BundleEmptyInput),
            DriverError::Bundle(BundleError::BundleNotElf64LittleEndian),
            DriverError::Bundle(BundleError::BundleNotX86_64 { machine: 183 }),
            DriverError::Bundle(BundleError::BundleBadProgramHeader),
            DriverError::Bundle(BundleError::BundleBadSegment),
            DriverError::Bundle(BundleError::BundleNoLoadSegments),
            DriverError::Bundle(BundleError::BundleBadEntryAddress),
            DriverError::Bundle(BundleError::BundleInputTooLarge {
                path: PathBuf::from("/tmp/kernel"),
            }),
        ]
    }

    #[test]
    fn all_errors_cover_every_leaf_variant() {
        // Clang 3 + Kernel 2 + Cli 3 + Downloader 6 + Exec 2 + Fs 5 +
        // Config 4 + KernelConfig 3 + Linker 2 + Bundle 10 = 40 leaf
        // variants. The wrapper variants of Clang, Downloader, Config,
        // KernelConfig, and Linker delegate to these leaves and add none.
        assert_eq!(all_errors().len(), 40);
    }

    #[test]
    fn error_messages_hold_no_semicolon() {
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
    fn problem_only_messages_have_no_trailing_period() {
        let cases: Vec<DriverError> = vec![
            DriverError::Exec(ExecError::CommandFailed {
                program: "make".to_owned(),
                status: "exit status: 2".to_owned(),
            }),
            DriverError::Downloader(DownloaderError::ChecksumMismatch {
                actual: "aaaa".to_owned(),
                expected: "bbbb".to_owned(),
            }),
            DriverError::KernelConfig(KernelConfigError::DuplicateChange {
                symbol: "KVM".to_owned(),
            }),
            DriverError::KernelConfig(KernelConfigError::ConfigSymbolMissing {
                symbol: "KVM".to_owned(),
            }),
            DriverError::KernelConfig(KernelConfigError::ConfigSymbolKeptEnabled {
                symbol: "KVM".to_owned(),
            }),
            DriverError::Kernel(KernelError::MissingAutoConf {
                path: PathBuf::from("/tmp/auto.conf"),
            }),
            DriverError::Fs(FsError::ReadFile {
                path: PathBuf::from("/tmp/input"),
                source: test_io_error(),
            }),
            DriverError::Bundle(BundleError::BundleEmptyInput),
            DriverError::Bundle(BundleError::BundleNotElf64LittleEndian),
            DriverError::Bundle(BundleError::BundleNotX86_64 { machine: 183 }),
            DriverError::Bundle(BundleError::BundleBadProgramHeader),
            DriverError::Bundle(BundleError::BundleBadSegment),
            DriverError::Bundle(BundleError::BundleNoLoadSegments),
            DriverError::Bundle(BundleError::BundleBadEntryAddress),
            DriverError::Bundle(BundleError::BundleInputTooLarge {
                path: PathBuf::from("/tmp/kernel"),
            }),
        ];
        for error in &cases {
            let message = error.to_string();
            assert!(
                !message.ends_with('.'),
                "the problem only message for {} ends with a period: {message}",
                error.name()
            );
        }
    }

    #[test]
    fn missing_tool_message_states_the_fix() {
        let error = DriverError::Clang(ClangError::MissingTool {
            tool: "ld.lld".to_owned(),
            package: "lld".to_owned(),
        });
        assert_eq!(
            error.to_string(),
            "the build cannot find the required tool `ld.lld`. \
             Install the `lld` apt package and run the build again."
        );
    }

    #[test]
    fn macos_host_message_states_the_fix() {
        let error = DriverError::Clang(ClangError::MacosBuildNeedsMacosHost);
        assert_eq!(
            error.to_string(),
            "a macOS library build needs a macOS host. Run the build on a macOS host."
        );
        assert_eq!(error.name(), "MacosBuildNeedsMacosHost");
    }

    #[test]
    fn user_facing_messages_match_the_exact_text() {
        let cases: Vec<(DriverError, &str)> = vec![
            (
                DriverError::Clang(ClangError::MacosBuildNeedsMacosHost),
                "a macOS library build needs a macOS host. \
                 Run the build on a macOS host.",
            ),
            (
                DriverError::Cli(CliError::MissingPrebuiltLibrary {
                    path: PathBuf::from("/tmp/libkrunfw.so"),
                }),
                "the prebuilt library `/tmp/libkrunfw.so` does not exist or holds no bytes. \
                 Pass a libkrunfw shared library file with --libkrunfw-bin \
                 or CAKWE_LIBKRUNFW_BIN.",
            ),
            (
                DriverError::Downloader(DownloaderError::InvalidCheckoutDir {
                    path: PathBuf::from("/tmp/libkrunfw"),
                }),
                "the checkout `/tmp/libkrunfw` does not exist. \
                 Point the checkout at an existing source tree.",
            ),
            (
                DriverError::Downloader(DownloaderError::CommitMismatch {
                    actual: "aaaa".to_owned(),
                    expected_ref: "v6.0.0".to_owned(),
                    expected_commit: "bbbb".to_owned(),
                }),
                "the checkout is at `aaaa` but the pin is \
                 `bbbb` from `v6.0.0`. Use a checkout at the pinned commit.",
            ),
            (
                DriverError::Cli(CliError::InvalidNumber {
                    value: "many".to_owned(),
                }),
                "the value `many` is not a valid job count. \
                 Set JOBS to a positive integer.",
            ),
            (
                DriverError::Cli(CliError::DriverDirNotFound {
                    root: PathBuf::from("/tmp"),
                }),
                "the driver sources are not found under `/tmp`. Pass --driver-dir.",
            ),
            (
                DriverError::Config(ConfigError::InvalidConfig {
                    path: PathBuf::from("/tmp/config.toml"),
                    detail: "bad toml".to_owned(),
                }),
                "the config file `/tmp/config.toml` is not valid: bad toml. \
                 Fix the config file and run the build again.",
            ),
            (
                DriverError::Bundle(BundleError::BundleBadFormat {
                    value: "zip".to_owned(),
                }),
                "the bundle format `zip` is not elf or raw. \
                 Pass elf or raw as the bundle format.",
            ),
            (
                DriverError::Bundle(BundleError::BundleBadPageSize { page_size: 1000 }),
                "the page size `1000` is not a power of two of at least 4096. \
                 Pass a power-of-two page size of at least 4096.",
            ),
            (
                DriverError::Kernel(KernelError::MissingKernelVersion {
                    path: PathBuf::from("/tmp/kernel-version.txt"),
                }),
                "the build cannot read the guest kernel version from \
                 `/tmp/kernel-version.txt`. Run the build again.",
            ),
        ];
        for (error, expected) in &cases {
            assert_eq!(error.to_string(), *expected, "error {}", error.name());
        }
    }

    #[test]
    fn invalid_version_line_message_matches_the_pin_text() {
        let error = DriverError::Config(ConfigError::InvalidVersionLine { line: 2 });
        assert_eq!(
            error.to_string(),
            "`versions.toml` line `2` is not a valid assignment. \
             Write the line as a section header or a quoted `key = \"value\"` assignment."
        );
    }

    #[test]
    fn missing_version_value_message_matches_the_pin_text() {
        let error = DriverError::Config(ConfigError::MissingVersionValue {
            name: "kernel.sha256".to_owned(),
        });
        assert_eq!(
            error.to_string(),
            "`versions.toml` has no `kernel.sha256` value. \
             Add the `kernel.sha256` value to the file."
        );
    }

    #[test]
    fn invalid_license_message_matches_the_license_text() {
        let error = DriverError::Config(ConfigError::InvalidLicense(LicenseError::EmptyLicense));
        assert_eq!(error.name(), "InvalidLicense");
        assert_eq!(
            error.to_string(),
            "the license expression is empty. Write at least one license identifier."
        );
    }
}
