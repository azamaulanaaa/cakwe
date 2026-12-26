//! Merged driver configuration.
//!
//! One [`Config`] value holds the per-target settings and the shared pins.
//! One TOML file per target lives in the `config` directory.
//! The loader reads one file for the requested target.
//! The file holds the driver, kernel, bundle, and link settings.
//! The loader also reads the shared pin file at the given pin path.
//! The pin values land in [`Config::pins`].
//! The clang, linker, bundler, and downloader modules read no config.
//! The stitch code passes plain values from this config to each module.
//!
//! Each section serializes to one canonical JSON text.
//! Field order in each struct is the canonical order.
//! Stage stamps hash the canonical text of one section each.
//! A change in one section changes one stage stamp only.
//! The library stage also hashes the earlier stage stamps.
//! A kernel change cascades into the bundle output and the library.
//!
//! The pin file has one generic parser.
//! The parser lives in the `cakwe-versions` crate.
//! The root build script, the root binary tests, and this module
//! use that crate. The defect texts live there only.
//! This module requires only the `[kernel]` pins it uses.

use crate::bundle_format::BundleFormat;
use crate::kernel_config::{Change, SymbolState};
use crate::target::Target;
use cakwe_clang::fsutil::{FsError, read_file_limited};
use cakwe_versions::{License, LicenseError, Licenses, Versions, VersionsError};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The largest config file that the driver reads, in bytes.
const MAX_CONFIG_BYTES: u64 = 1 << 20;

/// The largest pin file that the parser reads, in bytes.
///
/// The limit matches the shared pin file limit.
const MAX_VERSIONS_BYTES: u64 = 1 << 20;

/// The config schema version that the driver supports.
const SUPPORTED_SCHEMA: u32 = 1;

/// One error of the merged driver configuration.
///
/// A message states one problem.
/// A message states one fix.
/// A message ends with a period.
/// A message holds no semicolon.
/// A value that failed stands in backticks.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The target config file is not valid.
    #[error(
        "the config file `{path}` is not valid: {detail}. \
         Fix the config file and run the build again."
    )]
    InvalidConfig {
        /// The config file path.
        path: PathBuf,
        /// The read or parse failure text.
        detail: String,
    },
    /// One line in the shared pin file is outside the subset.
    #[error(
        "`versions.toml` line `{line}` is not a valid assignment. \
         Write the line as a section header or a quoted `key = \"value\"` assignment."
    )]
    InvalidVersionLine {
        /// The line number in the pin file.
        line: usize,
    },
    /// The shared pin file has no value for one required key.
    #[error("`versions.toml` has no `{name}` value. Add the `{name}` value to the file.")]
    MissingVersionValue {
        /// The dotted name of the missing value.
        name: String,
    },
    /// The pin file holds a license expression that is not valid.
    #[error(transparent)]
    InvalidLicense(#[from] LicenseError),
    /// A file system error of a config or pin file read.
    #[error(transparent)]
    Fs(#[from] FsError),
}

impl ConfigError {
    /// Return the stable error name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => "InvalidConfig",
            Self::InvalidVersionLine { .. } => "InvalidVersionLine",
            Self::MissingVersionValue { .. } => "MissingVersionValue",
            Self::InvalidLicense(_) => "InvalidLicense",
            Self::Fs(error) => error.name(),
        }
    }
}

const _: () = {
    const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<ConfigError>();
};

/// The build state of one target.
///
/// The values match the TOML `status` values in the config files.
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// The target passed a build and a boot check.
    #[default]
    Tested,
    /// The target builds.
    /// Runtime support is not validated.
    Experimental,
    /// The target builds with a known limitation.
    Blocked,
    /// No build exists for the target.
    Unsupported,
}

impl Status {
    /// Return the stable status name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Tested => "tested",
            Self::Experimental => "experimental",
            Self::Blocked => "blocked",
            Self::Unsupported => "unsupported",
        }
    }
}

/// The driver settings of one target config file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct DriverConfig {
    /// The default output directory name under the cache directory.
    pub out: String,
    /// The build state of the target.
    pub status: Status,
    /// The reason for a blocked state. `None` holds no reason text. An
    /// absent key gives `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
}

/// Serialize one snapshot section to canonical JSON bytes.
///
/// # Errors
///
/// The function returns `InvalidConfig` when serialization fails.
/// The error path is the `<snapshot>` placeholder because a
/// section value carries no config file path.
fn canonical_bytes_result<T: Serialize>(value: &T) -> Result<Vec<u8>, ConfigError> {
    serde_json::to_vec(value).map_err(|error| ConfigError::InvalidConfig {
        path: PathBuf::from("<snapshot>"),
        detail: format!("cannot serialize the snapshot section: {error}"),
    })
}

impl DriverConfig {
    /// Return the canonical JSON bytes of this section.
    ///
    /// Field order is deterministic.
    /// The stamp text is the lossy UTF-8 form of these bytes.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ConfigError> {
        canonical_bytes_result(self)
    }
}

/// The kernel settings of one target config file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct KernelConfig {
    /// The seed kernel config file name in the crate config directory.
    pub seed_config: String,
    /// The Kbuild `ARCH` value.
    pub arch: String,
    /// The GNU cross tool prefix for Kbuild `CROSS_COMPILE`.
    pub cross_compile: String,
    /// The kernel symbols to enable, without the `CONFIG_` prefix.
    #[serde(default)]
    pub enable: Vec<String>,
    /// The kernel symbols to disable, without the `CONFIG_` prefix.
    ///
    /// `HEADERS_INSTALL` is in this list for every target.
    /// The verify step uses this list.
    /// A disabled symbol must be absent from `auto.conf`.
    #[serde(default)]
    pub disable: Vec<String>,
}

impl KernelConfig {
    /// Return the canonical JSON bytes of this section.
    ///
    /// Field order is deterministic.
    /// The stamp text is the lossy UTF-8 form of these bytes.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ConfigError> {
        canonical_bytes_result(self)
    }

    /// Return the config changes of this section, in apply order.
    ///
    /// Disable changes come first, in list order.
    /// Enable changes come last, in list order.
    /// The order matches the old per-symbol apply order.
    pub fn changes(&self) -> Vec<Change<'_>> {
        let mut changes = Vec::with_capacity(self.disable.len() + self.enable.len());
        for symbol in &self.disable {
            changes.push(Change {
                state: SymbolState::Disabled,
                symbol,
            });
        }
        for symbol in &self.enable {
            changes.push(Change {
                state: SymbolState::Enabled,
                symbol,
            });
        }
        changes
    }
}

/// The bundle settings of one target config file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct BundleConfig {
    /// The bundle format.
    pub format: BundleFormat,
    /// The bundle input path in the kernel tree.
    pub input: String,
    /// The guest page size in bytes.
    pub page_size: u64,
}

impl BundleConfig {
    /// Return the canonical JSON bytes of this section.
    ///
    /// Field order is deterministic.
    /// The stamp text is the lossy UTF-8 form of these bytes.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ConfigError> {
        canonical_bytes_result(self)
    }
}

/// The link settings of one target config file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct LinkConfig {
    /// The link target text for the library link step.
    ///
    /// The value is a stamp and print input.
    /// The Windows values name the GNU ABI.
    /// The linker maps each target to its clang triple in code.
    pub target: String,
    /// The library file name.
    pub lib_name: String,
    /// The shared library soname, if the link step sets one.
    #[serde(default)]
    pub soname: Option<String>,
    /// The extra link arguments for the library link step.
    ///
    /// The soname argument is not in this list.
    /// The linker adds the soname argument before these arguments.
    #[serde(default)]
    pub args: Vec<String>,
}

impl LinkConfig {
    /// Return the canonical JSON bytes of this section.
    ///
    /// Field order is deterministic.
    /// The stamp text is the lossy UTF-8 form of these bytes.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ConfigError> {
        canonical_bytes_result(self)
    }
}

/// The expected-output settings of one target config file.
///
/// The expected section is an assertion about outputs.
/// No stamp hashes this section.
/// Filling this section changes no stamp.
/// Filling this section triggers no rebuild.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct ExpectedConfig {
    /// The expected SHA-256 of the built kernel image, if set.
    #[serde(default)]
    pub kernel_image_sha256: Option<String>,
    /// The expected normalized `clang --version` version, if set.
    ///
    /// The value is the extracted `X.Y.Z` text from the first line.
    /// The driver extracts the same text from the actual version output.
    #[serde(default)]
    pub clang_version: Option<String>,
    /// The expected normalized `ld.lld --version` version, if set.
    ///
    /// The value is the extracted `X.Y.Z` text from the first line.
    /// The driver extracts the same text from the actual version output.
    #[serde(default)]
    pub lld_version: Option<String>,
}

/// The pins that this crate reads from the pin file.
///
/// The type holds only the `[kernel]` values this crate uses.
/// The generic parser keeps every other section and key for other consumers.
/// The crate is pre-1.0, so this field set can change in a minor release.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Pins {
    /// The guest kernel version value.
    pub kernel_version: String,
    /// The guest kernel archive SHA-256 value.
    pub kernel_sha256: String,
    /// The guest kernel license value.
    pub kernel_license: Licenses,
}

impl Default for Pins {
    fn default() -> Self {
        // Serde uses this default for the skipped field before the loader replaces it.
        Self {
            kernel_version: String::new(),
            kernel_sha256: String::new(),
            kernel_license: Licenses::from(License::Other(String::new())),
        }
    }
}

impl Pins {
    /// Build the typed pins from one parsed pin file.
    ///
    /// The function requires the three pin values this crate uses.
    ///
    /// # Errors
    ///
    /// The function returns `MissingVersionValue` when a required value is
    /// absent.
    /// The function returns `InvalidLicense` when a license value is empty.
    fn from_versions(versions: &Versions, path: &Path) -> Result<Self, ConfigError> {
        Ok(Self {
            kernel_version: require_pin(versions, path, "kernel", "version")?,
            kernel_sha256: require_pin(versions, path, "kernel", "sha256")?,
            kernel_license: require_pin(versions, path, "kernel", "license")?
                .parse::<Licenses>()?,
        })
    }
}

/// Return one required pin value from the parsed pin file.
///
/// # Errors
///
/// The function returns the mapped pin error when the value is absent.
fn require_pin(
    versions: &Versions,
    path: &Path,
    section: &str,
    key: &str,
) -> Result<String, ConfigError> {
    versions
        .require(section, key)
        .map(str::to_owned)
        .map_err(|error| pin_error(error, path))
}

/// The parsed config snapshot of one target.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Config {
    /// The config schema version.
    ///
    /// The driver supports schema 1 only.
    /// The value must be 1 in each config file.
    /// This top-level field stays out of every section canonical bytes.
    /// No section struct holds this field.
    /// Section stamps therefore ignore this field.
    /// The whole-snapshot canonical bytes include this field.
    pub schema: u32,
    /// The driver settings.
    pub driver: DriverConfig,
    /// The kernel settings.
    pub kernel: KernelConfig,
    /// The bundle settings.
    pub bundle: BundleConfig,
    /// The link settings.
    pub link: LinkConfig,
    /// The expected-output settings.
    ///
    /// The section is excluded from each stage stamp.
    /// The section is excluded from the whole-snapshot canonical bytes.
    #[serde(default, skip_serializing)]
    pub expected: ExpectedConfig,
    /// The pinned values from the pin file.
    ///
    /// The merged loader fills this field after the target parse.
    /// The field stays out of the target file text.
    /// The kernel stamp hashes the kernel pins by name.
    #[serde(skip)]
    pub pins: Pins,
}

impl Config {
    /// Return the canonical JSON bytes of the whole snapshot.
    ///
    /// Field order is deterministic.
    // `allow` instead of `expect`: tests use this method, so the
    // expectation stays unfulfilled in the test-target build.
    #[allow(dead_code)]
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ConfigError> {
        canonical_bytes_result(self)
    }
}

/// Return the config file path of `target` under `driver`.
pub fn config_path(driver: &Path, target: Target) -> PathBuf {
    driver
        .join("config")
        .join(format!("{}.toml", target.config_name()))
}

/// Return the seed kernel config path under the driver config directory.
#[must_use]
pub fn seed_config_path(driver: &Path, seed_config: &str) -> PathBuf {
    driver.join("config").join(seed_config)
}

/// Return the upstream tarball URL for one kernel version.
#[must_use]
pub fn kernel_tarball_url(version: &str) -> String {
    let series = version.split('.').next().unwrap_or(version);
    format!("https://cdn.kernel.org/pub/linux/kernel/v{series}.x/linux-{version}.tar.xz")
}

/// Read and parse the config file at `path`.
///
/// # Errors
///
/// The function returns `InvalidConfig` for a read failure.
/// The function returns `InvalidConfig` for a parse failure.
pub fn read_config(path: &Path) -> Result<Config, ConfigError> {
    let data = read_file_limited(path, MAX_CONFIG_BYTES)
        .map_err(|error| invalid(path, &error.to_string()))?;
    let text = String::from_utf8(data).map_err(|error| invalid(path, &error.to_string()))?;
    parse_config(&text, path)
}

/// Parse one config file text.
///
/// `path` names the file in the error message only.
/// The function reads no external state.
///
/// # Errors
///
/// The function returns `InvalidConfig` for a parse failure.
/// The function returns `InvalidConfig` for an unsupported schema version.
pub fn parse_config(text: &str, path: &Path) -> Result<Config, ConfigError> {
    let config: Config =
        toml::from_str(text).map_err(|error| invalid(path, error.to_string().trim()))?;
    if config.schema != SUPPORTED_SCHEMA {
        return Err(invalid(
            path,
            &format!(
                "unsupported schema version `{}`. This driver supports schema {SUPPORTED_SCHEMA}",
                config.schema
            ),
        ));
    }
    validate_values(&config, path)?;
    Ok(config)
}

/// Validate the path-shaped and non-empty snapshot values.
///
/// `driver.out` joins under the cache directory and `kernel.seed_config`
/// joins under the config directory, so each must stay relative with no
/// parent segment.
/// `link.lib_name` names one output file, so it must stay a plain
/// file name. `kernel.arch` and `kernel.cross_compile` feed Kbuild
/// arguments, so each must stay non-empty.
///
/// # Errors
///
/// The function returns `InvalidConfig` for the first bad value.
fn validate_values(config: &Config, path: &Path) -> Result<(), ConfigError> {
    validate_relative_path("driver.out", &config.driver.out, path)?;
    validate_relative_path("kernel.seed_config", &config.kernel.seed_config, path)?;
    if config.kernel.arch.is_empty() {
        return Err(invalid(path, "`kernel.arch` must not be empty"));
    }
    if config.kernel.cross_compile.is_empty() {
        return Err(invalid(path, "`kernel.cross_compile` must not be empty"));
    }
    validate_plain_file_name(&config.link.lib_name, path)?;
    Ok(())
}

/// Validate one relative path value with no parent segment.
///
/// # Errors
///
/// The function returns `InvalidConfig` for an empty, absolute,
/// or parent-crossing value.
fn validate_relative_path(field: &str, value: &str, path: &Path) -> Result<(), ConfigError> {
    if value.is_empty() {
        return Err(invalid(path, &format!("`{field}` must not be empty")));
    }
    let local = Path::new(value);
    if local.is_absolute() {
        return Err(invalid(
            path,
            &format!("`{field}` value `{value}` must be a relative path"),
        ));
    }
    if local
        .components()
        .any(|component| component == std::path::Component::ParentDir)
    {
        return Err(invalid(
            path,
            &format!("`{field}` value `{value}` must not contain a parent segment"),
        ));
    }
    Ok(())
}

/// Validate the library name as one plain file name.
///
/// # Errors
///
/// The function returns `InvalidConfig` for an empty value or a
/// value with a directory segment.
fn validate_plain_file_name(value: &str, path: &Path) -> Result<(), ConfigError> {
    if value.is_empty() {
        return Err(invalid(path, "`link.lib_name` must not be empty"));
    }
    let local = Path::new(value);
    let plain =
        local.components().count() == 1 && local.file_name().is_some_and(|name| name == value);
    if !plain {
        return Err(invalid(
            path,
            &format!("`link.lib_name` value `{value}` must be one plain file name"),
        ));
    }
    Ok(())
}

/// Load the merged config of `target`.
///
/// The function reads the target file under `driver`.
/// The function reads the pin file at `versions_path`.
/// The function stores the pins in the config pins field.
///
/// # Errors
///
/// The function returns `InvalidConfig` for a target read or parse failure.
/// The function returns the pin error of a pin read or parse failure.
pub fn load_config(
    driver: &Path,
    versions_path: &Path,
    target: Target,
) -> Result<Config, ConfigError> {
    let mut config = read_config(&config_path(driver, target))?;
    config.pins = read_versions_file(versions_path)?;
    Ok(config)
}

/// Read and parse the pin file at `path` with the size limit.
///
/// The function requires only the pins this crate uses.
///
/// # Errors
///
/// The function returns `Fs` when the read fails or the file is not UTF-8.
/// The function returns `InvalidVersionLine` for a line outside the subset.
/// The function returns `MissingVersionValue` for an empty or absent
/// required value.
pub fn read_versions_file(path: &Path) -> Result<Pins, ConfigError> {
    let data = read_file_limited(path, MAX_VERSIONS_BYTES)?;
    let text = String::from_utf8(data).map_err(|source| FsError::ReadFile {
        path: path.to_path_buf(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidData, source),
    })?;
    let versions =
        cakwe_versions::parse_versions_text(&text).map_err(|error| pin_error(error, path))?;
    Pins::from_versions(&versions, path)
}

/// Map one pin parser error to a config error.
fn pin_error(error: VersionsError, path: &Path) -> ConfigError {
    match error {
        VersionsError::InvalidVersionLine { line } => ConfigError::InvalidVersionLine { line },
        VersionsError::MissingVersionValue { name } => ConfigError::MissingVersionValue { name },
        VersionsError::Read { path, source } => ConfigError::Fs(FsError::ReadFile { path, source }),
        _ => ConfigError::InvalidConfig {
            path: path.to_path_buf(),
            detail: "unknown shared pin error".to_owned(),
        },
    }
}

/// Build one invalid-config error for `path` and `source`.
fn invalid(path: &Path, source: &str) -> ConfigError {
    ConfigError::InvalidConfig {
        path: path.to_path_buf(),
        detail: source.trim().to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Config, ConfigError, Status, load_config, parse_config, read_config, read_versions_file,
    };
    use crate::bundle_format::BundleFormat;
    use crate::target::Target;
    use cakwe_clang::fsutil::FsError;
    use cakwe_versions::{
        License, LicenseError, LicenseExpression, Licenses, VersionsError, parse_versions_text,
    };
    use std::path::{Path, PathBuf};

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    fn driver_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    fn versions_path() -> PathBuf {
        driver_dir().join("tests/data/versions.toml")
    }

    fn temp_pin_file(label: &str, text: &str) -> TestResult<PathBuf> {
        let dir = std::env::temp_dir().join(format!(
            "cakwe-libkrunfw-driver-pins-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("versions.toml");
        std::fs::write(&path, text)?;
        Ok(path)
    }

    fn load(target: Target) -> TestResult<Config> {
        Ok(load_config(&driver_dir(), &versions_path(), target)?)
    }

    const X86_ENABLE: &[&str] = &[
        "NET",
        "INET",
        "UNIX",
        "BLK_DEV",
        "DEVTMPFS",
        "TMPFS",
        "VIRTIO",
        "VIRTIO_PCI",
        "VIRTIO_MMIO",
        "VIRTIO_BLK",
        "VIRTIO_NET",
        "VIRTIO_CONSOLE",
        "VSOCKETS",
        "VIRTIO_VSOCKETS",
        "DAX",
        "FUSE_FS",
        "VIRTIO_FS",
        "FUSE_DAX",
        "EXT4_FS",
        "OVERLAY_FS",
    ];
    const AARCH64_ENABLE: &[&str] = &[
        "NET",
        "INET",
        "UNIX",
        "BLK_DEV",
        "DEVTMPFS",
        "TMPFS",
        "VIRTIO",
        "VIRTIO_MMIO",
        "VIRTIO_BLK",
        "VIRTIO_NET",
        "VIRTIO_CONSOLE",
        "VSOCKETS",
        "VIRTIO_VSOCKETS",
        "DAX",
        "FUSE_FS",
        "VIRTIO_FS",
        "FUSE_DAX",
        "EXT4_FS",
        "OVERLAY_FS",
    ];

    fn assert_enable(actual: &[String], expected: &[&str]) {
        let actual_refs: Vec<&str> = actual.iter().map(String::as_str).collect();
        assert_eq!(actual_refs, expected);
    }

    #[test]
    fn linux_x86_64_config_matches_the_matrix() -> TestResult<()> {
        let config = load(Target::X86_64_Linux)?;
        assert_eq!(config.driver.out, "x86_64-unknown-linux-gnu/release");
        assert_eq!(config.driver.status, Status::Tested);
        assert_eq!(config.kernel.seed_config, "kernel-x86_64.config");
        assert_eq!(config.kernel.arch, "x86_64");
        assert_eq!(config.kernel.cross_compile, "x86_64-linux-gnu-");
        assert_enable(&config.kernel.enable, X86_ENABLE);
        assert_eq!(config.kernel.disable, ["HEADERS_INSTALL", "MODULES"]);
        assert_eq!(config.bundle.format, BundleFormat::Elf);
        assert_eq!(config.bundle.input, "vmlinux");
        assert_eq!(config.bundle.page_size, 65536);
        assert_eq!(config.link.target, "x86_64-linux-gnu");
        assert_eq!(config.link.lib_name, "libkrunfw.so.6");
        assert_eq!(config.link.soname.as_deref(), Some("libkrunfw.so.6"));
        assert!(config.link.args.is_empty());
        Ok(())
    }

    #[test]
    fn linux_arm64_config_matches_the_matrix() -> TestResult<()> {
        let config = load(Target::Aarch64_Linux)?;
        assert_eq!(config.driver.out, "aarch64-unknown-linux-gnu/release");
        assert_eq!(config.driver.status, Status::Tested);
        assert_eq!(config.kernel.seed_config, "kernel-aarch64.config");
        assert_eq!(config.kernel.arch, "arm64");
        assert_eq!(config.kernel.cross_compile, "aarch64-linux-gnu-");
        assert_enable(&config.kernel.enable, AARCH64_ENABLE);
        assert_eq!(
            config.kernel.disable,
            ["HEADERS_INSTALL", "COMPAT_VDSO", "KVM", "MODULES"]
        );
        assert_eq!(config.bundle.format, BundleFormat::Raw);
        assert_eq!(config.bundle.input, "arch/arm64/boot/Image");
        assert_eq!(config.bundle.page_size, 65536);
        assert_eq!(config.link.target, "aarch64-linux-gnu");
        assert_eq!(config.link.lib_name, "libkrunfw.so.6");
        assert_eq!(config.link.soname.as_deref(), Some("libkrunfw.so.6"));
        assert!(config.link.args.is_empty());
        Ok(())
    }

    #[test]
    fn windows_and_macos_configs_match_the_matrix() -> TestResult<()> {
        let windows_amd64 = load(Target::X86_64_Windows)?;
        assert_eq!(windows_amd64.driver.out, "x86_64-pc-windows-gnu/release");
        assert_eq!(windows_amd64.driver.status, Status::Tested);
        assert_eq!(windows_amd64.driver.blocked_reason, None);
        assert_eq!(windows_amd64.kernel.seed_config, "kernel-x86_64.config");
        assert_eq!(windows_amd64.kernel.arch, "x86_64");
        assert_eq!(windows_amd64.kernel.cross_compile, "x86_64-linux-gnu-");
        assert_enable(&windows_amd64.kernel.enable, X86_ENABLE);
        assert_eq!(windows_amd64.kernel.disable, ["HEADERS_INSTALL", "MODULES"]);
        assert_eq!(windows_amd64.bundle.page_size, 4096);
        assert_eq!(windows_amd64.link.target, "x86_64-windows-gnu");
        assert_eq!(windows_amd64.link.lib_name, "libkrunfw.dll");
        assert_eq!(windows_amd64.link.soname, None);
        assert!(windows_amd64.link.args.is_empty());

        let windows_arm64 = load(Target::Aarch64_Windows)?;
        assert_eq!(windows_arm64.driver.out, "aarch64-pc-windows-gnu/release");
        assert_eq!(windows_arm64.driver.status, Status::Blocked);
        assert_eq!(
            windows_arm64.driver.blocked_reason.as_deref(),
            Some("Windows guest boot does not work.")
        );
        assert_eq!(windows_arm64.bundle.page_size, 4096);
        assert_eq!(windows_arm64.bundle.format, BundleFormat::Raw);
        assert_eq!(windows_arm64.link.target, "aarch64-windows-gnu");
        assert_eq!(windows_arm64.link.lib_name, "libkrunfw.dll");
        let mut windows_arm64_enable = vec!["HYPERV"];
        windows_arm64_enable.extend_from_slice(AARCH64_ENABLE);
        assert_enable(&windows_arm64.kernel.enable, &windows_arm64_enable);
        assert_eq!(
            windows_arm64.kernel.disable,
            ["HEADERS_INSTALL", "COMPAT_VDSO", "KVM", "MODULES"]
        );

        let macos = load(Target::Aarch64_Macos)?;
        assert_eq!(macos.driver.out, "aarch64-apple-darwin/release");
        assert_eq!(macos.driver.status, Status::Experimental);
        assert_eq!(macos.kernel.seed_config, "kernel-aarch64.config");
        assert_eq!(macos.kernel.arch, "arm64");
        assert_enable(&macos.kernel.enable, AARCH64_ENABLE);
        assert_eq!(
            macos.kernel.disable,
            ["HEADERS_INSTALL", "COMPAT_VDSO", "KVM", "MODULES"]
        );
        assert_eq!(macos.link.target, "arm64-apple-darwin");
        assert_eq!(macos.link.lib_name, "libkrunfw.6.dylib");
        assert_eq!(macos.link.soname, None);
        Ok(())
    }

    #[test]
    fn every_target_config_file_parses() -> TestResult<()> {
        for target in [
            Target::X86_64_Linux,
            Target::Aarch64_Linux,
            Target::X86_64_Windows,
            Target::Aarch64_Windows,
            Target::Aarch64_Macos,
        ] {
            let config = load(target)?;
            assert!(!config.driver.out.is_empty(), "target {target:?}");
            assert!(!config.kernel.seed_config.is_empty(), "target {target:?}");
            assert!(!config.link.lib_name.is_empty(), "target {target:?}");
            let seed_path = super::seed_config_path(&driver_dir(), &config.kernel.seed_config);
            assert!(
                seed_path.is_file(),
                "the seed config for {target:?} must exist at {}",
                seed_path.display()
            );
            assert!(
                config
                    .kernel
                    .disable
                    .contains(&"HEADERS_INSTALL".to_owned()),
                "HEADERS_INSTALL is in the disable list for {target:?}"
            );
            assert!(
                config.kernel.disable.contains(&"MODULES".to_owned()),
                "MODULES is in the disable list for {target:?}"
            );
            let required = if config.kernel.arch == "arm64" {
                AARCH64_ENABLE
            } else {
                X86_ENABLE
            };
            for symbol in required {
                assert!(
                    config.kernel.enable.iter().any(|have| have == symbol),
                    "the target {target:?} must require `CONFIG_{symbol}`"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn seed_configs_are_normalized_for_vanilla_7_3_8() -> TestResult<()> {
        for (seed, arch, required) in [
            ("kernel-x86_64.config", "x86_64", X86_ENABLE),
            ("kernel-aarch64.config", "arm64", AARCH64_ENABLE),
        ] {
            let path = super::seed_config_path(&driver_dir(), seed);
            let text = std::fs::read_to_string(&path)?;
            let header = format!("# Linux/{arch} 7.3.8 Kernel Configuration");
            assert!(
                text.contains(&header),
                "the seed config `{}` must hold `{header}`",
                path.display()
            );
            assert!(
                !text.contains("6.12.91"),
                "the seed config `{}` still holds an old version",
                path.display()
            );
            assert!(
                text.contains("# CONFIG_MODULES is not set"),
                "the seed config `{}` must keep modules disabled",
                path.display()
            );
            for symbol in required {
                let enabled = format!("CONFIG_{symbol}=y");
                assert!(
                    text.contains(&enabled),
                    "the seed config `{}` must contain `{enabled}`",
                    path.display()
                );
            }
            for symbol in ["TSI", "ARM64_ACTLR_STATE", "ARM64_MEMORY_MODEL_CONTROL"] {
                let enabled = format!("CONFIG_{symbol}=");
                let disabled = format!("# CONFIG_{symbol} is not set");
                assert!(
                    !text.contains(&enabled) && !text.contains(&disabled),
                    "the seed config `{}` must not contain `CONFIG_{symbol}`",
                    path.display()
                );
            }
        }
        Ok(())
    }

    #[test]
    fn kernel_changes_list_disables_before_enables() -> TestResult<()> {
        let config = load(Target::Aarch64_Windows)?;
        let changes = config.kernel.changes();
        let symbols: Vec<&str> = changes.iter().map(|change| change.symbol).collect();
        let expected: Vec<&str> = config
            .kernel
            .disable
            .iter()
            .chain(&config.kernel.enable)
            .map(String::as_str)
            .collect();
        assert_eq!(symbols, expected);
        let disable_count = config.kernel.disable.len();
        assert!(
            changes[..disable_count]
                .iter()
                .all(|change| !change.is_enabled())
        );
        assert!(
            changes[disable_count..]
                .iter()
                .all(|change| change.is_enabled())
        );
        assert_eq!(
            config.kernel.disable,
            ["HEADERS_INSTALL", "COMPAT_VDSO", "KVM", "MODULES"]
        );
        assert!(config.kernel.enable.contains(&"HYPERV".to_owned()));
        Ok(())
    }

    #[test]
    fn parse_config_rejects_an_unknown_field() {
        let text = "\
            schema = 1\n\
            [driver]\nout = \"out\"\nstatus = \"tested\"\nbogus = 1\n\
            [kernel]\nseed_config = \"seed\"\narch = \"x86_64\"\ncross_compile = \"x86_64-linux-gnu-\"\n\
            [bundle]\nformat = \"elf\"\ninput = \"vmlinux\"\npage_size = 4096\n\
            [link]\ntarget = \"x86_64-linux-gnu\"\nlib_name = \"libkrunfw.so.6\"\n";
        let result = parse_config(text, Path::new("/tmp/driver/config/linux-x86_64.toml"));
        assert!(result.is_err(), "an unknown field must fail");
        if let Err(error) = result {
            assert!(matches!(error, ConfigError::InvalidConfig { .. }));
            assert_eq!(error.name(), "InvalidConfig");
            assert!(!error.to_string().contains(';'), "message: {error}");
        }
    }

    #[test]
    fn parse_config_rejects_a_bad_bundle_format() {
        let text = "\
            schema = 1\n\
            [driver]\nout = \"out\"\nstatus = \"tested\"\n\
            [kernel]\nseed_config = \"seed\"\narch = \"x86_64\"\ncross_compile = \"x86_64-linux-gnu-\"\n\
            [bundle]\nformat = \"zip\"\ninput = \"vmlinux\"\npage_size = 4096\n\
            [link]\ntarget = \"x86_64-linux-gnu\"\nlib_name = \"libkrunfw.so.6\"\n";
        let result = parse_config(text, Path::new("/tmp/config.toml"));
        assert!(result.is_err(), "a bad bundle format must fail");
    }

    #[test]
    fn parse_config_defaults_empty_lists_and_no_soname() {
        let text = "\
            schema = 1\n\
            [driver]\nout = \"out\"\nstatus = \"tested\"\n\
            [kernel]\nseed_config = \"seed\"\narch = \"x86_64\"\ncross_compile = \"x86_64-linux-gnu-\"\n\
            [bundle]\nformat = \"elf\"\ninput = \"vmlinux\"\npage_size = 4096\n\
            [link]\ntarget = \"x86_64-linux-gnu\"\nlib_name = \"libkrunfw.so.6\"\n";
        let result = parse_config(text, Path::new("/tmp/config.toml"));
        assert!(result.is_ok(), "a minimal config must parse: {result:?}");
        if let Ok(config) = result {
            assert!(config.kernel.enable.is_empty());
            assert!(config.kernel.disable.is_empty());
            assert_eq!(config.link.soname, None);
            assert!(config.link.args.is_empty());
        }
    }

    #[test]
    fn parse_config_accepts_blocked_status_with_no_reason() {
        let text = "\
            schema = 1\n\
            [driver]\nout = \"out\"\nstatus = \"blocked\"\n\
            [kernel]\nseed_config = \"seed\"\narch = \"x86_64\"\ncross_compile = \"x86_64-linux-gnu-\"\n\
            [bundle]\nformat = \"elf\"\ninput = \"vmlinux\"\npage_size = 4096\n\
            [link]\ntarget = \"x86_64-windows-gnu\"\nlib_name = \"libkrunfw.dll\"\n";
        let result = parse_config(text, Path::new("/tmp/config.toml"));
        assert!(result.is_ok(), "a blocked config must parse: {result:?}");
        if let Ok(config) = result {
            assert_eq!(config.driver.status, Status::Blocked);
            assert_eq!(config.driver.blocked_reason, None);
        }
    }

    #[test]
    fn parse_config_rejects_a_missing_kernel_section() {
        let text = "\
            schema = 1\n\
            [driver]\nout = \"out\"\nstatus = \"tested\"\n\
            [bundle]\nformat = \"elf\"\ninput = \"vmlinux\"\npage_size = 4096\n\
            [link]\ntarget = \"x86_64-linux-gnu\"\nlib_name = \"libkrunfw.so.6\"\n";
        let result = parse_config(text, Path::new("/tmp/config.toml"));
        assert!(result.is_err(), "a missing kernel section must fail");
        if let Err(error) = result {
            assert!(matches!(error, ConfigError::InvalidConfig { .. }));
        }
    }

    #[test]
    fn canonical_bytes_are_stable_and_section_scoped() -> TestResult<()> {
        let mut config = load(Target::X86_64_Linux)?;
        let kernel_first = config.kernel.canonical_bytes()?;
        let kernel_second = config.kernel.canonical_bytes()?;
        assert_eq!(kernel_first, kernel_second);

        let bundle_before = config.bundle.canonical_bytes()?;
        let link_before = config.link.canonical_bytes()?;
        config.link.lib_name = "other.so".to_owned();
        assert_ne!(config.link.canonical_bytes()?, link_before);
        assert_eq!(config.kernel.canonical_bytes()?, kernel_first);
        assert_eq!(config.bundle.canonical_bytes()?, bundle_before);
        config.link.lib_name = "libkrunfw.so.6".to_owned();

        config.bundle.page_size = 4096;
        assert_ne!(config.bundle.canonical_bytes()?, bundle_before);
        assert_eq!(config.kernel.canonical_bytes()?, kernel_first);
        assert_eq!(config.link.canonical_bytes()?, link_before);
        Ok(())
    }

    #[test]
    fn parse_config_reads_the_expected_section() {
        let text = "\
            schema = 1\n\
            [driver]\nout = \"out\"\nstatus = \"tested\"\n\
            [kernel]\nseed_config = \"seed\"\narch = \"x86_64\"\ncross_compile = \"x86_64-linux-gnu-\"\n\
            [bundle]\nformat = \"elf\"\ninput = \"vmlinux\"\npage_size = 4096\n\
            [link]\ntarget = \"x86_64-linux-gnu\"\nlib_name = \"libkrunfw.so.6\"\n\
            [expected]\nkernel_image_sha256 = \"abc123\"\n\
                    clang_version = \"19.1.7\"\n\
                    lld_version = \"19.1.7\"\n";
        let result = parse_config(text, Path::new("/tmp/config.toml"));
        assert!(result.is_ok(), "an expected section must parse: {result:?}");
        if let Ok(config) = result {
            assert_eq!(
                config.expected.kernel_image_sha256.as_deref(),
                Some("abc123")
            );
            assert_eq!(config.schema, 1);
            assert_eq!(config.expected.clang_version.as_deref(), Some("19.1.7"));
            assert_eq!(config.expected.lld_version.as_deref(), Some("19.1.7"));
        }
    }

    #[test]
    fn expected_section_is_excluded_from_canonical_bytes() -> TestResult<()> {
        let mut config = load(Target::X86_64_Linux)?;
        let before = config.canonical_bytes()?;
        config.expected.kernel_image_sha256 = Some("abc123".to_owned());
        config.expected.clang_version = Some("19.1.7".to_owned());
        config.expected.lld_version = Some("19.1.7".to_owned());
        assert_eq!(config.canonical_bytes()?, before);
        Ok(())
    }

    #[test]
    fn parse_config_rejects_schema_2_as_invalid_config() {
        let text = "\
            schema = 2\n\
            [driver]\nout = \"out\"\nstatus = \"tested\"\n\
            [kernel]\nseed_config = \"seed\"\narch = \"x86_64\"\ncross_compile = \"x86_64-linux-gnu-\"\n\
            [bundle]\nformat = \"elf\"\ninput = \"vmlinux\"\npage_size = 4096\n\
            [link]\ntarget = \"x86_64-linux-gnu\"\nlib_name = \"libkrunfw.so.6\"\n";
        let result = parse_config(text, Path::new("/tmp/config.toml"));
        assert!(result.is_err(), "schema 2 must fail");
        if let Err(error) = result {
            assert!(matches!(error, ConfigError::InvalidConfig { .. }));
            assert_eq!(error.name(), "InvalidConfig");
            let message = error.to_string();
            assert!(
                message.contains("unsupported schema version `2`"),
                "message: {message}"
            );
            assert!(
                message.contains("This driver supports schema 1"),
                "message: {message}"
            );
            assert!(!message.contains(';'), "message: {message}");
        }
    }

    #[test]
    fn parse_config_rejects_a_missing_schema_as_invalid_config() {
        let text = "\
            [driver]\nout = \"out\"\nstatus = \"tested\"\n\
            [kernel]\nseed_config = \"seed\"\narch = \"x86_64\"\ncross_compile = \"x86_64-linux-gnu-\"\n\
            [bundle]\nformat = \"elf\"\ninput = \"vmlinux\"\npage_size = 4096\n\
            [link]\ntarget = \"x86_64-linux-gnu\"\nlib_name = \"libkrunfw.so.6\"\n";
        let result = parse_config(text, Path::new("/tmp/config.toml"));
        assert!(result.is_err(), "a missing schema must fail");
        if let Err(error) = result {
            assert!(matches!(error, ConfigError::InvalidConfig { .. }));
            assert_eq!(error.name(), "InvalidConfig");
            let message = error.to_string();
            assert!(message.contains("schema"), "message: {message}");
            assert!(!message.contains(';'), "message: {message}");
        }
    }

    #[test]
    fn parse_config_rejects_bad_path_values_as_invalid_config() {
        let valid = "\
            schema = 1\n\
            [driver]\nout = \"out\"\nstatus = \"tested\"\n\
            [kernel]\nseed_config = \"seed\"\narch = \"x86_64\"\ncross_compile = \"x86_64-linux-gnu-\"\n\
            [bundle]\nformat = \"elf\"\ninput = \"vmlinux\"\npage_size = 4096\n\
            [link]\ntarget = \"x86_64-linux-gnu\"\nlib_name = \"libkrunfw.so.6\"\n";
        let cases: &[(&str, &str, &str)] = &[
            ("out = \"out\"", "out = \"\"", "driver.out"),
            ("out = \"out\"", "out = \"../out\"", "driver.out"),
            ("out = \"out\"", "out = \"/abs/out\"", "driver.out"),
            (
                "seed_config = \"seed\"",
                "seed_config = \"../seed\"",
                "kernel.seed_config",
            ),
            (
                "lib_name = \"libkrunfw.so.6\"",
                "lib_name = \"../x.so\"",
                "link.lib_name",
            ),
            (
                "lib_name = \"libkrunfw.so.6\"",
                "lib_name = \"a/b.so\"",
                "link.lib_name",
            ),
            (
                "lib_name = \"libkrunfw.so.6\"",
                "lib_name = \"\"",
                "link.lib_name",
            ),
            ("arch = \"x86_64\"", "arch = \"\"", "kernel.arch"),
            (
                "cross_compile = \"x86_64-linux-gnu-\"",
                "cross_compile = \"\"",
                "kernel.cross_compile",
            ),
        ];
        for (from, to, field) in cases {
            let text = valid.replace(from, to);
            assert_ne!(text, valid, "the case must change the text: {from}");
            let result = parse_config(&text, Path::new("/tmp/config.toml"));
            assert!(result.is_err(), "a bad {field} value must fail");
            if let Err(error) = result {
                assert!(matches!(error, ConfigError::InvalidConfig { .. }));
                assert_eq!(error.name(), "InvalidConfig");
                let message = error.to_string();
                assert!(
                    message.contains(field),
                    "message must name {field}: {message}"
                );
                assert!(!message.contains(';'), "message: {message}");
            }
        }
    }

    #[test]
    fn read_config_reports_a_missing_file_as_invalid_config() {
        let result = read_config(Path::new("/tmp/cakwe-no-such-config.toml"));
        assert!(result.is_err(), "a missing config file must fail");
        if let Err(error) = result {
            assert!(matches!(error, ConfigError::InvalidConfig { .. }));
        }
    }

    #[test]
    fn merged_config_carries_the_workspace_pins() -> TestResult<()> {
        let config = load(Target::X86_64_Linux)?;
        assert_eq!(config.pins.kernel_version, "7.3.8");
        assert_eq!(config.pins.kernel_sha256.len(), 64);
        assert_eq!(config.pins.kernel_license.raw(), "GPL-2.0-only");
        assert_eq!(
            config.pins.kernel_license.expression(),
            &LicenseExpression::License(License::Gpl2Only)
        );
        Ok(())
    }

    const VALID_PINS: &str = r#"[kernel]
version = "7.3.8"
sha256 = "92e118f37ec9971bb20f91144cc5907fac4af7899f60109681ce2462e0e22eec"
license = "GPL-2.0-only"
[libkrunfw]
ref = "v6.0.0"
commit = "0197bbc420fdeed30831065ee83bc7450e23db03"
license = "LGPL-2.1-only"
[qemu]
version = "7.2+dfsg-7+deb12u18+b3"
amd64_sha256 = "c3e3ba2bd87f8c5b9a5da5ef21b5a3b82d7c63b89dd448d9ddaa4eabc5b6e402"
arm64_sha256 = "e420c417c12b42ca774795b62888d5388da0e08c1ef263dea1490e5ce4e32a0b"
license = "GPL-2.0 family"
[gvproxy]
version = "0.9.1"
linux_amd64_sha256 = "57130c0ca7f7d26e6980a8065afb097b7081bda81f866c87357b3eb614b8b4e3"
linux_arm64_sha256 = "f5aa87a85f24d644b9533db705d874409d4ac4729e3d28e9f3c17928ab816300"
darwin_sha256 = "25d14c07b1aa04a99ceca014be7fb723be045a8884320b59e5b14dbe58e1eff3"
windows_amd64_sha256 = "67d39fd25bb883814c4d0e6d914d717e3795719a08818c516391f032a2d171dc"
windows_arm64_sha256 = "cda8091bc4698510af3b094eb9c88bec100f2018b326140e2efab31d3e90360f"
license = "Apache-2.0"
"#;

    const MINIMAL_PINS: &str = r#"[kernel]
version = "7.3.8"
sha256 = "92e118f37ec9971bb20f91144cc5907fac4af7899f60109681ce2462e0e22eec"
license = "GPL-2.0-only"
"#;

    #[test]
    fn kernel_tarball_url_names_the_upstream_stable_tarball() {
        assert_eq!(
            super::kernel_tarball_url("7.3.8"),
            "https://cdn.kernel.org/pub/linux/kernel/v7.x/linux-7.3.8.tar.xz"
        );
    }

    #[test]
    fn parse_versions_text_accepts_a_valid_file() -> TestResult<()> {
        let versions = parse_versions_text(VALID_PINS)?;
        assert_eq!(versions.get("libkrunfw", "ref"), Some("v6.0.0"));
        assert_eq!(
            versions.require("libkrunfw", "commit")?,
            "0197bbc420fdeed30831065ee83bc7450e23db03"
        );
        assert_eq!(versions.get("kernel", "version"), Some("7.3.8"));
        assert_eq!(versions.get("qemu", "license"), Some("GPL-2.0 family"));
        assert_eq!(versions.get("gvproxy", "version"), Some("0.9.1"));
        Ok(())
    }

    #[test]
    fn read_versions_file_rejects_a_missing_required_key() -> TestResult<()> {
        let path = temp_pin_file("missing-sha256", "[kernel]\nversion = \"7.3.8\"\n")?;
        let result = read_versions_file(&path);
        assert!(result.is_err(), "a missing key must fail");
        if let Err(error) = result {
            assert!(matches!(error, ConfigError::MissingVersionValue { .. }));
            assert_eq!(
                error.to_string(),
                "`versions.toml` has no `kernel.sha256` value. \
                 Add the `kernel.sha256` value to the file."
            );
        }
        Ok(())
    }

    #[test]
    fn read_versions_file_accepts_a_minimal_pin_file() -> TestResult<()> {
        let path = temp_pin_file("minimal", MINIMAL_PINS)?;
        let pins = read_versions_file(&path)?;
        assert_eq!(pins.kernel_version, "7.3.8");
        assert_eq!(pins.kernel_sha256.len(), 64);
        assert_eq!(pins.kernel_license.raw(), "GPL-2.0-only");
        assert_eq!(
            pins.kernel_license.expression(),
            &LicenseExpression::License(License::Gpl2Only)
        );
        Ok(())
    }

    #[test]
    fn read_versions_file_ignores_unrelated_sections_and_keys() -> TestResult<()> {
        let text = format!("{VALID_PINS}[unknown]\nfoo = \"bar\"\n");
        let path = temp_pin_file("extra", &text)?;
        let pins = read_versions_file(&path)?;
        assert_eq!(pins.kernel_version, "7.3.8");
        assert_eq!(pins.kernel_license.raw(), "GPL-2.0-only");
        assert_eq!(pins.kernel_license, "GPL-2.0-only".parse::<Licenses>()?);
        Ok(())
    }

    #[test]
    fn read_versions_file_rejects_an_empty_license_pin() -> TestResult<()> {
        let text = MINIMAL_PINS.replace("license = \"GPL-2.0-only\"", "license = \"   \"");
        assert_ne!(
            text, MINIMAL_PINS,
            "the empty license case must change the text"
        );
        let path = temp_pin_file("empty-license", &text)?;
        let error = read_versions_file(&path)
            .err()
            .ok_or("an empty license pin must fail")?;
        assert!(matches!(
            error,
            ConfigError::InvalidLicense(LicenseError::EmptyLicense)
        ));
        assert_eq!(error.name(), "InvalidLicense");
        assert_eq!(
            error.to_string(),
            "the license expression is empty. Write at least one license identifier."
        );
        Ok(())
    }

    #[test]
    fn parse_versions_text_rejects_a_malformed_line() {
        let result = parse_versions_text("[libkrunfw]\nref = v6.0.0\n");
        assert!(result.is_err(), "a malformed line must fail");
        if let Err(error) = result {
            assert!(matches!(error, VersionsError::InvalidVersionLine { .. }));
            assert_eq!(
                error.to_string(),
                "`versions.toml` line `2` is not a valid assignment. \
                 Write the line as a section header or a quoted `key = \"value\"` assignment."
            );
        }
    }

    #[test]
    fn parse_versions_text_stores_an_unknown_section() -> TestResult<()> {
        let text = format!("{VALID_PINS}[unknown]\nfoo = \"bar\"\n");
        let versions = parse_versions_text(&text)?;
        assert_eq!(versions.get("unknown", "foo"), Some("bar"));
        Ok(())
    }

    #[test]
    fn parse_versions_text_stores_an_unknown_key() -> TestResult<()> {
        let text = VALID_PINS.replace("ref = \"v6.0.0\"", "ref = \"v6.0.0\"\nextra = \"x\"");
        let versions = parse_versions_text(&text)?;
        assert_eq!(versions.get("libkrunfw", "extra"), Some("x"));
        Ok(())
    }

    #[test]
    fn parse_versions_text_keeps_the_last_duplicate_value() -> TestResult<()> {
        let text = VALID_PINS.replace("ref = \"v6.0.0\"", "ref = \"v1.0.0\"\nref = \"v6.0.0\"");
        let versions = parse_versions_text(&text)?;
        assert_eq!(versions.get("libkrunfw", "ref"), Some("v6.0.0"));
        Ok(())
    }

    #[test]
    fn parse_versions_text_rejects_a_line_before_any_section() {
        let result = parse_versions_text("ref = \"v6.0.0\"\n");
        assert!(result.is_err(), "a line before a section must fail");
    }

    #[test]
    fn parse_versions_text_rejects_an_uppercase_key() {
        let result = parse_versions_text("[libkrunfw]\nRef = \"v6.0.0\"\n");
        assert!(result.is_err(), "an uppercase key must fail");
    }

    #[test]
    fn read_versions_file_reads_a_valid_file() -> TestResult<()> {
        let path = temp_pin_file("valid", VALID_PINS)?;
        let pins = read_versions_file(&path)?;
        assert_eq!(pins.kernel_version, "7.3.8");
        Ok(())
    }

    #[test]
    fn packaged_versions_file_reads_the_pins() -> TestResult<()> {
        let path = driver_dir().join("versions.toml");
        let pins = read_versions_file(&path)?;
        assert_eq!(pins.kernel_version, "7.3.8");
        assert_eq!(pins.kernel_sha256.len(), 64);
        Ok(())
    }

    #[test]
    fn read_versions_file_rejects_a_file_over_the_limit() -> TestResult<()> {
        let dir = std::env::temp_dir().join(format!(
            "cakwe-libkrunfw-driver-pins-big-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        let path: PathBuf = dir.join("versions.toml");
        std::fs::write(&path, vec![b'a'; (1 << 20) + 1])?;
        let result = read_versions_file(&path);
        assert!(result.is_err(), "an over-limit pin file must fail");
        if let Err(error) = result {
            assert!(matches!(error, ConfigError::Fs(FsError::ReadFile { .. })));
        }
        Ok(())
    }

    fn test_io_error() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::NotFound, "test error")
    }

    fn all_config_errors() -> Vec<ConfigError> {
        vec![
            ConfigError::InvalidConfig {
                path: PathBuf::from("/tmp/config.toml"),
                detail: "bad toml".to_owned(),
            },
            ConfigError::InvalidVersionLine { line: 2 },
            ConfigError::MissingVersionValue {
                name: "kernel.sha256".to_owned(),
            },
            ConfigError::InvalidLicense(LicenseError::EmptyLicense),
            ConfigError::Fs(FsError::ReadFile {
                path: PathBuf::from("/tmp/input"),
                source: test_io_error(),
            }),
        ]
    }

    #[test]
    fn config_error_names_are_unique() {
        let errors = all_config_errors();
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
    fn config_error_messages_hold_no_semicolon() {
        for error in all_config_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message for {} holds a semicolon: {message}",
                error.name()
            );
        }
    }

    #[test]
    fn invalid_config_message_matches_the_exact_text() {
        let error = ConfigError::InvalidConfig {
            path: PathBuf::from("/tmp/config/linux-x86_64.toml"),
            detail: "bad toml".to_owned(),
        };
        assert_eq!(error.name(), "InvalidConfig");
        assert_eq!(
            error.to_string(),
            "the config file `/tmp/config/linux-x86_64.toml` is not valid: bad toml. \
             Fix the config file and run the build again."
        );
    }

    #[test]
    fn missing_value_message_matches_the_canonical_wording() {
        let error = ConfigError::MissingVersionValue {
            name: "kernel.sha256".to_owned(),
        };
        assert_eq!(
            error.to_string(),
            "`versions.toml` has no `kernel.sha256` value. \
             Add the `kernel.sha256` value to the file."
        );
    }

    #[test]
    fn invalid_line_message_matches_the_canonical_wording() {
        let error = ConfigError::InvalidVersionLine { line: 2 };
        assert_eq!(
            error.to_string(),
            "`versions.toml` line `2` is not a valid assignment. \
             Write the line as a section header or a quoted `key = \"value\"` assignment."
        );
    }

    #[test]
    fn invalid_license_message_matches_the_license_text() {
        let error = ConfigError::InvalidLicense(LicenseError::EmptyLicense);
        assert_eq!(error.name(), "InvalidLicense");
        assert_eq!(
            error.to_string(),
            "the license expression is empty. Write at least one license identifier."
        );
    }
}
