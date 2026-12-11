//! The shared pin file parser.
//!
//! The parser reads the payload pin file `versions.toml` at the workspace root.
//! The binary crate holds this module for tests only. The build script
//! includes this module by path. The build script uses this module in
//! every build.
//!
//! The pin rule has two parsers. One parser lives in this module. One
//! parser lives in the Zig driver module `versions.zig`. The parsers accept
//! the same inputs. The parsers reject the same inputs. The defect texts
//! match character for character apart from substituted values. Tests in
//! each layer pin the defect texts. Change the defect texts in all layers
//! at the same time.
//!
//! The Zig parser print holds the full canonical defect text. The Zig
//! diagnostic line holds a short generic fix text. The driver main prints
//! the diagnostic line after the parser print.

use std::fmt;
use std::path::{Path, PathBuf};

/// The payload pins and licenses from the shared pin file.
#[derive(Default)]
pub(crate) struct VersionsFile {
    /// The libkrunfw reference value.
    pub(crate) libkrunfw_ref: String,
    /// The libkrunfw commit value.
    pub(crate) libkrunfw_commit: String,
    /// The libkrunfw license value.
    pub(crate) libkrunfw_license: String,
    /// The guest kernel commit value.
    pub(crate) kernel_commit: String,
    /// The guest kernel archive SHA-256 value.
    pub(crate) kernel_sha256: String,
    /// The guest kernel license value.
    pub(crate) kernel_license: String,
    /// The qemu-user version value.
    pub(crate) qemu_version: String,
    /// The qemu-user amd64 package SHA-256 value.
    pub(crate) qemu_amd64_sha256: String,
    /// The qemu-user arm64 package SHA-256 value.
    pub(crate) qemu_arm64_sha256: String,
    /// The qemu-user license value.
    pub(crate) qemu_license: String,
    /// The gvproxy version value.
    pub(crate) gvproxy_version: String,
    /// The gvproxy linux amd64 SHA-256 value.
    pub(crate) gvproxy_linux_amd64_sha256: String,
    /// The gvproxy linux arm64 SHA-256 value.
    pub(crate) gvproxy_linux_arm64_sha256: String,
    /// The gvproxy darwin SHA-256 value.
    pub(crate) gvproxy_darwin_sha256: String,
    /// The gvproxy windows amd64 SHA-256 value.
    pub(crate) gvproxy_windows_amd64_sha256: String,
    /// The gvproxy windows arm64 SHA-256 value.
    pub(crate) gvproxy_windows_arm64_sha256: String,
    /// The gvproxy license value.
    pub(crate) gvproxy_license: String,
}

/// One section in the shared pin file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum VersionSection {
    /// The libkrunfw section.
    Libkrunfw,
    /// The kernel section.
    Kernel,
    /// The qemu section.
    Qemu,
    /// The gvproxy section.
    Gvproxy,
    /// A section outside the subset.
    Unknown,
}

/// An error from the shared pin file parser.
#[derive(Debug)]
pub(crate) enum PinFileError {
    /// The pin file has no value for one required key.
    MissingValue(String),
    /// One line in the pin file is outside the subset.
    InvalidLine(usize),
    /// The pin file cannot be read.
    Read {
        /// The file that cannot be read.
        path: PathBuf,
        /// The OS error.
        source: std::io::Error,
    },
    /// The driver output holds no kernel version.
    MissingKernelVersion {
        /// The kernel version file.
        path: PathBuf,
        /// The OS error.
        source: std::io::Error,
    },
}

/// Write the missing value message for `name`.
///
/// The message states one problem and one fix. The message ends with a
/// period. The message holds no semicolon.
pub(crate) fn write_missing_value_message(
    formatter: &mut fmt::Formatter<'_>,
    name: &str,
) -> fmt::Result {
    write!(
        formatter,
        "`versions.toml` has no `{name}` value. Add the `{name}` value to the file."
    )
}

/// Write the invalid line message for `line`.
///
/// The message states one problem and one fix. The message ends with a
/// period. The message holds no semicolon.
pub(crate) fn write_invalid_line_message(
    formatter: &mut fmt::Formatter<'_>,
    line: usize,
) -> fmt::Result {
    write!(
        formatter,
        "`versions.toml` line `{line}` is not a valid assignment. \
         Write the line as a section header or a quoted `key = \"value\"` assignment."
    )
}

/// Write the missing kernel version message for one file and one OS error.
///
/// The message states one problem and one fix. The message ends with a
/// period. The message holds no semicolon.
pub(crate) fn write_missing_kernel_message(
    formatter: &mut fmt::Formatter<'_>,
    path: &Path,
    source: &std::io::Error,
) -> fmt::Result {
    write!(
        formatter,
        "the libkrunfw source build did not write `{}`: {source}. \
         Run the Zig driver build again.",
        path.display()
    )
}

impl fmt::Display for PinFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingValue(name) => write_missing_value_message(formatter, name),
            Self::InvalidLine(line) => write_invalid_line_message(formatter, *line),
            Self::Read { path, source } => {
                write!(
                    formatter,
                    "the build cannot read `{}`: {source}",
                    path.display()
                )
            }
            Self::MissingKernelVersion { path, source } => {
                write_missing_kernel_message(formatter, path, source)
            }
        }
    }
}

impl std::error::Error for PinFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read { source, .. } | Self::MissingKernelVersion { source, .. } => Some(source),
            Self::MissingValue(_) | Self::InvalidLine(_) => None,
        }
    }
}

/// Read the shared pin file at `path`.
///
/// The function reads the file and parses the text. The function returns
/// `Read` when the filesystem read fails. The function returns
/// `InvalidLine` for a line outside the subset. The function returns
/// `MissingValue` for an empty required value.
pub(crate) fn read_versions_file(path: &Path) -> Result<VersionsFile, PinFileError> {
    let text = std::fs::read_to_string(path).map_err(|source| PinFileError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    parse_versions_text(&text)
}

/// Read the guest kernel version from the driver output file.
///
/// The function reads the file at `path`. The function returns
/// `MissingKernelVersion` when the file is missing or empty.
pub(crate) fn read_kernel_version(path: &Path) -> Result<String, PinFileError> {
    let text =
        std::fs::read_to_string(path).map_err(|source| PinFileError::MissingKernelVersion {
            path: path.to_path_buf(),
            source,
        })?;
    let version = text.trim().to_owned();
    if version.is_empty() {
        return Err(PinFileError::MissingKernelVersion {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the kernel version file is empty",
            ),
        });
    }
    Ok(version)
}

/// Parse the shared pin file text.
///
/// The function reads only the text argument. Comment lines and blank lines
/// have no effect. The function ignores an unknown section and the keys in
/// that section. The function ignores an unknown key in a known section.
/// The function keeps the last value for a duplicate key. The function
/// returns `InvalidLine` for a line outside the subset. The function
/// returns `MissingValue` for an empty required value.
pub(crate) fn parse_versions_text(text: &str) -> Result<VersionsFile, PinFileError> {
    let mut versions = VersionsFile::default();
    let mut section: Option<VersionSection> = None;
    for (index, raw_line) in text.lines().enumerate() {
        let line_number = index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let Some(name) = rest.strip_suffix(']') else {
                return Err(PinFileError::InvalidLine(line_number));
            };
            let name = name.trim();
            if name.is_empty() || name.contains(['[', ']', '"']) {
                return Err(PinFileError::InvalidLine(line_number));
            }
            section = Some(match name {
                "libkrunfw" => VersionSection::Libkrunfw,
                "kernel" => VersionSection::Kernel,
                "qemu" => VersionSection::Qemu,
                "gvproxy" => VersionSection::Gvproxy,
                _ => VersionSection::Unknown,
            });
            continue;
        }
        let Some(eq_at) = line.find('=') else {
            return Err(PinFileError::InvalidLine(line_number));
        };
        let key = line[..eq_at].trim();
        let value_text = line[eq_at + 1..].trim();
        let Some(value) = parse_quoted_version_value(value_text) else {
            return Err(PinFileError::InvalidLine(line_number));
        };
        if !is_valid_version_key(key) {
            return Err(PinFileError::InvalidLine(line_number));
        }
        let Some(current) = section else {
            return Err(PinFileError::InvalidLine(line_number));
        };
        match (current, key) {
            (VersionSection::Libkrunfw, "ref") => versions.libkrunfw_ref = value.to_owned(),
            (VersionSection::Libkrunfw, "commit") => versions.libkrunfw_commit = value.to_owned(),
            (VersionSection::Libkrunfw, "license") => versions.libkrunfw_license = value.to_owned(),
            (VersionSection::Kernel, "commit") => versions.kernel_commit = value.to_owned(),
            (VersionSection::Kernel, "sha256") => versions.kernel_sha256 = value.to_owned(),
            (VersionSection::Kernel, "license") => versions.kernel_license = value.to_owned(),
            (VersionSection::Qemu, "version") => versions.qemu_version = value.to_owned(),
            (VersionSection::Qemu, "amd64_sha256") => versions.qemu_amd64_sha256 = value.to_owned(),
            (VersionSection::Qemu, "arm64_sha256") => versions.qemu_arm64_sha256 = value.to_owned(),
            (VersionSection::Qemu, "license") => versions.qemu_license = value.to_owned(),
            (VersionSection::Gvproxy, "version") => versions.gvproxy_version = value.to_owned(),
            (VersionSection::Gvproxy, "linux_amd64_sha256") => {
                versions.gvproxy_linux_amd64_sha256 = value.to_owned()
            }
            (VersionSection::Gvproxy, "linux_arm64_sha256") => {
                versions.gvproxy_linux_arm64_sha256 = value.to_owned()
            }
            (VersionSection::Gvproxy, "darwin_sha256") => {
                versions.gvproxy_darwin_sha256 = value.to_owned()
            }
            (VersionSection::Gvproxy, "windows_amd64_sha256") => {
                versions.gvproxy_windows_amd64_sha256 = value.to_owned()
            }
            (VersionSection::Gvproxy, "windows_arm64_sha256") => {
                versions.gvproxy_windows_arm64_sha256 = value.to_owned()
            }
            (VersionSection::Gvproxy, "license") => versions.gvproxy_license = value.to_owned(),
            _ => {}
        }
    }
    validate_version_value("libkrunfw.ref", &versions.libkrunfw_ref)?;
    validate_version_value("libkrunfw.commit", &versions.libkrunfw_commit)?;
    validate_version_value("libkrunfw.license", &versions.libkrunfw_license)?;
    validate_version_value("kernel.commit", &versions.kernel_commit)?;
    validate_version_value("kernel.sha256", &versions.kernel_sha256)?;
    validate_version_value("kernel.license", &versions.kernel_license)?;
    validate_version_value("qemu.version", &versions.qemu_version)?;
    validate_version_value("qemu.amd64_sha256", &versions.qemu_amd64_sha256)?;
    validate_version_value("qemu.arm64_sha256", &versions.qemu_arm64_sha256)?;
    validate_version_value("qemu.license", &versions.qemu_license)?;
    validate_version_value("gvproxy.version", &versions.gvproxy_version)?;
    validate_version_value(
        "gvproxy.linux_amd64_sha256",
        &versions.gvproxy_linux_amd64_sha256,
    )?;
    validate_version_value(
        "gvproxy.linux_arm64_sha256",
        &versions.gvproxy_linux_arm64_sha256,
    )?;
    validate_version_value("gvproxy.darwin_sha256", &versions.gvproxy_darwin_sha256)?;
    validate_version_value(
        "gvproxy.windows_amd64_sha256",
        &versions.gvproxy_windows_amd64_sha256,
    )?;
    validate_version_value(
        "gvproxy.windows_arm64_sha256",
        &versions.gvproxy_windows_arm64_sha256,
    )?;
    validate_version_value("gvproxy.license", &versions.gvproxy_license)?;
    Ok(versions)
}

/// Return the unquoted value from one quoted assignment value.
///
/// The function reads only the text argument. The function returns `None`
/// when the text is not one quoted value.
fn parse_quoted_version_value(text: &str) -> Option<&str> {
    let value = text.strip_prefix('"')?.strip_suffix('"')?;
    if value.contains('"') {
        return None;
    }
    Some(value)
}

/// Return true when `key` holds only lowercase letters, digits, and underscores.
///
/// The first character must be a lowercase letter.
fn is_valid_version_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    key.chars()
        .all(|char| char.is_ascii_lowercase() || char.is_ascii_digit() || char == '_')
}

/// Return an error when `value` is empty.
///
/// The function decides from the caller input alone.
fn validate_version_value(name: &str, value: &str) -> Result<(), PinFileError> {
    if value.is_empty() {
        return Err(PinFileError::MissingValue(name.to_owned()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{PinFileError, parse_versions_text};

    const VALID_FILE: &str = r#"[libkrunfw]
ref = "v6.0.0"
commit = "0197bbc420fdeed30831065ee83bc7450e23db03"
license = "LGPL-2.1-only"
[kernel]
commit = "7da3f420c2531f5e6ef2d81e4a9ba65112c2feea"
sha256 = "3d87857ee9cb95bd621ee4a9f67486ecbf9eb13531cbf3ce1666bc56b420e74a"
license = "GPL-2.0-only"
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

    #[test]
    fn parse_versions_text_accepts_a_valid_file() -> Result<(), PinFileError> {
        let versions = parse_versions_text(VALID_FILE)?;
        assert_eq!(versions.libkrunfw_ref, "v6.0.0");
        assert_eq!(versions.qemu_license, "GPL-2.0 family");
        assert_eq!(versions.gvproxy_version, "0.9.1");
        Ok(())
    }

    #[test]
    fn parse_versions_text_rejects_a_missing_key() {
        let error = parse_versions_text("[libkrunfw]\nref = \"v6.0.0\"\n")
            .err()
            .unwrap_or(PinFileError::InvalidLine(0));
        assert_eq!(
            error.to_string(),
            "`versions.toml` has no `libkrunfw.commit` value. \
             Add the `libkrunfw.commit` value to the file."
        );
    }

    #[test]
    fn parse_versions_text_rejects_a_malformed_line() {
        let error = parse_versions_text("[libkrunfw]\nref = v6.0.0\n")
            .err()
            .unwrap_or(PinFileError::InvalidLine(0));
        assert_eq!(
            error.to_string(),
            "`versions.toml` line `2` is not a valid assignment. \
             Write the line as a section header or a quoted `key = \"value\"` assignment."
        );
    }

    #[test]
    fn parse_versions_text_ignores_an_unknown_section() -> Result<(), PinFileError> {
        let text = format!("{VALID_FILE}[unknown]\nfoo = \"bar\"\n");
        let versions = parse_versions_text(&text)?;
        assert_eq!(versions.libkrunfw_ref, "v6.0.0");
        Ok(())
    }

    #[test]
    fn parse_versions_text_ignores_an_unknown_key() -> Result<(), PinFileError> {
        let text = VALID_FILE.replace("ref = \"v6.0.0\"", "ref = \"v6.0.0\"\nextra = \"x\"");
        let versions = parse_versions_text(&text)?;
        assert_eq!(versions.libkrunfw_ref, "v6.0.0");
        Ok(())
    }

    #[test]
    fn read_versions_file_reports_a_missing_file() {
        let error = super::read_versions_file(std::path::Path::new(
            "/tmp/cakwe-pinfile-missing/versions.toml",
        ))
        .err()
        .unwrap_or(PinFileError::InvalidLine(0));
        assert!(matches!(error, PinFileError::Read { .. }), "error: {error}");
    }

    #[test]
    fn read_kernel_version_reads_the_version_text() -> Result<(), Box<dyn std::error::Error>> {
        let path =
            std::env::temp_dir().join(format!("cakwe-kernel-version-test-{}", std::process::id()));
        std::fs::write(&path, "7.3.6\n")?;
        let version = super::read_kernel_version(&path)?;
        let _removed = std::fs::remove_file(&path);
        assert_eq!(version, "7.3.6");
        Ok(())
    }

    #[test]
    fn read_kernel_version_reports_a_missing_file() {
        let error = super::read_kernel_version(std::path::Path::new(
            "/tmp/cakwe-pinfile-missing/kernel-version.txt",
        ))
        .err()
        .unwrap_or(PinFileError::InvalidLine(0));
        assert!(
            matches!(error, PinFileError::MissingKernelVersion { .. }),
            "error: {error}"
        );
    }

    #[test]
    fn missing_kernel_version_message_is_exact() {
        let error = PinFileError::MissingKernelVersion {
            path: std::path::PathBuf::from("/tmp/kernel-version.txt"),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the kernel version file is empty",
            ),
        };
        assert_eq!(
            error.to_string(),
            "the libkrunfw source build did not write `/tmp/kernel-version.txt`: \
             the kernel version file is empty. Run the Zig driver build again."
        );
    }

    #[test]
    fn missing_value_message_is_exact() {
        let error = PinFileError::MissingValue("kernel.sha256".to_owned());
        assert_eq!(
            error.to_string(),
            "`versions.toml` has no `kernel.sha256` value. \
             Add the `kernel.sha256` value to the file."
        );
    }
}
