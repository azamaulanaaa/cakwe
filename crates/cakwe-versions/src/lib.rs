//! Generic pin parsing, descriptive licenses, and embedded prebuilt payloads.
//!
//! The parser reads a pin file with sections and quoted key assignments.
//! The root build script and the `cakwe-libkrunfw` crate read the same file.
//! Each consumer declares and requires only the values it uses.
//! This crate stores every section and key and requires none of them.
//! The defect texts live in this crate only.
//! Change a defect text here and every reader changes with it.
//!
//! The subset holds section headers and quoted assignments only.
//! Comment lines start with `#` and have no effect.
//! Blank lines have no effect.
//! The parser stores every section and every key.
//! The parser keeps the last value for a duplicate key.
//! The parser rejects a line outside this subset.
//! The parser rejects an empty quoted value.
//!
//! License data is descriptive only.
//! This crate parses SPDX license identifiers and expressions.
//! This crate preserves unknown identifiers and malformed expressions as raw text.
//! This crate does not enforce a license policy.
//! Dependents enforce the policy they require.
//!
//! The `embedded-prebuild` feature adds the embedded prebuilt payload container.
//! The container keeps payload metadata and bytes paired.
//! The container verifies the payload SHA-256 value before extraction.
//! The additive `embedded-prebuild-zstd` feature adds zstd-compressed payloads.
//! The metadata SHA-256 value covers the logical decompressed payload bytes.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

mod license;

pub use license::{License, LicenseError, LicenseExpression, Licenses};

#[cfg(feature = "embedded-prebuild")]
mod embedded;

#[cfg(feature = "embedded-prebuild")]
pub use embedded::{EmbeddedPayload, EmbeddedPayloadError, PayloadMetadata};

/// The pin values from a shared pin file.
///
/// The store keeps every section and every key in a sorted map.
/// A consumer reads the values it needs with [`Versions::get`] or
/// [`Versions::require`].
/// The type holds no fixed payload fields.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Versions {
    values: BTreeMap<String, BTreeMap<String, String>>,
}

impl Versions {
    /// Return the value for one section and key.
    ///
    /// The function returns `None` when the section or key is absent.
    #[must_use]
    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.values
            .get(section)
            .and_then(|entries| entries.get(key))
            .map(String::as_str)
    }

    /// Return the value for one required section and key.
    ///
    /// # Errors
    ///
    /// The function returns `MissingVersionValue` with the dotted name
    /// `section.key` when the value is absent.
    pub fn require(&self, section: &str, key: &str) -> Result<&str, VersionsError> {
        self.get(section, key)
            .ok_or_else(|| VersionsError::MissingVersionValue {
                name: format!("{section}.{key}"),
            })
    }
}

/// One error of the shared pin file parser.
#[derive(Debug)]
#[non_exhaustive]
pub enum VersionsError {
    /// The pin file has no value for one required key.
    MissingVersionValue {
        /// The dotted name of the missing value.
        name: String,
    },
    /// One line in the pin file is outside the subset.
    InvalidVersionLine {
        /// The line number in the pin file.
        line: usize,
    },
    /// The pin file cannot be read.
    Read {
        /// The file that cannot be read.
        path: PathBuf,
        /// The OS error.
        source: std::io::Error,
    },
}

/// Write the missing value message for `name`.
///
/// The message states one problem and one fix. The message ends with a
/// period. The message holds no semicolon.
pub fn write_missing_value_message(formatter: &mut fmt::Formatter<'_>, name: &str) -> fmt::Result {
    write!(
        formatter,
        "`versions.toml` has no `{name}` value. Add the `{name}` value to the file."
    )
}

/// Write the invalid line message for `line`.
///
/// The message states one problem and one fix. The message ends with a
/// period. The message holds no semicolon.
pub fn write_invalid_line_message(formatter: &mut fmt::Formatter<'_>, line: usize) -> fmt::Result {
    write!(
        formatter,
        "`versions.toml` line `{line}` is not a valid assignment. \
         Write the line as a section header or a quoted `key = \"value\"` assignment."
    )
}

impl VersionsError {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingVersionValue { .. } => "versions.missing_value",
            Self::InvalidVersionLine { .. } => "versions.invalid_line",
            Self::Read { .. } => "versions.read",
        }
    }
}

impl fmt::Display for VersionsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingVersionValue { name } => write_missing_value_message(formatter, name),
            Self::InvalidVersionLine { line } => write_invalid_line_message(formatter, *line),
            Self::Read { path, source } => {
                write!(
                    formatter,
                    "the pin file `{}` cannot be read: {source}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for VersionsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read { source, .. } => Some(source),
            Self::MissingVersionValue { .. } | Self::InvalidVersionLine { .. } => None,
        }
    }
}

/// Read the shared pin file at `path`.
///
/// The function reads the file and parses the text. The function returns
/// `Read` when the filesystem read fails. The function returns
/// `InvalidVersionLine` for a line outside the subset. The function
/// returns `MissingVersionValue` for an empty quoted value.
pub fn read_versions_file(path: &Path) -> Result<Versions, VersionsError> {
    let text = std::fs::read_to_string(path).map_err(|source| VersionsError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    parse_versions_text(&text)
}

/// Parse the shared pin file text.
///
/// The function reads only the text argument. Comment lines and blank
/// lines have no effect. The function stores every section and every key.
/// The function keeps the last value for a duplicate key. The function
/// returns `InvalidVersionLine` for a line outside the subset. The
/// function returns `MissingVersionValue` for an empty quoted value.
pub fn parse_versions_text(text: &str) -> Result<Versions, VersionsError> {
    let mut versions = Versions::default();
    let mut section: Option<String> = None;
    for (index, raw_line) in text.lines().enumerate() {
        let line_number = index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let Some(name) = rest.strip_suffix(']') else {
                return Err(VersionsError::InvalidVersionLine { line: line_number });
            };
            let name = name.trim();
            if name.is_empty() || name.contains(['[', ']', '"']) {
                return Err(VersionsError::InvalidVersionLine { line: line_number });
            }
            section = Some(name.to_owned());
            continue;
        }
        let Some(eq_at) = line.find('=') else {
            return Err(VersionsError::InvalidVersionLine { line: line_number });
        };
        let key = line[..eq_at].trim();
        let value_text = line[eq_at + 1..].trim();
        let Some(value) = parse_quoted_version_value(value_text) else {
            return Err(VersionsError::InvalidVersionLine { line: line_number });
        };
        if !is_valid_version_key(key) {
            return Err(VersionsError::InvalidVersionLine { line: line_number });
        }
        let Some(current) = section.as_deref() else {
            return Err(VersionsError::InvalidVersionLine { line: line_number });
        };
        if value.is_empty() {
            return Err(VersionsError::MissingVersionValue {
                name: format!("{current}.{key}"),
            });
        }
        versions
            .values
            .entry(current.to_owned())
            .or_default()
            .insert(key.to_owned(), value.to_owned());
    }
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

#[cfg(test)]
mod tests {
    use super::{VersionsError, parse_versions_text};
    use std::path::PathBuf;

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

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    #[test]
    fn parse_versions_text_accepts_a_valid_file() -> Result<(), VersionsError> {
        let versions = parse_versions_text(VALID_FILE)?;
        assert_eq!(versions.get("libkrunfw", "ref"), Some("v6.0.0"));
        assert_eq!(versions.require("qemu", "license")?, "GPL-2.0 family");
        assert_eq!(versions.get("gvproxy", "version"), Some("0.9.1"));
        assert_eq!(versions.get("unknown", "key"), None);
        Ok(())
    }

    #[test]
    fn parse_versions_text_stores_arbitrary_sections_and_keys() -> Result<(), VersionsError> {
        let text = "[custom]\nalpha_1 = \"one\"\nbeta = \"two\"\n";
        let versions = parse_versions_text(text)?;
        assert_eq!(versions.get("custom", "alpha_1"), Some("one"));
        assert_eq!(versions.require("custom", "beta")?, "two");
        Ok(())
    }

    #[test]
    fn parse_versions_text_accepts_a_partial_file() -> Result<(), VersionsError> {
        let versions = parse_versions_text("[kernel]\nlicense = \"GPL-2.0-only\"\n")?;
        assert_eq!(versions.get("kernel", "license"), Some("GPL-2.0-only"));
        assert_eq!(versions.get("libkrunfw", "ref"), None);
        Ok(())
    }

    #[test]
    fn parse_versions_text_rejects_an_empty_value() {
        let error = parse_versions_text("[libkrunfw]\nref = \"\"\n")
            .err()
            .unwrap_or(VersionsError::InvalidVersionLine { line: 0 });
        assert!(matches!(
            error,
            VersionsError::MissingVersionValue { ref name } if name == "libkrunfw.ref"
        ));
        assert_eq!(
            error.to_string(),
            "`versions.toml` has no `libkrunfw.ref` value. \
             Add the `libkrunfw.ref` value to the file."
        );
    }

    #[test]
    fn require_rejects_a_missing_key() -> TestResult<()> {
        let versions = parse_versions_text("[libkrunfw]\nref = \"v6.0.0\"\n")?;
        let error = versions
            .require("libkrunfw", "commit")
            .err()
            .unwrap_or(VersionsError::InvalidVersionLine { line: 0 });
        assert_eq!(
            error.to_string(),
            "`versions.toml` has no `libkrunfw.commit` value. \
             Add the `libkrunfw.commit` value to the file."
        );
        Ok(())
    }

    #[test]
    fn parse_versions_text_rejects_a_malformed_line() {
        let error = parse_versions_text("[libkrunfw]\nref = v6.0.0\n")
            .err()
            .unwrap_or(VersionsError::InvalidVersionLine { line: 0 });
        assert_eq!(
            error.to_string(),
            "`versions.toml` line `2` is not a valid assignment. \
             Write the line as a section header or a quoted `key = \"value\"` assignment."
        );
    }

    #[test]
    fn parse_versions_text_keeps_the_last_duplicate_value() -> TestResult<()> {
        let text = "[libkrunfw]\nref = \"v1.0.0\"\nref = \"v6.0.0\"\n";
        let versions = parse_versions_text(text)?;
        assert_eq!(versions.get("libkrunfw", "ref"), Some("v6.0.0"));
        Ok(())
    }

    #[test]
    fn read_versions_file_reports_a_missing_file() {
        let error = super::read_versions_file(std::path::Path::new(
            "/tmp/cakwe-versions-missing/versions.toml",
        ))
        .err()
        .unwrap_or(VersionsError::InvalidVersionLine { line: 0 });
        assert!(
            matches!(error, VersionsError::Read { .. }),
            "error: {error}"
        );
        assert!(
            error.to_string().starts_with(
                "the pin file `/tmp/cakwe-versions-missing/versions.toml` cannot be read: "
            ),
            "error: {error}"
        );
    }

    #[test]
    fn missing_value_message_is_exact() {
        let error = VersionsError::MissingVersionValue {
            name: "kernel.sha256".to_owned(),
        };
        assert_eq!(
            error.to_string(),
            "`versions.toml` has no `kernel.sha256` value. \
             Add the `kernel.sha256` value to the file."
        );
    }

    #[test]
    fn invalid_line_message_is_exact() {
        let error = VersionsError::InvalidVersionLine { line: 2 };
        assert_eq!(
            error.to_string(),
            "`versions.toml` line `2` is not a valid assignment. \
             Write the line as a section header or a quoted `key = \"value\"` assignment."
        );
    }

    const _: () = {
        const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
        assert_send_sync_static::<VersionsError>();
    };

    /// Return one value per error variant.
    ///
    /// Add each new variant to this list.
    fn all_errors() -> Vec<VersionsError> {
        let missing = || std::io::Error::new(std::io::ErrorKind::NotFound, "missing");
        vec![
            VersionsError::MissingVersionValue {
                name: "kernel.sha256".to_owned(),
            },
            VersionsError::InvalidVersionLine { line: 2 },
            VersionsError::Read {
                path: PathBuf::from("/tmp/versions.toml"),
                source: missing(),
            },
        ]
    }

    #[test]
    fn error_codes_are_unique() {
        let errors = all_errors();
        let mut codes: Vec<&'static str> = Vec::new();
        for error in &errors {
            let code = error.code();
            assert!(!codes.contains(&code), "duplicate error code: {code}");
            codes.push(code);
        }
        assert_eq!(codes.len(), errors.len());
    }

    #[test]
    fn error_messages_have_no_semicolon() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "error message contains a semicolon: {message}"
            );
        }
    }
}
