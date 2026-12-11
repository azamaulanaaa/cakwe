//! The embedded payload versions for the CLI binary.
//!
//! The build writes `versions_data.rs` as a list of payload kinds, targets,
//! licenses, and provenances. The list mirrors the embedded payload list in
//! the `embedded` module.
//!
//! The generated record uses crate-public fields as a deliberate
//! generated-data type. The fields cross no crate boundary.
//!
//! The formatter stays platform-free. The `clap_long_version` function
//! appends the host platform line after the formatter output.
//!
//! The conversion between the proto kind enum and this kind enum happens at
//! the server boundary in the `server` module.

/// The kind of one embedded payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EmbeddedKind {
    /// The libkrunfw shared library.
    Libkrunfw,
    /// The guest kernel inside the Zig-built libkrunfw.
    Kernel,
    /// One qemu-user binary for the opposite architecture.
    QemuUser,
    /// The gvproxy network proxy.
    Gvproxy,
}

/// The source of one embedded payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Provenance<'a> {
    /// The build pinned the payload version.
    Pinned {
        /// The pinned version text.
        version: &'a str,
        /// The extra pinned detail text.
        detail: &'a str,
    },
    /// The build read the payload from an explicit file.
    Explicit {
        /// The explicit source detail text.
        detail: &'a str,
    },
}

/// The version record for one embedded payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EmbeddedVersionInfo<'a> {
    /// The payload kind.
    pub(crate) kind: EmbeddedKind,
    /// The emulated architecture for qemu-user. Empty for other kinds.
    pub(crate) target: &'a str,
    /// The license text for the payload kind.
    pub(crate) license: &'a str,
    /// The payload source.
    pub(crate) provenance: Provenance<'a>,
}

include!(concat!(env!("OUT_DIR"), "/versions_data.rs"));

/// Return every embedded payload version record.
pub(crate) fn list() -> &'static [EmbeddedVersionInfo<'static>] {
    EMBEDDED_VERSIONS
}

/// Return the platform text for this process.
///
/// The text has the form `<os>/<arch>`. The function reads no external
/// state. The server and the client use this one helper.
pub(crate) fn format_platform() -> String {
    format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH)
}

/// Return the long version text for clap.
///
/// Clap prints the program name before this text. The first line therefore
/// holds the version number only. The text ends with the host platform
/// line. The function leaks the text for the program lifetime. The function
/// has no error case.
pub(crate) fn clap_long_version() -> &'static str {
    let block = format_block("", env!("CARGO_PKG_VERSION"), list());
    let text = format!("{block}\nhost platform {}", format_platform());
    Box::leak(text.into_boxed_str())
}

/// Format one version block.
///
/// The function prefixes each line with `prefix`. The first line is
/// `first_line`. The function has no error case.
fn format_block(prefix: &str, first_line: &str, entries: &[EmbeddedVersionInfo<'_>]) -> String {
    let mut lines: Vec<String> = vec![format!("{prefix}{first_line}")];
    let mut seen_libkrunfw = false;
    let mut seen_qemu_user = false;
    let mut seen_gvproxy = false;
    for entry in entries {
        match entry.kind {
            EmbeddedKind::Libkrunfw => {
                seen_libkrunfw = true;
                lines.push(format!("{prefix}libkrunfw {}", provenance_suffix(entry)));
            }
            EmbeddedKind::Kernel => {
                lines.push(format!("{prefix}kernel {}", provenance_suffix(entry)));
            }
            EmbeddedKind::QemuUser => {
                seen_qemu_user = true;
                lines.push(format!(
                    "{prefix}qemu-user {}{}",
                    entry.target,
                    qemu_provenance_suffix(entry)
                ));
            }
            EmbeddedKind::Gvproxy => {
                seen_gvproxy = true;
                lines.push(format!("{prefix}gvproxy {}", provenance_suffix(entry)));
            }
        }
    }
    if !seen_libkrunfw {
        lines.push(format!("{prefix}libkrunfw: not embedded"));
    }
    if !seen_qemu_user {
        lines.push(format!("{prefix}qemu-user: not embedded"));
    }
    if !seen_gvproxy {
        lines.push(format!("{prefix}gvproxy: not embedded"));
    }
    lines.join("\n")
}

/// Return the provenance suffix for one non-qemu entry.
///
/// The suffix follows the payload name. The suffix ends with the license.
fn provenance_suffix(entry: &EmbeddedVersionInfo<'_>) -> String {
    match entry.provenance {
        Provenance::Pinned { version, detail } => {
            if detail.is_empty() {
                format!("{version}{}", license_suffix(entry.license))
            } else {
                format!("{version} ({detail}){}", license_suffix(entry.license))
            }
        }
        Provenance::Explicit { detail } => {
            format!("explicit ({detail}){}", license_suffix(entry.license))
        }
    }
}

/// Return the provenance suffix for one qemu-user entry.
///
/// The suffix follows the emulated architecture. The suffix ends with the
/// license. A pinned entry prints no detail text.
fn qemu_provenance_suffix(entry: &EmbeddedVersionInfo<'_>) -> String {
    match entry.provenance {
        Provenance::Pinned { version, .. } => {
            format!(" {version}{}", license_suffix(entry.license))
        }
        Provenance::Explicit { detail } => {
            format!(" explicit ({detail}){}", license_suffix(entry.license))
        }
    }
}

/// Return the license suffix for one present payload line.
///
/// The suffix is empty when the license text is empty. The default holds
/// for the empty license text.
fn license_suffix(license: &str) -> String {
    if license.is_empty() {
        String::new()
    } else {
        format!(" {license}")
    }
}

#[cfg(test)]
mod tests {
    use super::clap_long_version;

    #[test]
    fn clap_long_version_starts_with_the_version_number() {
        let text = clap_long_version();
        let first = text.lines().next().unwrap_or_default();
        assert_eq!(first, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn clap_long_version_ends_with_the_host_platform() {
        let text = clap_long_version();
        let last = text.lines().last().unwrap_or_default();
        assert_eq!(
            last,
            format!(
                "host platform {}/{}",
                std::env::consts::OS,
                std::env::consts::ARCH
            )
        );
    }

    #[test]
    fn clap_long_version_has_no_trailing_spaces() {
        let text = clap_long_version();
        assert!(text.lines().all(|line| line == line.trim_end()));
    }
}
