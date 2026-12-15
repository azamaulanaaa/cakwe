//! The embedded payload versions for the CLI binary.
//!
//! The build writes `versions_data.rs` as a list of payload kinds, targets,
//! licenses, and provenances. The list mirrors the embedded payload list in
//! the `embedded` module.
//!
//! The generated record uses crate-public fields as a deliberate
//! generated-data type. The fields cross no crate boundary.
//!
//! The formatter stays platform-free. The `long_version` function appends
//! the host platform line after the formatter output.
//!
//! The `VERSION` constant holds the source-aware version.
//! The build script sets `CAKWE_VERSION` from the package version.
//! A publish build holds the plain package version.
//! A clean git build holds a `+git` suffix.
//! A dirty git build holds a `+git` suffix and `dirty`.
//! A build with no git source holds a `+nogit` suffix.
//! The `-V` flag prints the plain package version.
//! Clap provides that flag.
//! That flag reads no constant from this module.
//!
//! The conversion between the proto kind enum and this kind enum happens at
//! the server boundary in the `server` module. The conversion in the other
//! direction happens at the client print boundary in the `remote` module.

/// The kind of one embedded payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EmbeddedKind {
    /// The libkrunfw shared library.
    Libkrunfw,
    /// The guest kernel inside the driver-built libkrunfw.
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
        /// The extra pinned detail text. `None` holds no detail text.
        detail: Option<&'a str>,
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
    /// The emulated architecture for qemu-user. `None` for other kinds.
    pub(crate) target: Option<&'a str>,
    /// The license text for the payload kind.
    pub(crate) license: &'a str,
    /// The payload source.
    pub(crate) provenance: Provenance<'a>,
}

include!(concat!(env!("OUT_DIR"), "/versions_data.rs"));

/// The source-aware version text for this binary.
///
/// The build script writes the text in `CAKWE_VERSION`.
/// A publish build holds the plain package version.
/// A clean git build holds a `+git` suffix.
/// A dirty git build holds a `+git` suffix and `dirty`.
/// A build with no git source holds a `+nogit` suffix.
pub(crate) const VERSION: &str = env!("CAKWE_VERSION");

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

/// Format the long version block for one cakwe version and payload list.
///
/// The block holds no platform line. Each present payload line ends with
/// the license text for the payload kind. An absent payload line holds no
/// license text. The function has no error case.
pub(crate) fn format_long_version(
    cakwe_version: &str,
    entries: &[EmbeddedVersionInfo<'_>],
) -> String {
    format_block("", &format!("cakwe {cakwe_version}"), entries)
}

/// Format the server version block for one server version and payload list.
///
/// The function prefixes each line with `server `. The block holds no
/// platform line. The caller prints the server platform line after the
/// block. The function has no error case.
pub(crate) fn format_server_version(
    server_version: &str,
    entries: &[EmbeddedVersionInfo<'_>],
) -> String {
    format_block("server ", &format!("cakwe {server_version}"), entries)
}

/// Return the long version text for this binary.
///
/// The text ends with the host platform line. The host platform line comes
/// last. The function has no error case.
pub(crate) fn long_version() -> String {
    let block = format_long_version(VERSION, list());
    format!("{block}\nhost platform: {}", format_platform())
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
                lines.push(format!("{prefix}libkrunfw: {}", provenance_suffix(entry)));
            }
            EmbeddedKind::Kernel => {
                lines.push(format!("{prefix}kernel: {}", provenance_suffix(entry)));
            }
            EmbeddedKind::QemuUser => {
                seen_qemu_user = true;
                let arch = entry.target.unwrap_or("");
                lines.push(format!(
                    "{prefix}qemu-user: {arch}{}",
                    qemu_provenance_suffix(entry)
                ));
            }
            EmbeddedKind::Gvproxy => {
                seen_gvproxy = true;
                lines.push(format!("{prefix}gvproxy: {}", provenance_suffix(entry)));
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
        Provenance::Pinned { version, detail } => match detail {
            None => format!("{version}{}", license_suffix(entry.license)),
            Some(detail) => {
                format!("{version} ({detail}){}", license_suffix(entry.license))
            }
        },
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
    use super::{
        EmbeddedKind, EmbeddedVersionInfo, Provenance, VERSION, format_long_version, long_version,
    };

    /// Return one pinned entry for the tests.
    fn pinned(
        kind: EmbeddedKind,
        target: Option<&'static str>,
        version: &'static str,
        detail: Option<&'static str>,
        license: &'static str,
    ) -> EmbeddedVersionInfo<'static> {
        EmbeddedVersionInfo {
            kind,
            target,
            license,
            provenance: Provenance::Pinned { version, detail },
        }
    }

    /// Return one explicit entry for the tests.
    fn explicit(
        kind: EmbeddedKind,
        target: Option<&'static str>,
        detail: &'static str,
        license: &'static str,
    ) -> EmbeddedVersionInfo<'static> {
        EmbeddedVersionInfo {
            kind,
            target,
            license,
            provenance: Provenance::Explicit { detail },
        }
    }

    #[test]
    fn pinned_entries_format_the_full_block() {
        let entries = [
            pinned(
                EmbeddedKind::Libkrunfw,
                None,
                "6.0.0",
                Some("commit 0197bbc"),
                "LGPL-2.1-only",
            ),
            pinned(
                EmbeddedKind::Kernel,
                None,
                "7.3.6",
                Some("guest, sha256 3d87857ee9cb"),
                "GPL-2.0-only",
            ),
            pinned(
                EmbeddedKind::QemuUser,
                Some("aarch64"),
                "7.2+dfsg-7+deb12u18+b3",
                None,
                "GPL-2.0 family",
            ),
            pinned(
                EmbeddedKind::Gvproxy,
                None,
                "0.9.1",
                Some("gvproxy-linux-amd64"),
                "Apache-2.0",
            ),
        ];
        assert_eq!(
            format_long_version("0.1.0", &entries),
            "cakwe 0.1.0\nlibkrunfw: 6.0.0 (commit 0197bbc) LGPL-2.1-only\nkernel: 7.3.6 (guest, sha256 3d87857ee9cb) GPL-2.0-only\nqemu-user: aarch64 7.2+dfsg-7+deb12u18+b3 GPL-2.0 family\ngvproxy: 0.9.1 (gvproxy-linux-amd64) Apache-2.0"
        );
    }

    #[test]
    fn explicit_libkrunfw_has_no_kernel_line() {
        let entries = [
            explicit(
                EmbeddedKind::Libkrunfw,
                None,
                "sha256 0123456789ab",
                "LGPL-2.1-only",
            ),
            pinned(
                EmbeddedKind::QemuUser,
                Some("aarch64"),
                "7.2+dfsg-7+deb12u18+b3",
                None,
                "GPL-2.0 family",
            ),
            pinned(
                EmbeddedKind::Gvproxy,
                None,
                "0.9.1",
                Some("gvproxy-linux-amd64"),
                "Apache-2.0",
            ),
        ];
        let block = format_long_version("0.1.0", &entries);
        assert!(
            block.contains("libkrunfw: explicit (sha256 0123456789ab) LGPL-2.1-only"),
            "block: {block}"
        );
        assert!(!block.contains("kernel"), "block: {block}");
    }

    #[test]
    fn explicit_qemu_line_still_carries_the_license() {
        let entries = [explicit(
            EmbeddedKind::QemuUser,
            Some("x86_64"),
            "sha256 abcdef012345",
            "GPL-2.0 family",
        )];
        let block = format_long_version("0.1.0", &entries);
        assert!(
            block.contains("qemu-user: x86_64 explicit (sha256 abcdef012345) GPL-2.0 family"),
            "block: {block}"
        );
    }

    #[test]
    fn explicit_gvproxy_line_still_carries_the_license() {
        let entries = [explicit(
            EmbeddedKind::Gvproxy,
            None,
            "sha256 abcdef012345",
            "Apache-2.0",
        )];
        let block = format_long_version("0.1.0", &entries);
        assert!(
            block.contains("gvproxy: explicit (sha256 abcdef012345) Apache-2.0"),
            "block: {block}"
        );
    }

    #[test]
    fn empty_list_has_three_not_embedded_lines_without_licenses() {
        let block = format_long_version("0.1.0", &[]);
        assert_eq!(
            block,
            "cakwe 0.1.0\nlibkrunfw: not embedded\nqemu-user: not embedded\ngvproxy: not embedded"
        );
    }

    #[test]
    fn multiple_qemu_entries_keep_their_order() {
        let entries = [
            pinned(
                EmbeddedKind::QemuUser,
                Some("aarch64"),
                "7.2+dfsg-7+deb12u18+b3",
                None,
                "GPL-2.0 family",
            ),
            pinned(
                EmbeddedKind::QemuUser,
                Some("x86_64"),
                "7.2+dfsg-7+deb12u18+b3",
                None,
                "GPL-2.0 family",
            ),
        ];
        let block = format_long_version("0.1.0", &entries);
        let first = block.find("qemu-user: aarch64").unwrap_or(usize::MAX);
        let second = block.find("qemu-user: x86_64").unwrap_or(usize::MAX);
        assert!(first < second, "block: {block}");
    }

    #[test]
    fn long_version_starts_with_the_cakwe_version() {
        let text = long_version();
        let first = text.lines().next().unwrap_or_default();
        assert_eq!(first, format!("cakwe {VERSION}"));
        assert!(
            VERSION.starts_with(env!("CARGO_PKG_VERSION")),
            "version: {VERSION}"
        );
    }

    #[test]
    fn long_version_ends_with_the_host_platform() {
        let text = long_version();
        let last = text.lines().last().unwrap_or_default();
        assert_eq!(
            last,
            format!(
                "host platform: {}/{}",
                std::env::consts::OS,
                std::env::consts::ARCH
            )
        );
    }

    #[test]
    fn long_version_has_no_trailing_spaces() {
        let text = long_version();
        assert!(text.lines().all(|line| line == line.trim_end()));
    }
}
