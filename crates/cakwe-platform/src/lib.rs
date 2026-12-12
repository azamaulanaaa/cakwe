//! The guest and workload platforms for image resolution.
//!
//! One parser and one architecture table serve the configuration, CLI, image,
//! and core crates. A workload platform is Linux with a qemu-user target. The
//! guest platform is `linux/<host architecture>` and runs natively.

use std::fmt;
use std::str::FromStr;

use thiserror::Error;

/// An error from platform parsing or workload validation.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The platform text is not valid.
    #[error("`{text}` is not a valid platform: {reason}")]
    InvalidPlatform {
        /// The input text.
        text: String,
        /// The reason the text is not valid.
        #[source]
        reason: PlatformError,
    },
    /// The platform is not Linux with a qemu-user target.
    #[error(
        "`{text}` is not a supported workload platform. Use `linux/<architecture>` with a qemu-user target."
    )]
    UnsupportedPlatform {
        /// The input text.
        text: String,
    },
}

impl Error {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidPlatform { .. } => "platform.invalid",
            Self::UnsupportedPlatform { .. } => "platform.unsupported",
        }
    }
}

/// An error from platform syntax parsing.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlatformError {
    /// The text does not have two or three parts.
    #[error("the platform does not have two or three parts: it has {parts}")]
    PartCount {
        /// The number of parts in the input.
        parts: usize,
    },
    /// One part is empty.
    #[error("part {part} is empty")]
    EmptyPart {
        /// The one-based position of the empty part.
        part: usize,
    },
    /// One part contains whitespace.
    #[error("part {part} contains whitespace")]
    Whitespace {
        /// The one-based position of the part with whitespace.
        part: usize,
    },
}

impl PlatformError {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::PartCount { .. } => "platform.part_count",
            Self::EmptyPart { .. } => "platform.empty_part",
            Self::Whitespace { .. } => "platform.whitespace",
        }
    }
}

/// A result with [`enum@Error`] as the error type.
pub type Result<T> = std::result::Result<T, Error>;

/// An operating system in OCI spelling.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Os {
    /// Linux.
    Linux,
    /// Windows.
    Windows,
    /// Darwin.
    Darwin,
    /// Another operating system, in unchecked form.
    ///
    /// Direct construction skips the normalization that [`Os::other`]
    /// applies. Prefer [`Os::other`]. The constructor normalizes the
    /// value the same way parsing does.
    Other(String),
}

impl Os {
    /// Return the OCI spelling.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::Darwin => "darwin",
            Self::Other(value) => value,
        }
    }

    /// Convert a string in OCI spelling to an operating system.
    ///
    /// The input is ASCII-lowercased before matching. An unknown
    /// spelling returns `Other` with the lowercased input. The
    /// function does not return an error for an unknown spelling.
    /// Empty input returns `Other` with an empty value. The platform
    /// parser rejects empty parts. The standalone function does not.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        match text.to_ascii_lowercase().as_str() {
            "linux" => Self::Linux,
            "windows" => Self::Windows,
            "darwin" => Self::Darwin,
            other => Self::Other(other.to_owned()),
        }
    }

    /// Create an operating system from a value in OCI spelling.
    ///
    /// The constructor normalizes the value the same way parsing
    /// does. A known spelling returns the known variant. An unknown
    /// spelling returns `Other` with the lowercased value.
    #[must_use]
    pub fn other(value: impl Into<String>) -> Self {
        Self::parse(&value.into())
    }
}

impl fmt::Display for Os {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A CPU architecture in OCI spelling.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Architecture {
    /// 64-bit x86.
    Amd64,
    /// 64-bit ARM.
    Arm64,
    /// 32-bit ARM.
    Arm,
    /// 32-bit x86.
    X86,
    /// 64-bit RISC-V.
    Riscv64,
    /// 64-bit PowerPC.
    Ppc64,
    /// 64-bit PowerPC, little-endian.
    Ppc64le,
    /// IBM System/390.
    S390x,
    /// Another architecture, in unchecked form.
    ///
    /// Direct construction skips the normalization that
    /// [`Architecture::other`] applies. Prefer
    /// [`Architecture::other`]. The constructor normalizes the value
    /// the same way parsing does.
    Other(String),
}

impl Architecture {
    /// Return the OCI spelling.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Amd64 => "amd64",
            Self::Arm64 => "arm64",
            Self::Arm => "arm",
            Self::X86 => "386",
            Self::Riscv64 => "riscv64",
            Self::Ppc64 => "ppc64",
            Self::Ppc64le => "ppc64le",
            Self::S390x => "s390x",
            Self::Other(value) => value,
        }
    }

    /// Convert a string in OCI spelling to an architecture.
    ///
    /// The input is ASCII-lowercased before matching. An unknown
    /// spelling returns `Other` with the lowercased input. The
    /// function does not return an error for an unknown spelling.
    /// Empty input returns `Other` with an empty value. The platform
    /// parser rejects empty parts. The standalone function does not.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        match text.to_ascii_lowercase().as_str() {
            "amd64" => Self::Amd64,
            "arm64" => Self::Arm64,
            "arm" => Self::Arm,
            "386" => Self::X86,
            "riscv64" => Self::Riscv64,
            "ppc64" => Self::Ppc64,
            "ppc64le" => Self::Ppc64le,
            "s390x" => Self::S390x,
            other => Self::Other(other.to_owned()),
        }
    }

    /// Create an architecture from a value in OCI spelling.
    ///
    /// The constructor normalizes the value the same way parsing
    /// does. A known spelling returns the known variant. An unknown
    /// spelling returns `Other` with the lowercased value.
    #[must_use]
    pub fn other(value: impl Into<String>) -> Self {
        Self::parse(&value.into())
    }

    /// Return the qemu-user target name for this architecture.
    ///
    /// The value is the suffix of the `qemu-<target>` program and of the
    /// `binfmt_misc` entry. The value is `None` when qemu-user has no target
    /// for the architecture, or when cakwe does not support one.
    #[must_use]
    pub fn qemu_target(&self) -> Option<&'static str> {
        match self {
            Self::Amd64 => Some("x86_64"),
            Self::Arm64 => Some("aarch64"),
            Self::Arm => Some("arm"),
            Self::X86 => Some("i386"),
            Self::Riscv64 => Some("riscv64"),
            Self::Ppc64 => Some("ppc64"),
            Self::Ppc64le => Some("ppc64le"),
            Self::S390x => Some("s390x"),
            Self::Other(_) => None,
        }
    }
}

impl fmt::Display for Architecture {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// How a workload platform runs in the guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Execution {
    /// The workload uses the guest architecture and runs natively.
    Native,
    /// The workload uses another architecture and runs under qemu-user.
    Emulated(Binfmt),
    /// cakwe does not support the platform as a workload.
    Unsupported,
}

/// One `binfmt_misc` magic and mask pair.
///
/// The magic is the byte prefix that identifies an executable. The mask marks
/// the bytes of the magic that must match. The values come from qemu's
/// `src/scripts/qemu-binfmt-conf.sh` in the qemu source tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub struct Binfmt {
    target: &'static str,
    magic: &'static [u8],
    mask: &'static [u8],
}

impl Binfmt {
    /// Return the qemu target name, for example `aarch64`.
    #[must_use]
    pub fn target(&self) -> &'static str {
        self.target
    }

    /// Return the bytes that the executable must contain.
    #[must_use]
    pub fn magic(&self) -> &'static [u8] {
        self.magic
    }

    /// Return the mask that selects the bytes to compare.
    #[must_use]
    pub fn mask(&self) -> &'static [u8] {
        self.mask
    }
}

/// Return the `binfmt_misc` entry for an architecture.
fn binfmt(architecture: &Architecture) -> Option<Binfmt> {
    let target = architecture.qemu_target()?;
    let (magic, mask): (&'static [u8], &'static [u8]) = match architecture {
        Architecture::Arm64 => (
            b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\xb7\x00",
            b"\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff",
        ),
        Architecture::Amd64 => (
            b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x3e\x00",
            b"\xff\xff\xff\xff\xff\xfe\xfe\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff",
        ),
        Architecture::Arm => (
            b"\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x28\x00",
            b"\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff",
        ),
        Architecture::X86 => (
            b"\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x03\x00",
            b"\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff",
        ),
        Architecture::Riscv64 => (
            b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\xf3\x00",
            b"\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff",
        ),
        Architecture::Ppc64 => (
            b"\x7fELF\x02\x02\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x15",
            b"\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff",
        ),
        Architecture::Ppc64le => (
            b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x15\x00",
            b"\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\x00",
        ),
        Architecture::S390x => (
            b"\x7fELF\x02\x02\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x16",
            b"\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff",
        ),
        Architecture::Other(_) => return None,
    };
    Some(Binfmt {
        target,
        magic,
        mask,
    })
}

/// A guest platform in OCI form: `<os>/<architecture>[/<variant>]`.
///
/// An image index can contain a different manifest for each platform. The
/// resolver uses this value to select one manifest. libkrun boots Linux, so the
/// guest platform is `linux/<host architecture>`. See [`Platform::guest`].
///
/// The variant is an open string. Its meaning depends on the architecture. For
/// example, `arm64` uses `v8`, `amd64` uses `v1` to `v4`, and `ppc64le` uses
/// `power8`. The OCI specification lists the valid values for each
/// architecture.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Platform {
    os: Os,
    architecture: Architecture,
    variant: Option<String>,
}

impl Platform {
    /// Create a platform without a variant.
    #[must_use]
    pub fn new(os: Os, architecture: Architecture) -> Self {
        Self {
            os,
            architecture,
            variant: None,
        }
    }

    /// Create a platform with a variant.
    ///
    /// The function converts the variant to lowercase. An empty
    /// variant creates a platform with no variant. A
    /// whitespace-only variant creates no variant.
    #[must_use]
    pub fn with_variant(os: Os, architecture: Architecture, variant: impl Into<String>) -> Self {
        let lowered = variant.into().to_ascii_lowercase();
        Self {
            os,
            architecture,
            variant: if lowered.trim().is_empty() {
                None
            } else {
                Some(lowered)
            },
        }
    }

    /// Create the `linux/amd64` platform.
    #[must_use]
    pub fn linux_amd64() -> Self {
        Self::new(Os::Linux, Architecture::Amd64)
    }

    /// Create the `linux/arm64` platform.
    #[must_use]
    pub fn linux_arm64() -> Self {
        Self::new(Os::Linux, Architecture::Arm64)
    }

    /// Create the guest platform.
    ///
    /// The guest uses the host CPU. The operating system is Linux.
    #[must_use]
    pub fn guest() -> Self {
        Self::new(Os::Linux, host_architecture())
    }

    /// Return `true` when this platform runs natively in the guest.
    ///
    /// A native platform is `linux/<host architecture>`. The guest kernel is
    /// always Linux, so a non-Linux platform is never native.
    #[must_use]
    pub fn is_guest(&self) -> bool {
        self.os == Os::Linux && self.architecture == host_architecture()
    }

    /// Return the qemu-user target for this platform.
    ///
    /// Returns `None` when the platform is not Linux or names an architecture
    /// without a qemu-user target. A native Linux platform still has a target.
    /// Use [`Platform::is_guest`] or [`Platform::execution`] to separate the
    /// native and emulated cases.
    #[must_use]
    pub fn qemu_target(&self) -> Option<&'static str> {
        if self.os != Os::Linux {
            return None;
        }
        self.architecture.qemu_target()
    }

    /// Classify how this platform runs in the guest.
    #[must_use]
    pub fn execution(&self) -> Execution {
        if self.os != Os::Linux {
            return Execution::Unsupported;
        }
        if self.is_guest() {
            return Execution::Native;
        }
        match binfmt(&self.architecture) {
            Some(binfmt) => Execution::Emulated(binfmt),
            None => Execution::Unsupported,
        }
    }

    /// Parse a workload platform and check that cakwe supports it.
    ///
    /// The function accepts a native platform and an emulated platform. A
    /// non-Linux platform, or an architecture without a qemu-user target, is
    /// an error.
    /// # Errors
    ///
    /// Returns [`Error::InvalidPlatform`] when the text is not a valid
    /// platform.
    /// Returns [`Error::UnsupportedPlatform`] when the platform is not
    /// Linux with a qemu-user target.
    pub fn parse_workload(text: &str) -> Result<Self> {
        let platform: Self = text.parse()?;
        if platform.execution() == Execution::Unsupported {
            return Err(Error::UnsupportedPlatform {
                text: text.to_owned(),
            });
        }
        Ok(platform)
    }

    /// Return the operating system.
    #[must_use]
    pub fn os(&self) -> &Os {
        &self.os
    }

    /// Return the CPU architecture.
    #[must_use]
    pub fn architecture(&self) -> &Architecture {
        &self.architecture
    }

    /// Return the CPU variant.
    ///
    /// The variant depends on the architecture. For example, `arm64` uses
    /// `v8`, and `amd64` uses `v1` to `v4`. The value is `None` when the
    /// platform has no variant.
    #[must_use]
    pub fn variant(&self) -> Option<&str> {
        self.variant.as_deref()
    }

    /// Return `true` when `candidate` satisfies this platform.
    ///
    /// A missing variant matches each variant. For example, `linux/arm64`
    /// matches `linux/arm64/v8`. A requested variant must match exactly.
    #[must_use]
    pub fn matches(&self, candidate: &Self) -> bool {
        self.os == candidate.os
            && self.architecture == candidate.architecture
            && match (&self.variant, &candidate.variant) {
                (Some(wanted), Some(actual)) => wanted == actual,
                (Some(_), None) => false,
                (None, _) => true,
            }
    }
}

impl fmt::Display for Platform {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.os, self.architecture)?;
        if let Some(variant) = &self.variant {
            write!(formatter, "/{variant}")?;
        }
        Ok(())
    }
}

impl FromStr for Platform {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        let parts: Vec<&str> = text.split('/').collect();
        if !(2..=3).contains(&parts.len()) {
            return Err(invalid_platform(
                text,
                PlatformError::PartCount { parts: parts.len() },
            ));
        }
        if let Some(part) = parts.iter().position(|part| part.is_empty()) {
            return Err(invalid_platform(
                text,
                PlatformError::EmptyPart { part: part + 1 },
            ));
        }
        if let Some(part) = parts
            .iter()
            .position(|part| part.chars().any(char::is_whitespace))
        {
            return Err(invalid_platform(
                text,
                PlatformError::Whitespace { part: part + 1 },
            ));
        }

        Ok(Self {
            os: Os::parse(parts[0]),
            architecture: Architecture::parse(parts[1]),
            variant: parts.get(2).map(|value| value.to_ascii_lowercase()),
        })
    }
}

/// Create an invalid-platform error.
fn invalid_platform(text: &str, reason: PlatformError) -> Error {
    Error::InvalidPlatform {
        text: text.to_owned(),
        reason,
    }
}

/// Convert the Rust target architecture to OCI spelling.
fn host_architecture() -> Architecture {
    match std::env::consts::ARCH {
        "x86_64" => Architecture::Amd64,
        "x86" => Architecture::X86,
        "aarch64" => Architecture::Arm64,
        "arm" => Architecture::Arm,
        "riscv64" => Architecture::Riscv64,
        "powerpc64" => Architecture::Ppc64,
        "powerpc64le" => Architecture::Ppc64le,
        "s390x" => Architecture::S390x,
        other => Architecture::Other(other.to_owned()),
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    assert_send_sync::<Platform>();
    assert_send_sync::<Os>();
    assert_send_sync::<Architecture>();
    assert_send_sync::<Execution>();
    assert_send_sync::<Binfmt>();
    assert_send_sync::<Error>();
    assert_send_sync::<PlatformError>();
};

#[cfg(test)]
mod tests {
    use super::{Architecture, Os, Platform};

    #[test]
    fn parses_os_and_architecture() -> Result<(), super::Error> {
        let platform: Platform = "linux/amd64".parse()?;
        assert_eq!(platform.os(), &Os::Linux);
        assert_eq!(platform.architecture(), &Architecture::Amd64);
        assert_eq!(platform.variant(), None);
        assert_eq!(platform.to_string(), "linux/amd64");
        Ok(())
    }

    #[test]
    fn parses_and_normalizes_a_variant() -> Result<(), super::Error> {
        let platform: Platform = "Linux/ARM64/V8".parse()?;
        assert_eq!(platform.to_string(), "linux/arm64/v8");
        assert_eq!(platform.variant(), Some("v8"));
        Ok(())
    }

    #[test]
    fn stores_an_amd64_microarchitecture_level() -> Result<(), super::Error> {
        let platform: Platform = "linux/amd64/v3".parse()?;
        assert_eq!(platform.architecture(), &Architecture::Amd64);
        assert_eq!(platform.variant(), Some("v3"));
        Ok(())
    }

    #[test]
    fn variants_belong_to_the_architecture() {
        let arm = Platform::with_variant(Os::Linux, Architecture::Arm64, "v8");
        let amd = Platform::with_variant(Os::Linux, Architecture::Amd64, "v8");
        assert!(!arm.matches(&amd));
    }

    #[test]
    fn stores_unknown_values() -> Result<(), super::Error> {
        let platform: Platform = "linux/loongarch64".parse()?;
        assert_eq!(
            platform.architecture(),
            &Architecture::Other("loongarch64".to_owned())
        );
        assert_eq!(platform.to_string(), "linux/loongarch64");
        Ok(())
    }

    #[test]
    fn rejects_malformed_platforms() {
        for text in [
            "",
            "linux",
            "linux/",
            "/amd64",
            "linux/amd64/v8/extra",
            "linux/amd 64",
        ] {
            assert!(text.parse::<Platform>().is_err(), "accepted `{text}`");
        }
    }

    #[test]
    fn missing_variant_matches_any_variant() {
        let wanted = Platform::linux_arm64();
        let candidate = Platform::with_variant(Os::Linux, Architecture::Arm64, "v8");
        assert!(wanted.matches(&candidate));
        assert!(!candidate.matches(&wanted));
    }

    #[test]
    fn requested_variant_must_match() {
        let wanted = Platform::with_variant(Os::Linux, Architecture::Arm, "v7");
        let v6 = Platform::with_variant(Os::Linux, Architecture::Arm, "v6");
        let bare = Platform::new(Os::Linux, Architecture::Arm);
        assert!(!wanted.matches(&v6));
        assert!(!wanted.matches(&bare));
        assert!(wanted.matches(&wanted));
    }

    #[test]
    fn guest_is_linux_and_parses() -> Result<(), super::Error> {
        let guest = Platform::guest();
        assert_eq!(guest.os(), &Os::Linux);
        assert!(guest.to_string().parse::<Platform>().is_ok());
        Ok(())
    }

    fn other_platform() -> Platform {
        if Platform::guest().architecture() == &Architecture::Amd64 {
            Platform::linux_arm64()
        } else {
            Platform::linux_amd64()
        }
    }

    #[test]
    fn the_guest_platform_runs_natively() {
        let guest = Platform::guest();
        assert!(guest.is_guest());
        assert_eq!(guest.execution(), super::Execution::Native);
    }

    #[test]
    fn another_architecture_runs_emulated() {
        let other = other_platform();
        assert!(!other.is_guest());
        assert!(other.qemu_target().is_some());
        assert!(matches!(other.execution(), super::Execution::Emulated(_)));
    }

    #[test]
    fn qemu_target_names_follow_qemu() {
        assert_eq!(Architecture::Amd64.qemu_target(), Some("x86_64"));
        assert_eq!(Architecture::Arm64.qemu_target(), Some("aarch64"));
        assert_eq!(Architecture::X86.qemu_target(), Some("i386"));
        assert_eq!(Architecture::Riscv64.qemu_target(), Some("riscv64"));
        assert_eq!(
            Architecture::Other("loongarch64".to_owned()).qemu_target(),
            None
        );
    }

    #[test]
    fn binfmt_entries_come_from_qemu() {
        let other = other_platform();
        let super::Execution::Emulated(entry) = other.execution() else {
            return;
        };
        assert_eq!(Some(entry.target()), other.qemu_target());
        assert_eq!(entry.magic().len(), 20);
        assert_eq!(entry.mask().len(), 20);
        assert_eq!(&entry.magic()[..4], b"\x7fELF");
    }

    #[test]
    fn a_non_linux_platform_is_unsupported() -> Result<(), super::Error> {
        let platform: Platform = "windows/amd64".parse()?;
        assert_eq!(platform.qemu_target(), None);
        assert_eq!(platform.execution(), super::Execution::Unsupported);
        Ok(())
    }

    #[test]
    fn parse_workload_rejects_a_non_linux_platform() {
        assert!(matches!(
            Platform::parse_workload("windows/amd64"),
            Err(super::Error::UnsupportedPlatform { .. })
        ));
    }

    #[test]
    fn parse_workload_accepts_every_qemu_target() -> Result<(), super::Error> {
        for platform in ["linux/riscv64", "linux/arm", "linux/ppc64le"] {
            assert!(
                matches!(
                    Platform::parse_workload(platform)?.execution(),
                    super::Execution::Emulated(_)
                ),
                "{platform} must have a qemu target"
            );
        }
        Ok(())
    }

    #[test]
    fn parse_workload_rejects_an_architecture_without_qemu() {
        assert!(matches!(
            Platform::parse_workload("linux/loongarch64"),
            Err(super::Error::UnsupportedPlatform { .. })
        ));
    }

    #[test]
    fn parse_workload_accepts_the_guest_platform() -> Result<(), super::Error> {
        let guest = Platform::guest().to_string();
        assert_eq!(
            Platform::parse_workload(&guest)?.execution(),
            super::Execution::Native
        );
        Ok(())
    }

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<super::Error>();
        assert_bounds::<super::PlatformError>();
    }

    #[test]
    fn messages_have_no_semicolon() {
        let errors = [
            super::Error::InvalidPlatform {
                text: "linux".to_owned(),
                reason: super::PlatformError::PartCount { parts: 1 },
            },
            super::Error::UnsupportedPlatform {
                text: "windows/amd64".to_owned(),
            },
        ];
        let reasons = [
            super::PlatformError::PartCount { parts: 1 },
            super::PlatformError::EmptyPart { part: 2 },
            super::PlatformError::Whitespace { part: 1 },
        ];
        for error in &errors {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
        }
        for reason in &reasons {
            let message = reason.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
        }
    }

    #[test]
    fn messages_state_the_fix() {
        assert_eq!(
            super::Error::UnsupportedPlatform {
                text: "windows/amd64".to_owned(),
            }
            .to_string(),
            "`windows/amd64` is not a supported workload platform. \
             Use `linux/<architecture>` with a qemu-user target."
        );
        assert_eq!(
            super::Error::InvalidPlatform {
                text: "linux".to_owned(),
                reason: super::PlatformError::PartCount { parts: 1 },
            }
            .to_string(),
            "`linux` is not a valid platform: the platform does not have two or three parts: it has 1"
        );
    }

    fn error_samples() -> Vec<super::Error> {
        vec![
            super::Error::InvalidPlatform {
                text: "linux".to_owned(),
                reason: super::PlatformError::PartCount { parts: 1 },
            },
            super::Error::UnsupportedPlatform {
                text: "windows/amd64".to_owned(),
            },
        ]
    }

    fn reason_samples() -> Vec<super::PlatformError> {
        vec![
            super::PlatformError::PartCount { parts: 1 },
            super::PlatformError::EmptyPart { part: 2 },
            super::PlatformError::Whitespace { part: 1 },
        ]
    }

    #[test]
    fn codes_are_unique_across_both_enums() {
        let errors = error_samples();
        let reasons = reason_samples();
        assert_eq!(errors.len(), 2);
        assert_eq!(reasons.len(), 3);
        let mut codes: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for error in &errors {
            codes.insert(error.code());
        }
        for reason in &reasons {
            codes.insert(reason.code());
        }
        assert_eq!(codes.len(), 5);
        assert!(codes.contains("platform.invalid"));
        assert!(codes.contains("platform.unsupported"));
        assert!(codes.contains("platform.part_count"));
        assert!(codes.contains("platform.empty_part"));
        assert!(codes.contains("platform.whitespace"));
    }

    #[test]
    fn messages_have_no_trailing_period() {
        // `UnsupportedPlatform` ends with a fix sentence. The documented
        // exception keeps its trailing period. Every other message has
        // no trailing period.
        for error in error_samples() {
            if matches!(error, super::Error::UnsupportedPlatform { .. }) {
                continue;
            }
            let message = error.to_string();
            assert!(
                !message.ends_with('.'),
                "the message must contain no trailing period: {message}"
            );
        }
        for reason in reason_samples() {
            let message = reason.to_string();
            assert!(
                !message.ends_with('.'),
                "the message must contain no trailing period: {message}"
            );
        }
    }

    #[test]
    fn other_constructors_normalize_like_parse() {
        assert_eq!(Os::other("LINUX"), Os::Linux);
        assert_eq!(Os::other("FreeBSD"), Os::Other("freebsd".to_owned()));
        assert_eq!(Architecture::other("AMD64"), Architecture::Amd64);
        assert_eq!(
            Architecture::other("LoongArch64"),
            Architecture::Other("loongarch64".to_owned())
        );
    }

    #[test]
    fn empty_variant_is_no_variant() {
        let platform = Platform::with_variant(Os::Linux, Architecture::Amd64, "");
        assert_eq!(platform.variant(), None);
        assert_eq!(platform, Platform::new(Os::Linux, Architecture::Amd64));
        assert_eq!(platform.to_string(), "linux/amd64");

        let platform = Platform::with_variant(Os::Linux, Architecture::Amd64, " ");
        assert_eq!(platform.variant(), None);
        assert_eq!(platform, Platform::new(Os::Linux, Architecture::Amd64));
        assert_eq!(platform.to_string(), "linux/amd64");
    }

    #[test]
    fn known_spellings_round_trip() -> Result<(), super::Error> {
        for spelling in ["linux", "windows", "darwin"] {
            let os = Os::parse(spelling);
            assert_eq!(
                os.to_string(),
                spelling,
                "the canonical os spelling differs"
            );
            assert_eq!(Os::parse(&os.to_string()), os);
        }
        for spelling in [
            "amd64", "arm64", "arm", "386", "riscv64", "ppc64", "ppc64le", "s390x",
        ] {
            let architecture = Architecture::parse(spelling);
            assert_eq!(
                architecture.to_string(),
                spelling,
                "the canonical architecture spelling differs"
            );
            assert_eq!(Architecture::parse(&architecture.to_string()), architecture);
        }
        for text in [
            "linux/amd64",
            "windows/arm64",
            "darwin/ppc64le",
            "linux/386",
            "linux/s390x/v2",
        ] {
            let platform: Platform = text.parse()?;
            assert_eq!(platform.to_string(), text, "the platform display differs");
            assert_eq!(platform.to_string().parse::<Platform>()?, platform);
        }
        Ok(())
    }

    #[test]
    fn unknown_os_spelling_normalizes_to_other() {
        assert_eq!(Os::parse("FreeBSD"), Os::Other("freebsd".to_owned()));
    }

    #[test]
    fn multibyte_variant_round_trips() -> Result<(), super::Error> {
        let text = "linux/amd64/\u{1F600}";
        let platform: Platform = text.parse()?;
        assert_eq!(platform.variant(), Some("\u{1F600}"));
        assert_eq!(platform.to_string(), text);
        Ok(())
    }
}
