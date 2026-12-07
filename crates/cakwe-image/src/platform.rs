//! The guest platform for image resolution.

use std::fmt;
use std::str::FromStr;

use crate::error::{Error, PlatformError, Result};

/// An operating system in OCI spelling.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Os {
    /// Linux.
    Linux,
    /// Windows.
    Windows,
    /// Darwin.
    Darwin,
    /// Another operating system.
    Other(String),
}

impl Os {
    /// Return the OCI spelling.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::Darwin => "darwin",
            Self::Other(value) => value,
        }
    }

    /// Convert a string in OCI spelling to an operating system.
    pub fn parse(text: &str) -> Self {
        match text.to_ascii_lowercase().as_str() {
            "linux" => Self::Linux,
            "windows" => Self::Windows,
            "darwin" => Self::Darwin,
            other => Self::Other(other.to_owned()),
        }
    }
}

impl fmt::Display for Os {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A CPU architecture in OCI spelling.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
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
    /// Another architecture.
    Other(String),
}

impl Architecture {
    /// Return the OCI spelling.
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
}

impl fmt::Display for Architecture {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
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
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Platform {
    os: Os,
    architecture: Architecture,
    variant: Option<String>,
}

impl Platform {
    /// Create a platform without a variant.
    pub fn new(os: Os, architecture: Architecture) -> Self {
        Self {
            os,
            architecture,
            variant: None,
        }
    }

    /// Create a platform with a variant.
    ///
    /// The function converts the variant to lowercase.
    pub fn with_variant(os: Os, architecture: Architecture, variant: impl Into<String>) -> Self {
        Self {
            os,
            architecture,
            variant: Some(variant.into().to_ascii_lowercase()),
        }
    }

    /// Create the `linux/amd64` platform.
    pub fn linux_amd64() -> Self {
        Self::new(Os::Linux, Architecture::Amd64)
    }

    /// Create the `linux/arm64` platform.
    pub fn linux_arm64() -> Self {
        Self::new(Os::Linux, Architecture::Arm64)
    }

    /// Create the guest platform.
    ///
    /// The guest uses the host CPU. The operating system is Linux.
    pub fn guest() -> Self {
        Self::new(Os::Linux, host_architecture())
    }

    /// Return the operating system.
    pub fn os(&self) -> &Os {
        &self.os
    }

    /// Return the CPU architecture.
    pub fn architecture(&self) -> &Architecture {
        &self.architecture
    }

    /// Return the CPU variant.
    ///
    /// The variant depends on the architecture. For example, `arm64` uses
    /// `v8`, and `amd64` uses `v1` to `v4`. The value is `None` when the
    /// platform has no variant.
    pub fn variant(&self) -> Option<&str> {
        self.variant.as_deref()
    }

    /// Return `true` when `candidate` satisfies this platform.
    ///
    /// A missing variant matches each variant. For example, `linux/arm64`
    /// matches `linux/arm64/v8`. A requested variant must match exactly.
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
        "powerpc64" => Architecture::Ppc64,
        other => Architecture::Other(other.to_owned()),
    }
}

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
}
