//! Build targets for the cakwe-clang helper.
//!
//! One target pairs one architecture with one operating system.
//! The clang triple renders from the pair.
//! The host target reads the compile time host.
//! Callers parse triples from target text.

/// One target architecture.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[non_exhaustive]
pub enum Arch {
    /// The 64-bit x86 architecture.
    X86_64,
    /// The 64-bit ARM architecture.
    Aarch64,
}

impl Arch {
    /// Return the stable architecture name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    /// Read one architecture from a name.
    ///
    /// The function returns `None` for a name outside the subset.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "x86_64" | "amd64" => Some(Self::X86_64),
            "aarch64" | "arm64" => Some(Self::Aarch64),
            _ => None,
        }
    }
}

/// One target operating system.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[non_exhaustive]
pub enum Os {
    /// The Linux operating system.
    Linux,
    /// The Windows operating system.
    Windows,
    /// The macOS operating system.
    Macos,
}

impl Os {
    /// Return the stable operating system name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::Macos => "macos",
        }
    }

    /// Read one operating system from a name.
    ///
    /// The function returns `None` for a name outside the subset.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "linux" => Some(Self::Linux),
            "windows" => Some(Self::Windows),
            "macos" | "darwin" => Some(Self::Macos),
            _ => None,
        }
    }
}

/// One clang build target.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct Target {
    arch: Arch,
    os: Os,
}

impl Target {
    /// Build one target from one architecture and one operating system.
    #[must_use]
    pub const fn new(arch: Arch, os: Os) -> Self {
        Self { arch, os }
    }

    /// Return the target architecture.
    #[must_use]
    pub const fn arch(&self) -> Arch {
        self.arch
    }

    /// Return the target operating system.
    #[must_use]
    pub const fn os(&self) -> Os {
        self.os
    }

    /// Return the target of the build host.
    ///
    /// The function reads the compile time host architecture and operating
    /// system. The function returns `None` for a host outside the subset.
    #[must_use]
    pub fn host() -> Option<Self> {
        let arch = Arch::from_name(std::env::consts::ARCH)?;
        let os = Os::from_name(std::env::consts::OS)?;
        Some(Self::new(arch, os))
    }

    /// Return the clang target triple of this target.
    #[must_use]
    pub fn clang_triple(&self) -> String {
        match (self.arch, self.os) {
            (Arch::X86_64, Os::Linux) => "x86_64-linux-gnu".to_owned(),
            (Arch::Aarch64, Os::Linux) => "aarch64-linux-gnu".to_owned(),
            (Arch::X86_64, Os::Windows) => "x86_64-w64-mingw32".to_owned(),
            (Arch::Aarch64, Os::Windows) => "aarch64-w64-mingw32".to_owned(),
            (Arch::X86_64, Os::Macos) => "x86_64-apple-darwin".to_owned(),
            (Arch::Aarch64, Os::Macos) => "arm64-apple-darwin".to_owned(),
        }
    }

    /// Read one target from a clang target triple.
    ///
    /// The function reads the architecture from the first triple part.
    /// The function reads the operating system from any later part.
    /// The function returns `None` for a triple outside the subset.
    #[must_use]
    pub fn from_clang_triple(triple: &str) -> Option<Self> {
        let mut parts = triple.split('-');
        let arch = Arch::from_name(parts.next()?)?;
        let os = parts.find_map(|part| {
            if part.contains("mingw") {
                Some(Os::Windows)
            } else {
                Os::from_name(part)
            }
        })?;
        Some(Self::new(arch, os))
    }

    /// Read one target from an `arch-os` text form.
    ///
    /// The text holds one architecture name, one dash, and one operating
    /// system name. The function returns `None` for other text.
    #[must_use]
    pub fn from_arch_os(text: &str) -> Option<Self> {
        let (arch_text, os_text) = text.split_once('-')?;
        Some(Self::new(
            Arch::from_name(arch_text)?,
            Os::from_name(os_text)?,
        ))
    }

    /// Read one target from a clang triple or an `arch-os` text form.
    ///
    /// The function reads the triple form first.
    /// The function reads the `arch-os` form second.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::from_clang_triple(text).or_else(|| Self::from_arch_os(text))
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.clang_triple())
    }
}

#[cfg(test)]
mod tests {
    use super::{Arch, Os, Target};

    #[test]
    fn clang_triples_match_the_link_matrix() {
        let cases = [
            (Target::new(Arch::X86_64, Os::Linux), "x86_64-linux-gnu"),
            (Target::new(Arch::Aarch64, Os::Linux), "aarch64-linux-gnu"),
            (Target::new(Arch::X86_64, Os::Windows), "x86_64-w64-mingw32"),
            (
                Target::new(Arch::Aarch64, Os::Windows),
                "aarch64-w64-mingw32",
            ),
            (Target::new(Arch::X86_64, Os::Macos), "x86_64-apple-darwin"),
            (Target::new(Arch::Aarch64, Os::Macos), "arm64-apple-darwin"),
        ];
        for (target, triple) in cases {
            assert_eq!(target.clang_triple(), triple, "target {target:?}");
            assert_eq!(Target::from_clang_triple(triple), Some(target));
        }
    }

    #[test]
    fn parse_reads_triples_and_arch_os_forms() {
        assert_eq!(
            Target::parse("aarch64-linux-gnu"),
            Some(Target::new(Arch::Aarch64, Os::Linux))
        );
        assert_eq!(
            Target::parse("x86_64-windows"),
            Some(Target::new(Arch::X86_64, Os::Windows))
        );
        assert_eq!(
            Target::parse("arm64-macos"),
            Some(Target::new(Arch::Aarch64, Os::Macos))
        );
        assert_eq!(Target::parse("riscv64-freebsd"), None);
        assert_eq!(Target::parse(""), None);
    }

    #[test]
    fn host_matches_the_compile_time_host() {
        let expected = match (std::env::consts::ARCH, std::env::consts::OS) {
            ("x86_64", "linux") => Some(Target::new(Arch::X86_64, Os::Linux)),
            ("aarch64", "linux") => Some(Target::new(Arch::Aarch64, Os::Linux)),
            ("x86_64", "windows") => Some(Target::new(Arch::X86_64, Os::Windows)),
            ("aarch64", "windows") => Some(Target::new(Arch::Aarch64, Os::Windows)),
            ("aarch64", "macos") => Some(Target::new(Arch::Aarch64, Os::Macos)),
            _ => None,
        };
        assert_eq!(Target::host(), expected);
    }
}
