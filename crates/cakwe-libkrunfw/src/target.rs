//! Target tags for the libkrunfw driver.
//!
//! One target maps to one config file in the `config` directory.
//! The config values live in the parsed snapshot.
//! The pins live in the root `versions.toml` file.

/// The staging name of the extracted kernel tree under the source dir.
pub const KERNEL_DIR: &str = "linux-kernel";
/// The staging path of the kernel tarball under the source dir.
pub const KERNEL_TARBALL: &str = "tarballs/kernel.tar.xz";
/// The fixed build timestamp that Kbuild embeds in the kernel.
pub const KBUILD_TIMESTAMP: &str = "Wed Nov 25 03:57:23 PM CET 2026";
/// The fixed build user that Kbuild embeds in the kernel.
pub const KBUILD_BUILD_USER: &str = "root";
/// The fixed build host that Kbuild embeds in the kernel.
pub const KBUILD_BUILD_HOST: &str = "libkrunfw";

/// One libkrunfw build target.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "variant names spell the architecture and the operating system"
)]
#[non_exhaustive]
pub enum Target {
    /// The x86_64 Linux target.
    X86_64_Linux,
    /// The arm64 Linux target.
    Aarch64_Linux,
    /// The x86_64 Windows target.
    X86_64_Windows,
    /// The arm64 Windows target.
    Aarch64_Windows,
    /// The arm64 macOS target.
    Aarch64_Macos,
}

impl Target {
    /// Return the stable target tag name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::X86_64_Linux => "linux_amd64",
            Self::Aarch64_Linux => "linux_arm64",
            Self::X86_64_Windows => "windows_amd64",
            Self::Aarch64_Windows => "windows_arm64",
            Self::Aarch64_Macos => "macos_arm64",
        }
    }

    /// Return the config file stem of the target.
    ///
    /// The config file is `config/<stem>.toml` under the driver directory.
    pub fn config_name(self) -> &'static str {
        match self {
            Self::X86_64_Linux => "linux-x86_64",
            Self::Aarch64_Linux => "linux-aarch64",
            Self::X86_64_Windows => "windows-x86_64",
            Self::Aarch64_Windows => "windows-aarch64",
            Self::Aarch64_Macos => "macos-aarch64",
        }
    }

    /// Read one target from a target name or an alias.
    ///
    /// The function returns `None` for a name outside the matrix.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "linux_amd64" => Some(Self::X86_64_Linux),
            "linux_arm64" => Some(Self::Aarch64_Linux),
            "windows_amd64" => Some(Self::X86_64_Windows),
            "windows_arm64" => Some(Self::Aarch64_Windows),
            "macos_arm64" => Some(Self::Aarch64_Macos),
            "linux" | "linux-x86_64" => Some(Self::X86_64_Linux),
            "windows" | "windows-x86_64" => Some(Self::X86_64_Windows),
            "linux-aarch64" => Some(Self::Aarch64_Linux),
            "windows-aarch64" => Some(Self::Aarch64_Windows),
            "macos-aarch64" => Some(Self::Aarch64_Macos),
            _ => None,
        }
    }

    /// Read one target from a Rust target triple.
    ///
    /// The function returns `None` for a triple outside the matrix.
    pub fn from_triple(triple: &str) -> Option<Self> {
        match triple {
            "x86_64-unknown-linux-gnu" | "x86_64-unknown-linux-musl" => Some(Self::X86_64_Linux),
            "aarch64-unknown-linux-gnu" | "aarch64-unknown-linux-musl" => Some(Self::Aarch64_Linux),
            "x86_64-pc-windows-gnu" | "x86_64-pc-windows-msvc" => Some(Self::X86_64_Windows),
            "aarch64-pc-windows-gnu" | "aarch64-pc-windows-msvc" => Some(Self::Aarch64_Windows),
            "aarch64-apple-darwin" => Some(Self::Aarch64_Macos),
            _ => None,
        }
    }

    /// Read one target from a target name, an alias, or a Rust triple.
    ///
    /// The function reads the name first.
    /// The function reads the triple second.
    pub fn from_name_or_triple(text: &str) -> Option<Self> {
        Self::from_name(text).or_else(|| Self::from_triple(text))
    }

    /// Return the target of the build host.
    ///
    /// The function reads the compile time host architecture and operating
    /// system. The function returns `None` for a host outside the matrix.
    pub fn host() -> Option<Self> {
        match (std::env::consts::ARCH, std::env::consts::OS) {
            ("x86_64", "linux") => Some(Self::X86_64_Linux),
            ("aarch64", "linux") => Some(Self::Aarch64_Linux),
            ("x86_64", "windows") => Some(Self::X86_64_Windows),
            ("aarch64", "windows") => Some(Self::Aarch64_Windows),
            ("aarch64", "macos") => Some(Self::Aarch64_Macos),
            _ => None,
        }
    }

    /// Return the equivalent `cakwe-clang` target.
    #[must_use]
    pub fn clang_target(self) -> cakwe_clang::Target {
        match self {
            Self::X86_64_Linux => {
                cakwe_clang::Target::new(cakwe_clang::Arch::X86_64, cakwe_clang::Os::Linux)
            }
            Self::Aarch64_Linux => {
                cakwe_clang::Target::new(cakwe_clang::Arch::Aarch64, cakwe_clang::Os::Linux)
            }
            Self::X86_64_Windows => {
                cakwe_clang::Target::new(cakwe_clang::Arch::X86_64, cakwe_clang::Os::Windows)
            }
            Self::Aarch64_Windows => {
                cakwe_clang::Target::new(cakwe_clang::Arch::Aarch64, cakwe_clang::Os::Windows)
            }
            Self::Aarch64_Macos => {
                cakwe_clang::Target::new(cakwe_clang::Arch::Aarch64, cakwe_clang::Os::Macos)
            }
        }
    }

    /// Return the clang target triple of the target.
    pub fn clang_triple(self) -> &'static str {
        match self {
            Self::X86_64_Linux => "x86_64-linux-gnu",
            Self::Aarch64_Linux => "aarch64-linux-gnu",
            Self::X86_64_Windows => "x86_64-w64-mingw32",
            Self::Aarch64_Windows => "aarch64-w64-mingw32",
            Self::Aarch64_Macos => "arm64-apple-darwin",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Target;

    #[test]
    fn config_names_match_the_config_files() {
        assert_eq!(Target::X86_64_Linux.config_name(), "linux-x86_64");
        assert_eq!(Target::Aarch64_Linux.config_name(), "linux-aarch64");
        assert_eq!(Target::X86_64_Windows.config_name(), "windows-x86_64");
        assert_eq!(Target::Aarch64_Windows.config_name(), "windows-aarch64");
        assert_eq!(Target::Aarch64_Macos.config_name(), "macos-aarch64");
    }

    #[test]
    fn from_name_reads_tags_and_aliases() {
        assert_eq!(Target::from_name("linux_amd64"), Some(Target::X86_64_Linux));
        assert_eq!(
            Target::from_name("linux_arm64"),
            Some(Target::Aarch64_Linux)
        );
        assert_eq!(
            Target::from_name("windows_amd64"),
            Some(Target::X86_64_Windows)
        );
        assert_eq!(
            Target::from_name("windows_arm64"),
            Some(Target::Aarch64_Windows)
        );
        assert_eq!(
            Target::from_name("macos_arm64"),
            Some(Target::Aarch64_Macos)
        );
        assert_eq!(Target::from_name("linux"), Some(Target::X86_64_Linux));
        assert_eq!(
            Target::from_name("linux-x86_64"),
            Some(Target::X86_64_Linux)
        );
        assert_eq!(Target::from_name("windows"), Some(Target::X86_64_Windows));
        assert_eq!(
            Target::from_name("windows-x86_64"),
            Some(Target::X86_64_Windows)
        );
        assert_eq!(
            Target::from_name("linux-aarch64"),
            Some(Target::Aarch64_Linux)
        );
        assert_eq!(
            Target::from_name("windows-aarch64"),
            Some(Target::Aarch64_Windows)
        );
        assert_eq!(
            Target::from_name("macos-aarch64"),
            Some(Target::Aarch64_Macos)
        );
        assert_eq!(Target::from_name("linux-riscv64"), None);
        assert_eq!(Target::from_name(""), None);
    }

    #[test]
    fn from_triple_reads_rust_triples() {
        assert_eq!(
            Target::from_triple("x86_64-unknown-linux-gnu"),
            Some(Target::X86_64_Linux)
        );
        assert_eq!(
            Target::from_triple("x86_64-unknown-linux-musl"),
            Some(Target::X86_64_Linux)
        );
        assert_eq!(
            Target::from_triple("aarch64-unknown-linux-gnu"),
            Some(Target::Aarch64_Linux)
        );
        assert_eq!(
            Target::from_triple("aarch64-unknown-linux-musl"),
            Some(Target::Aarch64_Linux)
        );
        assert_eq!(
            Target::from_triple("x86_64-pc-windows-gnu"),
            Some(Target::X86_64_Windows)
        );
        assert_eq!(
            Target::from_triple("x86_64-pc-windows-msvc"),
            Some(Target::X86_64_Windows)
        );
        assert_eq!(
            Target::from_triple("aarch64-pc-windows-gnu"),
            Some(Target::Aarch64_Windows)
        );
        assert_eq!(
            Target::from_triple("aarch64-pc-windows-msvc"),
            Some(Target::Aarch64_Windows)
        );
        assert_eq!(
            Target::from_triple("aarch64-apple-darwin"),
            Some(Target::Aarch64_Macos)
        );
        assert_eq!(Target::from_triple("riscv64gc-unknown-linux-gnu"), None);
    }

    #[test]
    fn host_matches_the_compile_time_host() {
        let expected = match (std::env::consts::ARCH, std::env::consts::OS) {
            ("x86_64", "linux") => Some(Target::X86_64_Linux),
            ("aarch64", "linux") => Some(Target::Aarch64_Linux),
            ("x86_64", "windows") => Some(Target::X86_64_Windows),
            ("aarch64", "windows") => Some(Target::Aarch64_Windows),
            ("aarch64", "macos") => Some(Target::Aarch64_Macos),
            _ => None,
        };
        assert_eq!(Target::host(), expected);
    }

    #[test]
    fn clang_target_matches_the_toolkit_target() {
        assert_eq!(
            Target::Aarch64_Linux.clang_target(),
            cakwe_clang::Target::new(cakwe_clang::Arch::Aarch64, cakwe_clang::Os::Linux)
        );
        assert_eq!(
            Target::Aarch64_Linux.clang_target().clang_triple(),
            Target::Aarch64_Linux.clang_triple()
        );
        assert_eq!(
            Target::Aarch64_Macos.clang_target().clang_triple(),
            "arm64-apple-darwin"
        );
    }

    #[test]
    fn clang_triples_match_the_link_matrix() {
        assert_eq!(Target::X86_64_Linux.clang_triple(), "x86_64-linux-gnu");
        assert_eq!(Target::Aarch64_Linux.clang_triple(), "aarch64-linux-gnu");
        assert_eq!(Target::X86_64_Windows.clang_triple(), "x86_64-w64-mingw32");
        assert_eq!(
            Target::Aarch64_Windows.clang_triple(),
            "aarch64-w64-mingw32"
        );
        assert_eq!(Target::Aarch64_Macos.clang_triple(), "arm64-apple-darwin");
    }
}
