//! Helpers for the `cakwe-agent` package.
//!
//! The root `cakwe` build script uses [`source_dir`] to find the
//! `cakwe-agent` package source. The build script compiles the static guest
//! agent from that source.

use std::path::PathBuf;

/// Return the directory that holds the `cakwe-agent` package source.
///
/// The directory holds `Cargo.toml` and `src/`. The root `cakwe` build script
/// reads the source from this directory.
#[must_use]
pub fn source_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Return the `cakwe-agent` package version text.
#[must_use]
pub fn package_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Return the `cakwe-agent` package license expression text.
#[must_use]
pub fn package_license() -> &'static str {
    env!("CARGO_PKG_LICENSE")
}

#[cfg(test)]
mod tests {
    use super::{package_license, package_version, source_dir};

    #[test]
    fn source_dir_holds_the_package_manifest() {
        let directory = source_dir();
        assert!(
            directory.join("Cargo.toml").is_file(),
            "the source directory must hold Cargo.toml: {}",
            directory.display()
        );
        assert!(
            directory.join("src/main.rs").is_file(),
            "the source directory must hold src/main.rs: {}",
            directory.display()
        );
    }

    #[test]
    fn package_metadata_is_present() {
        let version = package_version();
        assert!(!version.is_empty(), "the package version must not be empty");
        assert!(
            version
                .chars()
                .next()
                .is_some_and(|character| character.is_ascii_digit()),
            "the package version must start with a digit: {version}"
        );
        assert!(
            version.contains('.'),
            "the package version must hold a dot: {version}"
        );
        let license = package_license();
        assert!(
            !license.trim().is_empty(),
            "the package license must not be empty"
        );
    }

    #[test]
    fn package_metadata_matches_the_manifest() {
        assert_eq!(package_version(), env!("CARGO_PKG_VERSION"));
        assert_eq!(package_license(), env!("CARGO_PKG_LICENSE"));
    }
}
