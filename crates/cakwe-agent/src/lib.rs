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

#[cfg(test)]
mod tests {
    use super::source_dir;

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
}
