//! Stage stamp helpers for the libkrunfw driver.
//!
//! This module owns the per-stage stamp inputs and hashing only.
//! Shared file helpers live in the `cakwe-clang` `fsutil` module.
//! Driver code imports those helpers from `cakwe_clang` directly.

use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;

/// The read buffer size for file hashing, in bytes.
const HASH_BUFFER_BYTES: usize = 64 * 1024;

/// Return lowercase hex text for a digest.
fn hex(digest: &[u8]) -> String {
    let mut text = String::with_capacity(digest.len() * 2);
    for byte in digest {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

/// Map helper stamp inputs to driver-relative paths.
///
/// The helper crate lists paths relative to its crate root.
/// The driver directory sits next to the helper crate under `crates/`.
fn toolkit_inputs(list: &[&str]) -> Vec<String> {
    list.iter()
        .map(|relative| format!("../cakwe-clang/{relative}"))
        .collect()
}

/// One build stage with its own stamp.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stage {
    /// The kernel build stage.
    Kernel,
    /// The kernel bundle stage.
    Bundle,
    /// The library link stage.
    Lib,
}

impl Stage {
    /// Return the stable stage name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Kernel => "kernel",
            Self::Bundle => "bundle",
            Self::Lib => "lib",
        }
    }

    /// Return the files that the stage consumes, in hash order.
    ///
    /// The paths are relative to the driver directory.
    /// Helper files come from the helper stamp input lists.
    /// Each crate owns its own list. A rename stays in its own crate.
    fn inputs(self) -> Vec<String> {
        match self {
            // Every file whose change can change the compiled kernel
            // image or its stamp. `builder.rs` owns the stamp parts
            // and the stage orchestration. `config.rs` parses the
            // merged config and the pins hashed into the stamp.
            Self::Kernel => {
                let mut inputs = vec![
                    "src/kernel.rs".to_owned(),
                    "src/kernel_build.rs".to_owned(),
                    "src/kernel_config.rs".to_owned(),
                    "src/config.rs".to_owned(),
                ];
                inputs.extend(toolkit_inputs(cakwe_clang::fsutil::exec_stamp_inputs()));
                inputs.extend(toolkit_inputs(
                    cakwe_clang::fsutil::downloader_stamp_inputs(),
                ));
                inputs.extend(toolkit_inputs(cakwe_clang::fsutil::fsutil_stamp_inputs()));
                inputs.push("src/fsutil.rs".to_owned());
                inputs.push("src/target.rs".to_owned());
                inputs.extend(toolkit_inputs(cakwe_clang::fsutil::clang_stamp_inputs()));
                inputs.push("src/builder.rs".to_owned());
                inputs.push("src/kernel_cache.rs".to_owned());
                inputs.push("build.rs".to_owned());
                inputs
            }
            // The bundler code, the merged config, the stamp
            // helpers, and the orchestration that drives both.
            Self::Bundle => {
                let mut inputs = vec![
                    "src/bundle.rs".to_owned(),
                    "src/bundle_format.rs".to_owned(),
                    "src/config.rs".to_owned(),
                ];
                inputs.extend(toolkit_inputs(cakwe_clang::fsutil::fsutil_stamp_inputs()));
                inputs.push("src/fsutil.rs".to_owned());
                inputs.push("src/builder.rs".to_owned());
                inputs
            }
            // The linked library depends on the ABI wrapper, the
            // link wrapper and the helper linker, the merged
            // config, the process helpers that run clang, the
            // clang resolution, and the stamp helpers.
            Self::Lib => {
                let mut inputs = vec!["abi.c".to_owned(), "src/abi_link.rs".to_owned()];
                inputs.extend(toolkit_inputs(cakwe_clang::fsutil::linker_stamp_inputs()));
                inputs.push("src/config.rs".to_owned());
                inputs.push("src/kernel_build.rs".to_owned());
                inputs.extend(toolkit_inputs(cakwe_clang::fsutil::fsutil_stamp_inputs()));
                inputs.push("src/fsutil.rs".to_owned());
                inputs.extend(toolkit_inputs(cakwe_clang::fsutil::exec_stamp_inputs()));
                inputs.push("src/target.rs".to_owned());
                inputs.extend(toolkit_inputs(cakwe_clang::fsutil::target_stamp_inputs()));
                inputs.extend(toolkit_inputs(cakwe_clang::fsutil::clang_stamp_inputs()));
                inputs.push("src/builder.rs".to_owned());
                inputs
            }
        }
    }
}

/// Hash one stage stamp from driver inputs and extra parts.
///
/// One stamp per build stage keeps a late change from recompiling the
/// kernel.
/// A change in a bundler file rebuilds the bundle and the library only.
/// A change in wrapper code relinks the library only.
/// Callers pass earlier stage stamps as extra parts.
/// A kernel change then cascades into the bundle and library stamps.
///
/// # Errors
///
/// The function returns `ReadFile` for a missing or unreadable input.
pub fn stage_stamp(
    driver: &Path,
    stage: Stage,
    extra_parts: &[String],
) -> Result<String, cakwe_clang::fsutil::FsError> {
    let mut hasher = Sha256::new();
    hasher.update(stage.name().as_bytes());
    hasher.update(b"\x00");
    for relative in stage.inputs() {
        hash_input(&mut hasher, &relative, &driver.join(&relative))?;
    }
    for part in extra_parts {
        hasher.update(part.as_bytes());
        hasher.update(b"\x00");
    }
    Ok(hex(&hasher.finalize()))
}

/// Hash one driver input into `hasher`.
///
/// A broken symlink still contributes its target text.
/// Stage inputs are files.
/// A directory input fails the file read.
fn hash_input(
    hasher: &mut Sha256,
    relative: &str,
    full: &Path,
) -> Result<(), cakwe_clang::fsutil::FsError> {
    use cakwe_clang::fsutil::FsError;

    match std::fs::metadata(full) {
        Ok(_) => {}
        Err(source) => {
            // A broken symlink still has a target worth hashing.
            let target = std::fs::read_link(full).map_err(|_| FsError::ReadFile {
                path: full.to_path_buf(),
                source,
            })?;
            hasher.update(relative.as_bytes());
            hasher.update(b"\x00symlink\x00");
            hasher.update(target.as_os_str().as_encoded_bytes());
            hasher.update(b"\x00");
            return Ok(());
        }
    }
    hasher.update(relative.as_bytes());
    hasher.update(b"\x00");
    hash_file(hasher, full)
}

/// Hash the bytes of one file into `hasher`.
fn hash_file(hasher: &mut Sha256, path: &Path) -> Result<(), cakwe_clang::fsutil::FsError> {
    use cakwe_clang::fsutil::FsError;

    let mut file = std::fs::File::open(path).map_err(|source| FsError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    let mut buffer = vec![0u8; HASH_BUFFER_BYTES];
    loop {
        let read = file.read(&mut buffer).map_err(|source| FsError::ReadFile {
            path: path.to_path_buf(),
            source,
        })?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Stage, stage_stamp};
    use cakwe_clang::fsutil::FsError;
    use std::path::{Path, PathBuf};

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    fn temp_driver(label: &str) -> TestResult<PathBuf> {
        let root = std::env::temp_dir().join(format!(
            "cakwe-libkrunfw-driver-fsutil-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("crates/cakwe-libkrunfw");
        std::fs::create_dir_all(dir.join("src"))?;
        Ok(dir)
    }

    /// Write one stamp input file with `bytes` under `driver`.
    ///
    /// The relative path may cross into the sibling helper crate.
    fn write_input(driver: &Path, relative: &str, bytes: &[u8]) -> TestResult<()> {
        let path = driver.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, bytes)?;
        Ok(())
    }

    /// Write every input file of every stage with distinct bytes.
    fn provision(driver: &Path) -> TestResult<()> {
        for stage in [Stage::Kernel, Stage::Bundle, Stage::Lib] {
            for relative in stage.inputs() {
                write_input(driver, &relative, relative.as_bytes())?;
            }
        }
        Ok(())
    }

    #[test]
    fn stage_stamp_is_stable_and_tracks_inputs_and_parts() -> TestResult<()> {
        let driver = temp_driver("stamp")?;
        provision(&driver)?;

        let parts = vec!["extra".to_owned()];
        let first = stage_stamp(&driver, Stage::Kernel, &parts)?;
        let second = stage_stamp(&driver, Stage::Kernel, &parts)?;
        assert_eq!(first, second);

        let other_parts = vec!["other".to_owned()];
        let changed = stage_stamp(&driver, Stage::Kernel, &other_parts)?;
        assert_ne!(first, changed);

        write_input(&driver, "src/kernel.rs", b"changed")?;
        let rebuilt = stage_stamp(&driver, Stage::Kernel, &parts)?;
        assert_ne!(first, rebuilt);

        // A bundle input change does not move the kernel stamp.
        write_input(&driver, "src/bundle.rs", b"changed")?;
        let after_bundle = stage_stamp(&driver, Stage::Kernel, &parts)?;
        assert_eq!(after_bundle, rebuilt);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn stage_stamp_hashes_a_symlink_target() -> TestResult<()> {
        let driver = temp_driver("symlink")?;
        provision(&driver)?;
        std::fs::write(driver.join("src/real.rs"), b"real")?;
        let link_target = driver.join("src/kernel.rs");
        let _ = std::fs::remove_file(&link_target);
        std::os::unix::fs::symlink(driver.join("src/real.rs"), &link_target)?;
        let stamp = stage_stamp(&driver, Stage::Kernel, &[])?;
        assert_eq!(stamp.len(), 64);
        Ok(())
    }

    #[test]
    fn stage_inputs_cover_the_files_each_stage_runs() {
        let kernel = Stage::Kernel.inputs();
        for expected in [
            "src/kernel.rs",
            "src/kernel_build.rs",
            "src/kernel_config.rs",
            "src/config.rs",
            "../cakwe-clang/src/exec.rs",
            "../cakwe-clang/src/downloader.rs",
            "../cakwe-clang/src/fsutil.rs",
            "src/fsutil.rs",
            "src/target.rs",
            "../cakwe-clang/src/clang.rs",
            "src/builder.rs",
            "src/kernel_cache.rs",
            "build.rs",
        ] {
            assert!(
                kernel.contains(&expected.to_owned()),
                "kernel inputs miss {expected}"
            );
        }
        let bundle = Stage::Bundle.inputs();
        for expected in [
            "src/bundle.rs",
            "src/bundle_format.rs",
            "src/config.rs",
            "../cakwe-clang/src/fsutil.rs",
            "src/fsutil.rs",
            "src/builder.rs",
        ] {
            assert!(
                bundle.contains(&expected.to_owned()),
                "bundle inputs miss {expected}"
            );
        }
        let lib = Stage::Lib.inputs();
        for expected in [
            "abi.c",
            "src/abi_link.rs",
            "../cakwe-clang/src/linker.rs",
            "src/config.rs",
            "src/kernel_build.rs",
            "../cakwe-clang/src/fsutil.rs",
            "src/fsutil.rs",
            "../cakwe-clang/src/exec.rs",
            "src/target.rs",
            "../cakwe-clang/src/target.rs",
            "../cakwe-clang/src/clang.rs",
            "src/builder.rs",
        ] {
            assert!(
                lib.contains(&expected.to_owned()),
                "lib inputs miss {expected}"
            );
        }
    }

    #[test]
    fn stage_stamp_returns_an_error_for_a_missing_input() {
        let dir = std::env::temp_dir().join(format!(
            "cakwe-libkrunfw-driver-fsutil-missing-{}",
            std::process::id()
        ));
        let result = stage_stamp(&dir, Stage::Lib, &[]);
        assert!(result.is_err(), "a missing abi.c must fail");
        if let Err(error) = result {
            assert!(matches!(error, FsError::ReadFile { .. }));
        }
    }
}
