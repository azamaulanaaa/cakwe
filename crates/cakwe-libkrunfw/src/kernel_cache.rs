//! Shared kernel image cache for the driver and the build script.
//!
//! One kernel cache directory holds one target kernel image.
//! The directory holds the kernel stamp, the kernel image, and the kernel version.
//! The driver and the build script use the same locked directory layout.
//! The kernel stamp hashes the kernel stage inputs and the explicit kernel parts.
//! A stamp match and an image hash match reuse the cached kernel image.

use crate::config::{ConfigError, KernelConfig, Pins};
use crate::fsutil::{Stage, stage_stamp};
use crate::target::Target;
use cakwe_clang::fsutil::{
    FsError, path_exists, read_file_limited, sha256_file_hex, stamp_first_line_matches,
    stamp_second_line_matches, write_stamp_atomic,
};
use std::path::{Path, PathBuf};

/// The file name of the kernel stamp under the kernel cache directory.
pub(crate) const KERNEL_STAMP_FILE: &str = ".kernel-stamp";
/// The file name of the raw kernel image under the kernel cache directory.
pub(crate) const KERNEL_IMAGE_FILE: &str = "kernel-image";
/// The file name of the kernel version under the kernel cache directory.
pub(crate) const KERNEL_VERSION_FILE: &str = "kernel-version.txt";
/// The directory name under the cache root for kernel caches.
const KERNEL_CACHE_DIR: &str = "kernel";
/// The largest kernel version file, in bytes.
const MAX_KERNEL_VERSION_BYTES: u64 = 4096;

/// Return the kernel cache directory of one target.
///
/// The directory lives under `cache_root` and holds one target image.
#[must_use]
pub(crate) fn dir(cache_root: &Path, target: Target) -> PathBuf {
    cache_root.join(KERNEL_CACHE_DIR).join(target.name())
}

/// Lock the cache root for one kernel build.
///
/// The function creates the cache root when absent.
/// The driver and the build script lock the same file.
/// The returned file holds the lock until it drops.
///
/// # Errors
///
/// The function returns `CreateDir` for a create failure.
/// The function returns `ReadFile` for an open failure.
/// The function returns `LockFailed` for a lock failure.
pub(crate) fn lock_cache(cache_root: &Path) -> Result<std::fs::File, FsError> {
    if !path_exists(cache_root) {
        std::fs::create_dir_all(cache_root).map_err(|source| FsError::CreateDir {
            path: cache_root.to_path_buf(),
            source,
        })?;
    }
    let lock_path = cache_root.join(".lock");
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|source| FsError::ReadFile {
            path: lock_path.clone(),
            source,
        })?;
    lock_file.lock().map_err(|source| FsError::LockFailed {
        path: lock_path,
        source,
    })?;
    Ok(lock_file)
}

/// Return the extra kernel stamp parts, in stamp order.
///
/// The parts hold the seed config hash and the kernel pins.
/// The parts hold the target tag and the canonical kernel section.
/// The parts hold the clang and LLD versions.
/// No part holds the bundle, link, or expected section.
///
/// # Errors
///
/// The function returns the config error of a failed serialization.
pub(crate) fn stamp_parts(
    config_hash: &str,
    pins: &Pins,
    target: Target,
    kernel: &KernelConfig,
    clang_version: &str,
    ld_version: &str,
) -> Result<Vec<String>, ConfigError> {
    Ok(vec![
        config_hash.to_owned(),
        pins.kernel_sha256.clone(),
        pins.kernel_version.clone(),
        target.name().to_owned(),
        String::from_utf8_lossy(&kernel.canonical_bytes()?).into_owned(),
        clang_version.to_owned(),
        ld_version.to_owned(),
    ])
}

/// Return the kernel stamp for one driver directory and one part list.
///
/// # Errors
///
/// The function returns `ReadFile` for a missing or unreadable input.
pub(crate) fn stamp(driver: &Path, parts: &[String]) -> Result<String, FsError> {
    stage_stamp(driver, Stage::Kernel, parts)
}

/// Return the kernel artifact SHA-256 when the cached kernel is reusable.
///
/// The function returns `None` on a stamp mismatch.
/// The function returns `None` on a missing or damaged artifact.
/// The function returns `None` when the artifact hash does not match the stamp.
pub(crate) fn cached_kernel(
    stamp_path: &Path,
    kernel_stamp: &str,
    kernel_artifact: &Path,
) -> Option<String> {
    if !stamp_first_line_matches(stamp_path, kernel_stamp) {
        return None;
    }
    if !path_exists(kernel_artifact) {
        return None;
    }
    let actual = sha256_file_hex(kernel_artifact).ok()?;
    if !stamp_second_line_matches(stamp_path, &actual) {
        return None;
    }
    Some(actual)
}

/// Write the kernel stamp and its image SHA-256.
///
/// # Errors
///
/// The function returns `WriteFile` for a write or rename failure.
pub(crate) fn write_stamp(
    stamp_path: &Path,
    kernel_stamp: &str,
    artifact_sha: &str,
) -> Result<(), FsError> {
    write_stamp_atomic(stamp_path, &format!("{kernel_stamp}\n{artifact_sha}\n"))
}

/// Read the cached kernel version text.
///
/// The function returns `None` when the file is absent, unreadable, or empty.
pub(crate) fn read_version(path: &Path) -> Option<String> {
    let data = read_file_limited(path, MAX_KERNEL_VERSION_BYTES).ok()?;
    let text = String::from_utf8_lossy(&data);
    let version = text.trim_matches([' ', '\t', '\r', '\n']);
    if version.is_empty() {
        None
    } else {
        Some(version.to_owned())
    }
}

/// Write the cached kernel version text with one newline.
///
/// # Errors
///
/// The function returns `WriteFile` for a write or rename failure.
pub(crate) fn write_version(path: &Path, version: &str) -> Result<(), FsError> {
    write_stamp_atomic(path, &format!("{version}\n"))
}

/// Extract the UTS_RELEASE text from one utsrelease.h text.
///
/// The function returns `None` when the marker or the quoted value is absent.
pub(crate) fn parse_kernel_release(text: &str) -> Option<String> {
    let marker_at = text.find("UTS_RELEASE")?;
    let after_marker = &text[marker_at + "UTS_RELEASE".len()..];
    let open_at = after_marker.find('"')?;
    let rest = &after_marker[open_at + 1..];
    let close_at = rest.find('"')?;
    let version = rest[..close_at].trim_matches([' ', '\t', '\r', '\n']);
    if version.is_empty() {
        None
    } else {
        Some(version.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        KERNEL_STAMP_FILE, cached_kernel, dir, parse_kernel_release, read_version, write_stamp,
        write_version,
    };
    use crate::target::Target;
    use cakwe_clang::fsutil::{sha256_file_hex, write_stamp_atomic};
    use std::path::{Path, PathBuf};

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    fn temp_dir(label: &str) -> TestResult<PathBuf> {
        let dir = std::env::temp_dir().join(format!(
            "cakwe-libkrunfw-kernel-cache-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn cache_dir_names_the_target() {
        assert_eq!(
            dir(Path::new("/cache"), Target::X86_64_Linux),
            PathBuf::from("/cache/kernel/linux_amd64")
        );
        assert_eq!(
            dir(Path::new("/cache"), Target::Aarch64_Linux),
            PathBuf::from("/cache/kernel/linux_arm64")
        );
    }

    #[test]
    fn cached_kernel_requires_a_stamp_and_image_hash_match() -> TestResult<()> {
        let cache = temp_dir("cached")?;
        let stamp_path = cache.join(KERNEL_STAMP_FILE);
        let artifact = cache.join("kernel-image");
        std::fs::write(&artifact, b"kernel bytes")?;
        let sha = sha256_file_hex(&artifact)?;
        write_stamp(&stamp_path, "matching-stamp", &sha)?;

        assert_eq!(
            cached_kernel(&stamp_path, "matching-stamp", &artifact).as_deref(),
            Some(sha.as_str()),
            "a matching stamp and image hash reuse the kernel"
        );
        assert_eq!(
            cached_kernel(&stamp_path, "other-stamp", &artifact),
            None,
            "a stamp mismatch rebuilds the kernel"
        );

        std::fs::write(&artifact, b"damaged bytes")?;
        assert_eq!(
            cached_kernel(&stamp_path, "matching-stamp", &artifact),
            None,
            "a damaged image rebuilds the kernel"
        );

        std::fs::remove_file(&artifact)?;
        assert_eq!(
            cached_kernel(&stamp_path, "matching-stamp", &artifact),
            None,
            "a missing image rebuilds the kernel"
        );
        Ok(())
    }

    #[test]
    fn cached_kernel_rejects_a_stamp_without_an_image_hash() -> TestResult<()> {
        let cache = temp_dir("single-line")?;
        let stamp_path = cache.join(KERNEL_STAMP_FILE);
        let artifact = cache.join("kernel-image");
        std::fs::write(&artifact, b"kernel bytes")?;
        write_stamp_atomic(&stamp_path, "matching-stamp")?;
        assert_eq!(
            cached_kernel(&stamp_path, "matching-stamp", &artifact),
            None,
            "a stamp without an image hash rebuilds the kernel"
        );
        Ok(())
    }

    #[test]
    fn cache_version_round_trips() -> TestResult<()> {
        let cache = temp_dir("version")?;
        let path = cache.join("kernel-version.txt");
        assert_eq!(read_version(&path), None);
        write_version(&path, "7.3.8")?;
        assert_eq!(read_version(&path).as_deref(), Some("7.3.8"));
        std::fs::write(&path, "\n")?;
        assert_eq!(read_version(&path), None);
        Ok(())
    }

    #[test]
    fn parse_kernel_release_extracts_the_quoted_value() {
        assert_eq!(
            parse_kernel_release("#define UTS_RELEASE \"7.3.8\"\n").as_deref(),
            Some("7.3.8")
        );
        assert_eq!(parse_kernel_release("#define OTHER 1\n"), None);
        assert_eq!(parse_kernel_release("#define UTS_RELEASE \"\"\n"), None);
    }
}
