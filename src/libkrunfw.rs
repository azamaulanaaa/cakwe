//! The libkrunfw copy that the CLI embeds.
//!
//! The library crates do not build or embed libkrunfw. This module writes the
//! embedded bytes to a content-addressed cache and points the VM worker at the
//! directory. An SDK user who does not want the third-party payload can use
//! `cakwe-core` or `cakwe-vm` without this module.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

include!(concat!(env!("OUT_DIR"), "/kernel_data.rs"));

/// The extracted directory for this CLI process.
static DIRECTORY: OnceLock<PathBuf> = OnceLock::new();

/// The soname libkrun loads on this host.
#[cfg(target_os = "linux")]
const LIBKRUNFW_SONAME: &str = "libkrunfw.so.6";
#[cfg(target_os = "macos")]
const LIBKRUNFW_SONAME: &str = "libkrunfw.6.dylib";
#[cfg(target_os = "windows")]
const LIBKRUNFW_SONAME: &str = "libkrunfw.dll";

/// An error from preparing the embedded libkrunfw copy.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    /// The cache directory cannot be created or written.
    #[error("the cakwe libkrunfw cache could not be used: {0}")]
    Io(#[from] std::io::Error),
}

/// Extract the embedded libkrunfw and keep its directory for the manager.
///
/// The function does nothing when the build embedded no library. The manager
/// then uses a system libkrunfw.
pub(crate) fn prepare() -> Result<(), Error> {
    let Some(bytes) = EMBEDDED_LIBKRUNFW else {
        return Ok(());
    };
    let directory = ensure_extracted(bytes, LIBKRUNFW_SONAME)?;
    let _ = DIRECTORY.set(directory);
    Ok(())
}

/// Return the extracted libkrunfw directory.
pub(crate) fn directory() -> Option<&'static Path> {
    DIRECTORY.get().map(PathBuf::as_path)
}

/// Extract `bytes` as `file_name` into the content-addressed cache and
/// return the containing directory.
///
/// The directory is keyed by length and an FNV-1a hash of the bytes, so a
/// rebuilt binary with a newer kernel extracts beside the old one instead of
/// racing it. An existing file of the right length is reused without a
/// rewrite: the name is content-addressed, and VM workers only read it.
fn ensure_extracted(bytes: &[u8], file_name: &str) -> Result<PathBuf, std::io::Error> {
    let dir = std::env::temp_dir().join("cakwe-libkrunfw").join(format!(
        "{:016x}-{}",
        fnv1a(bytes),
        bytes.len()
    ));
    let target = dir.join(file_name);
    if std::fs::metadata(&target).is_ok_and(|meta| meta.len() == bytes.len() as u64) {
        return Ok(dir);
    }

    std::fs::create_dir_all(&dir)?;
    let tmp = dir.join(format!(".tmp-{}-{file_name}", std::process::id()));
    std::fs::write(&tmp, bytes)?;
    match std::fs::rename(&tmp, &target) {
        Ok(()) => {}
        Err(_) => {
            // Another worker extracted the same content first.
            let _ = std::fs::remove_file(&tmp);
            if !target.is_file() {
                std::fs::write(&target, bytes)?;
            }
        }
    }
    Ok(dir)
}

/// FNV-1a offset basis: the hash state before the first byte.
const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
/// FNV-1a prime: the multiplier applied after each byte.
const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

/// FNV-1a 64-bit hash, enough to key the extraction directory.
fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = FNV1A_OFFSET_BASIS;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a_is_stable() {
        // FNV-1a of "cakwe" under the standard parameters.
        assert_eq!(fnv1a(b"cakwe"), 0xd728_893a_8ee3_0692);
    }

    #[test]
    fn extraction_writes_the_named_file_once() -> Result<(), std::io::Error> {
        let bytes = b"fake libkrunfw payload";
        let dir = ensure_extracted(bytes, LIBKRUNFW_SONAME)?;

        let extracted = std::fs::read(dir.join(LIBKRUNFW_SONAME))?;
        assert_eq!(
            extracted, bytes,
            "extracted file must hold the embedded bytes"
        );
        Ok(())
    }
}
