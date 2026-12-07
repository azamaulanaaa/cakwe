//! The embedded libkrunfw guest kernel library, when one was built in.
//!
//! libkrun loads its guest kernel from a libkrunfw shared library by
//! soname (`libkrunfw.so.6` on Linux, `libkrunfw.6.dylib` on macOS).
//! When the build sets `CAKWE_LIBKRUNFW_BIN`, that library is embedded
//! in this binary instead of being required on the host:
//! [`ensure_extracted`] writes it to a content-addressed cache
//! directory at VM start, and the parent puts that directory first on
//! the worker child's loader search path (`LD_LIBRARY_PATH` on Linux,
//! `DYLD_LIBRARY_PATH` on macOS), so upstream's by-soname load finds
//! the embedded copy. Without the build-time variable nothing is
//! embedded and the system libkrunfw is used exactly as before.
//!
//! The embedded library must match the pinned libkrun's expectations:
//! libkrunfw ABI 6 (`krunfw_get_version() == 6`). A library built for a
//! different ABI is rejected by libkrun at VM start.

use std::path::PathBuf;

use crate::error::Result;

include!(concat!(env!("OUT_DIR"), "/kernel_data.rs"));

/// The soname libkrun loads on this host.
///
/// These are upstream's names; the extracted file must carry exactly
/// this name for the by-soname search to find it.
#[cfg(target_os = "linux")]
pub(crate) const LIBKRUNFW_SONAME: &str = "libkrunfw.so.6";
#[cfg(target_os = "macos")]
pub(crate) const LIBKRUNFW_SONAME: &str = "libkrunfw.6.dylib";
#[cfg(target_os = "windows")]
pub(crate) const LIBKRUNFW_SONAME: &str = "libkrunfw.dll";

/// Return the embedded libkrunfw bytes, when the build embedded any.
pub(crate) fn embedded() -> Option<&'static [u8]> {
    EMBEDDED_LIBKRUNFW
}

/// Extract `bytes` as `file_name` into the content-addressed cache and
/// return the containing directory.
///
/// The directory is keyed by length and an FNV-1a hash of the bytes, so
/// a rebuilt binary with a newer kernel extracts beside the old one
/// instead of racing it. An existing file of the right length is
/// reused without a rewrite: the name is content-addressed, and VM
/// workers only read it.
pub(crate) fn ensure_extracted(bytes: &[u8], file_name: &str) -> Result<PathBuf> {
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
    fn extraction_writes_the_named_file_once() -> Result<()> {
        let bytes = b"fake libkrunfw payload";
        let dir = ensure_extracted(bytes, LIBKRUNFW_SONAME)?;

        let extracted = std::fs::read(dir.join(LIBKRUNFW_SONAME))?;
        assert_eq!(
            extracted, bytes,
            "extracted file must hold the embedded bytes"
        );

        // A second call reuses the same directory.
        let again = ensure_extracted(bytes, LIBKRUNFW_SONAME)?;
        assert_eq!(again, dir, "unchanged content must reuse its directory");
        Ok(())
    }

    #[test]
    fn extraction_keys_directories_by_content() -> Result<()> {
        let one = ensure_extracted(b"one", LIBKRUNFW_SONAME)?;
        let two = ensure_extracted(b"two", LIBKRUNFW_SONAME)?;
        assert_ne!(
            one, two,
            "different content must extract to different directories"
        );
        Ok(())
    }
}
