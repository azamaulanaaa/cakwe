//! Free space checks for one host filesystem.
//!
//! This module contains the one place in this crate with unsafe code.
//! The crate lint set denies unsafe code. Each platform function that
//! makes a platform call carries an `unsafe_code` expectation.

use std::io;
use std::path::Path;

/// Return the bytes available to the current user on the filesystem at `path`.
///
/// The function calls `statvfs` on Unix and `GetDiskFreeSpaceExW` on
/// Windows. A missing path walks up to the nearest existing ancestor.
/// The function then reads the filesystem that holds that ancestor.
/// Other platforms return an `Unsupported` error.
///
/// # Errors
///
/// Returns the platform error when the path has a NUL byte, when the
/// filesystem call fails, or when the platform is not supported.
pub fn available_space(path: &Path) -> io::Result<u64> {
    let mut candidate = path;
    loop {
        match available_space_exact(candidate) {
            Ok(bytes) => return Ok(bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match parent_candidate(candidate) {
                    Some(parent) => candidate = parent,
                    None => return Err(error),
                }
            }
            Err(error) => return Err(error),
        }
    }
}

/// Return the next path to try after a missing path.
///
/// An absolute path walks up to its parent. A relative path walks up
/// through its parents and then tries the current directory `.`. The
/// current directory has no next candidate.
fn parent_candidate(candidate: &Path) -> Option<&Path> {
    if let Some(parent) = candidate.parent()
        && !parent.as_os_str().is_empty()
        && parent != candidate
    {
        return Some(parent);
    }
    if candidate.is_relative() && candidate != Path::new(".") {
        return Some(Path::new("."));
    }
    None
}

/// Read the bytes available on the filesystem at one existing path.
#[cfg(unix)]
#[expect(unsafe_code, reason = "the function calls the Unix statvfs API")]
fn available_space_exact(path: &Path) -> io::Result<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "the path contains a NUL byte"))?;
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `c_path` is a valid NUL-terminated string and `stats` points
    // to writable memory of the correct type.
    let result = unsafe { libc::statvfs(c_path.as_ptr(), stats.as_mut_ptr()) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `statvfs` succeeded and initialized the structure.
    let stats = unsafe { stats.assume_init() };
    let blocks = u128::from(stats.f_bavail);
    let block_size = u128::from(stats.f_frsize);
    Ok(u64::try_from(blocks.saturating_mul(block_size)).unwrap_or(u64::MAX))
}

/// Read the bytes available on the filesystem at one existing path.
#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "the function calls the Windows GetDiskFreeSpaceExW API"
)]
fn available_space_exact(path: &Path) -> io::Result<u64> {
    use std::os::windows::ffi::OsStrExt as _;

    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let units = path.as_os_str().encode_wide().collect::<Vec<u16>>();
    if units.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path contains a NUL byte",
        ));
    }
    let mut wide = Vec::with_capacity(units.len() + 1);
    wide.extend_from_slice(&units);
    wide.push(0);
    let mut available = 0_u64;
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 string and `available`
    // points to writable memory for one u64 value. The other two pointer
    // arguments are null, which the call accepts for values the caller does
    // not need.
    let result = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &raw mut available,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(available)
}

/// Return an unsupported error on a platform with no free-space call.
#[cfg(not(any(unix, windows)))]
fn available_space_exact(_path: &Path) -> io::Result<u64> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "available disk space is not supported on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{available_space, parent_candidate};

    #[test]
    fn a_temp_directory_reports_positive_free_space() -> std::io::Result<()> {
        let directory = tempfile::tempdir()?;
        let bytes = available_space(directory.path())?;
        assert!(
            bytes > 0,
            "a temp directory must report positive free bytes: {bytes}"
        );
        Ok(())
    }

    #[test]
    fn a_missing_path_uses_the_nearest_existing_ancestor() -> std::io::Result<()> {
        let directory = tempfile::tempdir()?;
        let missing = directory.path().join("missing").join("deeper");
        assert_eq!(
            available_space(&missing)?,
            available_space(directory.path())?,
            "the missing path must use the existing temp directory filesystem"
        );
        Ok(())
    }

    #[test]
    fn a_relative_missing_path_walks_to_the_current_directory() -> std::io::Result<()> {
        assert_eq!(
            parent_candidate(Path::new("missing/deeper")),
            Some(Path::new("missing"))
        );
        assert_eq!(parent_candidate(Path::new("missing")), Some(Path::new(".")));
        assert_eq!(parent_candidate(Path::new(".")), None);
        assert_eq!(
            parent_candidate(Path::new("/missing")),
            Some(Path::new("/"))
        );
        assert_eq!(parent_candidate(Path::new("/")), None);

        let unique = format!(
            "cakwe-missing-relative-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        );
        let relative = Path::new(&unique).join("deeper");
        let bytes = available_space(&relative)?;
        assert!(
            bytes > 0,
            "a relative missing path must report positive free bytes: {bytes}"
        );
        Ok(())
    }

    #[test]
    fn a_nul_byte_in_the_path_reports_an_error() {
        assert!(
            available_space(Path::new("bad\0path")).is_err(),
            "a NUL byte in the path must fail"
        );
    }
}
