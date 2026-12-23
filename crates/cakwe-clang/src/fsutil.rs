//! File system and cache stamp helpers for the cakwe-clang helper.

use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

/// One file system error of the cakwe-clang helper.
#[derive(Debug, thiserror::Error)]
pub enum FsError {
    /// The build cannot read a file.
    #[error("the build cannot read `{path}`: {source}")]
    ReadFile {
        /// The file that the build cannot read.
        path: PathBuf,
        /// The OS error.
        #[source]
        source: std::io::Error,
    },
    /// The build cannot write a file.
    #[error("the build cannot write `{path}`: {source}")]
    WriteFile {
        /// The file that the build cannot write.
        path: PathBuf,
        /// The OS error.
        #[source]
        source: std::io::Error,
    },
    /// The build cannot create a directory.
    #[error("the build cannot create the directory `{path}`: {source}")]
    CreateDir {
        /// The directory that the build cannot create.
        path: PathBuf,
        /// The OS error.
        #[source]
        source: std::io::Error,
    },
    /// The build cannot lock the cache file.
    #[error("the build cannot lock the cache file `{path}`: {source}")]
    LockFailed {
        /// The cache lock file.
        path: PathBuf,
        /// The OS error.
        #[source]
        source: std::io::Error,
    },
    /// The build cannot read the current directory.
    #[error("the build cannot read the current directory: {source}")]
    WorkingDirectory {
        /// The OS error.
        #[source]
        source: std::io::Error,
    },
}

impl FsError {
    /// Return the stable error name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::ReadFile { .. } => "ReadFile",
            Self::WriteFile { .. } => "WriteFile",
            Self::CreateDir { .. } => "CreateDir",
            Self::LockFailed { .. } => "LockFailed",
            Self::WorkingDirectory { .. } => "WorkingDirectory",
        }
    }
}

const _: () = {
    const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<FsError>();
};

/// The read buffer size for file hashing, in bytes.
const HASH_BUFFER_BYTES: usize = 64 * 1024;
/// The largest stamp file that the driver reads, in bytes.
const MAX_STAMP_BYTES: u64 = 4096;

/// Return true when `path` exists.
///
/// The check follows links.
/// A dangling symlink counts as absent.
pub fn path_exists(path: &Path) -> bool {
    path.metadata().is_ok()
}

/// Read a file up to `limit` bytes.
///
/// The function returns `ReadFile` for a read failure.
/// The function returns `ReadFile` for a file over the limit.
///
/// # Errors
///
/// The function returns `ReadFile` on either failure.
pub fn read_file_limited(path: &Path, limit: u64) -> Result<Vec<u8>, FsError> {
    let file = std::fs::File::open(path).map_err(|source| FsError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    let mut data = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|source| FsError::ReadFile {
            path: path.to_path_buf(),
            source,
        })?;
    if data.len() as u64 > limit {
        return Err(FsError::ReadFile {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the file exceeds the size limit",
            ),
        });
    }
    Ok(data)
}

/// Return the SHA-256 of `bytes` as lowercase hex text.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_encode(&digest)
}

/// Return the SHA-256 of the file at `path` as lowercase hex text.
///
/// The function reads the file in chunks.
///
/// # Errors
///
/// The function returns `ReadFile` for a read failure.
pub fn sha256_file_hex(path: &Path) -> Result<String, FsError> {
    let mut file = std::fs::File::open(path).map_err(|source| FsError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    let mut hasher = Sha256::new();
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
    Ok(hex_encode(&hasher.finalize()))
}

/// Return lowercase hex text for `bytes`.
///
/// The function encodes the bytes as given.
/// The function does not hash the input first.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

/// Read a stamp file with the stamp size limit.
///
/// The function returns `None` for a read failure.
fn read_stamp(path: &Path) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    let mut data = Vec::new();
    file.take(MAX_STAMP_BYTES + 1).read_to_end(&mut data).ok()?;
    if data.len() as u64 > MAX_STAMP_BYTES {
        return None;
    }
    Some(String::from_utf8_lossy(&data).into_owned())
}

/// Return trimmed line `index` of the stamp file.
///
/// The function returns `None` when the stamp holds no such line.
fn stamp_line(path: &Path, index: usize) -> Option<String> {
    let data = read_stamp(path)?;
    let trimmed = data.trim_matches([' ', '\t', '\r', '\n']);
    let line = trimmed.split('\n').nth(index)?;
    Some(line.trim_matches([' ', '\t', '\r']).to_owned())
}

/// Return true when the stamp file holds `expected` as its whole text.
pub fn stamp_matches(path: &Path, expected: &str) -> bool {
    let Some(data) = read_stamp(path) else {
        return false;
    };
    data.trim_matches([' ', '\t', '\r', '\n']) == expected
}

/// Return true when line 1 of the stamp file matches `expected`.
pub fn stamp_first_line_matches(path: &Path, expected: &str) -> bool {
    stamp_line(path, 0).is_some_and(|line| line == expected)
}

/// Return true when line 2 of the stamp file matches `expected`.
pub fn stamp_second_line_matches(path: &Path, expected: &str) -> bool {
    stamp_line(path, 1).is_some_and(|line| line == expected)
}

/// Write `contents` to `path` through a synced temporary file.
///
/// The function writes `path.tmp` first.
/// The function syncs the temporary file.
/// The function renames the temporary file to `path`.
///
/// # Errors
///
/// The function returns `WriteFile` for a write or rename failure.
pub fn write_stamp_atomic(path: &Path, contents: &str) -> Result<(), FsError> {
    write_atomic(path, contents.as_bytes())
}

/// Write `bytes` to `path` through a synced temporary file.
///
/// The function writes `path.tmp` first.
/// The function syncs the temporary file.
/// The function renames the temporary file to `path`.
///
/// # Errors
///
/// The function returns `WriteFile` for a write or rename failure.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), FsError> {
    let mut temp_name = path.as_os_str().to_owned();
    temp_name.push(".tmp");
    let temp = PathBuf::from(temp_name);
    std::fs::write(&temp, bytes).map_err(|source| FsError::WriteFile {
        path: temp.clone(),
        source,
    })?;
    let file = std::fs::File::open(&temp).map_err(|source| FsError::WriteFile {
        path: temp.clone(),
        source,
    })?;
    file.sync_all().map_err(|source| FsError::WriteFile {
        path: temp.clone(),
        source,
    })?;
    drop(file);
    std::fs::rename(&temp, path).map_err(|source| FsError::WriteFile {
        path: path.to_path_buf(),
        source,
    })
}

/// Return the helper crate files that run process execution.
///
/// The paths are relative to this crate root.
/// Consumers hash these files into their own cache stamps.
#[must_use]
pub fn exec_stamp_inputs() -> &'static [&'static str] {
    &["src/exec.rs"]
}

/// Return the helper crate files that fetch downloads.
#[must_use]
pub fn downloader_stamp_inputs() -> &'static [&'static str] {
    &["src/downloader.rs"]
}

/// Return the helper crate files that resolve the clang program.
#[must_use]
pub fn clang_stamp_inputs() -> &'static [&'static str] {
    &["src/clang.rs"]
}

/// Return the helper crate files that define build targets.
#[must_use]
pub fn target_stamp_inputs() -> &'static [&'static str] {
    &["src/target.rs"]
}

/// Return the helper crate files that link outputs.
#[must_use]
pub fn linker_stamp_inputs() -> &'static [&'static str] {
    &["src/linker.rs"]
}

/// Return the helper crate files that perform file system helpers.
#[must_use]
pub fn fsutil_stamp_inputs() -> &'static [&'static str] {
    &["src/fsutil.rs"]
}

/// Return every helper stamp input file.
///
/// The list concatenates each per-concern list in a fixed order.
#[must_use]
pub fn stamp_inputs() -> Vec<&'static str> {
    let mut inputs: Vec<&'static str> = Vec::new();
    inputs.extend(exec_stamp_inputs());
    inputs.extend(downloader_stamp_inputs());
    inputs.extend(clang_stamp_inputs());
    inputs.extend(target_stamp_inputs());
    inputs.extend(linker_stamp_inputs());
    inputs.extend(fsutil_stamp_inputs());
    inputs
}

#[cfg(test)]
mod tests {
    use super::{
        FsError, path_exists, read_file_limited, sha256_file_hex, sha256_hex,
        stamp_first_line_matches, stamp_matches, stamp_second_line_matches, write_atomic,
        write_stamp_atomic,
    };
    use std::path::PathBuf;

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    fn temp_dir(label: &str) -> TestResult<PathBuf> {
        let dir =
            std::env::temp_dir().join(format!("cakwe-clang-fsutil-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn sha256_hex_matches_a_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn sha256_file_hex_hashes_the_file_bytes() -> TestResult<()> {
        let dir = temp_dir("sha")?;
        let path = dir.join("input");
        std::fs::write(&path, b"abc")?;
        assert_eq!(sha256_file_hex(&path)?, sha256_hex(b"abc"));
        Ok(())
    }

    #[test]
    fn stamp_files_round_trip_through_an_atomic_write() -> TestResult<()> {
        let dir = temp_dir("roundtrip")?;
        let path = dir.join(".build-stamp");
        write_stamp_atomic(&path, "first\nsecond\n")?;
        assert!(stamp_first_line_matches(&path, "first"));
        assert!(stamp_second_line_matches(&path, "second"));
        assert!(!stamp_first_line_matches(&path, "second"));
        assert!(!stamp_second_line_matches(&path, "first"));

        let bytes_path = dir.join("bytes.bin");
        write_atomic(&bytes_path, b"\xff\x00raw")?;
        assert_eq!(read_file_limited(&bytes_path, 16)?, b"\xff\x00raw");

        let single = dir.join(".stamp");
        write_stamp_atomic(&single, "onlyline")?;
        assert!(stamp_matches(&single, "onlyline"));
        assert!(!stamp_matches(&single, "other"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn path_exists_follows_links() -> TestResult<()> {
        let dir = temp_dir("exists")?;
        let real = dir.join("real");
        std::fs::write(&real, b"data")?;
        let link = dir.join("link");
        std::os::unix::fs::symlink(&real, &link)?;
        assert!(path_exists(&link));

        let dangling = dir.join("dangling");
        std::os::unix::fs::symlink(dir.join("absent"), &dangling)?;
        assert!(!path_exists(&dangling));
        assert!(!path_exists(&dir.join("absent")));
        Ok(())
    }

    #[test]
    fn read_file_limited_rejects_a_file_over_the_limit() -> TestResult<()> {
        let dir = temp_dir("limited")?;
        let path = dir.join("input");
        std::fs::write(&path, b"12345")?;
        let result = read_file_limited(&path, 4);
        assert!(result.is_err(), "an over-limit file must fail");
        if let Err(error) = result {
            assert!(
                error
                    .to_string()
                    .contains("the file exceeds the size limit"),
                "message: {error}"
            );
        }
        assert_eq!(read_file_limited(&path, 5)?, b"12345");
        Ok(())
    }

    fn test_io_error() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::NotFound, "test error")
    }

    fn all_errors() -> Vec<FsError> {
        vec![
            FsError::ReadFile {
                path: PathBuf::from("/tmp/input"),
                source: test_io_error(),
            },
            FsError::WriteFile {
                path: PathBuf::from("/tmp/output"),
                source: test_io_error(),
            },
            FsError::CreateDir {
                path: PathBuf::from("/tmp/dir"),
                source: test_io_error(),
            },
            FsError::LockFailed {
                path: PathBuf::from("/tmp/.lock"),
                source: test_io_error(),
            },
            FsError::WorkingDirectory {
                source: test_io_error(),
            },
        ]
    }

    #[test]
    fn fs_error_names_are_unique() {
        let errors = all_errors();
        for (index, error) in errors.iter().enumerate() {
            for earlier in &errors[..index] {
                assert_ne!(
                    error.name(),
                    earlier.name(),
                    "duplicate name {} for {} and {}",
                    error.name(),
                    error.name(),
                    earlier.name()
                );
            }
        }
    }

    #[test]
    fn stamp_input_files_exist_under_the_crate_root() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let mut seen: Vec<&str> = Vec::new();
        for relative in super::stamp_inputs() {
            assert!(
                root.join(relative).is_file(),
                "stamp input {relative} must exist"
            );
            assert!(
                !seen.contains(&relative),
                "duplicate stamp input {relative}"
            );
            seen.push(relative);
        }
        assert_eq!(seen.len(), 6);
    }

    #[test]
    fn fs_error_messages_hold_no_semicolon() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message for {} holds a semicolon: {message}",
                error.name()
            );
        }
    }
}
