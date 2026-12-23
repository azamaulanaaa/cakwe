//! Embedded Linux kernel payload and extraction.
//!
//! The `embedded-kernel` feature builds the pinned guest kernel and embeds it.
//! The build script writes the payload manifest and bytes under `OUT_DIR`.
//! [`EmbeddedKernel::extract_to`] writes a verified copy atomically.
//! Errors in this module state one problem only.
//! Messages start in lowercase and carry no trailing period.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

mod manifest {
    include!(concat!(env!("OUT_DIR"), "/kernel_payload.rs"));
}

/// The embedded kernel image bytes.
const PAYLOAD: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/kernel-payload.bin"));

/// The Unix mode for an extracted kernel image file.
#[cfg(unix)]
const PAYLOAD_FILE_MODE: u32 = 0o644;

/// One error of the embedded kernel payload.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EmbeddedKernelError {
    /// The build skipped the embedded kernel payload.
    #[error("the embedded kernel payload is not available in this build")]
    PayloadUnavailable,
    /// The embedded kernel payload holds no bytes.
    #[error("the embedded kernel payload holds no bytes")]
    EmptyPayload,
    /// The embedded kernel payload does not match its manifest hash.
    #[error("the embedded kernel payload sha256 is `{actual}` but the manifest pins `{expected}`")]
    ChecksumMismatch {
        /// The SHA-256 of the embedded bytes.
        actual: String,
        /// The SHA-256 in the embedded manifest.
        expected: String,
    },
    /// The payload cannot create the output parent directory.
    #[error("the embedded kernel payload cannot create the directory `{path}`: {source}")]
    CreateDirectory {
        /// The directory that the payload cannot create.
        path: PathBuf,
        /// The OS error.
        #[source]
        source: std::io::Error,
    },
    /// The payload cannot write the temporary payload file.
    #[error("the embedded kernel payload cannot write `{path}`: {source}")]
    WriteFile {
        /// The file that the payload cannot write.
        path: PathBuf,
        /// The OS error.
        #[source]
        source: std::io::Error,
    },
    /// The payload cannot set the output file permissions.
    #[error("the embedded kernel payload cannot set permissions on `{path}`: {source}")]
    SetPermissions {
        /// The file whose permissions failed.
        path: PathBuf,
        /// The OS error.
        #[source]
        source: std::io::Error,
    },
    /// The payload cannot move the temporary payload file into place.
    #[error("the embedded kernel payload cannot rename `{from}` to `{to}`: {source}")]
    RenameFile {
        /// The temporary file path.
        from: PathBuf,
        /// The final output path.
        to: PathBuf,
        /// The OS error.
        #[source]
        source: std::io::Error,
    },
}

impl EmbeddedKernelError {
    /// Return the stable error code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::PayloadUnavailable => "libkrunfw.payload_unavailable",
            Self::EmptyPayload => "libkrunfw.empty_payload",
            Self::ChecksumMismatch { .. } => "libkrunfw.checksum_mismatch",
            Self::CreateDirectory { .. } => "libkrunfw.create_directory",
            Self::WriteFile { .. } => "libkrunfw.write_file",
            Self::SetPermissions { .. } => "libkrunfw.set_permissions",
            Self::RenameFile { .. } => "libkrunfw.rename_file",
        }
    }
}

const _: () = {
    const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<EmbeddedKernelError>();
};

/// The embedded guest kernel payload.
///
/// The payload exists when the build ran the `embedded-kernel` feature.
/// A `DOCS_RS` build keeps the API and embeds no bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EmbeddedKernel;

impl EmbeddedKernel {
    /// Create the embedded kernel payload handle.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Return true when the build embedded the kernel bytes.
    #[must_use]
    pub fn is_available(&self) -> bool {
        manifest::AVAILABLE
    }

    /// Return the embedded kernel image bytes.
    ///
    /// The slice is empty when the build embedded no payload.
    #[must_use]
    pub fn bytes(&self) -> &'static [u8] {
        PAYLOAD
    }

    /// Return the SHA-256 value from the embedded manifest.
    ///
    /// The text is empty when the build embedded no payload.
    #[must_use]
    pub fn sha256(&self) -> &'static str {
        manifest::SHA256
    }

    /// Extract the verified kernel image to `path`.
    ///
    /// The function writes a temporary file in the target directory.
    /// The function sets the file mode before the rename.
    /// The function returns the final path.
    ///
    /// # Errors
    ///
    /// The function returns `PayloadUnavailable` when the build skipped
    /// the payload.
    /// The function returns `EmptyPayload` for empty embedded bytes.
    /// The function returns `ChecksumMismatch` when the bytes do not match
    /// the embedded manifest.
    /// The function returns the file system error of the first failed step.
    pub fn extract_to(&self, path: impl AsRef<Path>) -> Result<PathBuf, EmbeddedKernelError> {
        extract_payload(
            PAYLOAD,
            manifest::SHA256,
            manifest::AVAILABLE,
            path.as_ref(),
        )
    }
}

/// Extract one payload slice through a verified temporary file.
fn extract_payload(
    bytes: &[u8],
    expected_sha256: &str,
    available: bool,
    target: &Path,
) -> Result<PathBuf, EmbeddedKernelError> {
    if !available {
        return Err(EmbeddedKernelError::PayloadUnavailable);
    }
    if bytes.is_empty() {
        return Err(EmbeddedKernelError::EmptyPayload);
    }
    let actual = cakwe_clang::sha256_hex(bytes);
    if actual != expected_sha256 {
        return Err(EmbeddedKernelError::ChecksumMismatch {
            actual,
            expected: expected_sha256.to_owned(),
        });
    }
    if let Some(parent) = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent).map_err(|source| EmbeddedKernelError::CreateDirectory {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let file_name = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("kernel");
    let (temporary, file) = create_temporary_file(target, file_name)?;
    if let Err(error) = write_and_publish(file, &temporary, target, bytes) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error);
    }
    Ok(target.to_path_buf())
}

/// Create one unique temporary file beside `target`.
fn create_temporary_file(
    target: &Path,
    file_name: &str,
) -> Result<(PathBuf, std::fs::File), EmbeddedKernelError> {
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    let process = std::process::id();
    loop {
        let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
        let temporary = target.with_file_name(format!(".{file_name}.tmp-{process}-{serial}"));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
        {
            Ok(file) => return Ok((temporary, file)),
            Err(source) if source.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(EmbeddedKernelError::WriteFile {
                    path: temporary,
                    source,
                });
            }
        }
    }
}

/// Write, sync, chmod, and rename one temporary payload file.
fn write_and_publish(
    mut file: std::fs::File,
    temporary: &Path,
    target: &Path,
    bytes: &[u8],
) -> Result<(), EmbeddedKernelError> {
    file.write_all(bytes)
        .map_err(|source| EmbeddedKernelError::WriteFile {
            path: temporary.to_path_buf(),
            source,
        })?;
    file.sync_all()
        .map_err(|source| EmbeddedKernelError::WriteFile {
            path: temporary.to_path_buf(),
            source,
        })?;
    drop(file);
    set_payload_permissions(temporary)?;
    std::fs::rename(temporary, target).map_err(|source| EmbeddedKernelError::RenameFile {
        from: temporary.to_path_buf(),
        to: target.to_path_buf(),
        source,
    })
}

/// Set the payload file mode on Unix.
#[cfg(unix)]
fn set_payload_permissions(path: &Path) -> Result<(), EmbeddedKernelError> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(PAYLOAD_FILE_MODE)).map_err(
        |source| EmbeddedKernelError::SetPermissions {
            path: path.to_path_buf(),
            source,
        },
    )
}

/// Keep the default file mode on non-Unix hosts.
#[cfg(not(unix))]
fn set_payload_permissions(_path: &Path) -> Result<(), EmbeddedKernelError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{EmbeddedKernel, EmbeddedKernelError, extract_payload};
    use std::path::PathBuf;

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    fn temp_dir(label: &str) -> TestResult<PathBuf> {
        let dir = std::env::temp_dir().join(format!(
            "cakwe-libkrunfw-embedded-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn test_io_error() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::NotFound, "test error")
    }

    fn all_errors() -> Vec<EmbeddedKernelError> {
        vec![
            EmbeddedKernelError::PayloadUnavailable,
            EmbeddedKernelError::EmptyPayload,
            EmbeddedKernelError::ChecksumMismatch {
                actual: "aaaa".to_owned(),
                expected: "bbbb".to_owned(),
            },
            EmbeddedKernelError::CreateDirectory {
                path: PathBuf::from("/tmp/dir"),
                source: test_io_error(),
            },
            EmbeddedKernelError::WriteFile {
                path: PathBuf::from("/tmp/file"),
                source: test_io_error(),
            },
            EmbeddedKernelError::SetPermissions {
                path: PathBuf::from("/tmp/file"),
                source: test_io_error(),
            },
            EmbeddedKernelError::RenameFile {
                from: PathBuf::from("/tmp/file.tmp"),
                to: PathBuf::from("/tmp/file"),
                source: test_io_error(),
            },
        ]
    }

    #[test]
    fn error_codes_are_unique_and_stable() {
        let errors = all_errors();
        assert_eq!(errors.len(), 7);
        let mut codes: Vec<&str> = errors.iter().map(EmbeddedKernelError::code).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), errors.len());
        assert!(codes.contains(&"libkrunfw.checksum_mismatch"));
    }

    #[test]
    fn error_messages_hold_no_semicolon_or_trailing_period() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message for {} holds a semicolon: {message}",
                error.code()
            );
            assert!(
                !message.ends_with('.'),
                "the message for {} ends with a period: {message}",
                error.code()
            );
        }
    }

    #[test]
    fn checksum_mismatch_message_names_both_hashes() {
        let error = EmbeddedKernelError::ChecksumMismatch {
            actual: "aaaa".to_owned(),
            expected: "bbbb".to_owned(),
        };
        assert_eq!(
            error.to_string(),
            "the embedded kernel payload sha256 is `aaaa` but the manifest pins `bbbb`"
        );
    }

    #[test]
    fn extract_writes_verified_bytes_with_the_payload_mode() -> TestResult<()> {
        let dir = temp_dir("extract")?;
        let target = dir.join("nested/kernel-image");
        let bytes = b"kernel bytes";
        let sha = cakwe_clang::sha256_hex(bytes);
        let written = extract_payload(bytes, &sha, true, &target)?;
        assert_eq!(written, target);
        assert_eq!(std::fs::read(&target)?, bytes);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&target)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o644);
        }
        Ok(())
    }

    #[test]
    fn extract_replaces_an_existing_target() -> TestResult<()> {
        let dir = temp_dir("replace")?;
        let target = dir.join("kernel-image");
        std::fs::write(&target, b"old bytes")?;
        let bytes = b"new bytes";
        let sha = cakwe_clang::sha256_hex(bytes);
        extract_payload(bytes, &sha, true, &target)?;
        assert_eq!(std::fs::read(&target)?, bytes);
        Ok(())
    }

    #[test]
    fn extract_rejects_a_checksum_mismatch_without_writing() -> TestResult<()> {
        let dir = temp_dir("mismatch")?;
        let target = dir.join("kernel-image");
        let error = extract_payload(b"bytes", "wrong", true, &target)
            .err()
            .ok_or("a checksum mismatch must fail")?;
        assert!(matches!(
            error,
            EmbeddedKernelError::ChecksumMismatch { .. }
        ));
        assert!(!target.exists());
        assert_eq!(std::fs::read_dir(&dir)?.count(), 0);
        Ok(())
    }

    #[test]
    fn extract_reports_an_unavailable_payload() -> TestResult<()> {
        let dir = temp_dir("unavailable")?;
        let target = dir.join("kernel-image");
        let error = extract_payload(b"bytes", "sha", false, &target)
            .err()
            .ok_or("an unavailable payload must fail")?;
        assert!(matches!(error, EmbeddedKernelError::PayloadUnavailable));
        assert!(!target.exists());
        Ok(())
    }

    #[test]
    fn payload_new_matches_the_unit_value() {
        assert_eq!(EmbeddedKernel::new(), EmbeddedKernel);
        assert_eq!(
            EmbeddedKernel::new().is_available(),
            !EmbeddedKernel::new().bytes().is_empty()
        );
    }
}
