//! Embedded prebuilt payload metadata and verified extraction.
//!
//! The container keeps payload metadata and the payload bytes paired.
//! Extraction verifies the SHA-256 value before any file write.
//! Extraction writes a temporary file beside the target and renames it.
//! The rename replaces an existing target file on Unix and Windows.
//! Errors in this module state one problem only.
//! Messages start in lowercase and carry no trailing period.

use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

use crate::Licenses;

/// The Unix mode for an extracted payload file.
#[cfg(unix)]
const PAYLOAD_FILE_MODE: u32 = 0o644;

/// The lowercase hex digits for SHA-256 output.
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// The metadata that describes one embedded prebuilt payload.
///
/// The metadata holds no source URL and no provenance fields.
/// The metadata does not enforce a license policy.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PayloadMetadata {
    version: String,
    sha256: String,
    licenses: Licenses,
}

impl PayloadMetadata {
    /// Create payload metadata with its version, SHA-256 value, and licenses.
    #[must_use]
    pub fn new(version: impl Into<String>, sha256: impl Into<String>, licenses: Licenses) -> Self {
        Self {
            version: version.into(),
            sha256: sha256.into(),
            licenses,
        }
    }

    /// Return the payload version text.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Return the expected payload SHA-256 hex text.
    #[must_use]
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// Return the descriptive payload licenses.
    #[must_use]
    pub fn licenses(&self) -> &Licenses {
        &self.licenses
    }
}

/// One embedded prebuilt payload with paired metadata and bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmbeddedPayload {
    metadata: PayloadMetadata,
    bytes: &'static [u8],
}

impl EmbeddedPayload {
    /// Create an embedded payload from its metadata and static bytes.
    #[must_use]
    pub fn new(metadata: PayloadMetadata, bytes: &'static [u8]) -> Self {
        Self { metadata, bytes }
    }

    /// Return the payload metadata.
    #[must_use]
    pub fn metadata(&self) -> &PayloadMetadata {
        &self.metadata
    }

    /// Return the embedded payload bytes.
    #[must_use]
    pub fn bytes(&self) -> &'static [u8] {
        self.bytes
    }

    /// Return the payload version text from the metadata.
    #[must_use]
    pub fn version(&self) -> &str {
        self.metadata.version()
    }

    /// Verify the payload bytes against the metadata SHA-256 value.
    ///
    /// # Errors
    ///
    /// The function returns [`EmbeddedPayloadError::EmptyPayload`] when the
    /// payload bytes are empty.
    /// The function returns [`EmbeddedPayloadError::ChecksumMismatch`] when
    /// the byte hash differs from the metadata value.
    pub fn verify(&self) -> Result<(), EmbeddedPayloadError> {
        if self.bytes.is_empty() {
            return Err(EmbeddedPayloadError::EmptyPayload);
        }
        let actual = sha256_hex(self.bytes);
        let expected = self.metadata.sha256();
        if actual.as_str() != expected {
            return Err(EmbeddedPayloadError::ChecksumMismatch {
                actual,
                expected: expected.to_owned(),
            });
        }
        Ok(())
    }

    /// Extract the verified payload bytes to `path`.
    ///
    /// The function calls [`EmbeddedPayload::verify`] before any file write.
    /// The function creates the target parent directory when it is absent.
    /// The function writes a unique temporary file beside the target.
    /// The function sets the file mode to `0o644` on Unix.
    /// The function renames the temporary file to the target path.
    /// The function removes the temporary file after a failed write or rename.
    /// The function returns the final path.
    /// The rename replaces an existing file target on Unix and Windows.
    /// The function returns the file system error of the first failed step.
    ///
    /// # Errors
    ///
    /// The function returns [`EmbeddedPayloadError::EmptyPayload`] or
    /// [`EmbeddedPayloadError::ChecksumMismatch`] when verification fails.
    /// The function returns [`EmbeddedPayloadError::CreateDirectory`] when the
    /// parent directory cannot be created.
    /// The function returns [`EmbeddedPayloadError::WriteFile`] when the
    /// temporary file cannot be created, written, or synchronised.
    /// The function returns [`EmbeddedPayloadError::SetPermissions`] when the
    /// Unix file mode cannot be set.
    /// The function returns [`EmbeddedPayloadError::RenameFile`] when the
    /// temporary file cannot replace the target.
    pub fn extract_to(&self, path: impl AsRef<Path>) -> Result<PathBuf, EmbeddedPayloadError> {
        self.verify()?;
        let target = path.as_ref();
        if let Some(parent) = target
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent).map_err(|source| {
                EmbeddedPayloadError::CreateDirectory {
                    path: parent.to_path_buf(),
                    source,
                }
            })?;
        }
        let file_name = target
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("payload");
        let (temporary, file) = create_temporary_file(target, file_name)?;
        if let Err(error) = write_and_publish(file, &temporary, target, self.bytes) {
            let _ = std::fs::remove_file(&temporary);
            return Err(error);
        }
        Ok(target.to_path_buf())
    }
}

/// Return the lowercase hex SHA-256 text of `bytes`.
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        output.push(HEX_DIGITS[(byte >> 4) as usize] as char);
        output.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

/// Create one unique temporary file beside `target`.
fn create_temporary_file(
    target: &Path,
    file_name: &str,
) -> Result<(PathBuf, std::fs::File), EmbeddedPayloadError> {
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
                return Err(EmbeddedPayloadError::WriteFile {
                    path: temporary,
                    source,
                });
            }
        }
    }
}

/// Write, sync, set permissions, and rename one temporary payload file.
fn write_and_publish(
    mut file: std::fs::File,
    temporary: &Path,
    target: &Path,
    bytes: &[u8],
) -> Result<(), EmbeddedPayloadError> {
    file.write_all(bytes)
        .map_err(|source| EmbeddedPayloadError::WriteFile {
            path: temporary.to_path_buf(),
            source,
        })?;
    file.sync_all()
        .map_err(|source| EmbeddedPayloadError::WriteFile {
            path: temporary.to_path_buf(),
            source,
        })?;
    drop(file);
    set_payload_permissions(temporary)?;
    std::fs::rename(temporary, target).map_err(|source| EmbeddedPayloadError::RenameFile {
        from: temporary.to_path_buf(),
        to: target.to_path_buf(),
        source,
    })
}

/// Set the payload file mode on Unix.
#[cfg(unix)]
fn set_payload_permissions(path: &Path) -> Result<(), EmbeddedPayloadError> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(PAYLOAD_FILE_MODE)).map_err(
        |source| EmbeddedPayloadError::SetPermissions {
            path: path.to_path_buf(),
            source,
        },
    )
}

/// Keep the default file mode on non-Unix hosts.
#[cfg(not(unix))]
fn set_payload_permissions(_path: &Path) -> Result<(), EmbeddedPayloadError> {
    Ok(())
}

/// One error of the embedded prebuilt payload container.
///
/// Messages state one problem only.
/// Messages start in lowercase and carry no trailing period.
#[derive(Debug)]
#[non_exhaustive]
pub enum EmbeddedPayloadError {
    /// The embedded payload holds no bytes.
    EmptyPayload,
    /// The embedded payload does not match the metadata SHA-256 value.
    ChecksumMismatch {
        /// The SHA-256 of the embedded bytes.
        actual: String,
        /// The SHA-256 in the payload metadata.
        expected: String,
    },
    /// The payload cannot create the output parent directory.
    CreateDirectory {
        /// The directory that the payload cannot create.
        path: PathBuf,
        /// The OS error.
        source: std::io::Error,
    },
    /// The payload cannot write the temporary file.
    WriteFile {
        /// The file that the payload cannot write.
        path: PathBuf,
        /// The OS error.
        source: std::io::Error,
    },
    /// The payload cannot set the output file permissions.
    SetPermissions {
        /// The file whose permissions failed.
        path: PathBuf,
        /// The OS error.
        source: std::io::Error,
    },
    /// The payload cannot move the temporary file into place.
    RenameFile {
        /// The temporary file path.
        from: PathBuf,
        /// The final output path.
        to: PathBuf,
        /// The OS error.
        source: std::io::Error,
    },
}

impl EmbeddedPayloadError {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::EmptyPayload => "versions.empty_payload",
            Self::ChecksumMismatch { .. } => "versions.checksum_mismatch",
            Self::CreateDirectory { .. } => "versions.create_directory",
            Self::WriteFile { .. } => "versions.write_file",
            Self::SetPermissions { .. } => "versions.set_permissions",
            Self::RenameFile { .. } => "versions.rename_file",
        }
    }
}

impl fmt::Display for EmbeddedPayloadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPayload => formatter.write_str("the embedded payload holds no bytes"),
            Self::ChecksumMismatch { actual, expected } => write!(
                formatter,
                "the embedded payload sha256 is `{actual}` but the metadata pins `{expected}`"
            ),
            Self::CreateDirectory { path, source } => write!(
                formatter,
                "the embedded payload cannot create the directory `{}`: {source}",
                path.display()
            ),
            Self::WriteFile { path, source } => write!(
                formatter,
                "the embedded payload cannot write `{}`: {source}",
                path.display()
            ),
            Self::SetPermissions { path, source } => write!(
                formatter,
                "the embedded payload cannot set permissions on `{}`: {source}",
                path.display()
            ),
            Self::RenameFile { from, to, source } => write!(
                formatter,
                "the embedded payload cannot rename `{}` to `{}`: {source}",
                from.display(),
                to.display()
            ),
        }
    }
}

impl std::error::Error for EmbeddedPayloadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::EmptyPayload | Self::ChecksumMismatch { .. } => None,
            Self::CreateDirectory { source, .. }
            | Self::WriteFile { source, .. }
            | Self::SetPermissions { source, .. }
            | Self::RenameFile { source, .. } => Some(source),
        }
    }
}

const _: () = {
    const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<EmbeddedPayloadError>();
};

#[cfg(test)]
mod tests {
    use super::{EmbeddedPayload, EmbeddedPayloadError, PayloadMetadata, sha256_hex};
    use crate::Licenses;
    use std::path::PathBuf;

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    fn temp_dir(label: &str) -> TestResult<PathBuf> {
        let dir = std::env::temp_dir().join(format!(
            "cakwe-versions-embedded-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn test_io_error() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::NotFound, "test error")
    }

    /// The known SHA-256 hex text of `b"abc"`.
    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn abc_metadata(version: &str) -> TestResult<PayloadMetadata> {
        let licenses: Licenses = "MIT OR Apache-2.0".parse()?;
        Ok(PayloadMetadata::new(version, ABC_SHA256, licenses))
    }

    fn all_errors() -> Vec<EmbeddedPayloadError> {
        vec![
            EmbeddedPayloadError::EmptyPayload,
            EmbeddedPayloadError::ChecksumMismatch {
                actual: "aaaa".to_owned(),
                expected: "bbbb".to_owned(),
            },
            EmbeddedPayloadError::CreateDirectory {
                path: PathBuf::from("/tmp/dir"),
                source: test_io_error(),
            },
            EmbeddedPayloadError::WriteFile {
                path: PathBuf::from("/tmp/file"),
                source: test_io_error(),
            },
            EmbeddedPayloadError::SetPermissions {
                path: PathBuf::from("/tmp/file"),
                source: test_io_error(),
            },
            EmbeddedPayloadError::RenameFile {
                from: PathBuf::from("/tmp/file.tmp"),
                to: PathBuf::from("/tmp/file"),
                source: test_io_error(),
            },
        ]
    }

    #[test]
    fn error_codes_are_unique() {
        let errors = all_errors();
        assert_eq!(errors.len(), 6);
        let mut codes: Vec<&str> = errors.iter().map(EmbeddedPayloadError::code).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), errors.len());
        for expected in [
            "versions.empty_payload",
            "versions.checksum_mismatch",
            "versions.create_directory",
            "versions.write_file",
            "versions.set_permissions",
            "versions.rename_file",
        ] {
            assert!(codes.contains(&expected), "missing code {expected}");
        }
    }

    #[test]
    fn error_messages_have_no_semicolon_or_trailing_period() {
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
    fn empty_payload_and_checksum_messages_are_exact() {
        assert_eq!(
            EmbeddedPayloadError::EmptyPayload.to_string(),
            "the embedded payload holds no bytes"
        );
        let mismatch = EmbeddedPayloadError::ChecksumMismatch {
            actual: "aaaa".to_owned(),
            expected: "bbbb".to_owned(),
        };
        assert_eq!(
            mismatch.to_string(),
            "the embedded payload sha256 is `aaaa` but the metadata pins `bbbb`"
        );
    }

    #[test]
    fn io_errors_expose_their_source() {
        use std::error::Error;

        assert!(EmbeddedPayloadError::EmptyPayload.source().is_none());
        assert!(
            EmbeddedPayloadError::ChecksumMismatch {
                actual: "aaaa".to_owned(),
                expected: "bbbb".to_owned(),
            }
            .source()
            .is_none()
        );
        for error in all_errors().into_iter().skip(2) {
            assert!(error.source().is_some(), "error: {error}");
        }
    }

    #[test]
    fn verify_accepts_matching_bytes() -> TestResult<()> {
        let payload = EmbeddedPayload::new(abc_metadata("1.0.0")?, b"abc");
        payload.verify()?;
        Ok(())
    }

    #[test]
    fn verify_reports_a_checksum_mismatch() -> TestResult<()> {
        let payload = EmbeddedPayload::new(abc_metadata("1.0.0")?, b"wrong");
        let error = payload
            .verify()
            .err()
            .ok_or("a checksum mismatch must fail")?;
        assert!(matches!(
            error,
            EmbeddedPayloadError::ChecksumMismatch { .. }
        ));
        assert_eq!(
            error.to_string(),
            format!(
                "the embedded payload sha256 is `{}` but the metadata pins `{}`",
                sha256_hex(b"wrong"),
                ABC_SHA256
            )
        );
        Ok(())
    }

    #[test]
    fn verify_rejects_empty_bytes() -> TestResult<()> {
        let payload = EmbeddedPayload::new(abc_metadata("1.0.0")?, b"");
        let error = payload.verify().err().ok_or("empty bytes must fail")?;
        assert!(matches!(error, EmbeddedPayloadError::EmptyPayload));
        assert_eq!(error.to_string(), "the embedded payload holds no bytes");
        Ok(())
    }

    #[test]
    fn extract_writes_verified_bytes_and_creates_parent_directories() -> TestResult<()> {
        let dir = temp_dir("extract")?;
        let target = dir.join("nested/deeper/payload");
        let payload = EmbeddedPayload::new(abc_metadata("1.2.3")?, b"abc");
        let written = payload.extract_to(&target)?;
        assert_eq!(written, target);
        assert_eq!(std::fs::read(&target)?, b"abc");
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
        let target = dir.join("payload");
        std::fs::write(&target, b"old bytes")?;
        let payload = EmbeddedPayload::new(abc_metadata("1.2.3")?, b"abc");
        payload.extract_to(&target)?;
        assert_eq!(std::fs::read(&target)?, b"abc");
        Ok(())
    }

    #[test]
    fn extract_rejects_a_checksum_mismatch_without_writing() -> TestResult<()> {
        let dir = temp_dir("mismatch")?;
        let target = dir.join("payload");
        let payload = EmbeddedPayload::new(abc_metadata("1.2.3")?, b"wrong");
        let error = payload
            .extract_to(&target)
            .err()
            .ok_or("a checksum mismatch must fail")?;
        assert!(matches!(
            error,
            EmbeddedPayloadError::ChecksumMismatch { .. }
        ));
        assert!(!target.exists());
        assert_eq!(std::fs::read_dir(&dir)?.count(), 0);
        Ok(())
    }

    #[test]
    fn extract_rejects_empty_bytes_without_writing() -> TestResult<()> {
        let dir = temp_dir("empty")?;
        let target = dir.join("payload");
        let payload = EmbeddedPayload::new(abc_metadata("1.2.3")?, b"");
        let error = payload
            .extract_to(&target)
            .err()
            .ok_or("empty bytes must fail")?;
        assert!(matches!(error, EmbeddedPayloadError::EmptyPayload));
        assert!(!target.exists());
        assert_eq!(std::fs::read_dir(&dir)?.count(), 0);
        Ok(())
    }

    #[test]
    fn extract_removes_the_temporary_file_after_a_rename_failure() -> TestResult<()> {
        let dir = temp_dir("cleanup")?;
        let target = dir.join("payload");
        std::fs::create_dir(&target)?;
        let payload = EmbeddedPayload::new(abc_metadata("1.2.3")?, b"abc");
        let error = payload
            .extract_to(&target)
            .err()
            .ok_or("a rename over a directory must fail")?;
        assert!(
            matches!(error, EmbeddedPayloadError::RenameFile { .. }),
            "error: {error}"
        );
        let entries: Vec<PathBuf> = std::fs::read_dir(&dir)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<Result<_, _>>()?;
        assert_eq!(entries, vec![target]);
        Ok(())
    }

    #[test]
    fn embedded_payload_keeps_metadata_and_version_paired() -> TestResult<()> {
        let licenses: Licenses = "GPL-2.0-only WITH Classpath-exception-2.0".parse()?;
        let metadata = PayloadMetadata::new("6.0.0", ABC_SHA256, licenses.clone());
        assert_eq!(metadata.version(), "6.0.0");
        assert_eq!(metadata.sha256(), ABC_SHA256);
        assert_eq!(metadata.licenses(), &licenses);
        let payload = EmbeddedPayload::new(metadata.clone(), b"abc");
        assert_eq!(payload.metadata(), &metadata);
        assert_eq!(payload.version(), "6.0.0");
        assert_eq!(payload.version(), payload.metadata().version());
        assert_eq!(payload.bytes(), b"abc".as_slice());
        Ok(())
    }
}
