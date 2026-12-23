//! Embedded prebuilt payload metadata and verified extraction.
//!
//! The container keeps payload metadata and the payload bytes paired.
//! The container stores plain bytes or zstd-compressed bytes.
//! The `embedded-prebuild-zstd` feature adds zstd-compressed payloads.
//! Extraction verifies the SHA-256 value of the logical bytes before any file write.
//! The logical bytes are the stored bytes for a plain payload.
//! The logical bytes are the decompressed bytes for a zstd payload.
//! Extraction writes a temporary file beside the target and renames it.
//! The rename replaces an existing target file on Unix and Windows.
//! Errors in this module state one problem only.
//! Messages start in lowercase and carry no trailing period.

use std::fmt;
#[cfg(feature = "embedded-prebuild-zstd")]
use std::io::Read as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

use crate::Licenses;

/// The Unix mode for an extracted payload file.
#[cfg(unix)]
const PAYLOAD_FILE_MODE: u32 = 0o644;

/// The buffer size for one zstd decompression read, in bytes.
#[cfg(feature = "embedded-prebuild-zstd")]
const DECOMPRESS_BUFFER_SIZE: usize = 64 * 1024;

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

/// The stored bytes of one embedded payload.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PayloadBytes {
    /// The plain payload bytes.
    Plain(&'static [u8]),
    /// The zstd-compressed payload bytes.
    #[cfg(feature = "embedded-prebuild-zstd")]
    Zstd(&'static [u8]),
}

/// One embedded prebuilt payload with paired metadata and bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmbeddedPayload {
    metadata: PayloadMetadata,
    bytes: PayloadBytes,
}

impl EmbeddedPayload {
    /// Create an embedded payload from its metadata and static bytes.
    #[must_use]
    pub fn new(metadata: PayloadMetadata, bytes: &'static [u8]) -> Self {
        Self {
            metadata,
            bytes: PayloadBytes::Plain(bytes),
        }
    }

    /// Create an embedded payload from its metadata and static zstd bytes.
    ///
    /// The metadata SHA-256 value is the hash of the decompressed bytes.
    #[cfg(feature = "embedded-prebuild-zstd")]
    #[must_use]
    pub fn new_zstd(metadata: PayloadMetadata, compressed: &'static [u8]) -> Self {
        Self {
            metadata,
            bytes: PayloadBytes::Zstd(compressed),
        }
    }

    /// Return the payload metadata.
    #[must_use]
    pub fn metadata(&self) -> &PayloadMetadata {
        &self.metadata
    }

    /// Return the stored embedded payload bytes.
    ///
    /// The bytes are zstd-compressed when the payload uses zstd.
    #[must_use]
    pub fn bytes(&self) -> &'static [u8] {
        match self.bytes {
            PayloadBytes::Plain(bytes) => bytes,
            #[cfg(feature = "embedded-prebuild-zstd")]
            PayloadBytes::Zstd(bytes) => bytes,
        }
    }

    /// Return the payload version text from the metadata.
    #[must_use]
    pub fn version(&self) -> &str {
        self.metadata.version()
    }

    /// Verify the logical payload bytes against the metadata SHA-256 value.
    ///
    /// For a plain payload the logical bytes are the stored bytes.
    /// For a zstd payload the logical bytes are the decompressed bytes.
    ///
    /// # Errors
    ///
    /// The function returns [`EmbeddedPayloadError::EmptyPayload`] when the
    /// stored bytes or the decompressed bytes are empty.
    /// The function returns [`EmbeddedPayloadError::Decompress`] when a zstd
    /// payload cannot be decompressed.
    /// The function returns [`EmbeddedPayloadError::ChecksumMismatch`] when
    /// the logical byte hash differs from the metadata value.
    pub fn verify(&self) -> Result<(), EmbeddedPayloadError> {
        match self.bytes {
            PayloadBytes::Plain(bytes) => verify_plain(bytes, &self.metadata),
            #[cfg(feature = "embedded-prebuild-zstd")]
            PayloadBytes::Zstd(compressed) => verify_zstd(compressed, &self.metadata),
        }
    }

    /// Extract the verified logical payload bytes to `path`.
    ///
    /// The function calls [`EmbeddedPayload::verify`] before any file write.
    /// For a zstd payload the function writes the decompressed bytes.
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
    /// The function returns [`EmbeddedPayloadError::EmptyPayload`],
    /// [`EmbeddedPayloadError::Decompress`], or
    /// [`EmbeddedPayloadError::ChecksumMismatch`] when verification fails.
    /// The function returns [`EmbeddedPayloadError::Decompress`] when a zstd
    /// payload cannot be decompressed during extraction.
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
        let result = match self.bytes {
            PayloadBytes::Plain(bytes) => write_and_publish(file, &temporary, target, bytes),
            #[cfg(feature = "embedded-prebuild-zstd")]
            PayloadBytes::Zstd(compressed) => {
                write_and_publish_zstd(file, &temporary, target, compressed)
            }
        };
        if let Err(error) = result {
            let _ = std::fs::remove_file(&temporary);
            return Err(error);
        }
        Ok(target.to_path_buf())
    }
}

/// Verify the plain payload bytes against the metadata SHA-256 value.
fn verify_plain(bytes: &[u8], metadata: &PayloadMetadata) -> Result<(), EmbeddedPayloadError> {
    if bytes.is_empty() {
        return Err(EmbeddedPayloadError::EmptyPayload);
    }
    compare_sha256(sha256_hex(bytes), metadata)
}

/// Verify the decompressed zstd payload bytes against the metadata SHA-256 value.
#[cfg(feature = "embedded-prebuild-zstd")]
fn verify_zstd(compressed: &[u8], metadata: &PayloadMetadata) -> Result<(), EmbeddedPayloadError> {
    if compressed.is_empty() {
        return Err(EmbeddedPayloadError::EmptyPayload);
    }
    let mut decoder = zstd::stream::read::Decoder::with_buffer(compressed)
        .map_err(|source| EmbeddedPayloadError::Decompress { source })?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; DECOMPRESS_BUFFER_SIZE];
    let mut logical_len = 0_usize;
    loop {
        let count = decoder
            .read(&mut buffer)
            .map_err(|source| EmbeddedPayloadError::Decompress { source })?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
        logical_len = logical_len.saturating_add(count);
    }
    if logical_len == 0 {
        return Err(EmbeddedPayloadError::EmptyPayload);
    }
    let digest = hasher.finalize();
    compare_sha256(hex_text(&digest), metadata)
}

/// Compare one lowercase hex SHA-256 value with the metadata value.
fn compare_sha256(actual: String, metadata: &PayloadMetadata) -> Result<(), EmbeddedPayloadError> {
    let expected = metadata.sha256();
    if actual.as_str() != expected {
        return Err(EmbeddedPayloadError::ChecksumMismatch {
            actual,
            expected: expected.to_owned(),
        });
    }
    Ok(())
}

/// Return the lowercase hex SHA-256 text of `bytes`.
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_text(&digest)
}

/// Return the lowercase hex text of one digest.
fn hex_text(digest: &[u8]) -> String {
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

/// Decompress, sync, set permissions, and rename one temporary payload file.
#[cfg(feature = "embedded-prebuild-zstd")]
fn write_and_publish_zstd(
    mut file: std::fs::File,
    temporary: &Path,
    target: &Path,
    compressed: &[u8],
) -> Result<(), EmbeddedPayloadError> {
    let mut decoder = zstd::stream::read::Decoder::with_buffer(compressed)
        .map_err(|source| EmbeddedPayloadError::Decompress { source })?;
    let mut buffer = [0_u8; DECOMPRESS_BUFFER_SIZE];
    loop {
        let count = decoder
            .read(&mut buffer)
            .map_err(|source| EmbeddedPayloadError::Decompress { source })?;
        if count == 0 {
            break;
        }
        file.write_all(&buffer[..count])
            .map_err(|source| EmbeddedPayloadError::WriteFile {
                path: temporary.to_path_buf(),
                source,
            })?;
    }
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
    /// The embedded payload cannot be decompressed.
    Decompress {
        /// The zstd or read error.
        source: std::io::Error,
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
            Self::Decompress { .. } => "versions.decompress",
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
            Self::Decompress { source } => write!(
                formatter,
                "the embedded payload cannot be decompressed: {source}"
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
            Self::Decompress { source }
            | Self::CreateDirectory { source, .. }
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
            EmbeddedPayloadError::Decompress {
                source: test_io_error(),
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
        assert_eq!(errors.len(), 7);
        let mut codes: Vec<&str> = errors.iter().map(EmbeddedPayloadError::code).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), errors.len());
        for expected in [
            "versions.empty_payload",
            "versions.checksum_mismatch",
            "versions.decompress",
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
        let decompress = EmbeddedPayloadError::Decompress {
            source: test_io_error(),
        };
        assert_eq!(
            decompress.to_string(),
            "the embedded payload cannot be decompressed: test error"
        );
        assert_eq!(decompress.code(), "versions.decompress");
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

    #[cfg(feature = "embedded-prebuild-zstd")]
    fn zstd_compress(bytes: &[u8]) -> TestResult<Vec<u8>> {
        Ok(zstd::bulk::compress(bytes, 3)?)
    }

    #[cfg(feature = "embedded-prebuild-zstd")]
    fn zstd_payload(version: &str, bytes: &[u8]) -> TestResult<EmbeddedPayload> {
        let compressed: &'static [u8] = Box::leak(zstd_compress(bytes)?.into_boxed_slice());
        let licenses: Licenses = "MIT OR Apache-2.0".parse()?;
        let metadata = PayloadMetadata::new(version, sha256_hex(bytes), licenses);
        Ok(EmbeddedPayload::new_zstd(metadata, compressed))
    }

    #[cfg(feature = "embedded-prebuild-zstd")]
    #[test]
    fn zstd_verify_accepts_compressed_bytes_against_logical_sha256() -> TestResult<()> {
        let payload = zstd_payload("1.0.0", b"abc")?;
        assert_eq!(payload.metadata().sha256(), ABC_SHA256);
        assert_ne!(payload.bytes(), b"abc".as_slice());
        payload.verify()?;
        Ok(())
    }

    #[cfg(feature = "embedded-prebuild-zstd")]
    #[test]
    fn zstd_verify_reports_a_logical_checksum_mismatch() -> TestResult<()> {
        let compressed: &'static [u8] = Box::leak(zstd_compress(b"wrong")?.into_boxed_slice());
        let payload = EmbeddedPayload::new_zstd(abc_metadata("1.0.0")?, compressed);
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

    #[cfg(feature = "embedded-prebuild-zstd")]
    #[test]
    fn zstd_extract_writes_uncompressed_bytes_with_mode() -> TestResult<()> {
        let dir = temp_dir("zstd-extract")?;
        let target = dir.join("nested/deeper/payload");
        let bytes: Vec<u8> = (0..200_000).map(|index| (index % 251) as u8).collect();
        let payload = zstd_payload("1.2.3", &bytes)?;
        let written = payload.extract_to(&target)?;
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

    #[cfg(feature = "embedded-prebuild-zstd")]
    #[test]
    fn zstd_extract_replaces_an_existing_target() -> TestResult<()> {
        let dir = temp_dir("zstd-replace")?;
        let target = dir.join("payload");
        std::fs::write(&target, b"old bytes")?;
        let payload = zstd_payload("1.2.3", b"abc")?;
        payload.extract_to(&target)?;
        assert_eq!(std::fs::read(&target)?, b"abc");
        Ok(())
    }

    #[cfg(feature = "embedded-prebuild-zstd")]
    #[test]
    fn zstd_rejects_bad_and_truncated_compressed_bytes() -> TestResult<()> {
        let dir = temp_dir("zstd-invalid")?;
        let target = dir.join("payload");
        let invalid: &'static [u8] = b"not zstd";
        let payload = EmbeddedPayload::new_zstd(abc_metadata("1.2.3")?, invalid);
        let error = payload.verify().err().ok_or("bad bytes must fail")?;
        assert!(
            matches!(error, EmbeddedPayloadError::Decompress { .. }),
            "error: {error}"
        );
        let error = payload
            .extract_to(&target)
            .err()
            .ok_or("bad bytes must fail extraction")?;
        assert!(
            matches!(error, EmbeddedPayloadError::Decompress { .. }),
            "error: {error}"
        );
        assert!(!target.exists());
        assert_eq!(std::fs::read_dir(&dir)?.count(), 0);

        let compressed = zstd_compress(b"abc")?;
        let truncated: &'static [u8] = Box::leak(
            compressed[..compressed.len() / 2]
                .to_vec()
                .into_boxed_slice(),
        );
        let payload = EmbeddedPayload::new_zstd(abc_metadata("1.2.3")?, truncated);
        let error = payload.verify().err().ok_or("truncated bytes must fail")?;
        assert!(
            matches!(error, EmbeddedPayloadError::Decompress { .. }),
            "error: {error}"
        );
        let error = payload
            .extract_to(&target)
            .err()
            .ok_or("truncated bytes must fail extraction")?;
        assert!(
            matches!(error, EmbeddedPayloadError::Decompress { .. }),
            "error: {error}"
        );
        assert!(!target.exists());
        assert_eq!(std::fs::read_dir(&dir)?.count(), 0);
        Ok(())
    }

    #[cfg(feature = "embedded-prebuild-zstd")]
    #[test]
    fn zstd_rejects_empty_compressed_and_empty_logical_bytes() -> TestResult<()> {
        let dir = temp_dir("zstd-empty")?;
        let target = dir.join("payload");
        let empty_stored = EmbeddedPayload::new_zstd(abc_metadata("1.2.3")?, b"");
        let error = empty_stored
            .verify()
            .err()
            .ok_or("empty compressed bytes must fail")?;
        assert!(matches!(error, EmbeddedPayloadError::EmptyPayload));
        let error = empty_stored
            .extract_to(&target)
            .err()
            .ok_or("empty compressed bytes must fail extraction")?;
        assert!(matches!(error, EmbeddedPayloadError::EmptyPayload));
        assert!(!target.exists());
        assert_eq!(std::fs::read_dir(&dir)?.count(), 0);

        let empty_logical: &'static [u8] = Box::leak(zstd_compress(b"")?.into_boxed_slice());
        let payload = EmbeddedPayload::new_zstd(abc_metadata("1.2.3")?, empty_logical);
        let error = payload
            .verify()
            .err()
            .ok_or("empty logical bytes must fail")?;
        assert!(matches!(error, EmbeddedPayloadError::EmptyPayload));
        let error = payload
            .extract_to(&target)
            .err()
            .ok_or("empty logical bytes must fail extraction")?;
        assert!(matches!(error, EmbeddedPayloadError::EmptyPayload));
        assert!(!target.exists());
        assert_eq!(std::fs::read_dir(&dir)?.count(), 0);
        Ok(())
    }

    #[cfg(feature = "embedded-prebuild-zstd")]
    #[test]
    fn zstd_extract_checksum_mismatch_cleans_temp_and_does_not_publish() -> TestResult<()> {
        let dir = temp_dir("zstd-mismatch")?;
        let target = dir.join("payload");
        let compressed: &'static [u8] = Box::leak(zstd_compress(b"wrong")?.into_boxed_slice());
        let payload = EmbeddedPayload::new_zstd(abc_metadata("1.2.3")?, compressed);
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

    #[cfg(feature = "embedded-prebuild-zstd")]
    #[test]
    fn zstd_extract_removes_the_temporary_file_after_a_rename_failure() -> TestResult<()> {
        let dir = temp_dir("zstd-cleanup")?;
        let target = dir.join("payload");
        std::fs::create_dir(&target)?;
        let payload = zstd_payload("1.2.3", b"abc")?;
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

    #[cfg(feature = "embedded-prebuild-zstd")]
    #[test]
    fn zstd_embedded_payload_keeps_metadata_and_version_paired() -> TestResult<()> {
        let compressed = zstd_compress(b"abc")?;
        let licenses: Licenses = "GPL-2.0-only WITH Classpath-exception-2.0".parse()?;
        let metadata = PayloadMetadata::new("6.0.0", ABC_SHA256, licenses.clone());
        let stored: &'static [u8] = Box::leak(compressed.clone().into_boxed_slice());
        let payload = EmbeddedPayload::new_zstd(metadata.clone(), stored);
        assert_eq!(payload.metadata(), &metadata);
        assert_eq!(payload.version(), "6.0.0");
        assert_eq!(payload.version(), payload.metadata().version());
        assert_eq!(payload.metadata().sha256(), ABC_SHA256);
        assert_eq!(payload.metadata().licenses(), &licenses);
        assert_eq!(payload.bytes(), compressed.as_slice());
        Ok(())
    }
}
