//! Bundled Linux kernel payload and extraction.
//!
//! The `bundle-kernel` feature builds the pinned guest kernel and bundles it.
//! The feature enables the single `cakwe-versions` `bundle-prebuild` feature.
//! The build script writes the payload manifest and zstd-compressed bytes under
//! `OUT_DIR`.
//! [`BundledKernel`] wraps one `cakwe_versions::BundledPayload` container.
//! The container pairs the zstd-compressed payload bytes with the kernel commit
//! version, the logical image SHA-256 value, and the parsed license expression.
//! The metadata SHA-256 value is the hash of the logical raw kernel image.
//! [`BundledKernel::bytes`] returns the stored zstd-compressed bytes.
//! [`BundledKernel::extract_to`] delegates verification and extraction to the
//! container and writes a verified raw kernel image atomically.
//! A wrapped `cakwe-versions` error keeps its text and code.
//! A wrapped `cakwe-versions` message can end with a period.

use cakwe_versions::{BundledPayload, Licenses, PayloadMetadata};
use std::path::{Path, PathBuf};

mod manifest {
    include!(concat!(env!("OUT_DIR"), "/kernel_payload.rs"));
}

/// The bundled kernel image bytes in zstd-compressed storage.
const PAYLOAD: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/kernel-payload.bin"));

/// One error of the bundled kernel payload.
///
/// A message states one problem only.
/// The `PayloadUnavailable` message starts in lowercase and carries no
/// trailing period.
/// A wrapped `cakwe-versions` error keeps its own text and code.
/// A wrapped `cakwe-versions` message can end with a period.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BundledKernelError {
    /// The build skipped the bundled kernel payload.
    #[error("the bundled kernel payload is not available in this build")]
    PayloadUnavailable,
    /// The bundled kernel license metadata is not valid.
    #[error(transparent)]
    License(#[from] cakwe_versions::LicenseError),
    /// The bundled payload container failed.
    #[error(transparent)]
    Payload(#[from] cakwe_versions::BundledPayloadError),
}

impl BundledKernelError {
    /// Return the stable error code.
    ///
    /// A wrapped `cakwe-versions` error keeps its own code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::PayloadUnavailable => "libkrunfw.payload_unavailable",
            Self::License(error) => error.code(),
            Self::Payload(error) => error.code(),
        }
    }
}

const _: () = {
    const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<BundledKernelError>();
};

/// The bundled guest kernel payload.
///
/// The payload exists when the build ran the `bundle-kernel` feature.
/// A `DOCS_RS` build keeps the API and bundles no bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundledKernel {
    payload: Option<BundledPayload>,
}

impl BundledKernel {
    /// Create the bundled kernel payload handle from the build manifest.
    ///
    /// The function returns a handle with no payload when the build skipped
    /// the bundled kernel payload.
    ///
    /// # Errors
    ///
    /// The function returns `License` when the manifest license text is
    /// empty.
    pub fn try_new() -> Result<Self, BundledKernelError> {
        if !manifest::AVAILABLE {
            return Ok(Self { payload: None });
        }
        let licenses: Licenses = manifest::LICENSE.parse()?;
        let metadata = PayloadMetadata::new(manifest::VERSION, manifest::SHA256, licenses);
        Ok(Self {
            payload: Some(BundledPayload::new(metadata, PAYLOAD)),
        })
    }

    /// Return true when the build bundled the kernel bytes.
    #[must_use]
    pub fn is_available(&self) -> bool {
        self.payload.is_some()
    }

    /// Return the bundled kernel image bytes in zstd-compressed storage.
    ///
    /// The slice holds zstd-compressed bytes.
    /// [`BundledKernel::extract_to`] writes the logical raw kernel image.
    /// The slice is empty when the build bundled no payload.
    #[must_use]
    pub fn bytes(&self) -> &'static [u8] {
        PAYLOAD
    }

    /// Return the payload metadata from the bundled container.
    ///
    /// The function returns `None` when the build bundled no payload.
    #[must_use]
    pub fn metadata(&self) -> Option<&PayloadMetadata> {
        self.payload.as_ref().map(|payload| payload.metadata())
    }

    /// Return the kernel commit version from the bundled container.
    ///
    /// The function returns `None` when the build bundled no payload.
    #[must_use]
    pub fn version(&self) -> Option<&str> {
        self.payload.as_ref().map(|payload| payload.version())
    }

    /// Return the SHA-256 value of the logical raw kernel image from the
    /// bundled manifest.
    ///
    /// The text is empty when the build bundled no payload.
    #[must_use]
    pub fn sha256(&self) -> &'static str {
        manifest::SHA256
    }

    /// Verify the bundled kernel bytes against the manifest SHA-256 value.
    ///
    /// The function decompresses the stored bytes and hashes the logical raw
    /// kernel image.
    ///
    /// # Errors
    ///
    /// The function returns `PayloadUnavailable` when the build skipped the
    /// bundled kernel payload.
    /// The function returns `Payload` when the container rejects empty bytes,
    /// invalid compressed bytes, or a SHA-256 mismatch.
    pub fn verify(&self) -> Result<(), BundledKernelError> {
        let Some(payload) = &self.payload else {
            return Err(BundledKernelError::PayloadUnavailable);
        };
        payload.verify().map_err(BundledKernelError::from)
    }

    /// Extract the verified raw kernel image to `path`.
    ///
    /// The function delegates verification and extraction to
    /// [`BundledPayload::extract_to`].
    /// The container decompresses the stored bytes into a temporary file in
    /// the target directory.
    /// The container sets the file mode before the rename.
    /// The function returns the final path.
    /// The written file holds the logical raw kernel image.
    ///
    /// # Errors
    ///
    /// The function returns `PayloadUnavailable` when the build skipped the
    /// bundled kernel payload.
    /// The function returns `Payload` when the container verification or the
    /// first file system step fails.
    pub fn extract_to(&self, path: impl AsRef<Path>) -> Result<PathBuf, BundledKernelError> {
        let Some(payload) = &self.payload else {
            return Err(BundledKernelError::PayloadUnavailable);
        };
        payload.extract_to(path).map_err(BundledKernelError::from)
    }
}

#[cfg(test)]
mod tests {
    use super::{BundledKernel, BundledKernelError, PAYLOAD, manifest};
    use cakwe_versions::{
        BundledPayload, BundledPayloadError, LicenseError, Licenses, PayloadMetadata,
    };
    use std::path::PathBuf;

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    const KERNEL_VERSION: &str = "7da3f420c2531f5e6ef2d81e4a9ba65112c2feea";

    /// The zstd compression level for test payloads.
    const TEST_COMPRESSION_LEVEL: i32 = 3;

    fn temp_dir(label: &str) -> TestResult<PathBuf> {
        let dir = std::env::temp_dir().join(format!(
            "cakwe-libkrunfw-bundled-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn abc_metadata() -> TestResult<PayloadMetadata> {
        let licenses: Licenses = "GPL-2.0-only".parse()?;
        Ok(PayloadMetadata::new(
            KERNEL_VERSION,
            cakwe_clang::sha256_hex(b"abc"),
            licenses,
        ))
    }

    fn compress(bytes: &[u8]) -> TestResult<&'static [u8]> {
        let compressed = zstd::bulk::compress(bytes, TEST_COMPRESSION_LEVEL)?;
        Ok(Box::leak(compressed.into_boxed_slice()))
    }

    fn all_errors() -> Vec<BundledKernelError> {
        vec![
            BundledKernelError::PayloadUnavailable,
            BundledKernelError::License(LicenseError::EmptyLicense),
            BundledKernelError::Payload(BundledPayloadError::EmptyPayload),
        ]
    }

    #[test]
    fn error_codes_are_unique_and_stable() {
        let errors = all_errors();
        assert_eq!(errors.len(), 3);
        let mut codes: Vec<&str> = errors.iter().map(BundledKernelError::code).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), errors.len());
        for expected in [
            "libkrunfw.payload_unavailable",
            "versions.empty_license",
            "versions.empty_payload",
        ] {
            assert!(codes.contains(&expected), "missing code {expected}");
        }
    }

    #[test]
    fn error_messages_hold_no_semicolon() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message for {} holds a semicolon: {message}",
                error.code()
            );
        }
    }

    #[test]
    fn unavailable_message_is_exact() {
        let error = BundledKernelError::PayloadUnavailable;
        assert_eq!(error.code(), "libkrunfw.payload_unavailable");
        assert_eq!(
            error.to_string(),
            "the bundled kernel payload is not available in this build"
        );
    }

    #[test]
    fn wrapped_errors_keep_their_text_and_code() {
        let license = BundledKernelError::License(LicenseError::EmptyLicense);
        assert_eq!(license.code(), "versions.empty_license");
        assert_eq!(
            license.to_string(),
            "the license expression is empty. Write at least one license identifier."
        );

        let payload = BundledKernelError::Payload(BundledPayloadError::EmptyPayload);
        assert_eq!(payload.code(), "versions.empty_payload");
        assert_eq!(payload.to_string(), "the bundled payload holds no bytes");
    }

    #[test]
    fn wrapped_errors_delegate_their_source() {
        use std::error::Error;

        let license = BundledKernelError::License(LicenseError::EmptyLicense);
        assert!(LicenseError::EmptyLicense.source().is_none());
        assert!(license.source().is_none());

        let make_error = || std::io::Error::new(std::io::ErrorKind::NotFound, "test error");
        let inner = BundledPayloadError::WriteFile {
            path: PathBuf::from("/tmp/payload"),
            source: make_error(),
        };
        let wrapped = BundledKernelError::Payload(BundledPayloadError::WriteFile {
            path: PathBuf::from("/tmp/payload"),
            source: make_error(),
        });
        assert!(
            inner.source().is_some(),
            "the inner payload error must expose its source"
        );
        assert_eq!(
            wrapped.source().map(ToString::to_string),
            inner.source().map(ToString::to_string)
        );
        assert_eq!(wrapped.to_string(), inner.to_string());
    }

    #[test]
    fn try_new_matches_the_build_manifest() -> TestResult<()> {
        let kernel = BundledKernel::try_new()?;
        assert_eq!(kernel.is_available(), manifest::AVAILABLE);
        if manifest::AVAILABLE {
            let metadata = kernel
                .metadata()
                .ok_or("an available payload must hold metadata")?;
            assert_eq!(metadata.version(), manifest::VERSION);
            assert_eq!(metadata.sha256(), manifest::SHA256);
            assert_eq!(metadata.licenses().raw(), manifest::LICENSE);
            assert_eq!(kernel.version(), Some(manifest::VERSION));
            assert_eq!(kernel.sha256(), manifest::SHA256);
            assert_eq!(kernel.bytes(), PAYLOAD);
            kernel.verify()?;
        } else {
            assert!(kernel.metadata().is_none());
            assert_eq!(kernel.version(), None);
            assert_eq!(kernel.sha256(), manifest::SHA256);
            assert_eq!(kernel.sha256(), "");
            let dir = temp_dir("manifest-unavailable")?;
            let target = dir.join("kernel-image");
            let verify = kernel
                .verify()
                .err()
                .ok_or("an unavailable payload must fail verification")?;
            assert!(matches!(verify, BundledKernelError::PayloadUnavailable));
            let extract = kernel
                .extract_to(&target)
                .err()
                .ok_or("an unavailable payload must fail extraction")?;
            assert!(matches!(extract, BundledKernelError::PayloadUnavailable));
            assert!(!target.exists());
        }
        Ok(())
    }

    #[test]
    fn unavailable_kernel_reports_payload_unavailable() -> TestResult<()> {
        let kernel = BundledKernel { payload: None };
        assert!(!kernel.is_available());
        assert!(kernel.metadata().is_none());
        assert_eq!(kernel.version(), None);
        let dir = temp_dir("unavailable")?;
        let target = dir.join("nested/kernel-image");
        let error = kernel
            .verify()
            .err()
            .ok_or("an unavailable payload must fail verification")?;
        assert!(matches!(error, BundledKernelError::PayloadUnavailable));
        let error = kernel
            .extract_to(&target)
            .err()
            .ok_or("an unavailable payload must fail extraction")?;
        assert!(matches!(error, BundledKernelError::PayloadUnavailable));
        assert!(!target.exists());
        Ok(())
    }

    #[test]
    fn direct_payload_exposes_metadata_version_and_compressed_bytes() -> TestResult<()> {
        let metadata = abc_metadata()?;
        let stored = compress(b"abc")?;
        assert_ne!(stored, b"abc".as_slice());
        let container = BundledPayload::new(metadata.clone(), stored);
        assert_eq!(container.bytes(), stored);
        let kernel = BundledKernel {
            payload: Some(container),
        };
        assert!(kernel.is_available());
        let exposed = kernel
            .metadata()
            .ok_or("a direct payload must expose metadata")?;
        assert_eq!(exposed, &metadata);
        assert_eq!(exposed.version(), KERNEL_VERSION);
        assert_eq!(exposed.sha256(), cakwe_clang::sha256_hex(b"abc"));
        assert_eq!(exposed.licenses().raw(), "GPL-2.0-only");
        assert_eq!(kernel.version(), Some(KERNEL_VERSION));
        assert_eq!(kernel.bytes(), PAYLOAD);
        Ok(())
    }

    #[test]
    fn direct_payload_verify_delegates_to_the_container() -> TestResult<()> {
        let valid = BundledKernel {
            payload: Some(BundledPayload::new(abc_metadata()?, compress(b"abc")?)),
        };
        valid.verify()?;

        let wrong = BundledKernel {
            payload: Some(BundledPayload::new(abc_metadata()?, compress(b"wrong")?)),
        };
        let error = wrong
            .verify()
            .err()
            .ok_or("a checksum mismatch must fail")?;
        assert!(matches!(
            error,
            BundledKernelError::Payload(BundledPayloadError::ChecksumMismatch { .. })
        ));
        assert_eq!(error.code(), "versions.checksum_mismatch");
        Ok(())
    }

    #[test]
    fn direct_payload_rejects_invalid_compressed_bytes() -> TestResult<()> {
        let kernel = BundledKernel {
            payload: Some(BundledPayload::new(abc_metadata()?, b"not zstd")),
        };
        let error = kernel
            .verify()
            .err()
            .ok_or("invalid compressed bytes must fail")?;
        assert!(matches!(
            error,
            BundledKernelError::Payload(BundledPayloadError::Decompress { .. })
        ));
        assert_eq!(error.code(), "versions.decompress");
        Ok(())
    }

    #[test]
    fn extract_to_delegates_to_the_payload_container() -> TestResult<()> {
        let dir = temp_dir("extract")?;
        let target = dir.join("nested/kernel-image");
        let stored = compress(b"abc")?;
        assert_ne!(stored, b"abc".as_slice());
        let kernel = BundledKernel {
            payload: Some(BundledPayload::new(abc_metadata()?, stored)),
        };
        let written = kernel.extract_to(&target)?;
        assert_eq!(written, target);
        assert_eq!(std::fs::read(&target)?, b"abc");
        Ok(())
    }

    #[test]
    fn extract_to_rejects_a_checksum_mismatch_without_writing() -> TestResult<()> {
        let dir = temp_dir("mismatch")?;
        let target = dir.join("kernel-image");
        let kernel = BundledKernel {
            payload: Some(BundledPayload::new(abc_metadata()?, compress(b"wrong")?)),
        };
        let error = kernel
            .extract_to(&target)
            .err()
            .ok_or("a checksum mismatch must fail")?;
        assert!(matches!(
            error,
            BundledKernelError::Payload(BundledPayloadError::ChecksumMismatch { .. })
        ));
        assert!(!target.exists());
        assert_eq!(std::fs::read_dir(&dir)?.count(), 0);
        Ok(())
    }
}
