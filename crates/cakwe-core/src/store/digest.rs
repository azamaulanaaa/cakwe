//! Content digests.

use std::fmt;
use std::str::FromStr;

use sha2::Digest as _;

/// The buffer size for hash reader operations in bytes.
pub(crate) const BUFFER_SIZE: usize = 1024 * 1024;

/// An error from digest parsing and hashing.
///
/// This is the digest situation only. Store failures use
/// [`crate::store::StoreError`] and wrap this type where sound.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DigestError {
    /// A digest is not valid.
    #[error("`{0}` is not a valid digest: use `sha256:` and 64 hex characters")]
    InvalidDigest(String),

    /// The digest algorithm is not supported.
    #[error("the store does not support the digest algorithm `{0}`: it supports only `sha256`")]
    UnsupportedDigest(String),

    /// The digest reader returned an error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl DigestError {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidDigest(_) => "store.invalid_digest",
            Self::UnsupportedDigest(_) => "store.unsupported_digest",
            Self::Io(_) => "store.io",
        }
    }
}

/// A content digest in the OCI form `algorithm:hex`.
///
/// The module accepts only SHA-256. Registries and image manifests use SHA-256.
/// The module can verify SHA-256.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Digest {
    hex: String,
}

impl Digest {
    /// Read a digest in the form `sha256:<64 hex characters>`.
    ///
    /// The function converts the hex part to lowercase. An uppercase digest and
    /// its lowercase form compare equal.
    /// # Errors
    ///
    /// Returns [`DigestError::InvalidDigest`] when the text has no colon.
    /// Returns [`DigestError::InvalidDigest`] when the hex part is not 64 hex characters.
    /// Returns [`DigestError::UnsupportedDigest`] when the algorithm is not `sha256`.
    pub fn parse(text: &str) -> Result<Self, DigestError> {
        let Some((algorithm, hex)) = text.split_once(':') else {
            return Err(DigestError::InvalidDigest(text.to_owned()));
        };
        if algorithm != "sha256" {
            return Err(DigestError::UnsupportedDigest(algorithm.to_owned()));
        }
        if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(DigestError::InvalidDigest(text.to_owned()));
        }
        Ok(Self {
            hex: hex.to_ascii_lowercase(),
        })
    }

    /// Hash `bytes` and return the digest.
    #[must_use]
    pub fn hash_bytes(bytes: impl AsRef<[u8]>) -> Self {
        Self::from_sha256(&sha2::Sha256::digest(bytes.as_ref()).into())
    }

    /// Hash a reader and return the digest.
    ///
    /// The function reads the reader to the end and does not verify anything.
    /// # Errors
    ///
    /// Returns [`DigestError::Io`] when the reader fails.
    pub fn hash_reader(mut reader: impl std::io::Read) -> Result<Self, DigestError> {
        let mut hasher = sha2::Sha256::new();
        let mut buffer = vec![0_u8; BUFFER_SIZE];

        loop {
            let read = reader.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }

        Ok(Self::from_sha256(&hasher.finalize().into()))
    }

    /// Return the algorithm name.
    ///
    /// The value is always `sha256`.
    #[must_use]
    pub fn algorithm(&self) -> &'static str {
        "sha256"
    }

    /// Return the hex part of the digest.
    ///
    /// The hex part is lowercase.
    #[must_use]
    pub fn hex(&self) -> &str {
        &self.hex
    }

    /// Wrap the 32 bytes of one SHA-256 output.
    pub fn from_sha256(bytes: &[u8; 32]) -> Self {
        Self {
            hex: hex::encode(bytes),
        }
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}:{}", self.algorithm(), self.hex)
    }
}

impl FromStr for Digest {
    type Err = DigestError;

    fn from_str(text: &str) -> Result<Self, DigestError> {
        Self::parse(text)
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static>() {}
    assert_send_sync::<Digest>();
    assert_send_sync::<DigestError>();
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{Digest, DigestError};

    fn all_errors() -> Vec<DigestError> {
        vec![
            DigestError::InvalidDigest("bad".to_owned()),
            DigestError::UnsupportedDigest("md5".to_owned()),
            DigestError::Io(std::io::Error::other("test failure")),
        ]
    }

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<DigestError>();
    }

    #[test]
    fn codes_are_unique() {
        let errors = all_errors();
        let codes: BTreeSet<_> = errors.iter().map(DigestError::code).collect();
        assert_eq!(codes.len(), errors.len());
    }

    #[test]
    fn messages_have_no_semicolon() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
        }
    }

    #[test]
    fn messages_have_no_trailing_period() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.ends_with('.'),
                "the message must contain no trailing period: {message}"
            );
        }
    }

    #[test]
    fn invalid_digest_states_the_form() {
        let error = DigestError::InvalidDigest("bad".to_owned());
        assert_eq!(
            error.to_string(),
            "`bad` is not a valid digest: use `sha256:` and 64 hex characters"
        );
        assert_eq!(error.code(), "store.invalid_digest");
    }

    #[test]
    fn unsupported_digest_states_the_algorithms() {
        let error = DigestError::UnsupportedDigest("md5".to_owned());
        assert_eq!(
            error.to_string(),
            "the store does not support the digest algorithm `md5`: it supports only `sha256`"
        );
        assert_eq!(error.code(), "store.unsupported_digest");
    }

    #[test]
    fn parses_and_normalizes_sha256() -> Result<(), DigestError> {
        let upper = "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let parsed = Digest::parse(upper)?;
        assert_eq!(parsed.hex(), "a".repeat(64));
        assert_eq!(parsed.algorithm(), "sha256");
        Ok(())
    }

    #[test]
    fn rejects_bad_digests() {
        assert!(Digest::parse("sha256:abc").is_err());
        assert!(Digest::parse("sha512:abc").is_err());
        assert!(Digest::parse("no-colon").is_err());
        assert!(
            Digest::parse(
                "sha256:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
            )
            .is_err()
        );
    }

    #[test]
    fn parse_discrimination_between_invalid_and_unsupported() {
        let unsupported = Digest::parse(&format!("sha512:{}", "a".repeat(64))).err();
        assert!(matches!(
            &unsupported,
            Some(DigestError::UnsupportedDigest(algorithm)) if algorithm == "sha512"
        ));
        assert_eq!(
            unsupported.as_ref().map_or("", DigestError::code),
            "store.unsupported_digest"
        );

        for text in [
            format!("sha256:{}", "a".repeat(63)),
            format!("sha256:{}", "g".repeat(64)),
            "a".repeat(64),
        ] {
            let error = Digest::parse(&text).err();
            assert!(
                matches!(&error, Some(DigestError::InvalidDigest(_))),
                "text {text} must be invalid"
            );
            assert_eq!(
                error.as_ref().map_or("", DigestError::code),
                "store.invalid_digest"
            );
        }
    }

    #[test]
    fn hashes_bytes() {
        let digest = Digest::hash_bytes(b"hello");
        assert_eq!(
            digest.hex(),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn hashes_a_reader() -> Result<(), DigestError> {
        let digest = Digest::hash_reader(b"hello".as_slice())?;
        assert_eq!(digest, Digest::hash_bytes(b"hello"));
        Ok(())
    }
}
