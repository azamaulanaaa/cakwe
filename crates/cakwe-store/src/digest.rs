//! Content digests.

use std::fmt;
use std::str::FromStr;

use sha2::Digest as _;

use crate::error::{Error, Result};

/// A content digest in the OCI form `algorithm:hex`.
///
/// The crate accepts only SHA-256. Registries and image manifests use SHA-256.
/// The crate can verify SHA-256.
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
    /// Returns [`crate::Error::InvalidDigest`] when the text has no colon.
    /// Returns [`crate::Error::InvalidDigest`] when the hex part is not 64 hex characters.
    /// Returns [`crate::Error::UnsupportedDigest`] when the algorithm is not `sha256`.
    pub fn parse(text: &str) -> Result<Self> {
        let Some((algorithm, hex)) = text.split_once(':') else {
            return Err(Error::InvalidDigest(text.to_owned()));
        };
        if algorithm != "sha256" {
            return Err(Error::UnsupportedDigest(algorithm.to_owned()));
        }
        if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(Error::InvalidDigest(text.to_owned()));
        }
        Ok(Self {
            hex: hex.to_ascii_lowercase(),
        })
    }

    /// Hash `bytes` and return the digest.
    pub fn from_bytes(bytes: impl AsRef<[u8]>) -> Self {
        Self::from_sha256(&sha2::Sha256::digest(bytes.as_ref()))
    }

    /// Hash a reader and return the digest.
    ///
    /// The function reads the reader to the end and does not verify anything.
    /// # Errors
    ///
    /// Returns [`std::io::Error`] when the reader fails.
    pub fn from_reader(mut reader: impl std::io::Read) -> std::io::Result<Self> {
        let mut hasher = sha2::Sha256::new();
        let mut buffer = vec![0_u8; 1024 * 1024];

        loop {
            let read = reader.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }

        Ok(Self::from_sha256(&hasher.finalize()))
    }

    /// Return the algorithm name.
    ///
    /// The value is always `sha256`.
    pub fn algorithm(&self) -> &'static str {
        "sha256"
    }

    /// Return the hex part of the digest.
    ///
    /// The hex part is lowercase.
    pub fn hex(&self) -> &str {
        &self.hex
    }

    /// Wrap a SHA-256 output.
    pub(crate) fn from_sha256(bytes: &[u8]) -> Self {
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
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        Self::parse(text)
    }
}

#[cfg(test)]
mod tests {
    use super::Digest;

    #[test]
    fn parses_and_normalizes_sha256() -> Result<(), super::Error> {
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
    fn hashes_bytes() {
        let digest = Digest::from_bytes(b"hello");
        assert_eq!(
            digest.hex(),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn hashes_a_reader() -> Result<(), std::io::Error> {
        let digest = Digest::from_reader(b"hello".as_slice())?;
        assert_eq!(digest, Digest::from_bytes(b"hello"));
        Ok(())
    }
}
