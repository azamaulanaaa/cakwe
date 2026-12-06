//! Error and result types.

/// An error from the object store.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The object store request failed.
    #[error("the object store request failed: {0}")]
    ObjectStore(#[from] object_store::Error),

    /// The blob stream failed.
    #[error("the blob stream failed: {0}")]
    Stream(#[source] std::io::Error),

    /// The bytes do not match the digest.
    #[error("the digest `{actual}` does not match the expected digest `{expected}`")]
    DigestMismatch {
        /// The expected digest.
        expected: String,
        /// The digest of the received bytes.
        actual: String,
    },

    /// A digest is not valid.
    #[error("the digest `{0}` is not valid: expected `sha256:` and 64 hex characters")]
    InvalidDigest(String),

    /// The digest algorithm is not supported.
    #[error("the digest algorithm `{0}` is not supported: only sha256 is supported")]
    UnsupportedDigest(String),

    /// The object is not in the store.
    #[error("the object `{key}` is not in the object store")]
    NotFound {
        /// The object key.
        key: String,
    },

    /// A named object name is not valid.
    #[error(
        "the object name `{0}` is not valid: use letters, digits, `-`, `_`, `.`, or `:`"
    )]
    InvalidName(String),
}

/// A result with [`Error`] as the error type.
pub type Result<T> = std::result::Result<T, Error>;
