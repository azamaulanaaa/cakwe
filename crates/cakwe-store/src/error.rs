//! Error and result types.

/// An error from the object store.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The object store returned an error.
    #[error("the object store returned an error: {0}")]
    ObjectStore(#[from] object_store::Error),

    /// The object stream could not complete an operation.
    #[error("the object stream could not complete a {operation}: {source}")]
    Stream {
        /// The operation that failed: `read`, `write`, `flush`, `close`, or `copy`.
        operation: &'static str,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// The bytes do not match the digest.
    #[error("the digest `{expected}` does not match the actual digest `{actual}`")]
    DigestMismatch {
        /// The expected digest.
        expected: String,
        /// The digest of the received bytes.
        actual: String,
    },

    /// A digest is not valid.
    #[error("`{0}` is not a valid digest: use `sha256:` and 64 hex characters")]
    InvalidDigest(String),

    /// The digest algorithm is not supported.
    #[error("the store does not support the digest algorithm `{0}`: it supports only `sha256`")]
    UnsupportedDigest(String),

    /// The object is not in the store.
    #[error("the object `{key}` is not in the object store")]
    NotFound {
        /// The object key.
        key: String,
    },

    /// A named object name is not valid.
    #[error(
        "`{0}` is not a valid object name: use 1 to 200 letters, digits, `-`, `_`, `.`, or `:`"
    )]
    InvalidName(String),

    /// A named object prefix is not valid.
    #[error("`{0}` is not a valid object name prefix: use letters, digits, `-`, `_`, `.`, or `:`")]
    InvalidPrefix(String),
}

impl Error {
    /// Return a stable code for this error.
    pub fn code(&self) -> &'static str {
        match self {
            Self::ObjectStore(_) => "store.object_store",
            Self::Stream { .. } => "store.stream",
            Self::DigestMismatch { .. } => "store.digest_mismatch",
            Self::InvalidDigest(_) => "store.invalid_digest",
            Self::UnsupportedDigest(_) => "store.unsupported_digest",
            Self::NotFound { .. } => "store.not_found",
            Self::InvalidName(_) => "store.invalid_name",
            Self::InvalidPrefix(_) => "store.invalid_prefix",
        }
    }
}

/// A result with [`Error`] as the error type.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::Error;

    #[test]
    fn codes_are_unique() {
        let errors = [
            Error::ObjectStore(object_store::Error::Generic {
                store: "test",
                source: Box::new(std::io::Error::other("test failure")),
            }),
            Error::Stream {
                operation: "read",
                source: std::io::Error::other("test failure"),
            },
            Error::DigestMismatch {
                expected: "expected".to_owned(),
                actual: "actual".to_owned(),
            },
            Error::InvalidDigest("bad".to_owned()),
            Error::UnsupportedDigest("md5".to_owned()),
            Error::NotFound {
                key: "key".to_owned(),
            },
            Error::InvalidName(String::new()),
            Error::InvalidPrefix(String::new()),
        ];
        let codes: BTreeSet<_> = errors.iter().map(Error::code).collect();
        assert_eq!(codes.len(), errors.len());
    }

    #[test]
    fn messages_keep_the_expected_digest_first() {
        let error = Error::DigestMismatch {
            expected: "sha256:expected".to_owned(),
            actual: "sha256:actual".to_owned(),
        };
        assert_eq!(
            error.to_string(),
            "the digest `sha256:expected` does not match the actual digest `sha256:actual`"
        );
        assert_eq!(error.code(), "store.digest_mismatch");
    }

    #[test]
    fn names_show_the_length_limit() {
        let error = Error::InvalidName(String::new());
        assert!(error.to_string().contains("1 to 200"));
    }
}
