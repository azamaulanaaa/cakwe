//! Error and result types.

use std::path::PathBuf;

use runner_store::Digest;

/// An error from the disk build.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The object store returned an error.
    #[error("the object store returned an error: {0}")]
    Store(#[from] runner_store::Error),

    /// A file read or write failed.
    #[error("the disk builder could not read or write a file: {0}")]
    Io(#[from] std::io::Error),

    /// The ext4 formatter failed.
    #[error("the ext4 formatter stopped with an error: {0}")]
    Format(#[from] arcbox_ext4::error::FormatError),

    /// A zstd layer is not valid.
    #[error("the zstd decoder stopped with an error: {0}")]
    Zstd(#[from] ruzstd::decoding::errors::FrameDecoderError),

    /// The stored disk is not in the store.
    #[error("the stored disk `{0}` is not in the object store")]
    DiskNotFound(Digest),

    /// The requested size is not a multiple of one block group.
    #[error(
        "the size `{0}` in bytes is not a multiple of 128 MiB, the size of one ext4 block group. Use a multiple of 128 MiB."
    )]
    InvalidSize(u64),

    /// The requested size is smaller than the layers need.
    #[error(
        "the requested size `{requested}` in bytes is smaller than the required size `{planned}` in bytes that the layers need"
    )]
    SizeTooSmall {
        /// The size that the layers need.
        planned: u64,
        /// The size that the caller requested.
        requested: u64,
    },

    /// The named data disk is not in the store.
    #[error("the data disk `{0}` is not in the store")]
    DataDiskNotFound(String),

    /// A path is not valid UTF-8.
    #[error("the path is not valid UTF-8: `{0}`")]
    InvalidPath(PathBuf),

    /// A layer path is not absolute.
    #[error("the layer path must be absolute: `{0}`")]
    InvalidLayerPath(PathBuf),

    /// The layer bytes do not match the layer digest.
    #[error(
        "the layer with digest `{expected}` has different bytes. The actual digest is `{actual}`"
    )]
    LayerDigest {
        /// The digest that the caller supplied.
        expected: Digest,
        /// The digest of the bytes.
        actual: Digest,
    },
}

impl Error {
    /// Return a stable code for this error.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Store(_) => "disk.store",
            Self::Io(_) => "disk.io",
            Self::Format(_) => "disk.format",
            Self::Zstd(_) => "disk.zstd",
            Self::DiskNotFound(_) => "disk.not_found",
            Self::DataDiskNotFound(_) => "disk.data_not_found",
            Self::InvalidSize(_) => "disk.invalid_size",
            Self::SizeTooSmall { .. } => "disk.size_too_small",
            Self::InvalidPath(_) => "disk.invalid_path",
            Self::InvalidLayerPath(_) => "disk.invalid_layer_path",
            Self::LayerDigest { .. } => "disk.layer_digest",
        }
    }
}

/// A result with [`Error`] as the error type.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use runner_store::Digest;

    use super::Error;

    #[test]
    fn codes_are_unique() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let store = Digest::parse("bad")
            .err()
            .ok_or("the digest parse must fail")?;
        let errors = [
            Error::Store(store),
            Error::Io(std::io::Error::other("test failure")),
            Error::Format(arcbox_ext4::error::FormatError::NotFound(
                std::path::PathBuf::from("missing"),
            )),
            Error::Zstd(ruzstd::decoding::errors::FrameDecoderError::NotYetInitialized),
            Error::DiskNotFound(Digest::from_bytes(b"disk")),
            Error::DataDiskNotFound("disk".to_owned()),
            Error::InvalidSize(1),
            Error::SizeTooSmall {
                planned: 2,
                requested: 1,
            },
            Error::InvalidPath(std::path::PathBuf::from("path")),
            Error::InvalidLayerPath(std::path::PathBuf::from("path")),
            Error::LayerDigest {
                expected: Digest::from_bytes(b"expected"),
                actual: Digest::from_bytes(b"actual"),
            },
        ];
        let codes: BTreeSet<_> = errors.iter().map(Error::code).collect();
        assert_eq!(codes.len(), errors.len());
        Ok(())
    }

    #[test]
    fn digest_mismatch_names_the_expected_digest_first() {
        let expected = Digest::from_bytes(b"expected");
        let actual = Digest::from_bytes(b"actual");
        let error = Error::LayerDigest {
            expected: expected.clone(),
            actual: actual.clone(),
        };

        assert_eq!(
            error.to_string(),
            format!(
                "the layer with digest `{expected}` has different bytes. The actual digest is `{actual}`"
            )
        );
        assert_eq!(error.code(), "disk.layer_digest");
    }

    #[test]
    fn invalid_size_states_the_unit_and_the_rule() {
        let error = Error::InvalidSize(1);
        assert_eq!(
            error.to_string(),
            "the size `1` in bytes is not a multiple of 128 MiB, the size of one ext4 block group. Use a multiple of 128 MiB."
        );
    }
}
