//! Error and result types.

use runner_store::Digest;

/// An error from the disk build.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The object store request failed.
    #[error(transparent)]
    Store(#[from] runner_store::Error),

    /// A file operation failed.
    #[error("the file operation failed: {0}")]
    Io(#[from] std::io::Error),

    /// The ext4 formatter failed.
    #[error("the ext4 formatter failed: {0}")]
    Format(#[from] arcbox_ext4::error::FormatError),

    /// A zstd layer is not valid.
    #[error("the zstd layer is not valid: {0}")]
    Zstd(#[from] ruzstd::decoding::errors::FrameDecoderError),

    /// The stored disk artifact is not in the store.
    #[error("the disk artifact `{0}` is not in the object store")]
    MissingDisk(Digest),

    /// The requested size is not a multiple of one block group.
    #[error("the size {0} is not a multiple of one ext4 block group (128 MiB)")]
    InvalidSize(u64),

    /// The requested size is smaller than the layers need.
    #[error("the requested size {requested} is smaller than the planned size {planned}")]
    SizeTooSmall {
        /// The size that the layers need.
        planned: u64,
        /// The size that the caller requested.
        requested: u64,
    },

    /// A path has no usable text form.
    #[error("the path `{0}` has no usable text form")]
    InvalidPath(String),

    /// The layer bytes do not match the layer digest.
    #[error("the layer digest `{expected}` does not match the bytes `{actual}`")]
    LayerDigest {
        /// The digest that the caller supplied.
        expected: Digest,
        /// The digest of the bytes.
        actual: Digest,
    },
}

/// A result with [`Error`] as the error type.
pub type Result<T> = std::result::Result<T, Error>;
