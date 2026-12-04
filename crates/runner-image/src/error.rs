//! Error and result types.

/// An error from platform parsing.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PlatformError {
    /// The text does not have two or three parts.
    #[error("expected two or three parts separated by `/`")]
    PartCount,

    /// One part is empty.
    #[error("one part is empty")]
    EmptyPart,

    /// One part contains whitespace.
    #[error("one part contains whitespace")]
    Whitespace,
}

/// An error from image resolution or pulling.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The image reference is not valid.
    #[error("the image reference is not valid: {0}")]
    Reference(#[from] oci_client::ParseError),

    /// The platform is not valid.
    #[error("the platform `{text}` is not valid: {reason}")]
    InvalidPlatform {
        /// The input text.
        text: String,
        /// The reason the text is not valid.
        reason: PlatformError,
    },

    /// The image index has no manifest for the platform.
    #[error("the image index has no manifest for platform `{platform}` (available: {available})")]
    PlatformNotFound {
        /// The requested platform.
        platform: String,
        /// The platforms in the index.
        available: String,
    },

    /// An index entry points to another index.
    #[error("index entry `{digest}` points to another index, not to an image manifest")]
    NestedIndex {
        /// The digest of the index entry.
        digest: String,
    },

    /// A registry request failed.
    #[error("the registry request failed: {0}")]
    Registry(#[source] Box<oci_client::errors::OciDistributionError>),

    /// The object store request failed.
    #[error(transparent)]
    Store(#[from] runner_store::Error),

    /// The image manifest is not valid JSON.
    #[error("the image manifest is not valid JSON: {0}")]
    Manifest(#[source] serde_json::Error),

    /// The image config is not valid JSON.
    #[error("the image config is not valid JSON: {0}")]
    Config(#[source] serde_json::Error),

    /// The image stream failed.
    #[error("the image stream failed: {0}")]
    Stream(#[source] std::io::Error),

    /// The manifest and the config have different layer counts.
    #[error("the manifest has {manifest} layers, and the config has {config} layers")]
    LayerCount {
        /// The number of layers in the manifest.
        manifest: usize,
        /// The number of layers in the config.
        config: usize,
    },
}

impl From<oci_client::errors::OciDistributionError> for Error {
    fn from(error: oci_client::errors::OciDistributionError) -> Self {
        Self::Registry(Box::new(error))
    }
}

/// A result with [`Error`] as the error type.
pub type Result<T> = std::result::Result<T, Error>;
