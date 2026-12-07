//! Error and result types.

/// An error from platform parsing.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlatformError {
    /// The text does not have two or three parts.
    #[error("the platform does not have two or three parts: it has {parts}")]
    PartCount {
        /// The number of parts in the input.
        parts: usize,
    },

    /// One part is empty.
    #[error("part {part} is empty")]
    EmptyPart {
        /// The one-based position of the empty part.
        part: usize,
    },

    /// One part contains whitespace.
    #[error("part {part} contains whitespace")]
    Whitespace {
        /// The one-based position of the part with whitespace.
        part: usize,
    },
}

impl PlatformError {
    /// Return a stable code for this error.
    pub fn code(&self) -> &'static str {
        match self {
            Self::PartCount { .. } => "image.platform.part_count",
            Self::EmptyPart { .. } => "image.platform.empty_part",
            Self::Whitespace { .. } => "image.platform.whitespace",
        }
    }
}

/// An error from image resolution or pulling.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The image reference is not valid.
    #[error("the image reference is not valid: {0}")]
    Reference(#[from] oci_client::ParseError),

    /// The platform is not valid.
    #[error("`{text}` is not a valid platform: {reason}")]
    InvalidPlatform {
        /// The input text.
        text: String,
        /// The reason the text is not valid.
        #[source]
        reason: PlatformError,
    },

    /// The image index has no manifest for the platform.
    #[error(
        "the image index has no manifest for platform `{platform}`. Available platforms: {available}"
    )]
    PlatformNotFound {
        /// The requested platform.
        platform: String,
        /// The platforms in the index.
        available: String,
    },

    /// An index entry refers to another index.
    #[error(
        "the image index entry `{digest}` refers to another image index, and the resolver follows only one index level"
    )]
    NestedIndex {
        /// The digest of the index entry.
        digest: String,
    },

    /// A registry request failed.
    #[error("the registry returned an error: {0}")]
    Registry(#[source] Box<oci_client::errors::OciDistributionError>),

    /// The object store returned an error.
    #[error("the object store returned an error: {0}")]
    Store(#[from] runner_store::Error),

    /// The image manifest is not valid JSON.
    #[error("the image manifest is not valid JSON: {0}")]
    ManifestJson(#[source] serde_json::Error),

    /// The image config is not valid JSON.
    #[error("the image config is not valid JSON: {0}")]
    ConfigJson(#[source] serde_json::Error),

    /// The image transfer failed.
    #[error("the image transfer stopped with an I/O error: {0}")]
    Stream(#[source] std::io::Error),

    /// A layer size is not valid.
    #[error("the layer `{digest}` has an invalid size `{size}`")]
    InvalidLayerSize {
        /// The layer digest.
        digest: String,
        /// The invalid size value.
        size: String,
    },

    /// The manifest and the config have different layer counts.
    #[error(
        "the manifest has {manifest} layers. The config has {config} layers. The counts must be equal."
    )]
    LayerCount {
        /// The number of layers in the manifest.
        manifest: usize,
        /// The number of layers in the config.
        config: usize,
    },
}

impl Error {
    /// Return a stable code for this error.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Reference(_) => "image.reference",
            Self::InvalidPlatform { .. } => "image.invalid_platform",
            Self::PlatformNotFound { .. } => "image.platform_not_found",
            Self::NestedIndex { .. } => "image.nested_index",
            Self::Registry(_) => "image.registry",
            Self::Store(_) => "image.store",
            Self::ManifestJson(_) => "image.manifest_json",
            Self::ConfigJson(_) => "image.config_json",
            Self::Stream(_) => "image.stream",
            Self::InvalidLayerSize { .. } => "image.invalid_layer_size",
            Self::LayerCount { .. } => "image.layer_count",
        }
    }
}

impl From<oci_client::errors::OciDistributionError> for Error {
    fn from(error: oci_client::errors::OciDistributionError) -> Self {
        Self::Registry(Box::new(error))
    }
}

/// A result with [`Error`] as the error type.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{Error, PlatformError};

    fn json_error() -> Result<serde_json::Error, Box<dyn std::error::Error>> {
        serde_json::from_str::<serde_json::Value>("{")
            .err()
            .ok_or("the json parse must fail".into())
    }

    #[test]
    fn error_codes_are_unique() -> Result<(), Box<dyn std::error::Error>> {
        let reference = crate::ImageSource::parse(" ", crate::Platform::guest())
            .err()
            .ok_or("the reference parse must fail")?;
        let store = crate::Digest::parse("bad")
            .err()
            .ok_or("the digest parse must fail")?;
        let errors = [
            reference,
            Error::InvalidPlatform {
                text: "linux".to_owned(),
                reason: PlatformError::PartCount { parts: 1 },
            },
            Error::PlatformNotFound {
                platform: "linux/amd64".to_owned(),
                available: "none".to_owned(),
            },
            Error::NestedIndex {
                digest: "sha256:index".to_owned(),
            },
            Error::Registry(Box::new(
                oci_client::errors::OciDistributionError::GenericError(None),
            )),
            Error::Store(store),
            Error::ManifestJson(json_error()?),
            Error::ConfigJson(json_error()?),
            Error::Stream(std::io::Error::other("test failure")),
            Error::InvalidLayerSize {
                digest: "sha256:layer".to_owned(),
                size: "-1".to_owned(),
            },
            Error::LayerCount {
                manifest: 1,
                config: 2,
            },
        ];
        let codes: BTreeSet<_> = errors.iter().map(Error::code).collect();
        assert_eq!(codes.len(), errors.len());
        Ok(())
    }

    #[test]
    fn platform_codes_are_unique() {
        let errors = [
            PlatformError::PartCount { parts: 1 },
            PlatformError::EmptyPart { part: 1 },
            PlatformError::Whitespace { part: 1 },
        ];
        let codes: BTreeSet<_> = errors.iter().map(PlatformError::code).collect();
        assert_eq!(codes.len(), errors.len());
    }

    #[test]
    fn platform_reason_names_the_part() {
        let error = Error::InvalidPlatform {
            text: "linux//amd64".to_owned(),
            reason: PlatformError::EmptyPart { part: 2 },
        };
        assert_eq!(
            error.to_string(),
            "`linux//amd64` is not a valid platform: part 2 is empty"
        );
        assert_eq!(error.code(), "image.invalid_platform");
        if let Error::InvalidPlatform { reason, .. } = &error {
            assert_eq!(reason.code(), "image.platform.empty_part");
        }
    }
}
