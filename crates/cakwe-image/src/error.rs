//! Error and result types.

/// An error from image resolution or pulling.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The image reference is not valid.
    #[error("the image reference is not valid: {0}")]
    Reference(#[from] oci_client::ParseError),

    /// The platform is not valid or is not a supported workload.
    #[error(transparent)]
    Platform(#[from] cakwe_platform::Error),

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
    Store(#[from] cakwe_store::StoreError),

    /// A digest operation returned an error.
    #[error("the object store returned an error: {0}")]
    Digest(#[from] cakwe_store::DigestError),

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
        "the manifest has {manifest} layers. The config has {config} layers. The counts must be equal"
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
            Self::Platform(error) => error.code(),
            Self::PlatformNotFound { .. } => "image.platform_not_found",
            Self::NestedIndex { .. } => "image.nested_index",
            Self::Registry(_) => "image.registry",
            Self::Store(_) => "image.store",
            Self::Digest(_) => "image.digest",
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

    use super::Error;
    use cakwe_platform::PlatformError;

    fn json_error() -> Result<serde_json::Error, Box<dyn std::error::Error>> {
        serde_json::from_str::<serde_json::Value>("{")
            .err()
            .ok_or("the json parse must fail".into())
    }

    fn all_errors() -> Result<Vec<Error>, Box<dyn std::error::Error>> {
        let reference = crate::ImageSource::parse(" ", crate::Platform::guest())
            .err()
            .ok_or("the reference parse must fail")?;
        let store = crate::Digest::parse("bad")
            .err()
            .ok_or("the digest parse must fail")?;
        Ok(vec![
            reference,
            Error::Platform(cakwe_platform::Error::InvalidPlatform {
                text: "linux".to_owned(),
                reason: PlatformError::PartCount { parts: 1 },
            }),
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
            Error::Store(cakwe_store::StoreError::NotFound {
                key: "key".to_owned(),
            }),
            Error::Digest(store),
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
        ])
    }

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<Error>();
    }

    #[test]
    fn error_codes_are_unique() -> Result<(), Box<dyn std::error::Error>> {
        let errors = all_errors()?;
        let codes: BTreeSet<_> = errors.iter().map(Error::code).collect();
        assert_eq!(codes.len(), errors.len());
        Ok(())
    }

    #[test]
    fn messages_have_no_semicolon() -> Result<(), Box<dyn std::error::Error>> {
        for error in all_errors()? {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
        }
        Ok(())
    }

    #[test]
    fn layer_count_states_both_counts() {
        let error = Error::LayerCount {
            manifest: 1,
            config: 2,
        };
        assert_eq!(
            error.to_string(),
            "the manifest has 1 layers. The config has 2 layers. The counts must be equal"
        );
        assert_eq!(error.code(), "image.layer_count");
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
        let error = Error::Platform(cakwe_platform::Error::InvalidPlatform {
            text: "linux//amd64".to_owned(),
            reason: PlatformError::EmptyPart { part: 2 },
        });
        assert_eq!(
            error.to_string(),
            "`linux//amd64` is not a valid platform: part 2 is empty"
        );
        assert_eq!(error.code(), "platform.invalid");
        if let Error::Platform(cakwe_platform::Error::InvalidPlatform { reason, .. }) = &error {
            assert_eq!(reason.code(), "platform.empty_part");
        }
    }
}
