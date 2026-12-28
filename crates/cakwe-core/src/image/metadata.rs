//! Platform-specific image metadata.
//!
//! The `LayerMetadata`, `ImageConfig`, and `ImageMetadata` structs are
//! deliberate data records and expose public fields.
//!
//! This module contains the result of the first stage. The stage reads a
//! reference and a [`Platform`]. It returns [`ImageMetadata`]. The metadata
//! contains the manifest digest, the config, and the layers. The stage does not
//! download layer blobs.

use std::collections::BTreeMap;
use std::fmt;

use oci_client::Reference;
use oci_client::config::ConfigFile;

use crate::Digest;
use crate::image::platform::{Architecture, Os, Platform};
use crate::image::resolve::ResolveError;

/// A layer media type.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MediaType {
    /// An uncompressed tar layer.
    OciTar,
    /// A gzip-compressed tar layer.
    OciTarGzip,
    /// A zstd-compressed tar layer.
    OciTarZstd,
    /// A gzip-compressed tar layer in the Docker schema.
    DockerTarGzip,
    /// Another media type.
    Other(String),
}

impl MediaType {
    /// Return the media type string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::OciTar => "application/vnd.oci.image.layer.v1.tar",
            Self::OciTarGzip => "application/vnd.oci.image.layer.v1.tar+gzip",
            Self::OciTarZstd => "application/vnd.oci.image.layer.v1.tar+zstd",
            Self::DockerTarGzip => "application/vnd.docker.image.rootfs.diff.tar.gzip",
            Self::Other(value) => value,
        }
    }

    /// Convert a media type string to a value.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        match text {
            "application/vnd.oci.image.layer.v1.tar" => Self::OciTar,
            "application/vnd.oci.image.layer.v1.tar+gzip" => Self::OciTarGzip,
            "application/vnd.oci.image.layer.v1.tar+zstd" => Self::OciTarZstd,
            "application/vnd.docker.image.rootfs.diff.tar.gzip" => Self::DockerTarGzip,
            other => Self::Other(other.to_owned()),
        }
    }
}

impl fmt::Display for MediaType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A reference and the platform for resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageSource {
    reference: Reference,
    platform: Platform,
}

impl ImageSource {
    /// Read a reference and a platform.
    ///
    /// The function applies the OCI rules to the reference. For example,
    /// `alpine` becomes `docker.io/library/alpine:latest`.
    /// # Errors
    ///
    /// Returns [`ResolveError::Reference`] when the reference is not valid.
    pub fn parse(reference: &str, platform: Platform) -> std::result::Result<Self, ResolveError> {
        let reference: Reference = reference.parse()?;
        Ok(Self {
            reference,
            platform,
        })
    }

    /// Return the reference after normalization.
    #[must_use]
    pub fn reference(&self) -> &Reference {
        &self.reference
    }

    /// Return the platform for resolution.
    #[must_use]
    pub fn platform(&self) -> &Platform {
        &self.platform
    }

    /// Return the source with another platform.
    #[must_use]
    pub fn with_platform(mut self, platform: Platform) -> Self {
        self.platform = platform;
        self
    }
}

impl fmt::Display for ImageSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} ({})", self.reference, self.platform)
    }
}

/// One layer from the manifest and the image config.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LayerMetadata {
    /// The digest of the compressed blob.
    ///
    /// The blob store uses this value as the key.
    pub digest: Digest,
    /// The digest of the uncompressed layer.
    ///
    /// The value comes from `rootfs.diff_ids` in the image config.
    pub diff_id: Digest,
    /// The media type from the manifest.
    ///
    /// This value is for information only. The extractor selects the
    /// decompressor from the blob header.
    pub media_type: MediaType,
    /// The size of the compressed blob in bytes.
    pub size: u64,
    /// The additional URLs for the layer.
    ///
    /// The list is empty when the manifest has no additional URLs. The registry
    /// is still the primary source.
    pub urls: Vec<String>,
}

/// The image config fields that the cakwe uses.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ImageConfig {
    /// The operating system of the image.
    pub os: Os,
    /// The CPU architecture of the image.
    pub architecture: Architecture,
    /// The default environment variables in `NAME=value` form.
    pub env: Vec<String>,
    /// The entrypoint arguments.
    pub entrypoint: Vec<String>,
    /// The default command arguments.
    pub cmd: Vec<String>,
    /// The default working directory.
    pub working_dir: Option<String>,
    /// The default user.
    pub user: Option<String>,
    /// The image labels.
    pub labels: BTreeMap<String, String>,
}

impl ImageConfig {
    /// Create the image config from the registry config.
    pub(crate) fn from_config_file(config: &ConfigFile) -> Self {
        let container = config.config.clone().unwrap_or_default();
        Self {
            os: Os::parse(&config.os.to_string()),
            architecture: Architecture::parse(&config.architecture.to_string()),
            env: container.env.unwrap_or_default(),
            entrypoint: container.entrypoint.unwrap_or_default(),
            cmd: container.cmd.unwrap_or_default(),
            working_dir: container.working_dir,
            user: container.user,
            labels: container.labels.unwrap_or_default().into_iter().collect(),
        }
    }
}

/// The metadata of a platform-specific image.
///
/// The image is resolved but not downloaded.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ImageMetadata {
    /// The input reference and platform.
    pub source: ImageSource,
    /// The digest of the image index.
    ///
    /// The value is `None` when the reference points to an image manifest.
    pub index_digest: Option<Digest>,
    /// The digest of the platform manifest.
    pub manifest_digest: Digest,
    /// The digest of the image config.
    pub config_digest: Digest,
    /// The image config.
    pub config: ImageConfig,
    /// The layers in application order.
    pub layers: Vec<LayerMetadata>,
}

impl ImageMetadata {
    /// Return the sum of the compressed layer sizes.
    ///
    /// The sum saturates at `u64::MAX`.
    #[must_use]
    pub fn total_layer_bytes(&self) -> u64 {
        self.layers
            .iter()
            .fold(0_u64, |total, layer| total.saturating_add(layer.size))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{ImageConfig, ImageMetadata, ImageSource, LayerMetadata, MediaType};
    use crate::Digest;
    use crate::image::platform::{Architecture, Os, Platform};

    const MANIFEST: &str =
        "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const CONFIG: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
    const LAYER: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";
    const A: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn metadata(
        diff_ids: &[&str],
    ) -> std::result::Result<ImageMetadata, crate::image::ResolveError> {
        let source = ImageSource::parse("alpine:3.20", Platform::linux_amd64())?;
        let mut layers = Vec::with_capacity(diff_ids.len());
        for diff_id in diff_ids {
            layers.push(LayerMetadata {
                digest: Digest::parse(LAYER)?,
                diff_id: Digest::parse(diff_id)?,
                media_type: MediaType::OciTarGzip,
                size: 10,
                urls: Vec::new(),
            });
        }

        Ok(ImageMetadata {
            source,
            index_digest: None,
            manifest_digest: Digest::parse(MANIFEST)?,
            config_digest: Digest::parse(CONFIG)?,
            config: ImageConfig {
                os: Os::Linux,
                architecture: Architecture::Amd64,
                env: Vec::new(),
                entrypoint: Vec::new(),
                cmd: Vec::new(),
                working_dir: None,
                user: None,
                labels: BTreeMap::new(),
            },
            layers,
        })
    }

    #[test]
    fn normalizes_the_reference() -> std::result::Result<(), crate::image::ResolveError> {
        let source = ImageSource::parse("alpine", Platform::linux_amd64())?;
        assert_eq!(
            source.reference().to_string(),
            "docker.io/library/alpine:latest"
        );
        Ok(())
    }

    #[test]
    fn the_layer_total_saturates_on_overflow() -> std::result::Result<(), crate::image::ResolveError>
    {
        let mut image = metadata(&[A, B])?;
        image.layers[0].size = u64::MAX;
        image.layers[1].size = 1;
        assert_eq!(image.total_layer_bytes(), u64::MAX);
        Ok(())
    }

    #[test]
    fn sums_compressed_layer_sizes() -> std::result::Result<(), crate::image::ResolveError> {
        let image = metadata(&[A, B])?;
        assert_eq!(image.total_layer_bytes(), 20);
        Ok(())
    }

    #[test]
    fn maps_the_image_config() -> Result<(), Box<dyn std::error::Error>> {
        const CONFIG: &str = r#"{
            "architecture": "amd64",
            "os": "linux",
            "config": {
                "Env": ["PATH=/usr/bin", "LANG=C"],
                "Entrypoint": ["/bin/sh"],
                "Cmd": ["-c", "true"],
                "WorkingDir": "/work",
                "User": "1000:1000",
                "Labels": { "org.example": "yes" }
            },
            "rootfs": { "type": "layers", "diff_ids": [] }
        }"#;

        let config: oci_client::config::ConfigFile = serde_json::from_str(CONFIG)?;
        let mapped = ImageConfig::from_config_file(&config);
        assert_eq!(mapped.os, Os::Linux);
        assert_eq!(mapped.architecture, Architecture::Amd64);
        assert_eq!(mapped.env, ["PATH=/usr/bin", "LANG=C"]);
        assert_eq!(mapped.entrypoint, ["/bin/sh"]);
        assert_eq!(mapped.cmd, ["-c", "true"]);
        assert_eq!(mapped.working_dir.as_deref(), Some("/work"));
        assert_eq!(mapped.user.as_deref(), Some("1000:1000"));
        assert_eq!(
            mapped.labels.get("org.example").map(String::as_str),
            Some("yes")
        );
        Ok(())
    }
}
