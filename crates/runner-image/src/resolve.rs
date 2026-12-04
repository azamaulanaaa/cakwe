//! This module resolves a reference and a platform to image metadata.

use oci_client::Client;
use oci_client::client::ClientConfig;
use oci_client::manifest::{
    ImageIndexEntry, OciDescriptor, OciImageIndex, OciImageManifest, OciManifest,
};

use crate::Digest;
use crate::error::{Error, Result};
use crate::metadata::{ImageConfig, ImageMetadata, ImageSource, LayerMetadata, MediaType};
use crate::platform::{Architecture, Os, Platform};

use oci_client::secrets::RegistryAuth;

/// Resolves image references against an OCI registry.
///
/// The resolver owns the HTTP client and the connection pool. Use one resolver
/// for all images on a runner.
pub struct Resolver {
    client: Client,
}

impl Default for Resolver {
    fn default() -> Self {
        Self::new()
    }
}

impl Resolver {
    /// Create a resolver with the default OCI client configuration.
    pub fn new() -> Self {
        Self {
            client: Client::new(ClientConfig::default()),
        }
    }

    /// Resolve `source` to platform metadata.
    ///
    /// The function reads the manifest. If the manifest is an image index, the
    /// function selects the manifest for the platform. The function reads the
    /// image config. The function does not download layer blobs.
    pub async fn resolve(
        &self,
        source: &ImageSource,
        auth: &RegistryAuth,
    ) -> Result<ImageMetadata> {
        let (index_digest, manifest, manifest_digest) = self.resolve_manifest(source, auth).await?;

        let config_digest = Digest::parse(&manifest.config.digest)?;
        let pinned = source
            .reference()
            .clone_with_digest(manifest_digest.to_string());

        let mut config_bytes = Vec::new();
        self.client
            .pull_blob(&pinned, &manifest.config, &mut config_bytes)
            .await?;
        let config: oci_client::config::ConfigFile =
            serde_json::from_slice(&config_bytes).map_err(Error::Config)?;

        if manifest.layers.len() != config.rootfs.diff_ids.len() {
            return Err(Error::LayerCount {
                manifest: manifest.layers.len(),
                config: config.rootfs.diff_ids.len(),
            });
        }

        let mut layers = Vec::with_capacity(manifest.layers.len());
        for (descriptor, diff_id) in manifest.layers.iter().zip(&config.rootfs.diff_ids) {
            layers.push(layer_metadata(descriptor, diff_id)?);
        }

        Ok(ImageMetadata {
            source: source.clone(),
            index_digest,
            manifest_digest,
            config_digest,
            config: ImageConfig::from_config_file(&config),
            layers,
        })
    }

    /// Read the platform manifest.
    ///
    /// The function follows one index level. The function returns three
    /// values: the index digest, the image manifest, and the manifest digest.
    /// The index digest is `None` when the reference points to an image
    /// manifest.
    async fn resolve_manifest(
        &self,
        source: &ImageSource,
        auth: &RegistryAuth,
    ) -> Result<(Option<Digest>, OciImageManifest, Digest)> {
        let (manifest, digest) = self.client.pull_manifest(source.reference(), auth).await?;
        let digest = Digest::parse(&digest)?;

        match manifest {
            OciManifest::Image(manifest) => Ok((None, manifest, digest)),
            OciManifest::ImageIndex(index) => {
                let entry = select_entry(&index, source.platform())?;
                let pinned = source.reference().clone_with_digest(entry.digest.clone());
                let (manifest, platform_digest) = self.client.pull_manifest(&pinned, auth).await?;
                match manifest {
                    OciManifest::Image(manifest) => {
                        Ok((Some(digest), manifest, Digest::parse(&platform_digest)?))
                    }
                    OciManifest::ImageIndex(_) => Err(Error::NestedIndex {
                        digest: entry.digest.clone(),
                    }),
                }
            }
        }
    }
}

/// Build the layer metadata from a manifest descriptor and a config diff ID.
fn layer_metadata(descriptor: &OciDescriptor, diff_id: &str) -> Result<LayerMetadata> {
    Ok(LayerMetadata {
        digest: Digest::parse(&descriptor.digest)?,
        diff_id: Digest::parse(diff_id)?,
        media_type: MediaType::parse(&descriptor.media_type),
        size: u64::try_from(descriptor.size).unwrap_or(0),
        urls: descriptor.urls.clone().unwrap_or_default(),
    })
}

/// Select the index entry for the platform.
///
/// When the platform has no variant, the function prefers an entry that also
/// has no variant. A variant entry is a fallback, because it can require a
/// newer CPU.
fn select_entry<'a>(index: &'a OciImageIndex, platform: &Platform) -> Result<&'a ImageIndexEntry> {
    let mut fallback: Option<&ImageIndexEntry> = None;
    for entry in &index.manifests {
        let Some(candidate) = entry.platform.as_ref().map(platform_of) else {
            continue;
        };
        if !platform.matches(&candidate) {
            continue;
        }
        if platform.variant().is_none() && candidate.variant().is_some() {
            fallback.get_or_insert(entry);
            continue;
        }
        return Ok(entry);
    }

    fallback.ok_or_else(|| Error::PlatformNotFound {
        platform: platform.to_string(),
        available: available_platforms(index),
    })
}

/// Convert an OCI client platform to a [`Platform`].
fn platform_of(platform: &oci_client::manifest::Platform) -> Platform {
    let os = Os::parse(&platform.os.to_string());
    let architecture = Architecture::parse(&platform.architecture.to_string());
    match &platform.variant {
        Some(variant) => Platform::with_variant(os, architecture, variant.clone()),
        None => Platform::new(os, architecture),
    }
}

/// Format the platform list for an error message.
fn available_platforms(index: &OciImageIndex) -> String {
    let platforms: Vec<String> = index
        .manifests
        .iter()
        .filter_map(|entry| entry.platform.as_ref())
        .map(|platform| platform_of(platform).to_string())
        .collect();
    if platforms.is_empty() {
        "none".to_owned()
    } else {
        platforms.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::{layer_metadata, select_entry};
    use crate::platform::{Architecture, Os, Platform};
    use oci_client::manifest::{OciDescriptor, OciImageIndex};

    const INDEX: &str = r#"{
        "schemaVersion": 2,
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                "size": 1,
                "platform": { "os": "linux", "architecture": "amd64" }
            },
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
                "size": 2,
                "platform": { "os": "linux", "architecture": "arm64", "variant": "v8" }
            },
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:3333333333333333333333333333333333333333333333333333333333333333",
                "size": 3
            }
        ]
    }"#;

    fn index() -> Result<OciImageIndex, Box<dyn std::error::Error>> {
        Ok(serde_json::from_str(INDEX)?)
    }

    const AMD64_INDEX: &str = r#"{
        "schemaVersion": 2,
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:4444444444444444444444444444444444444444444444444444444444444444",
                "size": 4,
                "platform": { "os": "linux", "architecture": "amd64", "variant": "v3" }
            },
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555",
                "size": 5,
                "platform": { "os": "linux", "architecture": "amd64" }
            }
        ]
    }"#;

    fn amd64_index() -> Result<OciImageIndex, Box<dyn std::error::Error>> {
        Ok(serde_json::from_str(AMD64_INDEX)?)
    }

    #[test]
    fn selects_the_requested_platform() -> Result<(), Box<dyn std::error::Error>> {
        let index = index()?;
        let entry = select_entry(&index, &Platform::linux_arm64())?;
        assert_eq!(
            entry.digest,
            "sha256:2222222222222222222222222222222222222222222222222222222222222222"
        );
        Ok(())
    }

    #[test]
    fn selects_a_platform_without_a_variant() -> Result<(), Box<dyn std::error::Error>> {
        let index = index()?;
        let entry = select_entry(&index, &Platform::linux_amd64())?;
        assert_eq!(
            entry.digest,
            "sha256:1111111111111111111111111111111111111111111111111111111111111111"
        );
        Ok(())
    }

    #[test]
    fn skips_entries_without_a_platform() -> Result<(), Box<dyn std::error::Error>> {
        let index = index()?;
        let entry = select_entry(&index, &Platform::linux_amd64())?;
        assert_ne!(
            entry.digest,
            "sha256:3333333333333333333333333333333333333333333333333333333333333333"
        );
        Ok(())
    }

    #[test]
    fn reports_available_platforms_when_none_match() -> Result<(), Box<dyn std::error::Error>> {
        let index = index()?;
        let error = select_entry(&index, &Platform::new(Os::Linux, Architecture::Riscv64))
            .err()
            .ok_or("expected a platform error")?;
        let message = error.to_string();
        assert!(message.contains("linux/riscv64"));
        assert!(message.contains("linux/amd64"));
        assert!(message.contains("linux/arm64/v8"));
        Ok(())
    }

    #[test]
    fn prefers_the_entry_without_a_variant() -> Result<(), Box<dyn std::error::Error>> {
        let index = amd64_index()?;
        let entry = select_entry(&index, &Platform::linux_amd64())?;
        assert_eq!(
            entry.digest,
            "sha256:5555555555555555555555555555555555555555555555555555555555555555"
        );
        Ok(())
    }

    #[test]
    fn selects_a_requested_amd64_variant() -> Result<(), Box<dyn std::error::Error>> {
        let index = amd64_index()?;
        let platform = Platform::with_variant(Os::Linux, Architecture::Amd64, "v3");
        let entry = select_entry(&index, &platform)?;
        assert_eq!(
            entry.digest,
            "sha256:4444444444444444444444444444444444444444444444444444444444444444"
        );
        Ok(())
    }

    #[test]
    fn does_not_use_a_plain_entry_for_a_requested_variant() -> Result<(), Box<dyn std::error::Error>>
    {
        let index = amd64_index()?;
        let platform = Platform::with_variant(Os::Linux, Architecture::Amd64, "v2");
        assert!(select_entry(&index, &platform).is_err());
        Ok(())
    }

    #[test]
    fn copies_the_layer_urls() -> Result<(), crate::Error> {
        let digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let descriptor = OciDescriptor {
            media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_owned(),
            digest: digest.to_owned(),
            size: 10,
            urls: Some(vec!["https://example.com/layer".to_owned()]),
            ..OciDescriptor::default()
        };
        let layer = layer_metadata(&descriptor, digest)?;
        assert_eq!(layer.urls, vec!["https://example.com/layer".to_owned()]);
        Ok(())
    }
}
