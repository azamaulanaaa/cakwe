//! Building an image into the object store.

use oci_client::Reference;
use oci_client::secrets::RegistryAuth;
use runner_store::Store;
use tokio::io::AsyncWriteExt;

use crate::error::{Error, Result};
use crate::metadata::{ImageMetadata, ImageSource, LayerMetadata};
use crate::platform::Platform;
use crate::resolve::Resolver;

/// Builds an image into the object store.
///
/// The caller chooses the store backend. A local filesystem, a temp-backed
/// filesystem, or a remote store all use the same code.
///
/// Pass one [`Resolver`] to many builders to reuse its client and pool.
pub struct ImageBuilder {
    source: ImageSource,
    auth: RegistryAuth,
    store: Store,
    resolver: Resolver,
}

impl ImageBuilder {
    /// Create a builder for `reference`.
    ///
    /// The guest platform defaults to [`Platform::guest`]. The registry auth
    /// defaults to anonymous.
    /// # Errors
    ///
    /// Returns [`crate::Error::Reference`] when the reference is not valid.
    pub fn new(reference: &str, store: Store) -> Result<Self> {
        Ok(Self {
            source: ImageSource::parse(reference, Platform::guest())?,
            auth: RegistryAuth::Anonymous,
            store,
            resolver: Resolver::new(),
        })
    }

    /// Set the guest platform.
    pub fn platform(mut self, platform: Platform) -> Self {
        self.source = self.source.with_platform(platform);
        self
    }

    /// Set the registry credentials.
    pub fn auth(mut self, auth: RegistryAuth) -> Self {
        self.auth = auth;
        self
    }

    /// Use `resolver` for registry requests.
    ///
    /// The caller can reuse one resolver across pulls. The connection pool
    /// stays warm across those pulls.
    pub fn resolver(mut self, resolver: Resolver) -> Self {
        self.resolver = resolver;
        self
    }

    /// Pull the image into the store.
    ///
    /// The function stores the manifest, the config, and every layer. A layer
    /// that is already in the store is not downloaded again. The returned
    /// handle owns the store, so the metadata cannot be paired with a different
    /// store.
    /// # Errors
    ///
    /// Returns [`crate::Error::Registry`] when a registry request fails.
    /// Returns [`crate::Error::Store`] when a store operation fails.
    /// Returns [`crate::Error::Stream`] when a layer write fails.
    /// Returns [`crate::Error::ManifestJson`] when a manifest is not valid JSON.
    /// Returns [`crate::Error::ConfigJson`] when a config is not valid JSON.
    /// Returns [`crate::Error::LayerCount`] when layer counts differ.
    /// Returns [`crate::Error::PlatformNotFound`] when no index entry matches the platform.
    /// Returns [`crate::Error::NestedIndex`] when an index entry points to another index.
    /// Returns [`crate::Error::InvalidLayerSize`] when a layer size is not valid.
    pub async fn pull(self) -> Result<PulledImage> {
        let resolved = self.resolver.resolve(&self.source, &self.auth).await?;
        let metadata = resolved.metadata;

        self.store
            .put_bytes(&metadata.manifest_digest, &resolved.manifest_bytes)
            .await?;
        self.store
            .put_bytes(&metadata.config_digest, &resolved.config_bytes)
            .await?;

        let pinned = self
            .source
            .reference()
            .clone_with_digest(metadata.manifest_digest.to_string());

        for layer in &metadata.layers {
            if self.store.has(&layer.digest).await? {
                continue;
            }
            self.pull_layer(&pinned, layer).await?;
        }

        Ok(PulledImage {
            metadata,
            store: self.store,
        })
    }

    /// Download one layer into the store.
    async fn pull_layer(&self, reference: &Reference, layer: &LayerMetadata) -> Result<()> {
        let mut writer = self.store.writer(&layer.digest);
        if let Err(error) = self.resolver.pull_blob(reference, layer, &mut writer).await {
            let _ = writer.abort().await;
            return Err(error);
        }
        writer.shutdown().await.map_err(Error::Stream)?;
        Ok(())
    }
}

/// An image whose content is in a store.
///
/// The handle owns the store, so the metadata cannot be paired with a different
/// store through this API.
#[derive(Clone)]
pub struct PulledImage {
    metadata: ImageMetadata,
    store: Store,
}

impl PulledImage {
    /// Return the image metadata.
    pub fn metadata(&self) -> &ImageMetadata {
        &self.metadata
    }

    /// Return the store that holds the image content.
    pub fn store(&self) -> &Store {
        &self.store
    }
}
