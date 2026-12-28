//! This module resolves a reference and a platform to image metadata.

use oci_client::client::ClientConfig;
use oci_client::manifest::{
    IMAGE_MANIFEST_LIST_MEDIA_TYPE, IMAGE_MANIFEST_MEDIA_TYPE, ImageIndexEntry,
    OCI_IMAGE_INDEX_MEDIA_TYPE, OCI_IMAGE_MEDIA_TYPE, OciDescriptor, OciImageIndex,
    OciImageManifest, OciManifest,
};
use oci_client::secrets::RegistryAuth;
use oci_client::{Client, Reference};
use tokio::io::AsyncWrite;

use crate::Digest;
use crate::image::metadata::{ImageConfig, ImageMetadata, ImageSource, LayerMetadata, MediaType};
use crate::image::platform::{Architecture, Os, Platform};

/// The manifest media types that the resolver accepts.
const ACCEPTED_MANIFEST_TYPES: &[&str] = &[
    OCI_IMAGE_INDEX_MEDIA_TYPE,
    OCI_IMAGE_MEDIA_TYPE,
    IMAGE_MANIFEST_LIST_MEDIA_TYPE,
    IMAGE_MANIFEST_MEDIA_TYPE,
];

/// An error from resolving an image reference.
///
/// This is the resolve situation only. Pull failures use
/// [`crate::ImageError`], which wraps this type transparently.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ResolveError {
    /// The image reference is not valid.
    #[error("the image reference is not valid: {0}")]
    Reference(#[from] oci_client::ParseError),

    /// The platform is not valid or is not a supported workload.
    #[error(transparent)]
    Platform(#[from] cakwe_platform::Error),

    /// The image index has no manifest for the platform.
    #[error(
        "the image index has no manifest for platform `{platform}`: available platforms are {available}"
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

    /// A digest is not valid.
    #[error(transparent)]
    Digest(#[from] crate::store::DigestError),

    /// The image manifest is not valid JSON.
    #[error("the image manifest is not valid JSON: {0}")]
    ManifestJson(#[source] serde_json::Error),

    /// The image config is not valid JSON.
    #[error("the image config is not valid JSON: {0}")]
    ConfigJson(#[source] serde_json::Error),

    /// The manifest and the config have different layer counts.
    #[error("the layer counts differ: manifest `{manifest}`, config `{config}`")]
    LayerCount {
        /// The number of layers in the manifest.
        manifest: usize,
        /// The number of layers in the config.
        config: usize,
    },

    /// A layer size is not valid.
    #[error("the layer `{digest}` has an invalid size `{size}`")]
    InvalidLayerSize {
        /// The layer digest.
        digest: String,
        /// The invalid size value.
        size: String,
    },
}

impl ResolveError {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Reference(_) => "image.reference",
            Self::Platform(error) => error.code(),
            Self::PlatformNotFound { .. } => "image.platform_not_found",
            Self::NestedIndex { .. } => "image.nested_index",
            Self::Registry(_) => "image.registry",
            Self::Digest(_) => "image.digest",
            Self::ManifestJson(_) => "image.manifest_json",
            Self::ConfigJson(_) => "image.config_json",
            Self::LayerCount { .. } => "image.layer_count",
            Self::InvalidLayerSize { .. } => "image.invalid_layer_size",
        }
    }
}

impl From<oci_client::errors::OciDistributionError> for ResolveError {
    fn from(error: oci_client::errors::OciDistributionError) -> Self {
        Self::Registry(Box::new(error))
    }
}

/// One boxed manifest pull future.
pub(crate) type ManifestFuture<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<(Vec<u8>, String), oci_client::errors::OciDistributionError>,
            > + Send
            + 'a,
    >,
>;

/// One boxed blob pull future.
pub(crate) type BlobFuture<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<(), oci_client::errors::OciDistributionError>>
            + Send
            + 'a,
    >,
>;

/// Registry operations the resolver and the builder need.
///
/// The seam is crate-private. The real client implements it by
/// delegation. Tests implement it with canned responses.
pub(crate) trait RegistryClient: Send + Sync {
    /// Pull one manifest without parsing it.
    fn pull_manifest_raw<'a>(
        &'a self,
        reference: &'a Reference,
        auth: &'a RegistryAuth,
        accepted_media_types: &'a [&'a str],
    ) -> ManifestFuture<'a>;

    /// Pull one blob to a writer.
    ///
    /// The client verifies the blob digest against the descriptor.
    fn pull_blob<'a, W>(
        &'a self,
        reference: &'a Reference,
        layer: &'a OciDescriptor,
        out: &'a mut W,
    ) -> BlobFuture<'a>
    where
        W: AsyncWrite + Unpin + Send + 'a;
}

impl RegistryClient for Client {
    fn pull_manifest_raw<'a>(
        &'a self,
        reference: &'a Reference,
        auth: &'a RegistryAuth,
        accepted_media_types: &'a [&'a str],
    ) -> ManifestFuture<'a> {
        Box::pin(async move {
            match Client::pull_manifest_raw(self, reference, auth, accepted_media_types).await {
                Ok((bytes, digest)) => Ok((bytes.to_vec(), digest)),
                Err(error) => Err(error),
            }
        })
    }

    fn pull_blob<'a, W>(
        &'a self,
        reference: &'a Reference,
        layer: &'a OciDescriptor,
        out: &'a mut W,
    ) -> BlobFuture<'a>
    where
        W: AsyncWrite + Unpin + Send + 'a,
    {
        Box::pin(async move { Client::pull_blob(self, reference, layer, out).await })
    }
}

/// Registry client delegation for a shared client handle.
///
/// A layer task owns one clone of the handle. The pull seam stays generic
/// over the client type.
impl<C: RegistryClient + ?Sized> RegistryClient for std::sync::Arc<C> {
    fn pull_manifest_raw<'a>(
        &'a self,
        reference: &'a Reference,
        auth: &'a RegistryAuth,
        accepted_media_types: &'a [&'a str],
    ) -> ManifestFuture<'a> {
        (**self).pull_manifest_raw(reference, auth, accepted_media_types)
    }

    fn pull_blob<'a, W>(
        &'a self,
        reference: &'a Reference,
        layer: &'a OciDescriptor,
        out: &'a mut W,
    ) -> BlobFuture<'a>
    where
        W: AsyncWrite + Unpin + Send + 'a,
    {
        (**self).pull_blob(reference, layer, out)
    }
}

/// A resolved image with the raw manifest and config bytes.
///
/// The metadata is the parsed view. The raw bytes are the source of truth for
/// the store. [`crate::ImageBuilder::pull`] consumes the bytes and keeps only
/// the metadata.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ResolvedImage {
    /// The platform metadata.
    pub metadata: ImageMetadata,
    /// The raw platform manifest bytes.
    pub manifest_bytes: Vec<u8>,
    /// The raw image config bytes.
    pub config_bytes: Vec<u8>,
}

/// Resolves image references against an OCI registry.
///
/// The resolver owns the HTTP client and the connection pool. Use one resolver
/// for all images on a cakwe.
#[derive(Clone)]
pub struct Resolver {
    client: Client,
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Resolver").finish_non_exhaustive()
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static>() {}
    assert_send_sync::<Resolver>();
    assert_send_sync::<ResolveError>();
};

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

    /// Return the registry client.
    pub(crate) fn client(&self) -> &Client {
        &self.client
    }

    /// Resolve `source` to platform metadata and raw image bytes.
    ///
    /// The function reads the manifest. If the manifest is an image index, the
    /// function selects the manifest for the platform. The function reads the
    /// image config. The function does not download layer blobs.
    /// # Errors
    ///
    /// Returns [`ResolveError::Registry`] when a registry request fails.
    /// Returns [`ResolveError::Digest`] when a digest is not valid.
    /// Returns [`ResolveError::ManifestJson`] when a manifest is not valid JSON.
    /// Returns [`ResolveError::ConfigJson`] when a config is not valid JSON.
    /// Returns [`ResolveError::LayerCount`] when layer counts differ.
    /// Returns [`ResolveError::PlatformNotFound`] when no index entry matches the platform.
    /// Returns [`ResolveError::NestedIndex`] when an index entry points to another index.
    /// Returns [`ResolveError::InvalidLayerSize`] when a layer size is not valid.
    pub async fn resolve(
        &self,
        source: &ImageSource,
        auth: &RegistryAuth,
    ) -> Result<ResolvedImage, ResolveError> {
        resolve_with(&self.client, source, auth).await
    }
}

/// Resolve `source` with one registry client.
pub(crate) async fn resolve_with<C: RegistryClient>(
    client: &C,
    source: &ImageSource,
    auth: &RegistryAuth,
) -> Result<ResolvedImage, ResolveError> {
    let (index_digest, manifest, manifest_bytes, manifest_digest) =
        resolve_manifest_with(client, source, auth).await?;

    let config_digest = Digest::parse(&manifest.config.digest)?;
    let pinned = source
        .reference()
        .clone_with_digest(manifest_digest.to_string());

    let mut config_bytes = Vec::new();
    client
        .pull_blob(&pinned, &manifest.config, &mut config_bytes)
        .await?;
    let config: oci_client::config::ConfigFile =
        serde_json::from_slice(&config_bytes).map_err(ResolveError::ConfigJson)?;

    if manifest.layers.len() != config.rootfs.diff_ids.len() {
        return Err(ResolveError::LayerCount {
            manifest: manifest.layers.len(),
            config: config.rootfs.diff_ids.len(),
        });
    }

    let mut layers = Vec::with_capacity(manifest.layers.len());
    for (descriptor, diff_id) in manifest.layers.iter().zip(&config.rootfs.diff_ids) {
        layers.push(layer_metadata(descriptor, diff_id)?);
    }

    let metadata = ImageMetadata {
        source: source.clone(),
        index_digest,
        manifest_digest,
        config_digest,
        config: ImageConfig::from_config_file(&config),
        layers,
    };

    Ok(ResolvedImage {
        metadata,
        manifest_bytes,
        config_bytes,
    })
}

/// Copy one blob from the registry to a writer.
///
/// The OCI client verifies the compressed digest.
pub(crate) async fn pull_blob_with<C: RegistryClient, W>(
    client: &C,
    reference: &Reference,
    layer: &LayerMetadata,
    out: &mut W,
) -> Result<(), ResolveError>
where
    W: AsyncWrite + Unpin + Send,
{
    let size = i64::try_from(layer.size).map_err(|_| ResolveError::InvalidLayerSize {
        digest: layer.digest.to_string(),
        size: layer.size.to_string(),
    })?;
    let descriptor = OciDescriptor {
        media_type: layer.media_type.to_string(),
        digest: layer.digest.to_string(),
        size,
        urls: if layer.urls.is_empty() {
            None
        } else {
            Some(layer.urls.clone())
        },
        ..OciDescriptor::default()
    };
    client.pull_blob(reference, &descriptor, out).await?;
    Ok(())
}

/// Read the platform manifest with one registry client.
///
/// The function follows one index level. The function returns four values:
/// the index digest, the image manifest, the raw manifest bytes, and the
/// manifest digest. The index digest is `None` when the reference points to
/// an image manifest.
async fn resolve_manifest_with<C: RegistryClient>(
    client: &C,
    source: &ImageSource,
    auth: &RegistryAuth,
) -> Result<(Option<Digest>, OciImageManifest, Vec<u8>, Digest), ResolveError> {
    let (bytes, digest) = client
        .pull_manifest_raw(source.reference(), auth, ACCEPTED_MANIFEST_TYPES)
        .await?;
    let digest = Digest::parse(&digest)?;
    let manifest: OciManifest =
        serde_json::from_slice(&bytes).map_err(ResolveError::ManifestJson)?;

    match manifest {
        OciManifest::Image(manifest) => Ok((None, manifest, bytes, digest)),
        OciManifest::ImageIndex(index) => {
            let entry = select_entry(&index, source.platform())?;
            let pinned = source.reference().clone_with_digest(entry.digest.clone());
            let (bytes, platform_digest) = client
                .pull_manifest_raw(&pinned, auth, ACCEPTED_MANIFEST_TYPES)
                .await?;
            let manifest: OciManifest =
                serde_json::from_slice(&bytes).map_err(ResolveError::ManifestJson)?;
            match manifest {
                OciManifest::Image(manifest) => Ok((
                    Some(digest),
                    manifest,
                    bytes,
                    Digest::parse(&platform_digest)?,
                )),
                OciManifest::ImageIndex(_) => Err(ResolveError::NestedIndex {
                    digest: entry.digest.clone(),
                }),
            }
        }
    }
}

/// Build the layer metadata from a manifest descriptor and a config diff ID.
fn layer_metadata(
    descriptor: &OciDescriptor,
    diff_id: &str,
) -> Result<LayerMetadata, ResolveError> {
    let digest = Digest::parse(&descriptor.digest)?;
    let size = u64::try_from(descriptor.size).map_err(|_| ResolveError::InvalidLayerSize {
        digest: digest.to_string(),
        size: descriptor.size.to_string(),
    })?;
    Ok(LayerMetadata {
        digest,
        diff_id: Digest::parse(diff_id)?,
        media_type: MediaType::parse(&descriptor.media_type),
        size,
        urls: descriptor.urls.clone().unwrap_or_default(),
    })
}

/// Select the index entry for the platform.
///
/// When the platform has no variant, the function prefers an entry that also
/// has no variant. A variant entry is a fallback, because it can require a
/// newer CPU. Entries without a platform are skipped.
fn select_entry<'a>(
    index: &'a OciImageIndex,
    platform: &Platform,
) -> Result<&'a ImageIndexEntry, ResolveError> {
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

    fallback.ok_or_else(|| ResolveError::PlatformNotFound {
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

/// The maximum number of platform names in an error message.
const MAX_AVAILABLE_PLATFORMS: usize = 5;

/// Format the platform list for an error message.
fn available_platforms(index: &OciImageIndex) -> String {
    let platforms: Vec<String> = index
        .manifests
        .iter()
        .filter_map(|entry| entry.platform.as_ref())
        .map(|platform| platform_of(platform).to_string())
        .collect();
    if platforms.is_empty() {
        return "none".to_owned();
    }
    if platforms.len() <= MAX_AVAILABLE_PLATFORMS {
        return platforms.join(", ");
    }
    format!(
        "{} and {} more",
        platforms[..MAX_AVAILABLE_PLATFORMS].join(", "),
        platforms.len() - MAX_AVAILABLE_PLATFORMS
    )
}

#[cfg(test)]
pub(crate) struct CannedImage {
    /// The raw manifest bytes.
    pub manifest_bytes: Vec<u8>,
    /// The manifest digest text.
    pub manifest_digest: String,
    /// The raw config bytes.
    pub config_bytes: Vec<u8>,
    /// The config digest text.
    pub config_digest: String,
    /// The raw layer bytes.
    pub layer_bytes: Vec<u8>,
    /// The layer digest text.
    pub layer_digest: String,
    /// The raw index bytes.
    pub index_bytes: Vec<u8>,
    /// The index digest text.
    pub index_digest: String,
}

#[cfg(test)]
pub(crate) fn canned_image() -> CannedImage {
    let layer_bytes = b"layer payload".to_vec();
    let layer_digest = Digest::hash_bytes(&layer_bytes).to_string();
    let diff_id = Digest::hash_bytes(b"uncompressed layer").to_string();
    let config_bytes = format!(
        r#"{{"architecture":"amd64","os":"linux","config":{{}},"rootfs":{{"type":"layers","diff_ids":["{diff_id}"]}}}}"#
    )
    .into_bytes();
    let config_digest = Digest::hash_bytes(&config_bytes).to_string();
    let manifest_bytes = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{config_digest}","size":{}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"{layer_digest}","size":{}}}]}}"#,
        config_bytes.len(),
        layer_bytes.len()
    )
    .into_bytes();
    let manifest_digest = Digest::hash_bytes(&manifest_bytes).to_string();
    let index_bytes = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{manifest_digest}","size":{},"platform":{{"os":"linux","architecture":"amd64"}}}},{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","size":2,"platform":{{"os":"linux","architecture":"arm64","variant":"v8"}}}},{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:3333333333333333333333333333333333333333333333333333333333333333","size":3}}]}}"#,
        manifest_bytes.len()
    )
    .into_bytes();
    let index_digest = Digest::hash_bytes(&index_bytes).to_string();
    CannedImage {
        manifest_bytes,
        manifest_digest,
        config_bytes,
        config_digest,
        layer_bytes,
        layer_digest,
        index_bytes,
        index_digest,
    }
}

#[cfg(test)]
pub(crate) struct FakeRegistryClient {
    manifests: std::sync::RwLock<std::collections::BTreeMap<String, (Vec<u8>, String)>>,
    blobs: std::sync::RwLock<std::collections::BTreeMap<String, Vec<u8>>>,
    manifest_requests: std::sync::RwLock<Vec<String>>,
    blob_requests: std::sync::RwLock<Vec<(String, String)>>,
    fail_manifests: std::sync::atomic::AtomicBool,
    blob_delay_millis: std::sync::atomic::AtomicU64,
    blobs_in_flight: std::sync::atomic::AtomicUsize,
    max_blobs_in_flight: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "a poisoned fake lock must fail the test loudly instead of being recovered or dropped"
)]
impl FakeRegistryClient {
    /// Create an empty fake client.
    pub(crate) fn new() -> Self {
        Self {
            manifests: std::sync::RwLock::new(std::collections::BTreeMap::new()),
            blobs: std::sync::RwLock::new(std::collections::BTreeMap::new()),
            manifest_requests: std::sync::RwLock::new(Vec::new()),
            blob_requests: std::sync::RwLock::new(Vec::new()),
            fail_manifests: std::sync::atomic::AtomicBool::new(false),
            blob_delay_millis: std::sync::atomic::AtomicU64::new(0),
            blobs_in_flight: std::sync::atomic::AtomicUsize::new(0),
            max_blobs_in_flight: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Seed one manifest under a reference key and under its digest.
    pub(crate) fn add_manifest(&mut self, key: &str, bytes: Vec<u8>, digest: String) {
        let mut manifests = self
            .manifests
            .write()
            .expect("fake registry manifest seed lock poisoned");
        manifests.insert(key.to_owned(), (bytes.clone(), digest.clone()));
        manifests.insert(digest.clone(), (bytes, digest));
    }

    /// Seed one blob under its digest.
    pub(crate) fn add_blob(&mut self, digest: &str, bytes: Vec<u8>) {
        let mut blobs = self
            .blobs
            .write()
            .expect("fake registry blob seed lock poisoned");
        blobs.insert(digest.to_owned(), bytes);
    }

    /// Return the recorded manifest request references.
    pub(crate) fn manifest_requests(&self) -> Vec<String> {
        self.manifest_requests
            .read()
            .expect("fake registry manifest request lock poisoned")
            .clone()
    }

    /// Return the recorded blob requests as `(reference, digest)` pairs.
    pub(crate) fn blob_requests(&self) -> Vec<(String, String)> {
        self.blob_requests
            .read()
            .expect("fake registry blob request lock poisoned")
            .clone()
    }

    /// Set a delay inside each blob pull. The delay paces overlap.
    pub(crate) fn set_blob_delay(&self, delay: std::time::Duration) {
        self.blob_delay_millis.store(
            u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::SeqCst,
        );
    }

    /// Return the largest number of blob pulls in flight at one time.
    pub(crate) fn max_blobs_in_flight(&self) -> usize {
        self.max_blobs_in_flight
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Toggle injected manifest failures.
    pub(crate) fn set_fail_manifests(&self, fail: bool) {
        self.fail_manifests
            .store(fail, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(test)]
pub(crate) fn seeded_fake_image() -> (FakeRegistryClient, CannedImage) {
    let canned = canned_image();
    let mut fake = FakeRegistryClient::new();
    fake.add_manifest(
        "example.com/test/banner:latest",
        canned.index_bytes.clone(),
        canned.index_digest.clone(),
    );
    fake.add_manifest(
        &canned.manifest_digest,
        canned.manifest_bytes.clone(),
        canned.manifest_digest.clone(),
    );
    fake.add_blob(&canned.config_digest, canned.config_bytes.clone());
    fake.add_blob(&canned.layer_digest, canned.layer_bytes.clone());
    (fake, canned)
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "a poisoned fake lock must fail the test loudly instead of being recovered or dropped"
)]
impl RegistryClient for FakeRegistryClient {
    fn pull_manifest_raw<'a>(
        &'a self,
        reference: &'a Reference,
        _auth: &'a RegistryAuth,
        _accepted_media_types: &'a [&'a str],
    ) -> ManifestFuture<'a> {
        use oci_client::errors::OciDistributionError;

        Box::pin(async move {
            let reference_string = reference.to_string();
            self.manifest_requests
                .write()
                .expect("fake registry manifest request lock poisoned")
                .push(reference_string.clone());
            if self
                .fail_manifests
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                Err(OciDistributionError::GenericError(Some(
                    "injected manifest failure".to_owned(),
                )))
            } else {
                let found = {
                    let manifests = self
                        .manifests
                        .read()
                        .expect("fake registry manifest seed lock poisoned");
                    manifests.get(&reference_string).cloned().or_else(|| {
                        reference_string
                            .split_once('@')
                            .and_then(|(_before, digest)| manifests.get(digest).cloned())
                    })
                };
                found.ok_or_else(|| {
                    OciDistributionError::GenericError(Some(format!(
                        "no canned manifest for {reference_string}"
                    )))
                })
            }
        })
    }

    fn pull_blob<'a, W>(
        &'a self,
        reference: &'a Reference,
        layer: &'a OciDescriptor,
        out: &'a mut W,
    ) -> BlobFuture<'a>
    where
        W: AsyncWrite + Unpin + Send + 'a,
    {
        use oci_client::errors::OciDistributionError;
        use tokio::io::AsyncWriteExt as _;

        Box::pin(async move {
            self.blob_requests
                .write()
                .expect("fake registry blob request lock poisoned")
                .push((reference.to_string(), layer.digest.clone()));
            let now = self
                .blobs_in_flight
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            self.max_blobs_in_flight
                .fetch_max(now, std::sync::atomic::Ordering::SeqCst);
            let delay = self
                .blob_delay_millis
                .load(std::sync::atomic::Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            }
            let bytes = {
                self.blobs
                    .read()
                    .expect("fake registry blob seed lock poisoned")
                    .get(&layer.digest)
                    .cloned()
            };
            let outcome = match bytes {
                None => Err(OciDistributionError::GenericError(Some(format!(
                    "no canned blob for {}",
                    layer.digest
                )))),
                Some(bytes) => match out.write_all(&bytes).await {
                    Err(error) => Err(error.into()),
                    Ok(()) => {
                        if Digest::hash_bytes(&bytes).to_string() != layer.digest {
                            Err(OciDistributionError::GenericError(Some(
                                "digest mismatch".to_owned(),
                            )))
                        } else {
                            Ok(())
                        }
                    }
                },
            };
            self.blobs_in_flight
                .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            outcome
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{ResolveError, layer_metadata, resolve_with, seeded_fake_image, select_entry};
    use crate::Digest;
    use crate::image::metadata::ImageSource;
    use crate::image::platform::{Architecture, Os, Platform};
    use oci_client::manifest::{OciDescriptor, OciImageIndex};
    use oci_client::secrets::RegistryAuth;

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
    fn copies_the_layer_urls() -> Result<(), ResolveError> {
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

    #[test]
    fn rejects_a_negative_layer_size() {
        let digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let descriptor = OciDescriptor {
            media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_owned(),
            digest: digest.to_owned(),
            size: -1,
            urls: None,
            ..OciDescriptor::default()
        };

        assert!(matches!(
            layer_metadata(&descriptor, digest),
            Err(ResolveError::InvalidLayerSize { .. })
        ));
    }
    fn json_error() -> Result<serde_json::Error, Box<dyn std::error::Error>> {
        serde_json::from_str::<serde_json::Value>("{")
            .err()
            .ok_or("the json parse must fail".into())
    }

    fn all_errors() -> Result<Vec<ResolveError>, Box<dyn std::error::Error>> {
        let reference = ImageSource::parse(" ", Platform::guest())
            .err()
            .ok_or("the reference parse must fail")?;
        Ok(vec![
            reference,
            ResolveError::Platform(cakwe_platform::Error::InvalidPlatform {
                text: "linux".to_owned(),
                reason: cakwe_platform::PlatformError::PartCount { parts: 1 },
            }),
            ResolveError::PlatformNotFound {
                platform: "linux/amd64".to_owned(),
                available: "linux/arm64".to_owned(),
            },
            ResolveError::NestedIndex {
                digest: "sha256:index".to_owned(),
            },
            ResolveError::Registry(Box::new(
                oci_client::errors::OciDistributionError::GenericError(None),
            )),
            ResolveError::Digest(crate::store::DigestError::InvalidDigest("bad".to_owned())),
            ResolveError::ManifestJson(json_error()?),
            ResolveError::ConfigJson(json_error()?),
            ResolveError::LayerCount {
                manifest: 2,
                config: 1,
            },
            ResolveError::InvalidLayerSize {
                digest: "sha256:layer".to_owned(),
                size: "-1".to_owned(),
            },
        ])
    }

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<ResolveError>();
    }

    #[test]
    fn codes_are_unique() -> Result<(), Box<dyn std::error::Error>> {
        let errors = all_errors()?;
        assert_eq!(errors.len(), 10);
        let codes: std::collections::BTreeSet<_> = errors.iter().map(ResolveError::code).collect();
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
    fn messages_have_no_trailing_period() -> Result<(), Box<dyn std::error::Error>> {
        for error in all_errors()? {
            let message = error.to_string();
            assert!(
                !message.ends_with('.'),
                "the message must contain no trailing period: {message}"
            );
        }
        Ok(())
    }

    #[test]
    fn platform_not_found_states_the_available_platforms() {
        let error = ResolveError::PlatformNotFound {
            platform: "linux/amd64".to_owned(),
            available: "linux/arm64".to_owned(),
        };
        assert_eq!(
            error.to_string(),
            "the image index has no manifest for platform `linux/amd64`: available platforms are linux/arm64"
        );
        assert_eq!(error.code(), "image.platform_not_found");
    }

    #[test]
    fn layer_count_states_both_counts() {
        let error = ResolveError::LayerCount {
            manifest: 2,
            config: 1,
        };
        assert_eq!(
            error.to_string(),
            "the layer counts differ: manifest `2`, config `1`"
        );
        assert_eq!(error.code(), "image.layer_count");
    }

    #[test]
    fn invalid_layer_size_states_digest_and_size() {
        let error = ResolveError::InvalidLayerSize {
            digest: "sha256:layer".to_owned(),
            size: "-1".to_owned(),
        };
        assert_eq!(
            error.to_string(),
            "the layer `sha256:layer` has an invalid size `-1`"
        );
        assert_eq!(error.code(), "image.invalid_layer_size");
    }

    #[tokio::test]
    async fn resolves_a_canned_index_offline() -> Result<(), Box<dyn std::error::Error>> {
        let (fake, canned) = seeded_fake_image();
        let source = ImageSource::parse("example.com/test/banner:latest", Platform::linux_amd64())?;
        let resolved = resolve_with(&fake, &source, &RegistryAuth::Anonymous).await?;
        assert_eq!(
            resolved.metadata.manifest_digest.to_string(),
            canned.manifest_digest
        );
        assert_eq!(
            resolved.metadata.config_digest.to_string(),
            canned.config_digest
        );
        assert_eq!(
            resolved
                .metadata
                .index_digest
                .as_ref()
                .map(Digest::to_string),
            Some(canned.index_digest.clone())
        );
        assert_eq!(resolved.metadata.layers.len(), 1);
        assert_eq!(
            resolved.metadata.layers[0].digest.to_string(),
            canned.layer_digest
        );
        assert_eq!(
            resolved.metadata.layers[0].size,
            canned.layer_bytes.len() as u64
        );
        assert_eq!(resolved.manifest_bytes, canned.manifest_bytes);
        assert_eq!(resolved.config_bytes, canned.config_bytes);
        let requests = fake.manifest_requests();
        assert_eq!(requests.len(), 2, "requests: {requests:?}");
        assert!(
            requests[1].contains(&canned.manifest_digest),
            "the second manifest request must pin the manifest digest: {requests:?}"
        );
        assert!(
            fake.blob_requests()
                .iter()
                .any(|(_reference, digest)| digest == &canned.config_digest)
        );
        Ok(())
    }

    #[tokio::test]
    async fn offline_resolve_reports_a_missing_platform() -> Result<(), Box<dyn std::error::Error>>
    {
        let (fake, _canned) = seeded_fake_image();
        let source = ImageSource::parse(
            "example.com/test/banner:latest",
            Platform::new(Os::Linux, Architecture::Riscv64),
        )?;
        let error = resolve_with(&fake, &source, &RegistryAuth::Anonymous)
            .await
            .err()
            .ok_or("resolve must fail for a missing platform")?;
        assert!(matches!(
            &error,
            ResolveError::PlatformNotFound { platform, available }
                if platform == "linux/riscv64" && available.contains("linux/amd64")
        ));
        Ok(())
    }

    #[tokio::test]
    async fn offline_resolve_reports_a_nested_index() -> Result<(), Box<dyn std::error::Error>> {
        let (mut fake, canned) = seeded_fake_image();
        fake.add_manifest(
            &canned.manifest_digest,
            canned.index_bytes.clone(),
            canned.index_digest.clone(),
        );
        let source = ImageSource::parse("example.com/test/banner:latest", Platform::linux_amd64())?;
        let error = resolve_with(&fake, &source, &RegistryAuth::Anonymous)
            .await
            .err()
            .ok_or("resolve must fail for a nested index")?;
        assert!(matches!(
            &error,
            ResolveError::NestedIndex { digest } if digest == &canned.manifest_digest
        ));
        Ok(())
    }

    #[test]
    fn platform_codes_are_unique() {
        use cakwe_platform::PlatformError;
        let errors = [
            PlatformError::PartCount { parts: 1 },
            PlatformError::EmptyPart { part: 1 },
            PlatformError::Whitespace { part: 1 },
        ];
        let codes: std::collections::BTreeSet<_> = errors.iter().map(PlatformError::code).collect();
        assert_eq!(codes.len(), errors.len());
    }

    #[test]
    fn platform_reason_names_the_part() {
        use cakwe_platform::PlatformError;
        let error = ResolveError::Platform(cakwe_platform::Error::InvalidPlatform {
            text: "linux//amd64".to_owned(),
            reason: PlatformError::EmptyPart { part: 2 },
        });
        assert_eq!(
            error.to_string(),
            "`linux//amd64` is not a valid platform: part 2 is empty"
        );
        assert_eq!(error.code(), "platform.invalid");
        if let ResolveError::Platform(cakwe_platform::Error::InvalidPlatform { reason, .. }) =
            &error
        {
            assert_eq!(reason.code(), "platform.empty_part");
        }
    }
}
