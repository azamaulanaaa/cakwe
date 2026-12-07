//! Building an image into the object store.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use cakwe_progress::{Progress, ProgressEvent};
use cakwe_store::Store;
use oci_client::Reference;
use oci_client::secrets::RegistryAuth;
use tokio::io::{AsyncWrite, AsyncWriteExt};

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
    progress: Progress,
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
            progress: Progress::noop(),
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

    /// Set the progress sink. The default sink drops each event.
    pub fn progress(mut self, progress: Progress) -> Self {
        self.progress = progress;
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
        let reference = self.source.reference().to_string();
        self.progress.report(&ProgressEvent::PullStarted {
            reference: reference.clone(),
        });
        let resolved = self.resolver.resolve(&self.source, &self.auth).await?;
        let metadata = resolved.metadata;
        let image_existed = self.store.has(&metadata.manifest_digest).await?;
        self.progress.report(&ProgressEvent::ManifestResolved {
            manifest_digest: metadata.manifest_digest.to_string(),
            platform: metadata.source.platform().to_string(),
            layers: metadata.layers.len(),
            total_layer_bytes: metadata.total_layer_bytes(),
        });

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

        let total = metadata.layers.len();
        let mut downloaded = 0_usize;
        let mut cached = 0_usize;
        for (index, layer) in metadata.layers.iter().enumerate() {
            if self.store.has(&layer.digest).await? {
                cached += 1;
                self.progress.report(&ProgressEvent::LayerCached {
                    index,
                    total,
                    digest: layer.digest.to_string(),
                    size: layer.size,
                });
                continue;
            }
            downloaded += 1;
            self.pull_layer(&pinned, layer, index, total).await?;
        }
        self.progress.report(&ProgressEvent::PullFinished {
            reference,
            manifest_digest: metadata.manifest_digest.to_string(),
            downloaded,
            cached,
            image_existed,
        });

        Ok(PulledImage {
            metadata,
            store: self.store,
        })
    }

    /// Download one layer into the store.
    async fn pull_layer(
        &self,
        reference: &Reference,
        layer: &LayerMetadata,
        index: usize,
        total: usize,
    ) -> Result<()> {
        let digest = layer.digest.to_string();
        self.progress.report(&ProgressEvent::LayerDownloadStarted {
            index,
            total,
            digest: digest.clone(),
            size: layer.size,
        });
        let started = Instant::now();
        let writer = CountingWriter::new(
            self.store.writer(&layer.digest),
            self.progress.clone(),
            index,
            total,
            digest.clone(),
            layer.size,
        );
        let mut writer = writer;
        if let Err(error) = self.resolver.pull_blob(reference, layer, &mut writer).await {
            let _ = writer.into_inner().abort().await;
            return Err(error);
        }
        writer.shutdown().await.map_err(Error::Stream)?;
        self.progress.report(&ProgressEvent::LayerDownloaded {
            index,
            total,
            digest,
            size: layer.size,
            elapsed: started.elapsed(),
        });
        Ok(())
    }
}

/// The byte count between two download progress events.
const REPORT_STEP_BYTES: u64 = 1024 * 1024;

/// A writer that reports each accepted chunk count.
///
/// The wrapper counts bytes only. It does not change the bytes.
/// It reports at most one event per [`REPORT_STEP_BYTES`] chunk.
/// It always reports the chunk that reaches the layer size.
struct CountingWriter<W> {
    inner: W,
    progress: Progress,
    index: usize,
    total: usize,
    digest: String,
    total_bytes: u64,
    done_bytes: u64,
    last_reported: u64,
}

impl<W> CountingWriter<W> {
    /// Create a counting writer for one layer.
    fn new(
        inner: W,
        progress: Progress,
        index: usize,
        total: usize,
        digest: String,
        total_bytes: u64,
    ) -> Self {
        Self {
            inner,
            progress,
            index,
            total,
            digest,
            total_bytes,
            done_bytes: 0,
            last_reported: 0,
        }
    }

    /// Return the inner writer.
    fn into_inner(self) -> W {
        self.inner
    }

    /// Report progress when the byte step or the end is reached.
    fn report_if_due(&mut self) {
        let due = self.done_bytes.saturating_sub(self.last_reported) >= REPORT_STEP_BYTES
            || (self.total_bytes > 0 && self.done_bytes >= self.total_bytes);
        if !due {
            return;
        }
        self.last_reported = self.done_bytes;
        self.progress.report(&ProgressEvent::LayerDownloadProgress {
            index: self.index,
            total: self.total,
            digest: self.digest.clone(),
            done_bytes: self.done_bytes,
            total_bytes: self.total_bytes,
        });
    }
}

impl<W> AsyncWrite for CountingWriter<W>
where
    W: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let writer = self.as_mut().get_mut();
        match Pin::new(&mut writer.inner).poll_write(context, buffer) {
            Poll::Ready(Ok(count)) => {
                writer.done_bytes = writer.done_bytes.saturating_add(count as u64);
                writer.report_if_due();
                Poll::Ready(Ok(count))
            }
            other => other,
        }
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(context)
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
