//! Building an image into the object store.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use cakwe_progress::{Progress, ProgressEvent};
use cakwe_store::Store;
use futures_util::StreamExt;
use oci_client::Reference;
use oci_client::secrets::RegistryAuth;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use cakwe_store::StoreError;

use crate::metadata::{ImageMetadata, ImageSource, LayerMetadata};
use crate::platform::Platform;
use crate::resolve::{RegistryClient, ResolveError, Resolver, pull_blob_with, resolve_with};

/// The largest number of layer futures in flight at one time.
///
/// The pull uses one resolver and one store for all layer futures.
/// The bound limits connections and store uploads.
const MAX_LAYER_DOWNLOADS_IN_FLIGHT: usize = 4;

/// An error from pulling an image into the store.
///
/// This is the pull situation only. Resolution failures arrive
/// through the transparent [`PullError::Resolve`] variant.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PullError {
    /// The object store returned an error.
    #[error("the object store returned an error: {0}")]
    Store(#[from] StoreError),

    /// The image transfer failed.
    #[error("the image transfer stopped with an I/O error: {0}")]
    Stream(#[source] std::io::Error),

    /// Resolution failed.
    #[error(transparent)]
    Resolve(#[from] ResolveError),
}

impl PullError {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Store(_) => "image.store",
            Self::Stream(_) => "image.stream",
            Self::Resolve(error) => error.code(),
        }
    }
}

/// Builds an image into the object store.
///
/// The caller chooses the store backend. A local filesystem, a temp-backed
/// filesystem, or a remote store all use the same code.
///
/// Pass one [`Resolver`] to many builders to reuse its client and pool.
/// Each setter consumes the builder. [`ImageBuilder::pull`] consumes
/// the builder. A builder cannot pull twice.
/// The `new` value starts with the default values.
pub struct ImageBuilder {
    platform: Platform,
    auth: RegistryAuth,
    resolver: Resolver,
    progress: Progress,
}

impl std::fmt::Debug for ImageBuilder {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ImageBuilder")
            .field("platform", &self.platform)
            .field("auth", &"<redacted>")
            .field("resolver", &self.resolver)
            .field("progress", &self.progress)
            .finish_non_exhaustive()
    }
}

impl ImageBuilder {
    /// Create a builder with the default values.
    ///
    /// The guest platform defaults to [`Platform::guest`]. The registry auth
    /// defaults to anonymous.
    #[must_use]
    pub fn new() -> Self {
        Self {
            platform: Platform::guest(),
            auth: RegistryAuth::Anonymous,
            resolver: Resolver::new(),
            progress: Progress::noop(),
        }
    }

    /// Set the guest platform.
    ///
    /// The default is [`Platform::guest`]. The last call wins.
    pub fn platform(mut self, platform: Platform) -> Self {
        self.platform = platform;
        self
    }

    /// Set the registry credentials.
    ///
    /// The default is anonymous auth. The last call wins.
    pub fn auth(mut self, auth: RegistryAuth) -> Self {
        self.auth = auth;
        self
    }

    /// Use `resolver` for registry requests.
    ///
    /// The caller can reuse one resolver across pulls. The connection pool
    /// stays warm across those pulls.
    /// The default holds a fresh resolver. The last call wins.
    pub fn resolver(mut self, resolver: Resolver) -> Self {
        self.resolver = resolver;
        self
    }

    /// Set the progress sink. The default sink drops each event. The last call wins.
    pub fn progress(mut self, progress: Progress) -> Self {
        self.progress = progress;
        self
    }

    /// Pull the image into the store.
    ///
    /// The method takes the image reference and the store.
    /// The function stores the manifest, the config, and every layer. A layer
    /// that is already in the store is not downloaded again. The function
    /// downloads layers in parallel with a bounded number in flight. The
    /// returned handle owns the store, so the metadata cannot be paired with
    /// a different store.
    /// # Errors
    ///
    /// Returns [`PullError::Store`] when a store operation fails.
    /// Returns [`PullError::Stream`] when a layer write fails.
    /// Returns a [`ResolveError`] variant when the reference or resolution is not valid.
    pub async fn pull(
        self,
        reference: &str,
        store: Store,
    ) -> std::result::Result<PulledImage, PullError> {
        let source = ImageSource::parse(reference, self.platform.clone())?;
        self.pull_with(self.resolver.client(), &source, &store)
            .await
    }

    /// Pull the image into the store with one registry client.
    async fn pull_with<C: RegistryClient>(
        &self,
        client: &C,
        source: &ImageSource,
        store: &Store,
    ) -> std::result::Result<PulledImage, PullError> {
        let reference = source.reference().to_string();
        self.progress.report(&ProgressEvent::PullStarted {
            reference: reference.clone(),
        });
        let resolved = resolve_with(client, source, &self.auth).await?;
        let metadata = resolved.metadata;
        let image_existed = store.has(&metadata.manifest_digest).await?;
        self.progress.report(&ProgressEvent::ManifestResolved {
            manifest_digest: metadata.manifest_digest.to_string(),
            platform: metadata.source.platform().to_string(),
            layers: metadata.layers.len(),
            total_layer_bytes: metadata.total_layer_bytes(),
        });

        store
            .put_bytes(&metadata.manifest_digest, &resolved.manifest_bytes)
            .await?;
        store
            .put_bytes(&metadata.config_digest, &resolved.config_bytes)
            .await?;

        let pinned = source
            .reference()
            .clone_with_digest(metadata.manifest_digest.to_string());

        let total = metadata.layers.len();
        let builder = &self;
        let pinned = &pinned;
        // Clone the layer metadata into owned values for the futures.
        // A layer future must not borrow a map closure argument.
        let layers: Vec<(usize, LayerMetadata)> = metadata
            .layers
            .iter()
            .enumerate()
            .map(|(index, layer)| (index, layer.clone()))
            .collect();
        let futures = layers.into_iter().map(move |(index, layer)| {
            let client = client;
            let store = store;
            async move {
                builder
                    .fetch_layer(client, pinned, &layer, index, total, store)
                    .await
            }
        });
        let (downloaded, cached) = run_layer_futures_bounded(futures).await?;
        self.progress.report(&ProgressEvent::PullFinished {
            reference,
            manifest_digest: metadata.manifest_digest.to_string(),
            downloaded_layers: downloaded,
            cached_layers: cached,
            image_existed,
        });

        Ok(PulledImage {
            metadata,
            store: store.clone(),
        })
    }

    /// Fetch one layer into the store.
    ///
    /// The function reports a cached hit and skips the download. The function
    /// downloads the layer on a cache miss.
    async fn fetch_layer<C: RegistryClient>(
        &self,
        client: &C,
        reference: &Reference,
        layer: &LayerMetadata,
        index: usize,
        total: usize,
        store: &Store,
    ) -> std::result::Result<LayerOutcome, PullError> {
        if store.has(&layer.digest).await? {
            self.progress.report(&ProgressEvent::LayerCached {
                index,
                total,
                digest: layer.digest.to_string(),
                total_bytes: layer.size,
            });
            return Ok(LayerOutcome::Cached);
        }
        self.pull_layer(client, reference, layer, index, total, store)
            .await?;
        Ok(LayerOutcome::Downloaded)
    }

    /// Download one layer into the store.
    async fn pull_layer<C: RegistryClient>(
        &self,
        client: &C,
        reference: &Reference,
        layer: &LayerMetadata,
        index: usize,
        total: usize,
        store: &Store,
    ) -> std::result::Result<(), PullError> {
        let digest = layer.digest.to_string();
        self.progress.report(&ProgressEvent::LayerDownloadStarted {
            index,
            total,
            digest: digest.clone(),
            total_bytes: layer.size,
        });
        let started = Instant::now();
        let writer = CountingWriter::new(
            store.writer(&layer.digest),
            self.progress.clone(),
            index,
            total,
            digest.clone(),
            layer.size,
        );
        let mut writer = writer;
        if let Err(error) = pull_blob_with(client, reference, layer, &mut writer).await {
            let _ = writer.into_inner().abort().await;
            return Err(error.into());
        }
        writer.shutdown().await.map_err(PullError::Stream)?;
        self.progress.report(&ProgressEvent::LayerDownloaded {
            index,
            total,
            digest,
            total_bytes: layer.size,
            elapsed: started.elapsed(),
        });
        Ok(())
    }
}

impl Default for ImageBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// The outcome for one layer in a pull.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LayerOutcome {
    /// The pull downloaded the layer in this run.
    Downloaded,
    /// The layer was already in the store.
    Cached,
}

/// Run layer futures and count the outcomes.
///
/// The function keeps at most `MAX_LAYER_DOWNLOADS_IN_FLIGHT` futures in flight.
/// The function returns the downloaded count and the cached count.
/// The function returns the first error that a future reports.
/// The function drops the remaining futures on error.
/// A dropped future drops its layer writer without a shutdown call.
/// The store writer publishes an object only on a shutdown call.
/// # Errors
///
/// Returns the first error that a layer future reports.
async fn run_layer_futures_bounded<I, Fut>(
    layer_futures: I,
) -> std::result::Result<(usize, usize), PullError>
where
    I: IntoIterator<Item = Fut>,
    Fut: Future<Output = std::result::Result<LayerOutcome, PullError>>,
{
    let mut futures =
        futures_util::stream::iter(layer_futures).buffer_unordered(MAX_LAYER_DOWNLOADS_IN_FLIGHT);
    let mut downloaded = 0_usize;
    let mut cached = 0_usize;
    while let Some(outcome) = futures.next().await {
        match outcome? {
            LayerOutcome::Downloaded => downloaded += 1,
            LayerOutcome::Cached => cached += 1,
        }
    }
    Ok((downloaded, cached))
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
#[derive(Clone, Debug)]
pub struct PulledImage {
    metadata: ImageMetadata,
    store: Store,
}

impl PulledImage {
    /// Return the image metadata.
    #[must_use]
    pub fn metadata(&self) -> &ImageMetadata {
        &self.metadata
    }

    /// Return the store that holds the image content.
    #[must_use]
    pub fn store(&self) -> &Store {
        &self.store
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static>() {}
    assert_send_sync::<ImageBuilder>();
    assert_send_sync::<PulledImage>();
    assert_send_sync::<PullError>();
};

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{
        ImageBuilder, ImageSource, LayerOutcome, MAX_LAYER_DOWNLOADS_IN_FLIGHT, PullError,
        run_layer_futures_bounded,
    };
    use crate::Digest;
    use crate::platform::Platform;
    use crate::resolve::{ResolveError, seeded_fake_image};
    use cakwe_store::{Store, StoreError};
    use object_store::memory::InMemory;
    use oci_client::secrets::RegistryAuth;

    #[tokio::test]
    async fn the_bounded_runner_limits_flight_and_counts_outcomes()
    -> Result<(), Box<dyn std::error::Error>> {
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let make_in_flight = in_flight.clone();
        let make_max_in_flight = max_in_flight.clone();
        let make_started = started.clone();

        let futures = (0..10_usize).map(move |index| {
            let in_flight = make_in_flight.clone();
            let max_in_flight = make_max_in_flight.clone();
            let started = make_started.clone();
            async move {
                started.fetch_add(1, Ordering::SeqCst);
                let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                max_in_flight.fetch_max(now, Ordering::SeqCst);
                tokio::task::yield_now().await;
                in_flight.fetch_sub(1, Ordering::SeqCst);
                if index % 2 == 0 {
                    Ok(LayerOutcome::Downloaded)
                } else {
                    Ok(LayerOutcome::Cached)
                }
            }
        });
        let (downloaded, cached) = run_layer_futures_bounded(futures).await?;

        assert_eq!(
            (downloaded, cached),
            (5, 5),
            "the runner must count each outcome once"
        );
        assert_eq!(
            started.load(Ordering::SeqCst),
            10,
            "the runner must start each future"
        );
        assert_eq!(
            max_in_flight.load(Ordering::SeqCst),
            MAX_LAYER_DOWNLOADS_IN_FLIGHT,
            "the runner must reach the bound and not pass it"
        );
        Ok(())
    }

    #[tokio::test]
    async fn the_bounded_runner_stops_at_the_first_error() -> Result<(), Box<dyn std::error::Error>>
    {
        let started = Arc::new(AtomicUsize::new(0));
        let make_started = started.clone();

        let futures = (0..20_usize).map(move |index| {
            let started = make_started.clone();
            async move {
                started.fetch_add(1, Ordering::SeqCst);
                if index == 0 {
                    Err(PullError::Resolve(
                        crate::resolve::ResolveError::InvalidLayerSize {
                            digest: "sha256:layer".to_owned(),
                            size: "-1".to_owned(),
                        },
                    ))
                } else {
                    tokio::task::yield_now().await;
                    Ok(LayerOutcome::Downloaded)
                }
            }
        });
        let result = run_layer_futures_bounded(futures).await;

        assert!(
            matches!(
                result,
                Err(PullError::Resolve(
                    crate::resolve::ResolveError::InvalidLayerSize { .. }
                ))
            ),
            "the runner must return the first error"
        );
        assert!(
            started.load(Ordering::SeqCst) < 20,
            "the runner must not start each future after an error"
        );
        Ok(())
    }
    fn all_errors() -> Vec<PullError> {
        vec![
            PullError::Store(StoreError::NotFound {
                key: "key".to_owned(),
            }),
            PullError::Stream(std::io::Error::other("test failure")),
            PullError::Resolve(ResolveError::Registry(Box::new(
                oci_client::errors::OciDistributionError::GenericError(None),
            ))),
        ]
    }

    #[test]
    fn pull_codes_are_unique() {
        let errors = all_errors();
        assert_eq!(errors.len(), 3);
        let codes: std::collections::BTreeSet<_> = errors.iter().map(PullError::code).collect();
        assert_eq!(codes.len(), errors.len());
    }

    #[test]
    fn pull_messages_have_no_semicolon() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
        }
    }

    #[test]
    fn pull_messages_have_no_trailing_period() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.ends_with('.'),
                "the message must contain no trailing period: {message}"
            );
        }
    }

    #[test]
    fn stream_error_states_the_io_failure() {
        let error = PullError::Stream(std::io::Error::other("test failure"));
        assert_eq!(
            error.to_string(),
            "the image transfer stopped with an I/O error: test failure"
        );
        assert_eq!(error.code(), "image.stream");
    }

    fn offline_builder(
        store: Store,
    ) -> Result<(ImageBuilder, ImageSource, Store), Box<dyn std::error::Error>> {
        let source = ImageSource::parse("example.com/test/banner:latest", Platform::linux_amd64())?;
        let builder = ImageBuilder::new().platform(Platform::linux_amd64());
        Ok((builder, source, store))
    }

    #[tokio::test]
    async fn pull_skips_a_cached_layer_offline() -> Result<(), Box<dyn std::error::Error>> {
        let (fake, canned) = seeded_fake_image();
        let store = Store::new(InMemory::new());
        let layer_digest = Digest::parse(&canned.layer_digest)?;
        store.put_bytes(&layer_digest, &canned.layer_bytes).await?;
        let (builder, source, store) = offline_builder(store)?;
        let pulled = builder.pull_with(&fake, &source, &store).await?;
        assert_eq!(
            pulled.metadata().manifest_digest.to_string(),
            canned.manifest_digest
        );
        assert!(
            fake.blob_requests()
                .iter()
                .all(|(_reference, digest)| digest != &canned.layer_digest),
            "a cached layer must not be downloaded: {:?}",
            fake.blob_requests()
        );
        assert_eq!(
            pulled.store().get_bytes(&layer_digest).await?,
            Some(canned.layer_bytes.clone())
        );
        Ok(())
    }

    #[tokio::test]
    async fn pull_streamed_mismatch_publishes_nothing() -> Result<(), Box<dyn std::error::Error>> {
        let (mut fake, canned) = seeded_fake_image();
        fake.add_blob(&canned.layer_digest, b"wrong bytes".to_vec());
        let store = Store::new(InMemory::new());
        let layer_digest = Digest::parse(&canned.layer_digest)?;
        let (builder, source, store) = offline_builder(store)?;
        let error = builder.pull_with(&fake, &source, &store).await.err();
        assert!(matches!(
            error,
            Some(PullError::Resolve(ResolveError::Registry(_)))
        ));
        assert_eq!(store.get_bytes(&layer_digest).await?, None);
        Ok(())
    }

    #[tokio::test]
    async fn pull_pins_layer_requests_to_the_manifest_digest()
    -> Result<(), Box<dyn std::error::Error>> {
        let (fake, canned) = seeded_fake_image();
        let (builder, source, store) = offline_builder(Store::new(InMemory::new()))?;
        let pulled = builder.pull_with(&fake, &source, &store).await?;
        assert_eq!(pulled.metadata().layers.len(), 1);
        let requests = fake.blob_requests();
        assert!(
            !requests.is_empty(),
            "the pull must request the config and layer blobs"
        );
        assert!(
            requests
                .iter()
                .all(|(reference, _digest)| reference.contains(&canned.manifest_digest)),
            "every blob request must pin the manifest digest: {requests:?}"
        );
        assert!(
            requests
                .iter()
                .any(|(_reference, digest)| digest == &canned.config_digest)
        );
        assert!(
            requests
                .iter()
                .any(|(_reference, digest)| digest == &canned.layer_digest)
        );
        Ok(())
    }

    #[tokio::test]
    async fn pull_with_retries_after_a_failed_pull() -> Result<(), Box<dyn std::error::Error>> {
        // The public `pull` consumes the builder. A retry at this
        // internal seam constructs a new builder instead. The seam
        // itself borrows, so one builder can fail and then succeed.
        let (fake, canned) = seeded_fake_image();
        let (builder, source, store) = offline_builder(Store::new(InMemory::new()))?;
        fake.set_fail_manifests(true);
        assert!(builder.pull_with(&fake, &source, &store).await.is_err());
        fake.set_fail_manifests(false);
        let pulled = builder.pull_with(&fake, &source, &store).await?;
        assert_eq!(
            pulled.metadata().manifest_digest.to_string(),
            canned.manifest_digest
        );
        Ok(())
    }

    #[test]
    fn builder_debug_redacts_registry_auth() -> Result<(), Box<dyn std::error::Error>> {
        let (mut builder, _source, _store) = offline_builder(Store::new(InMemory::new()))?;
        builder = builder.auth(RegistryAuth::Basic(
            "user".to_owned(),
            "s3cr3t-value".to_owned(),
        ));
        let debug = format!("{builder:?}");
        assert!(
            !debug.contains("s3cr3t-value"),
            "debug output must redact the password: {debug}"
        );
        assert!(debug.contains("ImageBuilder"), "debug output: {debug}");
        Ok(())
    }

    #[test]
    fn the_new_builder_holds_the_default_values() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let first_reports = Arc::new(AtomicUsize::new(0));
        let second_reports = Arc::new(AtomicUsize::new(0));
        let first_sink = {
            let count = first_reports.clone();
            cakwe_progress::Progress::from_closure(move |_event| {
                count.fetch_add(1, Ordering::SeqCst);
            })
        };
        let second_sink = {
            let count = second_reports.clone();
            cakwe_progress::Progress::from_closure(move |_event| {
                count.fetch_add(1, Ordering::SeqCst);
            })
        };
        let builder = ImageBuilder::new()
            .auth(RegistryAuth::Basic(
                "user".to_owned(),
                "first-secret".to_owned(),
            ))
            .auth(RegistryAuth::Anonymous)
            .progress(first_sink)
            .progress(second_sink);
        assert_eq!(builder.platform, Platform::guest());
        assert!(
            matches!(builder.auth, RegistryAuth::Anonymous),
            "the last auth call wins"
        );
        let _client = builder.resolver.client();
        builder
            .progress
            .report(&cakwe_progress::ProgressEvent::PullStarted {
                reference: "test".to_owned(),
            });
        assert_eq!(
            first_reports.load(Ordering::SeqCst),
            0,
            "the first progress sink loses"
        );
        assert_eq!(
            second_reports.load(Ordering::SeqCst),
            1,
            "the last progress sink wins"
        );
    }

    #[test]
    fn the_last_platform_call_wins() {
        let builder = ImageBuilder::new()
            .platform(Platform::linux_amd64())
            .platform(Platform::guest());
        assert_eq!(builder.platform, Platform::guest());
    }

    #[tokio::test]
    async fn pull_rejects_an_invalid_reference() -> Result<(), Box<dyn std::error::Error>> {
        let result = ImageBuilder::new()
            .pull(" ", Store::new(InMemory::new()))
            .await;
        assert!(
            matches!(result, Err(PullError::Resolve(_))),
            "an invalid reference must fail: {result:?}"
        );
        Ok(())
    }
}
