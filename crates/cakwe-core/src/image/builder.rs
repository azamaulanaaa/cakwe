//! Building an image into the object store.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;

use crate::store::{Digest, Store};
use cakwe_progress::{Progress, ProgressEvent, ProgressThrottle};
use oci_client::Reference;
use oci_client::secrets::RegistryAuth;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use crate::store::StoreError;

use crate::image::metadata::{ImageMetadata, ImageSource, LayerMetadata};
use crate::image::platform::Platform;
use crate::image::resolve::{RegistryClient, ResolveError, Resolver, pull_blob_with, resolve_with};

/// The default number of layer downloads in flight for one pull.
///
/// The pull uses one resolver and one store for all layer futures.
/// Each in-flight layer buffers up to 10 MiB in its store writer and
/// holds up to [`DEFAULT_PARTS_PER_LAYER`] part uploads in flight.
/// Four layers therefore buffer about 40 MiB before part data.
pub const DEFAULT_LAYER_DOWNLOADS_IN_FLIGHT: usize = 4;

/// The default number of parts one layer writer uploads at one time.
///
/// The value matches the `object_store` buffered writer default.
pub const DEFAULT_PARTS_PER_LAYER: usize = 8;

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
/// the builder. One builder instance cannot pull twice. Clone the
/// builder before the pull to pull twice.
/// The `new` value starts with the default values.
#[derive(Clone)]
pub struct ImageBuilder {
    platform: Platform,
    auth: RegistryAuth,
    resolver: Resolver,
    progress: Progress,
    layer_bound: usize,
    download_budget: Option<Arc<Semaphore>>,
    part_budget: Option<Arc<Semaphore>>,
    parts_per_layer: usize,
    dedup: Option<Arc<LayerDedup>>,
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
            layer_bound: DEFAULT_LAYER_DOWNLOADS_IN_FLIGHT,
            download_budget: None,
            part_budget: None,
            parts_per_layer: DEFAULT_PARTS_PER_LAYER,
            dedup: None,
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

    /// Set the layer download bound for this pull.
    ///
    /// The bound caps the layer futures in flight in this pull. The
    /// default is [`DEFAULT_LAYER_DOWNLOADS_IN_FLIGHT`]. A value of zero
    /// clamps to one. Each in-flight layer buffers up to 10 MiB in its
    /// store writer. The last call wins.
    pub fn layer_bound(mut self, bound: usize) -> Self {
        self.layer_bound = bound;
        self
    }

    /// Set the shared download budget for this pull.
    ///
    /// One permit gates one layer transfer. The budget spans every pull
    /// that shares it. The default holds no shared bound. The last call
    /// wins.
    pub fn download_budget(mut self, budget: Arc<Semaphore>) -> Self {
        self.download_budget = Some(budget);
        self
    }

    /// Set the shared part budget for this pull.
    ///
    /// One layer transfer holds `parts_per_layer` permits. The budget
    /// spans every pull that shares it. The budget must hold at least
    /// `parts_per_layer` permits. A smaller budget waits forever. The
    /// default holds no shared bound. The last call wins.
    pub fn part_budget(mut self, budget: Arc<Semaphore>) -> Self {
        self.part_budget = Some(budget);
        self
    }

    /// Set the part upload count for one layer writer.
    ///
    /// The default is [`DEFAULT_PARTS_PER_LAYER`]. A value of zero
    /// clamps to one. The last call wins.
    pub fn parts_per_layer(mut self, parts: usize) -> Self {
        self.parts_per_layer = parts;
        self
    }

    /// Set the shared layer dedup map for this pull.
    ///
    /// Concurrent pulls that share the map download each digest once.
    /// The default holds no dedup map. The last call wins.
    pub fn layer_dedup(mut self, dedup: Arc<LayerDedup>) -> Self {
        self.dedup = Some(dedup);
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
    async fn pull_with<C: RegistryClient + Clone + 'static>(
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
        // Each layer task owns its builder clone, its client clone, its
        // pinned reference, its layer metadata, and its store handle.
        // Digest work therefore spreads across runtime workers.
        let mut futures = Vec::with_capacity(metadata.layers.len());
        for (index, layer) in metadata.layers.iter().enumerate() {
            let builder = self.clone();
            let client = client.clone();
            let pinned = pinned.clone();
            let layer = layer.clone();
            let store = store.clone();
            futures.push(async move {
                builder
                    .fetch_layer(&client, &pinned, &layer, index, total, &store)
                    .await
            });
        }
        let (downloaded, cached) = run_layer_futures_bounded(futures, self.layer_bound).await?;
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
    /// downloads the layer on a cache miss. With a dedup map, one leader
    /// downloads each digest and the waiters take the cached outcome.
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
            self.report_cached(layer, index, total);
            return Ok(LayerOutcome::Cached);
        }
        match &self.dedup {
            None => {
                self.download_miss(client, reference, layer, index, total, store)
                    .await
            }
            // The leader downloads the layer. A waiter wakes when the
            // leader finishes and then takes the cached outcome. A failed
            // leader lets one waiter retry as the next leader.
            Some(dedup) => loop {
                if store.has(&layer.digest).await? {
                    self.report_cached(layer, index, total);
                    return Ok(LayerOutcome::Cached);
                }
                match dedup.enter(&layer.digest) {
                    LayerRole::Leader(guard) => {
                        let outcome = self
                            .download_miss(client, reference, layer, index, total, store)
                            .await;
                        drop(guard);
                        return outcome;
                    }
                    LayerRole::Waiter(mut receiver) => {
                        let _ = receiver.changed().await;
                    }
                }
            },
        }
    }

    /// Report one cached layer hit.
    fn report_cached(&self, layer: &LayerMetadata, index: usize, total: usize) {
        self.progress.report(&ProgressEvent::LayerCached {
            index,
            total,
            digest: layer.digest.to_string(),
            total_bytes: layer.size,
        });
    }

    /// Download one cache-missing layer under the shared budgets.
    ///
    /// The transfer holds one download permit and `parts_per_layer`
    /// part permits. The permits release when the transfer ends.
    async fn download_miss<C: RegistryClient>(
        &self,
        client: &C,
        reference: &Reference,
        layer: &LayerMetadata,
        index: usize,
        total: usize,
        store: &Store,
    ) -> std::result::Result<LayerOutcome, PullError> {
        let _download = self.permit_download().await?;
        let _parts = self.permit_parts().await?;
        self.pull_layer(client, reference, layer, index, total, store)
            .await?;
        Ok(LayerOutcome::Downloaded)
    }

    /// Acquire one shared download permit, if the budget exists.
    async fn permit_download(
        &self,
    ) -> std::result::Result<Option<OwnedSemaphorePermit>, PullError> {
        match &self.download_budget {
            None => Ok(None),
            Some(budget) => budget.clone().acquire_owned().await.map(Some).map_err(|_| {
                PullError::Stream(std::io::Error::other("the pull download budget is closed"))
            }),
        }
    }

    /// Acquire the part permits for one layer transfer.
    async fn permit_parts(&self) -> std::result::Result<Option<OwnedSemaphorePermit>, PullError> {
        match &self.part_budget {
            None => Ok(None),
            Some(budget) => budget
                .clone()
                .acquire_many_owned(u32::try_from(self.parts_per_layer.max(1)).unwrap_or(u32::MAX))
                .await
                .map(Some)
                .map_err(|_| {
                    PullError::Stream(std::io::Error::other("the pull part budget is closed"))
                }),
        }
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
            store.writer_with_concurrency(&layer.digest, self.parts_per_layer),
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

/// In-flight layer downloads, shared across pulls.
///
/// One leader downloads each digest. Waiters take the cached outcome
/// after the leader finishes. A failed leader wakes one waiter as the
/// next leader.
#[derive(Debug, Default)]
pub struct LayerDedup {
    in_flight: Mutex<HashMap<Digest, watch::Sender<bool>>>,
}

impl LayerDedup {
    /// Create an empty dedup map.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enter the download for `digest` as leader or waiter.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal; a poisoned dedup map must not run two leaders"
    )]
    pub(crate) fn enter(self: &Arc<Self>, digest: &Digest) -> LayerRole {
        let mut guard = self.in_flight.lock().expect("layer dedup lock poisoned");
        if let Some(sender) = guard.get(digest) {
            return LayerRole::Waiter(sender.subscribe());
        }
        let (sender, _) = watch::channel(false);
        guard.insert(digest.clone(), sender.clone());
        LayerRole::Leader(LayerGuard {
            dedup: self.clone(),
            digest: digest.clone(),
            sender,
        })
    }
}

/// The role of one caller for one layer digest.
pub(crate) enum LayerRole {
    /// This caller downloads the layer.
    Leader(LayerGuard),
    /// Another caller downloads the layer. Wait for its outcome.
    Waiter(watch::Receiver<bool>),
}

/// The leader record for one layer download.
///
/// Drop removes the map entry and wakes the waiters.
pub(crate) struct LayerGuard {
    dedup: Arc<LayerDedup>,
    digest: Digest,
    sender: watch::Sender<bool>,
}

impl Drop for LayerGuard {
    fn drop(&mut self) {
        // Drop must not panic. Recover a poisoned lock here.
        let mut guard = self
            .dedup
            .in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.remove(&self.digest);
        let _ = self.sender.send(true);
    }
}

/// Run layer futures on spawned tasks and count the outcomes.
///
/// The function keeps at most `bound` futures in flight. A value of
/// zero clamps to one. The function returns the downloaded count and
/// the cached count. The function returns the first error that a
/// future reports. On error the function aborts every spawned sibling
/// and awaits the set, so no writer outlives the pull. A dropped
/// writer publishes nothing. The store writer publishes an object
/// only on a shutdown call.
/// # Errors
///
/// Returns the first error that a layer future reports.
async fn run_layer_futures_bounded<I, Fut>(
    layer_futures: I,
    bound: usize,
) -> std::result::Result<(usize, usize), PullError>
where
    I: IntoIterator<Item = Fut>,
    Fut: Future<Output = std::result::Result<LayerOutcome, PullError>> + Send + 'static,
{
    let bound = bound.max(1);
    let mut pending = layer_futures.into_iter();
    let mut set = tokio::task::JoinSet::new();
    let mut downloaded = 0_usize;
    let mut cached = 0_usize;
    let mut active = 0_usize;

    while active < bound {
        match pending.next() {
            Some(future) => {
                set.spawn(future);
                active += 1;
            }
            None => break,
        }
    }

    while let Some(joined) = set.join_next().await {
        active -= 1;
        let outcome = match joined {
            Ok(outcome) => outcome,
            Err(error) => {
                set.abort_all();
                while set.join_next().await.is_some() {}
                return Err(PullError::Stream(std::io::Error::other(error)));
            }
        };
        match outcome {
            Ok(LayerOutcome::Downloaded) => downloaded += 1,
            Ok(LayerOutcome::Cached) => cached += 1,
            Err(error) => {
                set.abort_all();
                while set.join_next().await.is_some() {}
                return Err(error);
            }
        }
        if active < bound
            && let Some(future) = pending.next()
        {
            set.spawn(future);
            active += 1;
        }
    }
    Ok((downloaded, cached))
}

/// A writer that reports accepted byte progress through a throttle.
///
/// The wrapper counts bytes only. It does not change the bytes.
/// It reports progress through a [`ProgressThrottle`] with the default
/// 16 MiB byte step and one second time step. It reports one final
/// event at the layer size. A zero-byte layer reports the final event
/// after a successful shutdown. It reports no event after the final
/// event. The reported values increase strictly.
struct CountingWriter<W> {
    inner: W,
    progress: Progress,
    index: usize,
    total: usize,
    digest: String,
    total_bytes: u64,
    done_bytes: u64,
    last_reported: u64,
    final_reported: bool,
    throttle: ProgressThrottle,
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
        Self::with_throttle(
            inner,
            progress,
            index,
            total,
            digest,
            total_bytes,
            ProgressThrottle::new(),
        )
    }

    /// Create a counting writer with one progress throttle.
    fn with_throttle(
        inner: W,
        progress: Progress,
        index: usize,
        total: usize,
        digest: String,
        total_bytes: u64,
        throttle: ProgressThrottle,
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
            final_reported: false,
            throttle,
        }
    }

    /// Return the inner writer.
    fn into_inner(self) -> W {
        self.inner
    }

    /// Report progress when the throttle is due or the end is reached.
    fn report_if_due(&mut self) {
        if self.final_reported {
            return;
        }
        if self.total_bytes > 0 && self.done_bytes >= self.total_bytes {
            self.report_final(self.total_bytes);
            return;
        }
        if self.done_bytes <= self.last_reported {
            return;
        }
        if !self.throttle.should_report(self.done_bytes) {
            return;
        }
        self.last_reported = self.done_bytes;
        self.report_event(self.done_bytes);
    }

    /// Report the final event at most one time.
    fn report_final(&mut self, done_bytes: u64) {
        if self.final_reported {
            return;
        }
        self.final_reported = true;
        let done_bytes = done_bytes.max(self.last_reported);
        self.last_reported = done_bytes;
        self.report_event(done_bytes);
    }

    /// Send one progress event at `done_bytes`.
    fn report_event(&self, done_bytes: u64) {
        self.progress.report(&ProgressEvent::LayerDownloadProgress {
            index: self.index,
            total: self.total,
            digest: self.digest.clone(),
            done_bytes,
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
                if writer.total_bytes > 0 {
                    writer.report_if_due();
                }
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
        let writer = self.as_mut().get_mut();
        match Pin::new(&mut writer.inner).poll_shutdown(context) {
            Poll::Ready(Ok(())) => {
                if writer.total_bytes == 0 {
                    writer.report_final(0);
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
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
        DEFAULT_LAYER_DOWNLOADS_IN_FLIGHT, ImageBuilder, ImageSource, LayerDedup, LayerOutcome,
        PullError, run_layer_futures_bounded,
    };
    use crate::Digest;
    use crate::image::platform::Platform;
    use crate::image::resolve::{FakeRegistryClient, ResolveError, seeded_fake_image};
    use crate::store::{Store, StoreError};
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
        let (downloaded, cached) =
            run_layer_futures_bounded(futures, DEFAULT_LAYER_DOWNLOADS_IN_FLIGHT).await?;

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
            DEFAULT_LAYER_DOWNLOADS_IN_FLIGHT,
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
                        crate::image::resolve::ResolveError::InvalidLayerSize {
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
        let result = run_layer_futures_bounded(futures, DEFAULT_LAYER_DOWNLOADS_IN_FLIGHT).await;

        assert!(
            matches!(
                result,
                Err(PullError::Resolve(
                    crate::image::resolve::ResolveError::InvalidLayerSize { .. }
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
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_runner_spreads_layer_work_across_worker_threads()
    -> Result<(), Box<dyn std::error::Error>> {
        let threads = Arc::new(std::sync::Mutex::new(Vec::new()));
        let futures = (0..8_usize).map(|_index| {
            let threads = threads.clone();
            async move {
                if let Ok(mut list) = threads.lock() {
                    list.push(std::thread::current().id());
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                Ok(LayerOutcome::Downloaded)
            }
        });

        let (downloaded, cached) = run_layer_futures_bounded(futures, 4).await?;

        assert_eq!((downloaded, cached), (8, 0));
        let distinct: std::collections::HashSet<std::thread::ThreadId> = threads
            .lock()
            .map(|list| list.iter().copied().collect())
            .unwrap_or_default();
        assert!(
            distinct.len() >= 2,
            "layer work must spread across workers: {distinct:?}"
        );
        Ok(())
    }

    /// Count layer futures that started and have not dropped yet.
    struct AliveGuard(Arc<AtomicUsize>);

    impl AliveGuard {
        fn new(counter: Arc<AtomicUsize>) -> Self {
            counter.fetch_add(1, Ordering::SeqCst);
            Self(counter)
        }
    }

    impl Drop for AliveGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_runner_aborts_and_awaits_siblings_on_error()
    -> Result<(), Box<dyn std::error::Error>> {
        let alive = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let make_alive = alive.clone();
        let make_started = started.clone();

        let futures = (0..6_usize).map(move |index| {
            let alive = make_alive.clone();
            let started = make_started.clone();
            async move {
                started.fetch_add(1, Ordering::SeqCst);
                let _guard = AliveGuard::new(alive);
                if index == 2 {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    Err(PullError::Stream(std::io::Error::other("boom")))
                } else {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    Ok(LayerOutcome::Downloaded)
                }
            }
        });
        let started_at = std::time::Instant::now();
        let result = run_layer_futures_bounded(futures, 4).await;

        assert!(result.is_err(), "the runner must return the sibling error");
        assert!(
            started_at.elapsed() < std::time::Duration::from_millis(400),
            "the runner must abort siblings instead of waiting for them"
        );
        assert_eq!(
            alive.load(Ordering::SeqCst),
            0,
            "every started sibling must drop before the runner returns"
        );
        assert!(
            started.load(Ordering::SeqCst) < 6,
            "the runner must not start each future after an error"
        );
        Ok(())
    }

    /// Build a fake registry image with uniform layers.
    ///
    /// Return the fake client and the layer digest texts in order.
    fn multi_layer_fake(layers: usize, layer_size: usize) -> (FakeRegistryClient, Vec<String>) {
        fake_with_layer_sizes(&vec![layer_size; layers], None)
    }

    /// Build a fake registry image with one size per layer.
    ///
    /// Set `corrupt` to the index of a layer whose seeded bytes hold the
    /// wrong content. Return the fake client and the layer digest texts.
    fn fake_with_layer_sizes(
        sizes: &[usize],
        corrupt: Option<usize>,
    ) -> (FakeRegistryClient, Vec<String>) {
        let mut fake = FakeRegistryClient::new();
        let mut layer_digests = Vec::new();
        let mut descriptors = String::new();
        let mut diff_ids = String::new();
        for (index, &layer_size) in sizes.iter().enumerate() {
            let fill = u8::try_from(index).unwrap_or(0).wrapping_add(b'a');
            let bytes = vec![fill; layer_size];
            let digest = Digest::hash_bytes(&bytes).to_string();
            layer_digests.push(digest.clone());
            if corrupt == Some(index) {
                fake.add_blob(&digest, b"wrong bytes".to_vec());
            } else {
                fake.add_blob(&digest, bytes);
            }
            if index > 0 {
                descriptors.push(',');
                diff_ids.push(',');
            }
            descriptors.push_str(&format!(
                r#"{{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"{digest}","size":{layer_size}}}"#
            ));
            let diff_id = Digest::hash_bytes(format!("diff-{index}").as_bytes()).to_string();
            diff_ids.push_str(&format!(r#""{diff_id}""#));
        }
        let config_bytes = format!(
            r#"{{"architecture":"amd64","os":"linux","config":{{}},"rootfs":{{"type":"layers","diff_ids":[{diff_ids}]}}}}"#
        )
        .into_bytes();
        let config_digest = Digest::hash_bytes(&config_bytes).to_string();
        fake.add_blob(&config_digest, config_bytes.clone());
        let manifest_bytes = format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{config_digest}","size":{}}},"layers":[{descriptors}]}}"#,
            config_bytes.len()
        )
        .into_bytes();
        let manifest_digest = Digest::hash_bytes(&manifest_bytes).to_string();
        let index_bytes = format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{manifest_digest}","size":{},"platform":{{"os":"linux","architecture":"amd64"}}}}]}}"#,
            manifest_bytes.len()
        )
        .into_bytes();
        let index_digest = Digest::hash_bytes(&index_bytes).to_string();
        fake.add_manifest("example.com/test/banner:latest", index_bytes, index_digest);
        fake.add_manifest(&manifest_digest, manifest_bytes, manifest_digest.clone());
        (fake, layer_digests)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pull_download_budget_caps_concurrent_blob_fetches()
    -> Result<(), Box<dyn std::error::Error>> {
        let (fake, _digests) = multi_layer_fake(6, 4096);
        let fake = Arc::new(fake);
        fake.set_blob_delay(std::time::Duration::from_millis(25));
        let downloads = Arc::new(tokio::sync::Semaphore::new(2));
        let (builder, source, store) = offline_builder(Store::new(InMemory::new()))?;
        let builder = builder.layer_bound(8).download_budget(downloads);

        builder.pull_with(&fake, &source, &store).await?;

        assert_eq!(
            fake.max_blobs_in_flight(),
            2,
            "concurrent blob fetches must reach but not pass the download budget"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pull_part_budget_caps_concurrent_blob_fetches()
    -> Result<(), Box<dyn std::error::Error>> {
        let (fake, _digests) = multi_layer_fake(6, 4096);
        let fake = Arc::new(fake);
        fake.set_blob_delay(std::time::Duration::from_millis(25));
        let downloads = Arc::new(tokio::sync::Semaphore::new(8));
        let parts = Arc::new(tokio::sync::Semaphore::new(2));
        let (builder, source, store) = offline_builder(Store::new(InMemory::new()))?;
        let builder = builder
            .layer_bound(8)
            .download_budget(downloads)
            .part_budget(parts)
            .parts_per_layer(2);

        builder.pull_with(&fake, &source, &store).await?;

        assert_eq!(
            fake.max_blobs_in_flight(),
            1,
            "two part permits at two per layer allow one transfer at a time"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_pulls_download_each_layer_once() -> Result<(), Box<dyn std::error::Error>> {
        let (fake, digests) = multi_layer_fake(3, 1024);
        let fake = Arc::new(fake);
        fake.set_blob_delay(std::time::Duration::from_millis(10));
        let dedup = Arc::new(LayerDedup::new());
        let (builder, source, store) = offline_builder(Store::new(InMemory::new()))?;
        let builder = builder.layer_dedup(dedup);
        let shared_store = store.clone();

        let (first, second) = tokio::join!(
            builder.pull_with(&fake, &source, &store),
            builder.pull_with(&fake, &source, &shared_store),
        );
        first?;
        second?;

        for digest in &digests {
            let count = fake
                .blob_requests()
                .iter()
                .filter(|(_reference, request_digest)| request_digest == digest)
                .count();
            assert_eq!(count, 1, "layer {digest} must transfer once");
        }
        Ok(())
    }

    #[tokio::test]
    async fn pull_failure_leaves_no_partial_layer() -> Result<(), Box<dyn std::error::Error>> {
        let (fake, digests) = multi_layer_fake(3, 4096);
        let mut fake = fake;
        fake.add_blob(&digests[1], b"wrong".to_vec());
        let fake = Arc::new(fake);
        let (builder, source, store) = offline_builder(Store::new(InMemory::new()))?;

        let error = builder.pull_with(&fake, &source, &store).await.err();

        assert!(error.is_some(), "the pull must fail");
        let failed = Digest::parse(&digests[1])?;
        assert_eq!(
            store.get_bytes(&failed).await?,
            None,
            "the failed layer must publish nothing"
        );
        Ok(())
    }

    /// Multipart upload counters for one counting store.
    #[derive(Debug, Default)]
    struct CountingStats {
        uploads_started: AtomicUsize,
        uploads_completed: AtomicUsize,
        uploads_aborted: AtomicUsize,
        uploads_dropped: AtomicUsize,
        active_uploads: AtomicUsize,
        parts: AtomicUsize,
    }

    /// An in-memory store wrapper that counts multipart uploads.
    #[derive(Debug)]
    struct CountingStore {
        inner: InMemory,
        stats: Arc<CountingStats>,
    }

    impl std::fmt::Display for CountingStore {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            std::fmt::Display::fmt(&self.inner, formatter)
        }
    }

    #[async_trait::async_trait]
    impl object_store::ObjectStore for CountingStore {
        async fn put_opts(
            &self,
            location: &object_store::path::Path,
            payload: object_store::PutPayload,
            opts: object_store::PutOptions,
        ) -> object_store::Result<object_store::PutResult> {
            self.inner.put_opts(location, payload, opts).await
        }

        async fn put_multipart_opts(
            &self,
            location: &object_store::path::Path,
            opts: object_store::PutMultipartOptions,
        ) -> object_store::Result<Box<dyn object_store::MultipartUpload>> {
            self.stats.uploads_started.fetch_add(1, Ordering::SeqCst);
            self.stats.active_uploads.fetch_add(1, Ordering::SeqCst);
            let upload = self.inner.put_multipart_opts(location, opts).await?;
            Ok(Box::new(CountingUpload {
                inner: upload,
                stats: self.stats.clone(),
                settled: false,
            }))
        }

        async fn get_opts(
            &self,
            location: &object_store::path::Path,
            options: object_store::GetOptions,
        ) -> object_store::Result<object_store::GetResult> {
            self.inner.get_opts(location, options).await
        }

        async fn get_ranges(
            &self,
            location: &object_store::path::Path,
            ranges: &[std::ops::Range<u64>],
        ) -> object_store::Result<Vec<bytes::Bytes>> {
            self.inner.get_ranges(location, ranges).await
        }

        fn delete_stream(
            &self,
            locations: futures_util::stream::BoxStream<
                'static,
                object_store::Result<object_store::path::Path>,
            >,
        ) -> futures_util::stream::BoxStream<'static, object_store::Result<object_store::path::Path>>
        {
            self.inner.delete_stream(locations)
        }

        fn list(
            &self,
            prefix: Option<&object_store::path::Path>,
        ) -> futures_util::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
        {
            self.inner.list(prefix)
        }

        async fn list_with_delimiter(
            &self,
            prefix: Option<&object_store::path::Path>,
        ) -> object_store::Result<object_store::ListResult> {
            self.inner.list_with_delimiter(prefix).await
        }

        async fn copy_opts(
            &self,
            from: &object_store::path::Path,
            to: &object_store::path::Path,
            options: object_store::CopyOptions,
        ) -> object_store::Result<()> {
            self.inner.copy_opts(from, to, options).await
        }
    }

    /// One multipart upload that settles its counters exactly once.
    struct CountingUpload {
        inner: Box<dyn object_store::MultipartUpload>,
        stats: Arc<CountingStats>,
        settled: bool,
    }

    impl CountingUpload {
        /// Settle the active count on the first terminal call.
        fn settle(&mut self) {
            if !self.settled {
                self.settled = true;
                self.stats.active_uploads.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    impl std::fmt::Debug for CountingUpload {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter
                .debug_struct("CountingUpload")
                .finish_non_exhaustive()
        }
    }

    impl Drop for CountingUpload {
        fn drop(&mut self) {
            if !self.settled {
                self.stats.uploads_dropped.fetch_add(1, Ordering::SeqCst);
            }
            self.settle();
        }
    }

    #[async_trait::async_trait]
    impl object_store::MultipartUpload for CountingUpload {
        fn put_part(&mut self, data: object_store::PutPayload) -> object_store::UploadPart {
            self.stats.parts.fetch_add(1, Ordering::SeqCst);
            self.inner.put_part(data)
        }

        async fn complete(&mut self) -> object_store::Result<object_store::PutResult> {
            let result = self.inner.complete().await;
            self.settle();
            self.stats.uploads_completed.fetch_add(1, Ordering::SeqCst);
            result
        }

        async fn abort(&mut self) -> object_store::Result<()> {
            let result = self.inner.abort().await;
            self.settle();
            self.stats.uploads_aborted.fetch_add(1, Ordering::SeqCst);
            result
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sibling_failure_aborts_started_multipart_uploads()
    -> Result<(), Box<dyn std::error::Error>> {
        // Two layers cross the 10 MiB writer capacity and stream as
        // multipart uploads. The middle layer fails its hash check.
        let big = 12 * 1024 * 1024;
        let (fake, digests) = fake_with_layer_sizes(&[big, 13, big], Some(1));
        let fake = Arc::new(fake);
        let stats = Arc::new(CountingStats::default());
        let counting = CountingStore {
            inner: InMemory::new(),
            stats: stats.clone(),
        };
        let (builder, source, store) = offline_builder(Store::new(counting))?;

        let error = builder.pull_with(&fake, &source, &store).await.err();
        assert!(error.is_some(), "the pull must fail on the bad layer");

        // Writer aborts run on spawned tasks. Wait for them to land.
        for _ in 0..200 {
            if stats.active_uploads.load(Ordering::SeqCst) == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        let started = stats.uploads_started.load(Ordering::SeqCst);
        let aborted = stats.uploads_aborted.load(Ordering::SeqCst);
        let completed = stats.uploads_completed.load(Ordering::SeqCst);
        let dropped = stats.uploads_dropped.load(Ordering::SeqCst);
        assert_eq!(
            stats.active_uploads.load(Ordering::SeqCst),
            0,
            "no upload stays active"
        );
        // A sibling caught before its shutdown aborts through the drop
        // guard. A sibling caught inside shutdown settles by drop: the
        // buffered writer cannot abort a flushing upload. Either way no
        // upload stays active and nothing partial publishes.
        assert_eq!(
            started,
            aborted + completed + dropped,
            "every started upload settles by abort, completion, or shutdown drop"
        );
        assert!(
            aborted + dropped >= 1,
            "sibling cleanup must run: started={started} aborted={aborted} completed={completed} dropped={dropped}"
        );
        let failed = Digest::parse(&digests[1])?;
        assert_eq!(
            store.get_bytes(&failed).await?,
            None,
            "the failed layer publishes nothing"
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
        let fake = Arc::new(fake);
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
        let fake = Arc::new(fake);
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
        let fake = Arc::new(fake);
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
        let fake = Arc::new(fake);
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
    #[expect(
        clippy::expect_used,
        reason = "the test event lock is not poisoned by the test thread"
    )]
    fn layer_download_progress_throttles_and_keeps_the_final_total() {
        use std::pin::Pin;
        use std::sync::{Arc, Mutex};
        use std::task::{Context, Poll, Waker};

        use tokio::io::AsyncWrite;

        let events = Arc::new(Mutex::new(Vec::new()));
        let recorded = events.clone();
        let progress = cakwe_progress::Progress::from_closure(move |event| {
            if let Ok(mut list) = recorded.lock() {
                list.push(event.clone());
            }
        });
        let total = 20 * 1024 * 1024_u64;
        let mut writer = super::CountingWriter::with_throttle(
            tokio::io::sink(),
            progress,
            0,
            1,
            "sha256:test".to_owned(),
            total,
            cakwe_progress::ProgressThrottle::with_steps(
                cakwe_progress::PROGRESS_STEP_BYTES,
                std::time::Duration::from_secs(3600),
            ),
        );
        let waker = Waker::noop();
        let mut context = Context::from_waker(waker);
        let chunk = vec![0_u8; 1024 * 1024];
        for _ in 0..20 {
            match Pin::new(&mut writer).poll_write(&mut context, &chunk) {
                Poll::Ready(Ok(count)) => assert_eq!(count, chunk.len()),
                other => {
                    assert!(
                        matches!(other, Poll::Ready(Ok(_))),
                        "the sink write must complete at once"
                    );
                }
            }
        }
        let _sink = writer.into_inner();

        let events = events.lock().expect("the test event lock stays valid");
        let done: Vec<u64> = events
            .iter()
            .filter_map(|event| match event {
                cakwe_progress::ProgressEvent::LayerDownloadProgress { done_bytes, .. } => {
                    Some(*done_bytes)
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            done,
            [16 * 1024 * 1024, total],
            "20 MiB must report at the 16 MiB step and at the total"
        );
    }

    #[test]
    fn layer_download_progress_reports_one_final_event_for_over_total_and_zero_total() {
        use std::pin::Pin;
        use std::sync::{Arc, Mutex};
        use std::task::{Context, Poll, Waker};

        use tokio::io::AsyncWrite;

        let collect = |data: &[u8], total: u64| -> Vec<(u64, u64)> {
            let events = Arc::new(Mutex::new(Vec::new()));
            let recorded = events.clone();
            let progress = cakwe_progress::Progress::from_closure(move |event| {
                if let Ok(mut list) = recorded.lock() {
                    list.push(event.clone());
                }
            });
            let mut writer = super::CountingWriter::with_throttle(
                tokio::io::sink(),
                progress,
                0,
                1,
                "sha256:test".to_owned(),
                total,
                cakwe_progress::ProgressThrottle::with_steps(
                    4,
                    std::time::Duration::from_secs(3600),
                ),
            );
            let waker = Waker::noop();
            let mut context = Context::from_waker(waker);
            for chunk in data.chunks(2) {
                match Pin::new(&mut writer).poll_write(&mut context, chunk) {
                    Poll::Ready(Ok(count)) => assert_eq!(count, chunk.len()),
                    other => {
                        assert!(
                            matches!(other, Poll::Ready(Ok(_))),
                            "the sink write must complete at once"
                        );
                    }
                }
            }
            match Pin::new(&mut writer).poll_shutdown(&mut context) {
                Poll::Ready(Ok(())) => {}
                other => {
                    assert!(
                        matches!(other, Poll::Ready(Ok(()))),
                        "the sink shutdown must complete at once"
                    );
                }
            }
            let _sink = writer.into_inner();
            let events = match events.lock() {
                Ok(events) => events,
                Err(_) => return Vec::new(),
            };
            events
                .iter()
                .filter_map(|event| match event {
                    cakwe_progress::ProgressEvent::LayerDownloadProgress {
                        done_bytes,
                        total_bytes,
                        ..
                    } => Some((*done_bytes, *total_bytes)),
                    _ => None,
                })
                .collect()
        };

        assert_eq!(
            collect(&[0_u8; 13], 10),
            [(4, 10), (8, 10), (10, 10)],
            "over-total data must report the declared total one time"
        );
        assert_eq!(
            collect(&[], 0),
            [(0, 0)],
            "a zero-byte layer must report one final event at zero after shutdown"
        );
    }

    #[test]
    fn layer_download_progress_omits_the_zero_total_final_event_on_shutdown_failure() {
        use std::pin::Pin;
        use std::sync::{Arc, Mutex};
        use std::task::{Context, Poll, Waker};

        use tokio::io::AsyncWrite;

        struct FailingShutdown;

        impl AsyncWrite for FailingShutdown {
            fn poll_write(
                self: Pin<&mut Self>,
                _context: &mut Context<'_>,
                buffer: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Ready(Ok(buffer.len()))
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _context: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _context: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Err(std::io::Error::other("injected shutdown failure")))
            }
        }

        let events = Arc::new(Mutex::new(Vec::new()));
        let recorded = events.clone();
        let progress = cakwe_progress::Progress::from_closure(move |event| {
            if let Ok(mut list) = recorded.lock() {
                list.push(event.clone());
            }
        });
        let mut writer = super::CountingWriter::with_throttle(
            FailingShutdown,
            progress,
            0,
            1,
            "sha256:test".to_owned(),
            0,
            cakwe_progress::ProgressThrottle::with_steps(4, std::time::Duration::from_secs(3600)),
        );
        let waker = Waker::noop();
        let mut context = Context::from_waker(waker);
        let empty = events
            .lock()
            .map(|events| events.is_empty())
            .unwrap_or(false);
        assert!(
            empty,
            "the constructor must not emit a zero-total final event"
        );
        let result = Pin::new(&mut writer).poll_shutdown(&mut context);
        assert!(
            matches!(result, Poll::Ready(Err(_))),
            "the shutdown failure must propagate: {result:?}"
        );
        let events = events.lock();
        let is_empty = events.as_ref().map(|events| events.is_empty());
        assert!(
            is_empty.as_ref().copied().unwrap_or(false),
            "a failed shutdown must not emit a zero-total final event: {events:?}"
        );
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
        assert_eq!(
            builder.layer_bound, DEFAULT_LAYER_DOWNLOADS_IN_FLIGHT,
            "the default layer bound holds"
        );
        assert_eq!(
            builder.parts_per_layer,
            super::DEFAULT_PARTS_PER_LAYER,
            "the default part count holds"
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
