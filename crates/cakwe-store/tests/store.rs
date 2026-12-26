//! Object store tests that do not need a network.

use std::sync::Arc;

use cakwe_store::{Digest, Store, StoreError};
use object_store::local::LocalFileSystem;
use object_store::memory::InMemory;
use object_store::path::Path as ObjectPath;
use object_store::{ObjectStoreExt, PutPayload};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn streams_large_content_and_named_objects_through_reused_buffers()
-> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(InMemory::new());
    let mut bytes = vec![0_u8; 8 * 1024 * 1024 + 123];
    let mut state = 0x37c9_1f45_u32;
    for byte in &mut bytes {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = (state >> 24) as u8;
    }
    let digest = Digest::hash_bytes(&bytes);

    store.put(&digest, bytes.as_slice()).await?;
    let mut output = Vec::new();
    store.get(&digest, &mut output).await?;
    assert_eq!(output, bytes, "the content object must round-trip");

    store.put_named("large-stream", bytes.as_slice()).await?;
    let mut named = Vec::new();
    assert!(store.get_named("large-stream", &mut named).await?);
    assert_eq!(named, bytes, "the named object must round-trip");
    Ok(())
}

#[tokio::test]
async fn reads_and_writes_small_objects() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(InMemory::new());
    let bytes = b"{}";
    let digest = Digest::hash_bytes(bytes);

    assert_eq!(store.get_bytes(&digest).await?, None);
    store.put_bytes(&digest, bytes).await?;
    assert_eq!(store.get_bytes(&digest).await?, Some(bytes.to_vec()));
    Ok(())
}

#[tokio::test]
async fn lists_content_objects_with_sizes() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(InMemory::new());
    let first = Digest::hash_bytes(b"first");
    let second = Digest::hash_bytes(b"second object");
    store.put_bytes(&first, b"first").await?;
    store.put_bytes(&second, b"second object").await?;
    store.put_named("images.record", b"{}".as_slice()).await?;

    let listed = store.list_content().await?;

    let mut expected = vec![(first, 5), (second, 13)];
    expected.sort();
    assert_eq!(listed, expected, "named objects are not content");
    Ok(())
}

#[tokio::test]
async fn copies_an_object_through_a_reader_and_writer() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(InMemory::new());
    let bytes = b"layer bytes";
    let digest = Digest::hash_bytes(bytes);

    store.put(&digest, &bytes[..]).await?;
    assert!(store.has(&digest).await?);

    let mut output = Vec::new();
    store.get(&digest, &mut output).await?;
    assert_eq!(output, bytes);
    Ok(())
}

#[tokio::test]
async fn rejects_an_object_with_the_wrong_digest() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(InMemory::new());
    let digest = Digest::hash_bytes(b"expected bytes");

    let error = store.put_bytes(&digest, b"real bytes").await.err();
    assert!(matches!(error, Some(StoreError::DigestMismatch { .. })));
    assert!(!store.has(&digest).await?);
    Ok(())
}

#[tokio::test]
async fn reports_a_missing_object() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(InMemory::new());
    let digest = Digest::hash_bytes(b"missing");

    let mut output = Vec::new();
    assert!(matches!(
        store.get(&digest, &mut output).await,
        Err(StoreError::NotFound { .. })
    ));
    Ok(())
}

#[tokio::test]
async fn rejects_a_corrupt_object_on_read() -> Result<(), Box<dyn std::error::Error>> {
    let backend = Arc::new(InMemory::new());
    let store = Store::new(backend.clone());
    let digest = Digest::hash_bytes(b"good bytes");
    let path = ObjectPath::from(format!("blobs/sha256/{}", digest.hex()));
    backend
        .put(&path, PutPayload::from(b"bad bytes".to_vec()))
        .await?;

    let mut output = Vec::new();
    let error = store.get(&digest, &mut output).await.err();
    assert!(matches!(error, Some(StoreError::DigestMismatch { .. })));
    Ok(())
}

#[tokio::test]
async fn writes_an_object_with_a_buffered_writer() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(InMemory::new());
    let bytes = b"streamed bytes";
    let digest = Digest::hash_bytes(bytes);

    let mut writer = store.writer(&digest);
    writer.write_all(bytes).await?;
    writer.shutdown().await?;

    let mut output = Vec::new();
    store.get(&digest, &mut output).await?;
    assert_eq!(output, bytes);
    Ok(())
}

#[tokio::test]
async fn writes_an_object_with_a_concurrency_bounded_writer()
-> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(InMemory::new());
    // More than the 10 MiB writer capacity, so the writer streams parts.
    let bytes = vec![b'x'; 11 * 1024 * 1024];
    let digest = Digest::hash_bytes(&bytes);

    let mut writer = store.writer_with_concurrency(&digest, 2);
    writer.write_all(&bytes).await?;
    writer.shutdown().await?;

    let mut output = Vec::new();
    store.get(&digest, &mut output).await?;
    assert_eq!(output, bytes);
    Ok(())
}

#[tokio::test]
async fn trait_shutdown_then_drop_does_not_abort() -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // The drop guard must not abort a writer whose trait shutdown
    // already flushed it. An abort spawn would panic in a detached
    // task. Count that panic through the panic hook.
    let panics = Arc::new(AtomicUsize::new(0));
    let counted = panics.clone();
    let previous = Arc::new(std::panic::take_hook());
    let chained = previous.clone();
    std::panic::set_hook(Box::new(move |info| {
        if info.to_string().contains("Already shut down") {
            counted.fetch_add(1, Ordering::SeqCst);
        }
        chained(info);
    }));

    let store = Store::new(InMemory::new());
    let bytes = b"trait shutdown bytes";
    let digest = Digest::hash_bytes(bytes);
    {
        let mut writer = store.writer(&digest);
        writer.write_all(bytes).await?;
        tokio::io::AsyncWriteExt::shutdown(&mut writer).await?;
    }
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let restored = previous.clone();
    std::panic::set_hook(Box::new(move |info| restored(info)));

    assert_eq!(
        panics.load(Ordering::SeqCst),
        0,
        "drop after trait shutdown must not spawn an abort"
    );
    assert_eq!(store.get_bytes(&digest).await?, Some(bytes.to_vec()));
    Ok(())
}

#[tokio::test]
async fn reads_an_object_with_a_reader() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(InMemory::new());
    let bytes = b"layer bytes";
    let digest = Digest::hash_bytes(bytes);
    store.put_bytes(&digest, bytes).await?;

    let mut reader = store.reader(&digest).await?;
    let mut output = Vec::new();
    reader.read_to_end(&mut output).await?;
    assert_eq!(output, bytes);
    Ok(())
}

#[tokio::test]
async fn reader_reports_a_missing_object() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(InMemory::new());
    let digest = Digest::hash_bytes(b"missing");

    assert!(matches!(
        store.reader(&digest).await,
        Err(StoreError::NotFound { .. })
    ));
    Ok(())
}

#[tokio::test]
async fn works_with_a_local_filesystem() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let local = LocalFileSystem::new_with_prefix(directory.path())?;
    let store = Store::new(local);

    let bytes = b"layer bytes";
    let digest = Digest::hash_bytes(bytes);
    store.put_bytes(&digest, bytes).await?;
    assert_eq!(store.get_bytes(&digest).await?, Some(bytes.to_vec()));
    Ok(())
}

#[tokio::test]
async fn deletes_an_object() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(InMemory::new());
    let bytes = b"{}";
    let digest = Digest::hash_bytes(bytes);

    store.put_bytes(&digest, bytes).await?;
    store.delete(&digest).await?;
    assert_eq!(store.get_bytes(&digest).await?, None);
    store.delete(&digest).await?;
    Ok(())
}

#[tokio::test]
async fn stores_and_replaces_a_named_object() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(InMemory::new());
    assert!(!store.has_named("rust-target").await?);

    store.put_named("rust-target", b"first".as_slice()).await?;
    let mut output = Vec::new();
    assert!(store.get_named("rust-target", &mut output).await?);
    assert_eq!(output, b"first");

    store.put_named("rust-target", b"second".as_slice()).await?;
    let mut output = Vec::new();
    store.get_named("rust-target", &mut output).await?;
    assert_eq!(output, b"second");

    Ok(())
}

#[tokio::test]
async fn returns_false_for_a_missing_named_object() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(InMemory::new());
    let mut output = Vec::new();
    assert!(!store.get_named("missing", &mut output).await?);
    assert!(output.is_empty());
    Ok(())
}

#[tokio::test]
async fn deletes_a_named_object() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(InMemory::new());
    store.put_named("node-modules", b"bytes".as_slice()).await?;
    assert!(store.has_named("node-modules").await?);

    store.delete_named("node-modules").await?;
    assert!(!store.has_named("node-modules").await?);
    store.delete_named("node-modules").await?;

    Ok(())
}

#[tokio::test]
async fn rejects_an_invalid_named_object_name() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(InMemory::new());
    let error = store
        .put_named("../escape", b"bytes".as_slice())
        .await
        .err();
    assert!(matches!(error, Some(StoreError::InvalidName(_))));
    Ok(())
}

#[tokio::test]
async fn lists_named_objects_by_prefix() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(InMemory::new());
    store.put_named("images.one", b"1".as_slice()).await?;
    store.put_named("images.two", b"2".as_slice()).await?;
    store.put_named("caches.one", b"3".as_slice()).await?;

    let mut images = store.list_named("images.").await?;
    images.sort();
    assert_eq!(images, ["images.one", "images.two"]);

    let mut all = store.list_named("").await?;
    all.sort();
    assert_eq!(all, ["caches.one", "images.one", "images.two"]);

    store.delete_named("images.one").await?;
    assert_eq!(store.list_named("images.").await?, ["images.two"]);

    Ok(())
}

#[tokio::test]
async fn reports_the_size_of_a_named_object() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(InMemory::new());
    assert_eq!(store.size_named("missing").await?, None);

    store
        .put_named("volumes.cache", b"123456".as_slice())
        .await?;
    assert_eq!(store.size_named("volumes.cache").await?, Some(6));

    store.delete_named("volumes.cache").await?;
    assert_eq!(store.size_named("volumes.cache").await?, None);
    Ok(())
}

#[tokio::test]
async fn a_streamed_digest_mismatch_publishes_nothing() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(InMemory::new());
    let digest = Digest::hash_bytes(b"expected bytes");

    let error = store.put(&digest, &b"real bytes"[..]).await.err();
    assert!(matches!(error, Some(StoreError::DigestMismatch { .. })));
    assert_eq!(store.get_bytes(&digest).await?, None);
    Ok(())
}

#[tokio::test]
async fn concurrent_puts_of_the_same_digest_both_succeed() -> Result<(), Box<dyn std::error::Error>>
{
    let store = Store::new(InMemory::new());
    let digest = Digest::hash_bytes(b"same bytes");

    let (first, second) = tokio::join!(
        store.put(&digest, &b"same bytes"[..]),
        store.put(&digest, &b"same bytes"[..]),
    );
    first?;
    second?;
    assert_eq!(
        store.get_bytes(&digest).await?,
        Some(b"same bytes".to_vec())
    );
    Ok(())
}

/// Multipart upload counters for one counting store.
#[derive(Debug, Default)]
struct CountingStats {
    uploads_started: std::sync::atomic::AtomicUsize,
    uploads_completed: std::sync::atomic::AtomicUsize,
    uploads_aborted: std::sync::atomic::AtomicUsize,
    active_uploads: std::sync::atomic::AtomicUsize,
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
        use std::sync::atomic::Ordering;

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
        use std::sync::atomic::Ordering;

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
        self.settle();
    }
}

#[async_trait::async_trait]
impl object_store::MultipartUpload for CountingUpload {
    fn put_part(&mut self, data: object_store::PutPayload) -> object_store::UploadPart {
        self.inner.put_part(data)
    }

    async fn complete(&mut self) -> object_store::Result<object_store::PutResult> {
        use std::sync::atomic::Ordering;

        let result = self.inner.complete().await;
        self.settle();
        self.stats.uploads_completed.fetch_add(1, Ordering::SeqCst);
        result
    }

    async fn abort(&mut self) -> object_store::Result<()> {
        use std::sync::atomic::Ordering;

        let result = self.inner.abort().await;
        self.settle();
        self.stats.uploads_aborted.fetch_add(1, Ordering::SeqCst);
        result
    }
}

#[tokio::test]
async fn dropping_a_started_writer_aborts_its_upload() -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::atomic::Ordering;

    let stats = Arc::new(CountingStats::default());
    let store = Store::new(CountingStore {
        inner: InMemory::new(),
        stats: stats.clone(),
    });
    // More than the 10 MiB writer capacity, so the writer streams parts.
    let bytes = vec![b'x'; 11 * 1024 * 1024];
    let digest = Digest::hash_bytes(&bytes);
    {
        let mut writer = store.writer(&digest);
        writer.write_all(&bytes).await?;
        // Drop without a shutdown. The drop guard aborts the upload.
    }

    // The abort runs on a spawned task. Wait for it to land.
    for _ in 0..200 {
        if stats.uploads_aborted.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(stats.uploads_started.load(Ordering::SeqCst), 1);
    assert_eq!(
        stats.uploads_aborted.load(Ordering::SeqCst),
        1,
        "the drop guard must abort the started upload"
    );
    assert_eq!(stats.active_uploads.load(Ordering::SeqCst), 0);
    assert_eq!(store.get_bytes(&digest).await?, None);
    Ok(())
}
