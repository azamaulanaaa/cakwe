//! Object store tests that do not need a network.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use cakwe_store::{Digest, Error, Store};
use object_store::local::LocalFileSystem;
use object_store::memory::InMemory;
use object_store::path::Path as ObjectPath;
use object_store::{ObjectStoreExt, PutPayload};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> std::io::Result<Self> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cakwe-store-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[tokio::test]
async fn reads_and_writes_small_objects() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(Arc::new(InMemory::new()));
    let bytes = b"{}";
    let digest = Digest::from_bytes(bytes);

    assert_eq!(store.get_bytes(&digest).await?, None);
    store.put_bytes(&digest, bytes).await?;
    assert_eq!(store.get_bytes(&digest).await?, Some(bytes.to_vec()));
    Ok(())
}

#[tokio::test]
async fn lists_content_objects_with_sizes() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(Arc::new(InMemory::new()));
    let first = Digest::from_bytes(b"first");
    let second = Digest::from_bytes(b"second object");
    store.put_bytes(&first, b"first").await?;
    store.put_bytes(&second, b"second object").await?;
    store.put_named("images.record", b"{}".as_slice()).await?;

    let listed = store.list_content().await?;

    assert_eq!(listed.len(), 2, "named objects are not content: {listed:?}");
    assert!(listed.contains(&(first, 5)));
    assert!(listed.contains(&(second, 13)));
    Ok(())
}

#[tokio::test]
async fn copies_an_object_through_a_reader_and_writer() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(Arc::new(InMemory::new()));
    let bytes = b"layer bytes";
    let digest = Digest::from_bytes(bytes);

    store.put(&digest, &bytes[..]).await?;
    assert!(store.has(&digest).await?);

    let mut output = Vec::new();
    store.get(&digest, &mut output).await?;
    assert_eq!(output, bytes);
    Ok(())
}

#[tokio::test]
async fn rejects_an_object_with_the_wrong_digest() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(Arc::new(InMemory::new()));
    let digest = Digest::from_bytes(b"expected bytes");

    let error = store.put_bytes(&digest, b"real bytes").await.err();
    assert!(matches!(error, Some(Error::DigestMismatch { .. })));
    assert!(!store.has(&digest).await?);
    Ok(())
}

#[tokio::test]
async fn reports_a_missing_object() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(Arc::new(InMemory::new()));
    let digest = Digest::from_bytes(b"missing");

    let mut output = Vec::new();
    assert!(matches!(
        store.get(&digest, &mut output).await,
        Err(Error::NotFound { .. })
    ));
    Ok(())
}

#[tokio::test]
async fn rejects_a_corrupt_object_on_read() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(Arc::new(InMemory::new()));
    let digest = Digest::from_bytes(b"good bytes");
    let path = ObjectPath::from(format!("blobs/sha256/{}", digest.hex()));
    store
        .objects()
        .put(&path, PutPayload::from(b"bad bytes".to_vec()))
        .await?;

    let mut output = Vec::new();
    let error = store.get(&digest, &mut output).await.err();
    assert!(matches!(error, Some(Error::DigestMismatch { .. })));
    Ok(())
}

#[tokio::test]
async fn writes_an_object_with_a_buffered_writer() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(Arc::new(InMemory::new()));
    let bytes = b"streamed bytes";
    let digest = Digest::from_bytes(bytes);

    let mut writer = store.writer(&digest);
    writer.write_all(bytes).await?;
    writer.shutdown().await?;

    let mut output = Vec::new();
    store.get(&digest, &mut output).await?;
    assert_eq!(output, bytes);
    Ok(())
}

#[tokio::test]
async fn reads_an_object_with_a_reader() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(Arc::new(InMemory::new()));
    let bytes = b"layer bytes";
    let digest = Digest::from_bytes(bytes);
    store.put_bytes(&digest, bytes).await?;

    let mut reader = store.reader(&digest).await?;
    let mut output = Vec::new();
    reader.read_to_end(&mut output).await?;
    assert_eq!(output, bytes);
    Ok(())
}

#[tokio::test]
async fn reader_reports_a_missing_object() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(Arc::new(InMemory::new()));
    let digest = Digest::from_bytes(b"missing");

    assert!(matches!(
        store.reader(&digest).await,
        Err(Error::NotFound { .. })
    ));
    Ok(())
}

#[tokio::test]
async fn works_with_a_local_filesystem() -> Result<(), Box<dyn std::error::Error>> {
    let directory = TempDir::new()?;
    let local = LocalFileSystem::new_with_prefix(directory.path())?;
    let store = Store::new(Arc::new(local));

    let bytes = b"layer bytes";
    let digest = Digest::from_bytes(bytes);
    store.put_bytes(&digest, bytes).await?;
    assert_eq!(store.get_bytes(&digest).await?, Some(bytes.to_vec()));
    Ok(())
}

#[tokio::test]
async fn deletes_an_object() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(Arc::new(InMemory::new()));
    let bytes = b"{}";
    let digest = Digest::from_bytes(bytes);

    store.put_bytes(&digest, bytes).await?;
    store.delete(&digest).await?;
    assert_eq!(store.get_bytes(&digest).await?, None);
    store.delete(&digest).await?;
    Ok(())
}

#[tokio::test]
async fn stores_and_replaces_a_named_object() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(Arc::new(InMemory::new()));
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
    let store = Store::new(Arc::new(InMemory::new()));
    let mut output = Vec::new();
    assert!(!store.get_named("missing", &mut output).await?);
    assert!(output.is_empty());
    Ok(())
}

#[tokio::test]
async fn deletes_a_named_object() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(Arc::new(InMemory::new()));
    store.put_named("node-modules", b"bytes".as_slice()).await?;
    assert!(store.has_named("node-modules").await?);

    store.delete_named("node-modules").await?;
    assert!(!store.has_named("node-modules").await?);
    store.delete_named("node-modules").await?;

    Ok(())
}

#[tokio::test]
async fn rejects_an_invalid_named_object_name() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(Arc::new(InMemory::new()));
    let error = store
        .put_named("../escape", b"bytes".as_slice())
        .await
        .err();
    assert!(matches!(error, Some(Error::InvalidName(_))));
    Ok(())
}

#[tokio::test]
async fn lists_named_objects_by_prefix() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(Arc::new(InMemory::new()));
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
    let store = Store::new(Arc::new(InMemory::new()));
    assert_eq!(store.size_named("missing").await?, None);

    store
        .put_named("volumes.cache", b"123456".as_slice())
        .await?;
    assert_eq!(store.size_named("volumes.cache").await?, Some(6));

    store.delete_named("volumes.cache").await?;
    assert_eq!(store.size_named("volumes.cache").await?, None);
    Ok(())
}
