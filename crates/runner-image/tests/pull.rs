//! Pull tests that need network access.
//!
//! These are ignored by default:
//!
//! ```text
//! cargo test -p runner-image --test pull -- --ignored
//! ```

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use object_store::local::LocalFileSystem;
use object_store::memory::InMemory;
use runner_image::{ImageBuilder, Store};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> std::io::Result<Self> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "runner-image-pull-{}-{}",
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
#[ignore = "requires network access to a registry"]
async fn pulls_alpine_into_the_store() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(Arc::new(InMemory::new()));
    let image = ImageBuilder::new("alpine:3.20", store.clone())?
        .pull()
        .await?;
    let metadata = image.metadata();

    assert!(image.store().has(&metadata.manifest_digest).await?);
    assert!(image.store().has(&metadata.config_digest).await?);

    for layer in &metadata.layers {
        assert!(image.store().has(&layer.digest).await?);
        let bytes = image
            .store()
            .get_bytes(&layer.digest)
            .await?
            .ok_or("the layer is not in the store")?;
        assert_eq!(u64::try_from(bytes.len()).unwrap_or(0), layer.size);
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires network access to a registry"]
async fn pulls_into_a_local_store() -> Result<(), Box<dyn std::error::Error>> {
    let directory = TempDir::new()?;
    let local = LocalFileSystem::new_with_prefix(directory.path())?;
    let store = Store::new(Arc::new(local));
    let image = ImageBuilder::new("alpine:3.20", store)?.pull().await?;
    let metadata = image.metadata();

    assert!(image.store().has(&metadata.manifest_digest).await?);
    assert!(image.store().has(&metadata.config_digest).await?);
    for layer in &metadata.layers {
        assert!(image.store().has(&layer.digest).await?);
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires network access to a registry"]
async fn pulls_the_same_image_twice() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(Arc::new(InMemory::new()));
    let first = ImageBuilder::new("alpine:3.20", store.clone())?
        .pull()
        .await?;
    let second = ImageBuilder::new("alpine:3.20", store)?.pull().await?;

    assert_eq!(
        first.metadata().manifest_digest,
        second.metadata().manifest_digest
    );
    assert_eq!(first.metadata().layers, second.metadata().layers);
    Ok(())
}
