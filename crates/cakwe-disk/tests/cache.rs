//! Cache disk tests that do not need a network.

use std::fs::File;
use std::io::Read;

use anyhow::Result;
use cakwe_disk::{DiskCache, GROUP_ALIGN, MIN_IMAGE_SIZE};
use cakwe_store::Store;
use object_store::memory::InMemory;

/// Check that the file starts with a qcow2 header.
fn assert_qcow2(path: &std::path::Path) -> Result<()> {
    let mut file = File::open(path)?;
    let mut magic = [0_u8; 4];
    file.read_exact(&mut magic)?;
    assert_eq!(
        magic,
        [0x51, 0x46, 0x49, 0xfb],
        "the qcow2 magic is missing"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn creates_loads_and_deletes() -> Result<()> {
    let store = Store::new(InMemory::new());
    let workdir = tempfile::tempdir()?;
    let path = workdir.path().join("cache.qcow2");
    let size = 2 * GROUP_ALIGN;

    let mut cache = DiskCache::new(store.clone(), "target:test");
    cache = cache.size(size);

    let disk = cache.materialize(&path).await?;
    assert!(!disk.loaded(), "the first call should create the disk");
    assert_eq!(disk.size(), size);
    assert_qcow2(disk.path())?;
    assert!(store.has_named("volumes.target:test").await?);

    let (stored, _) = cache.save(disk.path()).await?;
    assert!(stored > 0);

    let again = cache.materialize(&path).await?;
    assert!(again.loaded(), "the second call should load the disk");
    assert_eq!(again.size(), size);
    assert_qcow2(again.path())?;

    cache.delete().await?;
    assert!(!cache.exists().await?);
    assert!(!store.has_named("volumes.target:test").await?);

    let recreated = cache.materialize(&path).await?;
    assert!(!recreated.loaded());

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn defaults_to_the_minimum_size() -> Result<()> {
    let store = Store::new(InMemory::new());
    let workdir = tempfile::tempdir()?;
    let path = workdir.path().join("cache.qcow2");

    let cache = DiskCache::new(store, "cargo:test");
    let disk = cache.materialize(&path).await?;
    assert_eq!(disk.size(), MIN_IMAGE_SIZE);

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_an_unaligned_size() -> Result<()> {
    let store = Store::new(InMemory::new());
    let workdir = tempfile::tempdir()?;
    let path = workdir.path().join("cache.qcow2");

    let mut cache = DiskCache::new(store, "bad");
    cache = cache.size(GROUP_ALIGN / 2);
    let result = cache.materialize(&path).await;
    assert!(result.is_err(), "the cache accepted an unaligned size");

    Ok(())
}
