//! Base disk tests that do not need a network.
//!
//! The network test is ignored by default:
//!
//! ```text
//! cargo test -p cakwe-disk --test base -- --ignored
//! ```

use std::fs::File;
use std::io::{Cursor, Read};
use std::sync::Arc;

use anyhow::Result;
use cakwe_disk::DiskBuilder;
use cakwe_store::{Digest, Store};
use object_store::memory::InMemory;
use tar::{Builder as TarBuilder, EntryType, Header};

/// Build one small tar layer in memory.
fn layer_tar(name: &str, data: &[u8]) -> Result<Vec<u8>> {
    let mut builder = TarBuilder::new(Vec::new());
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Regular);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_size(data.len() as u64);
    header.set_cksum();
    builder.append_data(&mut header, name, data)?;

    Ok(builder.into_inner()?)
}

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
async fn stores_layer_bytes_and_builds() -> Result<()> {
    let store = Store::new(Arc::new(InMemory::new()));

    let first = layer_tar("etc/first", b"one")?;
    let second = layer_tar("etc/second", b"two")?;
    let first_digest = Digest::from_bytes(&first);
    let second_digest = Digest::from_bytes(&second);

    let base = DiskBuilder::new(store.clone())
        .layer(Cursor::new(first), first_digest.clone())
        .layer(Cursor::new(second), second_digest.clone())
        .build()
        .await?;

    // The builder stored the layer bytes, like image content.
    assert!(store.has(&first_digest).await?);
    assert!(store.has(&second_digest).await?);
    assert!(store.has(base.digest()).await?);

    let workdir = tempfile::tempdir()?;
    let restored = workdir.path().join("restored.qcow2");
    let size = base.write(&restored).await?;
    assert_eq!(size, std::fs::metadata(&restored)?.len());
    assert!(size < base.size());
    assert_qcow2(&restored)?;

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn uses_layers_that_are_already_stored() -> Result<()> {
    let store = Store::new(Arc::new(InMemory::new()));

    let first = layer_tar("etc/first", b"one")?;
    let second = layer_tar("etc/second", b"two")?;
    let first_digest = Digest::from_bytes(&first);
    let second_digest = Digest::from_bytes(&second);
    store.put_bytes(&first_digest, &first).await?;
    store.put_bytes(&second_digest, &second).await?;

    let base = DiskBuilder::new(store.clone())
        .stored_layer(first_digest)
        .stored_layer(second_digest)
        .build()
        .await?;

    let workdir = tempfile::tempdir()?;
    let restored = workdir.path().join("restored.qcow2");
    let size = base.write(&restored).await?;
    assert_eq!(size, std::fs::metadata(&restored)?.len());
    assert_qcow2(&restored)?;

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_layer_bytes_that_do_not_match_the_digest() -> Result<()> {
    let store = Store::new(Arc::new(InMemory::new()));
    let first = layer_tar("etc/first", b"one")?;
    let wrong = Digest::from_bytes(b"other");

    let result = DiskBuilder::new(store)
        .layer(Cursor::new(first), wrong)
        .build()
        .await;

    assert!(result.is_err(), "the builder accepted wrong bytes");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn sets_the_disk_size() -> Result<()> {
    use cakwe_disk::GROUP_ALIGN;

    let store = Store::new(Arc::new(InMemory::new()));
    let layer = layer_tar("etc/hostname", b"alpine")?;
    let digest = Digest::from_bytes(&layer);
    let wanted = 8 * GROUP_ALIGN;

    let base = DiskBuilder::new(store)
        .layer(Cursor::new(layer), digest)
        .size(wanted)
        .build()
        .await?;

    assert_eq!(base.size(), wanted);

    let workdir = tempfile::tempdir()?;
    let base_path = workdir.path().join("base.qcow2");
    let size = base.write(&base_path).await?;
    assert_eq!(size, std::fs::metadata(&base_path)?.len());
    assert!(size < wanted);
    assert_qcow2(&base_path)?;

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_a_size_that_is_not_a_block_group() -> Result<()> {
    use cakwe_disk::GROUP_ALIGN;

    let store = Store::new(Arc::new(InMemory::new()));
    let layer = layer_tar("etc/hostname", b"alpine")?;
    let digest = Digest::from_bytes(&layer);

    let result = DiskBuilder::new(store)
        .layer(Cursor::new(layer), digest)
        .size(GROUP_ALIGN / 2)
        .build()
        .await;

    assert!(result.is_err(), "the builder accepted an unaligned size");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_a_size_that_is_too_small() -> Result<()> {
    let store = Store::new(Arc::new(InMemory::new()));
    let layer = layer_tar("etc/hostname", b"alpine")?;
    let digest = Digest::from_bytes(&layer);

    let result = DiskBuilder::new(store)
        .layer(Cursor::new(layer), digest)
        .size(0)
        .build()
        .await;

    assert!(result.is_err(), "the builder accepted a zero size");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs network access"]
async fn builds_and_stores_an_alpine_base() -> Result<()> {
    use cakwe_image::ImageBuilder;

    let store = Store::new(Arc::new(InMemory::new()));
    let image = ImageBuilder::new("alpine:3.20", store.clone())?
        .pull()
        .await?;

    let base = DiskBuilder::new(store.clone())
        .stored_layers(
            image
                .metadata()
                .layers
                .iter()
                .map(|layer| layer.digest.clone()),
        )
        .build()
        .await?;

    assert!(store.has(base.digest()).await?);
    assert!(base.stored_size() > 0);
    assert!(base.stored_size() < base.size());

    let workdir = tempfile::tempdir()?;
    let restored = workdir.path().join("restored.qcow2");
    let size = base.write(&restored).await?;
    assert_eq!(size, std::fs::metadata(&restored)?.len());
    assert_qcow2(&restored)?;

    Ok(())
}
