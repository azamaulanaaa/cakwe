//! Disk build tests that need network access.
//!
//! These are ignored by default:
//!
//! ```text
//! cargo test -p cakwe-core --test image_disk -- --ignored
//! ```

use std::fs::File;
use std::io::Read;

use anyhow::Result;
use cakwe_core::{ImageBuilder, Store};
use cakwe_disk::DiskBuilder;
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
#[ignore = "needs network access"]
async fn builds_and_stores_an_alpine_base() -> Result<()> {
    let store = Store::new(InMemory::new());
    let image = ImageBuilder::new()
        .pull("alpine:3.20", store.clone())
        .await?;

    let mut builder = DiskBuilder::new();

    builder = builder.stored_layers(
        image
            .metadata()
            .layers
            .iter()
            .map(|layer| layer.digest.clone()),
    );
    let base = builder.build(store.clone()).await?;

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
