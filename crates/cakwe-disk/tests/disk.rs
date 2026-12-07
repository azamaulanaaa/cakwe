//! Disk tests that do not need a network.

use std::fs::File;
use std::io::{Cursor, Read};
use std::sync::Arc;

use anyhow::Result;
use cakwe_disk::{Ext4Disk, MIN_IMAGE_SIZE, StoredDisk, convert, create_job};
use cakwe_store::Store;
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
async fn converts_and_stores_a_disk() -> Result<()> {
    let workdir = tempfile::tempdir()?;
    let ext4_path = workdir.path().join("base.ext4");

    let layer = layer_tar("etc/hostname", b"alpine")?;
    let mut disk = Ext4Disk::create(&ext4_path, MIN_IMAGE_SIZE, b"seed")?;
    disk.add_tar(Cursor::new(layer))?;
    let raw = disk.finish()?;
    assert_eq!(raw.size(), MIN_IMAGE_SIZE);

    let qcow_path = workdir.path().join("base.qcow2");
    let qcow = convert(&ext4_path, &qcow_path)?;
    assert_eq!(qcow.size(), MIN_IMAGE_SIZE);
    assert_qcow2(&qcow_path)?;

    let store = Store::new(Arc::new(InMemory::new()));
    let stored = StoredDisk::store(store.clone(), &qcow, workdir.path()).await?;
    assert!(store.has(stored.digest()).await?);
    assert_eq!(stored.size(), MIN_IMAGE_SIZE);

    let restored = workdir.path().join("restored.qcow2");
    let size = stored.write(&restored).await?;
    assert_eq!(size, std::fs::metadata(&restored)?.len());
    assert!(size < stored.size());
    assert_qcow2(&restored)?;

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn creates_a_job_overlay() -> Result<()> {
    let workdir = tempfile::tempdir()?;
    let ext4_path = workdir.path().join("base.ext4");

    let layer = layer_tar("etc/hostname", b"alpine")?;
    let mut disk = Ext4Disk::create(&ext4_path, MIN_IMAGE_SIZE, b"seed")?;
    disk.add_tar(Cursor::new(layer))?;
    disk.finish()?;

    let base_path = workdir.path().join("base.qcow2");
    let base = convert(&ext4_path, &base_path)?;

    let job_path = workdir.path().join("job.qcow2");
    let job = create_job(&base_path, &job_path)?;
    assert_eq!(job.size(), base.size());
    assert_qcow2(job.path())?;
    assert!(std::fs::metadata(job.path())?.len() < job.size());

    job.remove()?;
    assert!(!job_path.exists(), "the overlay was not removed");
    assert!(base_path.exists(), "the base must stay");

    Ok(())
}
