//! Job disk tests that do not need a network.

use std::fs::File;
use std::io::{Cursor, Read};
use std::sync::Arc;

use anyhow::Result;
use cakwe_disk::{DiskBuilder, JobDiskBuilder};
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
async fn creates_a_writable_job_overlay() -> Result<()> {
    let store = Store::new(Arc::new(InMemory::new()));
    let layer = layer_tar("etc/hostname", b"alpine")?;
    let digest = Digest::from_bytes(&layer);

    let base = DiskBuilder::new(store)
        .layer(Cursor::new(layer), digest)
        .build()
        .await?;

    let workdir = tempfile::tempdir()?;
    let base_path = workdir.path().join("base.qcow2");
    let size = base.write(&base_path).await?;
    assert_eq!(size, std::fs::metadata(&base_path)?.len());
    assert_qcow2(&base_path)?;

    let job_path = workdir.path().join("job.qcow2");
    let job = JobDiskBuilder::new(&base_path, &job_path).build().await?;

    assert!(job.path().exists());
    assert_eq!(job.size(), base.size());
    assert_qcow2(job.path())?;

    let job_size = std::fs::metadata(job.path())?.len();
    assert!(
        job_size < base.size(),
        "the overlay should be smaller than the base"
    );

    job.remove()?;
    assert!(!job_path.exists(), "the overlay was not removed");
    assert!(base_path.exists(), "the base must stay");

    Ok(())
}
