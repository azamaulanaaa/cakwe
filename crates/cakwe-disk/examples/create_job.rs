//! Pull an image, build the base qcow2, and create a job overlay.
//!
//! ```text
//! cargo run -p cakwe-disk --example create_job -- alpine:3.20
//! ```

use std::sync::Arc;

use cakwe_disk::{DiskBuilder, JobDiskBuilder};
use cakwe_image::{ImageBuilder, Store};
use object_store::local::LocalFileSystem;

#[tokio::main(flavor = "multi_thread")]
async fn main() -> anyhow::Result<()> {
    let reference = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "alpine:3.20".to_owned());

    let cache = std::env::temp_dir().join("cakwe-disk-example-store");
    std::fs::create_dir_all(&cache)?;
    let objects = LocalFileSystem::new_with_prefix(&cache)?;
    let store = Store::new(Arc::new(objects));

    let image = ImageBuilder::new(&reference, store)?.pull().await?;
    println!("pulled {} layers", image.metadata().layers.len());

    let base = DiskBuilder::new(image.store().clone())
        .stored_layers(
            image
                .metadata()
                .layers
                .iter()
                .map(|layer| layer.digest.clone()),
        )
        .build()
        .await?;

    println!(
        "stored {} (qcow2 {} bytes virtual, gzip {} bytes)",
        base.digest(),
        base.size(),
        base.stored_size()
    );

    let workdir = tempfile::tempdir()?;
    let base_path = workdir.path().join("base.qcow2");
    let size = base.write(&base_path).await?;
    println!("wrote {} bytes to {}", size, base_path.display());

    let job_path = workdir.path().join("job.qcow2");
    let job = JobDiskBuilder::new(&base_path, &job_path).build().await?;
    println!(
        "created {} ({} bytes virtual)",
        job.path().display(),
        job.size()
    );

    job.remove()?;
    println!("removed the job overlay");

    Ok(())
}
