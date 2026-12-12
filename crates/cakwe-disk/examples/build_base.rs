//! Pull an image, build the base qcow2, and store the artifact.
//!
//! ```text
//! cargo run -p cakwe-disk --example build_base -- alpine:3.20
//! ```

use cakwe_disk::DiskBuilder;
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
    let store = Store::new(objects);

    let image = ImageBuilder::new(&reference, store)?.pull().await?;
    println!("pulled {} layers", image.metadata().layers.len());

    let mut builder = DiskBuilder::new(image.store().clone());

    builder = builder.stored_layers(
        image
            .metadata()
            .layers
            .iter()
            .map(|layer| layer.digest.clone()),
    );
    let disk = builder.build().await?;

    println!(
        "stored {} (qcow2 {} bytes virtual, gzip {} bytes)",
        disk.digest(),
        disk.size(),
        disk.stored_size()
    );

    let workdir = tempfile::tempdir()?;
    let path = workdir.path().join("base.qcow2");
    let size = disk.write(&path).await?;
    println!("wrote {} bytes to {}", size, path.display());

    Ok(())
}
