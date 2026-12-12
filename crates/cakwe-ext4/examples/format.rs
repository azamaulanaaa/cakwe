//! Format one empty basic ext4 image file.
//!
//! The first argument is the output path.
//! The default output path is the system temp directory.

use cakwe_ext4::{FileStorage, GeometryBuilder};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).map_or_else(
        || std::env::temp_dir().join("cakwe-ext4.img"),
        std::path::PathBuf::from,
    );
    let total_bytes = 128 * 1024 * 1024;
    let geometry = GeometryBuilder::new(total_bytes).build()?;
    let mut storage = FileStorage::create(&path, total_bytes)?;
    cakwe_ext4::format_image(&mut storage, &geometry, [1; 16])?;
    let formatted = path.display();
    let blocks = geometry.blocks();
    let groups = geometry.groups();
    let inodes = geometry.inodes();
    println!("formatted: {formatted}");
    println!("blocks: {blocks}");
    println!("groups: {groups}");
    println!("inodes: {inodes}");
    Ok(())
}
