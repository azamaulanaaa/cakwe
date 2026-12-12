//! Use the geometry builder and the block storage backends.
//!
//! This example shows geometry and storage only.

use cakwe_ext4::{BlockSize, BlockStorage, GeometryBuilder, InodeSize, MemoryStorage};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // One block group is the smallest supported image.
    let total_bytes = 128 * 1024 * 1024;

    // The builder takes each spec value as an enum.
    // The defaults are the supported subset values.
    let geometry = GeometryBuilder::new(total_bytes)
        .block_size(BlockSize::Size4096)
        .inode_size(InodeSize::Size256)
        .build()?;

    let blocks = geometry.blocks();
    let groups = geometry.groups();
    let inodes = geometry.inodes();
    let data_start = geometry.data_start_block(0)?;
    println!("blocks: {blocks}");
    println!("groups: {groups}");
    println!("inodes: {inodes}");
    println!("data blocks start at block: {data_start}");

    // Each block size and inode size is supported.
    // A 1024-byte block puts the superblock in block 1.
    let small = GeometryBuilder::new(8 * 1024 * 1024)
        .block_size(BlockSize::Size1024)
        .build()?;
    let superblock_at = small.superblock_block(0)?;
    println!("1024-byte blocks: superblock at block {superblock_at:?}");

    // The builder blocks an invalid spec combination at build time.
    let blocked = GeometryBuilder::new(total_bytes)
        .block_size(BlockSize::Size1024)
        .inode_size(InodeSize::Size2048)
        .build();
    match blocked {
        Err(error) => {
            let code = error.code();
            println!("blocked: {error} ({code})");
        }
        Ok(_) => println!("not blocked"),
    }

    // Storage works at absolute byte offsets.
    // The offset below is the first data block of group 0.
    let mut storage = MemoryStorage::try_new(total_bytes)?;
    let block_bytes = u64::from(geometry.block_size().bytes());
    let offset = u64::from(geometry.data_start_block(0)?) * block_bytes;
    storage.write_at(offset, b"cakwe-ext4")?;

    let mut buffer = [0_u8; 10];
    storage.read_at(offset, &mut buffer)?;
    let read_back = String::from_utf8_lossy(&buffer);
    println!("read back: {read_back}");

    Ok(())
}
