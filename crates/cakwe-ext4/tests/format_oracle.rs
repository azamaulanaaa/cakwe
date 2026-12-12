//! Oracle test: formatted images must be clean under `e2fsck`.
//!
//! A missing `e2fsck` binary fails this test. The failure is
//! intentional: a vacuous pass hides a broken formatter. Set the
//! environment variable `CAKWE_EXT4_SKIP_E2FSCK_ORACLE` to skip the
//! test on a host without e2fsprogs.

use std::process::Command;

use cakwe_ext4::{BlockSize, FileStorage, GeometryBuilder, InodeSize};

#[test]
fn formatted_images_are_clean_under_e2fsck() -> Result<(), Box<dyn std::error::Error>> {
    let e2fsck = ["e2fsck", "/usr/sbin/e2fsck"]
        .into_iter()
        .find(|candidate| Command::new(candidate).arg("-V").output().is_ok());
    let Some(e2fsck) = e2fsck else {
        if std::env::var_os("CAKWE_EXT4_SKIP_E2FSCK_ORACLE").is_some() {
            eprintln!("skipping e2fsck oracle test: CAKWE_EXT4_SKIP_E2FSCK_ORACLE is set");
            return Ok(());
        }
        return Err(
            "e2fsck not found: install e2fsprogs or set CAKWE_EXT4_SKIP_E2FSCK_ORACLE to skip"
                .into(),
        );
    };

    let directory = tempfile::tempdir()?;
    for (index, (block_size, inode_size, total_bytes)) in [
        (BlockSize::Size1024, InodeSize::Size128, 8 * 1024 * 1024),
        (BlockSize::Size1024, InodeSize::Size128, 16 * 1024 * 1024),
        (
            BlockSize::Size1024,
            InodeSize::Size128,
            20 * 8 * 1024 * 1024,
        ),
        (BlockSize::Size2048, InodeSize::Size256, 32 * 1024 * 1024),
        (BlockSize::Size4096, InodeSize::Size256, 128 * 1024 * 1024),
        (BlockSize::Size4096, InodeSize::Size4096, 128 * 1024 * 1024),
        (BlockSize::Size4096, InodeSize::Size256, 256 * 1024 * 1024),
    ]
    .iter()
    .enumerate()
    {
        let path = directory.path().join(format!("image-{index}.ext4"));
        let geometry = GeometryBuilder::new(*total_bytes)
            .block_size(*block_size)
            .inode_size(*inode_size)
            .build()?;
        let mut storage = FileStorage::create(&path, *total_bytes)?;
        cakwe_ext4::format_image(&mut storage, &geometry, [4; 16])?;
        drop(storage);

        let output = Command::new(e2fsck).arg("-fn").arg(&path).output()?;
        assert!(
            output.status.success(),
            "e2fsck failed for block size {} and inode size {}: {}",
            block_size.bytes(),
            inode_size.bytes(),
            String::from_utf8_lossy(&output.stdout)
        );
    }
    Ok(())
}
