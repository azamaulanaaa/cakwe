//! Oracle test: a writer-built image must be clean under `e2fsck`.
//!
//! A missing `e2fsck` binary fails this test. Set the environment
//! variable `CAKWE_EXT4_SKIP_E2FSCK_ORACLE` to skip the test on a
//! host without e2fsprogs.

use std::io::Write as _;
use std::process::Command;

use cakwe_ext4::{FileStorage, GeometryBuilder, Meta, Reader, SpecialKind, Writer};

#[test]
fn a_writer_built_image_is_clean_under_e2fsck() -> Result<(), Box<dyn std::error::Error>> {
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
    let path = directory.path().join("image.ext4");
    let total_bytes = 128 * 1024 * 1024;
    let geometry = GeometryBuilder::new(total_bytes).build()?;
    let storage = FileStorage::create(&path, total_bytes)?;
    let mut writer = Writer::create(storage, geometry, [4; 16])?;

    writer.mkdir(b"/etc", Meta::new(0o755))?;
    {
        let mut file = writer.create_file(b"/etc/hostname", Meta::new(0o644))?;
        file.write_all(b"alpine\n")?;
        file.finish()?;
    }
    writer.symlink(b"/etc/localtime", b"../zoneinfo/UTC", Meta::new(0o777))?;
    writer.link(b"/etc/hostname", b"/etc/hostname-link")?;
    writer.create_special(
        b"/fifo",
        SpecialKind::Fifo,
        0,
        Meta::new(0o644).with_xattr(b"user.test".to_vec(), b"value".to_vec()),
    )?;
    writer.symlink(b"/longtarget", &[b'a'; 100], Meta::new(0o777))?;
    {
        let mut file = writer.create_file(b"/med", Meta::new(0o644))?;
        file.write_all(&[b'm'; 100])?;
        file.finish()?;
    }
    {
        let meta = Meta::new(0o644).with_xattr(b"user.big".to_vec(), vec![7_u8; 300]);
        let mut file = writer.create_file(b"/bigxattr", meta)?;
        file.write_all(b"x")?;
        file.finish()?;
    }

    writer.mkdir(b"/many", Meta::new(0o755))?;
    for index in 0..300_u32 {
        let path = format!("/many/file_number_{index:04}_with_a_long_name");
        let mut file = writer.create_file(path.as_bytes(), Meta::new(0o644))?;
        file.write_all(b"x")?;
        file.finish()?;
    }
    for index in 0..3_u32 {
        let path = format!("/many/café_{index}_with_a_long_name");
        let mut file = writer.create_file(path.as_bytes(), Meta::new(0o644))?;
        file.write_all(b"y")?;
        file.finish()?;
    }

    // Alternating data and zero blocks force many extents.
    let data_block = vec![0xA_u8; 4096];
    let zero_block = vec![0_u8; 4096];
    {
        let mut file = writer.create_file(b"/big", Meta::new(0o644))?;
        for _ in 0..1500 {
            file.write_all(&data_block)?;
            file.write_all(&zero_block)?;
        }
        file.finish()?;
    }

    writer.finish()?;
    let storage = writer.into_storage();
    let mut reader = Reader::open(storage)?;
    let big = reader.lookup(2, b"big")?.unwrap_or(0);
    let big_inode = reader.read_inode(big)?;
    assert_eq!(big_inode.size(), 1500 * 8192);
    drop(reader);

    let output = Command::new(e2fsck).arg("-fn").arg(&path).output()?;
    assert!(
        output.status.success(),
        "e2fsck failed: {}",
        String::from_utf8_lossy(&output.stdout)
    );

    // A 1024-byte block image with 255-byte names needs an interior node.
    let path2 = directory.path().join("image2.ext4");
    let geometry2 = GeometryBuilder::new(8 * 1024 * 1024)
        .block_size(cakwe_ext4::BlockSize::Size1024)
        .build()?;
    let mut writer2 = Writer::create(
        cakwe_ext4::FileStorage::create(&path2, 8 * 1024 * 1024)?,
        geometry2,
        [4; 16],
    )?;
    writer2.mkdir(b"/big", Meta::new(0o755))?;
    for index in 0..400_u32 {
        let path = format!("/big/f{index:0>254}");
        let mut file = writer2.create_file(path.as_bytes(), Meta::new(0o644))?;
        file.write_all(b"x")?;
        file.finish()?;
    }
    writer2.finish()?;
    drop(writer2.into_storage());

    let output = Command::new(e2fsck).arg("-fn").arg(&path2).output()?;
    assert!(
        output.status.success(),
        "e2fsck failed for the interior-node image: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    Ok(())
}
