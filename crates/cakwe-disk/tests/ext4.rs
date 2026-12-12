//! Ext4 disk tests that do not need a network.

use std::io::Cursor;

use anyhow::Result;
use cakwe_disk::{Ext4Disk, GROUP_ALIGN, MIN_IMAGE_SIZE, OciError, file_layer};
use flate2::Compression;
use flate2::write::GzEncoder;
use tar::{Builder as TarBuilder, EntryType, Header};

/// Build a tar archive in memory.
fn tar(entries: &[(&str, EntryType, &[u8], Option<&str>)]) -> Result<Vec<u8>> {
    let mut builder = TarBuilder::new(Vec::new());

    for (path, kind, data, link) in entries {
        let mut header = Header::new_gnu();
        header.set_entry_type(*kind);
        if *kind == EntryType::Char {
            header.set_device_major(1)?;
            header.set_device_minor(3)?;
        }
        if *kind == EntryType::Block {
            header.set_device_major(8)?;
            header.set_device_minor(0)?;
        }
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_size(data.len() as u64);
        if let Some(link) = link {
            header.set_link_name(link)?;
        }
        header.set_cksum();
        builder.append_data(&mut header, path, *data)?;
    }

    Ok(builder.into_inner()?)
}

#[test]
fn applies_tar_streams_and_whiteouts() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let image = directory.path().join("base.ext4");

    let first = tar(&[
        ("etc/", EntryType::Directory, b"", None),
        ("etc/hostname", EntryType::Regular, b"alpine\n", None),
        ("etc/remove-me", EntryType::Regular, b"gone\n", None),
        ("bin/", EntryType::Directory, b"", None),
        ("bin/busybox", EntryType::Regular, b"#!/bin/sh\n", None),
        ("bin/sh", EntryType::Symlink, b"", Some("busybox")),
    ])?;

    let second = tar(&[
        ("etc/hostname", EntryType::Regular, b"debian\n", None),
        ("etc/.wh.remove-me", EntryType::Regular, b"", None),
    ])?;

    let mut disk = Ext4Disk::create(&image, MIN_IMAGE_SIZE, b"test")?;
    disk.add_tar(Cursor::new(first))?;
    disk.add_tar(Cursor::new(second))?;
    let base = disk.finish()?;

    assert_eq!(base.size(), MIN_IMAGE_SIZE);
    assert_eq!(base.size() % GROUP_ALIGN, 0);

    let mut reader = cakwe_ext4::Reader::open(cakwe_ext4::FileStorage::open(base.path())?)?;
    let etc = reader.lookup(2, b"etc")?.unwrap_or(0);
    let hostname = reader.lookup(etc, b"hostname")?.unwrap_or(0);
    let mut contents = [0_u8; 7];
    assert_eq!(reader.read_file(hostname, 0, &mut contents)?, 7);
    assert_eq!(&contents, b"debian\n");
    assert_eq!(reader.lookup(etc, b"remove-me")?, None);
    let bin = reader.lookup(2, b"bin")?.unwrap_or(0);
    assert!(reader.lookup(bin, b"sh")?.is_some());

    Ok(())
}

#[test]
fn rejects_parent_segments_in_file_layer_paths() {
    for path in ["/../escape", "/a/../../escape", "/a/./b", "/./escape"] {
        assert!(
            matches!(
                file_layer(path, 0o644, b"data"),
                Err(OciError::InvalidLayerPath(_))
            ),
            "path {path} must fail"
        );
    }
}

#[test]
fn reads_a_gzip_stream() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let image = directory.path().join("base.ext4");

    let plain = tar(&[
        ("etc/", EntryType::Directory, b"", None),
        ("etc/os-release", EntryType::Regular, b"NAME=test\n", None),
    ])?;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    std::io::Write::write_all(&mut encoder, &plain)?;
    let compressed = encoder.finish()?;
    assert_eq!(&compressed[..2], &[0x1f, 0x8b]);

    let mut disk = Ext4Disk::create(&image, MIN_IMAGE_SIZE, b"gzip")?;
    disk.add_tar(Cursor::new(compressed))?;
    let base = disk.finish()?;

    let mut reader = cakwe_ext4::Reader::open(cakwe_ext4::FileStorage::open(base.path())?)?;
    let etc = reader.lookup(2, b"etc")?.unwrap_or(0);
    let release = reader.lookup(etc, b"os-release")?.unwrap_or(0);
    let mut contents = [0_u8; 10];
    assert_eq!(reader.read_file(release, 0, &mut contents)?, 10);
    assert_eq!(&contents, b"NAME=test\n");

    Ok(())
}

#[test]
fn an_opaque_whiteout_removes_lower_children() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let image = directory.path().join("base.ext4");

    let first = tar(&[
        ("a/", EntryType::Directory, b"", None),
        ("a/old", EntryType::Regular, b"old\n", None),
    ])?;
    let second = tar(&[
        ("a/", EntryType::Directory, b"", None),
        ("a/.wh..wh..opq", EntryType::Regular, b"", None),
        ("a/new", EntryType::Regular, b"new\n", None),
    ])?;

    let mut disk = Ext4Disk::create(&image, MIN_IMAGE_SIZE, b"opaque")?;
    disk.add_tar(Cursor::new(first))?;
    disk.add_tar(Cursor::new(second))?;
    let base = disk.finish()?;

    let mut reader = cakwe_ext4::Reader::open(cakwe_ext4::FileStorage::open(base.path())?)?;
    let dir_a = reader.lookup(2, b"a")?.unwrap_or(0);
    assert_eq!(reader.lookup(dir_a, b"old")?, None);
    let new_inode = reader.lookup(dir_a, b"new")?.unwrap_or(0);
    let mut contents = [0_u8; 4];
    assert_eq!(reader.read_file(new_inode, 0, &mut contents)?, 4);
    assert_eq!(&contents, b"new\n");
    Ok(())
}

#[test]
fn a_hardlink_chain_with_mixed_path_styles_resolves() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let image = directory.path().join("base.ext4");

    let layer = tar(&[
        ("etc/", EntryType::Directory, b"", None),
        ("etc/hostname", EntryType::Regular, b"chain\n", None),
        ("etc/link1", EntryType::Link, b"", Some("./etc/hostname")),
        ("etc/link2", EntryType::Link, b"", Some("etc/link1")),
    ])?;

    let mut disk = Ext4Disk::create(&image, MIN_IMAGE_SIZE, b"chain")?;
    disk.add_tar(Cursor::new(layer))?;
    let base = disk.finish()?;

    let mut reader = cakwe_ext4::Reader::open(cakwe_ext4::FileStorage::open(base.path())?)?;
    let etc = reader.lookup(2, b"etc")?.unwrap_or(0);
    let link2 = reader.lookup(etc, b"link2")?.unwrap_or(0);
    let mut contents = [0_u8; 6];
    assert_eq!(reader.read_file(link2, 0, &mut contents)?, 6);
    assert_eq!(&contents, b"chain\n");
    Ok(())
}

#[test]
fn a_char_device_entry_becomes_a_device_node() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let image = directory.path().join("base.ext4");

    let layer = tar(&[("null", EntryType::Char, b"", None)])?;

    let mut disk = Ext4Disk::create(&image, MIN_IMAGE_SIZE, b"chardev")?;
    disk.add_tar(Cursor::new(layer))?;
    let base = disk.finish()?;

    let mut reader = cakwe_ext4::Reader::open(cakwe_ext4::FileStorage::open(base.path())?)?;
    let null_inode = reader.lookup(2, b"null")?.unwrap_or(0);
    let inode = reader.read_inode(null_inode)?;
    assert_eq!(inode.mode() & 0xF000, 0x2000);
    assert_eq!(&inode.block()[0..4], &259_u32.to_le_bytes());
    Ok(())
}

#[test]
fn a_binary_pax_xattr_value_is_stored() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let image = directory.path().join("base.ext4");

    let mut bytes = Vec::new();
    {
        let mut builder = TarBuilder::new(&mut bytes);
        builder
            .append_pax_extensions([("SCHILY.xattr.user.test", b"binary\xffvalue".as_slice())])?;
        let mut header = Header::new_gnu();
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_size(1);
        builder.append_data(&mut header, "file", &b"x"[..])?;
        builder.finish()?;
    }

    let mut disk = Ext4Disk::create(&image, MIN_IMAGE_SIZE, b"pax")?;
    disk.add_tar(Cursor::new(bytes))?;
    let base = disk.finish()?;

    let image_bytes = std::fs::read(base.path())?;
    let needle: &[u8] = b"binary\xffvalue";
    assert!(
        image_bytes
            .windows(needle.len())
            .any(|window| window == needle),
        "the binary xattr value is stored in the image"
    );
    Ok(())
}
