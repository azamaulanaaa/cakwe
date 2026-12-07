//! Ext4 disk tests that do not need a network.

use std::io::Cursor;

use anyhow::Result;
use flate2::Compression;
use flate2::write::GzEncoder;
use runner_disk::{Error, Ext4Disk, GROUP_ALIGN, MIN_IMAGE_SIZE, file_layer};
use tar::{Builder as TarBuilder, EntryType, Header};

/// Build a tar archive in memory.
fn tar(entries: &[(&str, EntryType, &[u8], Option<&str>)]) -> Result<Vec<u8>> {
    let mut builder = TarBuilder::new(Vec::new());

    for (path, kind, data, link) in entries {
        let mut header = Header::new_gnu();
        header.set_entry_type(*kind);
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

    let mut reader = arcbox_ext4::Reader::new(base.path())?;
    assert!(reader.exists("/etc/hostname"));
    assert_eq!(reader.read_file("/etc/hostname", 0, None)?, b"debian\n");
    assert!(!reader.exists("/etc/remove-me"));
    assert!(reader.exists("/bin/sh"));

    Ok(())
}

#[test]
fn rejects_parent_segments_in_file_layer_paths() {
    for path in ["/../escape", "/a/../../escape", "/a/./b", "/./escape"] {
        assert!(
            matches!(
                file_layer(path, 0o644, b"data"),
                Err(Error::InvalidLayerPath(_))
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

    let mut reader = arcbox_ext4::Reader::new(base.path())?;
    assert_eq!(
        reader.read_file("/etc/os-release", 0, None)?,
        b"NAME=test\n"
    );

    Ok(())
}
