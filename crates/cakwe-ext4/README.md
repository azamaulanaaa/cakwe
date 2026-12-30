# cakwe-ext4

This crate creates and reads a basic ext4 filesystem subset in pure Rust.

The crate works on one image file or one in-memory buffer.
It needs no root permission, no kernel mount, and no external tool.

## Main API

- `Geometry` and `GeometryBuilder` calculate the filesystem layout for a byte size.
- `BlockSize` and `InodeSize` select the supported geometry values.
- `BlockStorage` is the storage trait. `MemoryStorage` and `FileStorage` implement it.
- `format_image` writes an empty filesystem to storage.
- `Writer` creates and changes directories, files, symbolic links, hard links, and special files.
- `FileWriter` streams file data into one file inode.
- `Meta` and `Xattr` set inode metadata and extended attributes.
- `Reader` opens an image and reads inodes, directories, files, and symbolic links.
- `Superblock`, `GroupDescriptor`, `Inode`, `DirEntry`, and the extent types expose on-disk records.
- `GeometryError`, `FormatError`, `StorageError`, `WriteError`, `OpenError`, `ReadError`, and `ParseError` are the error types.

## Usage

```rust
use std::io::Write as _;

use cakwe_ext4::{GeometryBuilder, MemoryStorage, Meta, ROOT_INODE, Reader, Writer};

fn example() -> Result<(), Box<dyn std::error::Error>> {
    let total_bytes = 128 * 1024 * 1024;
    let geometry = GeometryBuilder::new().build(total_bytes)?;
    let mut writer = Writer::create(
        MemoryStorage::try_new(total_bytes)?,
        geometry,
        [7; 16],
    )?;
    writer.mkdir(b"/etc", Meta::new(0o755))?;
    {
        let mut file = writer.create_file(b"/etc/hostname", Meta::new(0o644))?;
        file.write_all(b"alpine\n")?;
        file.finish()?;
    }
    writer.finish()?;

    let mut reader = Reader::open(writer.into_storage())?;
    let etc = reader.lookup(ROOT_INODE, b"etc")?.ok_or("missing /etc")?;
    let hostname = reader
        .lookup(etc, b"hostname")?
        .ok_or("missing /etc/hostname")?;
    let mut buffer = [0_u8; 7];
    reader.read_file(hostname, 0, &mut buffer)?;
    assert_eq!(&buffer, b"alpine\n");
    Ok(())
}
```

## Supported subset

The crate supports block sizes of 1024, 2048, and 4096 bytes.
It supports inode sizes from 128 to 4096 bytes.
The inode size must not be larger than the block size.

The image has no journal, no 64-bit block addresses, and no metadata checksums.
The writer indexes large directories and writes extent trees at any depth.
The reader rejects an image with an unsupported feature.

## Features and platforms

The crate has no Cargo features.

The crate is pure Rust and portable.
It uses only the storage that the caller supplies.

## Documentation

See the repository documentation for the documentation index and the Rust SDK.

## License

This crate is dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
