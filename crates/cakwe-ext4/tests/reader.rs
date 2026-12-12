//! Integration tests for the public reader API invalid-input paths.

use cakwe_ext4::{
    BlockSize, BlockStorage, Geometry, GeometryBuilder, GeometryError, MemoryStorage, ParseError,
    ReadError, Reader, SuperblockField,
};

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

fn formatted(total_bytes: u64, block_size: BlockSize) -> TestResult<MemoryStorage> {
    let geometry = GeometryBuilder::new(total_bytes)
        .block_size(block_size)
        .build()?;
    let mut storage = MemoryStorage::try_new(total_bytes)?;
    cakwe_ext4::format_image(&mut storage, &geometry, [6; 16])?;
    Ok(storage)
}

#[test]
fn a_zero_image_open_fails_and_returns_the_storage() -> TestResult<()> {
    let storage = MemoryStorage::try_new(8 * 1024 * 1024)?;
    let Err(error) = Reader::open(storage) else {
        return Err("open must fail".into());
    };
    assert!(matches!(
        error.error(),
        ReadError::Parse(ParseError::InvalidSuperblockMagic(0))
    ));
    let storage = error.into_storage();
    assert_eq!(storage.len(), 8 * 1024 * 1024);
    Ok(())
}

#[test]
fn an_unsupported_feature_bit_is_rejected() -> TestResult<()> {
    let mut storage = formatted(8 * 1024 * 1024, BlockSize::Size1024)?;
    // The kernel feature_incompat field sits at superblock offset 0x60.
    let mut word = [0_u8; 4];
    storage.read_at(1024 + 0x60, &mut word)?;
    let flags = u32::from_le_bytes(word) | 0x80;
    storage.write_at(1024 + 0x60, &flags.to_le_bytes())?;
    let Err(error) = Reader::open(storage) else {
        return Err("open must fail".into());
    };
    assert!(matches!(
        error.error(),
        ReadError::Geometry(GeometryError::UnsupportedSuperblock {
            field: SuperblockField::FeatureIncompat,
            value: 33474
        })
    ));
    Ok(())
}

#[test]
fn a_truncated_image_reports_a_block_count_mismatch() -> TestResult<()> {
    let geometry: Geometry = GeometryBuilder::new(16 * 1024 * 1024)
        .block_size(BlockSize::Size1024)
        .build()?;
    let mut full = MemoryStorage::try_new(16 * 1024 * 1024)?;
    cakwe_ext4::format_image(&mut full, &geometry, [6; 16])?;
    let mut storage = MemoryStorage::try_new(8 * 1024 * 1024)?;
    let mut superblock_bytes = [0_u8; 1024];
    full.read_at(1024, &mut superblock_bytes)?;
    storage.write_at(1024, &superblock_bytes)?;
    let Err(error) = Reader::open(storage) else {
        return Err("open must fail".into());
    };
    assert!(matches!(
        error.error(),
        ReadError::BlockCountMismatch { .. }
    ));
    Ok(())
}

#[test]
fn invalid_inode_numbers_and_kinds_are_rejected() -> TestResult<()> {
    let storage = formatted(16 * 1024 * 1024, BlockSize::Size1024)?;
    let mut reader = Reader::open(storage)?;
    assert!(matches!(
        reader.read_inode(0),
        Err(ReadError::InvalidInodeNumber(0))
    ));
    assert!(matches!(
        reader.read_inode(999_999),
        Err(ReadError::InvalidInodeNumber(999_999))
    ));
    assert!(matches!(
        reader.read_dir(3),
        Err(ReadError::NotDirectory(3))
    ));
    let mut buffer = [0_u8; 4];
    assert!(matches!(
        reader.read_file(2, 0, &mut buffer),
        Err(ReadError::NotRegularFile(2))
    ));
    assert!(matches!(
        reader.read_symlink_target(2),
        Err(ReadError::NotSymbolicLink(2))
    ));
    assert_eq!(reader.lookup(2, b"missing")?, None);
    Ok(())
}
