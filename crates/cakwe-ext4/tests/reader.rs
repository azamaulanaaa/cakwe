//! Integration tests for the public reader API invalid-input paths.

use cakwe_ext4::{
    BlockSize, BlockStorage, FormatError, Geometry, GeometryBuilder, GeometryError, MemoryStorage,
    ParseError, ReadError, Reader, StorageError, SuperblockField,
};

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

struct FailingLenStorage {
    inner: MemoryStorage,
}

impl FailingLenStorage {
    fn new(inner: MemoryStorage) -> Self {
        Self { inner }
    }
}

impl BlockStorage for FailingLenStorage {
    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> std::result::Result<(), StorageError> {
        self.inner.read_at(offset, buffer)
    }

    fn write_at(&mut self, offset: u64, buffer: &[u8]) -> std::result::Result<(), StorageError> {
        self.inner.write_at(offset, buffer)
    }

    fn len(&self) -> u64 {
        0
    }

    fn try_len(&self) -> std::result::Result<u64, StorageError> {
        Err(StorageError::Io(std::io::Error::other(
            "metadata read failed",
        )))
    }
}

fn formatted(total_bytes: u64, block_size: BlockSize) -> TestResult<MemoryStorage> {
    let geometry = GeometryBuilder::new()
        .block_size(block_size)
        .build(total_bytes)?;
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
    let geometry: Geometry = GeometryBuilder::new()
        .block_size(BlockSize::Size1024)
        .build(16 * 1024 * 1024)?;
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
fn a_storage_length_error_reaches_format_and_reader() -> TestResult<()> {
    let geometry = GeometryBuilder::new()
        .block_size(BlockSize::Size1024)
        .build(8 * 1024 * 1024)?;
    let mut formatted = MemoryStorage::try_new(8 * 1024 * 1024)?;
    cakwe_ext4::format_image(&mut formatted, &geometry, [6; 16])?;

    let mut format_target = FailingLenStorage::new(formatted.clone());
    let Err(error) = cakwe_ext4::format_image(&mut format_target, &geometry, [6; 16]) else {
        return Err("format must fail when try_len fails".into());
    };
    assert!(matches!(error, FormatError::Storage(StorageError::Io(_))));

    let Err(error) = Reader::open(FailingLenStorage::new(formatted)) else {
        return Err("open must fail when try_len fails".into());
    };
    assert!(matches!(
        error.error(),
        ReadError::Storage(StorageError::Io(_))
    ));
    let recovered = error.into_storage();
    assert_eq!(recovered.len(), 0);
    assert!(recovered.is_empty());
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
