//! Positional block storage for one image.
//!
//! The format and read code work through this trait.
//! The trait keeps the filesystem code independent of the file type.
//! A caller can use a file during production.
//! A caller can use memory during tests.

use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::Path;

/// An error from block storage operations.
///
/// This is the storage situation only. Format, geometry, and reader
/// failures use their own error types and wrap this type where sound.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StorageError {
    /// The block storage returned an error.
    #[error("the block storage operation failed: {0}")]
    Io(#[from] std::io::Error),

    /// The size needs more than 32-bit block numbers.
    #[error("the size `{0}` in bytes is larger than the 32-bit block limit")]
    SizeTooLarge(u64),
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static>() {}
    assert_send_sync::<StorageError>();
};

/// Positional storage for ext4 blocks and bytes.
///
/// `read_at` and `write_at` use an absolute byte offset from the image start.
/// Each of those methods returns an error for a short transfer.
/// Each of those methods returns an error for an offset past the image end.
/// `len` and `is_empty` cannot fail.
/// `try_len` can return a storage error.
pub trait BlockStorage {
    /// Read bytes at one absolute offset.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] when the read fails or reads too few bytes.
    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> std::result::Result<(), StorageError>;

    /// Write bytes at one absolute offset.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] when the write fails or writes too few bytes.
    fn write_at(&mut self, offset: u64, buffer: &[u8]) -> std::result::Result<(), StorageError>;

    /// Return the storage size in bytes.
    ///
    /// The length is infallible by design. This is a documented sentinel
    /// quirk: an implementation with no representable length returns
    /// `u64::MAX`, and an implementation whose metadata lookup fails
    /// returns `0`. Callers must not treat a sentinel as a real length.
    /// Prefer [`BlockStorage::try_len`] when the size is needed for
    /// validation or an error must reach the caller.
    #[must_use]
    fn len(&self) -> u64;

    /// Return the storage size in bytes or a storage error.
    ///
    /// The default calls [`BlockStorage::len`] so existing implementations
    /// stay compatible. The built-in storage implementations report
    /// metadata failures and unrepresentable lengths separately.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] when the storage metadata cannot be
    /// read. Returns [`StorageError::SizeTooLarge`] when the length cannot
    /// be represented.
    fn try_len(&self) -> std::result::Result<u64, StorageError> {
        Ok(self.len())
    }

    /// Return true when the storage size is zero bytes.
    #[must_use]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Block storage in one memory buffer.
///
/// The buffer has a fixed size after creation.
/// A write past the buffer end returns an error.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct MemoryStorage {
    bytes: Vec<u8>,
}

impl MemoryStorage {
    /// Create storage with `size` zero bytes.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::SizeTooLarge`] when the size needs 32-bit block numbers.
    /// Returns [`StorageError::Io`] when the allocation fails.
    pub fn try_new(size: u64) -> std::result::Result<Self, StorageError> {
        let length = usize::try_from(size).map_err(|_| StorageError::SizeTooLarge(size))?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(length).map_err(|_| {
            StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::OutOfMemory,
                "storage allocation failed",
            ))
        })?;
        bytes.resize(length, 0);
        Ok(Self { bytes })
    }
}

impl BlockStorage for MemoryStorage {
    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> std::result::Result<(), StorageError> {
        let start = usize::try_from(offset).map_err(|_| short_io())?;
        let end = start.checked_add(buffer.len()).ok_or_else(short_io)?;
        let slice = self.bytes.get(start..end).ok_or_else(short_io)?;
        buffer.copy_from_slice(slice);
        Ok(())
    }

    fn write_at(&mut self, offset: u64, buffer: &[u8]) -> std::result::Result<(), StorageError> {
        let start = usize::try_from(offset).map_err(|_| short_io())?;
        let end = start.checked_add(buffer.len()).ok_or_else(short_io)?;
        let slice = self.bytes.get_mut(start..end).ok_or_else(short_io)?;
        slice.copy_from_slice(buffer);
        Ok(())
    }

    fn len(&self) -> u64 {
        // Documented sentinel: see the trait-level `len` documentation.
        debug_assert!(
            u64::try_from(self.bytes.len()).is_ok(),
            "memory storage length {} must fit in u64",
            self.bytes.len()
        );
        u64::try_from(self.bytes.len()).unwrap_or(u64::MAX)
    }

    fn try_len(&self) -> std::result::Result<u64, StorageError> {
        u64::try_from(self.bytes.len()).map_err(|_| StorageError::SizeTooLarge(u64::MAX))
    }
}

/// Block storage in one file.
///
/// The file must exist for [`FileStorage::open`].
/// The create constructor truncates the file to the given size.
#[derive(Debug)]
pub struct FileStorage {
    file: std::fs::File,
}

impl FileStorage {
    /// Open one existing file for reading and writing.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] when the open fails.
    pub fn open(path: impl AsRef<Path>) -> std::result::Result<Self, StorageError> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.as_ref())?;
        Ok(Self { file })
    }

    /// Create one file with `size` bytes.
    ///
    /// The constructor truncates an existing file.
    /// The constructor extends a new file with zero bytes.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] when the create or the size operation fails.
    pub fn create(path: impl AsRef<Path>, size: u64) -> std::result::Result<Self, StorageError> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path.as_ref())?;
        file.set_len(size)?;
        Ok(Self { file })
    }
}

impl BlockStorage for FileStorage {
    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> std::result::Result<(), StorageError> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(buffer)?;
        Ok(())
    }

    fn write_at(&mut self, offset: u64, buffer: &[u8]) -> std::result::Result<(), StorageError> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(buffer)?;
        Ok(())
    }

    fn len(&self) -> u64 {
        // Documented sentinel: a failed metadata lookup returns 0.
        // See the trait-level `len` documentation.
        self.file.metadata().map_or(0, |metadata| metadata.len())
    }

    fn try_len(&self) -> std::result::Result<u64, StorageError> {
        Ok(self.file.metadata()?.len())
    }
}

/// Return one short-transfer I/O error.
fn short_io() -> StorageError {
    StorageError::Io(std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        "short block storage transfer",
    ))
}

#[cfg(test)]
mod tests {
    use super::{BlockStorage, FileStorage, MemoryStorage, StorageError};

    #[test]
    fn memory_storage_round_trips_bytes() -> std::result::Result<(), StorageError> {
        let mut storage = MemoryStorage::try_new(16)?;
        storage.write_at(4, b"ext4")?;
        let mut buffer = [0_u8; 4];
        storage.read_at(4, &mut buffer)?;
        assert_eq!(&buffer, b"ext4");
        Ok(())
    }

    #[test]
    fn memory_storage_rejects_a_read_past_the_end() -> std::result::Result<(), StorageError> {
        let mut storage = MemoryStorage::try_new(4)?;
        let mut buffer = [0_u8; 4];
        let result = storage.read_at(2, &mut buffer);
        assert!(result.is_err());
        Ok(())
    }

    #[test]
    fn memory_storage_rejects_a_write_past_the_end() -> std::result::Result<(), StorageError> {
        let mut storage = MemoryStorage::try_new(4)?;
        let result = storage.write_at(2, b"ext4");
        assert!(result.is_err());
        Ok(())
    }

    #[test]
    fn memory_storage_reports_its_length() -> std::result::Result<(), StorageError> {
        let storage = MemoryStorage::try_new(128)?;
        assert_eq!(storage.len(), 128);
        assert_eq!(storage.try_len()?, 128);
        assert!(!storage.is_empty());
        Ok(())
    }

    #[test]
    fn default_try_len_uses_len_and_keeps_is_empty() -> std::result::Result<(), StorageError> {
        struct LenOnlyStorage(u64);

        impl BlockStorage for LenOnlyStorage {
            fn read_at(
                &mut self,
                _offset: u64,
                _buffer: &mut [u8],
            ) -> std::result::Result<(), StorageError> {
                Ok(())
            }

            fn write_at(
                &mut self,
                _offset: u64,
                _buffer: &[u8],
            ) -> std::result::Result<(), StorageError> {
                Ok(())
            }

            fn len(&self) -> u64 {
                self.0
            }
        }

        let empty = LenOnlyStorage(0);
        assert_eq!(empty.try_len()?, 0);
        assert!(empty.is_empty());
        let nonempty = LenOnlyStorage(42);
        assert_eq!(nonempty.try_len()?, 42);
        assert!(!nonempty.is_empty());
        Ok(())
    }

    #[test]
    fn file_storage_round_trips_bytes() -> std::result::Result<(), StorageError> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("image.ext4");
        let mut storage = FileStorage::create(&path, 16)?;
        storage.write_at(0, b"ext4")?;
        let mut buffer = [0_u8; 4];
        storage.read_at(0, &mut buffer)?;
        assert_eq!(&buffer, b"ext4");
        assert_eq!(storage.len(), 16);
        assert_eq!(storage.try_len()?, 16);
        Ok(())
    }
    #[test]
    fn storage_error_messages_are_stable() {
        let io = StorageError::Io(std::io::Error::other("test failure"));
        assert_eq!(
            io.to_string(),
            "the block storage operation failed: test failure"
        );
        assert_eq!(
            StorageError::SizeTooLarge(1024).to_string(),
            "the size `1024` in bytes is larger than the 32-bit block limit"
        );
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<StorageError>();
    }
}

#[cfg(test)]
mod error_tests {
    use super::StorageError;

    fn all_errors() -> Vec<StorageError> {
        vec![
            StorageError::Io(std::io::Error::other("test failure")),
            StorageError::SizeTooLarge(1_099_511_627_776),
        ]
    }

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<StorageError>();
    }

    #[test]
    fn all_errors_covers_each_variant() {
        assert_eq!(all_errors().len(), 2);
    }

    #[test]
    fn messages_have_no_semicolon() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
        }
    }

    #[test]
    fn messages_keep_the_exact_text() {
        let cases = [
            (
                StorageError::Io(std::io::Error::other("test failure")),
                "the block storage operation failed: test failure",
            ),
            (
                StorageError::SizeTooLarge(1_099_511_627_776),
                "the size `1099511627776` in bytes is larger than the 32-bit block limit",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }
    }
}
