//! Errors from parsing and encoding on-disk structures.
//!
//! Parsing is one situation in this crate. The superblock, group
//! descriptor, inode, extent, and directory parsers share this error
//! type. Geometry, storage, format, reader, and writer failures use
//! their own error types and wrap this type where sound.

use crate::extent::ExtentField;

/// An error from parsing or encoding one on-disk structure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ParseError {
    /// The buffer length is not the expected length.
    #[error(
        "the buffer length `{actual}` in bytes is not the expected length `{expected}` in bytes"
    )]
    InvalidLength {
        /// The expected length in bytes.
        expected: usize,
        /// The actual length in bytes.
        actual: usize,
    },

    /// The superblock magic is not the ext4 magic.
    #[error("the superblock magic `{0}` is not the ext4 magic")]
    InvalidSuperblockMagic(u16),

    /// The extent magic is not the ext4 extent magic.
    #[error("the extent magic `{0}` is not the ext4 extent magic")]
    InvalidExtentMagic(u16),

    /// The inode size is not a supported inode size.
    #[error("the inode size `{0}` in bytes is not a supported inode size")]
    InvalidInodeSize(usize),

    /// The directory entry at one offset is not valid.
    #[error("the directory entry at byte offset `{0}` is not valid")]
    InvalidDirectoryEntry(u32),

    /// The block number does not fit in the 48-bit on-disk field.
    #[error("the block number `{0}` does not fit in 48 bits")]
    BlockNumberTooLarge(u64),

    /// The stored block count does not fit in the 48-bit on-disk field.
    #[error("the block count `{0}` does not fit in 48 bits")]
    BlocksCountTooLarge(u64),

    /// One extent field value is not valid.
    #[error("the extent field `{field}` with value `{value}` is not supported")]
    InvalidExtentField {
        /// The extent field.
        field: ExtentField,
        /// The field value from the caller.
        value: u64,
    },

    /// The directory entry name length is not valid.
    #[error("the directory entry name length `{0}` is not valid")]
    InvalidNameLength(usize),

    /// The extra inode field is not present in this inode.
    #[error("the extra inode field is not present")]
    ExtraFieldNotPresent,

    /// The timestamp seconds are outside the representable range.
    #[error("the timestamp seconds `{0}` are outside the representable range")]
    TimestampOutOfRange(i64),

    /// The timestamp nanoseconds are outside the representable range.
    #[error("the timestamp nanoseconds `{0}` are outside the representable range")]
    InvalidNanos(u32),

    /// The directory hash version is not supported.
    #[error("the directory hash version `{version}` is not supported")]
    UnsupportedHashVersion {
        /// The hash version from the directory or the superblock.
        version: u8,
    },

    /// The directory indirect levels are not supported.
    #[error("the directory indirect levels `{levels}` are not supported")]
    UnsupportedIndirectLevels {
        /// The indirect level count from the directory root.
        levels: u8,
    },
}

/// A result with [`ParseError`] as the error type.
pub(crate) type Result<T> = std::result::Result<T, ParseError>;

#[cfg(test)]
mod error_tests {
    use super::ParseError;
    use crate::extent::ExtentField;

    fn all_errors() -> Vec<ParseError> {
        vec![
            ParseError::InvalidLength {
                expected: 1024,
                actual: 512,
            },
            ParseError::InvalidSuperblockMagic(4660),
            ParseError::InvalidExtentMagic(4660),
            ParseError::InvalidInodeSize(100),
            ParseError::InvalidDirectoryEntry(128),
            ParseError::BlockNumberTooLarge(281_474_976_710_656),
            ParseError::BlocksCountTooLarge(281_474_976_710_656),
            ParseError::InvalidExtentField {
                field: ExtentField::Entries,
                value: 6,
            },
            ParseError::InvalidNameLength(256),
            ParseError::ExtraFieldNotPresent,
            ParseError::TimestampOutOfRange(-1),
            ParseError::InvalidNanos(1_000_000_000),
            ParseError::UnsupportedHashVersion { version: 2 },
            ParseError::UnsupportedIndirectLevels { levels: 3 },
        ]
    }

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<ParseError>();
    }

    #[test]
    fn all_errors_covers_each_variant() {
        assert_eq!(all_errors().len(), 14);
    }

    #[test]
    fn messages_have_no_semicolon() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
            assert!(
                !message.ends_with('.'),
                "the message must contain no trailing period: {message}"
            );
        }
    }

    #[test]
    fn messages_keep_the_exact_text() {
        let cases = [
            (
                ParseError::InvalidLength {
                    expected: 1024,
                    actual: 512,
                },
                "the buffer length `512` in bytes is not the expected length `1024` in bytes",
            ),
            (
                ParseError::InvalidSuperblockMagic(4660),
                "the superblock magic `4660` is not the ext4 magic",
            ),
            (
                ParseError::InvalidExtentMagic(4660),
                "the extent magic `4660` is not the ext4 extent magic",
            ),
            (
                ParseError::InvalidInodeSize(100),
                "the inode size `100` in bytes is not a supported inode size",
            ),
            (
                ParseError::InvalidDirectoryEntry(128),
                "the directory entry at byte offset `128` is not valid",
            ),
            (
                ParseError::BlockNumberTooLarge(281_474_976_710_656),
                "the block number `281474976710656` does not fit in 48 bits",
            ),
            (
                ParseError::BlocksCountTooLarge(281_474_976_710_656),
                "the block count `281474976710656` does not fit in 48 bits",
            ),
            (
                ParseError::InvalidExtentField {
                    field: ExtentField::Entries,
                    value: 6,
                },
                "the extent field `extent_entries` with value `6` is not supported",
            ),
            (
                ParseError::InvalidNameLength(256),
                "the directory entry name length `256` is not valid",
            ),
            (
                ParseError::ExtraFieldNotPresent,
                "the extra inode field is not present",
            ),
            (
                ParseError::TimestampOutOfRange(-1),
                "the timestamp seconds `-1` are outside the representable range",
            ),
            (
                ParseError::InvalidNanos(1_000_000_000),
                "the timestamp nanoseconds `1000000000` are outside the representable range",
            ),
            (
                ParseError::UnsupportedHashVersion { version: 2 },
                "the directory hash version `2` is not supported",
            ),
            (
                ParseError::UnsupportedIndirectLevels { levels: 3 },
                "the directory indirect levels `3` are not supported",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }
    }
}
