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

impl ParseError {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidLength { .. } => "ext4.parse.invalid_length",
            Self::InvalidSuperblockMagic(_) => "ext4.parse.invalid_superblock_magic",
            Self::InvalidExtentMagic(_) => "ext4.parse.invalid_extent_magic",
            Self::InvalidInodeSize(_) => "ext4.parse.invalid_inode_size",
            Self::InvalidDirectoryEntry(_) => "ext4.parse.invalid_directory_entry",
            Self::BlockNumberTooLarge(_) => "ext4.parse.block_number_too_large",
            Self::BlocksCountTooLarge(_) => "ext4.parse.blocks_count_too_large",
            Self::InvalidExtentField { .. } => "ext4.parse.invalid_extent_field",
            Self::InvalidNameLength(_) => "ext4.parse.invalid_name_length",
            Self::ExtraFieldNotPresent => "ext4.parse.extra_field_not_present",
            Self::TimestampOutOfRange(_) => "ext4.parse.timestamp_out_of_range",
            Self::InvalidNanos(_) => "ext4.parse.invalid_nanos",
            Self::UnsupportedHashVersion { .. } => "ext4.parse.unsupported_hash_version",
            Self::UnsupportedIndirectLevels { .. } => "ext4.parse.unsupported_indirect_levels",
        }
    }
}

/// A result with [`ParseError`] as the error type.
pub(crate) type Result<T> = std::result::Result<T, ParseError>;
