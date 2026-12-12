//! Extent tree entries.
//!
//! Each header is 12 bytes.
//! Each leaf entry is 12 bytes.
//! Each index entry is 12 bytes.
//! The header starts each extent block and each inode extent area.
//! The parse functions validate the header magic and the buffer length.
//! The parse functions do not follow block numbers.

use crate::binary::{read_u16, read_u32, write_u16, write_u32};
use crate::parse::{ParseError, Result};
use crate::spec::EXTENT_HEADER_MAGIC;

/// The size of one extent header in bytes.
pub const HEADER_SIZE: usize = 12;

/// The size of one extent leaf entry in bytes.
pub const LEAF_SIZE: usize = 12;

/// The size of one extent index entry in bytes.
pub const INDEX_SIZE: usize = 12;

/// The maximum extent tree depth in the inode area.
pub const MAX_DEPTH: u16 = 5;

/// One extent field name.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum ExtentField {
    /// The extent depth field.
    Depth,
    /// The extent entries field.
    Entries,
    /// The extent length field.
    Length,
    /// The extent logical block field.
    LogicalBlock,
    /// The inode flags field.
    Flags,
}

impl std::fmt::Display for ExtentField {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Depth => "extent_depth",
            Self::Entries => "extent_entries",
            Self::Length => "extent_length",
            Self::LogicalBlock => "extent_logical_block",
            Self::Flags => "inode_flags",
        })
    }
}

/// The stored length at and above which an extent is unwritten.
const UNWRITTEN_LENGTH_THRESHOLD: u16 = 0x8000;

const HEADER_OFF_MAGIC: usize = 0;
const HEADER_OFF_ENTRIES: usize = 2;
const HEADER_OFF_MAX: usize = 4;
const HEADER_OFF_DEPTH: usize = 6;
const HEADER_OFF_GENERATION: usize = 8;

const LEAF_OFF_LOGICAL_BLOCK: usize = 0;
const LEAF_OFF_LENGTH: usize = 4;
const LEAF_OFF_START_HI: usize = 6;
const LEAF_OFF_START_LO: usize = 8;

const INDEX_OFF_LOGICAL_BLOCK: usize = 0;
const INDEX_OFF_LEAF_LO: usize = 4;
const INDEX_OFF_LEAF_HI: usize = 8;
const INDEX_OFF_RESERVED: usize = 10;

/// One extent header.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ExtentHeader {
    entries: u16,
    max: u16,
    depth: u16,
    generation: u32,
}

impl ExtentHeader {
    /// Create a header after validating the entry count and depth.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::InvalidExtentField`] when `entries` exceeds
    /// `max`, or when `depth` exceeds [`crate::EXTENT_MAX_DEPTH`].
    pub fn try_new(
        entries: u16,
        max: u16,
        depth: u16,
        generation: u32,
    ) -> std::result::Result<Self, ParseError> {
        if entries > max {
            return Err(ParseError::InvalidExtentField {
                field: ExtentField::Entries,
                value: u64::from(entries),
            });
        }
        if depth > MAX_DEPTH {
            return Err(ParseError::InvalidExtentField {
                field: ExtentField::Depth,
                value: u64::from(depth),
            });
        }
        Ok(Self {
            entries,
            max,
            depth,
            generation,
        })
    }

    /// Create a header from raw counts without validation.
    ///
    /// This is an unchecked on-disk constructor. It can encode counts
    /// that validation would reject, such as an entry count above the
    /// maximum. It exists for raw round trips. Prefer
    /// [`ExtentHeader::try_new`] for constructed values.
    #[must_use]
    pub fn new_unchecked(entries: u16, max: u16, depth: u16, generation: u32) -> Self {
        Self {
            entries,
            max,
            depth,
            generation,
        }
    }

    /// Parse one header from at least [`crate::EXTENT_HEADER_SIZE`] bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::InvalidLength`] when the buffer is too short.
    /// Returns [`ParseError::InvalidExtentMagic`] when the magic differs.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_SIZE {
            return Err(ParseError::InvalidLength {
                expected: HEADER_SIZE,
                actual: bytes.len(),
            });
        }
        let magic = read_u16(bytes, HEADER_OFF_MAGIC);
        if magic != EXTENT_HEADER_MAGIC {
            return Err(ParseError::InvalidExtentMagic(magic));
        }
        Ok(Self {
            entries: read_u16(bytes, HEADER_OFF_ENTRIES),
            max: read_u16(bytes, HEADER_OFF_MAX),
            depth: read_u16(bytes, HEADER_OFF_DEPTH),
            generation: read_u32(bytes, HEADER_OFF_GENERATION),
        })
    }

    /// Write the header into at least [`crate::EXTENT_HEADER_SIZE`] bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::InvalidLength`] when the buffer is too short.
    pub fn write_to(&self, bytes: &mut [u8]) -> Result<()> {
        if bytes.len() < HEADER_SIZE {
            return Err(ParseError::InvalidLength {
                expected: HEADER_SIZE,
                actual: bytes.len(),
            });
        }
        write_u16(bytes, HEADER_OFF_MAGIC, EXTENT_HEADER_MAGIC);
        write_u16(bytes, HEADER_OFF_ENTRIES, self.entries);
        write_u16(bytes, HEADER_OFF_MAX, self.max);
        write_u16(bytes, HEADER_OFF_DEPTH, self.depth);
        write_u32(bytes, HEADER_OFF_GENERATION, self.generation);
        Ok(())
    }

    /// Return the entry count.
    #[must_use]
    pub fn entries(&self) -> u16 {
        self.entries
    }

    /// Return the maximum entry count.
    #[must_use]
    pub fn max(&self) -> u16 {
        self.max
    }

    /// Return the tree depth.
    #[must_use]
    pub fn depth(&self) -> u16 {
        self.depth
    }

    /// Return the generation number.
    #[must_use]
    pub fn generation(&self) -> u32 {
        self.generation
    }
}

/// One extent leaf entry.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ExtentLeaf {
    logical_block: u32,
    length: u16,
    start_hi: u16,
    start_lo: u32,
}

impl ExtentLeaf {
    /// Create a leaf after validating the length and physical start.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::InvalidExtentField`] when the length is
    /// zero. Returns [`ParseError::BlockNumberTooLarge`] when the start
    /// does not fit in 48 bits.
    pub fn try_new(
        logical_block: u32,
        length: u16,
        start: u64,
    ) -> std::result::Result<Self, ParseError> {
        if length == 0 {
            return Err(ParseError::InvalidExtentField {
                field: ExtentField::Length,
                value: u64::from(length),
            });
        }
        if start >> 48 != 0 {
            return Err(ParseError::BlockNumberTooLarge(start));
        }
        Ok(Self::new_unchecked(logical_block, length, start))
    }

    /// Create a leaf from raw values without validation.
    ///
    /// This is an unchecked on-disk constructor. The start value is
    /// truncated to the low 48 bits. It exists for raw round trips.
    /// Prefer [`ExtentLeaf::try_new`] for constructed values.
    #[must_use]
    pub fn new_unchecked(logical_block: u32, length: u16, start: u64) -> Self {
        Self {
            logical_block,
            length,
            start_hi: (start >> 32) as u16,
            start_lo: start as u32,
        }
    }

    /// Parse one leaf from at least [`crate::EXTENT_LEAF_SIZE`] bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::InvalidLength`] when the buffer is too short.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < LEAF_SIZE {
            return Err(ParseError::InvalidLength {
                expected: LEAF_SIZE,
                actual: bytes.len(),
            });
        }
        Ok(Self {
            logical_block: read_u32(bytes, LEAF_OFF_LOGICAL_BLOCK),
            length: read_u16(bytes, LEAF_OFF_LENGTH),
            start_hi: read_u16(bytes, LEAF_OFF_START_HI),
            start_lo: read_u32(bytes, LEAF_OFF_START_LO),
        })
    }

    /// Write the leaf into at least [`crate::EXTENT_LEAF_SIZE`] bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::InvalidLength`] when the buffer is too short.
    pub fn write_to(&self, bytes: &mut [u8]) -> Result<()> {
        if bytes.len() < LEAF_SIZE {
            return Err(ParseError::InvalidLength {
                expected: LEAF_SIZE,
                actual: bytes.len(),
            });
        }
        write_u32(bytes, LEAF_OFF_LOGICAL_BLOCK, self.logical_block);
        write_u16(bytes, LEAF_OFF_LENGTH, self.length);
        write_u16(bytes, LEAF_OFF_START_HI, self.start_hi);
        write_u32(bytes, LEAF_OFF_START_LO, self.start_lo);
        Ok(())
    }

    /// Return the first logical block.
    #[must_use]
    pub fn logical_block(&self) -> u32 {
        self.logical_block
    }

    /// Return the stored length field.
    #[must_use]
    pub fn length(&self) -> u16 {
        self.length
    }

    /// Return the block count.
    ///
    /// A length of `0x8000` means 32768 initialized blocks.
    /// A larger length is unwritten.
    /// The unwritten block count is the length minus `0x8000`.
    #[must_use]
    pub fn blocks(&self) -> u32 {
        if self.length <= UNWRITTEN_LENGTH_THRESHOLD {
            u32::from(self.length)
        } else {
            u32::from(self.length) - u32::from(UNWRITTEN_LENGTH_THRESHOLD)
        }
    }

    /// Return true when the extent is unwritten.
    ///
    /// A length of `0x8000` is initialized.
    #[must_use]
    pub fn is_unwritten(&self) -> bool {
        self.length > UNWRITTEN_LENGTH_THRESHOLD
    }

    /// Return the first physical block.
    #[must_use]
    pub fn start(&self) -> u64 {
        u64::from(self.start_lo) | (u64::from(self.start_hi) << 32)
    }
}

/// One extent index entry.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ExtentIndex {
    logical_block: u32,
    leaf_hi: u16,
    leaf_lo: u32,
}

impl ExtentIndex {
    /// Create an index after validating the leaf block.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::BlockNumberTooLarge`] when the leaf block
    /// does not fit in 48 bits.
    pub fn try_new(logical_block: u32, leaf: u64) -> std::result::Result<Self, ParseError> {
        if leaf >> 48 != 0 {
            return Err(ParseError::BlockNumberTooLarge(leaf));
        }
        Ok(Self::new_unchecked(logical_block, leaf))
    }

    /// Create an index from raw values without validation.
    ///
    /// This is an unchecked on-disk constructor. The leaf value is
    /// truncated to the low 48 bits. It exists for raw round trips.
    /// Prefer [`ExtentIndex::try_new`] for constructed values.
    #[must_use]
    pub fn new_unchecked(logical_block: u32, leaf: u64) -> Self {
        Self {
            logical_block,
            leaf_hi: (leaf >> 32) as u16,
            leaf_lo: leaf as u32,
        }
    }

    /// Parse one index from at least [`crate::EXTENT_INDEX_SIZE`] bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::InvalidLength`] when the buffer is too short.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < INDEX_SIZE {
            return Err(ParseError::InvalidLength {
                expected: INDEX_SIZE,
                actual: bytes.len(),
            });
        }
        Ok(Self {
            logical_block: read_u32(bytes, INDEX_OFF_LOGICAL_BLOCK),
            leaf_lo: read_u32(bytes, INDEX_OFF_LEAF_LO),
            leaf_hi: read_u16(bytes, INDEX_OFF_LEAF_HI),
        })
    }

    /// Write the index into at least [`crate::EXTENT_INDEX_SIZE`] bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::InvalidLength`] when the buffer is too short.
    pub fn write_to(&self, bytes: &mut [u8]) -> Result<()> {
        if bytes.len() < INDEX_SIZE {
            return Err(ParseError::InvalidLength {
                expected: INDEX_SIZE,
                actual: bytes.len(),
            });
        }
        write_u32(bytes, INDEX_OFF_LOGICAL_BLOCK, self.logical_block);
        write_u32(bytes, INDEX_OFF_LEAF_LO, self.leaf_lo);
        write_u16(bytes, INDEX_OFF_LEAF_HI, self.leaf_hi);
        write_u16(bytes, INDEX_OFF_RESERVED, 0);
        Ok(())
    }

    /// Return the first logical block in the leaf.
    #[must_use]
    pub fn logical_block(&self) -> u32 {
        self.logical_block
    }

    /// Return the leaf block number.
    #[must_use]
    pub fn leaf(&self) -> u64 {
        u64::from(self.leaf_lo) | (u64::from(self.leaf_hi) << 32)
    }
}

impl TryFrom<&[u8]> for ExtentHeader {
    type Error = ParseError;

    fn try_from(bytes: &[u8]) -> std::result::Result<Self, Self::Error> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<[u8; HEADER_SIZE]> for ExtentHeader {
    type Error = ParseError;

    fn try_from(bytes: [u8; HEADER_SIZE]) -> std::result::Result<Self, Self::Error> {
        Self::from_bytes(&bytes)
    }
}

impl TryFrom<&[u8]> for ExtentLeaf {
    type Error = ParseError;

    fn try_from(bytes: &[u8]) -> std::result::Result<Self, Self::Error> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<[u8; LEAF_SIZE]> for ExtentLeaf {
    type Error = ParseError;

    fn try_from(bytes: [u8; LEAF_SIZE]) -> std::result::Result<Self, Self::Error> {
        Self::from_bytes(&bytes)
    }
}

impl TryFrom<&[u8]> for ExtentIndex {
    type Error = ParseError;

    fn try_from(bytes: &[u8]) -> std::result::Result<Self, Self::Error> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<[u8; INDEX_SIZE]> for ExtentIndex {
    type Error = ParseError;

    fn try_from(bytes: [u8; INDEX_SIZE]) -> std::result::Result<Self, Self::Error> {
        Self::from_bytes(&bytes)
    }
}
