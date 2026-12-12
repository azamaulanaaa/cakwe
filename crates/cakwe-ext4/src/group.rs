//! One block group descriptor.
//!
//! The descriptor is 32 bytes in this subset.
//! Each field uses little-endian encoding at the kernel offset.
//! The parse function validates the length only.
//! The setters are public.
//! The type is a byte-backed on-disk representation.
//! Image builders encode fields through the setters.
//! The descriptor type is a deliberate byte-backed on-disk type.
//! The type crosses the on-disk protocol boundary.
//! Each field stays private.
//! Reserved bytes survive a parse and write round trip.
//! A setter can encode a value that validation would reject.

use crate::binary::{read_u16, read_u32, write_u16, write_u32};
use crate::parse::{ParseError, Result};

/// The size of one group descriptor in bytes.
pub const SIZE: usize = 32;

const OFF_BLOCK_BITMAP: usize = 0x00;
const OFF_INODE_BITMAP: usize = 0x04;
const OFF_INODE_TABLE: usize = 0x08;
const OFF_FREE_BLOCKS_COUNT: usize = 0x0C;
const OFF_FREE_INODES_COUNT: usize = 0x0E;
const OFF_USED_DIRS_COUNT: usize = 0x10;
const OFF_FLAGS: usize = 0x12;
const OFF_ITABLE_UNUSED: usize = 0x1C;
const OFF_CHECKSUM: usize = 0x1E;

/// One group descriptor as 32 on-disk bytes.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub struct GroupDescriptor {
    bytes: [u8; SIZE],
}

impl GroupDescriptor {
    /// Create a zeroed group descriptor.
    #[must_use]
    pub fn new() -> Self {
        Self { bytes: [0; SIZE] }
    }

    /// Parse one group descriptor from exactly [`crate::GROUP_DESCRIPTOR_BYTES`] bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::InvalidLength`] when the buffer has another length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SIZE {
            return Err(ParseError::InvalidLength {
                expected: SIZE,
                actual: bytes.len(),
            });
        }
        let mut copy = [0_u8; SIZE];
        copy.copy_from_slice(bytes);
        Ok(Self { bytes: copy })
    }

    /// Return the descriptor as 32 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SIZE] {
        self.bytes
    }

    /// Return the block bitmap block number.
    #[must_use]
    pub fn block_bitmap(&self) -> u32 {
        read_u32(&self.bytes, OFF_BLOCK_BITMAP)
    }

    /// Set the block bitmap block number.
    pub fn set_block_bitmap(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_BLOCK_BITMAP, value);
    }

    /// Return the inode bitmap block number.
    #[must_use]
    pub fn inode_bitmap(&self) -> u32 {
        read_u32(&self.bytes, OFF_INODE_BITMAP)
    }

    /// Set the inode bitmap block number.
    pub fn set_inode_bitmap(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_INODE_BITMAP, value);
    }

    /// Return the first inode table block number.
    #[must_use]
    pub fn inode_table(&self) -> u32 {
        read_u32(&self.bytes, OFF_INODE_TABLE)
    }

    /// Set the first inode table block number.
    pub fn set_inode_table(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_INODE_TABLE, value);
    }

    /// Return the free block count of the group.
    #[must_use]
    pub fn free_blocks_count(&self) -> u16 {
        read_u16(&self.bytes, OFF_FREE_BLOCKS_COUNT)
    }

    /// Set the free block count of the group.
    pub fn set_free_blocks_count(&mut self, value: u16) {
        write_u16(&mut self.bytes, OFF_FREE_BLOCKS_COUNT, value);
    }

    /// Return the free inode count of the group.
    #[must_use]
    pub fn free_inodes_count(&self) -> u16 {
        read_u16(&self.bytes, OFF_FREE_INODES_COUNT)
    }

    /// Set the free inode count of the group.
    pub fn set_free_inodes_count(&mut self, value: u16) {
        write_u16(&mut self.bytes, OFF_FREE_INODES_COUNT, value);
    }

    /// Return the used directory count of the group.
    #[must_use]
    pub fn used_dirs_count(&self) -> u16 {
        read_u16(&self.bytes, OFF_USED_DIRS_COUNT)
    }

    /// Set the used directory count of the group.
    pub fn set_used_dirs_count(&mut self, value: u16) {
        write_u16(&mut self.bytes, OFF_USED_DIRS_COUNT, value);
    }

    /// Return the group flags.
    #[must_use]
    pub fn flags(&self) -> u16 {
        read_u16(&self.bytes, OFF_FLAGS)
    }

    /// Set the group flags.
    pub fn set_flags(&mut self, value: u16) {
        write_u16(&mut self.bytes, OFF_FLAGS, value);
    }

    /// Return the unused inode count in the inode table.
    #[must_use]
    pub fn itable_unused(&self) -> u16 {
        read_u16(&self.bytes, OFF_ITABLE_UNUSED)
    }

    /// Set the unused inode count in the inode table.
    pub fn set_itable_unused(&mut self, value: u16) {
        write_u16(&mut self.bytes, OFF_ITABLE_UNUSED, value);
    }

    /// Return the descriptor checksum field.
    #[must_use]
    pub fn checksum(&self) -> u16 {
        read_u16(&self.bytes, OFF_CHECKSUM)
    }

    /// Set the descriptor checksum field.
    pub fn set_checksum(&mut self, value: u16) {
        write_u16(&mut self.bytes, OFF_CHECKSUM, value);
    }
}

impl TryFrom<&[u8]> for GroupDescriptor {
    type Error = ParseError;

    fn try_from(bytes: &[u8]) -> std::result::Result<Self, Self::Error> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<[u8; SIZE]> for GroupDescriptor {
    type Error = ParseError;

    fn try_from(bytes: [u8; SIZE]) -> std::result::Result<Self, Self::Error> {
        Self::from_bytes(&bytes)
    }
}
