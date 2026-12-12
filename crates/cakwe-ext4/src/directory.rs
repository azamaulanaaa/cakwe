//! Linear directory blocks.
//!
//! Each entry header is 8 bytes.
//! The record length covers the name and padding.
//! The record length is a multiple of 4 bytes.
//! The last entry in a block extends to the block end.
//! A deleted entry has an inode number of zero.
//! The parse function skips each deleted entry.
//! The parse function validates each record length before use.

use crate::binary::{read_u16, read_u32, write_u16, write_u32};
use crate::parse::{ParseError, Result};

/// The file type of one directory entry.
///
/// The discriminants of the named variants are the on-disk bytes.
/// [`DirFileType::Unknown`] carries the raw byte for any other value,
/// including zero. [`DirFileType::to_byte`] is the authoritative
/// conversion to the on-disk byte.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum DirFileType {
    /// A regular file.
    Regular = 1,
    /// A directory.
    Directory = 2,
    /// A symbolic link.
    SymbolicLink = 7,
    /// A FIFO.
    Fifo = 5,
    /// A socket.
    Socket = 6,
    /// A block device.
    BlockDevice = 4,
    /// A character device.
    CharDevice = 3,
    /// An unknown type carrying the raw on-disk byte.
    Unknown(u8) = 0,
}

impl DirFileType {
    /// Return the on-disk byte for this file type.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Regular => 1,
            Self::Directory => 2,
            Self::CharDevice => 3,
            Self::BlockDevice => 4,
            Self::Fifo => 5,
            Self::Socket => 6,
            Self::SymbolicLink => 7,
            Self::Unknown(raw) => raw,
        }
    }

    /// Return the file type for one raw on-disk byte.
    ///
    /// Unknown bytes, including zero, become [`DirFileType::Unknown`]
    /// with the raw byte preserved.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Self {
        match byte {
            1 => Self::Regular,
            2 => Self::Directory,
            3 => Self::CharDevice,
            4 => Self::BlockDevice,
            5 => Self::Fifo,
            6 => Self::Socket,
            7 => Self::SymbolicLink,
            other => Self::Unknown(other),
        }
    }
}

impl From<u8> for DirFileType {
    fn from(byte: u8) -> Self {
        Self::from_byte(byte)
    }
}

/// The header size of one directory entry in bytes.
const HEADER_SIZE: usize = 8;

/// One named directory entry.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct DirEntry {
    inode: u32,
    file_type: DirFileType,
    name: Vec<u8>,
}

impl DirEntry {
    /// Create an entry from an inode number, a file type, and a name
    /// after validating the name length.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::InvalidNameLength`] when the name is
    /// empty or longer than 255 bytes.
    pub fn try_new(
        inode: u32,
        file_type: DirFileType,
        name: Vec<u8>,
    ) -> std::result::Result<Self, ParseError> {
        if name.is_empty() || name.len() > 255 {
            return Err(ParseError::InvalidNameLength(name.len()));
        }
        Ok(Self {
            inode,
            file_type,
            name,
        })
    }

    /// Create an entry from raw values without validation.
    ///
    /// This is an unchecked on-disk constructor. An inode number of
    /// zero encodes a deleted entry. The name length is not checked
    /// here. Prefer [`DirEntry::try_new`] for constructed values.
    /// The [`build_block`] function checks the name length.
    #[must_use]
    pub fn new_unchecked(inode: u32, file_type: DirFileType, name: Vec<u8>) -> Self {
        Self {
            inode,
            file_type,
            name,
        }
    }

    /// Return the inode number.
    #[must_use]
    pub fn inode(&self) -> u32 {
        self.inode
    }

    /// Return the file type.
    #[must_use]
    pub fn file_type(&self) -> DirFileType {
        self.file_type
    }

    /// Return the name bytes.
    #[must_use]
    pub fn name(&self) -> &[u8] {
        &self.name
    }
}

/// Parse each live entry in one directory block.
///
/// # Errors
///
/// Returns [`ParseError::InvalidLength`] when the block is too short for a header.
/// Returns [`ParseError::InvalidDirectoryEntry`] when a record length is invalid.
pub fn parse_block(block: &[u8]) -> Result<Vec<DirEntry>> {
    if block.len() < HEADER_SIZE {
        return Err(ParseError::InvalidLength {
            expected: HEADER_SIZE,
            actual: block.len(),
        });
    }
    let mut entries = Vec::new();
    let mut offset = 0_usize;
    while offset + HEADER_SIZE <= block.len() {
        let inode = read_u32(block, offset);
        let record_len = usize::from(read_u16(block, offset + 4));
        let name_len = usize::from(block[offset + 6]);
        let invalid =
            || ParseError::InvalidDirectoryEntry(u32::try_from(offset).unwrap_or(u32::MAX));
        if record_len < HEADER_SIZE + name_len
            || !record_len.is_multiple_of(4)
            || offset + record_len > block.len()
        {
            return Err(invalid());
        }
        if inode != 0 {
            entries.push(DirEntry {
                inode,
                file_type: DirFileType::from_byte(block[offset + 7]),
                name: block[offset + HEADER_SIZE..offset + HEADER_SIZE + name_len].to_vec(),
            });
        }
        offset += record_len;
    }
    if offset != block.len() {
        return Err(ParseError::InvalidDirectoryEntry(
            u32::try_from(offset).unwrap_or(u32::MAX),
        ));
    }
    Ok(entries)
}

/// Build one directory block from dot entries and live entries.
///
/// The builder writes the dot entry for the directory itself.
/// The builder writes the dot-dot entry for the parent directory.
/// Each given entry follows in slice order.
/// The last record extends to the block end.
///
/// # Errors
///
/// Returns [`ParseError::InvalidLength`] when the entries need more than
/// `block_size` bytes.
/// Returns [`ParseError::InvalidLength`] when `block_size` is not a multiple
/// of 4 bytes.
/// Returns [`ParseError::InvalidLength`] when the last record does not fit
/// in the record length field.
/// Returns [`ParseError::InvalidDirectoryEntry`] when one entry has an invalid
/// name length.
pub fn build_block(
    inode: u32,
    parent: u32,
    entries: &[DirEntry],
    block_size: usize,
) -> Result<Vec<u8>> {
    if !block_size.is_multiple_of(4) {
        return Err(ParseError::InvalidLength {
            expected: block_size - block_size % 4,
            actual: block_size,
        });
    }
    let mut needed = record_len(1) + record_len(2);
    for entry in entries {
        if entry.name.is_empty() || entry.name.len() > 255 {
            return Err(ParseError::InvalidDirectoryEntry(
                u32::try_from(needed).unwrap_or(u32::MAX),
            ));
        }
        needed =
            needed
                .checked_add(record_len(entry.name.len()))
                .ok_or(ParseError::InvalidLength {
                    expected: block_size,
                    actual: needed,
                })?;
    }
    if needed > block_size {
        return Err(ParseError::InvalidLength {
            expected: block_size,
            actual: needed,
        });
    }
    let last_name_len = entries.last().map_or(2, |entry| entry.name.len());
    let last_len = block_size - (needed - record_len(last_name_len));
    if last_len > usize::from(u16::MAX) {
        return Err(ParseError::InvalidLength {
            expected: usize::from(u16::MAX),
            actual: last_len,
        });
    }
    let mut block = vec![0_u8; block_size];
    let mut offset = 0_usize;
    write_entry(&mut block, offset, inode, DirFileType::Directory, b".", 12);
    offset += 12;
    // The dot-dot record is not last here. Extend it only if it ends the block.
    let dotdot_len = if entries.is_empty() {
        block_size - offset
    } else {
        record_len(2)
    };
    write_entry(
        &mut block,
        offset,
        parent,
        DirFileType::Directory,
        b"..",
        dotdot_len,
    );
    offset += dotdot_len;
    for (index, entry) in entries.iter().enumerate() {
        let remaining = block_size - offset;
        let len = if index + 1 == entries.len() {
            remaining
        } else {
            record_len(entry.name.len())
        };
        write_entry(
            &mut block,
            offset,
            entry.inode,
            entry.file_type,
            &entry.name,
            len,
        );
        offset += len;
    }
    Ok(block)
}

/// Return the record length for one name length.
#[must_use]
fn record_len(name_len: usize) -> usize {
    HEADER_SIZE + name_len.div_ceil(4) * 4
}

/// Write one entry at one offset.
fn write_entry(
    block: &mut [u8],
    offset: usize,
    inode: u32,
    file_type: DirFileType,
    name: &[u8],
    record_len: usize,
) {
    debug_assert!(
        name.len() <= 255,
        "directory entry name too long: {} bytes",
        name.len()
    );
    debug_assert!(
        record_len <= usize::from(u16::MAX),
        "directory record too long: {record_len} bytes"
    );
    write_u32(block, offset, inode);
    write_u16(
        block,
        offset + 4,
        u16::try_from(record_len).unwrap_or(u16::MAX),
    );
    block[offset + 6] = name.len() as u8;
    block[offset + 7] = file_type.to_byte();
    block[offset + HEADER_SIZE..offset + HEADER_SIZE + name.len()].copy_from_slice(name);
}
