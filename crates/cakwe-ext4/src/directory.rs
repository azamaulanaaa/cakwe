//! Linear and indexed directory blocks.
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

/// Build one directory block from live entries only.
///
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
/// Returns [`ParseError::InvalidLength`] when the entry list is empty.
pub fn build_entries_block(entries: &[DirEntry], block_size: usize) -> Result<Vec<u8>> {
    build_combined(&[], entries, block_size)
}

/// Build one directory block from dot entries and live entries.
///
/// The builder writes the dot entry for the directory itself.
/// The builder writes the dot-dot entry for the parent directory.
/// Each given entry follows in slice order.
/// The last record extends to the block end.
/// The builder writes the dot entries separately. It does not clone
/// the given entries.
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
    let dots = [
        DirEntry {
            inode,
            file_type: DirFileType::Directory,
            name: b".".to_vec(),
        },
        DirEntry {
            inode: parent,
            file_type: DirFileType::Directory,
            name: b"..".to_vec(),
        },
    ];
    build_combined(&dots, entries, block_size)
}

/// Build one directory block from a leading entry slice and a following
/// entry slice, without cloning either slice.
fn build_combined(
    leading: &[DirEntry],
    entries: &[DirEntry],
    block_size: usize,
) -> Result<Vec<u8>> {
    if leading.is_empty() && entries.is_empty() {
        return Err(ParseError::InvalidLength {
            expected: block_size,
            actual: 0,
        });
    }
    if !block_size.is_multiple_of(4) {
        return Err(ParseError::InvalidLength {
            expected: block_size - block_size % 4,
            actual: block_size,
        });
    }
    let mut needed = 0_usize;
    for entry in leading.iter().chain(entries.iter()) {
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
    let total = leading.len() + entries.len();
    let last_name_len = entries
        .last()
        .or_else(|| leading.last())
        .map_or(0, |entry| entry.name.len());
    let last_len = block_size - (needed - record_len(last_name_len));
    if last_len > usize::from(u16::MAX) {
        return Err(ParseError::InvalidLength {
            expected: usize::from(u16::MAX),
            actual: last_len,
        });
    }
    let mut block = vec![0_u8; block_size];
    let mut offset = 0_usize;
    for (index, entry) in leading.iter().chain(entries.iter()).enumerate() {
        let len = if index + 1 == total {
            block_size - offset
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

/// The minimum size of one indexed directory root block in bytes.
pub(crate) const DX_ROOT_MIN_SIZE: usize = 40;

/// The minimum size of one interior indexed directory block in bytes.
pub(crate) const DX_NODE_MIN_SIZE: usize = 16;

/// The size of one indexed directory entry in bytes.
pub(crate) const DX_ENTRY_SIZE: usize = 8;

/// The hash field offset within one indexed directory entry in bytes.
pub(crate) const DX_ENTRY_HASH_OFFSET: usize = 0;

/// The block field offset within one indexed directory entry in bytes.
pub(crate) const DX_ENTRY_BLOCK_OFFSET: usize = 4;

/// The info length value of one indexed directory root.
pub(crate) const DX_INFO_LENGTH: u8 = 8;

/// The offset of the hash version in one indexed directory root block.
pub(crate) const DX_HASH_VERSION_OFFSET: usize = 28;

/// The offset of the info length in one indexed directory root block.
pub(crate) const DX_INFO_LENGTH_OFFSET: usize = 29;

/// The offset of the indirect levels in one indexed directory root block.
pub(crate) const DX_INDIRECT_LEVELS_OFFSET: usize = 30;

/// The offset of the countlimit in one indexed directory root block.
pub(crate) const DX_ROOT_COUNTLIMIT_OFFSET: usize = 32;

/// The offset of the countlimit in one interior indexed directory block.
pub(crate) const DX_NODE_COUNTLIMIT_OFFSET: usize = 8;

/// The count field offset within one indexed directory countlimit.
pub(crate) const DX_COUNTLIMIT_COUNT_OFFSET: usize = 2;

/// The block field offset within one indexed directory countlimit.
pub(crate) const DX_COUNTLIMIT_BLOCK_OFFSET: usize = 4;

/// The inode field offset of the fake entry in one interior block.
pub(crate) const DX_FAKE_ENTRY_INODE_OFFSET: usize = 0;

/// The record length offset of the fake entry in one interior block.
pub(crate) const DX_FAKE_ENTRY_RECLEN_OFFSET: usize = 4;

/// Build one indexed directory root block.
///
/// Each entry is one `(hash, logical block)` child pointer.
/// The first entry uses the countlimit block field.
/// The hash of the first entry is implicit zero.
///
/// # Errors
///
/// Returns [`ParseError::UnsupportedHashVersion`] when the hash
/// version is not the supported version 1.
/// Returns [`ParseError::UnsupportedIndirectLevels`] when the indirect
/// levels exceed 2.
/// Returns [`ParseError::InvalidLength`] when the block size is not a
/// multiple of 4 bytes.
/// Returns [`ParseError::InvalidLength`] when the block size is smaller
/// than the root minimum size or larger than 65535 bytes.
/// Returns [`ParseError::InvalidLength`] when the entries are empty.
/// Returns [`ParseError::InvalidLength`] when the entries do not fit.
pub fn build_dx_root(
    inode: u32,
    parent: u32,
    hash_version: u8,
    indirect_levels: u8,
    entries: &[(u32, u32)],
    block_size: usize,
) -> Result<Vec<u8>> {
    if hash_version != 1 {
        return Err(ParseError::UnsupportedHashVersion {
            version: hash_version,
        });
    }
    if indirect_levels > 2 {
        return Err(ParseError::UnsupportedIndirectLevels {
            levels: indirect_levels,
        });
    }
    if !block_size.is_multiple_of(4) {
        return Err(ParseError::InvalidLength {
            expected: block_size - block_size % 4,
            actual: block_size,
        });
    }
    if block_size < DX_ROOT_MIN_SIZE {
        return Err(ParseError::InvalidLength {
            expected: DX_ROOT_MIN_SIZE,
            actual: block_size,
        });
    }
    if block_size > usize::from(u16::MAX) {
        return Err(ParseError::InvalidLength {
            expected: usize::from(u16::MAX),
            actual: block_size,
        });
    }
    let limit = (block_size - DX_ROOT_COUNTLIMIT_OFFSET) / DX_ENTRY_SIZE;
    if entries.is_empty() {
        return Err(ParseError::InvalidLength {
            expected: DX_ROOT_MIN_SIZE,
            actual: 0,
        });
    }
    if entries.len() > limit {
        return Err(ParseError::InvalidLength {
            expected: block_size,
            actual: DX_ROOT_COUNTLIMIT_OFFSET + DX_ENTRY_SIZE * entries.len(),
        });
    }
    let mut block = vec![0_u8; block_size];
    let dot_len = record_len(1);
    write_entry(&mut block, 0, inode, DirFileType::Directory, b".", dot_len);
    write_entry(
        &mut block,
        dot_len,
        parent,
        DirFileType::Directory,
        b"..",
        block_size - dot_len,
    );
    // The root info sits after the dot and dot-dot names.
    block[DX_HASH_VERSION_OFFSET] = hash_version;
    block[DX_INFO_LENGTH_OFFSET] = DX_INFO_LENGTH;
    block[DX_INDIRECT_LEVELS_OFFSET] = indirect_levels;
    write_countlimit(&mut block, DX_ROOT_COUNTLIMIT_OFFSET, limit, entries);
    Ok(block)
}

/// Build one interior indexed directory block.
///
/// Each entry is one `(hash, logical block)` child pointer.
/// The first entry uses the countlimit block field.
/// The hash of the first entry is implicit in the parent pointer.
///
/// # Errors
///
/// Returns [`ParseError::InvalidLength`] when the block size is not a
/// multiple of 4 bytes.
/// Returns [`ParseError::InvalidLength`] when the block size is smaller
/// than the interior minimum size or larger than 65535 bytes.
/// Returns [`ParseError::InvalidLength`] when the entries are empty.
/// Returns [`ParseError::InvalidLength`] when the entries do not fit.
pub fn build_dx_node(entries: &[(u32, u32)], block_size: usize) -> Result<Vec<u8>> {
    if !block_size.is_multiple_of(4) {
        return Err(ParseError::InvalidLength {
            expected: block_size - block_size % 4,
            actual: block_size,
        });
    }
    if block_size < DX_NODE_MIN_SIZE {
        return Err(ParseError::InvalidLength {
            expected: DX_NODE_MIN_SIZE,
            actual: block_size,
        });
    }
    if block_size > usize::from(u16::MAX) {
        return Err(ParseError::InvalidLength {
            expected: usize::from(u16::MAX),
            actual: block_size,
        });
    }
    let limit = (block_size - DX_NODE_COUNTLIMIT_OFFSET) / DX_ENTRY_SIZE;
    if entries.is_empty() {
        return Err(ParseError::InvalidLength {
            expected: DX_NODE_MIN_SIZE,
            actual: 0,
        });
    }
    if entries.len() > limit {
        return Err(ParseError::InvalidLength {
            expected: block_size,
            actual: DX_NODE_COUNTLIMIT_OFFSET + DX_ENTRY_SIZE * entries.len(),
        });
    }
    let mut block = vec![0_u8; block_size];
    // The fake entry hides the countlimit and entries from linear scans.
    write_u16(
        &mut block,
        DX_FAKE_ENTRY_RECLEN_OFFSET,
        u16::try_from(block_size).unwrap_or(u16::MAX),
    );
    write_countlimit(&mut block, DX_NODE_COUNTLIMIT_OFFSET, limit, entries);
    Ok(block)
}

/// Write one dx countlimit header and its following entries.
fn write_countlimit(block: &mut [u8], offset: usize, limit: usize, entries: &[(u32, u32)]) {
    write_u16(block, offset, u16::try_from(limit).unwrap_or(u16::MAX));
    write_u16(
        block,
        offset + DX_COUNTLIMIT_COUNT_OFFSET,
        u16::try_from(entries.len()).unwrap_or(u16::MAX),
    );
    write_u32(
        block,
        offset + DX_COUNTLIMIT_BLOCK_OFFSET,
        entries.first().map_or(0, |entry| entry.1),
    );
    for (index, (hash, logical)) in entries.iter().enumerate().skip(1) {
        let entry_offset = offset + DX_ENTRY_SIZE + (index - 1) * DX_ENTRY_SIZE;
        write_u32(block, entry_offset + DX_ENTRY_HASH_OFFSET, *hash);
        write_u32(block, entry_offset + DX_ENTRY_BLOCK_OFFSET, *logical);
    }
}

/// Return the record length for one name length.
#[must_use]
pub(crate) fn record_len(name_len: usize) -> usize {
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
