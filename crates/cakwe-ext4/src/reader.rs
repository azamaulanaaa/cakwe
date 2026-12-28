//! Read a basic ext4 image.
//!
//! The reader opens one storage value.
//! The reader validates the superblock before use.
//! The reader rejects each unsupported superblock field.
//! The reader derives layout from the superblock.
//! The reader does not read group descriptors.
//! Each disk-controlled value is validated before use.
//! Extent depth decreases at each tree level.
//! A corrupt extent tree cannot loop.

use std::collections::BTreeSet;

use crate::directory::{
    DX_COUNTLIMIT_BLOCK_OFFSET, DX_COUNTLIMIT_COUNT_OFFSET, DX_ENTRY_BLOCK_OFFSET,
    DX_ENTRY_HASH_OFFSET, DX_ENTRY_SIZE, DX_FAKE_ENTRY_INODE_OFFSET, DX_FAKE_ENTRY_RECLEN_OFFSET,
    DX_HASH_VERSION_OFFSET, DX_INDIRECT_LEVELS_OFFSET, DX_INFO_LENGTH, DX_INFO_LENGTH_OFFSET,
    DX_NODE_COUNTLIMIT_OFFSET, DX_ROOT_COUNTLIMIT_OFFSET, DirEntry, DirFileType, parse_block,
};
use crate::extent::{
    ExtentField, ExtentHeader, ExtentIndex, ExtentLeaf, HEADER_SIZE, INDEX_SIZE, LEAF_SIZE,
};
use crate::geometry::{Geometry, GeometryError};
use crate::inode::{
    BLOCK_FIELD_SIZE, INLINE_XATTR_MAGIC, Inode, XATTR_AREA_OFFSET, XATTR_INDEX_SYSTEM,
};
use crate::parse::ParseError;
use crate::spec::{
    INODE_FLAG_EXTENTS, INODE_FLAG_INDEX, INODE_FLAG_INLINE_DATA, SUPERBLOCK_OFFSET,
};
use crate::storage::{BlockStorage, FileStorage, StorageError};
use crate::superblock::Superblock;

/// An error from reading one ext4 image.
///
/// This is the reader situation only. Storage, geometry, and parse
/// failures keep their own types and are wrapped transparently where
/// the reader can return them.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ReadError {
    /// The block storage returned an error.
    #[error(transparent)]
    Storage(#[from] StorageError),

    /// The geometry is outside this subset.
    #[error(transparent)]
    Geometry(#[from] GeometryError),

    /// An on-disk structure could not be parsed.
    #[error(transparent)]
    Parse(#[from] ParseError),

    /// The extent field is outside this subset.
    #[error("the extent field `{field}` with value `{value}` is not supported")]
    UnsupportedExtent {
        /// The extent field.
        field: ExtentField,
        /// The field value from the image.
        value: u64,
    },

    /// The directory inode uses an unsupported form.
    #[error("directory inode `{0}` is not supported")]
    UnsupportedDirectory(u32),

    /// The superblock block count differs from the storage block count.
    #[error(
        "the superblock block count `{superblock}` does not match the storage block count `{storage}`"
    )]
    BlockCountMismatch {
        /// The block count from the superblock.
        superblock: u64,
        /// The block count from the storage length.
        storage: u64,
    },

    /// The inode number has no inode.
    #[error("the inode number `{0}` is not valid")]
    InvalidInodeNumber(u32),

    /// The block number has no block.
    #[error("the block number `{0}` is not valid")]
    InvalidBlockNumber(u64),

    /// The inode is not a directory.
    #[error("inode `{0}` is not a directory")]
    NotDirectory(u32),

    /// The inode is not a regular file.
    #[error("inode `{0}` is not a regular file")]
    NotRegularFile(u32),

    /// The inode is not a symbolic link.
    #[error("inode `{0}` is not a symbolic link")]
    NotSymbolicLink(u32),
}

/// An error from opening one image, carrying the storage back.
///
/// A fallible function that consumes its argument returns it on error,
/// so the caller can retry or inspect the same storage without
/// cloning it. Use [`OpenError::into_storage`] to recover the storage
/// or [`OpenError::error`] to read the failure.
pub struct OpenError<S> {
    storage: S,
    inner: ReadError,
}

impl<S> OpenError<S> {
    /// Return the inner reader error.
    #[must_use]
    pub fn error(&self) -> &ReadError {
        &self.inner
    }

    /// Recover the storage this open attempt consumed.
    #[must_use]
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Split this error into the recovered storage and the reader error.
    #[must_use]
    pub fn into_parts(self) -> (S, ReadError) {
        (self.storage, self.inner)
    }
}

impl<S> std::fmt::Display for OpenError<S> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.inner)
    }
}

impl<S> std::fmt::Debug for OpenError<S> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpenError")
            .field("storage", &"<storage>")
            .field("error", &self.inner)
            .finish_non_exhaustive()
    }
}

impl<S> std::error::Error for OpenError<S> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.inner)
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static>() {}
    assert_send_sync::<ReadError>();
    assert_send_sync::<OpenError<FileStorage>>();
    assert_send_sync::<Reader<FileStorage>>();
};

/// Return an unsupported-extent error for one field.
fn unsupported_extent(field: ExtentField, value: u64) -> ReadError {
    ReadError::UnsupportedExtent { field, value }
}

/// State carried through indexed directory validation.
struct DxState {
    /// The logical block count of the directory inode.
    block_count: u64,
    /// The logical blocks already visited.
    visited: BTreeSet<u64>,
    /// One reusable directory block buffer.
    block: Vec<u8>,
}

/// Last parsed extent runs for one inode.
struct ExtentCache {
    /// The inode number the runs belong to.
    number: u32,
    /// The inode bytes the runs were parsed from.
    inode: Inode,
    /// The validated extent runs in logical order.
    runs: Vec<ExtentLeaf>,
}

/// Read one basic ext4 image.
pub struct Reader<S: BlockStorage> {
    storage: S,
    geometry: Geometry,
    superblock: Superblock,
    extent_cache: Option<ExtentCache>,
}

impl<S: BlockStorage> std::fmt::Debug for Reader<S> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Reader")
            .field("geometry", &self.geometry)
            .field("superblock_blocks", &self.superblock.blocks_count())
            .field("superblock_inodes", &self.superblock.inodes_count())
            .finish_non_exhaustive()
    }
}

impl<S: BlockStorage> Reader<S> {
    /// Open and validate one image in `storage`.
    ///
    /// On failure the storage is returned inside [`OpenError`], so the
    /// caller can retry or inspect it. Use
    /// [`OpenError::into_storage`] to recover it.
    ///
    /// # Errors
    ///
    /// Returns an [`OpenError`] whose inner [`ReadError`] is one of:
    /// a [`ParseError`] variant when the superblock cannot be parsed,
    /// a [`GeometryError`] variant when a superblock field is outside
    /// this subset, [`ReadError::BlockCountMismatch`] when the
    /// superblock block count differs from the storage block count,
    /// or a [`StorageError`] variant when a storage operation or
    /// length read fails.
    pub fn open(mut storage: S) -> Result<Self, OpenError<S>> {
        match Self::validate(&mut storage) {
            Ok((geometry, superblock)) => Ok(Self {
                storage,
                geometry,
                superblock,
                extent_cache: None,
            }),
            Err(inner) => Err(OpenError { storage, inner }),
        }
    }

    /// Parse and validate the superblock in one storage value.
    fn validate(storage: &mut S) -> std::result::Result<(Geometry, Superblock), ReadError> {
        let mut superblock_bytes = [0_u8; crate::superblock::SIZE];
        storage.read_at(SUPERBLOCK_OFFSET, &mut superblock_bytes)?;
        let superblock = Superblock::from_bytes(&superblock_bytes)?;
        let geometry = Geometry::from_superblock(&superblock)?;
        let block_bytes = u64::from(geometry.block_size().bytes());
        let storage_len = storage.try_len()?;
        let storage_blocks = storage_len / block_bytes;
        if !storage_len.is_multiple_of(block_bytes)
            || u64::from(geometry.blocks()) != storage_blocks
        {
            return Err(ReadError::BlockCountMismatch {
                superblock: superblock.blocks_count(),
                storage: storage_blocks,
            });
        }
        Ok((geometry, superblock))
    }

    /// Return the geometry derived from the superblock.
    #[must_use]
    pub fn geometry(&self) -> &Geometry {
        &self.geometry
    }

    /// Return the parsed superblock.
    #[must_use]
    pub fn superblock(&self) -> &Superblock {
        &self.superblock
    }

    /// Read one inode by number.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError::InvalidInodeNumber`] when the number has no inode.
    /// Returns [`StorageError::Io`] when a storage operation fails.
    pub fn read_inode(&mut self, number: u32) -> std::result::Result<Inode, ReadError> {
        if number == 0 || number > self.geometry.inodes() {
            return Err(ReadError::InvalidInodeNumber(number));
        }
        let group = (number - 1) / self.geometry.inodes_per_group();
        let index = (number - 1) % self.geometry.inodes_per_group();
        let table_block = self.geometry.inode_table_block(group)?;
        let offset = u64::from(table_block) * u64::from(self.geometry.block_size().bytes())
            + u64::from(index) * u64::from(self.geometry.inode_size().bytes());
        let mut bytes = vec![0_u8; self.geometry.inode_size().bytes() as usize];
        self.storage.read_at(offset, &mut bytes)?;
        Ok(Inode::from_bytes(&bytes)?)
    }

    /// Read each live entry of one directory inode.
    ///
    /// The result includes the dot and dot-dot entries.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError`] variants documented on the shared
    /// directory validation: [`ReadError::NotDirectory`] when the
    /// inode is not a directory, [`ReadError::UnsupportedDirectory`]
    /// when the directory has an invalid size,
    /// [`ReadError::InvalidInodeNumber`] when the number has no
    /// inode, a [`ParseError`] variant when a directory entry, extent
    /// header, or inline data is not valid, [`ReadError::InvalidBlockNumber`]
    /// when an extent block is outside the image,
    /// [`ReadError::UnsupportedExtent`] when an extent field is
    /// outside this subset, a [`GeometryError`] variant when a group
    /// is outside the image, or [`StorageError::Io`] when a storage
    /// operation fails.
    /// Indexed directories are validated before the linear scan. An
    /// inline directory starts with the parent inode number and a
    /// deleted placeholder entry. The function synthesizes the dot
    /// entries from the parent number and the inode number.
    /// Returns [`ParseError::UnsupportedHashVersion`] or
    /// [`ParseError::UnsupportedIndirectLevels`] when the indexed
    /// root declares a hash version or level count outside this
    /// subset.
    pub fn read_dir(&mut self, number: u32) -> std::result::Result<Vec<DirEntry>, ReadError> {
        let inode = self.read_inode(number)?;
        self.validate_directory(&inode, number)?;
        if inode.flags() & INODE_FLAG_INLINE_DATA != 0 {
            return self.read_inline_dir(&inode, number);
        }
        let block_bytes = u64::from(self.geometry.block_size().bytes());
        let size = inode.size();
        let mut entries = Vec::new();
        let mut block = vec![0_u8; self.geometry.block_size().bytes() as usize];
        for logical in 0..size / block_bytes {
            let read = self.read_inode_at(number, &inode, logical * block_bytes, &mut block)?;
            if read != block.len() {
                return Err(ReadError::UnsupportedDirectory(number));
            }
            entries.extend(parse_block(&block)?);
        }
        Ok(entries)
    }

    /// Read the entries of one inline directory inode.
    ///
    /// The inline area starts with the parent inode number. One
    /// deleted placeholder entry of 24 bytes follows it. The real
    /// entries follow the placeholder. The function prepends the
    /// dot entries the format omits.
    fn read_inline_dir(
        &self,
        inode: &Inode,
        number: u32,
    ) -> std::result::Result<Vec<DirEntry>, ReadError> {
        let bytes = self.inline_data_bytes(inode)?;
        let Some(stored) = bytes.get(4..) else {
            return Err(ParseError::InvalidLength {
                expected: 4,
                actual: bytes.len(),
            }
            .into());
        };
        let parent = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let mut entries = vec![
            DirEntry::new_unchecked(number, DirFileType::Directory, b".".to_vec()),
            DirEntry::new_unchecked(parent, DirFileType::Directory, b"..".to_vec()),
        ];
        entries.extend(parse_block(stored)?);
        Ok(entries)
    }

    /// Validate one directory inode for reading.
    fn validate_directory(
        &mut self,
        inode: &Inode,
        number: u32,
    ) -> std::result::Result<(), ReadError> {
        if !inode.is_directory() {
            return Err(ReadError::NotDirectory(number));
        }
        let block_bytes = u64::from(self.geometry.block_size().bytes());
        if inode.flags() & INODE_FLAG_INLINE_DATA == 0 && !inode.size().is_multiple_of(block_bytes)
        {
            return Err(ReadError::UnsupportedDirectory(number));
        }
        if inode.flags() & INODE_FLAG_INDEX != 0 {
            self.validate_indexed_directory(inode, number)?;
        }
        Ok(())
    }

    /// Validate the indexed structure of one directory inode.
    ///
    /// The root block must parse as a dx root with a supported hash
    /// version and at most two indirect levels. Interior blocks are
    /// reached by traversing dx entries, bounded by the indirect
    /// levels and by the inode block count. Every interior block
    /// must start with the fake entry. Leaf blocks are not checked
    /// here. The linear scan in `read_dir` parses them next.
    fn validate_indexed_directory(
        &mut self,
        inode: &Inode,
        number: u32,
    ) -> std::result::Result<(), ReadError> {
        let block_bytes = u64::from(self.geometry.block_size().bytes());
        let block_count = inode.size() / block_bytes;
        if block_count == 0 {
            return Err(ReadError::UnsupportedDirectory(number));
        }
        let mut block = vec![0_u8; self.geometry.block_size().bytes() as usize];
        self.read_dx_block(number, inode, 0, &mut block)?;
        let default_version = self.superblock.def_hash_version();
        if default_version != 1 {
            return Err(ParseError::UnsupportedHashVersion {
                version: default_version,
            }
            .into());
        }
        let hash_version = block[DX_HASH_VERSION_OFFSET];
        if hash_version != 1 {
            return Err(ParseError::UnsupportedHashVersion {
                version: hash_version,
            }
            .into());
        }
        if block[DX_INFO_LENGTH_OFFSET] != DX_INFO_LENGTH {
            return Err(ReadError::UnsupportedDirectory(number));
        }
        let indirect_levels = block[DX_INDIRECT_LEVELS_OFFSET];
        if indirect_levels > 2 {
            return Err(ParseError::UnsupportedIndirectLevels {
                levels: indirect_levels,
            }
            .into());
        }
        let root_capacity = (block.len() - DX_ROOT_COUNTLIMIT_OFFSET) / DX_ENTRY_SIZE;
        let root_entries =
            self.dx_countlimit_entries(&block, DX_ROOT_COUNTLIMIT_OFFSET, root_capacity, number)?;
        let mut state = DxState {
            block_count,
            visited: BTreeSet::from([0]),
            block,
        };
        self.validate_dx_children(inode, number, &root_entries, indirect_levels, &mut state)
    }

    /// Read entries from one dx countlimit header and its following slots.
    fn dx_countlimit_entries(
        &self,
        block: &[u8],
        countlimit_offset: usize,
        capacity: usize,
        number: u32,
    ) -> std::result::Result<Vec<(u32, u32)>, ReadError> {
        let limit = usize::from(u16::from_le_bytes([
            block[countlimit_offset],
            block[countlimit_offset + 1],
        ]));
        let count = usize::from(u16::from_le_bytes([
            block[countlimit_offset + DX_COUNTLIMIT_COUNT_OFFSET],
            block[countlimit_offset + DX_COUNTLIMIT_COUNT_OFFSET + 1],
        ]));
        let first_logical = u32::from_le_bytes([
            block[countlimit_offset + DX_COUNTLIMIT_BLOCK_OFFSET],
            block[countlimit_offset + DX_COUNTLIMIT_BLOCK_OFFSET + 1],
            block[countlimit_offset + DX_COUNTLIMIT_BLOCK_OFFSET + 2],
            block[countlimit_offset + DX_COUNTLIMIT_BLOCK_OFFSET + 3],
        ]);
        if limit == 0 || limit > capacity || count == 0 || count > limit {
            return Err(ReadError::UnsupportedDirectory(number));
        }
        let mut entries = vec![(0_u32, first_logical)];
        for index in 1..count {
            let entry_offset = countlimit_offset + DX_ENTRY_SIZE + (index - 1) * DX_ENTRY_SIZE;
            let hash = u32::from_le_bytes([
                block[entry_offset + DX_ENTRY_HASH_OFFSET],
                block[entry_offset + DX_ENTRY_HASH_OFFSET + 1],
                block[entry_offset + DX_ENTRY_HASH_OFFSET + 2],
                block[entry_offset + DX_ENTRY_HASH_OFFSET + 3],
            ]);
            let logical = u32::from_le_bytes([
                block[entry_offset + DX_ENTRY_BLOCK_OFFSET],
                block[entry_offset + DX_ENTRY_BLOCK_OFFSET + 1],
                block[entry_offset + DX_ENTRY_BLOCK_OFFSET + 2],
                block[entry_offset + DX_ENTRY_BLOCK_OFFSET + 3],
            ]);
            entries.push((hash, logical));
        }
        Ok(entries)
    }

    /// Validate dx children at one remaining indirect level.
    fn validate_dx_children(
        &mut self,
        inode: &Inode,
        number: u32,
        entries: &[(u32, u32)],
        levels_remaining: u8,
        state: &mut DxState,
    ) -> std::result::Result<(), ReadError> {
        for &(_hash, logical) in entries {
            let logical = u64::from(logical);
            if logical == 0 || logical >= state.block_count || !state.visited.insert(logical) {
                return Err(ReadError::UnsupportedDirectory(number));
            }
            if levels_remaining == 0 {
                // A block referenced at leaf level must not carry
                // the dx node signature. Such a block is an interior
                // node, so the declared levels understate the tree
                // and a linear scan would skip its fake entry and
                // silently drop the whole subtree.
                self.read_dx_block(number, inode, logical, &mut state.block)?;
                if Self::is_dx_node_block(&state.block) {
                    return Err(ReadError::UnsupportedDirectory(number));
                }
                continue;
            }
            self.read_dx_block(number, inode, logical, &mut state.block)?;
            let fake_inode = u32::from_le_bytes([
                state.block[DX_FAKE_ENTRY_INODE_OFFSET],
                state.block[DX_FAKE_ENTRY_INODE_OFFSET + 1],
                state.block[DX_FAKE_ENTRY_INODE_OFFSET + 2],
                state.block[DX_FAKE_ENTRY_INODE_OFFSET + 3],
            ]);
            let fake_rec_len = usize::from(u16::from_le_bytes([
                state.block[DX_FAKE_ENTRY_RECLEN_OFFSET],
                state.block[DX_FAKE_ENTRY_RECLEN_OFFSET + 1],
            ]));
            if fake_inode != 0 || fake_rec_len != state.block.len() {
                return Err(ReadError::UnsupportedDirectory(number));
            }
            let capacity = (state.block.len() - DX_NODE_COUNTLIMIT_OFFSET) / DX_ENTRY_SIZE;
            let children = self.dx_countlimit_entries(
                &state.block,
                DX_NODE_COUNTLIMIT_OFFSET,
                capacity,
                number,
            )?;
            self.validate_dx_children(inode, number, &children, levels_remaining - 1, state)?;
        }
        Ok(())
    }

    /// Return true when one block carries the dx node signature.
    ///
    /// The signature is the fake entry (zero inode, full record
    /// length) followed by a countlimit that parses within the
    /// capacity of one block.
    fn is_dx_node_block(block: &[u8]) -> bool {
        let fake_inode = u32::from_le_bytes([
            block[DX_FAKE_ENTRY_INODE_OFFSET],
            block[DX_FAKE_ENTRY_INODE_OFFSET + 1],
            block[DX_FAKE_ENTRY_INODE_OFFSET + 2],
            block[DX_FAKE_ENTRY_INODE_OFFSET + 3],
        ]);
        let fake_rec_len = usize::from(u16::from_le_bytes([
            block[DX_FAKE_ENTRY_RECLEN_OFFSET],
            block[DX_FAKE_ENTRY_RECLEN_OFFSET + 1],
        ]));
        if fake_inode != 0 || fake_rec_len != block.len() {
            return false;
        }
        let capacity = (block.len() - DX_NODE_COUNTLIMIT_OFFSET) / DX_ENTRY_SIZE;
        let limit = usize::from(u16::from_le_bytes([
            block[DX_NODE_COUNTLIMIT_OFFSET],
            block[DX_NODE_COUNTLIMIT_OFFSET + 1],
        ]));
        let count = usize::from(u16::from_le_bytes([
            block[DX_NODE_COUNTLIMIT_OFFSET + DX_COUNTLIMIT_COUNT_OFFSET],
            block[DX_NODE_COUNTLIMIT_OFFSET + DX_COUNTLIMIT_COUNT_OFFSET + 1],
        ]));
        limit > 0 && limit <= capacity && count <= limit
    }

    /// Read one full indexed directory block by logical number.
    fn read_dx_block(
        &mut self,
        number: u32,
        inode: &Inode,
        logical: u64,
        block: &mut [u8],
    ) -> std::result::Result<(), ReadError> {
        let block_bytes = u64::from(self.geometry.block_size().bytes());
        let read = self.read_inode_at(number, inode, logical * block_bytes, block)?;
        if read != block.len() {
            return Err(ReadError::UnsupportedDirectory(number));
        }
        Ok(())
    }

    /// Find one entry by name in one directory inode.
    ///
    /// The result is `None` when the name has no entry.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Reader::read_dir`]. Each
    /// directory block is scanned in turn. The scan stops at the
    /// first matching entry. An inline directory is parsed as one
    /// block before the scan.
    pub fn lookup(
        &mut self,
        directory: u32,
        name: &[u8],
    ) -> std::result::Result<Option<u32>, ReadError> {
        let inode = self.read_inode(directory)?;
        self.validate_directory(&inode, directory)?;
        if inode.flags() & INODE_FLAG_INLINE_DATA != 0 {
            for entry in self.read_inline_dir(&inode, directory)? {
                if entry.name() == name {
                    return Ok(Some(entry.inode()));
                }
            }
            return Ok(None);
        }
        let block_bytes = u64::from(self.geometry.block_size().bytes());
        let mut block = vec![0_u8; self.geometry.block_size().bytes() as usize];
        for logical in 0..inode.size() / block_bytes {
            let read = self.read_inode_at(directory, &inode, logical * block_bytes, &mut block)?;
            if read != block.len() {
                return Err(ReadError::UnsupportedDirectory(directory));
            }
            for entry in parse_block(&block)? {
                if entry.name() == name {
                    return Ok(Some(entry.inode()));
                }
            }
        }
        Ok(None)
    }

    /// Read bytes from one regular file at one offset.
    ///
    /// The result is the byte count written into `buffer`.
    /// A hole reads as zero bytes.
    /// A read at or past the file size returns zero.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError::NotRegularFile`] when the inode is not regular.
    /// Returns [`ReadError::InvalidInodeNumber`] when the number has no inode.
    /// Returns [`ReadError::InvalidBlockNumber`] when an extent block is
    /// outside the image.
    /// Returns [`ParseError::InvalidExtentMagic`] when an extent header has
    /// another magic.
    /// Returns [`ParseError::InvalidLength`] when an inline-data inode
    /// larger than the inode block field has no valid
    /// `system.data` value.
    /// Returns [`ReadError::UnsupportedExtent`] when an extent field is
    /// outside this subset.
    /// Returns [`StorageError::Io`] when a storage operation fails.
    pub fn read_file(
        &mut self,
        number: u32,
        offset: u64,
        buffer: &mut [u8],
    ) -> std::result::Result<usize, ReadError> {
        let inode = self.read_inode(number)?;
        if !inode.is_regular_file() {
            return Err(ReadError::NotRegularFile(number));
        }
        self.read_inode_at(number, &inode, offset, buffer)
    }

    /// Read the target bytes of one symbolic link.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError::NotSymbolicLink`] when the inode is not a link.
    /// Returns [`ReadError::InvalidInodeNumber`] when the number has no inode.
    /// Returns [`ParseError::InvalidLength`] when the target is longer than
    /// one block or inline assembly fails.
    /// Returns [`ParseError::InvalidExtentMagic`] when an extent header has
    /// another magic.
    /// Returns [`ReadError::InvalidBlockNumber`] when an extent block is
    /// outside the image.
    /// Returns [`ReadError::UnsupportedExtent`] when an extent field is
    /// outside this subset.
    /// Returns [`StorageError::Io`] when a storage operation fails.
    pub fn read_symlink_target(&mut self, number: u32) -> std::result::Result<Vec<u8>, ReadError> {
        let inode = self.read_inode(number)?;
        if !inode.is_symbolic_link() {
            return Err(ReadError::NotSymbolicLink(number));
        }
        let size = usize::try_from(inode.size()).map_err(|_| ParseError::InvalidLength {
            expected: self.geometry.block_size().bytes() as usize,
            actual: usize::MAX,
        })?;
        if inode.flags() & INODE_FLAG_EXTENTS == 0 {
            let area = inode.block();
            if size > area.len() {
                return Err(ParseError::InvalidLength {
                    expected: area.len(),
                    actual: size,
                }
                .into());
            }
            return Ok(area[..size].to_vec());
        }
        if size > self.geometry.block_size().bytes() as usize {
            return Err(ParseError::InvalidLength {
                expected: self.geometry.block_size().bytes() as usize,
                actual: size,
            }
            .into());
        }
        let mut target = vec![0_u8; size];
        self.read_inode_at(number, &inode, 0, &mut target)?;
        Ok(target)
    }

    /// Read bytes from one inode at one absolute file offset.
    fn read_inode_at(
        &mut self,
        number: u32,
        inode: &Inode,
        offset: u64,
        buffer: &mut [u8],
    ) -> std::result::Result<usize, ReadError> {
        let size = inode.size();
        if offset >= size {
            return Ok(0);
        }
        let wanted =
            usize::try_from((size - offset).min(buffer.len() as u64)).unwrap_or(buffer.len());
        if wanted == 0 {
            return Ok(0);
        }
        if inode.flags() & INODE_FLAG_INLINE_DATA != 0 {
            let source = self.inline_data_bytes(inode)?;
            let start = usize::try_from(offset).unwrap_or(usize::MAX);
            buffer[..wanted].copy_from_slice(&source[start..start + wanted]);
            return Ok(wanted);
        }
        let runs = self.extent_runs_cached(number, inode)?;
        let block_bytes = u64::from(self.geometry.block_size().bytes());
        let mut done = 0_usize;
        while done < wanted {
            let position = offset + done as u64;
            let logical = position / block_bytes;
            let within = usize::try_from(position % block_bytes).unwrap_or(0);
            let chunk = (block_bytes as usize - within).min(wanted - done);
            let index = runs.partition_point(|leaf| u64::from(leaf.logical_block()) <= logical);
            let run = index
                .checked_sub(1)
                .and_then(|index| runs.get(index))
                .filter(|leaf| {
                    let start = u64::from(leaf.logical_block());
                    logical < start + u64::from(leaf.blocks())
                });
            match run {
                Some(leaf) if !leaf.is_unwritten() => {
                    let physical = leaf.start() + (logical - u64::from(leaf.logical_block()));
                    let storage_offset = physical * block_bytes + within as u64;
                    self.storage
                        .read_at(storage_offset, &mut buffer[done..done + chunk])?;
                }
                _ => {
                    buffer[done..done + chunk].fill(0);
                }
            }
            done += chunk;
        }
        Ok(wanted)
    }

    /// Assemble the inline data bytes of one inode.
    fn inline_data_bytes(&self, inode: &Inode) -> std::result::Result<Vec<u8>, ReadError> {
        let size = inode.size();
        let size_usize =
            usize::try_from(size).map_err(|_| unsupported_extent(ExtentField::Length, size))?;
        let mut source = inode.block()[..size_usize.min(BLOCK_FIELD_SIZE)].to_vec();
        if size_usize > BLOCK_FIELD_SIZE {
            let value = self
                .inline_xattr_value(inode, b"data")?
                .ok_or(ReadError::Parse(ParseError::InvalidLength {
                    expected: size_usize,
                    actual: source.len(),
                }))?;
            source.extend_from_slice(&value);
        }
        if source.len() != size_usize {
            return Err(ReadError::Parse(ParseError::InvalidLength {
                expected: size_usize,
                actual: source.len(),
            }));
        }
        Ok(source)
    }

    /// Return one inline xattr value by suffix name.
    ///
    /// The function returns `None` when the area has no magic header
    /// or no matching entry.
    /// The function returns an error when an entry name or a matched
    /// value is truncated.
    fn inline_xattr_value(
        &self,
        inode: &Inode,
        suffix: &[u8],
    ) -> std::result::Result<Option<Vec<u8>>, ReadError> {
        let bytes = inode.as_bytes();
        if bytes.len() <= XATTR_AREA_OFFSET {
            return Ok(None);
        }
        let area = &bytes[XATTR_AREA_OFFSET..];
        if area.len() < 4 || area[0..4] != INLINE_XATTR_MAGIC.to_le_bytes() {
            return Ok(None);
        }
        let mut offset = 4_usize;
        while offset + 16 <= area.len() {
            if area[offset..offset + 4] == [0_u8; 4] {
                break;
            }
            let name_len = usize::from(area[offset]);
            let name_end = offset + 16 + name_len;
            if name_end > area.len() {
                return Err(ReadError::Parse(ParseError::InvalidLength {
                    expected: area.len(),
                    actual: name_end,
                }));
            }
            let index = area[offset + 1];
            let value_offset =
                4 + usize::from(u16::from_le_bytes([area[offset + 2], area[offset + 3]]));
            let value_size = u32::from_le_bytes([
                area[offset + 8],
                area[offset + 9],
                area[offset + 10],
                area[offset + 11],
            ]) as usize;
            if index == XATTR_INDEX_SYSTEM && &area[offset + 16..name_end] == suffix {
                if value_offset > area.len() || value_size > area.len() - value_offset {
                    return Err(ReadError::Parse(ParseError::InvalidLength {
                        expected: area.len(),
                        actual: value_offset.saturating_add(value_size),
                    }));
                }
                let value_end = value_offset + value_size;
                return Ok(Some(area[value_offset..value_end].to_vec()));
            }
            offset += 16 + name_len.div_ceil(4) * 4;
        }
        Ok(None)
    }

    /// Collect the validated extent runs of one inode.
    fn extent_runs(&mut self, inode: &Inode) -> std::result::Result<Vec<ExtentLeaf>, ReadError> {
        if inode.flags() & INODE_FLAG_EXTENTS == 0 {
            return Err(unsupported_extent(
                ExtentField::Flags,
                u64::from(inode.flags()),
            ));
        }
        let header = ExtentHeader::from_bytes(inode.block())?;
        let mut runs = Vec::new();
        let mut previous_end = 0_u64;
        self.collect_extents(header, inode.block(), &mut runs, &mut previous_end)?;
        Ok(runs)
    }

    /// Return the validated extent runs for one inode, caching the last inode.
    fn extent_runs_cached(
        &mut self,
        number: u32,
        inode: &Inode,
    ) -> std::result::Result<Vec<ExtentLeaf>, ReadError> {
        if let Some(cache) = &self.extent_cache
            && cache.number == number
            && cache.inode == *inode
        {
            return Ok(cache.runs.clone());
        }
        let runs = self.extent_runs(inode)?;
        self.extent_cache = Some(ExtentCache {
            number,
            inode: inode.clone(),
            runs: runs.clone(),
        });
        Ok(runs)
    }

    /// Collect extent leaves from one header and its entry source.
    ///
    /// Each leaf is checked against the previous logical end.
    /// The run count is capped at the image block count.
    fn collect_extents(
        &mut self,
        header: ExtentHeader,
        source: &[u8],
        runs: &mut Vec<ExtentLeaf>,
        previous_end: &mut u64,
    ) -> std::result::Result<(), ReadError> {
        if header.depth() > crate::extent::MAX_DEPTH {
            return Err(unsupported_extent(
                ExtentField::Depth,
                u64::from(header.depth()),
            ));
        }
        let entries = usize::from(header.entries());
        let capacity = source.len().saturating_sub(HEADER_SIZE) / LEAF_SIZE;
        if entries > header.max() as usize || entries > capacity {
            return Err(unsupported_extent(
                ExtentField::Entries,
                u64::from(header.entries()),
            ));
        }
        if header.depth() == 0 {
            for index in 0..entries {
                let leaf = ExtentLeaf::from_bytes(&source[HEADER_SIZE + index * LEAF_SIZE..])?;
                if leaf.length() == 0 {
                    return Err(unsupported_extent(
                        ExtentField::Length,
                        u64::from(leaf.length()),
                    ));
                }
                if runs.len() >= self.geometry.blocks() as usize {
                    return Err(unsupported_extent(
                        ExtentField::Entries,
                        runs.len() as u64 + 1,
                    ));
                }
                let end = leaf.start() + u64::from(leaf.blocks());
                if leaf.start() >= u64::from(self.geometry.blocks())
                    || end > u64::from(self.geometry.blocks())
                {
                    return Err(ReadError::InvalidBlockNumber(leaf.start()));
                }
                let start = u64::from(leaf.logical_block());
                if start < *previous_end {
                    return Err(unsupported_extent(ExtentField::LogicalBlock, start));
                }
                *previous_end = start + u64::from(leaf.blocks());
                runs.push(leaf);
            }
            return Ok(());
        }
        for index in 0..entries {
            let entry = ExtentIndex::from_bytes(&source[HEADER_SIZE + index * INDEX_SIZE..])?;
            let child = self.read_block(entry.leaf())?;
            let child_header = ExtentHeader::from_bytes(&child)?;
            if child_header.depth() != header.depth() - 1 {
                return Err(unsupported_extent(
                    ExtentField::Depth,
                    u64::from(child_header.depth()),
                ));
            }
            let before = runs.len();
            self.collect_extents(child_header, &child, runs, previous_end)?;
            if runs.len() > before && entry.logical_block() != runs[before].logical_block() {
                return Err(unsupported_extent(
                    ExtentField::LogicalBlock,
                    u64::from(entry.logical_block()),
                ));
            }
        }
        Ok(())
    }

    /// Read one full block by number.
    fn read_block(&mut self, block: u64) -> std::result::Result<Vec<u8>, ReadError> {
        if block >= u64::from(self.geometry.blocks()) {
            return Err(ReadError::InvalidBlockNumber(block));
        }
        let mut bytes = vec![0_u8; self.geometry.block_size().bytes() as usize];
        let offset = block * u64::from(self.geometry.block_size().bytes());
        self.storage.read_at(offset, &mut bytes)?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use super::{ReadError, Reader};
    use crate::extent::{ExtentHeader, ExtentIndex, ExtentLeaf};
    use crate::format_image;
    use crate::geometry::{Geometry, GeometryBuilder, GeometryError};
    use crate::inode::Inode;
    use crate::parse::ParseError;
    use crate::spec::{BlockSize, INODE_FLAG_EXTENTS, INODE_FLAG_INLINE_DATA};
    use crate::storage::{BlockStorage, MemoryStorage, StorageError};
    use crate::superblock::{Superblock, SuperblockField};

    type TestResult<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    struct CountingStorage {
        inner: MemoryStorage,
        reads: Rc<Cell<usize>>,
    }

    impl BlockStorage for CountingStorage {
        fn read_at(
            &mut self,
            offset: u64,
            buffer: &mut [u8],
        ) -> std::result::Result<(), StorageError> {
            self.reads.set(self.reads.get() + 1);
            self.inner.read_at(offset, buffer)
        }

        fn write_at(
            &mut self,
            offset: u64,
            buffer: &[u8],
        ) -> std::result::Result<(), StorageError> {
            self.inner.write_at(offset, buffer)
        }

        fn len(&self) -> u64 {
            self.inner.len()
        }

        fn try_len(&self) -> std::result::Result<u64, StorageError> {
            self.inner.try_len()
        }
    }

    fn formatted_storage(total_bytes: u64) -> TestResult<(MemoryStorage, Geometry)> {
        let geometry = GeometryBuilder::new().build(total_bytes)?;
        let mut storage = MemoryStorage::try_new(total_bytes)?;
        format_image(&mut storage, &geometry, [6; 16])?;
        Ok((storage, geometry))
    }

    fn formatted_reader(total_bytes: u64) -> TestResult<Reader<MemoryStorage>> {
        let (storage, _geometry) = formatted_storage(total_bytes)?;
        Ok(Reader::open(storage)?)
    }

    fn indexed_storage() -> TestResult<(MemoryStorage, u32, u64)> {
        use std::io::Write as _;

        use crate::writer::{Meta, Writer};
        let geometry = GeometryBuilder::new().build(128 * 1024 * 1024)?;
        let mut writer = Writer::create(
            MemoryStorage::try_new(128 * 1024 * 1024)?,
            geometry,
            [8; 16],
        )?;
        writer.mkdir(b"/big", Meta::new(0o755))?;
        for index in 0..150_u32 {
            let path = format!("/big/file_number_{index:04}_with_a_long_name");
            let mut file = writer.create_file(path.as_bytes(), Meta::new(0o644))?;
            file.write_all(b"x")?;
            file.finish()?;
        }
        writer.finish()?;
        let storage = writer.into_storage();
        let mut probe = Reader::open(storage.clone())?;
        let big = probe.lookup(2, b"big")?.unwrap_or(0);
        let inode = probe.read_inode(big)?;
        assert!(inode.flags() & crate::spec::INODE_FLAG_INDEX != 0);
        let leaf = ExtentLeaf::from_bytes(&inode.block()[crate::extent::HEADER_SIZE..])?;
        Ok((storage, big, leaf.start()))
    }

    fn interior_indexed_storage() -> TestResult<(MemoryStorage, u32, u64)> {
        use std::io::Write as _;

        use crate::writer::{Meta, Writer};
        let geometry = GeometryBuilder::new()
            .block_size(BlockSize::Size1024)
            .build(8 * 1024 * 1024)?;
        let block_bytes = u64::from(geometry.block_size().bytes());
        let mut writer =
            Writer::create(MemoryStorage::try_new(8 * 1024 * 1024)?, geometry, [8; 16])?;
        writer.mkdir(b"/big", Meta::new(0o755))?;
        for index in 0..400_u32 {
            let path = format!("/big/f{index:0>254}");
            let mut file = writer.create_file(path.as_bytes(), Meta::new(0o644))?;
            file.write_all(b"x")?;
            file.finish()?;
        }
        writer.finish()?;
        let storage = writer.into_storage();
        let mut probe = Reader::open(storage.clone())?;
        let big = probe.lookup(2, b"big")?.unwrap_or(0);
        let inode = probe.read_inode(big)?;
        assert!(inode.flags() & crate::spec::INODE_FLAG_INDEX != 0);
        // The unpatched interior image must validate and read back.
        assert_eq!(probe.read_dir(big)?.len(), 402);
        let runs = probe.extent_runs(&inode)?;
        let root_block = runs
            .first()
            .ok_or("indexed directory has no extent runs")?
            .start();
        Ok((storage, big, root_block * block_bytes))
    }

    fn patch_inode(
        storage: &mut MemoryStorage,
        geometry: &Geometry,
        number: u32,
        inode: &Inode,
    ) -> TestResult<()> {
        let group = (number - 1) / geometry.inodes_per_group();
        let index = (number - 1) % geometry.inodes_per_group();
        let offset = u64::from(geometry.inode_table_block(group)?)
            * u64::from(geometry.block_size().bytes())
            + u64::from(index) * u64::from(geometry.inode_size().bytes());
        storage.write_at(offset, inode.as_bytes())?;
        Ok(())
    }

    fn regular_inode(geometry: &Geometry, size: u64, blocks: u64) -> TestResult<Inode> {
        let mut inode = Inode::new(geometry.inode_size());
        inode.set_mode(0x8000 | 0o644);
        inode.set_size(size);
        inode.set_links_count(1);
        inode.try_set_blocks_count(blocks)?;
        inode.set_flags(INODE_FLAG_EXTENTS);
        Ok(inode)
    }

    fn inline_inode(geometry: &Geometry) -> TestResult<Inode> {
        let mut inode = regular_inode(geometry, 100, 0)?;
        inode.set_flags(INODE_FLAG_INLINE_DATA);
        inode.block_mut().fill(b'a');
        let mut bytes = inode.as_bytes().to_vec();
        bytes[160..164].copy_from_slice(&0xEA02_0000_u32.to_le_bytes());
        bytes[164] = 4;
        bytes[165] = 7;
        bytes[166..168].copy_from_slice(&52_u16.to_le_bytes());
        bytes[172..176].copy_from_slice(&40_u32.to_le_bytes());
        bytes[180..184].copy_from_slice(b"data");
        bytes[216..256].fill(b'b');
        Ok(Inode::from_bytes(&bytes)?)
    }

    #[test]
    fn an_open_reader_derives_geometry_from_the_superblock() -> TestResult<()> {
        let mut reader = formatted_reader(128 * 1024 * 1024)?;
        assert_eq!(reader.geometry().blocks(), 32768);
        assert_eq!(reader.superblock().blocks_count(), 32768);
        let root = reader.read_inode(2)?;
        assert!(root.is_directory());
        assert_eq!(root.links_count(), 3);
        Ok(())
    }

    #[test]
    fn the_root_directory_lists_lost_and_found() -> TestResult<()> {
        let mut reader = formatted_reader(128 * 1024 * 1024)?;
        let entries = reader.read_dir(2)?;
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[2].name(), b"lost+found");
        assert_eq!(reader.lookup(2, b"lost+found")?, Some(11));
        assert_eq!(reader.lookup(2, b"missing")?, None);
        Ok(())
    }

    #[test]
    fn a_1024_byte_block_image_opens() -> TestResult<()> {
        let geometry = GeometryBuilder::new()
            .block_size(BlockSize::Size1024)
            .build(8 * 1024 * 1024)?;
        let mut storage = MemoryStorage::try_new(8 * 1024 * 1024)?;
        format_image(&mut storage, &geometry, [6; 16])?;
        let mut reader = Reader::open(storage)?;
        assert_eq!(reader.geometry().block_size(), BlockSize::Size1024);
        assert_eq!(reader.read_dir(2)?.len(), 3);
        Ok(())
    }

    #[test]
    fn a_regular_file_reads_at_offsets_and_eof() -> TestResult<()> {
        let (mut storage, geometry) = formatted_storage(128 * 1024 * 1024)?;
        let data_block = geometry.data_start_block(0)?;
        storage.write_at(u64::from(data_block + 2) * 4096, b"hello world")?;
        let mut inode = regular_inode(&geometry, 11, 1)?;
        ExtentHeader::try_new(1, 4, 0, 0)?.write_to(inode.block_mut())?;
        ExtentLeaf::try_new(0, 1, u64::from(data_block + 2))?
            .write_to(&mut inode.block_mut()[12..])?;
        patch_inode(&mut storage, &geometry, 12, &inode)?;

        let mut reader = Reader::open(storage)?;
        let mut buffer = [0_u8; 11];
        assert_eq!(reader.read_file(12, 0, &mut buffer)?, 11);
        assert_eq!(&buffer, b"hello world");
        let mut tail = [0_u8; 5];
        assert_eq!(reader.read_file(12, 6, &mut tail)?, 5);
        assert_eq!(&tail, b"world");
        assert_eq!(reader.read_file(12, 11, &mut buffer)?, 0);
        Ok(())
    }

    #[test]
    fn inline_data_reads_from_the_block_and_xattr_areas() -> TestResult<()> {
        let (mut storage, geometry) = formatted_storage(128 * 1024 * 1024)?;
        let inode = inline_inode(&geometry)?;
        patch_inode(&mut storage, &geometry, 12, &inode)?;

        let mut reader = Reader::open(storage)?;
        let mut buffer = [0_u8; 100];
        assert_eq!(reader.read_file(12, 0, &mut buffer)?, 100);
        assert!(buffer[..60].iter().all(|byte| *byte == b'a'));
        assert!(buffer[60..].iter().all(|byte| *byte == b'b'));
        let mut cross = [0_u8; 10];
        assert_eq!(reader.read_file(12, 55, &mut cross)?, 10);
        assert!(cross[..5].iter().all(|byte| *byte == b'a'));
        assert!(cross[5..].iter().all(|byte| *byte == b'b'));
        Ok(())
    }

    /// Build one inline directory inode with parent 2 and a `bin`
    /// entry.
    ///
    /// The inline area starts with the parent number and a deleted
    /// placeholder entry of 24 bytes. The `bin` entry follows at
    /// byte 28.
    fn inline_dir_inode(geometry: &Geometry) -> TestResult<Inode> {
        let mut inode = Inode::new(geometry.inode_size());
        inode.set_mode(0x4000 | 0o755);
        inode.set_links_count(2);
        inode.set_flags(INODE_FLAG_INLINE_DATA);
        inode.set_size(40);
        let block = inode.block_mut();
        block[0..4].copy_from_slice(&2_u32.to_le_bytes());
        block[8..10].copy_from_slice(&24_u16.to_le_bytes());
        block[28..32].copy_from_slice(&13_u32.to_le_bytes());
        block[32..34].copy_from_slice(&12_u16.to_le_bytes());
        block[34] = 3;
        block[35] = 1;
        block[36] = b'b';
        block[37] = b'i';
        block[38] = b'n';
        Ok(inode)
    }

    #[test]
    fn an_inline_directory_lists_its_entries() -> TestResult<()> {
        let (mut storage, geometry) = formatted_storage(128 * 1024 * 1024)?;
        let inode = inline_dir_inode(&geometry)?;
        patch_inode(&mut storage, &geometry, 12, &inode)?;

        let mut reader = Reader::open(storage)?;
        let entries = reader.read_dir(12)?;
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].name(), b".");
        assert_eq!(entries[0].inode(), 12);
        assert_eq!(entries[1].name(), b"..");
        assert_eq!(entries[1].inode(), 2);
        assert_eq!(entries[2].name(), b"bin");
        assert_eq!(entries[2].inode(), 13);
        assert_eq!(reader.lookup(12, b".")?, Some(12));
        assert_eq!(reader.lookup(12, b"..")?, Some(2));
        assert_eq!(reader.lookup(12, b"bin")?, Some(13));
        assert_eq!(reader.lookup(12, b"missing")?, None);
        Ok(())
    }

    /// Build one inline directory inode past the block field.
    ///
    /// The inline area takes 76 bytes: the parent number, the
    /// deleted placeholder, and three entries. The block field
    /// holds the first 60 bytes. The `system.data` value holds the
    /// rest. One entry name straddles the boundary.
    fn inline_wide_dir_inode(geometry: &Geometry) -> TestResult<Inode> {
        let mut entries = [0_u8; 76];
        // Parent inode 2, then a deleted placeholder entry of 24
        // bytes (inode zero, record length 24, empty name).
        entries[0..4].copy_from_slice(&2_u32.to_le_bytes());
        entries[8..10].copy_from_slice(&24_u16.to_le_bytes());
        // "bin" inode 13, type 1 (regular file), record 12.
        entries[28..32].copy_from_slice(&13_u32.to_le_bytes());
        entries[32..34].copy_from_slice(&12_u16.to_le_bytes());
        entries[34] = 3;
        entries[35] = 1;
        entries[36] = b'b';
        entries[37] = b'i';
        entries[38] = b'n';
        // "longer-name-here" inode 15, type 1, record 24. The name
        // starts at byte 48 and straddles the block field boundary
        // at byte 60.
        entries[40..44].copy_from_slice(&15_u32.to_le_bytes());
        entries[44..46].copy_from_slice(&24_u16.to_le_bytes());
        entries[46] = 16;
        entries[47] = 1;
        entries[48..64].copy_from_slice(b"longer-name-here");
        // "docs" inode 14, type 2 (directory), record 12.
        entries[64..68].copy_from_slice(&14_u32.to_le_bytes());
        entries[68..70].copy_from_slice(&12_u16.to_le_bytes());
        entries[70] = 4;
        entries[71] = 2;
        entries[72] = b'd';
        entries[73] = b'o';
        entries[74] = b'c';
        entries[75] = b's';

        let mut inode = Inode::new(geometry.inode_size());
        inode.set_mode(0x4000 | 0o755);
        inode.set_links_count(3);
        inode.set_flags(INODE_FLAG_INLINE_DATA);
        inode.set_size(76);
        inode.block_mut().copy_from_slice(&entries[..60]);
        let mut bytes = inode.as_bytes().to_vec();
        bytes[160..164].copy_from_slice(&0xEA02_0000_u32.to_le_bytes());
        bytes[164] = 4;
        bytes[165] = 7;
        bytes[166..168].copy_from_slice(&52_u16.to_le_bytes());
        bytes[172..176].copy_from_slice(&16_u32.to_le_bytes());
        bytes[180..184].copy_from_slice(b"data");
        bytes[216..232].copy_from_slice(&entries[60..76]);
        Ok(Inode::from_bytes(&bytes)?)
    }

    #[test]
    fn an_inline_directory_past_one_block_lists_its_entries() -> TestResult<()> {
        let (mut storage, geometry) = formatted_storage(128 * 1024 * 1024)?;
        let inode = inline_wide_dir_inode(&geometry)?;
        patch_inode(&mut storage, &geometry, 12, &inode)?;

        let mut reader = Reader::open(storage)?;
        let entries = reader.read_dir(12)?;
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0].name(), b".");
        assert_eq!(entries[0].inode(), 12);
        assert_eq!(entries[1].name(), b"..");
        assert_eq!(entries[1].inode(), 2);
        assert_eq!(entries[3].name(), b"longer-name-here");
        assert_eq!(entries[3].inode(), 15);
        assert_eq!(reader.lookup(12, b".")?, Some(12));
        assert_eq!(reader.lookup(12, b"..")?, Some(2));
        assert_eq!(reader.lookup(12, b"longer-name-here")?, Some(15));
        assert_eq!(reader.lookup(12, b"docs")?, Some(14));
        assert_eq!(reader.lookup(12, b"missing")?, None);
        Ok(())
    }

    #[test]
    fn corrupt_inline_xattr_entries_are_rejected() -> TestResult<()> {
        let base_geometry = GeometryBuilder::new().build(128 * 1024 * 1024)?;
        let base = inline_inode(&base_geometry)?.as_bytes().to_vec();
        let mut bad_magic = base.clone();
        bad_magic[160..164].fill(0);
        let mut wrong_value_size = base.clone();
        wrong_value_size[172..176].copy_from_slice(&10_u32.to_le_bytes());
        let mut huge_value_size = base.clone();
        huge_value_size[172..176].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut truncated_name = base.clone();
        truncated_name[164] = 200;
        for bytes in [bad_magic, wrong_value_size, huge_value_size, truncated_name] {
            let (mut storage, geometry) = formatted_storage(128 * 1024 * 1024)?;
            let inode = Inode::from_bytes(&bytes)?;
            patch_inode(&mut storage, &geometry, 12, &inode)?;
            let mut reader = Reader::open(storage)?;
            let mut buffer = [0_u8; 100];
            assert!(matches!(
                reader.read_file(12, 0, &mut buffer),
                Err(ReadError::Parse(ParseError::InvalidLength { .. }))
            ));
        }
        Ok(())
    }

    #[test]
    fn holes_and_unwritten_extents_read_as_zero() -> TestResult<()> {
        let (mut storage, geometry) = formatted_storage(128 * 1024 * 1024)?;
        let data_block = geometry.data_start_block(0)?;
        storage.write_at(u64::from(data_block + 3) * 4096, b"second")?;

        let mut hole_inode = regular_inode(&geometry, 8192, 1)?;
        ExtentHeader::try_new(1, 4, 0, 0)?.write_to(hole_inode.block_mut())?;
        ExtentLeaf::try_new(1, 1, u64::from(data_block + 3))?
            .write_to(&mut hole_inode.block_mut()[12..])?;
        patch_inode(&mut storage, &geometry, 12, &hole_inode)?;

        let mut unwritten_inode = regular_inode(&geometry, 8192, 0)?;
        ExtentHeader::try_new(1, 4, 0, 0)?.write_to(unwritten_inode.block_mut())?;
        ExtentLeaf::try_new(0, 0x8001, u64::from(data_block + 4))?
            .write_to(&mut unwritten_inode.block_mut()[12..])?;
        patch_inode(&mut storage, &geometry, 13, &unwritten_inode)?;

        let mut reader = Reader::open(storage)?;
        let mut buffer = vec![0xFF_u8; 8192];
        assert_eq!(reader.read_file(12, 0, &mut buffer)?, 8192);
        assert!(buffer[..4096].iter().all(|byte| *byte == 0));
        assert_eq!(&buffer[4096..4102], b"second");
        let mut zeros = vec![0xFF_u8; 8192];
        assert_eq!(reader.read_file(13, 0, &mut zeros)?, 8192);
        assert!(zeros.iter().all(|byte| *byte == 0));
        Ok(())
    }

    #[test]
    fn a_depth_one_extent_tree_reads() -> TestResult<()> {
        let (mut storage, geometry) = formatted_storage(128 * 1024 * 1024)?;
        let data_block = geometry.data_start_block(0)?;
        let index_block = data_block + 3;
        storage.write_at(u64::from(data_block + 2) * 4096, b"deep")?;

        let mut child = vec![0_u8; 4096];
        ExtentHeader::try_new(1, 340, 0, 0)?.write_to(&mut child)?;
        ExtentLeaf::try_new(0, 1, u64::from(data_block + 2))?.write_to(&mut child[12..])?;
        storage.write_at(u64::from(index_block) * 4096, &child)?;

        let mut inode = regular_inode(&geometry, 4, 2)?;
        ExtentHeader::try_new(1, 4, 1, 0)?.write_to(inode.block_mut())?;
        ExtentIndex::try_new(0, u64::from(index_block))?.write_to(&mut inode.block_mut()[12..])?;
        patch_inode(&mut storage, &geometry, 12, &inode)?;

        let mut reader = Reader::open(storage)?;
        let mut buffer = [0_u8; 4];
        assert_eq!(reader.read_file(12, 0, &mut buffer)?, 4);
        assert_eq!(&buffer, b"deep");
        Ok(())
    }

    #[test]
    fn repeated_extent_reads_hit_the_cache_and_keep_the_same_bytes() -> TestResult<()> {
        let (mut storage, geometry) = formatted_storage(128 * 1024 * 1024)?;
        let data_block = geometry.data_start_block(0)?;
        let index_block = data_block + 3;
        storage.write_at(u64::from(data_block + 2) * 4096, b"deep")?;

        let mut child = vec![0_u8; 4096];
        ExtentHeader::try_new(1, 340, 0, 0)?.write_to(&mut child)?;
        ExtentLeaf::try_new(0, 1, u64::from(data_block + 2))?.write_to(&mut child[12..])?;
        storage.write_at(u64::from(index_block) * 4096, &child)?;

        let mut inode = regular_inode(&geometry, 4, 2)?;
        ExtentHeader::try_new(1, 4, 1, 0)?.write_to(inode.block_mut())?;
        ExtentIndex::try_new(0, u64::from(index_block))?.write_to(&mut inode.block_mut()[12..])?;
        patch_inode(&mut storage, &geometry, 12, &inode)?;

        let reads = Rc::new(Cell::new(0));
        let counted = CountingStorage {
            inner: storage,
            reads: Rc::clone(&reads),
        };
        let mut reader = Reader::open(counted)?;
        reads.set(0);
        let mut first = [0_u8; 4];
        assert_eq!(reader.read_file(12, 0, &mut first)?, 4);
        assert_eq!(&first, b"deep");
        assert_eq!(reads.get(), 3);
        reads.set(0);
        let mut second = [0_u8; 4];
        assert_eq!(reader.read_file(12, 0, &mut second)?, 4);
        assert_eq!(&second, b"deep");
        assert_eq!(reads.get(), 2);
        Ok(())
    }

    #[test]
    fn the_extent_cache_invalidates_when_inode_bytes_change() -> TestResult<()> {
        let (mut storage, geometry) = formatted_storage(128 * 1024 * 1024)?;
        let data_block = geometry.data_start_block(0)?;
        storage.write_at(u64::from(data_block + 2) * 4096, b"old!")?;
        storage.write_at(u64::from(data_block + 5) * 4096, b"new!")?;

        let mut old_inode = regular_inode(&geometry, 4, 1)?;
        ExtentHeader::try_new(1, 4, 0, 0)?.write_to(old_inode.block_mut())?;
        ExtentLeaf::try_new(0, 1, u64::from(data_block + 2))?
            .write_to(&mut old_inode.block_mut()[12..])?;
        patch_inode(&mut storage, &geometry, 12, &old_inode)?;

        let mut reader = Reader::open(storage)?;
        let mut buffer = [0_u8; 4];
        assert_eq!(reader.read_file(12, 0, &mut buffer)?, 4);
        assert_eq!(&buffer, b"old!");

        let mut new_inode = old_inode;
        ExtentLeaf::try_new(0, 1, u64::from(data_block + 5))?
            .write_to(&mut new_inode.block_mut()[12..])?;
        patch_inode(&mut reader.storage, &geometry, 12, &new_inode)?;
        assert_eq!(reader.read_file(12, 0, &mut buffer)?, 4);
        assert_eq!(&buffer, b"new!");
        Ok(())
    }

    #[test]
    fn fast_and_slow_symlinks_read_their_targets() -> TestResult<()> {
        let (mut storage, geometry) = formatted_storage(128 * 1024 * 1024)?;
        let data_block = geometry.data_start_block(0)?;
        let target = vec![b'x'; 100];
        storage.write_at(u64::from(data_block + 2) * 4096, &target)?;

        let mut fast = Inode::new(geometry.inode_size());
        fast.set_mode(0xA000 | 0o777);
        fast.set_size(5);
        fast.set_links_count(1);
        fast.block_mut()[..5].copy_from_slice(b"hello");
        patch_inode(&mut storage, &geometry, 12, &fast)?;

        let mut slow = Inode::new(geometry.inode_size());
        slow.set_mode(0xA000 | 0o777);
        slow.set_size(100);
        slow.set_links_count(1);
        slow.try_set_blocks_count(1)?;
        slow.set_flags(INODE_FLAG_EXTENTS);
        ExtentHeader::try_new(1, 4, 0, 0)?.write_to(slow.block_mut())?;
        ExtentLeaf::try_new(0, 1, u64::from(data_block + 2))?
            .write_to(&mut slow.block_mut()[12..])?;
        patch_inode(&mut storage, &geometry, 13, &slow)?;

        let mut reader = Reader::open(storage)?;
        assert_eq!(reader.read_symlink_target(12)?, b"hello");
        assert_eq!(reader.read_symlink_target(13)?, target);
        Ok(())
    }

    #[test]
    fn a_corrupt_extent_magic_is_rejected() -> TestResult<()> {
        let (mut storage, geometry) = formatted_storage(128 * 1024 * 1024)?;
        let inode = regular_inode(&geometry, 4, 1)?;
        patch_inode(&mut storage, &geometry, 12, &inode)?;
        let mut reader = Reader::open(storage)?;
        let mut buffer = [0_u8; 4];
        assert!(matches!(
            reader.read_file(12, 0, &mut buffer),
            Err(ReadError::Parse(ParseError::InvalidExtentMagic(0)))
        ));
        Ok(())
    }

    #[test]
    fn a_zero_image_has_no_valid_magic_and_returns_its_storage() -> TestResult<()> {
        let storage = MemoryStorage::try_new(128 * 1024 * 1024)?;
        let Err(error) = Reader::open(storage) else {
            return Err("open must fail".into());
        };
        assert!(matches!(
            error.error(),
            ReadError::Parse(ParseError::InvalidSuperblockMagic(0))
        ));
        let storage = error.into_storage();
        assert_eq!(storage.len(), 128 * 1024 * 1024);
        Ok(())
    }

    #[test]
    fn an_unsupported_feature_bit_is_rejected() -> TestResult<()> {
        let (mut storage, _geometry) = formatted_storage(128 * 1024 * 1024)?;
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
    fn each_superblock_field_rejection_reports_its_field() -> TestResult<()> {
        type Mutate = fn(&mut Superblock);
        let cases: &[(SuperblockField, u64, Mutate)] = &[
            (
                SuperblockField::RevLevel,
                2,
                (|sb: &mut Superblock| sb.set_rev_level(2)) as Mutate,
            ),
            (
                SuperblockField::FeatureCompat,
                1,
                (|sb: &mut Superblock| sb.set_feature_compat(1)) as Mutate,
            ),
            (
                SuperblockField::FeatureRoCompat,
                256,
                (|sb: &mut Superblock| sb.set_feature_ro_compat(0x100)) as Mutate,
            ),
            (
                SuperblockField::FirstDataBlock,
                0,
                (|sb: &mut Superblock| sb.set_first_data_block(0)) as Mutate,
            ),
            (
                SuperblockField::DescSize,
                64,
                (|sb: &mut Superblock| sb.set_desc_size(64)) as Mutate,
            ),
            (
                SuperblockField::BlocksPerGroup,
                1,
                (|sb: &mut Superblock| sb.set_blocks_per_group(1)) as Mutate,
            ),
            (
                SuperblockField::InodesPerGroup,
                1,
                (|sb: &mut Superblock| sb.set_inodes_per_group(1)) as Mutate,
            ),
            (
                SuperblockField::InodesCount,
                1,
                (|sb: &mut Superblock| sb.set_inodes_count(1)) as Mutate,
            ),
            (
                SuperblockField::LogGroupsPerFlex,
                5,
                (|sb: &mut Superblock| sb.set_log_groups_per_flex(5)) as Mutate,
            ),
            (
                SuperblockField::LogGroupsPerFlex,
                4,
                (|sb: &mut Superblock| {
                    sb.set_feature_incompat(
                        sb.feature_incompat() & !crate::spec::FEATURE_INCOMPAT_FLEX_BG,
                    );
                    sb.set_log_groups_per_flex(4);
                }) as Mutate,
            ),
        ];
        for (field, value, mutate) in cases {
            let geometry = GeometryBuilder::new()
                .block_size(BlockSize::Size1024)
                .build(8 * 1024 * 1024)?;
            let mut storage = MemoryStorage::try_new(8 * 1024 * 1024)?;
            format_image(&mut storage, &geometry, [6; 16])?;
            let mut bytes = [0_u8; 1024];
            storage.read_at(1024, &mut bytes)?;
            let mut superblock = Superblock::from_bytes(&bytes)?;
            mutate(&mut superblock);
            storage.write_at(1024, &superblock.to_bytes())?;
            let Err(error) = Reader::open(storage) else {
                return Err("open must fail".into());
            };
            assert!(
                matches!(
                    error.error(),
                    ReadError::Geometry(GeometryError::UnsupportedSuperblock { field: f, value: v })
                        if *f == *field && *v == *value
                ),
                "field {field} value {value} must be rejected"
            );
        }
        Ok(())
    }

    #[test]
    fn a_truncated_image_reports_a_block_count_mismatch() -> TestResult<()> {
        let geometry = GeometryBuilder::new().build(128 * 1024 * 1024)?;
        let mut storage = MemoryStorage::try_new(64 * 1024 * 1024)?;
        let mut full = MemoryStorage::try_new(128 * 1024 * 1024)?;
        format_image(&mut full, &geometry, [6; 16])?;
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
        let mut reader = formatted_reader(128 * 1024 * 1024)?;
        assert!(matches!(
            reader.read_inode(0),
            Err(ReadError::InvalidInodeNumber(0))
        ));
        assert!(matches!(
            reader.read_inode(8193),
            Err(ReadError::InvalidInodeNumber(8193))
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
        Ok(())
    }
    #[test]
    fn corrupt_dx_hash_version_is_rejected() -> TestResult<()> {
        let (mut storage, big, root_block) = indexed_storage()?;
        storage.write_at(root_block * 4096 + 28, &[2])?;
        let mut reader = Reader::open(storage)?;
        assert!(matches!(
            reader.read_dir(big),
            Err(ReadError::Parse(ParseError::UnsupportedHashVersion {
                version: 2
            }))
        ));
        Ok(())
    }

    #[test]
    fn corrupt_dx_superblock_hash_version_is_rejected() -> TestResult<()> {
        let (mut storage, big, _root_block) = indexed_storage()?;
        // The superblock default hash version sits at offset 0xFC.
        storage.write_at(1024 + 0xFC, &[2])?;
        let mut reader = Reader::open(storage)?;
        assert!(matches!(
            reader.read_dir(big),
            Err(ReadError::Parse(ParseError::UnsupportedHashVersion {
                version: 2
            }))
        ));
        Ok(())
    }

    #[test]
    fn corrupt_dx_info_length_is_rejected() -> TestResult<()> {
        let (mut storage, big, root_block) = indexed_storage()?;
        storage.write_at(root_block * 4096 + 29, &[9])?;
        let mut reader = Reader::open(storage)?;
        assert!(matches!(
            reader.read_dir(big),
            Err(ReadError::UnsupportedDirectory(number)) if number == big
        ));
        Ok(())
    }

    #[test]
    fn corrupt_dx_indirect_levels_is_rejected() -> TestResult<()> {
        let (mut storage, big, root_block) = indexed_storage()?;
        storage.write_at(root_block * 4096 + 30, &[3])?;
        let mut reader = Reader::open(storage)?;
        assert!(matches!(
            reader.read_dir(big),
            Err(ReadError::Parse(ParseError::UnsupportedIndirectLevels {
                levels: 3
            }))
        ));
        Ok(())
    }

    #[test]
    fn corrupt_dx_count_over_limit_is_rejected() -> TestResult<()> {
        let (mut storage, big, root_block) = indexed_storage()?;
        let base = root_block * 4096;
        let mut word = [0_u8; 2];
        storage.read_at(base + 32, &mut word)?;
        let limit = u16::from_le_bytes(word);
        storage.write_at(base + 34, &(limit + 1).to_le_bytes())?;
        let mut reader = Reader::open(storage)?;
        assert!(matches!(
            reader.read_dir(big),
            Err(ReadError::UnsupportedDirectory(number)) if number == big
        ));
        Ok(())
    }

    #[test]
    fn corrupt_dx_missing_fake_entry_is_rejected() -> TestResult<()> {
        // Claim one indirect level on a depth-0 image. Validation
        // then reads the leaf blocks as interior nodes and finds no
        // fake entry (inode zero, full record length) on them.
        let (mut storage, big, root_block) = indexed_storage()?;
        storage.write_at(root_block * 4096 + 30, &[1])?;
        let mut reader = Reader::open(storage)?;
        assert!(matches!(
            reader.read_dir(big),
            Err(ReadError::UnsupportedDirectory(number)) if number == big
        ));
        Ok(())
    }

    #[test]
    fn corrupt_dx_understated_levels_is_rejected() -> TestResult<()> {
        // An interior image declares one indirect level. Patch the
        // root levels byte down to zero. Validation must then find
        // the dx node signature on the referenced interior blocks
        // instead of letting the linear scan skip them wholesale.
        let (mut storage, big, root_offset) = interior_indexed_storage()?;
        let levels_offset = root_offset + crate::directory::DX_INDIRECT_LEVELS_OFFSET as u64;
        let mut level_byte = [0_u8; 1];
        storage.read_at(levels_offset, &mut level_byte)?;
        assert_eq!(level_byte, [1], "interior image must declare one level");
        storage.write_at(levels_offset, &[0])?;
        let mut reader = Reader::open(storage)?;
        assert!(matches!(
            reader.read_dir(big),
            Err(ReadError::UnsupportedDirectory(number)) if number == big
        ));
        Ok(())
    }
}

#[cfg(test)]
mod error_tests {
    use super::ReadError;
    use crate::extent::ExtentField;
    use crate::geometry::GeometryError;
    use crate::parse::ParseError;
    use crate::storage::StorageError;

    fn all_errors() -> Vec<ReadError> {
        vec![
            ReadError::Storage(StorageError::SizeTooLarge(1_099_511_627_776)),
            ReadError::Geometry(GeometryError::UnsupportedBlockSize(1000)),
            ReadError::Parse(ParseError::InvalidSuperblockMagic(0)),
            ReadError::UnsupportedExtent {
                field: ExtentField::Entries,
                value: 6,
            },
            ReadError::UnsupportedDirectory(2),
            ReadError::BlockCountMismatch {
                superblock: 32768,
                storage: 32767,
            },
            ReadError::InvalidInodeNumber(99),
            ReadError::InvalidBlockNumber(99),
            ReadError::NotDirectory(2),
            ReadError::NotRegularFile(3),
            ReadError::NotSymbolicLink(4),
        ]
    }

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<ReadError>();
    }

    #[test]
    fn all_errors_covers_each_variant() {
        assert_eq!(all_errors().len(), 11);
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
                ReadError::Storage(StorageError::SizeTooLarge(1_099_511_627_776)),
                "the size `1099511627776` in bytes is larger than the 32-bit block limit",
            ),
            (
                ReadError::Geometry(GeometryError::UnsupportedBlockSize(1000)),
                "the block size `1000` in bytes is not supported",
            ),
            (
                ReadError::Parse(ParseError::InvalidSuperblockMagic(0)),
                "the superblock magic `0` is not the ext4 magic",
            ),
            (
                ReadError::UnsupportedExtent {
                    field: ExtentField::Entries,
                    value: 6,
                },
                "the extent field `extent_entries` with value `6` is not supported",
            ),
            (
                ReadError::UnsupportedDirectory(2),
                "directory inode `2` is not supported",
            ),
            (
                ReadError::BlockCountMismatch {
                    superblock: 32768,
                    storage: 32767,
                },
                "the superblock block count `32768` does not match the storage block count `32767`",
            ),
            (
                ReadError::InvalidInodeNumber(99),
                "the inode number `99` is not valid",
            ),
            (
                ReadError::InvalidBlockNumber(99),
                "the block number `99` is not valid",
            ),
            (ReadError::NotDirectory(2), "inode `2` is not a directory"),
            (
                ReadError::NotRegularFile(3),
                "inode `3` is not a regular file",
            ),
            (
                ReadError::NotSymbolicLink(4),
                "inode `4` is not a symbolic link",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }
    }
}
