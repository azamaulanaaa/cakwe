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

use crate::directory::{DirEntry, parse_block};
use crate::extent::{
    ExtentField, ExtentHeader, ExtentIndex, ExtentLeaf, HEADER_SIZE, INDEX_SIZE, LEAF_SIZE,
};
use crate::geometry::{Geometry, GeometryError};
use crate::inode::Inode;
use crate::parse::ParseError;
use crate::spec::{INODE_FLAG_EXTENTS, INODE_FLAG_INDEX, SUPERBLOCK_OFFSET};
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

impl ReadError {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Storage(error) => error.code(),
            Self::Geometry(error) => error.code(),
            Self::Parse(error) => error.code(),
            Self::UnsupportedExtent { .. } => "ext4.reader.unsupported_extent",
            Self::UnsupportedDirectory(_) => "ext4.reader.unsupported_directory",
            Self::BlockCountMismatch { .. } => "ext4.reader.block_count_mismatch",
            Self::InvalidInodeNumber(_) => "ext4.reader.invalid_inode_number",
            Self::InvalidBlockNumber(_) => "ext4.reader.invalid_block_number",
            Self::NotDirectory(_) => "ext4.reader.not_directory",
            Self::NotRegularFile(_) => "ext4.reader.not_regular_file",
            Self::NotSymbolicLink(_) => "ext4.reader.not_symbolic_link",
        }
    }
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

/// Read one basic ext4 image.
pub struct Reader<S: BlockStorage> {
    storage: S,
    geometry: Geometry,
    superblock: Superblock,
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
    /// or [`StorageError::Io`] when a storage operation fails.
    pub fn open(mut storage: S) -> Result<Self, OpenError<S>> {
        match Self::validate(&mut storage) {
            Ok((geometry, superblock)) => Ok(Self {
                storage,
                geometry,
                superblock,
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
        let storage_blocks = storage.len() / block_bytes;
        if !storage.len().is_multiple_of(block_bytes)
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
    /// when the directory uses an index or has an invalid size,
    /// [`ReadError::InvalidInodeNumber`] when the number has no
    /// inode, a [`ParseError`] variant when a directory entry or
    /// extent header is not valid, [`ReadError::InvalidBlockNumber`]
    /// when an extent block is outside the image,
    /// [`ReadError::UnsupportedExtent`] when an extent field is
    /// outside this subset, a [`GeometryError`] variant when a group
    /// is outside the image, or [`StorageError::Io`] when a storage
    /// operation fails.
    pub fn read_dir(&mut self, number: u32) -> std::result::Result<Vec<DirEntry>, ReadError> {
        let inode = self.read_inode(number)?;
        self.validate_directory(&inode, number)?;
        let block_bytes = u64::from(self.geometry.block_size().bytes());
        let size = inode.size();
        let mut entries = Vec::new();
        let mut block = vec![0_u8; self.geometry.block_size().bytes() as usize];
        for logical in 0..size / block_bytes {
            let read = self.read_inode_at(&inode, logical * block_bytes, &mut block)?;
            if read != block.len() {
                return Err(ReadError::UnsupportedDirectory(number));
            }
            entries.extend(parse_block(&block)?);
        }
        Ok(entries)
    }

    /// Validate one directory inode for reading.
    fn validate_directory(&self, inode: &Inode, number: u32) -> std::result::Result<(), ReadError> {
        if !inode.is_directory() {
            return Err(ReadError::NotDirectory(number));
        }
        if inode.flags() & INODE_FLAG_INDEX != 0 {
            return Err(ReadError::UnsupportedDirectory(number));
        }
        let block_bytes = u64::from(self.geometry.block_size().bytes());
        if !inode.size().is_multiple_of(block_bytes) {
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
    /// first matching entry and does not collect every entry.
    pub fn lookup(
        &mut self,
        directory: u32,
        name: &[u8],
    ) -> std::result::Result<Option<u32>, ReadError> {
        let inode = self.read_inode(directory)?;
        self.validate_directory(&inode, directory)?;
        let block_bytes = u64::from(self.geometry.block_size().bytes());
        let mut block = vec![0_u8; self.geometry.block_size().bytes() as usize];
        for logical in 0..inode.size() / block_bytes {
            let read = self.read_inode_at(&inode, logical * block_bytes, &mut block)?;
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
        self.read_inode_at(&inode, offset, buffer)
    }

    /// Read the target bytes of one symbolic link.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError::NotSymbolicLink`] when the inode is not a link.
    /// Returns [`ReadError::InvalidInodeNumber`] when the number has no inode.
    /// Returns [`ParseError::InvalidLength`] when the target is longer than
    /// one block.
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
        self.read_inode_at(&inode, 0, &mut target)?;
        Ok(target)
    }

    /// Read bytes from one inode at one absolute file offset.
    fn read_inode_at(
        &mut self,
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
        let runs = self.extent_runs(inode)?;
        let block_bytes = u64::from(self.geometry.block_size().bytes());
        let mut done = 0_usize;
        while done < wanted {
            let position = offset + done as u64;
            let logical = position / block_bytes;
            let within = usize::try_from(position % block_bytes).unwrap_or(0);
            let chunk = (block_bytes as usize - within).min(wanted - done);
            let run = runs.iter().find(|leaf| {
                let start = u64::from(leaf.logical_block());
                start <= logical && logical < start + u64::from(leaf.blocks())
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
    use super::{ReadError, Reader};
    use crate::extent::{ExtentHeader, ExtentIndex, ExtentLeaf};
    use crate::format_image;
    use crate::geometry::{Geometry, GeometryBuilder, GeometryError};
    use crate::inode::Inode;
    use crate::parse::ParseError;
    use crate::spec::{BlockSize, INODE_FLAG_EXTENTS};
    use crate::storage::{BlockStorage, MemoryStorage};
    use crate::superblock::{Superblock, SuperblockField};

    type TestResult<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    fn formatted_storage(total_bytes: u64) -> TestResult<(MemoryStorage, Geometry)> {
        let geometry = GeometryBuilder::new(total_bytes).build()?;
        let mut storage = MemoryStorage::try_new(total_bytes)?;
        format_image(&mut storage, &geometry, [6; 16])?;
        Ok((storage, geometry))
    }

    fn formatted_reader(total_bytes: u64) -> TestResult<Reader<MemoryStorage>> {
        let (storage, _geometry) = formatted_storage(total_bytes)?;
        Ok(Reader::open(storage)?)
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
        let geometry = GeometryBuilder::new(8 * 1024 * 1024)
            .block_size(BlockSize::Size1024)
            .build()?;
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
                value: 194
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
        ];
        for (field, value, mutate) in cases {
            let geometry = GeometryBuilder::new(8 * 1024 * 1024)
                .block_size(BlockSize::Size1024)
                .build()?;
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
        let geometry = GeometryBuilder::new(128 * 1024 * 1024).build()?;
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
}
