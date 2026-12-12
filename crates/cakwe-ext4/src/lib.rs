//! Create and read a basic ext4 filesystem subset.
//!
//! The crate works on one image file.
//! The crate needs no root permission.
//! The crate needs no kernel mount.
//! The crate needs no external tool.
//!
//! # Subset
//!
//! Block sizes of 1024, 2048, and 4096 bytes are supported.
//! Inode sizes from 128 to 4096 bytes are supported.
//! The inode size must not be larger than the block size.
//! The image has no journal.
//! The image has no 64-bit block addresses.
//! The image has no metadata checksums.
//! The writer indexes large directories.
//! The writer writes extent trees at any depth.
//! The writer stores regular files larger than 60 bytes inline.
//! The remaining bytes must fit in the inode extended attribute area.
//!
//! A reader rejects an image with an unsupported feature.
//! The reader does not parse the unsupported image.
//!
//! # Example
//!
//! ```rust
//! use cakwe_ext4::{BlockSize, GeometryBuilder, InodeSize};
//!
//! # fn example() -> Result<(), cakwe_ext4::GeometryError> {
//! let geometry = GeometryBuilder::new(128 * 1024 * 1024)
//!     .block_size(BlockSize::Size4096)
//!     .inode_size(InodeSize::Size256)
//!     .build()?;
//! assert_eq!(geometry.groups(), 1);
//! assert_eq!(geometry.data_start_block(0)?, 516);
//! Ok(())
//! # }
//! ```

pub(crate) mod binary;
pub(crate) mod directory;
pub(crate) mod extent;
pub(crate) mod format;
pub(crate) mod geometry;
pub(crate) mod group;
pub(crate) mod inode;
pub(crate) mod parse;
pub(crate) mod reader;
pub(crate) mod spec;
pub(crate) mod storage;
pub(crate) mod superblock;
pub(crate) mod writer;

pub use directory::{
    DirEntry, DirFileType, build_block, build_dx_node, build_dx_root, build_entries_block,
    parse_block,
};
pub use extent::{
    ExtentField, ExtentHeader, ExtentIndex, ExtentLeaf, HEADER_SIZE as EXTENT_HEADER_SIZE,
    INDEX_SIZE as EXTENT_INDEX_SIZE, LEAF_SIZE as EXTENT_LEAF_SIZE, MAX_DEPTH as EXTENT_MAX_DEPTH,
};
pub use format::{FormatError, format_image};
pub use geometry::{Geometry, GeometryBuilder, GeometryError};
pub use group::{GroupDescriptor, SIZE as GROUP_DESCRIPTOR_BYTES};
pub use inode::{
    BLOCK_FIELD_SIZE as INODE_BLOCK_FIELD_SIZE, EncodedExtraTime, ExtraTime, Inode,
    decode_extra_time, encode_extra_time,
};
pub use parse::ParseError;
pub use reader::{OpenError, ReadError, Reader};
pub use spec::{
    BLOCK_SIZE, BLOCKS_PER_GROUP, BYTES_PER_INODE, BlockSize, EXTENT_HEADER_MAGIC, FEATURE_COMPAT,
    FEATURE_COMPAT_DIR_INDEX, FEATURE_COMPAT_EXT_ATTR, FEATURE_INCOMPAT, FEATURE_INCOMPAT_EXTENTS,
    FEATURE_INCOMPAT_FILETYPE, FEATURE_INCOMPAT_FLEX_BG, FEATURE_INCOMPAT_INLINE_DATA,
    FEATURE_RO_COMPAT, FEATURE_RO_COMPAT_EXTRA_ISIZE, FEATURE_RO_COMPAT_HUGE_FILE,
    FEATURE_RO_COMPAT_LARGE_FILE, FEATURE_RO_COMPAT_SPARSE_SUPER, FIRST_INODE,
    GROUP_DESCRIPTOR_SIZE, GROUP_SIZE, INODE_FLAG_EXTENTS, INODE_FLAG_INDEX,
    INODE_FLAG_INLINE_DATA, INODE_SIZE, INODES_PER_GROUP, InodeSize, InvalidBlockSize,
    InvalidInodeSize, LOST_AND_FOUND_INODE, MAX_LOG_GROUPS_PER_FLEX, MODE_BLOCK_DEVICE,
    MODE_CHAR_DEVICE, MODE_DIRECTORY, MODE_FIFO, MODE_PERMISSIONS_MASK, MODE_REGULAR_FILE,
    MODE_SOCKET, MODE_SYMBOLIC_LINK, MODE_TYPE_MASK, ModeKind, ROOT_INODE,
    SUPERBLOCK_FLAG_UNSIGNED_HASH, SUPERBLOCK_MAGIC, SUPERBLOCK_OFFSET,
};
pub use storage::{BlockStorage, FileStorage, MemoryStorage, StorageError};
pub use superblock::{SIZE as SUPERBLOCK_SIZE, Superblock, SuperblockField};
pub use writer::{FileWriter, Meta, SpecialKind, WriteError, Writer, Xattr};
