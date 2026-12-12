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
//! The writer writes linear directories only.
//! The writer writes extent trees at any depth.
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

pub(crate) mod geometry;
pub(crate) mod spec;
pub(crate) mod storage;

pub use geometry::{Geometry, GeometryBuilder, GeometryError};
pub use spec::{
    BLOCK_SIZE, BLOCKS_PER_GROUP, BYTES_PER_INODE, BlockSize, EXTENT_HEADER_MAGIC, FEATURE_COMPAT,
    FEATURE_COMPAT_EXT_ATTR, FEATURE_INCOMPAT, FEATURE_INCOMPAT_EXTENTS, FEATURE_INCOMPAT_FILETYPE,
    FEATURE_RO_COMPAT, FEATURE_RO_COMPAT_EXTRA_ISIZE, FEATURE_RO_COMPAT_HUGE_FILE,
    FEATURE_RO_COMPAT_LARGE_FILE, FEATURE_RO_COMPAT_SPARSE_SUPER, FIRST_INODE,
    GROUP_DESCRIPTOR_SIZE, GROUP_SIZE, INODE_SIZE, INODES_PER_GROUP, InodeSize, InvalidBlockSize,
    InvalidInodeSize, ROOT_INODE, SUPERBLOCK_MAGIC, SUPERBLOCK_OFFSET,
};
pub use storage::{BlockStorage, FileStorage, MemoryStorage, StorageError};
