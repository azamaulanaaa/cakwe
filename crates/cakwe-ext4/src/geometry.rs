//! Image size and block group layout.
//!
//! One group holds eight times the block size in blocks.
//! The image size is a multiple of one group.
//!
//! A group with a superblock also holds one group descriptor table.
//! Sparse superblock backups live in group 0, group 1, and groups with
//! power-of-three, power-of-five, or power-of-seven group numbers.
//! The first group of a flex group holds the block bitmaps, inode
//! bitmaps, and inode tables of every group in the flex group.
//! A superblock group that is not a flex start holds only its backup
//! superblock and descriptor table. Data starts after them.
//! The remaining blocks hold file data.
//!
//! The superblock sits at byte offset 1024 of the image.
//! A 1024-byte block size puts the superblock in block 1.
//! A larger block size puts the superblock in block 0.

use crate::spec::{
    BYTES_PER_INODE, BlockSize, FEATURE_COMPAT_DIR_INDEX, FEATURE_COMPAT_EXT_ATTR,
    FEATURE_INCOMPAT_EXTENTS, FEATURE_INCOMPAT_FILETYPE, FEATURE_INCOMPAT_FLEX_BG,
    FEATURE_INCOMPAT_INLINE_DATA, FEATURE_RO_COMPAT_EXTRA_ISIZE, FEATURE_RO_COMPAT_HUGE_FILE,
    FEATURE_RO_COMPAT_LARGE_FILE, FEATURE_RO_COMPAT_SPARSE_SUPER, GROUP_DESCRIPTOR_SIZE, InodeSize,
    InvalidInodeSize, MAX_LOG_GROUPS_PER_FLEX,
};
use crate::superblock::{Superblock, SuperblockField};

/// An error from geometry construction and group layout.
///
/// This is the geometry situation only. Storage, parse, format, reader,
/// and writer failures use their own error types and wrap this type
/// where sound.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum GeometryError {
    /// The block size is outside this subset.
    #[error("the block size `{0}` in bytes is not supported")]
    UnsupportedBlockSize(u32),

    /// The inode size is larger than the block size.
    #[error(
        "the inode size `{inode_size}` in bytes is larger than the block size `{block_size}` in bytes"
    )]
    InodeSizeTooLarge {
        /// The inode size in bytes.
        inode_size: u16,
        /// The block size in bytes.
        block_size: u32,
    },

    /// The size is smaller than one block group.
    #[error("the size `{0}` in bytes is smaller than one block group")]
    SizeTooSmall(u64),

    /// The size is not a multiple of one block group.
    #[error("the size `{0}` in bytes is not a multiple of one block group")]
    InvalidSize(u64),

    /// The size needs more than 32-bit block numbers.
    #[error("the size `{0}` in bytes is larger than the 32-bit block limit")]
    SizeTooLarge(u64),

    /// The group metadata fills one whole group.
    #[error(
        "the metadata block count `{metadata_blocks}` is not less than the block count `{blocks_per_group}` of one group"
    )]
    MetadataTooLarge {
        /// The metadata block count of the first flex group.
        metadata_blocks: u32,
        /// The block count of one group.
        blocks_per_group: u32,
    },

    /// The superblock field is outside this subset.
    #[error("the superblock field `{field}` with value `{value}` is not supported")]
    UnsupportedSuperblock {
        /// The superblock field.
        field: SuperblockField,
        /// The field value from the image.
        value: u64,
    },

    /// The inode size is not a supported inode size.
    #[error(transparent)]
    InvalidInodeSize(#[from] InvalidInodeSize),

    /// The group count is outside this subset.
    #[error("the group count `{0}` is not supported")]
    UnsupportedGroupCount(u32),

    /// The log groups per flex value is outside this subset.
    #[error("the log groups per flex `{0}` is not supported")]
    UnsupportedLogGroupsPerFlex(u8),

    /// The block group number has no group.
    #[error("the block group `{group}` is not less than the group count `{groups}`")]
    InvalidGroup {
        /// The block group number from the caller.
        group: u32,
        /// The group count of the image.
        groups: u32,
    },
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static>() {}
    assert_send_sync::<GeometryError>();
};

/// The size and layout of one image.
///
/// The builder computes every count from the byte size and the spec values.
/// Each layout method takes one group number.
/// Each layout method returns an error for a group past the image end.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Geometry {
    blocks: u32,
    groups: u32,
    inodes: u32,
    inodes_per_group: u32,
    inode_table_blocks: u32,
    descriptor_table_blocks: u32,
    block_size: BlockSize,
    inode_size: InodeSize,
    log_groups_per_flex: u8,
}

impl Geometry {
    /// Return the block count of the image.
    #[must_use]
    pub fn blocks(&self) -> u32 {
        self.blocks
    }

    /// Return the group count of the image.
    #[must_use]
    pub fn groups(&self) -> u32 {
        self.groups
    }

    /// Return the inode count of the image.
    #[must_use]
    pub fn inodes(&self) -> u32 {
        self.inodes
    }

    /// Return the number of inodes in one group.
    #[must_use]
    pub fn inodes_per_group(&self) -> u32 {
        self.inodes_per_group
    }

    /// Return the group descriptor table size in blocks.
    #[must_use]
    pub fn descriptor_table_blocks(&self) -> u32 {
        self.descriptor_table_blocks
    }

    /// Return the block size of the image.
    #[must_use]
    pub fn block_size(&self) -> BlockSize {
        self.block_size
    }

    /// Return the inode size of the image.
    #[must_use]
    pub fn inode_size(&self) -> InodeSize {
        self.inode_size
    }

    /// Return the log base two of the groups per flex.
    #[must_use]
    pub fn log_groups_per_flex(&self) -> u8 {
        self.log_groups_per_flex
    }

    /// Return the groups per flex.
    fn flex_size(&self) -> u32 {
        1_u32 << self.log_groups_per_flex
    }

    /// Return the first group of the flex group that holds `group`.
    fn flex_start_group(&self, group: u32) -> u32 {
        group & !(self.flex_size() - 1)
    }

    /// Return the group count in the flex group that holds `group`.
    fn flex_group_count(&self, group: u32) -> u32 {
        self.flex_size()
            .min(self.groups - self.flex_start_group(group))
    }

    /// Return the inode table size of one group in blocks.
    #[must_use]
    pub fn inode_table_blocks(&self) -> u32 {
        self.inode_table_blocks
    }

    /// Return the supported inodes-per-group value for one block size.
    pub(crate) fn expected_inodes_per_group(block_size: BlockSize) -> u32 {
        let block_bytes = u64::from(block_size.bytes());
        let group_bytes = 8 * block_bytes * block_bytes;
        let ratio = group_bytes / BYTES_PER_INODE;
        u32::try_from(ratio.min(block_bytes * 8)).unwrap_or(u32::MAX)
    }

    /// Build a geometry from a validated superblock.
    ///
    /// This is the single superblock-to-geometry conversion path. It
    /// validates each superblock field this subset supports and derives
    /// the layout from the validated values. Block-size and inode-size
    /// values go through the `TryFrom` conversions in `spec`.
    ///
    /// # Errors
    ///
    /// Returns [`GeometryError::UnsupportedSuperblock`] when a field is
    /// outside this subset.
    /// Returns [`GeometryError::UnsupportedBlockSize`] when the block
    /// size is a supported spec value above the subset limit.
    /// Returns [`GeometryError::InvalidInodeSize`] when the inode size
    /// is not a supported inode size.
    /// Returns [`GeometryError::InodeSizeTooLarge`] when the inode size
    /// is larger than the block size.
    /// Returns [`GeometryError::MetadataTooLarge`] when the group
    /// metadata fills one whole group.
    /// Returns [`GeometryError::UnsupportedGroupCount`] when the group
    /// count is larger than 65536.
    pub(crate) fn from_superblock(
        superblock: &Superblock,
    ) -> std::result::Result<Self, GeometryError> {
        let unsupported = |field: SuperblockField, value: u64| {
            GeometryError::UnsupportedSuperblock { field, value }
        };
        if superblock.rev_level() != 1 {
            return Err(unsupported(
                SuperblockField::RevLevel,
                u64::from(superblock.rev_level()),
            ));
        }
        let log_block_size = superblock.log_block_size();
        if log_block_size > 21 {
            return Err(unsupported(
                SuperblockField::LogBlockSize,
                u64::from(log_block_size),
            ));
        }
        let block_bytes = 1024_u32 << log_block_size;
        if block_bytes > BlockSize::Size4096.bytes() {
            return Err(GeometryError::UnsupportedBlockSize(block_bytes));
        }
        let block_size = BlockSize::try_from(block_bytes)
            .map_err(|_| unsupported(SuperblockField::LogBlockSize, u64::from(log_block_size)))?;
        let inode_size = InodeSize::try_from(superblock.inode_size())?;
        if u32::from(inode_size.bytes()) > block_size.bytes() {
            return Err(GeometryError::InodeSizeTooLarge {
                inode_size: inode_size.bytes(),
                block_size: block_size.bytes(),
            });
        }
        if superblock.feature_compat() & !(FEATURE_COMPAT_EXT_ATTR | FEATURE_COMPAT_DIR_INDEX) != 0
        {
            return Err(unsupported(
                SuperblockField::FeatureCompat,
                u64::from(superblock.feature_compat()),
            ));
        }
        let allowed_incompat = FEATURE_INCOMPAT_FILETYPE
            | FEATURE_INCOMPAT_EXTENTS
            | FEATURE_INCOMPAT_FLEX_BG
            | FEATURE_INCOMPAT_INLINE_DATA;
        if superblock.feature_incompat() & !allowed_incompat != 0 {
            return Err(unsupported(
                SuperblockField::FeatureIncompat,
                u64::from(superblock.feature_incompat()),
            ));
        }
        let has_flex_bg = superblock.feature_incompat() & FEATURE_INCOMPAT_FLEX_BG != 0;
        let log_groups_per_flex = if has_flex_bg {
            superblock.log_groups_per_flex()
        } else {
            0
        };
        if (!has_flex_bg && superblock.log_groups_per_flex() != 0)
            || log_groups_per_flex > MAX_LOG_GROUPS_PER_FLEX
        {
            return Err(unsupported(
                SuperblockField::LogGroupsPerFlex,
                u64::from(superblock.log_groups_per_flex()),
            ));
        }
        let mut allowed_ro = FEATURE_RO_COMPAT_SPARSE_SUPER
            | FEATURE_RO_COMPAT_LARGE_FILE
            | FEATURE_RO_COMPAT_HUGE_FILE;
        if inode_size.bytes() > 128 {
            allowed_ro |= FEATURE_RO_COMPAT_EXTRA_ISIZE;
        }
        if superblock.feature_ro_compat() & !allowed_ro != 0 {
            return Err(unsupported(
                SuperblockField::FeatureRoCompat,
                u64::from(superblock.feature_ro_compat()),
            ));
        }
        let first_data_block: u32 = if block_size.bytes() == BlockSize::Size1024.bytes() {
            1
        } else {
            0
        };
        if superblock.first_data_block() != first_data_block {
            return Err(unsupported(
                SuperblockField::FirstDataBlock,
                u64::from(superblock.first_data_block()),
            ));
        }
        let blocks_per_group = 8 * block_size.bytes();
        if superblock.blocks_per_group() != blocks_per_group {
            return Err(unsupported(
                SuperblockField::BlocksPerGroup,
                u64::from(superblock.blocks_per_group()),
            ));
        }
        if superblock.clusters_per_group() != blocks_per_group {
            return Err(unsupported(
                SuperblockField::ClustersPerGroup,
                u64::from(superblock.clusters_per_group()),
            ));
        }
        if superblock.desc_size() != 0 && superblock.desc_size() != GROUP_DESCRIPTOR_SIZE {
            return Err(unsupported(
                SuperblockField::DescSize,
                u64::from(superblock.desc_size()),
            ));
        }
        let inodes_per_group = superblock.inodes_per_group();
        if inodes_per_group != Self::expected_inodes_per_group(block_size) {
            return Err(unsupported(
                SuperblockField::InodesPerGroup,
                u64::from(inodes_per_group),
            ));
        }
        let blocks = u32::try_from(superblock.blocks_count())
            .map_err(|_| unsupported(SuperblockField::BlocksCount, superblock.blocks_count()))?;
        let usable = u64::from(blocks)
            .checked_sub(u64::from(first_data_block))
            .ok_or_else(|| unsupported(SuperblockField::BlocksCount, superblock.blocks_count()))?;
        let groups = u32::try_from(usable.div_ceil(u64::from(blocks_per_group)))
            .map_err(|_| unsupported(SuperblockField::BlocksCount, superblock.blocks_count()))?;
        if groups > 65536 {
            return Err(GeometryError::UnsupportedGroupCount(groups));
        }
        let descriptor_bytes = u64::from(groups) * u64::from(GROUP_DESCRIPTOR_SIZE);
        let descriptor_table_blocks = u32::try_from(
            descriptor_bytes.div_ceil(u64::from(block_size.bytes())),
        )
        .map_err(|_| unsupported(SuperblockField::BlocksCount, superblock.blocks_count()))?;
        let inode_table_blocks = u32::try_from(
            u64::from(inodes_per_group) * u64::from(inode_size.bytes())
                / u64::from(block_size.bytes()),
        )
        .map_err(|_| unsupported(SuperblockField::InodesPerGroup, u64::from(inodes_per_group)))?;
        let flex_actual = (1_u64 << log_groups_per_flex).min(u64::from(groups));
        let metadata_blocks = 1
            + u64::from(descriptor_table_blocks)
            + 2 * flex_actual
            + flex_actual * u64::from(inode_table_blocks);
        if metadata_blocks >= u64::from(blocks_per_group) {
            return Err(GeometryError::MetadataTooLarge {
                metadata_blocks: u32::try_from(metadata_blocks).unwrap_or(u32::MAX),
                blocks_per_group,
            });
        }
        let flex_size = 1_u64 << log_groups_per_flex;
        let last_start = (u64::from(groups - 1) / flex_size) * flex_size;
        if last_start > 0 {
            let last_actual = flex_size.min(u64::from(groups) - last_start);
            let last_offset = if is_superblock_group(last_start as u32) {
                1_u64 + u64::from(descriptor_table_blocks)
            } else {
                0
            };
            let last_metadata =
                last_offset + 2 * last_actual + last_actual * u64::from(inode_table_blocks);
            let last_start_block =
                last_start * u64::from(blocks_per_group) + u64::from(first_data_block);
            let last_capacity =
                (u64::from(blocks) - last_start_block).min(u64::from(blocks_per_group));
            if last_metadata >= last_capacity {
                return Err(GeometryError::MetadataTooLarge {
                    metadata_blocks: u32::try_from(last_metadata).unwrap_or(u32::MAX),
                    blocks_per_group: u32::try_from(last_capacity).unwrap_or(u32::MAX),
                });
            }
        }
        let expected_inodes = u64::from(groups) * u64::from(inodes_per_group);
        if u64::from(superblock.inodes_count()) != expected_inodes {
            return Err(unsupported(
                SuperblockField::InodesCount,
                u64::from(superblock.inodes_count()),
            ));
        }
        Ok(Self {
            blocks,
            groups,
            inodes: superblock.inodes_count(),
            inodes_per_group,
            inode_table_blocks,
            descriptor_table_blocks,
            block_size,
            inode_size,
            log_groups_per_flex,
        })
    }

    /// Return the first data block number of the image.
    ///
    /// A 1024-byte block size reserves block 0 for boot sectors.
    /// A larger block size starts data at block 0.
    #[must_use]
    pub fn first_data_block(&self) -> u32 {
        if self.block_size.bytes() == BlockSize::Size1024.bytes() {
            1
        } else {
            0
        }
    }

    /// Return the number of blocks in one group.
    #[must_use]
    pub fn blocks_per_group(&self) -> u32 {
        8 * self.block_size.bytes()
    }

    /// Return the first block of group `group`.
    ///
    /// # Errors
    ///
    /// Returns [`GeometryError::InvalidGroup`] when the group has no block range.
    pub fn group_start_block(&self, group: u32) -> std::result::Result<u32, GeometryError> {
        self.validate_group(group)?;
        Ok(group * self.blocks_per_group() + self.first_data_block())
    }

    /// Return the valid block count of group `group`.
    ///
    /// The last group can hold fewer blocks than one full group.
    ///
    /// # Errors
    ///
    /// Returns [`GeometryError::InvalidGroup`] when the group has no block range.
    pub fn blocks_in_group(&self, group: u32) -> std::result::Result<u32, GeometryError> {
        let start = self.group_start_block(group)?;
        Ok(self.blocks_per_group().min(self.blocks - start))
    }

    /// Return true when group `group` holds a superblock.
    ///
    /// # Errors
    ///
    /// Returns [`GeometryError::InvalidGroup`] when the group has no block range.
    pub fn has_superblock(&self, group: u32) -> std::result::Result<bool, GeometryError> {
        self.validate_group(group)?;
        Ok(is_superblock_group(group))
    }

    /// Return the superblock block of group `group`.
    ///
    /// The result is `None` for a group without a superblock.
    ///
    /// # Errors
    ///
    /// Returns [`GeometryError::InvalidGroup`] when the group has no block range.
    pub fn superblock_block(&self, group: u32) -> std::result::Result<Option<u32>, GeometryError> {
        let start = self.group_start_block(group)?;
        Ok(is_superblock_group(group).then_some(start))
    }

    /// Return the first descriptor table block of group `group`.
    ///
    /// The result is `None` for a group without a superblock.
    /// The table follows the superblock block in the same group.
    ///
    /// # Errors
    ///
    /// Returns [`GeometryError::InvalidGroup`] when the group has no block range.
    pub fn descriptor_table_block(
        &self,
        group: u32,
    ) -> std::result::Result<Option<u32>, GeometryError> {
        let superblock = self.superblock_block(group)?;
        Ok(superblock.map(|block| block + 1))
    }

    /// Return the block bitmap block of group `group`.
    ///
    /// # Errors
    ///
    /// Returns [`GeometryError::InvalidGroup`] when the group has no block range.
    pub fn block_bitmap_block(&self, group: u32) -> std::result::Result<u32, GeometryError> {
        self.validate_group(group)?;
        let flex_start = self.flex_start_group(group);
        Ok(self.group_start_block(flex_start)?
            + self.flex_metadata_offset(flex_start)
            + (group - flex_start))
    }

    /// Return the inode bitmap block of group `group`.
    ///
    /// # Errors
    ///
    /// Returns [`GeometryError::InvalidGroup`] when the group has no block range.
    pub fn inode_bitmap_block(&self, group: u32) -> std::result::Result<u32, GeometryError> {
        Ok(self.block_bitmap_block(group)? + self.flex_group_count(group))
    }

    /// Return the first inode table block of group `group`.
    ///
    /// # Errors
    ///
    /// Returns [`GeometryError::InvalidGroup`] when the group has no block range.
    pub fn inode_table_block(&self, group: u32) -> std::result::Result<u32, GeometryError> {
        self.validate_group(group)?;
        let flex_start = self.flex_start_group(group);
        Ok(self.group_start_block(flex_start)?
            + self.flex_metadata_offset(flex_start)
            + 2 * self.flex_group_count(group)
            + (group - flex_start) * self.inode_table_blocks())
    }

    /// Return the first data block of group `group`.
    ///
    /// # Errors
    ///
    /// Returns [`GeometryError::InvalidGroup`] when the group has no block range.
    pub fn data_start_block(&self, group: u32) -> std::result::Result<u32, GeometryError> {
        self.validate_group(group)?;
        if group == self.flex_start_group(group) {
            Ok(self.inode_table_block(group)?
                + self.flex_group_count(group) * self.inode_table_blocks())
        } else if is_superblock_group(group) {
            Ok(self.group_start_block(group)? + 1 + self.descriptor_table_blocks)
        } else {
            self.group_start_block(group)
        }
    }

    /// Return the number of metadata blocks before the first block bitmap
    /// of one flex group.
    ///
    /// A superblock group holds the superblock block and one descriptor
    /// table. A group without a superblock holds no leading metadata.
    fn flex_metadata_offset(&self, flex_start: u32) -> u32 {
        if is_superblock_group(flex_start) {
            1 + self.descriptor_table_blocks
        } else {
            0
        }
    }

    /// Validate one group number.
    ///
    /// # Errors
    ///
    /// Returns [`GeometryError::InvalidGroup`] when the group has no block range.
    fn validate_group(&self, group: u32) -> std::result::Result<(), GeometryError> {
        if group >= self.groups {
            return Err(GeometryError::InvalidGroup {
                group,
                groups: self.groups,
            });
        }
        Ok(())
    }
}

/// A builder for one [`Geometry`].
///
/// The build method takes the image size in bytes.
/// Each setter consumes the builder and returns it.
/// The last call to one setter wins.
/// The [`GeometryBuilder::build`] method validates every value and
/// consumes the builder. A builder cannot build twice.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct GeometryBuilder {
    block_size: BlockSize,
    inode_size: InodeSize,
    log_groups_per_flex: u8,
}

impl GeometryBuilder {
    /// Create a builder with the default spec values.
    ///
    /// The default block size is 4096 bytes.
    /// The default inode size is 256 bytes.
    /// The default log groups per flex is 4.
    #[must_use]
    pub fn new() -> Self {
        Self {
            block_size: BlockSize::default(),
            inode_size: InodeSize::default(),
            log_groups_per_flex: MAX_LOG_GROUPS_PER_FLEX,
        }
    }

    /// Set the block size.
    ///
    /// The default is [`BlockSize::Size4096`].
    /// The last call wins.
    #[must_use]
    pub fn block_size(mut self, block_size: BlockSize) -> Self {
        self.block_size = block_size;
        self
    }

    /// Set the inode size.
    ///
    /// The default is [`InodeSize::Size256`].
    /// The last call wins.
    /// The [`GeometryBuilder::build`] method rejects an inode size
    /// larger than the block size.
    #[must_use]
    pub fn inode_size(mut self, inode_size: InodeSize) -> Self {
        self.inode_size = inode_size;
        self
    }

    /// Set the log base two of the groups per flex.
    ///
    /// The default is 4.
    /// The last call wins.
    /// The [`GeometryBuilder::build`] method rejects values above 4.
    #[must_use]
    pub fn log_groups_per_flex(mut self, log_groups_per_flex: u8) -> Self {
        self.log_groups_per_flex = log_groups_per_flex;
        self
    }

    /// Build the geometry for the image.
    ///
    /// The method takes the image size in bytes.
    ///
    /// # Errors
    ///
    /// Returns [`GeometryError::UnsupportedBlockSize`] when the block size is
    /// larger than 4096 bytes.
    /// Returns [`GeometryError::InodeSizeTooLarge`] when the inode size is larger
    /// than the block size.
    /// Returns [`GeometryError::SizeTooSmall`] when the size is below one block group.
    /// Returns [`GeometryError::InvalidSize`] when the size is not a multiple of
    /// one block group.
    /// Returns [`GeometryError::SizeTooLarge`] when the size needs more than 32-bit
    /// block numbers.
    /// Returns [`GeometryError::UnsupportedGroupCount`] when the group count
    /// is larger than 65536.
    /// Returns [`GeometryError::UnsupportedLogGroupsPerFlex`] when the log
    /// groups per flex is larger than 4.
    /// Returns [`GeometryError::MetadataTooLarge`] when the group metadata fills
    /// one whole group.
    pub fn build(self, total_bytes: u64) -> std::result::Result<Geometry, GeometryError> {
        if self.block_size.bytes() > BlockSize::Size4096.bytes() {
            return Err(GeometryError::UnsupportedBlockSize(self.block_size.bytes()));
        }
        if self.log_groups_per_flex > MAX_LOG_GROUPS_PER_FLEX {
            return Err(GeometryError::UnsupportedLogGroupsPerFlex(
                self.log_groups_per_flex,
            ));
        }
        if u32::from(self.inode_size.bytes()) > self.block_size.bytes() {
            return Err(GeometryError::InodeSizeTooLarge {
                inode_size: self.inode_size.bytes(),
                block_size: self.block_size.bytes(),
            });
        }
        let block_bytes = u64::from(self.block_size.bytes());
        let blocks_per_group = 8 * block_bytes;
        let group_bytes = blocks_per_group * block_bytes;
        if total_bytes < group_bytes {
            return Err(GeometryError::SizeTooSmall(total_bytes));
        }
        if !total_bytes.is_multiple_of(group_bytes) {
            return Err(GeometryError::InvalidSize(total_bytes));
        }
        let blocks = u32::try_from(total_bytes / block_bytes)
            .map_err(|_| GeometryError::SizeTooLarge(total_bytes))?;
        let groups = blocks
            / u32::try_from(blocks_per_group)
                .map_err(|_| GeometryError::SizeTooLarge(total_bytes))?;
        if groups > 65536 {
            return Err(GeometryError::UnsupportedGroupCount(groups));
        }
        let inodes_per_group = Geometry::expected_inodes_per_group(self.block_size);
        let inodes = groups
            .checked_mul(inodes_per_group)
            .ok_or(GeometryError::SizeTooLarge(total_bytes))?;
        let descriptor_bytes = u64::from(groups) * u64::from(GROUP_DESCRIPTOR_SIZE);
        let descriptor_table_blocks = u32::try_from(descriptor_bytes.div_ceil(block_bytes))
            .map_err(|_| GeometryError::SizeTooLarge(total_bytes))?;
        let inode_table_blocks =
            u64::from(inodes_per_group) * u64::from(self.inode_size.bytes()) / block_bytes;
        // Metadata within the first flex group excludes the boot block
        // counted by `group_start_block` through `first_data_block`.
        let flex_actual = (1_u64 << self.log_groups_per_flex).min(u64::from(groups));
        let metadata_blocks = 1
            + u64::from(descriptor_table_blocks)
            + 2 * flex_actual
            + flex_actual * inode_table_blocks;
        if metadata_blocks >= blocks_per_group {
            return Err(GeometryError::MetadataTooLarge {
                metadata_blocks: u32::try_from(metadata_blocks).unwrap_or(u32::MAX),
                blocks_per_group: u32::try_from(blocks_per_group).unwrap_or(u32::MAX),
            });
        }
        let stored_inode_table_blocks = u32::try_from(inode_table_blocks)
            .map_err(|_| GeometryError::SizeTooLarge(total_bytes))?;
        Ok(Geometry {
            blocks,
            groups,
            inodes,
            inodes_per_group,
            inode_table_blocks: stored_inode_table_blocks,
            descriptor_table_blocks,
            block_size: self.block_size,
            inode_size: self.inode_size,
            log_groups_per_flex: self.log_groups_per_flex,
        })
    }
}

impl Default for GeometryBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Return true when group `group` holds a superblock.
///
/// Group 0 holds the primary superblock. Group 1 holds a backup. A group
/// holds a backup when its number is a power of 3, 5, or 7. The public
/// entry point is [`Geometry::has_superblock`]; this helper is the one
/// implementation behind it.
fn is_superblock_group(group: u32) -> bool {
    group <= 1 || is_power(group, 3) || is_power(group, 5) || is_power(group, 7)
}

/// Return true when the group number is a positive power of `base`.
fn is_power(group: u32, base: u32) -> bool {
    if group == 0 {
        return false;
    }
    let mut rest = group;
    while rest.is_multiple_of(base) {
        rest /= base;
    }
    rest == 1
}

#[cfg(test)]
mod tests {
    use super::{Geometry, GeometryBuilder, GeometryError};
    use crate::spec::{BlockSize, GROUP_SIZE, INODES_PER_GROUP, InodeSize};

    fn geometry(total_bytes: u64) -> std::result::Result<Geometry, GeometryError> {
        GeometryBuilder::new().build(total_bytes)
    }

    fn group_bytes(block_size: BlockSize) -> u64 {
        let bytes = u64::from(block_size.bytes());
        8 * bytes * bytes
    }

    #[test]
    fn the_builder_defaults_to_the_supported_spec() -> std::result::Result<(), GeometryError> {
        let geometry = geometry(GROUP_SIZE)?;
        assert_eq!(geometry.block_size(), BlockSize::Size4096);
        assert_eq!(geometry.inode_size(), InodeSize::Size256);
        assert_eq!(geometry.log_groups_per_flex(), 4);
        Ok(())
    }

    #[test]
    fn every_supported_block_size_builds_a_geometry() -> std::result::Result<(), GeometryError> {
        for block_size in [
            BlockSize::Size1024,
            BlockSize::Size2048,
            BlockSize::Size4096,
        ] {
            let geometry = GeometryBuilder::new()
                .block_size(block_size)
                .build(group_bytes(block_size))?;
            assert_eq!(geometry.block_size(), block_size);
            assert_eq!(geometry.blocks(), 8 * block_size.bytes());
            assert_eq!(geometry.groups(), 1);
        }
        Ok(())
    }

    #[test]
    fn every_inode_size_builds_at_the_default_block_size() -> std::result::Result<(), GeometryError>
    {
        for inode_size in [
            InodeSize::Size128,
            InodeSize::Size256,
            InodeSize::Size512,
            InodeSize::Size1024,
            InodeSize::Size2048,
            InodeSize::Size4096,
        ] {
            let geometry = GeometryBuilder::new()
                .inode_size(inode_size)
                .build(GROUP_SIZE)?;
            assert_eq!(geometry.inode_size(), inode_size);
            assert_eq!(geometry.inodes_per_group(), INODES_PER_GROUP);
            assert_eq!(
                geometry.inode_table_blocks(),
                INODES_PER_GROUP * u32::from(inode_size.bytes()) / 4096
            );
        }
        Ok(())
    }

    #[test]
    fn the_builder_blocks_an_inode_larger_than_the_block() {
        let result = GeometryBuilder::new()
            .block_size(BlockSize::Size1024)
            .inode_size(InodeSize::Size2048)
            .build(group_bytes(BlockSize::Size1024));
        assert!(matches!(
            result,
            Err(GeometryError::InodeSizeTooLarge {
                inode_size: 2048,
                block_size: 1024
            })
        ));
    }

    #[test]
    fn the_builder_blocks_a_group_count_that_would_fill_metadata() {
        // The group-count limit fires before the metadata check.
        let result = GeometryBuilder::new()
            .block_size(BlockSize::Size1024)
            .build(262_145 * group_bytes(BlockSize::Size1024));
        assert!(matches!(
            result,
            Err(GeometryError::UnsupportedGroupCount(262_145))
        ));
    }

    #[test]
    fn the_builder_blocks_metadata_that_fills_the_group() {
        let result = GeometryBuilder::new()
            .block_size(BlockSize::Size1024)
            .inode_size(InodeSize::Size1024)
            .build(16 * group_bytes(BlockSize::Size1024));
        assert!(matches!(
            result,
            Err(GeometryError::MetadataTooLarge { .. })
        ));
    }

    #[test]
    fn the_largest_supported_sizes_do_not_overflow() -> std::result::Result<(), GeometryError> {
        let geometry = GeometryBuilder::new()
            .block_size(BlockSize::Size4096)
            .inode_size(InodeSize::Size4096)
            .build(GROUP_SIZE)?;
        assert_eq!(geometry.inode_table_blocks(), 8192);
        assert_eq!(geometry.data_start_block(0)?, 8196);
        Ok(())
    }

    #[test]
    fn the_last_inode_size_call_wins() -> std::result::Result<(), GeometryError> {
        let geometry = GeometryBuilder::new()
            .inode_size(InodeSize::Size128)
            .inode_size(InodeSize::Size256)
            .build(GROUP_SIZE)?;
        assert_eq!(geometry.inode_size(), InodeSize::Size256);
        Ok(())
    }

    #[test]
    fn the_last_block_size_call_wins() -> std::result::Result<(), GeometryError> {
        let geometry = GeometryBuilder::new()
            .block_size(BlockSize::Size1024)
            .block_size(BlockSize::Size4096)
            .build(GROUP_SIZE)?;
        assert_eq!(geometry.block_size(), BlockSize::Size4096);
        Ok(())
    }

    #[test]
    fn one_group_geometry_counts_blocks_groups_and_inodes() -> std::result::Result<(), GeometryError>
    {
        let geometry = geometry(GROUP_SIZE)?;
        assert_eq!(geometry.blocks(), 32768);
        assert_eq!(geometry.groups(), 1);
        assert_eq!(geometry.inodes(), INODES_PER_GROUP);
        assert_eq!(geometry.descriptor_table_blocks(), 1);
        Ok(())
    }

    #[test]
    fn group_zero_layout_places_metadata_before_data() -> std::result::Result<(), GeometryError> {
        let geometry = geometry(GROUP_SIZE)?;
        assert_eq!(geometry.superblock_block(0)?, Some(0));
        assert_eq!(geometry.descriptor_table_block(0)?, Some(1));
        assert_eq!(geometry.block_bitmap_block(0)?, 2);
        assert_eq!(geometry.inode_bitmap_block(0)?, 3);
        assert_eq!(geometry.inode_table_block(0)?, 4);
        assert_eq!(
            geometry.data_start_block(0)?,
            4 + geometry.inode_table_blocks()
        );
        Ok(())
    }

    #[test]
    fn a_1024_byte_block_layout_puts_the_superblock_in_block_one()
    -> std::result::Result<(), GeometryError> {
        let geometry = GeometryBuilder::new()
            .block_size(BlockSize::Size1024)
            .build(group_bytes(BlockSize::Size1024))?;
        assert_eq!(geometry.first_data_block(), 1);
        assert_eq!(geometry.superblock_block(0)?, Some(1));
        assert_eq!(geometry.descriptor_table_block(0)?, Some(2));
        assert_eq!(geometry.block_bitmap_block(0)?, 3);
        assert_eq!(geometry.inode_bitmap_block(0)?, 4);
        assert_eq!(geometry.inode_table_block(0)?, 5);
        assert_eq!(geometry.data_start_block(0)?, 133);
        Ok(())
    }

    #[test]
    fn group_one_holds_a_superblock_backup() -> std::result::Result<(), GeometryError> {
        let geometry = geometry(2 * GROUP_SIZE)?;
        assert_eq!(geometry.superblock_block(1)?, Some(32768));
        assert_eq!(geometry.descriptor_table_block(1)?, Some(32769));
        assert_eq!(geometry.block_bitmap_block(1)?, 3);
        assert_eq!(geometry.inode_bitmap_block(1)?, 5);
        assert_eq!(geometry.data_start_block(1)?, 32770);
        Ok(())
    }

    #[test]
    fn group_two_holds_no_superblock() -> std::result::Result<(), GeometryError> {
        let geometry = geometry(3 * GROUP_SIZE)?;
        assert_eq!(geometry.superblock_block(2)?, None);
        assert_eq!(geometry.descriptor_table_block(2)?, None);
        assert_eq!(geometry.block_bitmap_block(2)?, 4);
        assert_eq!(geometry.inode_bitmap_block(2)?, 7);
        Ok(())
    }

    #[test]
    fn flex_groups_place_metadata_in_the_first_group() -> std::result::Result<(), GeometryError> {
        let geometry = geometry(20 * GROUP_SIZE)?;
        assert_eq!(geometry.log_groups_per_flex(), 4);
        assert_eq!(geometry.block_bitmap_block(0)?, 2);
        assert_eq!(geometry.inode_bitmap_block(0)?, 18);
        assert_eq!(geometry.inode_table_block(0)?, 34);
        assert_eq!(
            geometry.data_start_block(0)?,
            34 + 16 * geometry.inode_table_blocks()
        );
        assert_eq!(geometry.block_bitmap_block(15)?, 17);
        assert_eq!(
            geometry.inode_table_block(15)?,
            34 + 15 * geometry.inode_table_blocks()
        );
        assert_eq!(
            geometry.data_start_block(15)?,
            geometry.group_start_block(15)?
        );
        assert_eq!(
            geometry.block_bitmap_block(16)?,
            geometry.group_start_block(16)?
        );
        assert_eq!(
            geometry.data_start_block(16)?,
            geometry.group_start_block(16)? + 8 + 4 * geometry.inode_table_blocks()
        );
        Ok(())
    }

    #[test]
    fn sparse_superblock_groups_follow_the_power_rule() -> std::result::Result<(), GeometryError> {
        let geometry = geometry(128 * GROUP_SIZE)?;
        for group in [0, 1, 3, 5, 7, 9, 25, 27, 49, 125] {
            assert!(
                geometry.has_superblock(group)?,
                "group {group} must hold a superblock"
            );
        }
        for group in [2, 4, 6, 8, 10, 12, 24, 26] {
            assert!(
                !geometry.has_superblock(group)?,
                "group {group} must hold no superblock"
            );
        }
        Ok(())
    }

    #[test]
    fn a_size_below_one_group_is_too_small() {
        let result = geometry(GROUP_SIZE - 1);
        assert!(matches!(result, Err(GeometryError::SizeTooSmall(_))));
    }

    #[test]
    fn a_size_off_the_group_boundary_is_invalid() {
        let result = geometry(GROUP_SIZE + 4096);
        assert!(matches!(result, Err(GeometryError::InvalidSize(_))));
    }

    #[test]
    fn a_size_past_the_block_limit_is_too_large() {
        let result = geometry((u64::from(u32::MAX) + 1) * GROUP_SIZE);
        assert!(matches!(result, Err(GeometryError::SizeTooLarge(_))));
    }

    #[test]
    fn a_group_past_the_image_end_is_invalid() -> std::result::Result<(), GeometryError> {
        let geometry = geometry(GROUP_SIZE)?;
        let result = geometry.block_bitmap_block(1);
        assert!(matches!(result, Err(GeometryError::InvalidGroup { .. })));
        Ok(())
    }
    #[test]
    fn the_builder_blocks_a_block_size_larger_than_4096() {
        let result = GeometryBuilder::new()
            .block_size(BlockSize::Size8192)
            .build(group_bytes(BlockSize::Size8192));
        assert!(matches!(
            result,
            Err(GeometryError::UnsupportedBlockSize(8192))
        ));
    }

    #[test]
    fn the_builder_blocks_a_log_groups_per_flex_larger_than_4() {
        let result = GeometryBuilder::new()
            .log_groups_per_flex(5)
            .build(GROUP_SIZE);
        assert!(matches!(
            result,
            Err(GeometryError::UnsupportedLogGroupsPerFlex(5))
        ));
    }

    #[test]
    fn the_last_log_groups_per_flex_call_wins() -> std::result::Result<(), GeometryError> {
        let geometry = GeometryBuilder::new()
            .log_groups_per_flex(0)
            .log_groups_per_flex(4)
            .build(GROUP_SIZE)?;
        assert_eq!(geometry.log_groups_per_flex(), 4);
        Ok(())
    }

    #[test]
    fn a_1024_byte_block_groups_start_after_the_boot_block()
    -> std::result::Result<(), GeometryError> {
        let geometry = GeometryBuilder::new()
            .block_size(BlockSize::Size1024)
            .build(2 * group_bytes(BlockSize::Size1024))?;
        assert_eq!(geometry.first_data_block(), 1);
        assert_eq!(geometry.group_start_block(0)?, 1);
        assert_eq!(geometry.group_start_block(1)?, 8193);
        assert_eq!(geometry.superblock_block(0)?, Some(1));
        assert_eq!(geometry.superblock_block(1)?, Some(8193));
        assert_eq!(geometry.blocks_in_group(0)?, 8192);
        assert_eq!(geometry.blocks_in_group(1)?, 8191);
        assert_eq!(geometry.data_start_block(0)?, 263);
        Ok(())
    }

    #[test]
    fn geometry_error_messages_match_the_exact_text() {
        assert_eq!(
            GeometryError::SizeTooLarge(1024).to_string(),
            "the size `1024` in bytes is larger than the 32-bit block limit"
        );
        assert_eq!(
            GeometryError::InodeSizeTooLarge {
                inode_size: 2048,
                block_size: 1024,
            }
            .to_string(),
            "the inode size `2048` in bytes is larger than the block size `1024` in bytes"
        );
        assert_eq!(
            GeometryError::InvalidGroup {
                group: 3,
                groups: 3,
            }
            .to_string(),
            "the block group `3` is not less than the group count `3`"
        );
        assert_eq!(
            GeometryError::UnsupportedBlockSize(8192).to_string(),
            "the block size `8192` in bytes is not supported"
        );
        assert_eq!(
            GeometryError::UnsupportedLogGroupsPerFlex(5).to_string(),
            "the log groups per flex `5` is not supported"
        );
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<GeometryError>();
    }

    #[test]
    fn consuming_setters_chain_and_the_last_call_wins() -> std::result::Result<(), GeometryError> {
        let first = GeometryBuilder::new()
            .block_size(BlockSize::Size1024)
            .build(GROUP_SIZE)?;
        assert_eq!(first.block_size(), BlockSize::Size1024);
        let second = GeometryBuilder::new()
            .block_size(BlockSize::Size1024)
            .block_size(BlockSize::Size4096)
            .build(GROUP_SIZE)?;
        assert_eq!(second.block_size(), BlockSize::Size4096);
        Ok(())
    }
    #[test]
    fn the_builder_blocks_a_group_count_past_the_limit() {
        let result = GeometryBuilder::new()
            .block_size(BlockSize::Size1024)
            .build(65_537 * group_bytes(BlockSize::Size1024));
        assert!(matches!(
            result,
            Err(GeometryError::UnsupportedGroupCount(65_537))
        ));
    }
    #[test]
    fn from_superblock_rejects_an_unsupported_log_block_size() {
        use crate::superblock::{Superblock, SuperblockField};
        let mut superblock = Superblock::new();
        superblock.set_rev_level(1);
        superblock.set_log_block_size(22);
        let result = Geometry::from_superblock(&superblock);
        assert!(matches!(
            result,
            Err(GeometryError::UnsupportedSuperblock {
                field: SuperblockField::LogBlockSize,
                value: 22
            })
        ));
    }

    #[test]
    fn from_superblock_rejects_an_unsupported_inode_size() {
        use crate::superblock::Superblock;
        let mut superblock = Superblock::new();
        superblock.set_rev_level(1);
        superblock.set_inode_size(100);
        let result = Geometry::from_superblock(&superblock);
        assert!(matches!(result, Err(GeometryError::InvalidInodeSize(_))));
    }
}

#[cfg(test)]
mod error_tests {
    use super::GeometryError;
    use crate::spec::InodeSize;
    use crate::superblock::SuperblockField;

    fn all_errors() -> Result<Vec<GeometryError>, Box<dyn std::error::Error>> {
        let invalid_inode_size = InodeSize::try_from(100_u16)
            .err()
            .ok_or("the inode size 100 must fail")?;
        Ok(vec![
            GeometryError::UnsupportedBlockSize(1000),
            GeometryError::InodeSizeTooLarge {
                inode_size: 2048,
                block_size: 1024,
            },
            GeometryError::SizeTooSmall(1024),
            GeometryError::InvalidSize(1),
            GeometryError::SizeTooLarge(4_294_967_296),
            GeometryError::MetadataTooLarge {
                metadata_blocks: 32768,
                blocks_per_group: 32768,
            },
            GeometryError::UnsupportedSuperblock {
                field: SuperblockField::RevLevel,
                value: 2,
            },
            GeometryError::InvalidInodeSize(invalid_inode_size),
            GeometryError::UnsupportedGroupCount(262_145),
            GeometryError::UnsupportedLogGroupsPerFlex(9),
            GeometryError::InvalidGroup {
                group: 2,
                groups: 1,
            },
        ])
    }

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<GeometryError>();
    }

    #[test]
    fn all_errors_covers_each_variant() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(all_errors()?.len(), 11);
        Ok(())
    }

    #[test]
    fn messages_have_no_semicolon() -> Result<(), Box<dyn std::error::Error>> {
        for error in all_errors()? {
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
        Ok(())
    }

    #[test]
    fn messages_keep_the_exact_text() -> Result<(), Box<dyn std::error::Error>> {
        let invalid_inode_size = InodeSize::try_from(100_u16)
            .err()
            .ok_or("the inode size 100 must fail")?;
        let cases = [
            (
                GeometryError::UnsupportedBlockSize(1000),
                "the block size `1000` in bytes is not supported",
            ),
            (
                GeometryError::InodeSizeTooLarge {
                    inode_size: 2048,
                    block_size: 1024,
                },
                "the inode size `2048` in bytes is larger than the block size `1024` in bytes",
            ),
            (
                GeometryError::SizeTooSmall(1024),
                "the size `1024` in bytes is smaller than one block group",
            ),
            (
                GeometryError::InvalidSize(1),
                "the size `1` in bytes is not a multiple of one block group",
            ),
            (
                GeometryError::SizeTooLarge(4_294_967_296),
                "the size `4294967296` in bytes is larger than the 32-bit block limit",
            ),
            (
                GeometryError::MetadataTooLarge {
                    metadata_blocks: 32768,
                    blocks_per_group: 32768,
                },
                "the metadata block count `32768` is not less than the block count `32768` of one group",
            ),
            (
                GeometryError::UnsupportedSuperblock {
                    field: SuperblockField::RevLevel,
                    value: 2,
                },
                "the superblock field `rev_level` with value `2` is not supported",
            ),
            (
                GeometryError::InvalidInodeSize(invalid_inode_size),
                "the inode size `100` in bytes is not a supported inode size",
            ),
            (
                GeometryError::UnsupportedGroupCount(262_145),
                "the group count `262145` is not supported",
            ),
            (
                GeometryError::UnsupportedLogGroupsPerFlex(9),
                "the log groups per flex `9` is not supported",
            ),
            (
                GeometryError::InvalidGroup {
                    group: 2,
                    groups: 1,
                },
                "the block group `2` is not less than the group count `1`",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }
        Ok(())
    }
}
