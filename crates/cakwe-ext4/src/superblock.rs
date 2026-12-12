//! The ext4 superblock.
//!
//! The superblock is 1024 bytes.
//! The superblock sits at byte offset 1024 of the image.
//! Each field uses little-endian encoding at the kernel offset.
//! Reserved bytes stay zero in images this crate creates.
//! The parse function validates the length and the magic.
//! The parse function does not validate the feature set.
//! The reader validates the feature set.
//! The superblock type is a deliberate byte-backed on-disk type.
//! The type crosses the on-disk protocol boundary.
//! Each field stays private.
//! Reserved bytes survive a parse and write round trip.
//! The public setters encode any raw on-disk value.
//! A setter can encode a value that validation would reject.

use crate::binary::{read_u16, read_u32, write_u16, write_u32};
use crate::parse::{ParseError, Result};
use crate::spec::SUPERBLOCK_MAGIC;

/// The size of the superblock in bytes.
pub const SIZE: usize = 1024;

const OFF_INODES_COUNT: usize = 0x00;
const OFF_BLOCKS_COUNT_LO: usize = 0x04;
const OFF_FREE_BLOCKS_COUNT_LO: usize = 0x0C;
const OFF_FREE_INODES_COUNT: usize = 0x10;
const OFF_FIRST_DATA_BLOCK: usize = 0x14;
const OFF_LOG_BLOCK_SIZE: usize = 0x18;
const OFF_LOG_CLUSTER_SIZE: usize = 0x1C;
const OFF_BLOCKS_PER_GROUP: usize = 0x20;
const OFF_CLUSTERS_PER_GROUP: usize = 0x24;
const OFF_INODES_PER_GROUP: usize = 0x28;
const OFF_WTIME: usize = 0x30;
const OFF_MOUNT_COUNT: usize = 0x34;
const OFF_MAX_MOUNT_COUNT: usize = 0x36;
const OFF_MAGIC: usize = 0x38;
const OFF_STATE: usize = 0x3A;
const OFF_ERRORS: usize = 0x3C;
const OFF_REV_LEVEL: usize = 0x4C;
const OFF_FIRST_INO: usize = 0x54;
const OFF_INODE_SIZE: usize = 0x58;
const OFF_BLOCK_GROUP_NR: usize = 0x5A;
const OFF_FEATURE_COMPAT: usize = 0x5C;
const OFF_FEATURE_INCOMPAT: usize = 0x60;
const OFF_FEATURE_RO_COMPAT: usize = 0x64;
const OFF_UUID: usize = 0x68;
const OFF_VOLUME_NAME: usize = 0x78;
const OFF_RESERVED_GDT_BLOCKS: usize = 0xCE;
const OFF_HASH_SEED: usize = 0xEC;
const OFF_DEF_HASH_VERSION: usize = 0xFC;
const OFF_DESC_SIZE: usize = 0xFE;
const OFF_MKFS_TIME: usize = 0x108;
const OFF_BLOCKS_COUNT_HI: usize = 0x150;
const OFF_FREE_BLOCKS_COUNT_HI: usize = 0x158;
const OFF_MIN_EXTRA_ISIZE: usize = 0x15C;
const OFF_WANT_EXTRA_ISIZE: usize = 0x15E;
const OFF_FLAGS: usize = 0x160;
const OFF_LOG_GROUPS_PER_FLEX: usize = 0x174;

/// One superblock field name.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum SuperblockField {
    /// The revision level field.
    RevLevel,
    /// The log block size field.
    LogBlockSize,
    /// The first data block field.
    FirstDataBlock,
    /// The blocks per group field.
    BlocksPerGroup,
    /// The clusters per group field.
    ClustersPerGroup,
    /// The descriptor size field.
    DescSize,
    /// The compatible features field.
    FeatureCompat,
    /// The incompatible features field.
    FeatureIncompat,
    /// The read-only compatible features field.
    FeatureRoCompat,
    /// The inodes per group field.
    InodesPerGroup,
    /// The inode count field.
    InodesCount,
    /// The block count field.
    BlocksCount,
    /// The log groups per flex field.
    LogGroupsPerFlex,
}

impl std::fmt::Display for SuperblockField {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::RevLevel => "rev_level",
            Self::LogBlockSize => "log_block_size",
            Self::FirstDataBlock => "first_data_block",
            Self::BlocksPerGroup => "blocks_per_group",
            Self::ClustersPerGroup => "clusters_per_group",
            Self::DescSize => "desc_size",
            Self::FeatureCompat => "feature_compat",
            Self::FeatureIncompat => "feature_incompat",
            Self::FeatureRoCompat => "feature_ro_compat",
            Self::InodesPerGroup => "inodes_per_group",
            Self::InodesCount => "inodes_count",
            Self::BlocksCount => "blocks_count",
            Self::LogGroupsPerFlex => "log_groups_per_flex",
        })
    }
}

/// One superblock as 1024 on-disk bytes.
///
/// The byte form preserves each reserved field on a round trip.
/// Getters decode the kernel offsets.
/// Setters encode the kernel offsets.
/// The setters are public.
/// The type is a byte-backed on-disk representation.
/// Image builders encode fields through the setters.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Superblock {
    bytes: [u8; SIZE],
}

impl Default for Superblock {
    fn default() -> Self {
        Self::new()
    }
}

impl Superblock {
    /// Create a zeroed superblock with the ext4 magic.
    #[must_use]
    pub fn new() -> Self {
        let mut superblock = Self { bytes: [0; SIZE] };
        superblock.set_magic(SUPERBLOCK_MAGIC);
        superblock
    }

    /// Parse one superblock from exactly [`crate::SUPERBLOCK_SIZE`] bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::InvalidLength`] when the buffer has another length.
    /// Returns [`ParseError::InvalidSuperblockMagic`] when the magic differs.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SIZE {
            return Err(ParseError::InvalidLength {
                expected: SIZE,
                actual: bytes.len(),
            });
        }
        let mut copy = [0_u8; SIZE];
        copy.copy_from_slice(bytes);
        let superblock = Self { bytes: copy };
        let magic = superblock.magic();
        if magic != SUPERBLOCK_MAGIC {
            return Err(ParseError::InvalidSuperblockMagic(magic));
        }
        Ok(superblock)
    }

    /// Return the superblock as 1024 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SIZE] {
        self.bytes
    }

    /// Return the inode count.
    #[must_use]
    pub fn inodes_count(&self) -> u32 {
        read_u32(&self.bytes, OFF_INODES_COUNT)
    }

    /// Set the inode count.
    pub fn set_inodes_count(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_INODES_COUNT, value);
    }

    /// Return the block count.
    #[must_use]
    pub fn blocks_count(&self) -> u64 {
        u64::from(read_u32(&self.bytes, OFF_BLOCKS_COUNT_LO))
            | (u64::from(read_u32(&self.bytes, OFF_BLOCKS_COUNT_HI)) << 32)
    }

    /// Set the block count.
    pub fn set_blocks_count(&mut self, value: u64) {
        write_u32(&mut self.bytes, OFF_BLOCKS_COUNT_LO, value as u32);
        write_u32(&mut self.bytes, OFF_BLOCKS_COUNT_HI, (value >> 32) as u32);
    }

    /// Return the free block count.
    #[must_use]
    pub fn free_blocks_count(&self) -> u64 {
        u64::from(read_u32(&self.bytes, OFF_FREE_BLOCKS_COUNT_LO))
            | (u64::from(read_u32(&self.bytes, OFF_FREE_BLOCKS_COUNT_HI)) << 32)
    }

    /// Set the free block count.
    pub fn set_free_blocks_count(&mut self, value: u64) {
        write_u32(&mut self.bytes, OFF_FREE_BLOCKS_COUNT_LO, value as u32);
        write_u32(
            &mut self.bytes,
            OFF_FREE_BLOCKS_COUNT_HI,
            (value >> 32) as u32,
        );
    }

    /// Return the free inode count.
    #[must_use]
    pub fn free_inodes_count(&self) -> u32 {
        read_u32(&self.bytes, OFF_FREE_INODES_COUNT)
    }

    /// Set the free inode count.
    pub fn set_free_inodes_count(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_FREE_INODES_COUNT, value);
    }

    /// Return the first data block number.
    #[must_use]
    pub fn first_data_block(&self) -> u32 {
        read_u32(&self.bytes, OFF_FIRST_DATA_BLOCK)
    }

    /// Set the first data block number.
    pub fn set_first_data_block(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_FIRST_DATA_BLOCK, value);
    }

    /// Return the log base two of the block size.
    #[must_use]
    pub fn log_block_size(&self) -> u32 {
        read_u32(&self.bytes, OFF_LOG_BLOCK_SIZE)
    }

    /// Set the log base two of the block size.
    pub fn set_log_block_size(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_LOG_BLOCK_SIZE, value);
    }

    /// Return the log base two of the cluster size.
    #[must_use]
    pub fn log_cluster_size(&self) -> u32 {
        read_u32(&self.bytes, OFF_LOG_CLUSTER_SIZE)
    }

    /// Set the log base two of the cluster size.
    pub fn set_log_cluster_size(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_LOG_CLUSTER_SIZE, value);
    }

    /// Return the block count of one group.
    #[must_use]
    pub fn blocks_per_group(&self) -> u32 {
        read_u32(&self.bytes, OFF_BLOCKS_PER_GROUP)
    }

    /// Set the block count of one group.
    pub fn set_blocks_per_group(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_BLOCKS_PER_GROUP, value);
    }

    /// Return the cluster count of one group.
    #[must_use]
    pub fn clusters_per_group(&self) -> u32 {
        read_u32(&self.bytes, OFF_CLUSTERS_PER_GROUP)
    }

    /// Set the cluster count of one group.
    pub fn set_clusters_per_group(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_CLUSTERS_PER_GROUP, value);
    }

    /// Return the inode count of one group.
    #[must_use]
    pub fn inodes_per_group(&self) -> u32 {
        read_u32(&self.bytes, OFF_INODES_PER_GROUP)
    }

    /// Set the inode count of one group.
    pub fn set_inodes_per_group(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_INODES_PER_GROUP, value);
    }

    /// Return the mount count.
    #[must_use]
    pub fn mount_count(&self) -> u16 {
        read_u16(&self.bytes, OFF_MOUNT_COUNT)
    }

    /// Set the mount count.
    pub fn set_mount_count(&mut self, value: u16) {
        write_u16(&mut self.bytes, OFF_MOUNT_COUNT, value);
    }

    /// Return the maximum mount count.
    #[must_use]
    pub fn max_mount_count(&self) -> u16 {
        read_u16(&self.bytes, OFF_MAX_MOUNT_COUNT)
    }

    /// Set the maximum mount count.
    pub fn set_max_mount_count(&mut self, value: u16) {
        write_u16(&mut self.bytes, OFF_MAX_MOUNT_COUNT, value);
    }

    /// Return the superblock magic.
    #[must_use]
    pub fn magic(&self) -> u16 {
        read_u16(&self.bytes, OFF_MAGIC)
    }

    /// Set the superblock magic.
    pub fn set_magic(&mut self, value: u16) {
        write_u16(&mut self.bytes, OFF_MAGIC, value);
    }

    /// Return the filesystem state.
    #[must_use]
    pub fn state(&self) -> u16 {
        read_u16(&self.bytes, OFF_STATE)
    }

    /// Set the filesystem state.
    pub fn set_state(&mut self, value: u16) {
        write_u16(&mut self.bytes, OFF_STATE, value);
    }

    /// Return the error behavior.
    #[must_use]
    pub fn errors(&self) -> u16 {
        read_u16(&self.bytes, OFF_ERRORS)
    }

    /// Set the error behavior.
    pub fn set_errors(&mut self, value: u16) {
        write_u16(&mut self.bytes, OFF_ERRORS, value);
    }

    /// Return the revision level.
    #[must_use]
    pub fn rev_level(&self) -> u32 {
        read_u32(&self.bytes, OFF_REV_LEVEL)
    }

    /// Set the revision level.
    pub fn set_rev_level(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_REV_LEVEL, value);
    }

    /// Return the first regular inode number.
    #[must_use]
    pub fn first_ino(&self) -> u32 {
        read_u32(&self.bytes, OFF_FIRST_INO)
    }

    /// Set the first regular inode number.
    pub fn set_first_ino(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_FIRST_INO, value);
    }

    /// Return the inode size in bytes.
    #[must_use]
    pub fn inode_size(&self) -> u16 {
        read_u16(&self.bytes, OFF_INODE_SIZE)
    }

    /// Set the inode size in bytes.
    pub fn set_inode_size(&mut self, value: u16) {
        write_u16(&mut self.bytes, OFF_INODE_SIZE, value);
    }

    /// Return the block group number for a backup superblock.
    ///
    /// The primary superblock returns zero.
    #[must_use]
    pub fn block_group_nr(&self) -> u16 {
        read_u16(&self.bytes, OFF_BLOCK_GROUP_NR)
    }

    /// Set the block group number for a backup superblock.
    pub fn set_block_group_nr(&mut self, value: u16) {
        write_u16(&mut self.bytes, OFF_BLOCK_GROUP_NR, value);
    }

    /// Return the compatible feature flags.
    #[must_use]
    pub fn feature_compat(&self) -> u32 {
        read_u32(&self.bytes, OFF_FEATURE_COMPAT)
    }

    /// Set the compatible feature flags.
    pub fn set_feature_compat(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_FEATURE_COMPAT, value);
    }

    /// Return the incompatible feature flags.
    #[must_use]
    pub fn feature_incompat(&self) -> u32 {
        read_u32(&self.bytes, OFF_FEATURE_INCOMPAT)
    }

    /// Set the incompatible feature flags.
    pub fn set_feature_incompat(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_FEATURE_INCOMPAT, value);
    }

    /// Return the read-only compatible feature flags.
    #[must_use]
    pub fn feature_ro_compat(&self) -> u32 {
        read_u32(&self.bytes, OFF_FEATURE_RO_COMPAT)
    }

    /// Set the read-only compatible feature flags.
    pub fn set_feature_ro_compat(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_FEATURE_RO_COMPAT, value);
    }

    /// Return the filesystem UUID.
    #[must_use]
    pub fn uuid(&self) -> [u8; 16] {
        let mut uuid = [0_u8; 16];
        uuid.copy_from_slice(&self.bytes[OFF_UUID..OFF_UUID + 16]);
        uuid
    }

    /// Set the filesystem UUID.
    pub fn set_uuid(&mut self, value: [u8; 16]) {
        self.bytes[OFF_UUID..OFF_UUID + 16].copy_from_slice(&value);
    }

    /// Return the volume name bytes.
    #[must_use]
    pub fn volume_name(&self) -> [u8; 16] {
        let mut name = [0_u8; 16];
        name.copy_from_slice(&self.bytes[OFF_VOLUME_NAME..OFF_VOLUME_NAME + 16]);
        name
    }

    /// Set the volume name bytes.
    pub fn set_volume_name(&mut self, value: [u8; 16]) {
        self.bytes[OFF_VOLUME_NAME..OFF_VOLUME_NAME + 16].copy_from_slice(&value);
    }

    /// Return the reserved descriptor-table block count.
    #[must_use]
    pub fn reserved_gdt_blocks(&self) -> u16 {
        read_u16(&self.bytes, OFF_RESERVED_GDT_BLOCKS)
    }

    /// Set the reserved descriptor-table block count.
    pub fn set_reserved_gdt_blocks(&mut self, value: u16) {
        write_u16(&mut self.bytes, OFF_RESERVED_GDT_BLOCKS, value);
    }

    /// Return the group descriptor size in bytes.
    ///
    /// A zero value means 32 bytes in a 32-bit descriptor image.
    #[must_use]
    pub fn desc_size(&self) -> u16 {
        read_u16(&self.bytes, OFF_DESC_SIZE)
    }

    /// Set the group descriptor size in bytes.
    pub fn set_desc_size(&mut self, value: u16) {
        write_u16(&mut self.bytes, OFF_DESC_SIZE, value);
    }

    /// Return the directory hash seed bytes.
    #[must_use]
    pub fn hash_seed(&self) -> [u8; 16] {
        let mut seed = [0_u8; 16];
        seed.copy_from_slice(&self.bytes[OFF_HASH_SEED..OFF_HASH_SEED + 16]);
        seed
    }

    /// Set the directory hash seed bytes.
    pub fn set_hash_seed(&mut self, value: [u8; 16]) {
        self.bytes[OFF_HASH_SEED..OFF_HASH_SEED + 16].copy_from_slice(&value);
    }

    /// Return the default directory hash version.
    #[must_use]
    pub fn def_hash_version(&self) -> u8 {
        self.bytes[OFF_DEF_HASH_VERSION]
    }

    /// Set the default directory hash version.
    pub fn set_def_hash_version(&mut self, value: u8) {
        self.bytes[OFF_DEF_HASH_VERSION] = value;
    }

    /// Return the write time as stored seconds.
    #[must_use]
    pub fn wtime(&self) -> u32 {
        read_u32(&self.bytes, OFF_WTIME)
    }

    /// Set the write time as stored seconds.
    pub fn set_wtime(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_WTIME, value);
    }

    /// Return the format time as stored seconds.
    #[must_use]
    pub fn mkfs_time(&self) -> u32 {
        read_u32(&self.bytes, OFF_MKFS_TIME)
    }

    /// Set the format time as stored seconds.
    pub fn set_mkfs_time(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_MKFS_TIME, value);
    }

    /// Return the minimum extra inode field size.
    #[must_use]
    pub fn min_extra_isize(&self) -> u16 {
        read_u16(&self.bytes, OFF_MIN_EXTRA_ISIZE)
    }

    /// Set the minimum extra inode field size.
    pub fn set_min_extra_isize(&mut self, value: u16) {
        write_u16(&mut self.bytes, OFF_MIN_EXTRA_ISIZE, value);
    }

    /// Return the wanted extra inode field size.
    #[must_use]
    pub fn want_extra_isize(&self) -> u16 {
        read_u16(&self.bytes, OFF_WANT_EXTRA_ISIZE)
    }

    /// Set the wanted extra inode field size.
    pub fn set_want_extra_isize(&mut self, value: u16) {
        write_u16(&mut self.bytes, OFF_WANT_EXTRA_ISIZE, value);
    }

    /// Return the superblock flags.
    #[must_use]
    pub fn flags(&self) -> u32 {
        read_u32(&self.bytes, OFF_FLAGS)
    }

    /// Set the superblock flags.
    pub fn set_flags(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_FLAGS, value);
    }

    /// Return the log base two of the groups per flex.
    #[must_use]
    pub fn log_groups_per_flex(&self) -> u8 {
        self.bytes[OFF_LOG_GROUPS_PER_FLEX]
    }

    /// Set the log base two of the groups per flex.
    pub fn set_log_groups_per_flex(&mut self, value: u8) {
        self.bytes[OFF_LOG_GROUPS_PER_FLEX] = value;
    }
}

impl TryFrom<&[u8]> for Superblock {
    type Error = ParseError;

    fn try_from(bytes: &[u8]) -> std::result::Result<Self, Self::Error> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<[u8; SIZE]> for Superblock {
    type Error = ParseError;

    fn try_from(bytes: [u8; SIZE]) -> std::result::Result<Self, Self::Error> {
        Self::from_bytes(&bytes)
    }
}
