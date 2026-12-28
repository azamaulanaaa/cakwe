//! Format an empty basic ext4 image.
//!
//! The image has a root directory.
//! The image has a lost-and-found directory.
//! The image has no files.
//! The format_image function writes each metadata area.
//! The format_image function does not write file data areas.

use crate::directory::{DirEntry, DirFileType, build_block};
use crate::geometry::{Geometry, GeometryError};
use crate::group::GroupDescriptor;
use crate::inode::Inode;
use crate::parse::ParseError;
use crate::spec::{
    FEATURE_COMPAT, FEATURE_INCOMPAT, FEATURE_RO_COMPAT, FEATURE_RO_COMPAT_EXTRA_ISIZE,
    FIRST_INODE, INODE_FLAG_EXTENTS, LOST_AND_FOUND_INODE, MODE_DIRECTORY, ROOT_INODE,
    SUPERBLOCK_FLAG_UNSIGNED_HASH, SUPERBLOCK_OFFSET,
};
use crate::storage::{BlockStorage, StorageError};
use crate::superblock::Superblock;

/// An error from formatting an empty image.
///
/// This is the format situation only. Storage, geometry, and parse
/// failures keep their own types and are wrapped transparently where
/// the formatter can return them.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FormatError {
    /// The block storage returned an error.
    #[error(transparent)]
    Storage(#[from] StorageError),

    /// The geometry is outside this subset.
    #[error(transparent)]
    Geometry(#[from] GeometryError),

    /// An on-disk structure could not be encoded.
    #[error(transparent)]
    Parse(#[from] ParseError),

    /// The storage length is not the geometry length.
    #[error(
        "the buffer length `{actual}` in bytes is not the expected length `{expected}` in bytes"
    )]
    InvalidLength {
        /// The expected length in bytes.
        expected: u64,
        /// The actual length in bytes.
        actual: u64,
    },
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static>() {}
    assert_send_sync::<FormatError>();
};

/// The access time of a newly formatted inode in stored seconds.
const TIME_NEW_INODE: u32 = 0;

/// Format one empty image in `storage` with [`format_image`].
///
/// The storage length must equal the geometry size.
/// The `uuid` value becomes the filesystem UUID.
///
/// # Errors
///
/// Returns [`FormatError::InvalidLength`] when the storage has another
/// length.
/// Returns [`GeometryError::MetadataTooLarge`] when group 0 has no room
/// for the root and lost-and-found blocks.
/// Returns [`GeometryError::UnsupportedGroupCount`] when a backup group
/// number does not fit in 16 bits.
/// Returns a [`StorageError`] variant when a storage operation or
/// length read fails.
/// Returns a [`ParseError`] variant when a directory or extent encoding
/// fails.
pub fn format_image<S: BlockStorage>(
    storage: &mut S,
    geometry: &Geometry,
    uuid: [u8; 16],
) -> std::result::Result<(), FormatError> {
    let block_bytes = u64::from(geometry.block_size().bytes());
    let expected = u64::from(geometry.blocks()) * block_bytes;
    let actual = storage.try_len()?;
    if actual != expected {
        return Err(FormatError::InvalidLength { expected, actual });
    }

    let used_zero = used_blocks(geometry, 0)?;
    let valid_zero = geometry.blocks_in_group(0)?;
    if used_zero > valid_zero {
        return Err(GeometryError::MetadataTooLarge {
            metadata_blocks: used_zero,
            blocks_per_group: valid_zero,
        }
        .into());
    }

    let root_block = geometry.data_start_block(0)?;
    let lost_found_block = root_block + 1;

    let mut free_blocks_total = 0_u64;
    let mut free_inodes_total = 0_u64;
    let mut descriptors = Vec::with_capacity(geometry.groups() as usize);
    for group in 0..geometry.groups() {
        let free_blocks = free_block_count(geometry, group)?;
        let free_inodes = geometry.inodes_per_group() - used_inodes(group);
        free_blocks_total += u64::from(free_blocks);
        free_inodes_total += u64::from(free_inodes);
        descriptors.push(build_descriptor(
            geometry,
            group,
            free_blocks,
            free_inodes,
            if group == 0 { 2 } else { 0 },
        )?);
    }
    let primary = primary_superblock(geometry, uuid, free_blocks_total, free_inodes_total)?;
    write_superblocks(storage, geometry, &primary)?;
    write_descriptors(storage, geometry, &descriptors)?;
    write_bitmaps(storage, geometry)?;
    write_inode_tables(storage, geometry, root_block, lost_found_block)?;

    let root_entries = [DirEntry::try_new(
        LOST_AND_FOUND_INODE,
        DirFileType::Directory,
        b"lost+found".to_vec(),
    )?];
    let root_dir = build_block(
        ROOT_INODE,
        ROOT_INODE,
        &root_entries,
        geometry.block_size().bytes() as usize,
    )?;
    write_block(storage, geometry, root_block, &root_dir)?;

    let lost_found_dir = build_block(
        LOST_AND_FOUND_INODE,
        ROOT_INODE,
        &[],
        geometry.block_size().bytes() as usize,
    )?;
    write_block(storage, geometry, lost_found_block, &lost_found_dir)?;
    Ok(())
}

/// Return the used block count of one group in a formatted empty image.
///
/// # Errors
///
/// Returns [`GeometryError::InvalidGroup`] when the group has no block range.
fn used_blocks(geometry: &Geometry, group: u32) -> std::result::Result<u32, FormatError> {
    let start = geometry.group_start_block(group)?;
    let mut used = geometry.data_start_block(group)? - start;
    if group == 0 {
        used += 2;
    }
    Ok(used)
}

/// Return the free block count of one group.
///
/// # Errors
///
/// Returns [`GeometryError::InvalidGroup`] when the group has no block range.
fn free_block_count(geometry: &Geometry, group: u32) -> std::result::Result<u32, FormatError> {
    Ok(geometry.blocks_in_group(group)? - used_blocks(geometry, group)?)
}

/// Return the used inode count of one group.
///
/// Group 0 reserves inodes 1 to 10.
/// Group 0 uses inode 11 for lost-and-found.
fn used_inodes(group: u32) -> u32 {
    if group == 0 { 11 } else { 0 }
}

/// Build the primary superblock for the image.
///
/// # Errors
///
/// Returns [`GeometryError::SizeTooLarge`] when the free inode count
/// does not fit in 32 bits.
pub(crate) fn primary_superblock(
    geometry: &Geometry,
    uuid: [u8; 16],
    free_block_count_total: u64,
    free_inodes_total: u64,
) -> std::result::Result<Superblock, FormatError> {
    let mut feature_ro_compat = FEATURE_RO_COMPAT & !FEATURE_RO_COMPAT_EXTRA_ISIZE;
    let mut min_extra = 0_u16;
    let mut want_extra = 0_u16;
    if geometry.inode_size().bytes() > 128 {
        feature_ro_compat |= FEATURE_RO_COMPAT_EXTRA_ISIZE;
        min_extra = 32;
        want_extra = 32;
    }

    let mut superblock = Superblock::new();
    superblock.set_inodes_count(geometry.inodes());
    superblock.set_blocks_count(u64::from(geometry.blocks()));
    superblock.set_free_blocks_count(free_block_count_total);
    superblock.set_free_inodes_count(u32::try_from(free_inodes_total).map_err(|_| {
        GeometryError::SizeTooLarge(
            u64::from(geometry.blocks()) * u64::from(geometry.block_size().bytes()),
        )
    })?);
    superblock.set_first_data_block(geometry.first_data_block());
    superblock.set_log_block_size(log2_block_size(geometry));
    superblock.set_log_cluster_size(log2_block_size(geometry));
    superblock.set_blocks_per_group(geometry.blocks_per_group());
    superblock.set_clusters_per_group(geometry.blocks_per_group());
    superblock.set_inodes_per_group(geometry.inodes_per_group());
    superblock.set_max_mount_count(20);
    superblock.set_state(1);
    superblock.set_errors(1);
    superblock.set_rev_level(1);
    superblock.set_first_ino(FIRST_INODE);
    superblock.set_inode_size(geometry.inode_size().bytes());
    superblock.set_block_group_nr(0);
    superblock.set_feature_compat(FEATURE_COMPAT);
    superblock.set_feature_incompat(FEATURE_INCOMPAT);
    superblock.set_feature_ro_compat(feature_ro_compat);
    superblock.set_uuid(uuid);
    superblock.set_hash_seed(uuid);
    superblock.set_def_hash_version(1);
    superblock.set_flags(SUPERBLOCK_FLAG_UNSIGNED_HASH);
    superblock.set_desc_size(0);
    superblock.set_log_groups_per_flex(geometry.log_groups_per_flex());
    superblock.set_min_extra_isize(min_extra);
    superblock.set_want_extra_isize(want_extra);
    Ok(superblock)
}

/// Return the log base two of the block size above 1024 bytes.
fn log2_block_size(geometry: &Geometry) -> u32 {
    let mut value = geometry.block_size().bytes() / 1024;
    let mut log = 0_u32;
    while value > 1 {
        value /= 2;
        log += 1;
    }
    log
}

/// Write the primary superblock and each backup superblock.
///
/// # Errors
///
/// Returns [`GeometryError::InvalidGroup`] when a group has no block
/// range. Returns [`GeometryError::UnsupportedGroupCount`] when a
/// backup group number does not fit in 16 bits. Returns
/// [`StorageError::Io`] when a storage operation fails.
pub(crate) fn write_superblocks<S: BlockStorage>(
    storage: &mut S,
    geometry: &Geometry,
    primary: &Superblock,
) -> std::result::Result<(), FormatError> {
    for group in 0..geometry.groups() {
        if geometry.superblock_block(group)?.is_some() {
            let mut copy = primary.clone();
            copy.set_block_group_nr(
                u16::try_from(group).map_err(|_| GeometryError::UnsupportedGroupCount(group))?,
            );
            // The superblock sits 1024 bytes into each group byte range.
            let offset = u64::from(group)
                * u64::from(geometry.blocks_per_group())
                * u64::from(geometry.block_size().bytes())
                + SUPERBLOCK_OFFSET;
            storage.write_at(offset, &copy.to_bytes())?;
        }
    }
    Ok(())
}

/// Build one group descriptor from explicit group counts.
///
/// # Errors
///
/// Returns [`GeometryError::InvalidGroup`] when the group has no
/// block range.
pub(crate) fn build_descriptor(
    geometry: &Geometry,
    group: u32,
    free_blocks_count: u32,
    free_inodes_count: u32,
    used_dirs_count: u32,
) -> std::result::Result<GroupDescriptor, FormatError> {
    let mut descriptor = GroupDescriptor::new();
    descriptor.set_block_bitmap(geometry.block_bitmap_block(group)?);
    descriptor.set_inode_bitmap(geometry.inode_bitmap_block(group)?);
    descriptor.set_inode_table(geometry.inode_table_block(group)?);
    // The builder limits the block size to 4096 bytes and the group
    // count to 65536. Each count fits in u16 under those limits. The
    // saturation below is defensive only; the assertions pin the bound.
    debug_assert!(
        free_blocks_count <= u32::from(u16::MAX),
        "free block count {free_blocks_count} must fit in u16"
    );
    debug_assert!(
        free_inodes_count <= u32::from(u16::MAX),
        "free inode count {free_inodes_count} must fit in u16"
    );
    debug_assert!(
        used_dirs_count <= u32::from(u16::MAX),
        "used directory count {used_dirs_count} must fit in u16"
    );
    descriptor.set_free_blocks_count(u16::try_from(free_blocks_count).unwrap_or(u16::MAX));
    descriptor.set_free_inodes_count(u16::try_from(free_inodes_count).unwrap_or(u16::MAX));
    descriptor.set_used_dirs_count(u16::try_from(used_dirs_count).unwrap_or(u16::MAX));
    descriptor.set_flags(0);
    descriptor.set_itable_unused(0);
    descriptor.set_checksum(0);
    Ok(descriptor)
}

/// Write each descriptor table copy.
///
/// # Errors
///
/// Returns [`GeometryError::SizeTooLarge`] when the table size does
/// not fit. Returns [`GeometryError::InvalidGroup`] when a group has
/// no block range. Returns [`StorageError::Io`] when a storage
/// operation fails.
pub(crate) fn write_descriptors<S: BlockStorage>(
    storage: &mut S,
    geometry: &Geometry,
    descriptors: &[GroupDescriptor],
) -> std::result::Result<(), FormatError> {
    let block_bytes = u64::from(geometry.block_size().bytes());
    let table_bytes = u64::from(geometry.descriptor_table_blocks()) * block_bytes;
    let table_len =
        usize::try_from(table_bytes).map_err(|_| GeometryError::SizeTooLarge(table_bytes))?;
    let mut table = vec![0_u8; table_len];
    for (group, descriptor) in descriptors.iter().enumerate() {
        let entry = descriptor.to_bytes();
        let start = group * entry.len();
        table[start..start + entry.len()].copy_from_slice(&entry);
    }
    for group in 0..geometry.groups() {
        if let Some(block) = geometry.descriptor_table_block(group)? {
            let offset = u64::from(block) * u64::from(geometry.block_size().bytes());
            storage.write_at(offset, &table)?;
        }
    }
    Ok(())
}

/// Set one bit in a bitmap buffer.
fn set_bit(buffer: &mut [u8], bit: usize) {
    buffer[bit / 8] |= 1 << (bit % 8);
}

/// Write each block bitmap and inode bitmap.
///
/// Bitmaps are written inside the group loop. No per-group snapshot
/// is collected first.
fn write_bitmaps<S: BlockStorage>(
    storage: &mut S,
    geometry: &Geometry,
) -> std::result::Result<(), FormatError> {
    let block_bytes = geometry.block_size().bytes() as usize;
    let mut block_bitmap = vec![0_u8; block_bytes];
    let mut inode_bitmap = vec![0_u8; block_bytes];
    for group in 0..geometry.groups() {
        block_bitmap.fill(0);
        inode_bitmap.fill(0);
        let used = used_blocks(geometry, group)?;
        for block in 0..used {
            set_bit(&mut block_bitmap, block as usize);
        }
        if group == 0 {
            let base = (geometry.data_start_block(0)? - geometry.group_start_block(0)?) as usize;
            set_bit(&mut block_bitmap, base);
            set_bit(&mut block_bitmap, base + 1);
            for inode in 1..=LOST_AND_FOUND_INODE {
                set_bit(&mut inode_bitmap, (inode - 1) as usize);
            }
        }
        for bit in geometry.blocks_in_group(group)? as usize..geometry.blocks_per_group() as usize {
            set_bit(&mut block_bitmap, bit);
        }
        for bit in geometry.inodes_per_group() as usize..block_bytes * 8 {
            set_bit(&mut inode_bitmap, bit);
        }
        let block_offset = u64::from(geometry.block_bitmap_block(group)?)
            * u64::from(geometry.block_size().bytes());
        storage.write_at(block_offset, &block_bitmap)?;
        let inode_offset = u64::from(geometry.inode_bitmap_block(group)?)
            * u64::from(geometry.block_size().bytes());
        storage.write_at(inode_offset, &inode_bitmap)?;
    }
    Ok(())
}

/// Build one directory inode for the empty image.
///
/// # Errors
///
/// Returns [`FormatError::InvalidLength`] when the extent area is too short.
fn directory_inode(
    geometry: &Geometry,
    mode: u16,
    links_count: u16,
    block: u32,
) -> std::result::Result<crate::Inode, FormatError> {
    let mut inode = Inode::new(geometry.inode_size());
    inode.set_mode(mode);
    inode.set_links_count(links_count);
    inode.set_size(u64::from(geometry.block_size().bytes()));
    inode.set_atime(TIME_NEW_INODE);
    inode.set_ctime(TIME_NEW_INODE);
    inode.set_mtime(TIME_NEW_INODE);
    // Directories use 512-byte block-count units.
    inode.try_set_blocks_count(u64::from(geometry.block_size().bytes() / 512))?;
    inode.set_flags(INODE_FLAG_EXTENTS);
    if geometry.inode_size().bytes() > 128 {
        inode.try_set_extra_isize(32)?;
    }
    let header = crate::ExtentHeader::try_new(1, 4, 0, 0)?;
    let area = inode.block_mut();
    header.write_to(area)?;
    let leaf = crate::ExtentLeaf::try_new(0, 1, u64::from(block))?;
    leaf.write_to(&mut area[crate::extent::HEADER_SIZE..])?;
    Ok(inode)
}

/// Write zeroed inode tables and the root and lost-and-found inodes.
fn write_inode_tables<S: BlockStorage>(
    storage: &mut S,
    geometry: &Geometry,
    root_block: u32,
    lost_found_block: u32,
) -> std::result::Result<(), FormatError> {
    let block_bytes = u64::from(geometry.block_size().bytes());
    let zero_block = vec![0_u8; geometry.block_size().bytes() as usize];
    for group in 0..geometry.groups() {
        let table_block = geometry.inode_table_block(group)?;
        for index in 0..geometry.inode_table_blocks() {
            let offset = u64::from(table_block + index) * block_bytes;
            storage.write_at(offset, &zero_block)?;
        }
    }

    let root_inode = directory_inode(geometry, MODE_DIRECTORY | 0o755, 3, root_block)?;
    write_inode(storage, geometry, ROOT_INODE, &root_inode)?;

    let lost_found_inode = directory_inode(geometry, MODE_DIRECTORY | 0o700, 2, lost_found_block)?;
    write_inode(storage, geometry, LOST_AND_FOUND_INODE, &lost_found_inode)?;
    Ok(())
}

/// Write one inode record at its table position.
fn write_inode<S: BlockStorage>(
    storage: &mut S,
    geometry: &Geometry,
    inode_number: u32,
    inode: &Inode,
) -> std::result::Result<(), FormatError> {
    let group = (inode_number - 1) / geometry.inodes_per_group();
    let index = (inode_number - 1) % geometry.inodes_per_group();
    let table_block = geometry.inode_table_block(group)?;
    let offset = u64::from(table_block) * u64::from(geometry.block_size().bytes())
        + u64::from(index) * u64::from(geometry.inode_size().bytes());
    storage.write_at(offset, inode.as_bytes())?;
    Ok(())
}

/// Write one full block.
fn write_block<S: BlockStorage>(
    storage: &mut S,
    geometry: &Geometry,
    block: u32,
    bytes: &[u8],
) -> std::result::Result<(), FormatError> {
    let offset = u64::from(block) * u64::from(geometry.block_size().bytes());
    storage.write_at(offset, bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{FormatError, format_image};
    use crate::geometry::GeometryBuilder;
    use crate::spec::BlockSize;
    use crate::storage::{BlockStorage, MemoryStorage};
    use crate::superblock::Superblock;

    #[test]
    fn each_sampled_parameter_combination_formats()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use crate::spec::{FEATURE_RO_COMPAT_EXTRA_ISIZE, InodeSize};
        for (block_size, inode_size, total, log_block_size) in [
            (BlockSize::Size1024, InodeSize::Size128, 8 * 1024 * 1024, 0),
            (BlockSize::Size2048, InodeSize::Size256, 32 * 1024 * 1024, 1),
            (
                BlockSize::Size4096,
                InodeSize::Size4096,
                128 * 1024 * 1024,
                2,
            ),
        ] {
            let geometry = GeometryBuilder::new()
                .block_size(block_size)
                .inode_size(inode_size)
                .build(total)?;
            let mut storage = MemoryStorage::try_new(total)?;
            format_image(&mut storage, &geometry, [3; 16])?;
            let mut bytes = [0_u8; 1024];
            storage.read_at(1024, &mut bytes)?;
            let superblock = Superblock::from_bytes(&bytes)?;
            assert_eq!(superblock.log_block_size(), log_block_size);
            assert_eq!(superblock.inode_size(), inode_size.bytes());
            assert_eq!(superblock.first_data_block(), geometry.first_data_block());
            let has_extra = superblock.feature_ro_compat() & FEATURE_RO_COMPAT_EXTRA_ISIZE != 0;
            assert_eq!(has_extra, inode_size.bytes() > 128);
        }
        Ok(())
    }

    #[test]
    fn the_root_directory_parses_after_format()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use crate::directory::parse_block;
        use crate::inode::Inode;
        let geometry = GeometryBuilder::new().build(128 * 1024 * 1024)?;
        let mut storage = MemoryStorage::try_new(128 * 1024 * 1024)?;
        format_image(&mut storage, &geometry, [5; 16])?;

        let inode_offset = u64::from(geometry.inode_table_block(0)?) * 4096 + 256;
        let mut inode_bytes = vec![0_u8; 256];
        storage.read_at(inode_offset, &mut inode_bytes)?;
        let root = Inode::from_bytes(&inode_bytes)?;
        assert!(root.is_directory());
        assert_eq!(root.links_count(), 3);
        assert_eq!(root.size(), 4096);

        let root_offset = u64::from(geometry.data_start_block(0)?) * 4096;
        let mut block = vec![0_u8; 4096];
        storage.read_at(root_offset, &mut block)?;
        let entries = parse_block(&block)?;
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[2].name(), b"lost+found");
        assert_eq!(entries[2].inode(), 11);
        Ok(())
    }

    #[test]
    fn a_wrong_storage_length_is_rejected() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let geometry = GeometryBuilder::new().build(128 * 1024 * 1024)?;
        let mut storage = MemoryStorage::try_new(4096)?;
        let result = format_image(&mut storage, &geometry, [1; 16]);
        assert!(matches!(
            result,
            Err(FormatError::InvalidLength {
                expected: 134_217_728,
                actual: 4096
            })
        ));
        Ok(())
    }

    #[test]
    fn a_formatted_image_round_trips_through_the_reader_types()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let geometry = GeometryBuilder::new().build(128 * 1024 * 1024)?;
        let mut storage = MemoryStorage::try_new(128 * 1024 * 1024)?;
        format_image(&mut storage, &geometry, [9; 16])?;

        let mut superblock_bytes = [0_u8; 1024];
        storage.read_at(1024, &mut superblock_bytes)?;
        let superblock = Superblock::from_bytes(&superblock_bytes)?;
        assert_eq!(superblock.blocks_count(), 32768);
        assert_eq!(superblock.inodes_count(), 8192);
        assert_eq!(superblock.uuid(), [9; 16]);
        assert_eq!(superblock.log_block_size(), 2);
        assert_eq!(superblock.inode_size(), 256);

        let mut descriptor_bytes = [0_u8; 32];
        storage.read_at(4096, &mut descriptor_bytes)?;
        let descriptor = crate::GroupDescriptor::from_bytes(&descriptor_bytes)?;
        assert_eq!(descriptor.block_bitmap(), 2);
        assert_eq!(descriptor.inode_table(), 4);
        assert_eq!(descriptor.free_blocks_count(), 32250);
        assert_eq!(descriptor.used_dirs_count(), 2);
        Ok(())
    }
}

#[cfg(test)]
mod error_tests {
    use super::FormatError;
    use crate::geometry::GeometryError;
    use crate::parse::ParseError;
    use crate::storage::StorageError;

    fn all_errors() -> Vec<FormatError> {
        vec![
            FormatError::Storage(StorageError::SizeTooLarge(1_099_511_627_776)),
            FormatError::Geometry(GeometryError::UnsupportedBlockSize(1000)),
            FormatError::Parse(ParseError::InvalidSuperblockMagic(0)),
            FormatError::InvalidLength {
                expected: 134_217_728,
                actual: 4096,
            },
        ]
    }

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<FormatError>();
    }

    #[test]
    fn all_errors_covers_each_variant() {
        assert_eq!(all_errors().len(), 4);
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
                FormatError::Storage(StorageError::SizeTooLarge(1_099_511_627_776)),
                "the size `1099511627776` in bytes is larger than the 32-bit block limit",
            ),
            (
                FormatError::Geometry(GeometryError::UnsupportedBlockSize(1000)),
                "the block size `1000` in bytes is not supported",
            ),
            (
                FormatError::Parse(ParseError::InvalidSuperblockMagic(0)),
                "the superblock magic `0` is not the ext4 magic",
            ),
            (
                FormatError::InvalidLength {
                    expected: 134_217_728,
                    actual: 4096,
                },
                "the buffer length `4096` in bytes is not the expected length `134217728` in bytes",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }
    }
}
