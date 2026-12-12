//! Public-API tests for the on-disk types.
//!
//! These suites use only items exported at the crate root.
//! They moved here from the in-module test suites so that
//! public behaviour is covered from outside the crate.

mod directory {
    use cakwe_ext4::ParseError;

    type Result<T> = std::result::Result<T, ParseError>;

    use cakwe_ext4::{
        DirEntry, DirFileType, build_block, build_dx_node, build_dx_root, parse_block,
    };

    #[test]
    fn a_built_block_parses_back_to_the_same_entries() -> Result<()> {
        let entries = vec![
            DirEntry::try_new(12, DirFileType::Regular, b"hostname".to_vec())?,
            DirEntry::try_new(13, DirFileType::Directory, b"etc".to_vec())?,
        ];
        let block = build_block(2, 2, &entries, 4096)?;
        let parsed = parse_block(&block)?;
        assert_eq!(parsed.len(), 4);
        assert_eq!(parsed[0].name(), b".");
        assert_eq!(parsed[0].inode(), 2);
        assert_eq!(parsed[1].name(), b"..");
        assert_eq!(parsed[2].name(), b"hostname");
        assert_eq!(parsed[2].file_type(), DirFileType::Regular);
        assert_eq!(parsed[3].name(), b"etc");
        Ok(())
    }

    #[test]
    fn an_empty_directory_has_only_dot_entries() -> Result<()> {
        let block = build_block(11, 2, &[], 4096)?;
        let parsed = parse_block(&block)?;
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[1].inode(), 2);
        Ok(())
    }

    #[test]
    fn a_deleted_entry_is_skipped() -> Result<()> {
        let mut block = build_block(2, 2, &[], 4096)?;
        block[12..16].copy_from_slice(&0_u32.to_le_bytes());
        let parsed = parse_block(&block)?;
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name(), b".");
        Ok(())
    }

    #[test]
    fn a_zero_record_length_is_rejected() {
        let mut block = [0_u8; 4096];
        block[0..4].copy_from_slice(&2_u32.to_le_bytes());
        let result = parse_block(&block);
        assert!(matches!(result, Err(ParseError::InvalidDirectoryEntry(0))));
    }

    #[test]
    fn a_record_past_the_block_end_is_rejected() -> Result<()> {
        let mut block = build_block(2, 2, &[], 4096)?;
        block[4..6].copy_from_slice(&8192_u16.to_le_bytes());
        let result = parse_block(&block);
        assert!(result.is_err());
        Ok(())
    }

    #[test]
    fn an_invalid_name_reports_its_entry_offset() -> Result<()> {
        let entries = vec![
            DirEntry::try_new(12, DirFileType::Regular, b"a".to_vec())?,
            DirEntry::new_unchecked(13, DirFileType::Regular, Vec::new()),
        ];
        let result = build_block(2, 2, &entries, 4096);
        assert!(matches!(result, Err(ParseError::InvalidDirectoryEntry(36))));
        Ok(())
    }

    #[test]
    fn a_block_size_that_is_not_a_multiple_of_four_is_rejected() {
        let result = build_block(2, 2, &[], 25);
        assert!(matches!(result, Err(ParseError::InvalidLength { .. })));
    }

    #[test]
    fn a_last_record_past_the_length_field_is_rejected() {
        let result = build_block(2, 2, &[], 70000);
        assert!(matches!(result, Err(ParseError::InvalidLength { .. })));
    }

    #[test]
    fn entries_that_overflow_one_block_are_rejected() {
        let entries = vec![DirEntry::new_unchecked(12, DirFileType::Regular, vec![b'x'; 255]); 20];
        let result = build_block(2, 2, &entries, 1024);
        assert!(matches!(result, Err(ParseError::InvalidLength { .. })));
    }

    #[test]
    fn a_dx_root_block_carries_info_and_countlimit() -> Result<()> {
        let block = build_dx_root(12, 2, 1, 0, &[(0, 1), (12345, 2)], 4096)?;
        assert_eq!(&block[0x10..0x12], &(4084_u16).to_le_bytes());
        assert_eq!(block[0x1C], 1);
        assert_eq!(block[0x1D], 8);
        assert_eq!(block[0x1E], 0);
        assert_eq!(&block[0x20..0x22], &508_u16.to_le_bytes());
        assert_eq!(&block[0x22..0x24], &2_u16.to_le_bytes());
        assert_eq!(&block[0x24..0x28], &1_u32.to_le_bytes());
        assert_eq!(&block[0x28..0x2C], &12345_u32.to_le_bytes());
        assert_eq!(&block[0x2C..0x30], &2_u32.to_le_bytes());
        let parsed = parse_block(&block)?;
        assert_eq!(parsed.len(), 2);
        Ok(())
    }

    #[test]
    fn a_dx_node_block_hides_entries_from_linear_parse() -> Result<()> {
        let block = build_dx_node(&[(0, 1), (99, 2)], 4096)?;
        assert_eq!(&block[0x04..0x06], &4096_u16.to_le_bytes());
        assert_eq!(&block[0x08..0x0A], &511_u16.to_le_bytes());
        assert_eq!(&block[0x0A..0x0C], &2_u16.to_le_bytes());
        assert_eq!(&block[0x0C..0x10], &1_u32.to_le_bytes());
        assert_eq!(&block[0x10..0x14], &99_u32.to_le_bytes());
        let parsed = parse_block(&block)?;
        assert!(parsed.is_empty());
        Ok(())
    }

    #[test]
    fn a_dx_root_block_size_outside_the_supported_range_is_rejected() {
        let result = build_dx_root(2, 2, 1, 0, &[(0, 1)], 24);
        assert!(matches!(
            result,
            Err(ParseError::InvalidLength {
                expected: 40,
                actual: 24
            })
        ));
        let result = build_dx_root(2, 2, 1, 0, &[(0, 1)], 70000);
        assert!(matches!(
            result,
            Err(ParseError::InvalidLength {
                expected: 65535,
                actual: 70000
            })
        ));
    }

    #[test]
    fn dx_entries_that_do_not_fit_report_byte_counts() {
        let entries = vec![(0_u32, 1_u32); 509];
        let result = build_dx_root(2, 2, 1, 0, &entries, 4096);
        assert!(matches!(
            result,
            Err(ParseError::InvalidLength {
                expected: 4096,
                actual: 4104
            })
        ));
        let result = build_dx_node(&[], 4096);
        assert!(matches!(
            result,
            Err(ParseError::InvalidLength {
                expected: 16,
                actual: 0
            })
        ));
    }

    #[test]
    fn try_new_rejects_an_empty_name() {
        assert_eq!(
            DirEntry::try_new(12, DirFileType::Regular, Vec::new()),
            Err(ParseError::InvalidNameLength(0))
        );
    }

    #[test]
    fn unknown_file_types_preserve_the_raw_byte() -> Result<()> {
        assert_eq!(DirFileType::from_byte(0), DirFileType::Unknown(0));
        assert_eq!(DirFileType::from_byte(200), DirFileType::Unknown(200));
        assert_eq!(DirFileType::Unknown(200).to_byte(), 200);
        assert_eq!(DirFileType::from(9), DirFileType::Unknown(9));
        Ok(())
    }
    #[test]
    fn build_dx_root_rejects_an_unsupported_hash_version() {
        let result = cakwe_ext4::build_dx_root(2, 2, 2, 0, &[(0, 1)], 4096);
        assert_eq!(
            result,
            Err(ParseError::UnsupportedHashVersion { version: 2 })
        );
    }

    #[test]
    fn build_dx_root_rejects_too_many_indirect_levels() {
        let result = cakwe_ext4::build_dx_root(2, 2, 1, 3, &[(0, 1)], 4096);
        assert_eq!(
            result,
            Err(ParseError::UnsupportedIndirectLevels { levels: 3 })
        );
    }
}

mod extent {
    use cakwe_ext4::ParseError;

    type Result<T> = std::result::Result<T, ParseError>;

    use cakwe_ext4::EXTENT_HEADER_MAGIC;
    use cakwe_ext4::{ExtentField, ExtentHeader, ExtentIndex, ExtentLeaf};

    #[test]
    fn a_header_round_trips_through_bytes() -> Result<()> {
        let header = ExtentHeader::try_new(1, 4, 0, 0)?;
        let mut bytes = [0_u8; 12];
        header.write_to(&mut bytes)?;
        assert_eq!(&bytes[0..2], &EXTENT_HEADER_MAGIC.to_le_bytes());
        let parsed = ExtentHeader::from_bytes(&bytes)?;
        assert_eq!(parsed, header);
        Ok(())
    }

    #[test]
    fn a_wrong_magic_is_rejected() {
        let result = ExtentHeader::from_bytes(&[0_u8; 12]);
        assert!(matches!(result, Err(ParseError::InvalidExtentMagic(0))));
    }

    #[test]
    fn a_leaf_round_trips_and_reports_unwritten_holes() -> Result<()> {
        let leaf = ExtentLeaf::try_new(4096, 0x800A, 32768)?;
        let mut bytes = [0_u8; 12];
        leaf.write_to(&mut bytes)?;
        let parsed = ExtentLeaf::from_bytes(&bytes)?;
        assert_eq!(parsed.logical_block(), 4096);
        assert_eq!(parsed.blocks(), 10);
        assert!(parsed.is_unwritten());
        assert_eq!(parsed.start(), 32768);
        Ok(())
    }

    #[test]
    fn an_index_round_trips_through_bytes() -> Result<()> {
        let index = ExtentIndex::try_new(8192, 40000)?;
        let mut bytes = [0_u8; 12];
        index.write_to(&mut bytes)?;
        let parsed = ExtentIndex::from_bytes(&bytes)?;
        assert_eq!(parsed.logical_block(), 8192);
        assert_eq!(parsed.leaf(), 40000);
        Ok(())
    }

    #[test]
    fn length_0x8000_is_initialized_with_32768_blocks() -> Result<()> {
        let leaf = ExtentLeaf::try_new(0, 0x8000, 0)?;
        assert!(!leaf.is_unwritten());
        assert_eq!(leaf.blocks(), 32768);
        Ok(())
    }

    #[test]
    fn length_0x8001_is_unwritten_with_one_block() -> Result<()> {
        let leaf = ExtentLeaf::try_new(0, 0x8001, 0)?;
        assert!(leaf.is_unwritten());
        assert_eq!(leaf.blocks(), 1);
        Ok(())
    }

    #[test]
    fn short_buffers_are_rejected() -> Result<()> {
        let header = ExtentHeader::try_new(0, 0, 0, 0)?;
        assert!(matches!(
            header.write_to(&mut []),
            Err(ParseError::InvalidLength { .. })
        ));
        assert!(matches!(
            ExtentHeader::from_bytes(&[0_u8; 4]),
            Err(ParseError::InvalidLength { .. })
        ));
        let leaf = ExtentLeaf::try_new(0, 1, 0)?;
        assert!(matches!(
            leaf.write_to(&mut [0_u8; 4]),
            Err(ParseError::InvalidLength { .. })
        ));
        assert!(matches!(
            ExtentLeaf::from_bytes(&[0_u8; 4]),
            Err(ParseError::InvalidLength { .. })
        ));
        let index = ExtentIndex::try_new(0, 0)?;
        assert!(matches!(
            index.write_to(&mut [0_u8; 4]),
            Err(ParseError::InvalidLength { .. })
        ));
        Ok(())
    }
    #[test]
    fn try_new_rejects_invalid_counts_and_starts() {
        assert!(matches!(
            ExtentHeader::try_new(5, 4, 0, 0),
            Err(ParseError::InvalidExtentField {
                field: ExtentField::Entries,
                value: 5
            })
        ));
        assert!(matches!(
            ExtentHeader::try_new(1, 4, 6, 0),
            Err(ParseError::InvalidExtentField {
                field: ExtentField::Depth,
                value: 6
            })
        ));
        assert!(ExtentLeaf::try_new(0, 0, 0).is_err());
        assert!(matches!(
            ExtentLeaf::try_new(0, 1, 1 << 48),
            Err(ParseError::BlockNumberTooLarge(_))
        ));
        assert!(matches!(
            ExtentIndex::try_new(0, 1 << 48),
            Err(ParseError::BlockNumberTooLarge(_))
        ));
    }

    #[test]
    fn unchecked_constructors_encode_raw_values() {
        let leaf = ExtentLeaf::new_unchecked(0, 1, (1 << 48) + 7);
        assert_eq!(leaf.start(), 7);
        let header = ExtentHeader::new_unchecked(9, 4, 9, 0);
        assert_eq!(header.entries(), 9);
    }
}

mod group {
    use cakwe_ext4::ParseError;

    type Result<T> = std::result::Result<T, ParseError>;

    use cakwe_ext4::GroupDescriptor;

    #[test]
    fn field_setters_write_the_kernel_offsets() {
        let mut descriptor = GroupDescriptor::new();
        descriptor.set_block_bitmap(2);
        descriptor.set_inode_table(4);
        descriptor.set_free_blocks_count(32000);
        descriptor.set_used_dirs_count(2);
        let bytes = descriptor.to_bytes();
        assert_eq!(&bytes[0x00..0x04], &2_u32.to_le_bytes());
        assert_eq!(&bytes[0x08..0x0C], &4_u32.to_le_bytes());
        assert_eq!(&bytes[0x0C..0x0E], &32000_u16.to_le_bytes());
        assert_eq!(&bytes[0x10..0x12], &2_u16.to_le_bytes());
    }

    #[test]
    fn a_descriptor_round_trips_through_bytes() -> Result<()> {
        let mut descriptor = GroupDescriptor::new();
        descriptor.set_inode_bitmap(3);
        descriptor.set_free_inodes_count(8190);
        descriptor.set_flags(1);
        descriptor.set_itable_unused(8190);
        descriptor.set_checksum(0);
        let parsed = GroupDescriptor::from_bytes(&descriptor.to_bytes())?;
        assert_eq!(parsed, descriptor);
        assert_eq!(parsed.inode_bitmap(), 3);
        assert_eq!(parsed.free_inodes_count(), 8190);
        assert_eq!(parsed.flags(), 1);
        assert_eq!(parsed.itable_unused(), 8190);
        Ok(())
    }

    #[test]
    fn a_short_buffer_is_an_invalid_length() {
        let result = GroupDescriptor::from_bytes(&[0_u8; 16]);
        assert!(matches!(result, Err(ParseError::InvalidLength { .. })));
    }
    #[test]
    fn try_from_matches_from_bytes() -> Result<()> {
        let descriptor = GroupDescriptor::new();
        let parsed = GroupDescriptor::try_from(descriptor.to_bytes().as_slice())?;
        assert_eq!(parsed, descriptor);
        let parsed_array = GroupDescriptor::try_from(descriptor.to_bytes())?;
        assert_eq!(parsed_array, descriptor);
        Ok(())
    }
}

mod inode {
    use cakwe_ext4::ParseError;

    type Result<T> = std::result::Result<T, ParseError>;

    use cakwe_ext4::Inode;
    use cakwe_ext4::InodeSize;

    #[test]
    fn a_new_inode_has_the_requested_size() {
        let inode = Inode::new(InodeSize::Size256);
        assert_eq!(inode.len(), 256);
    }

    #[test]
    fn mode_setters_write_the_kernel_offset() {
        let mut inode = Inode::new(InodeSize::Size256);
        inode.set_mode(0x4000 | 0o755);
        inode.set_uid(70000);
        inode.set_links_count(2);
        let bytes = inode.as_bytes();
        assert_eq!(&bytes[0x00..0x02], &(0x4000_u16 | 0o755).to_le_bytes());
        assert_eq!(&bytes[0x02..0x04], &4464_u16.to_le_bytes());
        assert_eq!(&bytes[0x78..0x7A], &1_u16.to_le_bytes());
        assert_eq!(&bytes[0x1A..0x1C], &2_u16.to_le_bytes());
        assert!(inode.is_directory());
    }

    #[test]
    fn a_regular_file_size_combines_both_parts() {
        let mut inode = Inode::new(InodeSize::Size256);
        inode.set_mode(0x8000 | 0o644);
        inode.set_size(5_000_000_000);
        assert_eq!(inode.size(), 5_000_000_000);
        assert!(inode.is_regular_file());
    }

    #[test]
    fn a_128_byte_inode_has_no_extra_isize() {
        let inode = Inode::new(InodeSize::Size128);
        assert_eq!(inode.extra_isize(), None);
        assert_eq!(inode.mtime_extra(), None);
    }

    #[test]
    fn extra_timestamps_need_covering_extra_isize() -> Result<()> {
        let mut inode = Inode::new(InodeSize::Size256);
        assert_eq!(
            inode.try_set_atime_extra(1),
            Err(ParseError::ExtraFieldNotPresent)
        );
        assert_eq!(inode.atime_extra(), None);
        inode.try_set_extra_isize(16)?;
        inode.try_set_atime_extra(1)?;
        assert_eq!(inode.atime_extra(), Some(1));
        Ok(())
    }

    #[test]
    fn a_128_byte_inode_rejects_extra_timestamp_setters() {
        let mut inode = Inode::new(InodeSize::Size128);
        assert_eq!(
            inode.try_set_mtime_extra(9),
            Err(ParseError::ExtraFieldNotPresent)
        );
        assert_eq!(inode.mtime_extra(), None);
    }

    #[test]
    fn each_field_setter_round_trips() -> Result<()> {
        let mut inode = Inode::new(InodeSize::Size256);
        inode.set_size_lo(12);
        inode.set_size_hi(0);
        inode.set_atime(1_600_000_000);
        inode.set_ctime(1_610_000_000);
        inode.set_dtime(0);
        inode.try_set_blocks_count(8)?;
        inode.set_flags(0x80000);
        inode.set_generation(3);
        inode.try_set_xattr_block(40000)?;
        inode.try_set_extra_isize(32)?;
        inode.try_set_atime_extra(1)?;
        inode.try_set_ctime_extra(2)?;
        inode.try_set_mtime_extra(3)?;
        inode.block_mut()[0] = 0xAA;
        assert_eq!(inode.size_lo(), 12);
        assert_eq!(inode.size_hi(), 0);
        assert_eq!(inode.atime(), 1_600_000_000);
        assert_eq!(inode.ctime(), 1_610_000_000);
        assert_eq!(inode.dtime(), 0);
        assert_eq!(inode.blocks_count(), 8);
        assert_eq!(inode.flags(), 0x80000);
        assert_eq!(inode.generation(), 3);
        assert_eq!(inode.xattr_block(), 40000);
        assert_eq!(inode.extra_isize(), Some(32));
        assert_eq!(inode.atime_extra(), Some(1));
        assert_eq!(inode.ctime_extra(), Some(2));
        assert_eq!(inode.mtime_extra(), Some(3));
        assert_eq!(inode.block()[0], 0xAA);
        Ok(())
    }

    #[test]
    fn an_inode_round_trips_through_bytes() -> Result<()> {
        let mut inode = Inode::new(InodeSize::Size512);
        inode.set_gid(65537);
        inode.set_mtime(1_700_000_000);
        let parsed = Inode::from_bytes(inode.as_bytes())?;
        assert_eq!(parsed, inode);
        assert_eq!(parsed.gid(), 65537);
        assert_eq!(parsed.mtime(), 1_700_000_000);
        Ok(())
    }

    #[test]
    fn an_unsupported_length_is_rejected() {
        let result = Inode::from_bytes(&[0_u8; 100]);
        assert!(matches!(result, Err(ParseError::InvalidInodeSize(100))));
    }
    #[test]
    fn extra_time_round_trips_typical_and_future_times() -> Result<()> {
        for (seconds, nanos) in [(0, 0), (1_700_000_000, 123), (4_102_444_800, 999)] {
            let encoded = cakwe_ext4::encode_extra_time(seconds, nanos)?;
            let decoded = cakwe_ext4::decode_extra_time(encoded.raw_seconds, encoded.extra);
            assert_eq!(
                decoded,
                cakwe_ext4::ExtraTime { seconds, nanos },
                "seconds {seconds} nanos {nanos}"
            );
        }
        Ok(())
    }

    #[test]
    fn extra_time_rejects_out_of_range_values() {
        assert_eq!(
            cakwe_ext4::encode_extra_time(15_032_385_536, 0),
            Err(ParseError::TimestampOutOfRange(15_032_385_536))
        );
        assert_eq!(
            cakwe_ext4::encode_extra_time(0, 1_000_000_000),
            Err(ParseError::InvalidNanos(1_000_000_000))
        );
        assert!(cakwe_ext4::encode_extra_time(-2_147_483_649, 0).is_err());
    }
}

mod parse {
    use cakwe_ext4::{ExtentField, ParseError};

    #[test]
    fn parse_error_messages_match_the_exact_text() {
        assert_eq!(
            ParseError::InvalidLength {
                expected: 1024,
                actual: 512,
            }
            .to_string(),
            "the buffer length `512` in bytes is not the expected length `1024` in bytes"
        );
        assert_eq!(
            ParseError::InvalidExtentField {
                field: ExtentField::Depth,
                value: 6,
            }
            .to_string(),
            "the extent field `extent_depth` with value `6` is not supported"
        );
        assert_eq!(
            ParseError::BlockNumberTooLarge(1 << 48).code(),
            "ext4.parse.block_number_too_large"
        );
        assert_eq!(
            ParseError::UnsupportedHashVersion { version: 2 }.to_string(),
            "the directory hash version `2` is not supported"
        );
        assert_eq!(
            ParseError::UnsupportedHashVersion { version: 2 }.code(),
            "ext4.parse.unsupported_hash_version"
        );
        assert_eq!(
            ParseError::UnsupportedIndirectLevels { levels: 3 }.to_string(),
            "the directory indirect levels `3` are not supported"
        );
        assert_eq!(
            ParseError::UnsupportedIndirectLevels { levels: 3 }.code(),
            "ext4.parse.unsupported_indirect_levels"
        );
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<ParseError>();
    }
}

mod superblock {
    use cakwe_ext4::ParseError;

    type Result<T> = std::result::Result<T, ParseError>;

    use cakwe_ext4::SUPERBLOCK_MAGIC;
    use cakwe_ext4::Superblock;

    #[test]
    fn a_new_superblock_carries_the_magic_at_the_kernel_offset() {
        let superblock = Superblock::new();
        assert_eq!(superblock.magic(), SUPERBLOCK_MAGIC);
        let bytes = superblock.to_bytes();
        assert_eq!(&bytes[0x38..0x3A], &SUPERBLOCK_MAGIC.to_le_bytes());
    }

    #[test]
    fn field_setters_write_the_kernel_offsets() {
        let mut superblock = Superblock::new();
        superblock.set_inodes_count(8192);
        superblock.set_log_block_size(2);
        superblock.set_inode_size(256);
        superblock.set_block_group_nr(3);
        superblock.set_feature_incompat(0x42);
        let bytes = superblock.to_bytes();
        assert_eq!(&bytes[0x00..0x04], &8192_u32.to_le_bytes());
        assert_eq!(&bytes[0x18..0x1C], &2_u32.to_le_bytes());
        assert_eq!(&bytes[0x58..0x5A], &256_u16.to_le_bytes());
        assert_eq!(&bytes[0x5A..0x5C], &3_u16.to_le_bytes());
        assert_eq!(&bytes[0x60..0x64], &0x42_u32.to_le_bytes());
    }

    #[test]
    fn each_field_setter_round_trips() {
        let mut superblock = Superblock::new();
        superblock.set_free_blocks_count(123);
        superblock.set_free_inodes_count(8000);
        superblock.set_first_data_block(1);
        superblock.set_log_cluster_size(2);
        superblock.set_blocks_per_group(32768);
        superblock.set_clusters_per_group(32768);
        superblock.set_inodes_per_group(8192);
        superblock.set_mount_count(1);
        superblock.set_max_mount_count(u16::MAX);
        superblock.set_state(1);
        superblock.set_errors(1);
        superblock.set_rev_level(1);
        superblock.set_first_ino(11);
        superblock.set_inode_size(256);
        superblock.set_feature_compat(1);
        superblock.set_feature_ro_compat(0x47);
        superblock.set_volume_name([b'x'; 16]);
        superblock.set_reserved_gdt_blocks(0);
        superblock.set_desc_size(32);
        superblock.set_wtime(1_700_000_000);
        superblock.set_mkfs_time(1_700_000_000);
        superblock.set_min_extra_isize(32);
        superblock.set_want_extra_isize(32);
        superblock.set_hash_seed([9; 16]);
        superblock.set_def_hash_version(1);
        superblock.set_flags(2);
        superblock.set_log_groups_per_flex(4);
        assert_eq!(superblock.free_blocks_count(), 123);
        assert_eq!(superblock.free_inodes_count(), 8000);
        assert_eq!(superblock.first_data_block(), 1);
        assert_eq!(superblock.log_cluster_size(), 2);
        assert_eq!(superblock.blocks_per_group(), 32768);
        assert_eq!(superblock.clusters_per_group(), 32768);
        assert_eq!(superblock.inodes_per_group(), 8192);
        assert_eq!(superblock.mount_count(), 1);
        assert_eq!(superblock.max_mount_count(), u16::MAX);
        assert_eq!(superblock.state(), 1);
        assert_eq!(superblock.errors(), 1);
        assert_eq!(superblock.rev_level(), 1);
        assert_eq!(superblock.first_ino(), 11);
        assert_eq!(superblock.inode_size(), 256);
        assert_eq!(superblock.feature_compat(), 1);
        assert_eq!(superblock.feature_ro_compat(), 0x47);
        assert_eq!(superblock.volume_name(), [b'x'; 16]);
        assert_eq!(superblock.reserved_gdt_blocks(), 0);
        assert_eq!(superblock.desc_size(), 32);
        assert_eq!(superblock.wtime(), 1_700_000_000);
        assert_eq!(superblock.mkfs_time(), 1_700_000_000);
        assert_eq!(superblock.min_extra_isize(), 32);
        assert_eq!(superblock.want_extra_isize(), 32);
        assert_eq!(superblock.hash_seed(), [9; 16]);
        assert_eq!(superblock.def_hash_version(), 1);
        assert_eq!(superblock.flags(), 2);
        assert_eq!(superblock.log_groups_per_flex(), 4);
    }

    #[test]
    fn a_superblock_round_trips_through_bytes() -> Result<()> {
        let mut superblock = Superblock::new();
        superblock.set_blocks_count(4_294_967_301);
        superblock.set_free_blocks_count(4_294_967_297);
        superblock.set_uuid([7; 16]);
        let parsed = Superblock::from_bytes(&superblock.to_bytes())?;
        assert_eq!(parsed, superblock);
        assert_eq!(parsed.blocks_count(), 4_294_967_301);
        assert_eq!(parsed.free_blocks_count(), 4_294_967_297);
        assert_eq!(parsed.uuid(), [7; 16]);
        Ok(())
    }

    #[test]
    fn a_short_buffer_is_an_invalid_length() {
        let result = Superblock::from_bytes(&[0_u8; 512]);
        assert!(matches!(result, Err(ParseError::InvalidLength { .. })));
    }

    #[test]
    fn a_wrong_magic_is_rejected() {
        let result = Superblock::from_bytes(&[0_u8; 1024]);
        assert!(matches!(result, Err(ParseError::InvalidSuperblockMagic(0))));
    }
    #[test]
    fn try_from_matches_from_bytes() -> Result<()> {
        let superblock = Superblock::new();
        let parsed = Superblock::try_from(superblock.to_bytes().as_slice())?;
        assert_eq!(parsed, superblock);
        let parsed_array = Superblock::try_from(superblock.to_bytes())?;
        assert_eq!(parsed_array, superblock);
        Ok(())
    }
}
