//! Public-API tests for the image writer.
//!
//! These suites use only items exported at the crate root.
//! They moved here from the in-module test suite in the writer
//! module so that public behaviour is covered from outside.

use std::io::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cakwe_ext4::BlockSize;
use cakwe_ext4::BlockStorage;
use cakwe_ext4::GeometryBuilder;
use cakwe_ext4::InodeSize;
use cakwe_ext4::MemoryStorage;
use cakwe_ext4::Reader;
use cakwe_ext4::StorageError;
use cakwe_ext4::{Meta, SpecialKind, WriteError, Writer, Xattr};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const FAULT_IMAGE_BYTES: u64 = 8 * 1024 * 1024;
const FAULT_BLOCK_BYTES: usize = 1024;
const FAULT_DISABLED: usize = usize::MAX;

fn fault_geometry() -> Result<cakwe_ext4::Geometry> {
    Ok(GeometryBuilder::new()
        .block_size(BlockSize::Size1024)
        .build(FAULT_IMAGE_BYTES)?)
}

#[derive(Clone)]
struct FaultControl {
    writes_before_failure: Arc<AtomicUsize>,
}

impl FaultControl {
    fn new() -> Self {
        Self {
            writes_before_failure: Arc::new(AtomicUsize::new(FAULT_DISABLED)),
        }
    }

    fn fail_after(&self, writes: usize) {
        self.writes_before_failure.store(writes, Ordering::SeqCst);
    }

    fn recover(&self) {
        self.writes_before_failure
            .store(FAULT_DISABLED, Ordering::SeqCst);
    }

    fn before_write(&self) -> std::result::Result<(), StorageError> {
        let mut remaining = self.writes_before_failure.load(Ordering::SeqCst);
        loop {
            if remaining == FAULT_DISABLED {
                return Ok(());
            }
            if remaining == 0 {
                return Err(StorageError::Io(std::io::Error::other(
                    "injected storage write failure",
                )));
            }
            match self.writes_before_failure.compare_exchange(
                remaining,
                remaining - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return Ok(()),
                Err(current) => remaining = current,
            }
        }
    }
}

struct FaultStorage {
    inner: MemoryStorage,
    control: FaultControl,
}

impl FaultStorage {
    fn new(size: u64) -> Result<(Self, FaultControl)> {
        let control = FaultControl::new();
        Ok((
            Self {
                inner: MemoryStorage::try_new(size)?,
                control: control.clone(),
            },
            control,
        ))
    }
}

impl BlockStorage for FaultStorage {
    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> std::result::Result<(), StorageError> {
        self.inner.read_at(offset, buffer)
    }

    fn write_at(&mut self, offset: u64, buffer: &[u8]) -> std::result::Result<(), StorageError> {
        self.control.before_write()?;
        self.inner.write_at(offset, buffer)
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn try_len(&self) -> std::result::Result<u64, StorageError> {
        self.inner.try_len()
    }
}

fn writer(total_bytes: u64) -> Result<Writer<MemoryStorage>> {
    let geometry = GeometryBuilder::new().build(total_bytes)?;
    Ok(Writer::create(
        MemoryStorage::try_new(total_bytes)?,
        geometry,
        [8; 16],
    )?)
}

fn writer_with(total_bytes: u64, geometry: cakwe_ext4::Geometry) -> Result<Writer<MemoryStorage>> {
    Ok(Writer::create(
        MemoryStorage::try_new(total_bytes)?,
        geometry,
        [8; 16],
    )?)
}

fn fault_writer() -> Result<(Writer<FaultStorage>, FaultControl)> {
    let geometry = fault_geometry()?;
    let (storage, control) = FaultStorage::new(FAULT_IMAGE_BYTES)?;
    Ok((Writer::create(storage, geometry, [8; 16])?, control))
}

fn read_all<S: BlockStorage>(reader: &mut Reader<S>, number: u32) -> Result<Vec<u8>> {
    let size = usize::try_from(reader.read_inode(number)?.size()).unwrap_or(0);
    let mut buffer = vec![0_u8; size];
    assert_eq!(reader.read_file(number, 0, &mut buffer)?, size);
    Ok(buffer)
}

fn clean_single_file_free_blocks(name: &[u8], data: &[u8]) -> Result<u64> {
    let geometry = fault_geometry()?;
    let mut writer = Writer::create(
        MemoryStorage::try_new(FAULT_IMAGE_BYTES)?,
        geometry,
        [8; 16],
    )?;
    let number = {
        let mut file = writer.create_file(name, Meta::new(0o644))?;
        file.write_all(data)?;
        file.finish()?
    };
    writer.finish()?;
    let storage = writer.into_storage();
    let mut reader = Reader::open(storage)?;
    assert_eq!(read_all(&mut reader, number)?, data);
    Ok(reader.superblock().free_blocks_count())
}

fn populate_rollback<S: BlockStorage>(writer: &mut Writer<S>) -> Result<(u32, u32)> {
    writer.mkdir(b"/dir", Meta::new(0o755))?;
    let large = {
        let mut file = writer.create_file(b"/dir/large", Meta::new(0o644))?;
        file.write_all(&pattern(2500))?;
        file.finish()?
    };
    let small = {
        let mut file = writer.create_file(b"/dir/small", Meta::new(0o644))?;
        file.write_all(&pattern(100))?;
        file.finish()?
    };
    Ok((large, small))
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| ((index * 7 + 1) % 251) as u8)
        .collect()
}

#[test]
fn a_file_round_trips_through_the_reader() -> Result<()> {
    let mut writer = writer(128 * 1024 * 1024)?;
    writer.mkdir(b"/etc", Meta::new(0o755))?;
    let hostname = {
        let mut file = writer.create_file(b"/etc/hostname", Meta::new(0o644))?;
        file.write_all(b"alpine\n")?;
        file.finish()?
    };
    writer.symlink(b"/etc/localtime", b"../zoneinfo/UTC", Meta::new(0o777))?;
    writer.link(b"/etc/hostname", b"/etc/hostname-link")?;
    writer.symlink(b"/long", &[b'y'; 100], Meta::new(0o777))?;
    writer.finish()?;
    let storage = writer.into_storage();

    let mut reader = Reader::open(storage)?;
    assert_eq!(reader.lookup(2, b"etc")?, Some(12));
    assert_eq!(reader.lookup(12, b"hostname")?, Some(hostname));
    let mut buffer = [0_u8; 7];
    assert_eq!(reader.read_file(hostname, 0, &mut buffer)?, 7);
    assert_eq!(&buffer, b"alpine\n");
    let hostname_inode = reader.read_inode(hostname)?;
    // Files of at most the 60-byte block field stay on extents, so
    // no empty system.data attribute is written for them.
    assert_eq!(
        hostname_inode.flags() & cakwe_ext4::INODE_FLAG_INLINE_DATA,
        0
    );
    assert_ne!(hostname_inode.flags() & cakwe_ext4::INODE_FLAG_EXTENTS, 0);
    assert_eq!(hostname_inode.blocks_count(), 8);
    let link_target = reader.lookup(12, b"hostname-link")?;
    assert_eq!(link_target, Some(hostname));
    let mut again = [0_u8; 7];
    assert_eq!(
        reader.read_file(link_target.unwrap_or(0), 0, &mut again)?,
        7
    );
    assert_eq!(&again, b"alpine\n");
    let link_inode = reader.lookup(12, b"localtime")?.unwrap_or(0);
    assert_eq!(reader.read_symlink_target(link_inode)?, b"../zoneinfo/UTC");
    let long_inode = reader.lookup(2, b"long")?.unwrap_or(0);
    assert_eq!(reader.read_symlink_target(long_inode)?, vec![b'y'; 100]);
    Ok(())
}

#[test]
fn inline_files_read_past_the_block_area() -> Result<()> {
    let mut writer = writer(128 * 1024 * 1024)?;
    let mut numbers = Vec::new();
    let mut expected: Vec<Vec<u8>> = Vec::new();
    for (name, size) in [
        (&b"exact60"[..], 60_usize),
        (&b"sixtyone"[..], 61),
        (&b"hundred"[..], 100),
        (&b"exactfit"[..], 128),
        (&b"overfit"[..], 129),
    ] {
        let data = pattern(size);
        let number = {
            let mut file = writer.create_file(name, Meta::new(0o644))?;
            file.write_all(&data)?;
            file.finish()?
        };
        numbers.push(number);
        expected.push(data);
    }
    let with_user_data = pattern(100);
    let with_user = {
        let mut file = writer.create_file(
            b"/withuser",
            Meta::new(0o644).with_xattr(b"user.test".to_vec(), b"abc".to_vec()),
        )?;
        file.write_all(&with_user_data)?;
        file.finish()?
    };
    let with_acl_data = pattern(100);
    let with_acl = {
        let mut file = writer.create_file(
            b"/withacl",
            Meta::new(0o644).with_xattr(b"system.posix_acl_access".to_vec(), vec![0_u8; 8]),
        )?;
        file.write_all(&with_acl_data)?;
        file.finish()?
    };
    let empty = {
        let mut file = writer.create_file(b"/empty", Meta::new(0o644))?;
        file.finish()?
    };
    writer.finish()?;
    let storage = writer.into_storage();

    let mut reader = Reader::open(storage)?;
    for (number, want) in numbers.iter().zip(expected.iter()) {
        assert_eq!(&read_all(&mut reader, *number)?, want);
    }
    // Offsets around the 60-byte block area boundary.
    let hundred = numbers[2];
    let mut cross = [0_u8; 10];
    assert_eq!(reader.read_file(hundred, 55, &mut cross)?, 10);
    assert_eq!(&cross, &pattern(100)[55..65]);
    let mut head = [0_u8; 60];
    assert_eq!(reader.read_file(hundred, 0, &mut head)?, 60);
    assert_eq!(&head, &pattern(100)[..60]);
    let mut tail = [0_u8; 40];
    assert_eq!(reader.read_file(hundred, 60, &mut tail)?, 40);
    assert_eq!(&tail, &pattern(100)[60..]);
    let mut last = [0_u8; 1];
    assert_eq!(reader.read_file(hundred, 99, &mut last)?, 1);
    assert_eq!(last[0], pattern(100)[99]);
    let mut past = [0_u8; 1];
    assert_eq!(reader.read_file(hundred, 100, &mut past)?, 0);
    assert_eq!(&read_all(&mut reader, with_user)?, &with_user_data);
    assert_eq!(&read_all(&mut reader, with_acl)?, &with_acl_data);
    assert_eq!(read_all(&mut reader, empty)?, Vec::<u8>::new());

    let inline = cakwe_ext4::INODE_FLAG_INLINE_DATA;
    // The exact-60 file stays on extents. Only larger files are
    // inlined, so no empty system.data attribute is ever written.
    let exact60 = reader.read_inode(numbers[0])?;
    assert_eq!(exact60.flags() & inline, 0);
    assert_ne!(exact60.flags() & cakwe_ext4::INODE_FLAG_EXTENTS, 0);
    for number in [&numbers[1], &numbers[2], &numbers[3], &with_user, &with_acl] {
        let inode = reader.read_inode(*number)?;
        assert_ne!(inode.flags() & inline, 0);
        assert_eq!(inode.blocks_count(), 0);
    }
    let overfit = reader.read_inode(numbers[4])?;
    assert_eq!(overfit.flags() & inline, 0);
    assert_ne!(overfit.flags() & cakwe_ext4::INODE_FLAG_EXTENTS, 0);
    let empty_inode = reader.read_inode(empty)?;
    assert_eq!(empty_inode.flags() & inline, 0);
    Ok(())
}

#[test]
fn a_file_that_falls_back_after_a_refinish_keeps_its_contents() -> Result<()> {
    let mut writer = writer(128 * 1024 * 1024)?;
    let data = pattern(100);
    let number = {
        let mut file = writer.create_file(b"/fallback", Meta::new(0o644))?;
        file.write_all(&data)?;
        file.finish()?
    };
    writer.finish()?;
    writer.setattr(
        b"/fallback",
        Meta::new(0o644).with_xattr(b"user.big".to_vec(), vec![b'x'; 1000]),
    )?;
    writer.finish()?;
    let storage = writer.into_storage();

    let mut reader = Reader::open(storage)?;
    let inode = reader.read_inode(number)?;
    assert_eq!(inode.flags() & cakwe_ext4::INODE_FLAG_INLINE_DATA, 0);
    assert_ne!(inode.flags() & cakwe_ext4::INODE_FLAG_EXTENTS, 0);
    // One data block plus one external xattr block, in 512-byte units.
    assert_eq!(inode.blocks_count(), 16);
    assert_eq!(read_all(&mut reader, number)?, data);
    Ok(())
}

#[test]
fn a_small_file_on_a_128_byte_inode_is_not_inline() -> Result<()> {
    let total = 16 * 1024 * 1024;
    let geometry = GeometryBuilder::new()
        .block_size(BlockSize::Size1024)
        .inode_size(InodeSize::Size128)
        .build(total)?;
    let mut writer = writer_with(total, geometry)?;
    let number = {
        let mut file = writer.create_file(b"/small", Meta::new(0o644))?;
        file.write_all(b"tiny")?;
        file.finish()?
    };
    writer.finish()?;
    let storage = writer.into_storage();

    let mut reader = Reader::open(storage)?;
    let inode = reader.read_inode(number)?;
    assert_eq!(inode.flags() & cakwe_ext4::INODE_FLAG_INLINE_DATA, 0);
    assert_eq!(read_all(&mut reader, number)?, b"tiny");
    Ok(())
}

#[test]
fn an_inline_file_on_a_4096_byte_inode_reads_back() -> Result<()> {
    let total = 128 * 1024 * 1024;
    let geometry = GeometryBuilder::new()
        .block_size(BlockSize::Size4096)
        .inode_size(InodeSize::Size4096)
        .build(total)?;
    let mut writer = writer_with(total, geometry)?;
    let data = pattern(300);
    let number = {
        let mut file = writer.create_file(b"/wide", Meta::new(0o644))?;
        file.write_all(&data)?;
        file.finish()?
    };
    writer.finish()?;
    let storage = writer.into_storage();

    let mut reader = Reader::open(storage)?;
    let inode = reader.read_inode(number)?;
    assert_ne!(inode.flags() & cakwe_ext4::INODE_FLAG_INLINE_DATA, 0);
    assert_eq!(read_all(&mut reader, number)?, data);
    Ok(())
}

#[test]
fn overwrite_unlink_and_remove_are_visible_after_finish() -> Result<()> {
    let mut writer = writer(128 * 1024 * 1024)?;
    {
        let mut file = writer.create_file(b"/a", Meta::new(0o644))?;
        file.write_all(b"one")?;
        file.finish()?;
    }
    {
        let mut file = writer.create_file(b"/a", Meta::new(0o644))?;
        file.write_all(b"two!")?;
        file.finish()?;
    }
    writer.mkdir(b"/d/sub", Meta::new(0o755))?;
    writer.remove(b"/d")?;
    writer.unlink(b"/a")?;
    {
        let mut file = writer.create_file(b"/b", Meta::new(0o644))?;
        file.write_all(b"bee")?;
        file.finish()?;
    }
    writer.setattr(b"/b", Meta::new(0o600).with_uid(1234).with_gid(4321))?;
    writer.finish()?;
    let storage = writer.into_storage();

    let mut reader = Reader::open(storage)?;
    let root_entries = reader.read_dir(2)?;
    let names: Vec<&[u8]> = root_entries.iter().map(|entry| entry.name()).collect();
    assert!(!names.iter().any(|name| *name == b"a"));
    assert!(!names.iter().any(|name| *name == b"d"));
    let bee = reader.lookup(2, b"b")?.unwrap_or(0);
    let mut buffer = [0_u8; 3];
    assert_eq!(reader.read_file(bee, 0, &mut buffer)?, 3);
    assert_eq!(&buffer, b"bee");
    let bee_inode = reader.read_inode(bee)?;
    assert_eq!(bee_inode.mode(), 0x8000 | 0o600);
    assert_eq!(bee_inode.uid(), 1234);
    assert_eq!(bee_inode.gid(), 4321);
    Ok(())
}

#[test]
fn partial_file_sizes_are_exact() -> Result<()> {
    let mut writer = writer(128 * 1024 * 1024)?;
    {
        let mut file = writer.create_file(b"/seven", Meta::new(0o644))?;
        file.write_all(b"1234567")?;
        file.finish()?;
    }
    {
        let mut file = writer.create_file(b"/zeros", Meta::new(0o644))?;
        file.write_all(&[0_u8; 10])?;
        file.finish()?;
    }
    {
        let mut file = writer.create_file(b"/exact", Meta::new(0o644))?;
        file.write_all(&vec![0xB_u8; 4099])?;
        file.finish()?;
    }
    {
        let mut file = writer.create_file(b"/dropped", Meta::new(0o644))?;
        file.write_all(b"abc")?;
    }
    writer.finish()?;
    let storage = writer.into_storage();

    let mut reader = Reader::open(storage)?;
    for (name, expected) in [
        (&b"seven"[..], 7_u64),
        (&b"zeros"[..], 10),
        (&b"exact"[..], 4099),
        (&b"dropped"[..], 3),
    ] {
        let number = reader.lookup(2, name)?.unwrap_or(0);
        assert_eq!(reader.read_inode(number)?.size(), expected);
    }
    Ok(())
}

#[test]
fn invalid_paths_are_rejected() -> Result<()> {
    let mut writer = writer(128 * 1024 * 1024)?;
    assert!(matches!(
        writer.mkdir(b"/a/../b", Meta::new(0o755)),
        Err(WriteError::InvalidPath(path)) if path == "/a/../b"
    ));
    assert!(matches!(
        writer.unlink(b"/missing"),
        Err(WriteError::NotFound(path)) if path == "/missing"
    ));
    assert!(matches!(
        writer.remove(b"/lost+found"),
        Err(WriteError::InvalidPath(path)) if path == "/lost+found"
    ));
    Ok(())
}

#[test]
fn special_nodes_and_xattrs_are_stored() -> Result<()> {
    let mut writer = writer(128 * 1024 * 1024)?;
    writer.create_special(
        b"/fifo",
        SpecialKind::Fifo,
        0,
        Meta::new(0o644).with_xattr(b"user.test".to_vec(), b"value".to_vec()),
    )?;
    let _ = Xattr::new(b"user.k".to_vec(), b"v".to_vec());
    writer.create_special(b"/null", SpecialKind::CharDevice, 259, Meta::new(0o666))?;
    writer.finish()?;
    let storage = writer.into_storage();

    let mut reader = Reader::open(storage)?;
    let fifo = reader.lookup(2, b"fifo")?.unwrap_or(0);
    let inode = reader.read_inode(fifo)?;
    assert_eq!(inode.mode(), 0x1000 | 0o644);
    assert_eq!(inode.links_count(), 1);
    let null_number = reader.lookup(2, b"null")?.unwrap_or(0);
    let null_inode = reader.read_inode(null_number)?;
    assert_eq!(null_inode.mode(), 0x2000 | 0o666);
    assert_eq!(null_inode.size(), 0);
    assert_eq!(&null_inode.block()[0..4], &259_u32.to_le_bytes());
    Ok(())
}
#[test]
fn setattr_updates_mode_and_owner_and_rejects_bad_xattr() -> Result<()> {
    use cakwe_ext4::MODE_REGULAR_FILE;
    let mut writer = writer(128 * 1024 * 1024)?;
    {
        let mut file = writer.create_file(b"/b", Meta::new(0o644))?;
        file.write_all(b"bee")?;
        file.finish()?;
    }
    writer.setattr(b"/b", Meta::new(0o600).with_uid(1234).with_gid(4321))?;
    assert!(matches!(
        writer.setattr(
            b"/b",
            Meta::new(0o644).with_xattr(b"bogus.attr".to_vec(), b"v".to_vec())
        ),
        Err(WriteError::UnsupportedXattr(_))
    ));
    assert!(matches!(
        writer.setattr(b"/missing", Meta::new(0o644)),
        Err(WriteError::NotFound(_))
    ));
    writer.finish()?;
    let storage = writer.into_storage();
    let mut reader = Reader::open(storage)?;
    let bee = reader.lookup(2, b"b")?.unwrap_or(0);
    let inode = reader.read_inode(bee)?;
    assert_eq!(inode.mode(), MODE_REGULAR_FILE | 0o600);
    assert_eq!(inode.uid(), 1234);
    assert_eq!(inode.gid(), 4321);
    Ok(())
}

#[test]
fn unsupported_xattr_names_are_rejected_on_create() -> Result<()> {
    let mut writer = writer(128 * 1024 * 1024)?;
    assert!(matches!(
        writer.mkdir(
            b"/d",
            Meta::new(0o755).with_xattr(b"bogus.attr".to_vec(), b"v".to_vec())
        ),
        Err(WriteError::UnsupportedXattr(_))
    ));
    assert!(matches!(
        writer.create_file(
            b"/f",
            Meta::new(0o644).with_xattr(b"bogus.attr".to_vec(), b"v".to_vec())
        ),
        Err(WriteError::UnsupportedXattr(_))
    ));
    Ok(())
}

#[test]
fn out_of_inodes_is_reported_when_the_table_fills() -> Result<()> {
    let geometry = GeometryBuilder::new()
        .block_size(BlockSize::Size1024)
        .build(8 * 1024 * 1024)?;
    let mut writer = Writer::create(MemoryStorage::try_new(8 * 1024 * 1024)?, geometry, [8; 16])?;
    for index in 0..501 {
        let path = format!("/f{index}");
        let mut file = writer.create_file(path.as_bytes(), Meta::new(0o644))?;
        file.finish()?;
    }
    assert!(matches!(
        writer.create_file(b"/overflow", Meta::new(0o644)),
        Err(WriteError::OutOfInodes)
    ));
    Ok(())
}

#[test]
fn out_of_space_is_reported_when_the_image_fills() -> Result<()> {
    let geometry = GeometryBuilder::new()
        .block_size(BlockSize::Size1024)
        .build(8 * 1024 * 1024)?;
    let mut writer = Writer::create(MemoryStorage::try_new(8 * 1024 * 1024)?, geometry, [8; 16])?;
    let mut file = writer.create_file(b"/big", Meta::new(0o644))?;
    let chunk = [0xA_u8; 1024];
    let mut failure = None;
    for _ in 0..9000 {
        if let Err(error) = file.write_all(&chunk) {
            failure = Some(error);
            break;
        }
    }
    let Some(error) = failure else {
        return Err("writing past the image end must fail".into());
    };
    assert!(
        error.to_string().contains("the image has no free blocks"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn a_deep_extent_tree_round_trips_through_the_reader() -> Result<()> {
    let mut writer = writer(128 * 1024 * 1024)?;
    {
        let mut file = writer.create_file(b"/deep", Meta::new(0o644))?;
        let data_block = vec![0xA_u8; 4096];
        let zero_block = vec![0_u8; 4096];
        for _ in 0..12 {
            file.write_all(&data_block)?;
            file.write_all(&zero_block)?;
        }
        file.finish()?;
    }
    writer.finish()?;
    let storage = writer.into_storage();
    let mut reader = Reader::open(storage)?;
    let deep = reader.lookup(2, b"deep")?.unwrap_or(0);
    assert_eq!(reader.read_inode(deep)?.size(), 12 * 8192);
    let mut buffer = vec![0_u8; 12 * 8192];
    assert_eq!(reader.read_file(deep, 0, &mut buffer)?, 12 * 8192);
    assert!(buffer[..4096].iter().all(|byte| *byte == 0xA));
    assert!(buffer[4096..8192].iter().all(|byte| *byte == 0));
    assert_eq!(buffer[11 * 8192], 0xA);
    Ok(())
}

#[test]
fn list_returns_sorted_entries_and_rejects_non_directories() -> Result<()> {
    let mut writer = writer(128 * 1024 * 1024)?;
    writer.mkdir(b"/etc", Meta::new(0o755))?;
    {
        let mut file = writer.create_file(b"/etc/hostname", Meta::new(0o644))?;
        file.write_all(b"x")?;
        file.finish()?;
    }
    let root_entries = writer.list(b"/")?;
    let root_names: Vec<&[u8]> = root_entries.iter().map(|entry| entry.name()).collect();
    assert_eq!(
        root_names,
        vec![b"etc".as_slice(), b"lost+found".as_slice()]
    );
    assert_eq!(root_entries[0].inode(), 12);
    assert_eq!(
        root_entries[0].file_type(),
        cakwe_ext4::DirFileType::Directory
    );
    let etc_entries = writer.list(b"/etc")?;
    assert_eq!(etc_entries.len(), 1);
    assert_eq!(etc_entries[0].name(), b"hostname");
    assert_eq!(etc_entries[0].file_type(), cakwe_ext4::DirFileType::Regular);
    assert!(matches!(
        writer.list(b"/missing"),
        Err(WriteError::NotFound(_))
    ));
    assert!(matches!(
        writer.list(b"/etc/hostname"),
        Err(WriteError::NotDirectory(_))
    ));
    Ok(())
}

#[test]
fn a_large_directory_is_indexed_and_reads_back() -> Result<()> {
    let mut writer = writer(128 * 1024 * 1024)?;
    writer.mkdir(b"/big", Meta::new(0o755))?;
    for index in 0..300_u32 {
        let path = format!("/big/file_number_{index:04}_with_a_long_name");
        let mut file = writer.create_file(path.as_bytes(), Meta::new(0o644))?;
        file.write_all(b"x")?;
        file.finish()?;
    }
    for index in 0..3_u32 {
        let path = format!("/big/café_{index}_with_a_long_name");
        let mut file = writer.create_file(path.as_bytes(), Meta::new(0o644))?;
        file.write_all(b"y")?;
        file.finish()?;
    }
    writer.finish()?;
    let storage = writer.into_storage();

    let mut reader = Reader::open(storage)?;
    assert!(reader.superblock().feature_compat() & cakwe_ext4::FEATURE_COMPAT_DIR_INDEX != 0);
    assert_eq!(reader.superblock().hash_seed(), [8; 16]);
    assert_eq!(reader.superblock().def_hash_version(), 1);
    assert_ne!(
        reader.superblock().flags() & cakwe_ext4::SUPERBLOCK_FLAG_UNSIGNED_HASH,
        0
    );
    let big = reader.lookup(2, b"big")?.unwrap_or(0);
    let big_inode = reader.read_inode(big)?;
    assert!(big_inode.flags() & cakwe_ext4::INODE_FLAG_INDEX != 0);
    let entries = reader.read_dir(big)?;
    assert_eq!(entries.len(), 305);
    assert!(
        reader
            .lookup(big, "café_2_with_a_long_name".as_bytes())?
            .is_some()
    );
    let wanted = reader.lookup(big, b"file_number_0299_with_a_long_name")?;
    assert!(wanted.is_some());
    let mut contents = [0_u8; 1];
    assert_eq!(reader.read_file(wanted.unwrap_or(0), 0, &mut contents)?, 1);
    assert_eq!(&contents, b"x");
    Ok(())
}

#[test]
fn a_directory_with_an_interior_node_reads_back() -> Result<()> {
    let geometry = GeometryBuilder::new()
        .block_size(cakwe_ext4::BlockSize::Size1024)
        .build(8 * 1024 * 1024)?;
    let mut writer = Writer::create(MemoryStorage::try_new(8 * 1024 * 1024)?, geometry, [8; 16])?;
    writer.mkdir(b"/big", Meta::new(0o755))?;
    for index in 0..400_u32 {
        let path = format!("/big/f{index:0>254}");
        let mut file = writer.create_file(path.as_bytes(), Meta::new(0o644))?;
        file.write_all(b"x")?;
        file.finish()?;
    }
    writer.finish()?;
    let storage = writer.into_storage();

    let mut reader = Reader::open(storage)?;
    let big = reader.lookup(2, b"big")?.unwrap_or(0);
    let big_inode = reader.read_inode(big)?;
    assert!(big_inode.flags() & cakwe_ext4::INODE_FLAG_INDEX != 0);
    let entries = reader.read_dir(big)?;
    assert_eq!(entries.len(), 402);
    let first: Vec<(u32, Vec<u8>)> = entries
        .iter()
        .map(|entry| (entry.inode(), entry.name().to_vec()))
        .collect();
    let again = reader.read_dir(big)?;
    let second: Vec<(u32, Vec<u8>)> = again
        .iter()
        .map(|entry| (entry.inode(), entry.name().to_vec()))
        .collect();
    assert_eq!(first, second);
    let last_name = format!("f{:0>254}", 399);
    assert!(reader.lookup(big, last_name.as_bytes())?.is_some());
    Ok(())
}

#[test]
fn system_data_xattr_is_rejected() -> Result<()> {
    let mut writer = writer(128 * 1024 * 1024)?;
    let reserved =
        |mode: u16| Meta::new(mode).with_xattr(b"system.data".to_vec(), b"reserved".to_vec());
    assert!(matches!(
        writer.create_file(b"/f", reserved(0o644)),
        Err(WriteError::UnsupportedXattr(name)) if name == "system.data"
    ));
    assert!(matches!(
        writer.mkdir(b"/d", reserved(0o755)),
        Err(WriteError::UnsupportedXattr(name)) if name == "system.data"
    ));
    {
        let mut file = writer.create_file(b"/plain", Meta::new(0o644))?;
        file.write_all(b"x")?;
        file.finish()?;
    }
    assert!(matches!(
        writer.setattr(b"/plain", reserved(0o600)),
        Err(WriteError::UnsupportedXattr(name)) if name == "system.data"
    ));
    assert_eq!(
        WriteError::UnsupportedXattr("system.data".to_owned()).to_string(),
        "the extended attribute `system.data` is not supported"
    );
    Ok(())
}

#[test]
fn file_writer_write_reports_partial_accept_and_retries_without_duplicates() -> Result<()> {
    let (mut writer, control) = fault_writer()?;
    let data = pattern(FAULT_BLOCK_BYTES * 2);
    let number = {
        let mut file = writer.create_file(b"/faulty", Meta::new(0o644))?;
        control.fail_after(0);
        let accepted = file.write(&data)?;
        assert_eq!(accepted, FAULT_BLOCK_BYTES);
        assert!(file.write(&data[accepted..]).is_err());
        assert!(matches!(
            file.finish(),
            Err(WriteError::Storage(StorageError::Io(_)))
        ));
        assert!(matches!(
            file.finish(),
            Err(WriteError::Storage(StorageError::Io(_)))
        ));
        control.recover();
        assert_eq!(file.write(&data[accepted..])?, data.len() - accepted);
        file.finish()?
    };
    writer.finish()?;
    let storage = writer.into_storage();
    let mut reader = Reader::open(storage)?;
    assert_eq!(read_all(&mut reader, number)?, data);
    let free_blocks = reader.superblock().free_blocks_count();
    drop(reader);
    assert_eq!(
        free_blocks,
        clean_single_file_free_blocks(b"/faulty", &data)?
    );
    Ok(())
}

#[test]
fn file_writer_flush_retries_a_pending_full_block_without_duplicates() -> Result<()> {
    let (mut writer, control) = fault_writer()?;
    let data = pattern(FAULT_BLOCK_BYTES);
    let number = {
        let mut file = writer.create_file(b"/flush", Meta::new(0o644))?;
        control.fail_after(0);
        assert_eq!(file.write(&data)?, FAULT_BLOCK_BYTES);
        assert!(file.flush().is_err());
        control.recover();
        file.flush()?;
        file.flush()?;
        file.finish()?
    };
    writer.finish()?;
    let storage = writer.into_storage();
    let mut reader = Reader::open(storage)?;
    assert_eq!(read_all(&mut reader, number)?, data);
    let free_blocks = reader.superblock().free_blocks_count();
    drop(reader);
    assert_eq!(
        free_blocks,
        clean_single_file_free_blocks(b"/flush", &data)?
    );
    Ok(())
}

#[test]
fn file_writer_finish_reports_partial_block_failure_until_storage_recovers() -> Result<()> {
    let (mut writer, control) = fault_writer()?;
    let data = pattern(100);
    let number = {
        let mut file = writer.create_file(b"/partial", Meta::new(0o644))?;
        file.write_all(&data)?;
        control.fail_after(0);
        assert!(matches!(
            file.finish(),
            Err(WriteError::Storage(StorageError::Io(_)))
        ));
        assert!(matches!(
            file.finish(),
            Err(WriteError::Storage(StorageError::Io(_)))
        ));
        control.recover();
        file.finish()?
    };
    writer.finish()?;
    let storage = writer.into_storage();
    let mut reader = Reader::open(storage)?;
    assert_eq!(read_all(&mut reader, number)?, data);
    let free_blocks = reader.superblock().free_blocks_count();
    drop(reader);
    assert_eq!(
        free_blocks,
        clean_single_file_free_blocks(b"/partial", &data)?
    );
    Ok(())
}

#[test]
fn file_writer_drop_flushes_a_pending_full_block_after_storage_recovers() -> Result<()> {
    let (mut writer, control) = fault_writer()?;
    let data = pattern(FAULT_BLOCK_BYTES);
    {
        let mut file = writer.create_file(b"/drop", Meta::new(0o644))?;
        control.fail_after(0);
        assert_eq!(file.write(&data)?, FAULT_BLOCK_BYTES);
        control.recover();
    }
    writer.finish()?;
    let storage = writer.into_storage();
    let mut reader = Reader::open(storage)?;
    let number = reader
        .lookup(2, b"drop")?
        .ok_or("file `/drop` is missing")?;
    assert_eq!(read_all(&mut reader, number)?, data);
    let free_blocks = reader.superblock().free_blocks_count();
    drop(reader);
    assert_eq!(free_blocks, clean_single_file_free_blocks(b"/drop", &data)?);
    Ok(())
}

#[test]
fn file_writer_drop_seals_a_full_block_file() -> Result<()> {
    let (mut writer, _control) = fault_writer()?;
    let data = pattern(FAULT_BLOCK_BYTES);
    {
        let mut file = writer.create_file(b"/sealed", Meta::new(0o644))?;
        file.write_all(&data)?;
    }
    writer.finish()?;
    let storage = writer.into_storage();
    let mut reader = Reader::open(storage)?;
    let number = reader
        .lookup(2, b"sealed")?
        .ok_or("file `/sealed` is missing")?;
    assert_eq!(read_all(&mut reader, number)?, data);
    Ok(())
}

#[test]
fn writer_finish_failure_restores_state_and_retry_succeeds() -> Result<()> {
    let geometry = fault_geometry()?;
    let (storage, control) = FaultStorage::new(FAULT_IMAGE_BYTES)?;
    let mut writer = Writer::create(storage, geometry, [8; 16])?;
    let (large, small) = populate_rollback(&mut writer)?;
    control.fail_after(5);
    let Err(error) = writer.finish() else {
        return Err("finish must fail under an injected storage failure".into());
    };
    assert!(matches!(error, WriteError::Storage(StorageError::Io(_))));
    let root_names: Vec<Vec<u8>> = writer
        .list(b"/")?
        .into_iter()
        .map(|entry| entry.name().to_vec())
        .collect();
    assert_eq!(root_names, vec![b"dir".to_vec(), b"lost+found".to_vec()]);
    control.recover();
    writer.finish()?;
    let storage = writer.into_storage();
    let mut reader = Reader::open(storage)?;
    let directory = reader
        .lookup(2, b"dir")?
        .ok_or("directory `/dir` is missing")?;
    let entries = reader.read_dir(directory)?;
    let names: Vec<&[u8]> = entries.iter().map(|entry| entry.name()).collect();
    assert!(names.contains(&b"large".as_slice()));
    assert!(names.contains(&b"small".as_slice()));
    assert_eq!(read_all(&mut reader, large)?, pattern(2500));
    assert_eq!(read_all(&mut reader, small)?, pattern(100));
    let free_blocks = reader.superblock().free_blocks_count();
    drop(reader);

    let mut clean = Writer::create(
        MemoryStorage::try_new(FAULT_IMAGE_BYTES)?,
        geometry,
        [8; 16],
    )?;
    assert_eq!(populate_rollback(&mut clean)?, (large, small));
    clean.finish()?;
    let clean_storage = clean.into_storage();
    let clean_reader = Reader::open(clean_storage)?;
    assert_eq!(free_blocks, clean_reader.superblock().free_blocks_count());
    Ok(())
}
