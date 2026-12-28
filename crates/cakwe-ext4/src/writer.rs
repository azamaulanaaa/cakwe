//! Build a basic ext4 image by mutation operations.
//!
//! The writer formats an empty image at creation.
//! File data blocks are written during the build.
//! Regular files larger than 60 bytes are stored inline at finish
//! when the remaining bytes fit in the inode extended attribute area.
//! All other regular files use extents.
//! Directory, symlink, xattr, and metadata blocks are
//! materialised at finish.
//! Bitmaps derive from allocator state at finish.
//! The public setters on the on-disk types in this crate
//! encode fields through the same byte-backed types.
//!
//! Paths are guest byte paths.
//! The writer splits each path on `/` bytes.
//! The writer does not use host path semantics.
//! A path component is at most 255 bytes.
//! Each operation creates missing parent directories.
//! A failed operation can leave created parents in place.
//! `Meta` and `Xattr` are deliberate public-field data types.
//! `Meta` carries node metadata consumed as a value.
//! `Xattr` pairs one attribute name with one value.

use std::collections::{BTreeMap, BTreeSet};

use crate::binary::{write_u16, write_u32};
use crate::directory::{
    DX_ENTRY_SIZE, DX_NODE_COUNTLIMIT_OFFSET, DX_ROOT_COUNTLIMIT_OFFSET, DirEntry, DirFileType,
    build_dx_node, build_dx_root, build_entries_block, record_len,
};
use crate::extent::{ExtentHeader, ExtentIndex, ExtentLeaf, HEADER_SIZE, INDEX_SIZE, LEAF_SIZE};
use crate::format::{
    FormatError, build_descriptor, primary_superblock, write_descriptors, write_superblocks,
};
use crate::geometry::{Geometry, GeometryError};
use crate::inode::{
    BLOCK_FIELD_SIZE, INLINE_XATTR_MAGIC, Inode, XATTR_AREA_OFFSET, XATTR_INDEX_SYSTEM,
    encode_extra_time,
};
use crate::parse::ParseError;
use crate::spec::{
    FIRST_INODE, INODE_FLAG_EXTENTS, INODE_FLAG_INDEX, INODE_FLAG_INLINE_DATA, MODE_BLOCK_DEVICE,
    MODE_CHAR_DEVICE, MODE_DIRECTORY, MODE_FIFO, MODE_PERMISSIONS_MASK, MODE_REGULAR_FILE,
    MODE_SOCKET, MODE_SYMBOLIC_LINK, ROOT_INODE,
};
use crate::storage::{BlockStorage, FileStorage, StorageError};

/// An error from writing one ext4 image.
///
/// This is the writer situation only. Storage, geometry, parse, and
/// format failures keep their own types and are wrapped transparently
/// where the writer can return them.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WriteError {
    /// The block storage returned an error.
    #[error(transparent)]
    Storage(#[from] StorageError),

    /// The geometry is outside this subset.
    #[error(transparent)]
    Geometry(#[from] GeometryError),

    /// An on-disk structure could not be encoded.
    #[error(transparent)]
    Parse(#[from] ParseError),

    /// The formatter failed.
    #[error(transparent)]
    Format(#[from] FormatError),

    /// The path is not a valid guest path.
    #[error("the path `{0}` is not valid")]
    InvalidPath(String),

    /// The path has no node.
    #[error("the path `{0}` does not exist")]
    NotFound(String),

    /// The path already has a node.
    #[error("the path `{0}` already exists")]
    AlreadyExists(String),

    /// The inode is not a directory.
    #[error("inode `{0}` is not a directory")]
    NotDirectory(u32),

    /// The image has no free data blocks.
    #[error("the image has no free blocks")]
    OutOfSpace,

    /// The image has no free inodes.
    #[error("the image has no free inodes")]
    OutOfInodes,

    /// The extended attribute name is outside this subset.
    #[error("the extended attribute `{0}` is not supported")]
    UnsupportedXattr(String),
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static>() {}
    assert_send_sync::<WriteError>();
    assert_send_sync::<Writer<FileStorage>>();
    assert_send_sync::<FileWriter<'static, FileStorage>>();
};

/// One extended attribute name and value pair.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub struct Xattr {
    /// The full attribute name in bytes.
    pub name: Vec<u8>,
    /// The attribute value in bytes.
    pub value: Vec<u8>,
}

impl Xattr {
    /// Create one extended attribute.
    #[must_use]
    pub fn new(name: Vec<u8>, value: Vec<u8>) -> Self {
        Self { name, value }
    }
}

/// Metadata for one node.
///
/// The writer sets atime and ctime from the modification time.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub struct Meta {
    /// The permission bits. Values are masked to `0o7777` when the
    /// metadata is applied. File-type bits are discarded there. The
    /// writer sets the type bits from the node kind.
    pub mode: u16,
    /// The full user identifier.
    pub uid: u32,
    /// The full group identifier.
    pub gid: u32,
    /// The modification time in seconds.
    pub mtime_seconds: i64,
    /// The modification time in nanoseconds.
    pub mtime_nanos: u32,
    /// The extended attributes.
    pub xattrs: Vec<Xattr>,
}

impl Default for Meta {
    fn default() -> Self {
        Self {
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime_seconds: 0,
            mtime_nanos: 0,
            xattrs: Vec::new(),
        }
    }
}

impl Meta {
    /// Create metadata with permission bits and zero values.
    ///
    /// The permission bits are masked to `0o7777`. Bits outside that
    /// mask, including file-type bits, are discarded. The default
    /// mode is `0o644`.
    #[must_use]
    pub fn new(mode: u16) -> Self {
        Self::default().with_mode(mode)
    }

    /// Set the permission bits masked to `0o7777`.
    ///
    /// Bits outside `0o7777`, including file-type bits, are discarded.
    /// The last call wins.
    #[must_use]
    pub fn with_mode(mut self, mode: u16) -> Self {
        self.mode = mode & MODE_PERMISSIONS_MASK;
        self
    }

    /// Set the full user identifier.
    ///
    /// The last call wins.
    #[must_use]
    pub fn with_uid(mut self, uid: u32) -> Self {
        self.uid = uid;
        self
    }

    /// Set the full group identifier.
    ///
    /// The last call wins.
    #[must_use]
    pub fn with_gid(mut self, gid: u32) -> Self {
        self.gid = gid;
        self
    }

    /// Set the modification time.
    ///
    /// Nanoseconds above 999999999 are treated as 999999999.
    /// The last call wins.
    #[must_use]
    pub fn with_mtime(mut self, seconds: i64, nanos: u32) -> Self {
        self.mtime_seconds = seconds;
        self.mtime_nanos = nanos.min(999_999_999);
        self
    }

    /// Add one extended attribute.
    ///
    /// An existing name is replaced.
    #[must_use]
    pub fn with_xattr(mut self, name: Vec<u8>, value: Vec<u8>) -> Self {
        if let Some(existing) = self.xattrs.iter_mut().find(|attr| attr.name == name) {
            existing.value = value;
        } else {
            self.xattrs.push(Xattr::new(name, value));
        }
        self
    }

    /// Replace the extended attribute list.
    #[must_use]
    pub fn with_xattrs(mut self, xattrs: Vec<Xattr>) -> Self {
        self.xattrs = xattrs;
        self
    }
}

/// The kind of one special node.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum SpecialKind {
    /// A FIFO.
    Fifo,
    /// A character device.
    CharDevice,
    /// A block device.
    BlockDevice,
    /// A socket.
    Socket,
}

impl SpecialKind {
    /// Return the mode type bits for the kind.
    #[must_use]
    pub(crate) const fn mode_bits(self) -> u16 {
        match self {
            Self::Fifo => MODE_FIFO,
            Self::CharDevice => MODE_CHAR_DEVICE,
            Self::BlockDevice => MODE_BLOCK_DEVICE,
            Self::Socket => MODE_SOCKET,
        }
    }

    /// Return the directory entry file type for the kind.
    #[must_use]
    pub(crate) const fn file_type(self) -> DirFileType {
        match self {
            Self::Fifo => DirFileType::Fifo,
            Self::CharDevice => DirFileType::CharDevice,
            Self::BlockDevice => DirFileType::BlockDevice,
            Self::Socket => DirFileType::Socket,
        }
    }
}

/// One contiguous extent run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Run {
    logical: u32,
    start: u32,
    blocks: u32,
}

/// The kind state of one node.
#[derive(Clone, Debug)]
enum Kind {
    Directory {
        entries: BTreeMap<Vec<u8>, u32>,
    },
    Regular {
        extents: Vec<Run>,
        size: u64,
        head: Vec<u8>,
    },
    SymbolicLink {
        target: Vec<u8>,
    },
    Special {
        kind: SpecialKind,
        rdev: u64,
    },
}

/// One node under construction.
#[derive(Clone, Debug)]
struct Node {
    kind: Kind,
    meta: Meta,
}

/// A free-range block allocator.
#[derive(Clone, Debug)]
struct Allocator {
    free: BTreeMap<u32, u32>,
}

impl Allocator {
    /// Create an allocator over each group data area.
    fn new(geometry: &Geometry) -> Self {
        let mut free = BTreeMap::new();
        for group in 0..geometry.groups() {
            let start = geometry.data_start_block(group).unwrap_or(u32::MAX);
            let valid_end = match geometry.group_start_block(group) {
                Ok(group_start) => {
                    group_start.saturating_add(geometry.blocks_in_group(group).unwrap_or(0))
                }
                Err(_) => start,
            };
            if start < valid_end {
                free.insert(start, valid_end);
            }
        }
        Self { free }
    }

    /// Allocate one block.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::OutOfSpace`] when no block is free.
    fn alloc(&mut self) -> std::result::Result<u32, WriteError> {
        let Some(&start) = self.free.keys().next() else {
            return Err(WriteError::OutOfSpace);
        };
        let end = self.free[&start];
        self.free.remove(&start);
        if start + 1 < end {
            self.free.insert(start + 1, end);
        }
        Ok(start)
    }

    /// Return one run to the free ranges.
    fn free_run(&mut self, start: u32, blocks: u32) {
        if blocks == 0 {
            return;
        }
        let mut merged_start = start;
        let mut merged_end = start.saturating_add(blocks);
        let previous: Option<(u32, u32)> = self
            .free
            .range(..=start)
            .next_back()
            .map(|(&range_start, &range_end)| (range_start, range_end));
        if let Some((range_start, range_end)) = previous
            && range_end == start
        {
            merged_start = range_start;
            self.free.remove(&range_start);
        }
        let mut to_remove = Vec::new();
        for (&range_start, &range_end) in self.free.range(merged_start..) {
            if range_start > merged_end {
                break;
            }
            merged_end = merged_end.max(range_end);
            to_remove.push(range_start);
        }
        for key in to_remove {
            self.free.remove(&key);
        }
        self.free.insert(merged_start, merged_end);
    }

    /// Return the free block count of one group.
    fn free_in_group(&self, geometry: &Geometry, group: u32) -> u32 {
        let Ok(group_start) = geometry.group_start_block(group) else {
            return 0;
        };
        let group_end = group_start + geometry.blocks_in_group(group).unwrap_or(0);
        let mut total = 0_u64;
        for (&start, &end) in &self.free {
            let overlap_start = start.max(group_start);
            let overlap_end = end.min(group_end);
            if overlap_start < overlap_end {
                total += u64::from(overlap_end - overlap_start);
            }
        }
        u32::try_from(total).unwrap_or(u32::MAX)
    }

    /// Return the total free block count.
    fn free_total(&self) -> u64 {
        self.free
            .values()
            .zip(self.free.keys())
            .map(|(&end, &start)| u64::from(end - start))
            .sum()
    }
}

/// Build one ext4 image by mutation operations.
pub struct Writer<S: BlockStorage> {
    storage: S,
    geometry: Geometry,
    uuid: [u8; 16],
    nodes: BTreeMap<u32, Node>,
    paths: BTreeMap<Vec<Vec<u8>>, u32>,
    next_inode: u32,
    allocator: Allocator,
    root_block: u32,
    lost_found_block: u32,
    finished: bool,
}

impl<S: BlockStorage> std::fmt::Debug for Writer<S> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Writer")
            .field("geometry", &self.geometry)
            .field("uuid", &self.uuid)
            .field("next_inode", &self.next_inode)
            .field("finished", &self.finished)
            .field("node_count", &self.nodes.len())
            .field("path_count", &self.paths.len())
            .finish_non_exhaustive()
    }
}

/// Pack hashed entries into leaf blocks without splitting a hash run.
///
/// Entries arrive sorted by `(hash, name)`. A leaf break happens only
/// before a run of equal hashes begins, so no two leaves share a
/// start hash. The result is `None` when one same-hash run alone
/// exceeds one leaf block. The caller then falls back to a linear
/// directory for the whole directory.
fn pack_dx_leaves(
    hashed: &[(u32, DirEntry)],
    block_size: usize,
) -> Option<(Vec<Vec<DirEntry>>, Vec<u32>)> {
    let mut runs: Vec<(u32, Vec<DirEntry>, usize)> = Vec::new();
    for (hash, entry) in hashed {
        let len = record_len(entry.name().len());
        match runs.last_mut() {
            Some((run_hash, entries, total_len)) if *run_hash == *hash => {
                entries.push(entry.clone());
                *total_len += len;
            }
            _ => runs.push((*hash, vec![entry.clone()], len)),
        }
    }
    if runs
        .iter()
        .any(|(_hash, _entries, total_len)| *total_len > block_size)
    {
        return None;
    }
    let mut leaf_entries: Vec<Vec<DirEntry>> = vec![Vec::new()];
    let mut leaf_hashes: Vec<u32> = Vec::new();
    let mut current_len = 0_usize;
    let mut current_hash = 0_u32;
    for (hash, entries, total_len) in runs {
        if leaf_entries.last().is_some_and(|leaf| !leaf.is_empty())
            && current_len + total_len > block_size
        {
            leaf_hashes.push(current_hash);
            leaf_entries.push(Vec::new());
            current_len = 0;
        }
        if leaf_entries.last().is_some_and(|leaf| leaf.is_empty()) {
            current_hash = hash;
        }
        if let Some(leaf) = leaf_entries.last_mut() {
            leaf.extend(entries);
        }
        current_len += total_len;
    }
    leaf_hashes.push(current_hash);
    Some((leaf_entries, leaf_hashes))
}

impl<S: BlockStorage> Writer<S> {
    /// Format an empty image and open it for mutation.
    ///
    /// # Errors
    ///
    /// Returns a [`FormatError`] variant when formatting fails.
    /// Returns [`WriteError::OutOfSpace`] when no block is free for the
    /// reserved root blocks.
    pub fn create(
        mut storage: S,
        geometry: Geometry,
        uuid: [u8; 16],
    ) -> std::result::Result<Self, WriteError> {
        crate::format::format_image(&mut storage, &geometry, uuid)?;
        let mut allocator = Allocator::new(&geometry);
        let root_block = allocator.alloc()?;
        let lost_found_block = allocator.alloc()?;

        let mut nodes = BTreeMap::new();
        nodes.insert(
            ROOT_INODE,
            Node {
                kind: Kind::Directory {
                    entries: BTreeMap::from([(b"lost+found".to_vec(), FIRST_INODE)]),
                },
                meta: Meta::new(0o755),
            },
        );
        nodes.insert(
            FIRST_INODE,
            Node {
                kind: Kind::Directory {
                    entries: BTreeMap::new(),
                },
                meta: Meta::new(0o700),
            },
        );
        let mut paths = BTreeMap::new();
        paths.insert(Vec::new(), ROOT_INODE);
        paths.insert(vec![b"lost+found".to_vec()], FIRST_INODE);

        Ok(Self {
            storage,
            geometry,
            uuid,
            nodes,
            paths,
            next_inode: FIRST_INODE + 1,
            allocator,
            root_block,
            lost_found_block,
            finished: false,
        })
    }

    /// Create one directory or update an existing directory.
    ///
    /// An existing non-directory is removed first.
    /// Missing parent directories are created.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::InvalidPath`] when the path is not valid.
    /// Returns [`WriteError::UnsupportedXattr`] when a name is not supported.
    /// Returns [`WriteError::OutOfInodes`] when no inode is free.
    pub fn mkdir(&mut self, path: &[u8], meta: Meta) -> std::result::Result<u32, WriteError> {
        self.finished = false;
        validate_meta(&meta)?;
        let components = normalize_path(path)?;
        let display = display_path(path);
        if components.is_empty() {
            if let Some(node) = self.nodes.get_mut(&ROOT_INODE) {
                node.meta = meta;
            }
            return Ok(ROOT_INODE);
        }
        let replacement = if let Some(number) = self.lookup(&components) {
            let is_dir = matches!(
                self.nodes.get(&number).map(|node| &node.kind),
                Some(Kind::Directory { .. })
            );
            if is_dir {
                if let Some(node) = self.nodes.get_mut(&number) {
                    node.meta = meta;
                }
                return Ok(number);
            }
            let replacement = self.alloc_inode()?;
            self.remove_subtree(&components, &display)?;
            Some(replacement)
        } else {
            None
        };
        let number = match replacement {
            Some(number) => number,
            None => self.alloc_inode()?,
        };
        self.ensure_parents(&components, &display)?;
        self.nodes.insert(
            number,
            Node {
                kind: Kind::Directory {
                    entries: BTreeMap::new(),
                },
                meta,
            },
        );
        self.insert_path(&components, number);
        Ok(number)
    }

    /// Create or truncate one regular file for streaming writes.
    ///
    /// An existing regular file keeps its inode and loses its data.
    /// An existing non-regular node is removed first.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::InvalidPath`] when the path is not valid.
    /// Returns [`WriteError::UnsupportedXattr`] when a name is not supported.
    /// Returns [`WriteError::OutOfInodes`] when no inode is free.
    pub fn create_file(
        &mut self,
        path: &[u8],
        meta: Meta,
    ) -> std::result::Result<FileWriter<'_, S>, WriteError> {
        self.finished = false;
        validate_meta(&meta)?;
        let components = normalize_path(path)?;
        let display = display_path(path);
        if components.is_empty() {
            return Err(WriteError::InvalidPath(display));
        }
        let number = if let Some(existing) = self.lookup(&components) {
            let is_regular = matches!(
                self.nodes.get(&existing).map(|node| &node.kind),
                Some(Kind::Regular { .. })
            );
            if is_regular {
                let old_runs = match self.nodes.get_mut(&existing) {
                    Some(Node {
                        kind:
                            Kind::Regular {
                                extents,
                                size,
                                head,
                            },
                        meta: node_meta,
                    }) => {
                        let runs = std::mem::take(extents);
                        *size = 0;
                        head.clear();
                        *node_meta = meta;
                        runs
                    }
                    _ => Vec::new(),
                };
                for run in old_runs {
                    self.allocator.free_run(run.start, run.blocks);
                }
                existing
            } else {
                let number = self.alloc_inode()?;
                self.remove_subtree(&components, &display)?;
                self.create_regular(&components, &display, meta, number)?
            }
        } else {
            let number = self.alloc_inode()?;
            self.create_regular(&components, &display, meta, number)?
        };
        let block_bytes = self.geometry.block_size().bytes() as usize;
        Ok(FileWriter {
            writer: self,
            inode: number,
            logical_block: 0,
            buffer: vec![0; block_bytes],
            filled: 0,
            total_bytes: 0,
            finished: false,
        })
    }

    /// Create one regular node without streaming.
    fn create_regular(
        &mut self,
        components: &[Vec<u8>],
        display: &str,
        meta: Meta,
        number: u32,
    ) -> std::result::Result<u32, WriteError> {
        self.ensure_parents(components, display)?;
        self.nodes.insert(
            number,
            Node {
                kind: Kind::Regular {
                    extents: Vec::new(),
                    size: 0,
                    head: Vec::new(),
                },
                meta,
            },
        );
        self.insert_path(components, number);
        Ok(number)
    }

    /// Create one symbolic link.
    ///
    /// An existing node at the path is removed first.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::InvalidPath`] when the path is not valid.
    /// Returns [`ParseError::InvalidLength`] when the target is longer than
    /// one block.
    /// Returns [`WriteError::UnsupportedXattr`] when a name is not supported.
    /// Returns [`WriteError::OutOfInodes`] when no inode is free.
    pub fn symlink(
        &mut self,
        path: &[u8],
        target: &[u8],
        meta: Meta,
    ) -> std::result::Result<u32, WriteError> {
        self.finished = false;
        validate_meta(&meta)?;
        if target.len() > self.geometry.block_size().bytes() as usize {
            return Err(ParseError::InvalidLength {
                expected: self.geometry.block_size().bytes() as usize,
                actual: target.len(),
            }
            .into());
        }
        let components = normalize_path(path)?;
        let display = display_path(path);
        if components.is_empty() {
            return Err(WriteError::InvalidPath(display));
        }
        let number = self.alloc_inode()?;
        if self.lookup(&components).is_some() {
            self.remove_subtree(&components, &display)?;
        }
        self.ensure_parents(&components, &display)?;
        self.nodes.insert(
            number,
            Node {
                kind: Kind::SymbolicLink {
                    target: target.to_vec(),
                },
                meta,
            },
        );
        self.insert_path(&components, number);
        Ok(number)
    }

    /// Create one special node.
    ///
    /// The `rdev` value is a Linux device number from `makedev`.
    /// An existing node at the path is removed first.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::InvalidPath`] when the path is not valid.
    /// Returns [`WriteError::UnsupportedXattr`] when a name is not supported.
    /// Returns [`WriteError::OutOfInodes`] when no inode is free.
    pub fn create_special(
        &mut self,
        path: &[u8],
        kind: SpecialKind,
        rdev: u64,
        meta: Meta,
    ) -> std::result::Result<u32, WriteError> {
        self.finished = false;
        validate_meta(&meta)?;
        let components = normalize_path(path)?;
        let display = display_path(path);
        if components.is_empty() {
            return Err(WriteError::InvalidPath(display));
        }
        let number = self.alloc_inode()?;
        if self.lookup(&components).is_some() {
            self.remove_subtree(&components, &display)?;
        }
        self.ensure_parents(&components, &display)?;
        self.nodes.insert(
            number,
            Node {
                kind: Kind::Special { kind, rdev },
                meta,
            },
        );
        self.insert_path(&components, number);
        Ok(number)
    }

    /// List the child entries of one directory.
    ///
    /// The entries are in sorted order by name. Listing the root
    /// includes `lost+found`. Each entry carries its inode number
    /// and file type.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::InvalidPath`] when the path is not valid.
    /// Returns [`WriteError::NotFound`] when the path has no node.
    /// Returns [`WriteError::NotDirectory`] when the node is not a
    /// directory.
    pub fn list(&self, path: &[u8]) -> std::result::Result<Vec<DirEntry>, WriteError> {
        let components = normalize_path(path)?;
        let display = display_path(path);
        let Some(number) = self.lookup(&components) else {
            return Err(WriteError::NotFound(display));
        };
        match self.nodes.get(&number).map(|node| &node.kind) {
            Some(Kind::Directory { entries }) => {
                let mut result = Vec::with_capacity(entries.len());
                for (name, child) in entries {
                    let file_type = match self.nodes.get(child) {
                        Some(node) => file_type_of(&node.kind),
                        None => {
                            debug_assert!(
                                self.nodes.contains_key(child),
                                "directory entry child inode {child} has no node"
                            );
                            // A missing child is an internal
                            // inconsistency. The assertion above
                            // catches it in debug builds. In release
                            // builds, fall back to Unknown(0) so the
                            // entry is still listed without being
                            // mislabelled as a real kind.
                            DirFileType::Unknown(0)
                        }
                    };
                    result.push(DirEntry::try_new(*child, file_type, name.clone())?);
                }
                Ok(result)
            }
            _ => Err(WriteError::NotDirectory(number)),
        }
    }

    /// Create one hard link to an existing non-directory node.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::InvalidPath`] when a path is not valid.
    /// Returns [`WriteError::NotFound`] when the existing path has no node.
    /// Returns [`WriteError::AlreadyExists`] when the new path has a node.
    /// Returns [`WriteError::OutOfInodes`] when a missing parent
    /// directory cannot be created.
    pub fn link(
        &mut self,
        existing_path: &[u8],
        new_path: &[u8],
    ) -> std::result::Result<u32, WriteError> {
        self.finished = false;
        let existing = normalize_path(existing_path)?;
        let new = normalize_path(new_path)?;
        let existing_display = display_path(existing_path);
        let new_display = display_path(new_path);
        let Some(number) = self.lookup(&existing) else {
            return Err(WriteError::NotFound(existing_display));
        };
        let is_directory = matches!(
            self.nodes.get(&number).map(|node| &node.kind),
            Some(Kind::Directory { .. })
        );
        if is_directory {
            return Err(WriteError::InvalidPath(existing_display));
        }
        if new.is_empty() {
            return Err(WriteError::InvalidPath(new_display));
        }
        if self.lookup(&new).is_some() {
            return Err(WriteError::AlreadyExists(new_display));
        }
        self.ensure_parents(&new, &new_display)?;
        self.insert_path(&new, number);
        Ok(number)
    }

    /// Remove one non-directory node at one path.
    ///
    /// A hard-linked node survives while another path names it.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::InvalidPath`] when the path is not valid or
    /// names a directory.
    /// Returns [`WriteError::NotFound`] when the path has no node.
    pub fn unlink(&mut self, path: &[u8]) -> std::result::Result<(), WriteError> {
        self.finished = false;
        let components = normalize_path(path)?;
        let display = display_path(path);
        let Some(number) = self.lookup(&components) else {
            return Err(WriteError::NotFound(display));
        };
        if matches!(
            self.nodes.get(&number).map(|node| &node.kind),
            Some(Kind::Directory { .. })
        ) {
            return Err(WriteError::InvalidPath(display));
        }
        self.remove_subtree(&components, &display)
    }

    /// Remove one node and each node below it.
    ///
    /// A hard-linked node survives while a path outside the removed
    /// subtree names it.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::InvalidPath`] when the path is not valid or
    /// names the root directory.
    /// Returns [`WriteError::NotFound`] when the path has no node.
    pub fn remove(&mut self, path: &[u8]) -> std::result::Result<(), WriteError> {
        self.finished = false;
        let components = normalize_path(path)?;
        let display = display_path(path);
        self.remove_subtree(&components, &display)
    }

    /// Replace the metadata of one existing node.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::InvalidPath`] when the path is not valid.
    /// Returns [`WriteError::NotFound`] when the path has no node.
    /// Returns [`WriteError::UnsupportedXattr`] when a name is not supported.
    pub fn setattr(&mut self, path: &[u8], meta: Meta) -> std::result::Result<u32, WriteError> {
        self.finished = false;
        validate_meta(&meta)?;
        let components = normalize_path(path)?;
        let display = display_path(path);
        let Some(number) = self.lookup(&components) else {
            return Err(WriteError::NotFound(display));
        };
        if let Some(node) = self.nodes.get_mut(&number) {
            node.meta = meta;
        }
        Ok(number)
    }

    /// Materialise each remaining structure and finish the image.
    ///
    /// The method writes into the internal storage and leaves the
    /// writer usable. A successful finish is idempotent: a second
    /// call returns the same geometry without redoing the work. Any
    /// mutation after a successful finish clears the finished state,
    /// so call `finish` again after the last mutation. Recover the
    /// storage with [`Writer::into_storage`] after a successful
    /// finish.
    ///
    /// On error the allocator state and nodes from before the call
    /// are restored.
    /// Blocks written during the failed pass stay in storage as free
    /// blocks and are reused by a retry.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::OutOfSpace`] when no block is free.
    /// Returns [`ParseError::InvalidLength`] when a directory or
    /// extended attribute does not fit.
    /// Returns [`GeometryError::SizeTooLarge`] when a count cannot be
    /// encoded.
    /// Returns [`GeometryError::InvalidGroup`] when a group has no
    /// block range.
    /// Returns [`StorageError::Io`] when a storage operation fails.
    /// Returns a [`FormatError`] variant when the final metadata
    /// cannot be written.
    pub fn finish(&mut self) -> std::result::Result<Geometry, WriteError> {
        if self.finished {
            return Ok(self.geometry);
        }
        let saved_allocator = self.allocator.clone();
        let saved_nodes = self.nodes.clone();
        match self.finish_inner() {
            Ok(()) => {
                self.finished = true;
                Ok(self.geometry)
            }
            Err(error) => {
                self.allocator = saved_allocator;
                self.nodes = saved_nodes;
                self.finished = false;
                Err(error)
            }
        }
    }

    /// Recover the storage this writer owns.
    ///
    /// Call [`Writer::finish`] after the last mutation and before this
    /// method. Calling this method without a successful finish leaves
    /// the image incomplete.
    #[must_use]
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Materialise the image into the internal storage.
    fn finish_inner(&mut self) -> std::result::Result<(), WriteError> {
        let directory_runs = self.prepare_directories()?;
        let symlink_runs = self.prepare_symlinks()?;
        self.restore_extent_runs()?;
        let (xattrs, inline_heads) = self.prepare_xattrs()?;
        let snapshots = self.snapshots(&directory_runs, &symlink_runs, &inline_heads);
        let path_counts = self.path_counts();
        let dir_child_counts = self.dir_child_counts();

        for snapshot in &snapshots {
            let record = self.build_record(snapshot, &xattrs, &path_counts, &dir_child_counts)?;
            self.write_inode_record(snapshot.number, &record)?;
        }
        self.write_final_metadata(&snapshots)?;
        Ok(())
    }

    /// Allocate one block from the allocator.
    fn alloc_block(&mut self) -> std::result::Result<u32, WriteError> {
        self.allocator.alloc()
    }

    /// Write one full block by number.
    fn write_block(&mut self, block: u32, bytes: &[u8]) -> std::result::Result<(), WriteError> {
        let offset = u64::from(block) * u64::from(self.geometry.block_size().bytes());
        self.storage.write_at(offset, bytes)?;
        Ok(())
    }

    /// Allocate one inode number.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::OutOfInodes`] when no inode is free.
    fn alloc_inode(&mut self) -> std::result::Result<u32, WriteError> {
        if self.next_inode > self.geometry.inodes() {
            return Err(WriteError::OutOfInodes);
        }
        let number = self.next_inode;
        self.next_inode += 1;
        Ok(number)
    }

    /// Return the inode number at one normalized path.
    fn lookup(&self, components: &[Vec<u8>]) -> Option<u32> {
        self.paths.get(components).copied()
    }

    /// Insert one path and its parent directory entry.
    fn insert_path(&mut self, components: &[Vec<u8>], number: u32) {
        self.paths.insert(components.to_vec(), number);
        if components.is_empty() {
            return;
        }
        let parent = &components[..components.len() - 1];
        let name = components.last().cloned().unwrap_or_default();
        if let Some(parent_number) = self.lookup(parent)
            && let Some(Node {
                kind: Kind::Directory { entries },
                ..
            }) = self.nodes.get_mut(&parent_number)
        {
            entries.insert(name, number);
        }
    }

    /// Create each missing parent directory of one path.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::InvalidPath`] when a parent is not a directory.
    /// Returns [`WriteError::OutOfInodes`] when no inode is free.
    fn ensure_parents(
        &mut self,
        components: &[Vec<u8>],
        display: &str,
    ) -> std::result::Result<(), WriteError> {
        let mut prefix: Vec<Vec<u8>> = Vec::new();
        for part in &components[..components.len().saturating_sub(1)] {
            prefix.push(part.clone());
            match self.lookup(&prefix) {
                Some(number) => {
                    let is_directory = matches!(
                        self.nodes.get(&number).map(|node| &node.kind),
                        Some(Kind::Directory { .. })
                    );
                    if !is_directory {
                        return Err(WriteError::InvalidPath(display.to_owned()));
                    }
                }
                None => {
                    let number = self.alloc_inode()?;
                    self.nodes.insert(
                        number,
                        Node {
                            kind: Kind::Directory {
                                entries: BTreeMap::new(),
                            },
                            meta: Meta::new(0o755),
                        },
                    );
                    self.insert_path(&prefix.clone(), number);
                }
            }
        }
        Ok(())
    }

    /// Remove one subtree and free each unreferenced node in it.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::InvalidPath`] when the path names the root.
    /// Returns [`WriteError::NotFound`] when the path has no node.
    fn remove_subtree(
        &mut self,
        components: &[Vec<u8>],
        display: &str,
    ) -> std::result::Result<(), WriteError> {
        if components.is_empty() {
            return Err(WriteError::InvalidPath(display.to_owned()));
        }
        match self.lookup(components) {
            None => return Err(WriteError::NotFound(display.to_owned())),
            Some(FIRST_INODE) => {
                return Err(WriteError::InvalidPath(display.to_owned()));
            }
            Some(_) => {}
        }
        let subtree_paths: Vec<Vec<Vec<u8>>> = self
            .paths
            .keys()
            .filter(|path| path.as_slice().starts_with(components))
            .cloned()
            .collect();
        let mut subtree_inodes = BTreeSet::new();
        for path in &subtree_paths {
            if let Some(number) = self.paths.get(path) {
                subtree_inodes.insert(*number);
            }
        }
        for number in subtree_inodes {
            let remaining = self
                .paths
                .iter()
                .filter(|(path, candidate)| **candidate == number && !subtree_paths.contains(*path))
                .count();
            if remaining == 0
                && let Some(node) = self.nodes.remove(&number)
                && let Kind::Regular { extents, .. } = node.kind
            {
                for run in extents {
                    self.allocator.free_run(run.start, run.blocks);
                }
            }
        }
        self.paths
            .retain(|path, _| !path.as_slice().starts_with(components));
        let parent = &components[..components.len() - 1];
        if let Some(parent_number) = self.lookup(parent)
            && let Some(Node {
                kind: Kind::Directory { entries },
                ..
            }) = self.nodes.get_mut(&parent_number)
            && let Some(name) = components.last()
        {
            entries.remove(name);
        }
        Ok(())
    }

    /// Count the paths that name each inode.
    fn path_counts(&self) -> BTreeMap<u32, u32> {
        let mut counts = BTreeMap::new();
        for number in self.paths.values() {
            *counts.entry(*number).or_insert(0) += 1;
        }
        counts
    }

    /// Count the subdirectory entries of each directory inode.
    fn dir_child_counts(&self) -> BTreeMap<u32, u32> {
        let mut counts = BTreeMap::new();
        for (number, node) in &self.nodes {
            if let Kind::Directory { entries } = &node.kind {
                let mut count = 0_u32;
                for child in entries.values() {
                    if matches!(
                        self.nodes.get(child).map(|node| &node.kind),
                        Some(Kind::Directory { .. })
                    ) {
                        count += 1;
                    }
                }
                counts.insert(*number, count);
            }
        }
        counts
    }

    /// Write each directory block and return its runs by inode.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::OutOfSpace`] when no block is free.
    /// Returns [`ParseError::InvalidLength`] when a directory block cannot
    /// be built.
    /// Returns [`StorageError::Io`] when a storage operation fails.
    fn prepare_directories(
        &mut self,
    ) -> std::result::Result<BTreeMap<u32, PreparedDir>, WriteError> {
        let block_size = self.geometry.block_size().bytes() as usize;
        let dir_numbers: Vec<u32> = self
            .nodes
            .iter()
            .filter_map(|(number, node)| {
                matches!(node.kind, Kind::Directory { .. }).then_some(*number)
            })
            .collect();
        let mut result = BTreeMap::new();
        for dir_number in dir_numbers {
            let (parent_number, entries) = {
                let path = self
                    .paths
                    .iter()
                    .find(|(_, number)| **number == dir_number)
                    .map(|(path, _)| path.clone())
                    .unwrap_or_default();
                let parent_number = if path.is_empty() {
                    dir_number
                } else {
                    self.lookup(&path[..path.len() - 1]).unwrap_or(dir_number)
                };
                let mut entries = vec![
                    DirEntry::try_new(dir_number, DirFileType::Directory, b".".to_vec())?,
                    DirEntry::try_new(parent_number, DirFileType::Directory, b"..".to_vec())?,
                ];
                if let Some(Node {
                    kind: Kind::Directory { entries: children },
                    ..
                }) = self.nodes.get(&dir_number)
                {
                    for (name, child) in children {
                        let file_type = self
                            .nodes
                            .get(child)
                            .map_or(DirFileType::Regular, |node| file_type_of(&node.kind));
                        entries.push(DirEntry::try_new(*child, file_type, name.clone())?);
                    }
                }
                (parent_number, entries)
            };

            let reserved = match dir_number {
                ROOT_INODE => Some(self.root_block),
                FIRST_INODE => Some(self.lost_found_block),
                _ => None,
            };
            let children: Vec<DirEntry> = entries[2..].to_vec();
            if let Some(runs) = self.try_prepare_indexed(
                dir_number,
                parent_number,
                &children,
                block_size,
                reserved,
            )? {
                result.insert(
                    dir_number,
                    PreparedDir {
                        runs,
                        indexed: true,
                    },
                );
                continue;
            }

            let mut chunks: Vec<Vec<DirEntry>> = vec![Vec::new()];
            let mut current_len = 0_usize;
            for entry in entries {
                let len = record_len(entry.name().len());
                if !chunks.last().is_none_or(|chunk| chunk.is_empty())
                    && current_len + len > block_size
                {
                    chunks.push(Vec::new());
                    current_len = 0;
                }
                if let Some(chunk) = chunks.last_mut() {
                    chunk.push(entry);
                }
                current_len += len;
            }

            let mut runs: Vec<Run> = Vec::new();
            for (chunk_index, chunk) in chunks.iter().enumerate() {
                let block_number = if chunk_index == 0 {
                    match reserved {
                        Some(block) => block,
                        None => self.alloc_block()?,
                    }
                } else {
                    self.alloc_block()?
                };
                let bytes = build_entries_block(chunk, block_size)?;
                self.write_block(block_number, &bytes)?;
                push_run(
                    &mut runs,
                    Run {
                        logical: u32::try_from(chunk_index).unwrap_or(u32::MAX),
                        start: block_number,
                        blocks: 1,
                    },
                );
            }
            result.insert(
                dir_number,
                PreparedDir {
                    runs,
                    indexed: false,
                },
            );
        }
        Ok(result)
    }

    /// Prepare one indexed directory when it needs a second leaf block.
    ///
    /// The result is `None` for a directory that fits in one leaf block.
    /// The result is `None` for a directory too large for at most two
    /// indirect levels.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::OutOfSpace`] when no block is free.
    /// Returns [`ParseError::InvalidLength`] when a block cannot be built.
    /// Returns [`StorageError::Io`] when a storage operation fails.
    fn try_prepare_indexed(
        &mut self,
        dir_number: u32,
        parent_number: u32,
        children: &[DirEntry],
        block_size: usize,
        reserved: Option<u32>,
    ) -> std::result::Result<Option<Vec<Run>>, WriteError> {
        let mut hashed: Vec<(u32, DirEntry)> = children
            .iter()
            .map(|entry| (dir_hash(self.uuid, entry.name()), entry.clone()))
            .collect();
        hashed.sort_by(|left, right| {
            left.0
                .cmp(&right.0)
                .then_with(|| left.1.name().cmp(right.1.name()))
        });

        let Some((leaf_entries, leaf_hashes)) = pack_dx_leaves(&hashed, block_size) else {
            return Ok(None);
        };
        if leaf_entries.len() <= 1 {
            return Ok(None);
        }

        let root_capacity = (block_size - DX_ROOT_COUNTLIMIT_OFFSET) / DX_ENTRY_SIZE;
        let interior_capacity = (block_size - DX_NODE_COUNTLIMIT_OFFSET) / DX_ENTRY_SIZE;
        let leaf_count = leaf_entries.len();
        let levels = if leaf_count <= root_capacity {
            0_usize
        } else if leaf_count <= root_capacity * interior_capacity {
            1
        } else if leaf_count <= root_capacity * interior_capacity * interior_capacity {
            2
        } else {
            return Ok(None);
        };

        let mut level: Vec<DxNode> = leaf_entries
            .into_iter()
            .zip(leaf_hashes)
            .enumerate()
            .map(|(index, (entries, hash))| DxNode::Leaf {
                hash,
                logical: u32::try_from(index + 1).unwrap_or(u32::MAX),
                entries,
            })
            .collect();
        for _ in 0..levels {
            level = group_dx_nodes(level, interior_capacity);
        }
        let mut next_logical = u32::try_from(leaf_count + 1).unwrap_or(u32::MAX);
        assign_dx_logicals(&mut level, &mut next_logical);

        let root_pointers: Vec<(u32, u32)> = level
            .iter()
            .map(|node| (node.hash(), node.logical()))
            .collect();
        let mut blocks: Vec<(u32, Vec<u8>)> = vec![(
            0,
            build_dx_root(
                dir_number,
                parent_number,
                1,
                u8::try_from(levels).unwrap_or(u8::MAX),
                &root_pointers,
                block_size,
            )?,
        )];
        for node in &level {
            collect_dx_blocks(node, block_size, &mut blocks)?;
        }
        blocks.sort_by_key(|(logical, _bytes)| *logical);

        let mut runs = Vec::new();
        for (logical, bytes) in blocks {
            let physical = if logical == 0 {
                match reserved {
                    Some(block) => block,
                    None => self.alloc_block()?,
                }
            } else {
                self.alloc_block()?
            };
            self.write_block(physical, &bytes)?;
            push_run(
                &mut runs,
                Run {
                    logical,
                    start: physical,
                    blocks: 1,
                },
            );
        }
        Ok(Some(runs))
    }

    /// Write each slow symlink target and return its runs by inode.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::OutOfSpace`] when no block is free.
    /// Returns [`StorageError::Io`] when a storage operation fails.
    fn prepare_symlinks(&mut self) -> std::result::Result<BTreeMap<u32, Vec<Run>>, WriteError> {
        let block_size = self.geometry.block_size().bytes() as usize;
        let slow: Vec<(u32, Vec<u8>)> = self
            .nodes
            .iter()
            .filter_map(|(number, node)| match &node.kind {
                Kind::SymbolicLink { target } if target.len() >= BLOCK_FIELD_SIZE => {
                    Some((*number, target.clone()))
                }
                _ => None,
            })
            .collect();
        let mut result = BTreeMap::new();
        for (number, target) in slow {
            let count = target.len().div_ceil(block_size);
            let mut runs = Vec::new();
            for index in 0..count {
                let block_number = self.alloc_block()?;
                let mut bytes = vec![0_u8; block_size];
                let start = index * block_size;
                let end = (start + block_size).min(target.len());
                bytes[..end - start].copy_from_slice(&target[start..end]);
                self.write_block(block_number, &bytes)?;
                push_run(
                    &mut runs,
                    Run {
                        logical: u32::try_from(index).unwrap_or(u32::MAX),
                        start: block_number,
                        blocks: 1,
                    },
                );
            }
            result.insert(number, runs);
        }
        Ok(result)
    }

    /// Rebuild extent runs for inline-converted files from captured heads.
    ///
    /// A later finish can fall back to extents when a mutation (such
    /// as adding a large extended attribute) makes the combined set
    /// too large for the inline area.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::OutOfSpace`] when no block is free.
    /// Returns [`StorageError::Io`] when a storage operation fails.
    fn restore_extent_runs(&mut self) -> std::result::Result<(), WriteError> {
        let block_size = self.geometry.block_size().bytes() as usize;
        let targets: Vec<u32> = self
            .nodes
            .iter()
            .filter_map(|(number, node)| match &node.kind {
                Kind::Regular {
                    extents,
                    size,
                    head,
                } if extents.is_empty() && *size > 0 && head.len() as u64 == *size => Some(*number),
                _ => None,
            })
            .collect();
        for number in targets {
            let head = match self.nodes.get(&number).map(|node| &node.kind) {
                Some(Kind::Regular { head, .. }) => head.clone(),
                _ => continue,
            };
            let mut runs = Vec::new();
            for (index, chunk) in head.chunks(block_size).enumerate() {
                if chunk.iter().all(|byte| *byte == 0) {
                    continue;
                }
                let block = self.alloc_block()?;
                let mut bytes = vec![0_u8; block_size];
                bytes[..chunk.len()].copy_from_slice(chunk);
                self.write_block(block, &bytes)?;
                push_run(
                    &mut runs,
                    Run {
                        logical: u32::try_from(index).unwrap_or(u32::MAX),
                        start: block,
                        blocks: 1,
                    },
                );
            }
            if let Some(Node {
                kind: Kind::Regular { extents, .. },
                ..
            }) = self.nodes.get_mut(&number)
            {
                *extents = runs;
            }
        }
        Ok(())
    }

    /// Encode each node xattr set.
    /// The function stores each regular file larger than the inode
    /// block field as inline data if the remaining bytes fit in the
    /// inode extended attribute area.
    /// The function writes each external xattr block.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::OutOfSpace`] when no block is free.
    /// Returns [`ParseError::InvalidLength`] when one set needs more than
    /// one block.
    /// Returns [`StorageError::Io`] when a storage operation fails.
    fn prepare_xattrs(
        &mut self,
    ) -> std::result::Result<(PreparedXattrs, BTreeMap<u32, Vec<u8>>), WriteError> {
        let block_size = self.geometry.block_size().bytes() as usize;
        let inline_capacity = if self.geometry.inode_size().bytes() > 128 {
            self.geometry.inode_size().bytes() as usize - XATTR_AREA_OFFSET
        } else {
            0
        };
        let sets: Vec<XattrSet> = self
            .nodes
            .iter()
            .map(|(number, node)| {
                let regular = match &node.kind {
                    Kind::Regular { size, head, .. } => Some((*size, head.clone())),
                    _ => None,
                };
                (*number, node.meta.xattrs.clone(), regular)
            })
            .collect();
        let mut result = BTreeMap::new();
        let mut inline_heads: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        for (number, xattrs, regular) in sets {
            let mut inline_candidate: Option<(Vec<u8>, Vec<Xattr>)> = None;
            // Only files larger than the inode block field are
            // inlined. e2fsck requires a system.data entry on every
            // INLINE_DATA inode, so a file that fits in the block
            // field alone would need an empty system.data attribute.
            // Such files stay on extent trees instead.
            if let Some((size, head)) = &regular
                && *size > BLOCK_FIELD_SIZE as u64
                && head.len() as u64 == *size
            {
                let remainder = head[BLOCK_FIELD_SIZE..].to_vec();
                let mut combined = xattrs.clone();
                combined.push(Xattr::new(b"system.data".to_vec(), remainder));
                if xattr_needed(&combined, 4)? < inline_capacity {
                    let head_len = (*size).min(BLOCK_FIELD_SIZE as u64) as usize;
                    inline_candidate = Some((head[..head_len].to_vec(), combined));
                }
            }
            if let Some((head60, combined)) = inline_candidate {
                let bytes = encode_xattr_set(&combined, inline_capacity, 4)?;
                result.insert(number, (None, bytes));
                inline_heads.insert(number, head60);
                if let Some(Node {
                    kind: Kind::Regular { extents, .. },
                    ..
                }) = self.nodes.get_mut(&number)
                {
                    let runs = std::mem::take(extents);
                    for run in runs {
                        self.allocator.free_run(run.start, run.blocks);
                    }
                }
                continue;
            }
            if xattrs.is_empty() {
                result.insert(number, (None, vec![0_u8; inline_capacity]));
                continue;
            }
            if xattr_needed(&xattrs, 4)? < inline_capacity {
                let bytes = encode_xattr_set(&xattrs, inline_capacity, 4)?;
                result.insert(number, (None, bytes));
                continue;
            }
            let needed = xattr_needed(&xattrs, 32)?;
            if needed >= block_size {
                return Err(ParseError::InvalidLength {
                    expected: block_size,
                    actual: needed,
                }
                .into());
            }
            let block_number = self.alloc_block()?;
            let mut bytes = encode_xattr_set(&xattrs, block_size, 32)?;
            write_u32(&mut bytes, 0, INLINE_XATTR_MAGIC);
            write_u32(&mut bytes, 4, 1);
            write_u32(&mut bytes, 8, 1);
            self.write_block(block_number, &bytes)?;
            result.insert(number, (Some(block_number), vec![0_u8; inline_capacity]));
        }
        Ok((result, inline_heads))
    }

    /// Snapshot each node for the finish pass.
    fn snapshots(
        &self,
        directory_runs: &BTreeMap<u32, PreparedDir>,
        symlink_runs: &BTreeMap<u32, Vec<Run>>,
        inline_heads: &BTreeMap<u32, Vec<u8>>,
    ) -> Vec<FinishNode> {
        let mut snapshots = Vec::new();
        for (number, node) in &self.nodes {
            let kind = match &node.kind {
                Kind::Directory { .. } => {
                    let prepared = directory_runs.get(number);
                    FinishKind::Directory {
                        runs: prepared.map_or_else(Vec::new, |prepared| prepared.runs.clone()),
                        indexed: prepared.is_some_and(|prepared| prepared.indexed),
                    }
                }
                Kind::Regular { extents, size, .. } => FinishKind::Regular {
                    runs: extents.clone(),
                    size: *size,
                    inline_head: inline_heads.get(number).cloned(),
                },
                Kind::SymbolicLink { target } => {
                    if target.len() < BLOCK_FIELD_SIZE {
                        FinishKind::FastSymlink {
                            target: target.clone(),
                        }
                    } else {
                        FinishKind::SlowSymlink {
                            runs: symlink_runs.get(number).cloned().unwrap_or_default(),
                            size: target.len() as u64,
                        }
                    }
                }
                Kind::Special { kind, rdev } => FinishKind::Special {
                    kind: *kind,
                    rdev: *rdev,
                },
            };
            snapshots.push(FinishNode {
                number: *number,
                meta: node.meta.clone(),
                kind,
            });
        }
        snapshots
    }

    /// Build one inode record for one snapshot node.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::OutOfSpace`] when no block is free.
    /// Returns [`StorageError::Io`] when a storage operation fails.
    fn build_record(
        &mut self,
        snapshot: &FinishNode,
        xattrs: &PreparedXattrs,
        path_counts: &BTreeMap<u32, u32>,
        dir_child_counts: &BTreeMap<u32, u32>,
    ) -> std::result::Result<Inode, WriteError> {
        let (mode_type, size, links_count, area, mut blocks_count) = match &snapshot.kind {
            FinishKind::Directory { runs, .. } => {
                let (area, index_blocks) = self.build_extent_tree(runs)?;
                let data_blocks: u64 = runs.iter().map(|run| u64::from(run.blocks)).sum();
                let dir_blocks = data_blocks + index_blocks;
                (
                    MODE_DIRECTORY,
                    dir_blocks * u64::from(self.geometry.block_size().bytes()),
                    2 + dir_child_counts.get(&snapshot.number).copied().unwrap_or(0),
                    area,
                    dir_blocks * u64::from(self.geometry.block_size().bytes() / 512),
                )
            }
            FinishKind::Regular {
                runs,
                size,
                inline_head,
            } => {
                if let Some(head) = inline_head {
                    let mut area = [0_u8; BLOCK_FIELD_SIZE];
                    area[..head.len()].copy_from_slice(head);
                    (
                        MODE_REGULAR_FILE,
                        *size,
                        path_counts.get(&snapshot.number).copied().unwrap_or(1),
                        area,
                        0,
                    )
                } else {
                    let (area, index_blocks) = self.build_extent_tree(runs)?;
                    let data_blocks: u64 = runs.iter().map(|run| u64::from(run.blocks)).sum();
                    (
                        MODE_REGULAR_FILE,
                        *size,
                        path_counts.get(&snapshot.number).copied().unwrap_or(1),
                        area,
                        (data_blocks + index_blocks)
                            * u64::from(self.geometry.block_size().bytes() / 512),
                    )
                }
            }
            FinishKind::FastSymlink { target } => {
                let mut area = [0_u8; BLOCK_FIELD_SIZE];
                area[..target.len()].copy_from_slice(target);
                (
                    MODE_SYMBOLIC_LINK,
                    target.len() as u64,
                    path_counts.get(&snapshot.number).copied().unwrap_or(1),
                    area,
                    0,
                )
            }
            FinishKind::SlowSymlink { runs, size } => {
                let (area, index_blocks) = self.build_extent_tree(runs)?;
                let data_blocks: u64 = runs.iter().map(|run| u64::from(run.blocks)).sum();
                (
                    MODE_SYMBOLIC_LINK,
                    *size,
                    path_counts.get(&snapshot.number).copied().unwrap_or(1),
                    area,
                    (data_blocks + index_blocks)
                        * u64::from(self.geometry.block_size().bytes() / 512),
                )
            }
            FinishKind::Special { kind, rdev } => {
                let mut area = [0_u8; BLOCK_FIELD_SIZE];
                area[0..4].copy_from_slice(&encode_device(*rdev).to_le_bytes());
                (
                    kind.mode_bits(),
                    0,
                    path_counts.get(&snapshot.number).copied().unwrap_or(1),
                    area,
                    0,
                )
            }
        };

        let mut inode = Inode::new(self.geometry.inode_size());
        inode.set_mode(mode_type | (snapshot.meta.mode & MODE_PERMISSIONS_MASK));
        inode.set_uid(snapshot.meta.uid);
        inode.set_gid(snapshot.meta.gid);
        inode.set_size(size);
        let encoded = encode_extra_time(snapshot.meta.mtime_seconds, snapshot.meta.mtime_nanos)?;
        let raw = encoded.raw_seconds;
        let extra = encoded.extra;
        inode.set_atime(raw);
        inode.set_ctime(raw);
        inode.set_mtime(raw);
        inode.set_dtime(0);
        inode.set_links_count(u16::try_from(links_count).unwrap_or(u16::MAX));
        if matches!(xattrs.get(&snapshot.number), Some((Some(_), _))) {
            blocks_count += u64::from(self.geometry.block_size().bytes() / 512);
        }
        inode.try_set_blocks_count(blocks_count)?;
        let mut flags = match &snapshot.kind {
            FinishKind::Regular {
                inline_head: Some(_),
                ..
            } => INODE_FLAG_INLINE_DATA,
            FinishKind::Directory { .. }
            | FinishKind::Regular { .. }
            | FinishKind::SlowSymlink { .. } => INODE_FLAG_EXTENTS,
            _ => 0,
        };
        if matches!(snapshot.kind, FinishKind::Directory { indexed: true, .. }) {
            flags |= INODE_FLAG_INDEX;
        }
        inode.set_flags(flags);
        inode.block_mut().copy_from_slice(&area);
        if self.geometry.inode_size().bytes() > 128 {
            inode.try_set_extra_isize(32)?;
            inode.try_set_atime_extra(extra)?;
            inode.try_set_ctime_extra(extra)?;
            inode.try_set_mtime_extra(extra)?;
        }
        if let Some((xattr_block, inline)) = xattrs.get(&snapshot.number) {
            inode.try_set_xattr_block(u64::from(xattr_block.unwrap_or(0)))?;
            let area_mut = inode.xattr_area_mut();
            let end = inline.len().min(area_mut.len());
            area_mut[..end].copy_from_slice(&inline[..end]);
        }
        Ok(inode)
    }

    /// Build one extent tree and write each index block.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::OutOfSpace`] when no block is free.
    /// Returns [`StorageError::Io`] when a storage operation fails.
    fn build_extent_tree(
        &mut self,
        runs: &[Run],
    ) -> std::result::Result<([u8; BLOCK_FIELD_SIZE], u64), WriteError> {
        let mut leaves: Vec<ExtentLeaf> = Vec::new();
        for run in runs {
            let mut remaining = run.blocks;
            let mut logical = run.logical;
            let mut done = 0_u32;
            while remaining > 0 {
                let count = remaining.min(32768);
                leaves.push(ExtentLeaf::try_new(
                    logical,
                    u16::try_from(count).unwrap_or(u16::MAX),
                    u64::from(run.start) + u64::from(done),
                )?);
                logical += count;
                remaining -= count;
                done += count;
            }
        }

        let mut area = [0_u8; BLOCK_FIELD_SIZE];
        if leaves.len() <= 4 {
            ExtentHeader::try_new(u16::try_from(leaves.len()).unwrap_or(u16::MAX), 4, 0, 0)?
                .write_to(&mut area)?;
            for (index, leaf) in leaves.iter().enumerate() {
                leaf.write_to(&mut area[HEADER_SIZE + index * LEAF_SIZE..])?;
            }
            return Ok((area, 0));
        }

        #[derive(Clone, Copy)]
        enum Entry {
            Leaf(ExtentLeaf),
            Index(ExtentIndex),
        }
        impl Entry {
            fn logical_block(self) -> u32 {
                match self {
                    Self::Leaf(leaf) => leaf.logical_block(),
                    Self::Index(index) => index.logical_block(),
                }
            }
        }

        let mut current: Vec<Entry> = leaves.into_iter().map(Entry::Leaf).collect();
        let mut depth = 0_u16;
        let mut index_blocks = 0_u64;
        let block_size = self.geometry.block_size().bytes() as usize;
        loop {
            let capacity = (block_size - HEADER_SIZE) / LEAF_SIZE;
            let mut next: Vec<Entry> = Vec::new();
            for chunk in current.chunks(capacity) {
                let block_number = self.alloc_block()?;
                index_blocks += 1;
                let mut bytes = vec![0_u8; block_size];
                ExtentHeader::try_new(
                    u16::try_from(chunk.len()).unwrap_or(u16::MAX),
                    u16::try_from(capacity).unwrap_or(u16::MAX),
                    depth,
                    0,
                )?
                .write_to(&mut bytes)?;
                for (position, entry) in chunk.iter().enumerate() {
                    match entry {
                        Entry::Leaf(leaf) => {
                            leaf.write_to(&mut bytes[HEADER_SIZE + position * LEAF_SIZE..])?
                        }
                        Entry::Index(extent_index) => extent_index
                            .write_to(&mut bytes[HEADER_SIZE + position * INDEX_SIZE..])?,
                    }
                }
                self.write_block(block_number, &bytes)?;
                next.push(Entry::Index(ExtentIndex::try_new(
                    chunk.first().map_or(0, |entry| entry.logical_block()),
                    u64::from(block_number),
                )?));
            }
            depth += 1;
            if next.len() <= 4 {
                ExtentHeader::try_new(u16::try_from(next.len()).unwrap_or(u16::MAX), 4, depth, 0)?
                    .write_to(&mut area)?;
                for (index, entry) in next.iter().enumerate() {
                    if let Entry::Index(extent_index) = entry {
                        extent_index.write_to(&mut area[HEADER_SIZE + index * INDEX_SIZE..])?;
                    }
                }
                return Ok((area, index_blocks));
            }
            current = next;
        }
    }

    /// Write one inode record at its table position.
    fn write_inode_record(
        &mut self,
        number: u32,
        inode: &Inode,
    ) -> std::result::Result<(), WriteError> {
        let group = (number - 1) / self.geometry.inodes_per_group();
        let index = (number - 1) % self.geometry.inodes_per_group();
        let offset = u64::from(self.geometry.inode_table_block(group)?)
            * u64::from(self.geometry.block_size().bytes())
            + u64::from(index) * u64::from(self.geometry.inode_size().bytes());
        self.storage.write_at(offset, inode.as_bytes())?;
        Ok(())
    }

    /// Write the final superblocks, descriptors, and bitmaps.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] when a storage operation fails.
    /// Returns [`GeometryError::SizeTooLarge`] when a count cannot be encoded.
    /// Returns [`GeometryError::InvalidGroup`] when a group has no block range.
    fn write_final_metadata(
        &mut self,
        snapshots: &[FinishNode],
    ) -> std::result::Result<(), WriteError> {
        let geometry = self.geometry;
        let used_inodes: BTreeSet<u32> = (1..=10).chain(self.nodes.keys().copied()).collect();
        let free_inodes_total = u64::from(geometry.inodes())
            - u64::from(u32::try_from(used_inodes.len()).unwrap_or(u32::MAX));

        let primary = primary_superblock(
            &geometry,
            self.uuid,
            self.allocator.free_total(),
            free_inodes_total,
        )?;
        write_superblocks(&mut self.storage, &geometry, &primary)?;

        let mut descriptors = Vec::with_capacity(geometry.groups() as usize);
        for group in 0..geometry.groups() {
            let used_in_group = used_inodes
                .iter()
                .filter(|&&number| (number - 1) / geometry.inodes_per_group() == group)
                .count();
            let dirs_in_group = snapshots
                .iter()
                .filter(|snap| {
                    matches!(snap.kind, FinishKind::Directory { .. })
                        && (snap.number - 1) / geometry.inodes_per_group() == group
                })
                .count();
            descriptors.push(build_descriptor(
                &geometry,
                group,
                self.allocator.free_in_group(&geometry, group),
                geometry.inodes_per_group() - used_in_group as u32,
                u32::try_from(dirs_in_group).unwrap_or(u32::MAX),
            )?);
        }
        write_descriptors(&mut self.storage, &geometry, &descriptors)?;

        let block_bytes = geometry.block_size().bytes() as usize;
        for group in 0..geometry.groups() {
            let mut block_bitmap = vec![0_u8; block_bytes];
            let mut inode_bitmap = vec![0_u8; block_bytes];
            let start_block = geometry.group_start_block(group)?;
            let valid = geometry.blocks_in_group(group)?;
            for bit in 0..geometry.blocks_per_group() as usize {
                set_bitmap_bit(&mut block_bitmap, bit);
            }
            for (&range_start, &range_end) in &self.allocator.free {
                let overlap_start = range_start.max(start_block);
                let overlap_end = range_end.min(start_block + valid);
                if overlap_start < overlap_end {
                    for block in overlap_start..overlap_end {
                        clear_bitmap_bit(&mut block_bitmap, (block - start_block) as usize);
                    }
                }
            }
            for &number in &used_inodes {
                if (number - 1) / geometry.inodes_per_group() == group {
                    set_bitmap_bit(
                        &mut inode_bitmap,
                        ((number - 1) % geometry.inodes_per_group()) as usize,
                    );
                }
            }
            for bit in geometry.inodes_per_group() as usize..block_bytes * 8 {
                set_bitmap_bit(&mut inode_bitmap, bit);
            }
            let block_offset = u64::from(geometry.block_bitmap_block(group)?)
                * u64::from(geometry.block_size().bytes());
            self.storage.write_at(block_offset, &block_bitmap)?;
            let inode_offset = u64::from(geometry.inode_bitmap_block(group)?)
                * u64::from(geometry.block_size().bytes());
            self.storage.write_at(inode_offset, &inode_bitmap)?;
        }
        Ok(())
    }
}

/// Prepared xattr data by inode number.
type PreparedXattrs = BTreeMap<u32, (Option<u32>, Vec<u8>)>;

/// One xattr set with optional regular-file data by inode number.
type XattrSet = (u32, Vec<Xattr>, Option<(u64, Vec<u8>)>);

/// One prepared directory from the finish pass.
struct PreparedDir {
    runs: Vec<Run>,
    indexed: bool,
}

/// One hash-tree node under construction.
#[derive(Clone)]
enum DxNode {
    Leaf {
        hash: u32,
        logical: u32,
        entries: Vec<DirEntry>,
    },
    Interior {
        hash: u32,
        logical: u32,
        children: Vec<DxNode>,
    },
}

impl DxNode {
    /// Return the start hash of the node.
    fn hash(&self) -> u32 {
        match self {
            Self::Leaf { hash, .. } | Self::Interior { hash, .. } => *hash,
        }
    }

    /// Return the logical block number of the node.
    fn logical(&self) -> u32 {
        match self {
            Self::Leaf { logical, .. } | Self::Interior { logical, .. } => *logical,
        }
    }
}

/// Group hash-tree nodes into interior nodes.
fn group_dx_nodes(nodes: Vec<DxNode>, capacity: usize) -> Vec<DxNode> {
    nodes
        .into_iter()
        .collect::<Vec<_>>()
        .chunks(capacity)
        .map(|chunk| DxNode::Interior {
            hash: chunk.first().map_or(0, DxNode::hash),
            logical: 0,
            children: chunk.to_vec(),
        })
        .collect()
}

/// Assign logical block numbers to interior nodes in preorder.
fn assign_dx_logicals(nodes: &mut [DxNode], next: &mut u32) {
    for node in nodes {
        if let DxNode::Interior {
            logical, children, ..
        } = node
        {
            *logical = *next;
            *next += 1;
            assign_dx_logicals(children, next);
        }
    }
}

/// Collect each hash-tree block by logical block number.
fn collect_dx_blocks(
    node: &DxNode,
    block_size: usize,
    blocks: &mut Vec<(u32, Vec<u8>)>,
) -> std::result::Result<(), WriteError> {
    match node {
        DxNode::Leaf {
            logical, entries, ..
        } => {
            blocks.push((*logical, build_entries_block(entries, block_size)?));
            Ok(())
        }
        DxNode::Interior {
            logical, children, ..
        } => {
            let pointers: Vec<(u32, u32)> = children
                .iter()
                .map(|child| (child.hash(), child.logical()))
                .collect();
            blocks.push((*logical, build_dx_node(&pointers, block_size)?));
            for child in children {
                collect_dx_blocks(child, block_size, blocks)?;
            }
            Ok(())
        }
    }
}

/// Return the unsigned half-MD4 hash of one directory name.
fn dir_hash(seed: [u8; 16], name: &[u8]) -> u32 {
    fn f(x: u32, y: u32, z: u32) -> u32 {
        z ^ (x & (y ^ z))
    }
    fn g(x: u32, y: u32, z: u32) -> u32 {
        (x & y).wrapping_add((x ^ y) & z)
    }
    fn h(x: u32, y: u32, z: u32) -> u32 {
        x ^ y ^ z
    }
    fn round(
        a: &mut u32,
        b: u32,
        c: u32,
        d: u32,
        x: u32,
        shift: u32,
        function: fn(u32, u32, u32) -> u32,
    ) {
        *a = a
            .wrapping_add(function(b, c, d))
            .wrapping_add(x)
            .rotate_left(shift);
    }
    fn transform(buf: &mut [u32; 4], input: &[u32; 8]) {
        let (mut a, mut b, mut c, mut d) = (buf[0], buf[1], buf[2], buf[3]);
        // Round 1
        round(&mut a, b, c, d, input[0], 3, f);
        round(&mut d, a, b, c, input[1], 7, f);
        round(&mut c, d, a, b, input[2], 11, f);
        round(&mut b, c, d, a, input[3], 19, f);
        round(&mut a, b, c, d, input[4], 3, f);
        round(&mut d, a, b, c, input[5], 7, f);
        round(&mut c, d, a, b, input[6], 11, f);
        round(&mut b, c, d, a, input[7], 19, f);
        // Round 2
        round(&mut a, b, c, d, input[1].wrapping_add(0x5A82_7999), 3, g);
        round(&mut d, a, b, c, input[3].wrapping_add(0x5A82_7999), 5, g);
        round(&mut c, d, a, b, input[5].wrapping_add(0x5A82_7999), 9, g);
        round(&mut b, c, d, a, input[7].wrapping_add(0x5A82_7999), 13, g);
        round(&mut a, b, c, d, input[0].wrapping_add(0x5A82_7999), 3, g);
        round(&mut d, a, b, c, input[2].wrapping_add(0x5A82_7999), 5, g);
        round(&mut c, d, a, b, input[4].wrapping_add(0x5A82_7999), 9, g);
        round(&mut b, c, d, a, input[6].wrapping_add(0x5A82_7999), 13, g);
        // Round 3
        round(&mut a, b, c, d, input[3].wrapping_add(0x6ED9_EBA1), 3, h);
        round(&mut d, a, b, c, input[7].wrapping_add(0x6ED9_EBA1), 9, h);
        round(&mut c, d, a, b, input[2].wrapping_add(0x6ED9_EBA1), 11, h);
        round(&mut b, c, d, a, input[6].wrapping_add(0x6ED9_EBA1), 15, h);
        round(&mut a, b, c, d, input[1].wrapping_add(0x6ED9_EBA1), 3, h);
        round(&mut d, a, b, c, input[5].wrapping_add(0x6ED9_EBA1), 9, h);
        round(&mut c, d, a, b, input[0].wrapping_add(0x6ED9_EBA1), 11, h);
        round(&mut b, c, d, a, input[4].wrapping_add(0x6ED9_EBA1), 15, h);
        buf[0] = buf[0].wrapping_add(a);
        buf[1] = buf[1].wrapping_add(b);
        buf[2] = buf[2].wrapping_add(c);
        buf[3] = buf[3].wrapping_add(d);
    }
    fn str2hashbuf(bytes: &[u8], remaining: usize, buf: &mut [u32; 8]) {
        let length = u32::try_from(remaining).unwrap_or(u32::MAX);
        let mut pad = length | (length << 8);
        pad |= pad << 16;
        let mut value = pad;
        let mut slot = 0_usize;
        let mut slots_left = 8_usize;
        for (index, byte) in bytes.iter().take(32).enumerate() {
            value = u32::from(*byte).wrapping_add(value << 8);
            if index % 4 == 3 {
                buf[slot] = value;
                slot += 1;
                value = pad;
                slots_left -= 1;
            }
        }
        if slots_left > 0 {
            buf[slot] = value;
            slot += 1;
            slots_left -= 1;
            while slots_left > 0 {
                buf[slot] = pad;
                slot += 1;
                slots_left -= 1;
            }
        }
    }

    let mut buf = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476];
    if seed.iter().any(|byte| *byte != 0) {
        for (index, word) in buf.iter_mut().enumerate() {
            let start = index * 4;
            *word = u32::from_le_bytes([
                seed[start],
                seed[start + 1],
                seed[start + 2],
                seed[start + 3],
            ]);
        }
    }
    let mut offset = 0_usize;
    while offset < name.len() {
        let end = (offset + 32).min(name.len());
        let mut input = [0_u32; 8];
        str2hashbuf(&name[offset..end], name.len() - offset, &mut input);
        transform(&mut buf, &input);
        offset += 32;
    }
    buf[1] & !1
}

/// One snapshot node for the finish pass.
struct FinishNode {
    number: u32,
    meta: Meta,
    kind: FinishKind,
}

/// The finish-pass form of one node kind.
enum FinishKind {
    Directory {
        runs: Vec<Run>,
        indexed: bool,
    },
    Regular {
        runs: Vec<Run>,
        size: u64,
        inline_head: Option<Vec<u8>>,
    },
    FastSymlink {
        target: Vec<u8>,
    },
    SlowSymlink {
        runs: Vec<Run>,
        size: u64,
    },
    Special {
        kind: SpecialKind,
        rdev: u64,
    },
}

/// Append one run, coalescing with the last run when contiguous.
fn push_run(runs: &mut Vec<Run>, run: Run) {
    if let Some(last) = runs.last_mut()
        && last.logical + last.blocks == run.logical
        && last.start + last.blocks == run.start
    {
        last.blocks += run.blocks;
        return;
    }
    runs.push(run);
}

/// Encode one Linux `dev_t` value for an inode device field.
fn encode_device(rdev: u64) -> u32 {
    let major = (((rdev >> 8) & 0xFFF) | ((rdev >> 32) & !0xFFF_u64)) as u32;
    let minor = ((rdev & 0xFF) | ((rdev >> 12) & 0xFFF)) as u32;
    (minor & 0xFF) | (major << 8) | ((minor & !0xFF) << 12)
}

/// Return the directory entry file type for one node kind.
#[must_use]
fn file_type_of(kind: &Kind) -> DirFileType {
    match kind {
        Kind::Directory { .. } => DirFileType::Directory,
        Kind::Regular { .. } => DirFileType::Regular,
        Kind::SymbolicLink { .. } => DirFileType::SymbolicLink,
        Kind::Special { kind, .. } => kind.file_type(),
    }
}

/// Normalize one guest path into components.
fn normalize_path(path: &[u8]) -> std::result::Result<Vec<Vec<u8>>, WriteError> {
    let display = display_path(path);
    let mut components = Vec::new();
    for part in path.split(|byte| *byte == b'/') {
        if part.is_empty() || part == b"." {
            continue;
        }
        if part == b".." || part.contains(&0) || part.len() > 255 {
            return Err(WriteError::InvalidPath(display));
        }
        components.push(part.to_vec());
    }
    Ok(components)
}

/// Return one path as escaped text for an error message.
fn display_path(path: &[u8]) -> String {
    let mut displayed = String::with_capacity(path.len());
    for &byte in path {
        match byte {
            b'\\' => displayed.push_str("\\\\"),
            b'`' => displayed.push_str("\\`"),
            0x20..=0x7E => displayed.push(byte as char),
            _ => displayed.push_str(&format!("\\x{byte:02x}")),
        }
    }
    displayed
}

/// Validate one metadata value before a mutation.
fn validate_meta(meta: &Meta) -> std::result::Result<(), WriteError> {
    for attr in &meta.xattrs {
        if attr.name == b"system.data" {
            return Err(WriteError::UnsupportedXattr(display_path(&attr.name)));
        }
        encode_xattr_name(&attr.name)?;
    }
    Ok(())
}

/// Set one bitmap bit.
fn set_bitmap_bit(buffer: &mut [u8], bit: usize) {
    buffer[bit / 8] |= 1 << (bit % 8);
}

/// Clear one bitmap bit.
fn clear_bitmap_bit(buffer: &mut [u8], bit: usize) {
    buffer[bit / 8] &= !(1 << (bit % 8));
}

/// One encoded extended attribute entry.
struct EncodedXattr {
    index: u8,
    suffix: Vec<u8>,
    value: Vec<u8>,
}

/// Map one full attribute name to its index and suffix.
///
/// # Errors
///
/// Returns [`WriteError::UnsupportedXattr`] when the prefix is not supported.
fn encode_xattr_name(name: &[u8]) -> std::result::Result<(u8, Vec<u8>), WriteError> {
    if name == b"system.posix_acl_access" {
        return Ok((2, Vec::new()));
    }
    if name == b"system.posix_acl_default" {
        return Ok((3, Vec::new()));
    }
    for (prefix, index) in [
        (&b"user."[..], 1_u8),
        (&b"trusted."[..], 4_u8),
        (&b"security."[..], 6_u8),
        (&b"system."[..], XATTR_INDEX_SYSTEM),
    ] {
        if let Some(suffix) = name.strip_prefix(prefix)
            && suffix.len() > 255
        {
            return Err(WriteError::UnsupportedXattr(display_path(name)));
        }
        if let Some(suffix) = name.strip_prefix(prefix)
            && !suffix.is_empty()
        {
            return Ok((index, suffix.to_vec()));
        }
    }
    Err(WriteError::UnsupportedXattr(display_path(name)))
}

/// Encode each attribute name and sort by index then suffix.
fn encode_xattr_entries(xattrs: &[Xattr]) -> std::result::Result<Vec<EncodedXattr>, WriteError> {
    // A later duplicate name replaces the earlier value.
    let mut by_name: BTreeMap<(u8, Vec<u8>), Vec<u8>> = BTreeMap::new();
    for attr in xattrs {
        let (index, suffix) = encode_xattr_name(&attr.name)?;
        by_name.insert((index, suffix), attr.value.clone());
    }
    Ok(by_name
        .into_iter()
        .map(|((index, suffix), value)| EncodedXattr {
            index,
            suffix,
            value,
        })
        .collect())
}

/// Return the aligned size of one entry value field.
fn align4(len: usize) -> usize {
    len.div_ceil(4) * 4
}

/// Return the encoded byte count for one xattr set.
fn xattr_needed(xattrs: &[Xattr], header: usize) -> std::result::Result<usize, WriteError> {
    let encoded = encode_xattr_entries(xattrs)?;
    let mut needed = header;
    for entry in &encoded {
        needed += 16 + align4(entry.suffix.len());
        needed += align4(entry.value.len());
    }
    Ok(needed)
}

/// Return the kernel xattr hash of one suffix and value.
fn xattr_hash(suffix: &[u8], value: &[u8]) -> u32 {
    let mut hash = 0_u32;
    for &byte in suffix {
        hash = (hash << 5) ^ (hash >> 27) ^ u32::from(byte);
    }
    let full_words = value.len() / 4;
    for index in 0..full_words {
        let offset = index * 4;
        let word = u32::from_le_bytes([
            value[offset],
            value[offset + 1],
            value[offset + 2],
            value[offset + 3],
        ]);
        hash = (hash << 16) ^ (hash >> 16) ^ word;
    }
    let tail = value.len() % 4;
    if tail > 0 {
        let mut padded = [0_u8; 4];
        padded[..tail].copy_from_slice(&value[full_words * 4..]);
        let word = u32::from_le_bytes(padded);
        hash = (hash << 16) ^ (hash >> 16) ^ word;
    }
    hash
}

/// Encode one xattr set into a zero-padded area.
///
/// # Errors
///
/// Returns [`ParseError::InvalidLength`] when the set does not fit.
/// Returns [`WriteError::UnsupportedXattr`] when a name is not supported.
fn encode_xattr_set(
    xattrs: &[Xattr],
    capacity: usize,
    header: usize,
) -> std::result::Result<Vec<u8>, WriteError> {
    let encoded = encode_xattr_entries(xattrs)?;
    let needed = xattr_needed(xattrs, header)?;
    if needed >= capacity {
        return Err(ParseError::InvalidLength {
            expected: capacity,
            actual: needed,
        }
        .into());
    }
    let mut area = vec![0_u8; capacity];
    if header == 4 {
        write_u32(&mut area, 0, INLINE_XATTR_MAGIC);
    }
    // Values grow down from the area end in reverse entry order.
    let mut value_offsets: Vec<usize> = vec![0; encoded.len()];
    let mut end = capacity;
    for (index, entry) in encoded.iter().enumerate().rev() {
        end -= align4(entry.value.len());
        value_offsets[index] = end;
        area[end..end + entry.value.len()].copy_from_slice(&entry.value);
    }
    let mut offset = header;
    for (index, entry) in encoded.iter().enumerate() {
        area[offset] = entry.suffix.len() as u8;
        area[offset + 1] = entry.index;
        // Inline offsets are relative to the first entry, after the magic.
        let stored_offset = if header == 4 {
            value_offsets[index] - 4
        } else {
            value_offsets[index]
        };
        write_u16(
            &mut area,
            offset + 2,
            u16::try_from(stored_offset).unwrap_or(u16::MAX),
        );
        // The value-inode and hash fields stay zero at offset + 4.
        // The stored size follows at offset + 8 in the entry layout.
        write_u32(
            &mut area,
            offset + 8,
            u32::try_from(entry.value.len()).unwrap_or(u32::MAX),
        );
        if header == 32 {
            write_u32(
                &mut area,
                offset + 12,
                xattr_hash(&entry.suffix, &entry.value),
            );
        }
        area[offset + 16..offset + 16 + entry.suffix.len()].copy_from_slice(&entry.suffix);
        offset += 16 + align4(entry.suffix.len());
    }
    Ok(area)
}

/// Stream writes into one regular file node.
///
/// A failed block write stays buffered for the next write, `flush`, `finish`, or drop.
/// Dropping without finish tries to flush the pending block and set the node size.
/// Errors during drop are ignored.
/// The `flush` method flushes a pending full block and does not flush a partial block.
/// Call `finish` to seal the file.
pub struct FileWriter<'a, S: BlockStorage> {
    writer: &'a mut Writer<S>,
    inode: u32,
    logical_block: u64,
    buffer: Vec<u8>,
    filled: usize,
    total_bytes: u64,
    finished: bool,
}

impl<S: BlockStorage> std::fmt::Debug for FileWriter<'_, S> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FileWriter")
            .field("inode", &self.inode)
            .field("logical_block", &self.logical_block)
            .field("filled", &self.filled)
            .field("total_bytes", &self.total_bytes)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl<S: BlockStorage> FileWriter<'_, S> {
    /// Finish the file.
    ///
    /// The method flushes the pending block and sets the node size. On
    /// error the writer keeps its buffered state, so the caller can
    /// retry `finish`. After a successful finish, further writes are
    /// rejected. Dropping without finish remains best-effort.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::OutOfSpace`] when no block is free.
    /// Returns [`StorageError::Io`] when a storage operation fails.
    pub fn finish(&mut self) -> std::result::Result<u32, WriteError> {
        if self.finished {
            return Ok(self.inode);
        }
        self.flush_partial()?;
        self.set_node_size();
        self.finished = true;
        Ok(self.inode)
    }

    /// Flush one full block buffer.
    fn flush_full(&mut self) -> std::result::Result<(), WriteError> {
        if self.buffer.iter().all(|byte| *byte == 0) {
            self.logical_block += 1;
            self.filled = 0;
            return Ok(());
        }
        let block = self.writer.alloc_block()?;
        if let Err(error) = self.writer.write_block(block, &self.buffer) {
            self.writer.allocator.free_run(block, 1);
            return Err(error);
        }
        self.add_run(block);
        self.logical_block += 1;
        self.buffer.fill(0);
        self.filled = 0;
        Ok(())
    }

    /// Flush one partial block buffer.
    fn flush_partial(&mut self) -> std::result::Result<(), WriteError> {
        if self.filled == 0 {
            return Ok(());
        }
        if self.buffer[..self.filled].iter().all(|byte| *byte == 0) {
            self.logical_block += 1;
            self.filled = 0;
            return Ok(());
        }
        for byte in &mut self.buffer[self.filled..] {
            *byte = 0;
        }
        let block = self.writer.alloc_block()?;
        if let Err(error) = self.writer.write_block(block, &self.buffer) {
            self.writer.allocator.free_run(block, 1);
            return Err(error);
        }
        self.add_run(block);
        self.logical_block += 1;
        self.buffer.fill(0);
        self.filled = 0;
        Ok(())
    }

    /// Capture the leading bytes of the file for inline conversion.
    fn capture_head(&mut self, taken: &[u8]) {
        let inode_bytes = self.writer.geometry.inode_size().bytes() as usize;
        let capacity = if inode_bytes > 128 {
            BLOCK_FIELD_SIZE + (inode_bytes - XATTR_AREA_OFFSET)
        } else {
            BLOCK_FIELD_SIZE
        };
        if let Some(Node {
            kind: Kind::Regular { head, .. },
            ..
        }) = self.writer.nodes.get_mut(&self.inode)
        {
            let room = capacity.saturating_sub(head.len());
            let count = room.min(taken.len());
            head.extend_from_slice(&taken[..count]);
        }
    }

    /// Append one physical block to the node extent runs.
    fn add_run(&mut self, block: u32) {
        let logical = u32::try_from(self.logical_block).unwrap_or(u32::MAX);
        if let Some(Node {
            kind: Kind::Regular { extents, .. },
            ..
        }) = self.writer.nodes.get_mut(&self.inode)
        {
            push_run(
                extents,
                Run {
                    logical,
                    start: block,
                    blocks: 1,
                },
            );
        }
    }

    /// Set the node size from the total bytes accepted.
    fn set_node_size(&mut self) {
        let size = self.total_bytes;
        if let Some(Node {
            kind: Kind::Regular {
                size: node_size, ..
            },
            ..
        }) = self.writer.nodes.get_mut(&self.inode)
        {
            *node_size = size;
        }
    }
}

impl<S: BlockStorage> std::io::Write for FileWriter<'_, S> {
    fn write(&mut self, mut buf: &[u8]) -> std::io::Result<usize> {
        if self.finished {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "file writer is already finished",
            ));
        }
        let mut accepted = 0_usize;
        while !buf.is_empty() {
            if self.filled == self.buffer.len() {
                self.flush_full().map_err(std::io::Error::other)?;
                continue;
            }
            let space = self.buffer.len() - self.filled;
            let take = space.min(buf.len());
            self.buffer[self.filled..self.filled + take].copy_from_slice(&buf[..take]);
            self.capture_head(&buf[..take]);
            self.filled += take;
            self.total_bytes = self.total_bytes.saturating_add(take as u64);
            accepted += take;
            buf = &buf[take..];
            if self.filled == self.buffer.len() && self.flush_full().is_err() {
                // The accepted bytes stay buffered for the next call to retry.
                // Report them as accepted so the caller retries only the tail.
                return Ok(accepted);
            }
        }
        Ok(accepted)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.filled == self.buffer.len() {
            self.flush_full().map_err(std::io::Error::other)?;
        }
        Ok(())
    }
}

impl<S: BlockStorage> Drop for FileWriter<'_, S> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        if self.filled > 0 && self.flush_partial().is_err() {
            return;
        }
        self.set_node_size();
    }
}

#[cfg(test)]
mod hash_tests {
    use super::dir_hash;

    #[test]
    fn dir_hash_matches_the_reference_vectors() {
        let seed = [4_u8; 16];
        assert_eq!(dir_hash(seed, b""), 0x0404_0404);
        assert_eq!(dir_hash(seed, b"hello.txt"), 0x1A78_B96C);
        assert_eq!(
            dir_hash(seed, b"file_number_0000_with_a_long_name"),
            0xF03E_4DE8
        );
        assert_eq!(
            dir_hash(seed, b"file_number_0299_with_a_long_name"),
            0xC978_9254
        );
        assert_eq!(dir_hash(seed, "café".as_bytes()), 0x7FF9_8FF6);
        let nonuniform: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        assert_eq!(dir_hash(nonuniform, b"hello.txt"), 0x182E_16B6);
    }
}

#[cfg(test)]
mod tests {
    use super::pack_dx_leaves;
    use crate::directory::{DirEntry, DirFileType};

    type TestResult<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    fn entry(name: &str) -> TestResult<DirEntry> {
        Ok(DirEntry::try_new(
            12,
            DirFileType::Regular,
            name.as_bytes().to_vec(),
        )?)
    }

    fn names(entries: &[DirEntry]) -> Vec<String> {
        entries
            .iter()
            .map(|entry| String::from_utf8_lossy(entry.name()).into_owned())
            .collect()
    }

    #[test]
    fn pack_dx_leaves_never_splits_a_same_hash_run() -> TestResult<()> {
        // Record lengths are 12 bytes. With 48-byte leaves the second
        // run (36 bytes) does not fit after the first run (24 bytes),
        // so it starts a new leaf. No leaf mixes two hashes.
        let hashed = vec![
            (4, entry("a")?),
            (4, entry("b")?),
            (8, entry("c")?),
            (8, entry("d")?),
            (8, entry("e")?),
        ];
        let (leaves, hashes) = pack_dx_leaves(&hashed, 48).ok_or("packing must succeed")?;
        assert_eq!(hashes, vec![4, 8]);
        assert_eq!(names(&leaves[0]), vec!["a", "b"]);
        assert_eq!(names(&leaves[1]), vec!["c", "d", "e"]);
        Ok(())
    }

    #[test]
    fn pack_dx_leaves_falls_back_when_one_run_exceeds_a_leaf() -> TestResult<()> {
        // One hash run of four 12-byte entries needs 48 bytes. A
        // 36-byte leaf cannot hold it without splitting the run, so
        // packing reports the linear fallback instead.
        let hashed = vec![
            (4, entry("a")?),
            (4, entry("b")?),
            (4, entry("c")?),
            (4, entry("d")?),
        ];
        assert!(pack_dx_leaves(&hashed, 36).is_none());
        Ok(())
    }
}

#[cfg(test)]
mod error_tests {
    use super::WriteError;
    use crate::format::FormatError;
    use crate::geometry::GeometryError;
    use crate::parse::ParseError;
    use crate::storage::StorageError;

    fn all_errors() -> Vec<WriteError> {
        vec![
            WriteError::Storage(StorageError::SizeTooLarge(1_099_511_627_776)),
            WriteError::Geometry(GeometryError::UnsupportedBlockSize(1000)),
            WriteError::Parse(ParseError::InvalidSuperblockMagic(0)),
            WriteError::Format(FormatError::InvalidLength {
                expected: 1,
                actual: 2,
            }),
            WriteError::InvalidPath("relative".to_owned()),
            WriteError::NotFound("/missing".to_owned()),
            WriteError::AlreadyExists("/file".to_owned()),
            WriteError::NotDirectory(2),
            WriteError::OutOfSpace,
            WriteError::OutOfInodes,
            WriteError::UnsupportedXattr("user.bad".to_owned()),
        ]
    }

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<WriteError>();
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
                WriteError::Storage(StorageError::SizeTooLarge(1_099_511_627_776)),
                "the size `1099511627776` in bytes is larger than the 32-bit block limit",
            ),
            (
                WriteError::Geometry(GeometryError::UnsupportedBlockSize(1000)),
                "the block size `1000` in bytes is not supported",
            ),
            (
                WriteError::Parse(ParseError::InvalidSuperblockMagic(0)),
                "the superblock magic `0` is not the ext4 magic",
            ),
            (
                WriteError::Format(FormatError::InvalidLength {
                    expected: 1,
                    actual: 2,
                }),
                "the buffer length `2` in bytes is not the expected length `1` in bytes",
            ),
            (
                WriteError::InvalidPath("relative".to_owned()),
                "the path `relative` is not valid",
            ),
            (
                WriteError::NotFound("/missing".to_owned()),
                "the path `/missing` does not exist",
            ),
            (
                WriteError::AlreadyExists("/file".to_owned()),
                "the path `/file` already exists",
            ),
            (WriteError::NotDirectory(2), "inode `2` is not a directory"),
            (WriteError::OutOfSpace, "the image has no free blocks"),
            (WriteError::OutOfInodes, "the image has no free inodes"),
            (
                WriteError::UnsupportedXattr("user.bad".to_owned()),
                "the extended attribute `user.bad` is not supported",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }
    }
}
