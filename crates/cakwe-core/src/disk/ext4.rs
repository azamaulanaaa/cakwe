//! Write tar layers into one ext4 image.
//!
//! The module is disk mechanics only. It does not know about OCI, stores, or
//! digests. A caller creates an image, adds tar streams, and finishes.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use cakwe_ext4::{FileStorage, GeometryBuilder, Meta, SpecialKind, WriteError, Writer};
use sha2::{Digest as _, Sha256};
use tar::{Archive, EntryType};
use uuid::Uuid;

use crate::disk::size::GROUP_ALIGN;
use crate::disk::size::SizeError;
use crate::disk::tar::decompressed;

/// The default mode for one tar entry with no mode field.
pub(crate) const DEFAULT_FILE_MODE: u32 = 0o644;

/// A result with [`Ext4Error`] as the error type.
pub(crate) type Result<T> = std::result::Result<T, Ext4Error>;

/// An error from the ext4 image writer.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Ext4Error {
    /// The ext4 writer failed.
    #[error("the ext4 writer stopped with an error: {0}")]
    Format(#[from] WriteError),

    /// A zstd layer is not valid.
    #[error("the zstd decoder stopped with an error: {0}")]
    Zstd(#[from] ruzstd::decoding::errors::FrameDecoderError),

    /// A file read or write failed.
    #[error("the disk builder could not read or write a file: {0}")]
    Io(#[from] std::io::Error),

    /// The ext4 reader failed.
    #[error("the ext4 reader stopped with an error: {0}")]
    Read(#[from] cakwe_ext4::ReadError),

    /// The ext4 block storage returned an error.
    #[error("the ext4 storage stopped with an error: {0}")]
    Storage(#[from] cakwe_ext4::StorageError),

    /// The ext4 geometry is outside the supported subset.
    #[error("the ext4 geometry stopped with an error: {0}")]
    Geometry(#[from] cakwe_ext4::GeometryError),

    /// A symlink tar entry has no target.
    #[error("the symlink `{0}` has no target")]
    SymlinkWithoutTarget(String),

    /// Hard links in a tar stream form a cycle.
    #[error("the hard link `{0}` forms a cycle")]
    CircularHardLinks(String),

    /// One tar entry is a POSIX pax sparse entry.
    #[error(
        "the entry `{0}` is a POSIX pax sparse entry. Replace the entry with a regular file or a GNU sparse entry."
    )]
    UnsupportedSparseEntry(String),

    /// The requested size is not valid for one ext4 image.
    #[error(transparent)]
    Size(#[from] SizeError),
}

impl Ext4Error {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Format(_) => "disk.format",
            Self::Zstd(_) => "disk.zstd",
            Self::Io(_) => "disk.io",
            Self::Read(_) => "disk.read",
            Self::Storage(_) => "disk.storage",
            Self::Geometry(_) => "disk.geometry",
            Self::SymlinkWithoutTarget(_) => "disk.symlink_without_target",
            Self::CircularHardLinks(_) => "disk.circular_hard_links",
            Self::UnsupportedSparseEntry(_) => "disk.unsupported_sparse_entry",
            Self::Size(error) => error.code(),
        }
    }
}

impl From<crate::disk::tar::DecompressError> for Ext4Error {
    fn from(error: crate::disk::tar::DecompressError) -> Self {
        match error {
            crate::disk::tar::DecompressError::Io(error) => Self::Io(error),
            crate::disk::tar::DecompressError::Zstd(error) => Self::Zstd(error),
        }
    }
}

/// A finished ext4 image.
#[derive(Debug)]
pub struct Ext4Image {
    path: PathBuf,
    size: u64,
}

impl Ext4Image {
    /// Return the image path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return the image size in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }
}

/// An open ext4 image that accepts tar streams.
///
/// The caller must know the final size before the first stream. Use
/// [`plan_size`](crate::plan_size) to compute it.
///
/// ```no_run
/// use std::io::Cursor;
///
/// use cakwe_core::Ext4Disk;
///
/// # fn example(bytes: Vec<u8>) -> Result<(), cakwe_core::DiskError> {
/// let mut disk = Ext4Disk::create(
///     std::path::Path::new("/tmp/image.ext4"),
///     128 * 1024 * 1024,
///     b"seed",
/// )?;
/// disk.add_tar(Cursor::new(bytes))?;
/// let image = disk.finish()?;
/// println!("{}", image.path().display());
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Ext4Disk {
    writer: Writer<FileStorage>,
    path: PathBuf,
    size: u64,
}

impl Ext4Disk {
    /// Create an empty image at `path`.
    ///
    /// `seed` sets the filesystem UUID. The same seed gives the same UUID. The
    /// size must be a multiple of [`GROUP_ALIGN`].
    /// # Errors
    ///
    /// Returns [`crate::SizeError::InvalidSize`] when the size is not a multiple of one block group.
    /// Returns [`Ext4Error::Geometry`] when the ext4 geometry fails.
    /// Returns [`Ext4Error::Storage`] when creating the image file fails.
    /// Returns [`Ext4Error::Format`] when the ext4 writer fails.
    pub fn create(path: &Path, size: u64, seed: &[u8]) -> Result<Self> {
        if !size.is_multiple_of(GROUP_ALIGN) {
            return Err(SizeError::InvalidSize(size).into());
        }

        let geometry = GeometryBuilder::new().build(size)?;
        let storage = FileStorage::create(path, size)?;
        let writer = Writer::create(storage, geometry, uuid_from_seed(seed).into_bytes())?;

        Ok(Self {
            writer,
            path: path.to_owned(),
            size,
        })
    }

    /// Return the image size in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Apply one tar stream.
    ///
    /// The reader returns a compressed or uncompressed tar. The function reads
    /// the compression from the header. It applies OCI whiteouts.
    /// # Errors
    ///
    /// POSIX pax sparse entries are rejected. GNU sparse entries are expanded.
    ///
    /// Returns [`Ext4Error::Format`] when the formatter rejects the tar stream.
    /// Returns [`Ext4Error::Io`] when a read fails.
    /// Returns [`Ext4Error::Zstd`] when a zstd layer is not valid.
    /// Returns [`Ext4Error::UnsupportedSparseEntry`] when an entry is a POSIX pax sparse entry.
    pub fn add_tar<R: Read>(&mut self, reader: R) -> Result<()> {
        unpack_tar(&mut self.writer, decompressed(reader)?)
    }

    /// Write the filesystem metadata and close the image.
    /// # Errors
    ///
    /// Returns [`Ext4Error::Format`] when the ext4 formatter fails to close the image.
    pub fn finish(self) -> Result<Ext4Image> {
        let Self {
            mut writer,
            path,
            size,
        } = self;
        writer.finish()?;
        drop(writer.into_storage());
        Ok(Ext4Image { path, size })
    }
}

/// Apply one decompressed tar stream to the writer.
///
/// The function handles OCI whiteouts and deferred hard links.
/// Device files and FIFOs become special nodes.
/// Unknown entry types are skipped.
/// POSIX pax sparse entries are rejected with [`Ext4Error::UnsupportedSparseEntry`].
/// GNU sparse entries are expanded by the tar reader.
fn unpack_tar(writer: &mut Writer<FileStorage>, reader: impl Read) -> Result<()> {
    let mut archive = Archive::new(reader);
    let mut hardlinks: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();

    for entry in archive.entries()? {
        let mut entry = entry?;
        let raw_path = entry.path_bytes().into_owned();
        let Some(components) = guest_components(&raw_path)? else {
            if entry.header().entry_type().is_dir() {
                let meta = entry_meta(&mut entry)?;
                writer.setattr(b"/", meta)?;
            }
            continue;
        };
        let basename = components.last().cloned().unwrap_or_default();

        if basename.len() > 4 && basename.starts_with(b".wh.") {
            apply_whiteout(writer, &components, &basename)?;
            continue;
        }

        match entry.header().entry_type() {
            EntryType::Directory => {
                let meta = entry_meta(&mut entry)?;
                writer.mkdir(&raw_path, meta)?;
            }
            EntryType::Regular | EntryType::Continuous | EntryType::GNUSparse => {
                let meta = entry_meta(&mut entry)?;
                let mut file = writer.create_file(&raw_path, meta)?;
                std::io::copy(&mut entry, &mut file)?;
                file.finish()?;
            }
            EntryType::Symlink => {
                let Some(target) = entry.link_name_bytes().map(|bytes| bytes.to_vec()) else {
                    return Err(Ext4Error::SymlinkWithoutTarget(
                        String::from_utf8_lossy(&raw_path).into_owned(),
                    ));
                };
                let meta = entry_meta(&mut entry)?;
                writer.symlink(&raw_path, &target, meta)?;
            }
            EntryType::Link => {
                let target_components = match entry.link_name_bytes() {
                    Some(target) => guest_components(&target)?,
                    None => None,
                };
                if let Some(target_components) = target_components {
                    hardlinks.insert(join_guest(&components), join_guest(&target_components));
                }
            }
            EntryType::Char => {
                let meta = entry_meta(&mut entry)?;
                writer.create_special(&raw_path, SpecialKind::CharDevice, makedev(&entry), meta)?;
            }
            EntryType::Block => {
                let meta = entry_meta(&mut entry)?;
                writer.create_special(
                    &raw_path,
                    SpecialKind::BlockDevice,
                    makedev(&entry),
                    meta,
                )?;
            }
            EntryType::Fifo => {
                let meta = entry_meta(&mut entry)?;
                writer.create_special(&raw_path, SpecialKind::Fifo, 0, meta)?;
            }
            _ => continue,
        }
    }

    for (link_path, target) in &hardlinks {
        let resolved = resolve_hardlink(target, &hardlinks, link_path)?;
        writer.link(&resolved, link_path)?;
    }
    Ok(())
}

/// Apply one whiteout entry to the writer.
///
/// The caller guarantees non-empty components.
/// The caller guarantees a basename longer than 4 bytes with the
/// `.wh.` prefix.
/// Not-found and invalid-path remove errors are ignored.
/// Other errors are returned.
///
/// # Errors
///
/// Returns [`Ext4Error::Format`] when the writer rejects the whiteout.
fn apply_whiteout(
    writer: &mut Writer<FileStorage>,
    components: &[Vec<u8>],
    basename: &[u8],
) -> Result<()> {
    let parent = &components[..components.len() - 1];
    if basename == b".wh..wh..opq" {
        let parent_path = join_guest(parent);
        let children = match writer.list(&parent_path) {
            Ok(children) => children,
            Err(WriteError::NotFound(_)) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        for child in children {
            let mut child_path = parent.to_vec();
            child_path.push(child.name().to_vec());
            remove_ignoring_missing(writer, &join_guest(&child_path))?;
        }
        return Ok(());
    }
    let stripped = &basename[4..];
    if stripped.is_empty() || stripped == b"." || stripped == b".." {
        return Ok(());
    }
    let mut target = parent.to_vec();
    target.push(stripped.to_vec());
    remove_ignoring_missing(writer, &join_guest(&target))
}

/// Remove one path, ignoring not-found and invalid-path errors.
///
/// # Errors
///
/// Returns [`Ext4Error::Format`] for each other writer error.
fn remove_ignoring_missing(writer: &mut Writer<FileStorage>, path: &[u8]) -> Result<()> {
    match writer.remove(path) {
        Ok(()) => Ok(()),
        Err(WriteError::NotFound(_) | WriteError::InvalidPath(_)) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Split one raw tar path into guest components.
///
/// The function returns `None` for a root-only path.
/// # Errors
///
/// Returns [`Ext4Error::Format`] when a component is a parent reference.
fn guest_components(path: &[u8]) -> Result<Option<Vec<Vec<u8>>>> {
    let mut components = Vec::new();
    for part in path.split(|byte| *byte == b'/') {
        if part.is_empty() || part == b"." {
            continue;
        }
        if part == b".." {
            return Err(Ext4Error::Format(WriteError::InvalidPath(
                String::from_utf8_lossy(path).into_owned(),
            )));
        }
        components.push(part.to_vec());
    }
    if components.is_empty() {
        Ok(None)
    } else {
        Ok(Some(components))
    }
}

/// Join guest path components into one absolute guest path.
fn join_guest(components: &[Vec<u8>]) -> Vec<u8> {
    let mut joined = Vec::from(&b"/"[..]);
    for (index, component) in components.iter().enumerate() {
        if index > 0 {
            joined.push(b'/');
        }
        joined.extend_from_slice(component);
    }
    joined
}

/// Follow one hard link chain to its final target.
///
/// # Errors
///
/// Returns [`Ext4Error::CircularHardLinks`] when the chain has a cycle.
fn resolve_hardlink(
    target: &[u8],
    hardlinks: &BTreeMap<Vec<u8>, Vec<u8>>,
    link_path: &[u8],
) -> Result<Vec<u8>> {
    let mut current = target.to_vec();
    let mut seen: Vec<Vec<u8>> = vec![link_path.to_vec()];
    while let Some(next) = hardlinks.get(&current) {
        if seen.contains(next) {
            return Err(Ext4Error::CircularHardLinks(
                String::from_utf8_lossy(link_path).into_owned(),
            ));
        }
        seen.push(next.clone());
        current = next.clone();
    }
    Ok(current)
}

/// Return true when one xattr suffix name is supported.
fn supported_xattr_name(name: &[u8]) -> bool {
    name == b"system.posix_acl_access"
        || name == b"system.posix_acl_default"
        || [
            b"user.".as_slice(),
            b"trusted.".as_slice(),
            b"security.".as_slice(),
            b"system.".as_slice(),
        ]
        .iter()
        .any(|prefix| {
            name.strip_prefix(*prefix)
                .is_some_and(|suffix| !suffix.is_empty())
        })
}

/// Read the metadata of one tar entry.
///
/// Missing mode, uid, gid, and mtime fields default to `0o644`, 0, 0,
/// and 0.
/// Unsupported xattr namespaces are skipped.
///
/// # Errors
///
/// Returns [`Ext4Error::Io`] when the pax extensions cannot be read.
/// Returns [`Ext4Error::UnsupportedSparseEntry`] when an entry is a POSIX pax sparse entry.
fn entry_meta<R: Read>(entry: &mut tar::Entry<'_, R>) -> Result<Meta> {
    let header = entry.header();
    let mode = (header.mode().unwrap_or(DEFAULT_FILE_MODE) & 0o7777) as u16;
    let uid = header
        .uid()
        .ok()
        .and_then(|value| u32::try_from(value).ok())
        .unwrap_or(0);
    let gid = header
        .gid()
        .ok()
        .and_then(|value| u32::try_from(value).ok())
        .unwrap_or(0);
    let mtime = i64::try_from(header.mtime().unwrap_or(0)).unwrap_or(i64::MAX);
    let mut meta = Meta::new(mode)
        .with_uid(uid)
        .with_gid(gid)
        .with_mtime(mtime, 0);
    let entry_path = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
    if let Some(extensions) = entry.pax_extensions()? {
        for extension in extensions {
            let extension = extension?;
            if is_pax_sparse_key(extension.key_bytes()) {
                return Err(Ext4Error::UnsupportedSparseEntry(entry_path));
            }
            let name = extension
                .key_bytes()
                .strip_prefix(b"SCHILY.xattr.")
                .or_else(|| extension.key_bytes().strip_prefix(b"LIBARCHIVE.xattr."));
            if let Some(name) = name
                && supported_xattr_name(name)
            {
                meta = meta.with_xattr(name.to_vec(), extension.value_bytes().to_vec());
            }
        }
    }
    Ok(meta)
}

/// Return `true` when one pax extension key names a POSIX sparse entry.
fn is_pax_sparse_key(key: &[u8]) -> bool {
    key.starts_with(b"GNU.sparse.")
}

/// Return the Linux device number of one tar entry.
///
/// A missing or invalid header device number maps to zero. This is
/// an explicit documented default. The other tar defaults in
/// `entry_meta` (mode, uid, gid, and mtime) follow the same pattern.
fn makedev<R: Read>(entry: &tar::Entry<'_, R>) -> u64 {
    let major = match entry.header().device_major() {
        Ok(Some(value)) => u64::from(value),
        _ => 0,
    };
    let minor = match entry.header().device_minor() {
        Ok(Some(value)) => u64::from(value),
        _ => 0,
    };
    ((major & 0xFFF) << 8) | (minor & 0xFF) | ((minor & !0xFF) << 12) | ((major & !0xFFF) << 32)
}

/// Return a stable UUID for a seed.
fn uuid_from_seed(seed: &[u8]) -> Uuid {
    let digest = Sha256::digest(seed);
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    assert_send_sync::<Ext4Error>();
    assert_send_sync::<Ext4Image>();
    assert_send_sync::<Ext4Disk>();
};
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_uuid_is_stable() {
        assert_eq!(uuid_from_seed(b"alpine"), uuid_from_seed(b"alpine"));
        assert_ne!(uuid_from_seed(b"alpine"), uuid_from_seed(b"debian"));
    }

    #[test]
    fn the_uuid_has_version_four() {
        assert_eq!(uuid_from_seed(b"alpine").get_version_num(), 4);
    }
}

#[cfg(test)]
mod error_tests {
    // The two-sentence domain messages keep their trailing periods. See the
    // documented exception in the module docs in mod.rs.
    use std::collections::BTreeSet;

    use super::{Ext4Error, is_pax_sparse_key};
    use crate::disk::size::SizeError;

    fn all_errors() -> Vec<Ext4Error> {
        vec![
            Ext4Error::Format(cakwe_ext4::WriteError::OutOfSpace),
            Ext4Error::Zstd(ruzstd::decoding::errors::FrameDecoderError::NotYetInitialized),
            Ext4Error::Io(std::io::Error::other("test failure")),
            Ext4Error::Read(cakwe_ext4::ReadError::Parse(
                cakwe_ext4::ParseError::InvalidSuperblockMagic(0),
            )),
            Ext4Error::Storage(cakwe_ext4::StorageError::SizeTooLarge(1024)),
            Ext4Error::Geometry(cakwe_ext4::GeometryError::InvalidGroup {
                group: 3,
                groups: 3,
            }),
            Ext4Error::SymlinkWithoutTarget("link".to_owned()),
            Ext4Error::CircularHardLinks("link".to_owned()),
            Ext4Error::UnsupportedSparseEntry("/sparse".to_owned()),
            Ext4Error::Size(SizeError::InvalidSize(1)),
        ]
    }

    #[test]
    fn codes_are_unique() {
        let errors = all_errors();
        assert_eq!(errors.len(), 10);
        let codes: BTreeSet<_> = errors.iter().map(Ext4Error::code).collect();
        assert_eq!(codes.len(), errors.len());
    }

    #[test]
    fn messages_have_no_semicolon() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
        }
    }

    #[test]
    fn messages_state_the_fix() {
        assert_eq!(
            Ext4Error::SymlinkWithoutTarget("link".to_owned()).to_string(),
            "the symlink `link` has no target"
        );
        assert_eq!(
            Ext4Error::CircularHardLinks("link".to_owned()).to_string(),
            "the hard link `link` forms a cycle"
        );
        assert_eq!(
            Ext4Error::UnsupportedSparseEntry("/sparse".to_owned()).to_string(),
            "the entry `/sparse` is a POSIX pax sparse entry. Replace the entry with a regular file or a GNU sparse entry."
        );
        assert_eq!(
            Ext4Error::UnsupportedSparseEntry("/sparse".to_owned()).code(),
            "disk.unsupported_sparse_entry"
        );
    }

    #[test]
    fn a_read_error_keeps_its_source() {
        let error = Ext4Error::Read(cakwe_ext4::ReadError::Parse(
            cakwe_ext4::ParseError::InvalidSuperblockMagic(0),
        ));
        let source = std::error::Error::source(&error)
            .and_then(|inner| inner.downcast_ref::<cakwe_ext4::ReadError>());
        assert!(matches!(
            source,
            Some(cakwe_ext4::ReadError::Parse(
                cakwe_ext4::ParseError::InvalidSuperblockMagic(0)
            ))
        ));
    }

    #[test]
    fn a_pax_sparse_entry_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Cursor;

        use tar::{Builder, EntryType, Header};

        let mut bytes = Vec::new();
        {
            let mut builder = Builder::new(&mut bytes);
            let record = b"22 GNU.sparse.major=1\n";
            let mut pax = Header::new_gnu();
            pax.set_entry_type(EntryType::XHeader);
            pax.set_size(record.len() as u64);
            pax.set_mode(0o644);
            builder.append_data(&mut pax, "paxheader", &record[..])?;
            let mut regular = Header::new_gnu();
            regular.set_entry_type(EntryType::Regular);
            regular.set_size(3);
            regular.set_mode(0o644);
            builder.append_data(&mut regular, "sparse.bin", &b"abc"[..])?;
            builder.finish()?;
        }
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("sparse.ext4");
        let mut disk = super::Ext4Disk::create(&path, crate::disk::size::MIN_IMAGE_SIZE, b"seed")?;
        let result = disk.add_tar(Cursor::new(bytes));
        assert!(
            matches!(result, Err(Ext4Error::UnsupportedSparseEntry(_))),
            "the pax sparse entry must be rejected: {result:?}"
        );
        Ok(())
    }

    #[test]
    fn pax_sparse_keys_are_detected() {
        assert!(is_pax_sparse_key(b"GNU.sparse.major"));
        assert!(is_pax_sparse_key(b"GNU.sparse.realsize"));
        assert!(!is_pax_sparse_key(b"SCHILY.xattr.user.a"));
        assert!(!is_pax_sparse_key(b"GNU.sparsex"));
    }
}
