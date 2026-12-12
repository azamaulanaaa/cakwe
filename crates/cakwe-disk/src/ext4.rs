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

use crate::error::{Error, Result};
use crate::size::GROUP_ALIGN;
use crate::tar::decompressed;

/// A finished ext4 image.
#[derive(Debug)]
pub struct Ext4Image {
    path: PathBuf,
    size: u64,
}

impl Ext4Image {
    /// Return the image path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return the image size in bytes.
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
/// use cakwe_disk::Ext4Disk;
///
/// # fn example(bytes: Vec<u8>) -> Result<(), cakwe_disk::Error> {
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
    /// Returns [`crate::Error::InvalidSize`] when the size is not a multiple of one block group.
    /// Returns [`crate::Error::Geometry`] when the ext4 geometry fails.
    /// Returns [`crate::Error::Storage`] when creating the image file fails.
    /// Returns [`crate::Error::Format`] when the ext4 writer fails.
    pub fn create(path: &Path, size: u64, seed: &[u8]) -> Result<Self> {
        if !size.is_multiple_of(GROUP_ALIGN) {
            return Err(Error::InvalidSize(size));
        }

        let geometry = GeometryBuilder::new(size).build()?;
        let storage = FileStorage::create(path, size)?;
        let writer = Writer::create(storage, geometry, uuid_from_seed(seed).into_bytes())?;

        Ok(Self {
            writer,
            path: path.to_owned(),
            size,
        })
    }

    /// Return the image size in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Apply one tar stream.
    ///
    /// The reader returns a compressed or uncompressed tar. The function reads
    /// the compression from the header. It applies OCI whiteouts.
    /// # Errors
    ///
    /// Returns [`crate::Error::Format`] when the formatter rejects the tar stream.
    /// Returns [`crate::Error::Io`] when a read fails.
    /// Returns [`crate::Error::Zstd`] when a zstd layer is not valid.
    pub fn add_tar<R: Read>(&mut self, reader: R) -> Result<()> {
        unpack_tar(&mut self.writer, decompressed(reader)?)
    }

    /// Write the filesystem metadata and close the image.
    /// # Errors
    ///
    /// Returns [`crate::Error::Format`] when the ext4 formatter fails to close the image.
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
/// POSIX pax sparse entries are not expanded.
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
                    return Err(Error::SymlinkWithoutTarget(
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
/// Returns [`Error::Format`] when the writer rejects the whiteout.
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
/// Returns [`Error::Format`] for each other writer error.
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
/// Returns [`Error::Format`] when a component is a parent reference.
fn guest_components(path: &[u8]) -> Result<Option<Vec<Vec<u8>>>> {
    let mut components = Vec::new();
    for part in path.split(|byte| *byte == b'/') {
        if part.is_empty() || part == b"." {
            continue;
        }
        if part == b".." {
            return Err(Error::Format(WriteError::InvalidPath(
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
/// Returns [`Error::CircularHardLinks`] when the chain has a cycle.
fn resolve_hardlink(
    target: &[u8],
    hardlinks: &BTreeMap<Vec<u8>, Vec<u8>>,
    link_path: &[u8],
) -> Result<Vec<u8>> {
    let mut current = target.to_vec();
    let mut seen: Vec<Vec<u8>> = vec![link_path.to_vec()];
    while let Some(next) = hardlinks.get(&current) {
        if seen.contains(next) {
            return Err(Error::CircularHardLinks(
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
/// Returns [`Error::Io`] when the pax extensions cannot be read.
fn entry_meta<R: Read>(entry: &mut tar::Entry<'_, R>) -> Result<Meta> {
    let header = entry.header();
    let mode = (header.mode().unwrap_or(0o644) & 0o7777) as u16;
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
    if let Some(extensions) = entry.pax_extensions()? {
        for extension in extensions {
            let extension = extension?;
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
