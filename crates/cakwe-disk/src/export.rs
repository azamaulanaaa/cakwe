//! Write a volume image as a tar archive.
//!
//! The function reverses a data disk build. A data disk build writes a tar
//! stream into an ext4 image. This function reads an ext4 image and writes a
//! tar stream. It runs on the host. It needs no guest.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use arcbox_ext4::Reader;
use arcbox_ext4::file_tree::InodeNumber;
use arcbox_ext4::types::Inode;
use cakwe_progress::{Progress, ProgressEvent};
use flate2::Compression;
use flate2::write::GzEncoder;
use tar::{Builder, EntryType, Header};

use crate::error::{Error, Result};

/// The chunk size for one file read from the image.
const FILE_CHUNK: usize = 64 * 1024;

/// The result of one archive export.
#[derive(Debug)]
pub struct Exported {
    entries: u64,
    skipped: u64,
    bytes: u64,
}

impl Exported {
    /// Return the number of entries in the archive.
    pub fn entries(&self) -> u64 {
        self.entries
    }

    /// Return the number of entries that the archive does not hold.
    ///
    /// The count covers special files. Tar cannot store a device, a fifo,
    /// or a socket, so the export skips these files.
    pub fn skipped(&self) -> u64 {
        self.skipped
    }

    /// Return the archive size in bytes.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}

/// Write the ext4 image in `qcow2` as a tar archive at `archive`.
///
/// The archive holds the volume tree from its root. Entry names are
/// relative to the root. So the file `/app/run` in the volume becomes the
/// entry `app/run` in the archive.
///
/// The archive name selects the format. A name that ends in `.tar` or
/// `.tgz` holds a plain tar stream or a gzip stream. A `.tar.gz` name also
/// holds a gzip stream. The function writes a temporary file next to
/// `archive` and renames it on success. A failure leaves an existing file
/// at `archive` unchanged.
///
/// Regular files, directories, symbolic links, and hard links keep their
/// mode and modification time. The export skips special files and counts
/// them in [`Exported::skipped`]. It also skips the root `lost+found`
/// entry that the ext4 formatter creates.
/// # Errors
///
/// Returns [`Error::UnsupportedArchive`] when the archive name has a bad
/// suffix.
/// Returns [`Error::Read`] when the ext4 reader fails.
/// Returns [`Error::Io`] when a file operation fails.
pub fn export_archive(qcow2: &Path, archive: &Path, progress: &Progress) -> Result<Exported> {
    let format = ArchiveFormat::from_path(archive)?;

    let directory = tempfile::tempdir()?;
    let raw = directory.path().join("volume.ext4");
    crate::qcow2::convert_to_raw_with_progress(qcow2, &raw, progress)?;

    let mut reader = Reader::new(&raw)?;
    let (root_inode_number, root_inode) = reader.stat_no_follow("/")?;

    let parent = archive
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let temporary = tempfile::Builder::new()
        .prefix(".cakwe-export-")
        .tempfile_in(parent)?;
    let file = temporary.reopen()?;

    let total_bytes = archive_file_bytes(&mut reader, root_inode_number, true)?;
    let mut writer = ArchiveWriter {
        reader: &mut reader,
        raw: &raw,
        progress: progress.clone(),
        total_bytes,
        done_bytes: 0,
        entries: 0,
        skipped: 0,
        seen: HashMap::new(),
    };
    match format {
        ArchiveFormat::Plain => {
            let mut file = write_archive(file, &mut writer, root_inode_number, &root_inode)?;
            file.flush()?;
            file.sync_all()?;
        }
        ArchiveFormat::Gzip => {
            let encoder = GzEncoder::new(file, Compression::default());
            let encoder = write_archive(encoder, &mut writer, root_inode_number, &root_inode)?;
            let file = encoder.finish()?;
            file.sync_all()?;
        }
    }

    std::fs::rename(temporary.path(), archive)?;
    let bytes = std::fs::metadata(archive)?.len();
    Ok(Exported {
        entries: writer.entries,
        skipped: writer.skipped,
        bytes,
    })
}

/// The archive format that the file name selects.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ArchiveFormat {
    /// An uncompressed tar stream.
    Plain,
    /// A gzip compressed tar stream.
    Gzip,
}

impl ArchiveFormat {
    /// Return the format for the archive name.
    fn from_path(archive: &Path) -> Result<Self> {
        let name = archive
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_lowercase();
        if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
            Ok(Self::Gzip)
        } else if name.ends_with(".tar") {
            Ok(Self::Plain)
        } else {
            Err(Error::UnsupportedArchive(archive.to_path_buf()))
        }
    }
}

/// Write the volume tree to `writer` and return the writer.
fn write_archive<W: Write>(
    writer: W,
    archive: &mut ArchiveWriter<'_>,
    root_inode_number: InodeNumber,
    root_inode: &Inode,
) -> Result<W> {
    let mut builder = Builder::new(writer);
    archive.write_root(&mut builder, root_inode_number, root_inode)?;
    builder.finish()?;
    Ok(builder.into_inner()?)
}

/// The state of one archive walk.
struct ArchiveWriter<'a> {
    /// The open ext4 image.
    reader: &'a mut Reader,
    /// The raw image path. Slow symbolic links read their target here.
    raw: &'a Path,
    /// The progress sink for file data written.
    progress: Progress,
    /// The total regular file bytes in the archive.
    total_bytes: u64,
    /// The regular file bytes written so far.
    done_bytes: u64,
    /// The number of entries written.
    entries: u64,
    /// The number of special files skipped.
    skipped: u64,
    /// The first archive name for each regular file inode. The map turns
    /// each next name for the inode into a hard link entry.
    seen: HashMap<InodeNumber, String>,
}

impl ArchiveWriter<'_> {
    /// Write the volume root entry and all entries below it.
    fn write_root<W: Write>(
        &mut self,
        builder: &mut Builder<W>,
        inode_number: InodeNumber,
        inode: &Inode,
    ) -> Result<()> {
        append_directory(builder, ".", inode)?;
        self.entries += 1;
        self.walk_children(builder, inode_number, "", "")
    }

    /// Write each child of one directory and recurse into subdirectories.
    fn walk_children<W: Write>(
        &mut self,
        builder: &mut Builder<W>,
        directory: InodeNumber,
        entry_prefix: &str,
        guest_prefix: &str,
    ) -> Result<()> {
        for (name, child) in self.reader.children_of(directory)? {
            if name == "." || name == ".." {
                continue;
            }
            if guest_prefix.is_empty() && name == "lost+found" {
                continue;
            }
            let inode = self.reader.get_inode(child)?;
            let entry = join(entry_prefix, &name);
            let guest = format!("{guest_prefix}/{name}");
            self.write_entry(builder, &entry, &guest, child, &inode)?;
            if inode.is_dir() {
                self.walk_children(builder, child, &entry, &guest)?;
            }
        }
        Ok(())
    }

    /// Write one entry. The function returns early for a special file and
    /// counts it as skipped.
    fn write_entry<W: Write>(
        &mut self,
        builder: &mut Builder<W>,
        entry: &str,
        guest: &str,
        inode_number: InodeNumber,
        inode: &Inode,
    ) -> Result<()> {
        if inode.is_dir() {
            append_directory(builder, entry, inode)?;
        } else if inode.is_reg() {
            if let Some(first) = self.seen.get(&inode_number) {
                let first = first.clone();
                append_link_entry(builder, entry, inode, EntryType::Link, &first)?;
            } else {
                self.append_file(builder, entry, guest, inode)?;
                self.seen.insert(inode_number, entry.to_owned());
            }
        } else if inode.is_link() {
            let target = symlink_target(self.reader, inode, self.raw)?;
            append_link_entry(builder, entry, inode, EntryType::Symlink, &target)?;
        } else {
            self.skipped += 1;
            return Ok(());
        }
        self.entries += 1;
        Ok(())
    }

    /// Write one regular file entry with the ext4 file data.
    fn append_file<W: Write>(
        &mut self,
        builder: &mut Builder<W>,
        entry: &str,
        guest: &str,
        inode: &Inode,
    ) -> Result<()> {
        let mut header = header(inode, EntryType::Regular, inode.file_size());
        let data = Ext4File {
            reader: self.reader,
            path: guest.to_owned(),
            offset: 0,
            remaining: inode.file_size(),
        };
        builder.append_data(&mut header, entry, data)?;
        self.done_bytes = self.done_bytes.saturating_add(inode.file_size());
        self.progress.report(&ProgressEvent::ExportProgress {
            done_bytes: self.done_bytes,
            total_bytes: self.total_bytes,
        });
        Ok(())
    }
}

/// Return the total regular file bytes under one directory.
///
/// The walk skips the root `lost+found` entry. The export walk
/// skips the same entry. The two walks must agree on the total.
fn archive_file_bytes(reader: &mut Reader, directory: InodeNumber, is_root: bool) -> Result<u64> {
    let mut total = 0_u64;
    for (name, child) in reader.children_of(directory)? {
        if name == "." || name == ".." {
            continue;
        }
        if is_root && name == "lost+found" {
            continue;
        }
        let inode = reader.get_inode(child)?;
        if inode.is_reg() {
            total = total.saturating_add(inode.file_size());
        } else if inode.is_dir() {
            total = total.saturating_add(archive_file_bytes(reader, child, false)?);
        }
    }
    Ok(total)
}

/// Join one entry name to an archive prefix.
fn join(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    }
}

/// Write one directory entry.
fn append_directory<W: Write>(builder: &mut Builder<W>, entry: &str, inode: &Inode) -> Result<()> {
    let mut header = header(inode, EntryType::Directory, 0);
    builder.append_data(&mut header, entry, io::empty())?;
    Ok(())
}

/// Write one hard link or symbolic link entry.
///
/// The builder writes a GNU long link entry when the target does
/// not fit the link name field. Tar readers join the two entries.
fn append_link_entry<W: Write>(
    builder: &mut Builder<W>,
    entry: &str,
    inode: &Inode,
    entry_type: EntryType,
    target: &str,
) -> Result<()> {
    let mut header = header(inode, entry_type, 0);
    builder.append_link(&mut header, entry, target)?;
    Ok(())
}

/// Build a tar header from one ext4 inode.
fn header(inode: &Inode, entry_type: EntryType, size: u64) -> Header {
    let mut header = Header::new_gnu();
    header.set_mode(u32::from(inode.mode & 0o7777));
    header.set_mtime(u64::from(inode.mtime));
    header.set_uid(u64::from(inode.uid_full()));
    header.set_gid(u64::from(inode.gid_full()));
    header.set_entry_type(entry_type);
    header.set_size(size);
    header
}

/// Read one symbolic link target from the image.
///
/// A short target sits in the inode block field. A long target sits in
/// data blocks, so the function reads the blocks from the raw image.
fn symlink_target(reader: &mut Reader, inode: &Inode, raw: &Path) -> Result<String> {
    let size = inode.file_size();
    if size < inode.block.len() as u64 {
        let target = &inode.block[..size as usize];
        return Ok(String::from_utf8_lossy(target).into_owned());
    }

    let block_size = 1024_u64 << reader.superblock().log_block_size;
    let mut file = File::open(raw)?;
    let extents = arcbox_ext4::extent::parse_extents(inode, block_size, &mut file)?;
    let mut target = Vec::with_capacity(size as usize);
    for (start, end) in extents {
        file.seek(SeekFrom::Start(u64::from(start) * block_size))?;
        let block_bytes = u64::from(end - start) * block_size;
        let wanted = block_bytes.min(size - target.len() as u64);
        let filled = target.len();
        target.resize(filled + wanted as usize, 0);
        file.read_exact(&mut target[filled..])?;
        if target.len() as u64 >= size {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&target).into_owned())
}

/// A regular file reader over one ext4 path.
struct Ext4File<'a> {
    /// The open ext4 image.
    reader: &'a mut Reader,
    /// The guest path of the file.
    path: String,
    /// The offset of the next read.
    offset: u64,
    /// The number of bytes left to read.
    remaining: u64,
}

impl Read for Ext4File<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        let wanted = buffer
            .len()
            .min(FILE_CHUNK)
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        let data = self
            .reader
            .read_file(&self.path, self.offset, Some(wanted))
            .map_err(io::Error::other)?;
        buffer[..data.len()].copy_from_slice(&data);
        self.offset += data.len() as u64;
        self.remaining -= data.len() as u64;
        Ok(data.len())
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read as _};
    use std::path::{Path, PathBuf};

    use tar::{Archive, Builder, EntryType, Header};

    use super::export_archive;
    use crate::error::{Error, Result};
    use crate::ext4::Ext4Disk;
    use crate::qcow2::convert;
    use crate::size::MIN_IMAGE_SIZE;
    use cakwe_progress::Progress;

    /// Add one directory entry to a test tar stream.
    fn add_directory(builder: &mut Builder<&mut Vec<u8>>, path: &str) -> std::io::Result<()> {
        let mut header = Header::new_gnu();
        header.set_mode(0o755);
        header.set_mtime(0);
        header.set_size(0);
        header.set_entry_type(EntryType::Directory);
        builder.append_data(&mut header, path, std::io::empty())?;
        Ok(())
    }

    /// Add one regular file entry to a test tar stream.
    fn add_file(
        builder: &mut Builder<&mut Vec<u8>>,
        path: &str,
        mode: u32,
        data: &[u8],
    ) -> std::io::Result<()> {
        let mut header = Header::new_gnu();
        header.set_mode(mode);
        header.set_mtime(0);
        header.set_size(data.len() as u64);
        builder.append_data(&mut header, path, data)?;
        Ok(())
    }

    /// Add one symbolic link entry to a test tar stream.
    fn add_link(
        builder: &mut Builder<&mut Vec<u8>>,
        path: &str,
        target: &str,
    ) -> std::io::Result<()> {
        let mut header = Header::new_gnu();
        header.set_mode(0o777);
        header.set_mtime(0);
        header.set_size(0);
        header.set_entry_type(EntryType::Symlink);
        header.set_link_name(target)?;
        builder.append_data(&mut header, path, std::io::empty())?;
        Ok(())
    }

    /// Build one volume image at `directory` and return its qcow2 path.
    fn volume_qcow2(directory: &Path) -> Result<PathBuf> {
        let mut bytes = Vec::new();
        {
            let mut builder = Builder::new(&mut bytes);
            for step in [
                add_directory(&mut builder, "app"),
                add_file(&mut builder, "app/run", 0o755, b"#!/bin/sh\necho hello\n"),
                add_directory(&mut builder, "app/sub"),
                add_file(&mut builder, "hello.txt", 0o644, b"hello\n"),
                add_link(&mut builder, "link", "hello.txt"),
            ] {
                step?;
            }
            builder.finish()?;
        }

        qcow2_from_tar(directory, &bytes)
    }

    /// Build one volume image from tar bytes and return its qcow2 path.
    fn qcow2_from_tar(directory: &Path, bytes: &[u8]) -> Result<PathBuf> {
        let raw = directory.join("volume.ext4");
        let mut disk = Ext4Disk::create(&raw, MIN_IMAGE_SIZE, b"export-test")?;
        disk.add_tar(Cursor::new(bytes))?;
        let image = disk.finish()?;

        let qcow2 = directory.join("volume.qcow2");
        convert(image.path(), &qcow2)?;
        Ok(qcow2)
    }

    /// Build one volume image with a formatter rule and return its qcow2 path.
    fn volume_qcow2_with(
        directory: &Path,
        build: impl FnOnce(&mut arcbox_ext4::Formatter) -> Result<()>,
    ) -> Result<PathBuf> {
        let raw = directory.join("volume.ext4");
        let mut formatter = arcbox_ext4::Formatter::new(&raw, 4096, MIN_IMAGE_SIZE)?;
        build(&mut formatter)?;
        formatter.close()?;

        let qcow2 = directory.join("volume.qcow2");
        convert(&raw, &qcow2)?;
        Ok(qcow2)
    }

    /// Read the entry names, types, and modes of one plain tar archive.
    fn tar_names(archive: &Path) -> Result<Vec<(String, EntryType, u32)>> {
        let mut entries = Vec::new();
        for entry in Archive::new(std::fs::File::open(archive)?).entries()? {
            let entry = entry?;
            entries.push((
                entry.path()?.to_string_lossy().into_owned(),
                entry.header().entry_type(),
                entry.header().mode()?,
            ));
        }
        Ok(entries)
    }

    /// Read one file entry from a plain tar archive.
    fn tar_file(archive: &Path, wanted: &str) -> std::io::Result<String> {
        for entry in Archive::new(std::fs::File::open(archive)?).entries()? {
            let mut entry = entry?;
            if entry.path()?.to_string_lossy() == wanted {
                let mut text = String::new();
                entry.read_to_string(&mut text)?;
                return Ok(text);
            }
        }
        Err(std::io::Error::other(format!(
            "the archive has no entry `{wanted}`"
        )))
    }

    #[test]
    fn exports_the_root_of_a_volume() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let qcow2 = volume_qcow2(directory.path())?;
        let archive = directory.path().join("volume.tar");

        let exported = export_archive(&qcow2, &archive, &Progress::noop())?;

        assert_eq!(exported.entries(), 6, "entry count");
        assert_eq!(exported.skipped(), 0, "skipped count");
        assert!(exported.bytes() > 0, "archive bytes");
        let names = tar_names(&archive)?;
        let paths: Vec<&str> = names.iter().map(|(path, _, _)| path.as_str()).collect();
        assert_eq!(
            paths,
            [".", "app", "app/run", "app/sub", "hello.txt", "link"],
            "entry names"
        );
        let run = names
            .iter()
            .find(|(path, _, _)| path == "app/run")
            .ok_or_else(|| {
                Error::Io(std::io::Error::other("the archive has no entry `app/run`"))
            })?;
        assert_eq!(run.2, 0o755, "run mode");
        let hello = tar_file(&archive, "hello.txt")?;
        assert_eq!(hello, "hello\n", "hello.txt content");
        Ok(())
    }

    #[test]
    fn exports_gzip_when_the_name_ends_in_tar_gz() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let qcow2 = volume_qcow2(directory.path())?;
        let archive = directory.path().join("volume.tar.gz");

        let exported = export_archive(&qcow2, &archive, &Progress::noop())?;

        assert_eq!(exported.entries(), 6, "entry count");
        let file = std::fs::File::open(&archive)?;
        let decoder = flate2::read::GzDecoder::new(file);
        let mut paths = Vec::new();
        for entry in Archive::new(decoder).entries()? {
            paths.push(entry?.path()?.to_string_lossy().into_owned());
        }
        assert!(
            paths.iter().any(|path| path == "hello.txt"),
            "gzip entries: {paths:?}"
        );
        Ok(())
    }

    #[test]
    fn rejects_an_unsupported_archive_name() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let qcow2 = volume_qcow2(directory.path())?;
        let archive = directory.path().join("volume.zip");

        let result = export_archive(&qcow2, &archive, &Progress::noop());

        assert!(
            matches!(result, Err(Error::UnsupportedArchive(_))),
            "archive name result: {result:?}"
        );
        assert!(!archive.exists(), "no archive stays after a failure");
        Ok(())
    }

    #[test]
    fn exports_hard_links_as_link_entries() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let qcow2 = volume_qcow2_with(directory.path(), |formatter| {
            let data = b"hello\n";
            let mut cursor = Cursor::new(&data[..]);
            formatter.create(
                "/hello.txt",
                0o100644,
                None,
                None,
                Some(&mut cursor),
                None,
                None,
                None,
            )?;
            formatter.link("/hello-copy.txt", "/hello.txt")?;
            Ok(())
        })?;
        let archive = directory.path().join("volume.tar");

        let exported = export_archive(&qcow2, &archive, &Progress::noop())?;

        assert_eq!(exported.entries(), 3, "entry count");
        let names = tar_names(&archive)?;
        let links: Vec<_> = names
            .iter()
            .filter(|(_, kind, _)| *kind == EntryType::Link)
            .collect();
        assert_eq!(links.len(), 1, "one link entry: {names:?}");
        let regulars: Vec<_> = names
            .iter()
            .filter(|(_, kind, _)| *kind == EntryType::Regular)
            .collect();
        assert_eq!(regulars.len(), 1, "one regular entry: {names:?}");
        assert_ne!(links[0].0, regulars[0].0, "link and file names differ");
        assert_eq!(
            tar_file(&archive, &regulars[0].0)?,
            "hello\n",
            "file content"
        );
        Ok(())
    }

    #[test]
    fn exports_a_long_symlink_target() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let target = format!("{}/deep/target.txt", "a".repeat(90));
        let qcow2 = volume_qcow2_with(directory.path(), |formatter| {
            let data = b"hello\n";
            let mut cursor = Cursor::new(&data[..]);
            formatter.create(
                "/hello.txt",
                0o100644,
                None,
                None,
                Some(&mut cursor),
                None,
                None,
                None,
            )?;
            // Mode bits are S_IFLNK plus 0777.
            formatter.create(
                "/long-link",
                0o120777,
                Some(&target),
                None,
                None,
                None,
                None,
                None,
            )?;
            Ok(())
        })?;
        let archive = directory.path().join("volume.tar");

        export_archive(&qcow2, &archive, &Progress::noop())?;

        for entry in Archive::new(std::fs::File::open(&archive)?).entries()? {
            let entry = entry?;
            if entry.path()?.to_string_lossy() == "long-link" {
                let link_name = entry
                    .link_name()?
                    .ok_or_else(|| {
                        Error::Io(std::io::Error::other("the link entry has no target"))
                    })?
                    .to_string_lossy()
                    .into_owned();
                assert_eq!(link_name, target, "long symlink target");
                return Ok(());
            }
        }
        Err(Error::Io(std::io::Error::other(
            "the archive has no entry `long-link`",
        )))
    }
}
