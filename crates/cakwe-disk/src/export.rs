//! Export a volume image to a directory.
//!
//! The export reads an ext4 image on the host. The export needs no guest.
//! The function writes the volume tree to a sibling temporary directory.
//! The function then renames the temporary directory to the target. A
//! failure removes the temporary directory and leaves a pre-existing
//! target unchanged.
//!
//! The tar stream in this module is an internal transport format only.
//! [`write_tar`] writes the transport tar file. [`extract_tar_to_dir`]
//! reads a transport tar stream and writes a directory with the same
//! safety rules as [`export_to_dir`]. The remote client uses the
//! extractor. The server uses the tar writer. No user selects a tar
//! archive as the export result.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use arcbox_ext4::Reader;
use arcbox_ext4::file_tree::InodeNumber;
use arcbox_ext4::types::Inode;
use cakwe_progress::{Progress, ProgressEvent};
use tar::{Archive, Builder, EntryType, Header};

use crate::error::{Error, Result};

/// The chunk size for one file read from the image.
const FILE_CHUNK: usize = 64 * 1024;

/// The prefix of the sibling temporary directory for one export.
const TEMP_PREFIX: &str = ".cakwe-export-";

/// The result of one volume export.
#[derive(Debug)]
pub struct Exported {
    entries: u64,
    skipped: u64,
    bytes: u64,
}

impl Exported {
    /// Return the number of entries written to the target directory.
    ///
    /// The count does not include the volume root.
    pub fn entries(&self) -> u64 {
        self.entries
    }

    /// Return the number of special files that the export skipped.
    ///
    /// The count covers device files, FIFOs, and sockets. The export
    /// cannot recreate a special file as a directory entry, so the
    /// export skips these files.
    pub fn skipped(&self) -> u64 {
        self.skipped
    }

    /// Return the total number of regular file bytes written.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}

/// Write the ext4 image in `qcow2` as a directory at `target`.
///
/// The directory holds the volume tree from its root. The file
/// `/app/run` in the volume becomes the file `app/run` in the target
/// directory.
///
/// The target must not exist, or must be an existing empty directory.
/// A non-empty directory, a regular file, and a symbolic link target
/// are errors. The function extracts into a sibling temporary directory
/// with the prefix `.cakwe-export-` in the parent of `target`. The
/// function then renames the temporary directory into place. A failure
/// removes the temporary directory and leaves a pre-existing target
/// unchanged.
///
/// Regular files, directories, and symbolic links keep their mode,
/// masked to `0o777`. Regular files keep their modification time. Hard
/// links are recreated inside the target. The export skips special
/// files and counts them in [`Exported::skipped`]. The export also
/// skips the root `lost+found` entry that the ext4 formatter creates.
/// The export ignores file owners.
///
/// # Errors
///
/// Returns [`Error::InvalidExportTarget`] when the target exists as a
/// non-empty directory, a regular file, or a symbolic link. Returns
/// the same error when the parent of the target is not a directory.
/// Returns [`Error::Read`] when the ext4 reader fails.
/// Returns [`Error::Io`] when a file operation fails.
pub fn export_to_dir(qcow2: &Path, target: &Path, progress: &Progress) -> Result<Exported> {
    check_export_target(target)?;

    let spool = tempfile::tempdir()?;
    let tar_path = spool.path().join("volume.tar");
    let exported = write_tar_file(qcow2, &tar_path, progress)?;
    let extracted = extract_tar_to_dir(File::open(&tar_path)?, target)?;

    Ok(Exported {
        entries: extracted.entries,
        skipped: exported.skipped,
        bytes: extracted.bytes,
    })
}

/// Write the ext4 image in `qcow2` as one plain tar file at `target`.
///
/// The tar file is an internal transport format. The remote server
/// uses the file to stream volume content to the client. The client
/// extracts the tar stream to a directory. No user surface selects
/// this tar file as an export result.
///
/// The function writes a temporary file next to `target` and renames
/// it on success. A failure leaves an existing file at `target`
/// unchanged. The returned [`Exported`] counts entries in the tar
/// stream, special files skipped, and regular file bytes written.
///
/// # Errors
///
/// Returns [`Error::Read`] when the ext4 reader fails.
/// Returns [`Error::Io`] when a file operation fails.
pub fn write_tar(qcow2: &Path, target: &Path, progress: &Progress) -> Result<Exported> {
    write_tar_file(qcow2, target, progress)
}

/// Extract one plain tar stream to a directory at `target`.
///
/// The function applies the target policy of [`export_to_dir`]. The
/// function extracts into a sibling temporary directory and renames
/// the directory into place on success. A failure leaves a
/// pre-existing target unchanged.
///
/// Entry names must be relative paths with no `..` component. The
/// function never writes through a symbolic link component. The
/// function recreates symbolic links as symbolic links. The function
/// recreates hard links only inside the target directory. The function
/// masks each mode to `0o777`. The function preserves the modification
/// time of each regular file. The function skips special files and
/// counts them in [`Exported::skipped`].
///
/// # Errors
///
/// Returns [`Error::InvalidExportTarget`] when the target does not
/// satisfy the target policy.
/// Returns [`Error::InvalidExportEntry`] when an entry name is not a
/// safe relative path, or when an entry would write through a symbolic
/// link.
/// Returns [`Error::Io`] when a file operation fails.
pub fn extract_tar_to_dir<R: Read>(reader: R, target: &Path) -> Result<Exported> {
    let parent = check_export_target(target)?;
    let temporary = tempfile::Builder::new()
        .prefix(TEMP_PREFIX)
        .tempdir_in(&parent)?;
    let exported = extract_tar_into(reader, temporary.path())?;
    finish_export(temporary.path(), target)?;
    Ok(exported)
}

/// Write the volume tree from `qcow2` to the tar file at `target`.
///
/// The function writes a temporary file next to `target` and renames
/// it on success. A failure leaves an existing file at `target`
/// unchanged.
fn write_tar_file(qcow2: &Path, target: &Path, progress: &Progress) -> Result<Exported> {
    let directory = tempfile::tempdir()?;
    let raw = directory.path().join("volume.ext4");
    crate::qcow2::convert_to_raw_with_progress(qcow2, &raw, progress)?;

    let mut reader = Reader::new(&raw)?;
    let (root_inode_number, root_inode) = reader.stat_no_follow("/")?;

    let parent = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let temporary = tempfile::Builder::new()
        .prefix(".cakwe-export-")
        .tempfile_in(parent)?;
    let file = temporary.reopen()?;

    let mut seen = HashSet::new();
    let total_bytes = archive_file_bytes(&mut reader, root_inode_number, true, &mut seen)?;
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
    let mut file = write_archive(file, &mut writer, root_inode_number, &root_inode)?;
    file.flush()?;
    file.sync_all()?;

    std::fs::rename(temporary.path(), target)?;
    Ok(Exported {
        entries: writer.entries,
        skipped: writer.skipped,
        bytes: writer.done_bytes,
    })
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
    /// The number of entries written, apart from the root entry.
    entries: u64,
    /// The number of special files skipped.
    skipped: u64,
    /// The first archive name for each regular file inode. The map turns
    /// each next name for the inode into a hard link entry.
    seen: HashMap<InodeNumber, String>,
}

impl ArchiveWriter<'_> {
    /// Write the volume root entry and all entries below it.
    ///
    /// The root entry is tar transport structure. The count in
    /// [`Exported::entries`] does not include the root entry.
    fn write_root<W: Write>(
        &mut self,
        builder: &mut Builder<W>,
        inode_number: InodeNumber,
        inode: &Inode,
    ) -> Result<()> {
        append_directory(builder, ".", inode)?;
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
/// The walk skips the root `lost+found` entry. The export walk skips
/// the same entry. The two walks must agree on the total. The walk
/// counts each regular file inode one time.
fn archive_file_bytes(
    reader: &mut Reader,
    directory: InodeNumber,
    is_root: bool,
    seen: &mut HashSet<InodeNumber>,
) -> Result<u64> {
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
            if seen.insert(child) {
                total = total.saturating_add(inode.file_size());
            }
        } else if inode.is_dir() {
            total = total.saturating_add(archive_file_bytes(reader, child, false, seen)?);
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

/// Check the export target policy. Return the parent directory.
///
/// The target must not exist, or must be an existing empty directory.
/// A non-empty directory, a regular file, and a symbolic link are
/// errors. The parent must be an existing directory.
fn check_export_target(target: &Path) -> Result<PathBuf> {
    if target.file_name().is_none() {
        return Err(Error::InvalidExportTarget {
            path: target.to_path_buf(),
            detail: "The target path has no final directory name. Set the target to a \
                     directory name in an existing parent directory."
                .to_owned(),
        });
    }
    let parent = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let parent_metadata = std::fs::metadata(&parent).map_err(|_| Error::InvalidExportTarget {
        path: target.to_path_buf(),
        detail: "The parent directory does not exist. Create the parent directory first."
            .to_owned(),
    });
    let parent_metadata = parent_metadata?;
    if !parent_metadata.is_dir() {
        return Err(Error::InvalidExportTarget {
            path: target.to_path_buf(),
            detail: "The parent path is not a directory. Set the target inside a directory."
                .to_owned(),
        });
    }

    match std::fs::symlink_metadata(target) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(parent),
        Err(error) => Err(error.into()),
        Ok(metadata) if metadata.file_type().is_symlink() => Err(Error::InvalidExportTarget {
            path: target.to_path_buf(),
            detail: "The target is a symbolic link. Remove the link or choose a \
                         different directory."
                .to_owned(),
        }),
        Ok(metadata) if metadata.is_file() => Err(Error::InvalidExportTarget {
            path: target.to_path_buf(),
            detail: "The target is an existing file. Remove the file or choose a \
                     different directory."
                .to_owned(),
        }),
        Ok(metadata) if metadata.is_dir() => {
            let mut entries = std::fs::read_dir(target)?;
            if entries.next().is_some() {
                return Err(Error::InvalidExportTarget {
                    path: target.to_path_buf(),
                    detail: "The target directory is not empty. Remove the files in the \
                             directory or choose a different directory."
                        .to_owned(),
                });
            }
            Ok(parent)
        }
        Ok(_) => Err(Error::InvalidExportTarget {
            path: target.to_path_buf(),
            detail: "The target is not a directory. Remove the target or choose a \
                     different directory."
                .to_owned(),
        }),
    }
}

/// Rename the extracted temporary directory to `target`.
///
/// The function removes an existing empty target directory first. The
/// function checks the target policy again at the rename moment.
fn finish_export(temporary: &Path, target: &Path) -> Result<()> {
    match std::fs::symlink_metadata(target) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(Error::InvalidExportTarget {
                path: target.to_path_buf(),
                detail: "The target changed during the export. Remove the target and \
                         start the export again."
                    .to_owned(),
            });
        }
        Ok(_) => {
            let mut entries = std::fs::read_dir(target)?;
            if entries.next().is_some() {
                return Err(Error::InvalidExportTarget {
                    path: target.to_path_buf(),
                    detail: "The target directory is not empty. Remove the files in the \
                             directory or choose a different directory."
                        .to_owned(),
                });
            }
            std::fs::remove_dir(target)?;
        }
    }
    std::fs::rename(temporary, target)?;
    Ok(())
}

/// Extract one tar stream into the existing directory at `root`.
///
/// The caller owns `root` and the target policy. The function writes
/// entries only below `root`.
fn extract_tar_into<R: Read>(reader: R, root: &Path) -> Result<Exported> {
    let mut archive = Archive::new(reader);
    let mut exported = Exported {
        entries: 0,
        skipped: 0,
        bytes: 0,
    };
    let mut dir_times: Vec<(PathBuf, u64)> = Vec::new();

    for entry in archive.entries()? {
        let mut entry = entry?;
        let raw_path = entry.path()?.to_string_lossy().into_owned();
        let mut relative_text = raw_path.as_str();
        while let Some(rest) = relative_text.strip_prefix("./") {
            relative_text = rest;
        }
        if relative_text.is_empty() || relative_text == "." {
            continue;
        }
        let relative = safe_relative_path(relative_text)?;
        let dest = root.join(&relative);
        let entry_type = entry.header().entry_type();

        match entry_type {
            EntryType::Directory => {
                ensure_parent_dirs(root, dest.parent(), &relative_text)?;
                match std::fs::symlink_metadata(&dest) {
                    Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
                    Ok(_) => return Err(invalid_entry(&relative_text)),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        std::fs::create_dir(&dest)?;
                    }
                    Err(error) => return Err(error.into()),
                }
                let mtime = entry.header().mtime().unwrap_or(0);
                dir_times.push((dest, mtime));
                exported.entries += 1;
            }
            EntryType::Regular => {
                ensure_parent_dirs(root, dest.parent(), &relative_text)?;
                reject_existing(&dest, &relative_text)?;
                let mode = entry.header().mode().unwrap_or(0o644);
                let mtime = entry.header().mtime().unwrap_or(0);
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&dest)?;
                let copied = io::copy(&mut entry, &mut file)?;
                set_mode(&file, mode)?;
                set_times(&file, mtime)?;
                exported.entries += 1;
                exported.bytes = exported.bytes.saturating_add(copied);
            }
            EntryType::Symlink => {
                ensure_parent_dirs(root, dest.parent(), &relative_text)?;
                reject_existing(&dest, &relative_text)?;
                let link_name = entry.link_name()?;
                let target = link_name
                    .ok_or_else(|| invalid_entry(&relative_text))?
                    .to_string_lossy()
                    .into_owned();
                create_symlink(&target, &dest)?;
                exported.entries += 1;
            }
            EntryType::Link => {
                ensure_parent_dirs(root, dest.parent(), &relative_text)?;
                reject_existing(&dest, &relative_text)?;
                let link_name = entry.link_name()?;
                let link_text = link_name
                    .ok_or_else(|| invalid_entry(&relative_text))?
                    .to_string_lossy()
                    .into_owned();
                let mut link_relative_text = link_text.as_str();
                while let Some(rest) = link_relative_text.strip_prefix("./") {
                    link_relative_text = rest;
                }
                let link_relative = safe_relative_path(link_relative_text)?;
                let source = root.join(&link_relative);
                ensure_parent_dirs(root, source.parent(), &relative_text)?;
                let source_metadata = std::fs::symlink_metadata(&source)
                    .map_err(|_| invalid_entry(&relative_text))?;
                if source_metadata.file_type().is_symlink() || !source_metadata.is_file() {
                    return Err(invalid_entry(&relative_text));
                }
                std::fs::hard_link(&source, &dest)?;
                exported.entries += 1;
            }
            _ => {
                exported.skipped += 1;
            }
        }
    }

    for (path, mtime) in dir_times.iter().rev() {
        let file = File::open(path)?;
        set_times(&file, *mtime)?;
    }
    Ok(exported)
}

/// Return the error for one unsafe tar entry.
fn invalid_entry(entry: &str) -> Error {
    Error::InvalidExportEntry(entry.to_owned())
}

/// Return a safe relative path for one tar entry name.
///
/// Each component must be a normal component. An absolute name and a
/// `..` component are errors.
fn safe_relative_path(text: &str) -> Result<PathBuf> {
    let path = Path::new(text);
    let mut valid = !text.is_empty() && !path.is_absolute();
    if valid {
        for component in path.components() {
            if !matches!(component, std::path::Component::Normal(_)) {
                valid = false;
                break;
            }
        }
    }
    if valid {
        Ok(path.to_path_buf())
    } else {
        Err(invalid_entry(text))
    }
}

/// Create each missing parent directory below `root`.
///
/// The function checks each existing component with
/// `symlink_metadata`. A symbolic link component is an error. The
/// function never descends into a symbolic link directory.
fn ensure_parent_dirs(root: &Path, parent: Option<&Path>, entry: &str) -> Result<()> {
    let Some(parent) = parent else {
        return Ok(());
    };
    let Ok(relative) = parent.strip_prefix(root) else {
        return Err(invalid_entry(entry));
    };
    let mut current = root.to_path_buf();
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            return Err(invalid_entry(entry));
        };
        current.push(name);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(invalid_entry(entry));
            }
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => return Err(invalid_entry(entry)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                std::fs::create_dir(&current)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// Return an error when `dest` already exists in any form.
fn reject_existing(dest: &Path, entry: &str) -> Result<()> {
    match std::fs::symlink_metadata(dest) {
        Ok(_) => Err(invalid_entry(entry)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Create one symbolic link at `dest` with target `target`.
#[cfg(unix)]
fn create_symlink(target: &str, dest: &Path) -> Result<()> {
    std::os::unix::fs::symlink(target, dest)?;
    Ok(())
}

/// Report an unsupported symbolic link on a host without Unix symlinks.
#[cfg(not(unix))]
fn create_symlink(_target: &str, _dest: &Path) -> Result<()> {
    Err(Error::Io(io::Error::new(
        io::ErrorKind::Unsupported,
        "symbolic links are not supported on this host",
    )))
}

/// Set the permissions of one extracted file to the mode masked to `0o777`.
#[cfg(unix)]
fn set_mode(file: &File, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(std::fs::Permissions::from_mode(mode & 0o777))?;
    Ok(())
}

/// Do nothing on a host without Unix permission bits.
#[cfg(not(unix))]
fn set_mode(_file: &File, _mode: u32) -> Result<()> {
    Ok(())
}

/// Set the modification time of one open file or directory.
fn set_times(file: &File, mtime_secs: u64) -> Result<()> {
    let when = std::time::UNIX_EPOCH + std::time::Duration::from_secs(mtime_secs);
    let times = std::fs::FileTimes::new().set_modified(when);
    file.set_times(times)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read as _};
    use std::path::{Path, PathBuf};

    use tar::{Archive, Builder, EntryType, Header};

    use super::{Exported, export_to_dir, extract_tar_to_dir, write_tar};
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

    /// Return the names of sibling export temp entries in one directory.
    fn temp_siblings(directory: &Path) -> Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(directory)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(".cakwe-export-") {
                names.push(name);
            }
        }
        Ok(names)
    }

    #[test]
    fn exports_the_root_of_a_volume_to_a_directory() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let qcow2 = volume_qcow2(directory.path())?;
        let target = directory.path().join("out");

        let exported = export_to_dir(&qcow2, &target, &Progress::noop())?;

        assert_eq!(exported.entries(), 5, "entry count");
        assert_eq!(exported.skipped(), 0, "skipped count");
        assert_eq!(exported.bytes(), 27, "regular file bytes");
        assert_eq!(
            std::fs::read_to_string(target.join("hello.txt"))?,
            "hello\n"
        );
        assert_eq!(
            std::fs::read_to_string(target.join("app/run"))?,
            "#!/bin/sh\necho hello\n"
        );
        assert!(target.join("app/sub").is_dir(), "the sub directory exists");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let run_mode = std::fs::metadata(target.join("app/run"))?
                .permissions()
                .mode();
            assert_eq!(run_mode & 0o777, 0o755, "the run file keeps the exec bit");
            assert_eq!(
                std::fs::read_link(target.join("link"))?,
                PathBuf::from("hello.txt"),
                "the symlink target stays"
            );
        }
        Ok(())
    }

    #[test]
    fn write_tar_writes_a_plain_tar_stream_for_the_remote_transport() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let qcow2 = volume_qcow2(directory.path())?;
        let archive = directory.path().join("volume.tar");

        let exported = write_tar(&qcow2, &archive, &Progress::noop())?;

        assert_eq!(exported.entries(), 5, "entry count");
        assert_eq!(exported.skipped(), 0, "skipped count");
        assert_eq!(exported.bytes(), 27, "regular file bytes");
        let names = tar_names(&archive)?;
        let paths: Vec<&str> = names.iter().map(|(path, _, _)| path.as_str()).collect();
        assert_eq!(
            paths,
            [".", "app", "app/run", "app/sub", "hello.txt", "link"],
            "entry names"
        );
        assert_eq!(tar_file(&archive, "hello.txt")?, "hello\n");
        Ok(())
    }

    #[test]
    fn export_succeeds_into_an_existing_empty_directory() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let qcow2 = volume_qcow2(directory.path())?;
        let target = directory.path().join("out");
        std::fs::create_dir(&target)?;

        export_to_dir(&qcow2, &target, &Progress::noop())?;

        assert_eq!(
            std::fs::read_to_string(target.join("hello.txt"))?,
            "hello\n"
        );
        Ok(())
    }

    #[test]
    fn export_rejects_a_non_empty_target_and_keeps_the_target() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let qcow2 = volume_qcow2(directory.path())?;
        let target = directory.path().join("out");
        std::fs::create_dir(&target)?;
        std::fs::write(target.join("keep.txt"), "keep")?;

        let result = export_to_dir(&qcow2, &target, &Progress::noop());

        assert!(
            matches!(result, Err(Error::InvalidExportTarget { .. })),
            "the target result must fail: {result:?}"
        );
        assert_eq!(
            std::fs::read_to_string(target.join("keep.txt"))?,
            "keep",
            "the pre-existing target stays unchanged"
        );
        assert!(
            temp_siblings(directory.path())?.is_empty(),
            "no temp sibling stays after a failure"
        );
        Ok(())
    }

    #[test]
    fn export_rejects_a_file_target() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let qcow2 = volume_qcow2(directory.path())?;
        let target = directory.path().join("out");
        std::fs::write(&target, "a file")?;

        let result = export_to_dir(&qcow2, &target, &Progress::noop());

        assert!(
            matches!(result, Err(Error::InvalidExportTarget { .. })),
            "the target result must fail: {result:?}"
        );
        assert_eq!(std::fs::read_to_string(&target)?, "a file");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn export_rejects_a_symlink_target() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let qcow2 = volume_qcow2(directory.path())?;
        let real = directory.path().join("real");
        std::fs::create_dir(&real)?;
        let target = directory.path().join("out");
        std::os::unix::fs::symlink(&real, &target)?;

        let result = export_to_dir(&qcow2, &target, &Progress::noop());

        assert!(
            matches!(result, Err(Error::InvalidExportTarget { .. })),
            "the target result must fail: {result:?}"
        );
        assert!(
            real.read_dir()
                .map(|mut entries| entries.next().is_none())?,
            "the real directory stays empty"
        );
        Ok(())
    }

    #[test]
    fn a_failed_export_leaves_a_missing_target_missing() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let qcow2 = directory.path().join("broken.qcow2");
        std::fs::write(&qcow2, b"not a qcow2 image")?;
        let target = directory.path().join("out");

        let result = export_to_dir(&qcow2, &target, &Progress::noop());

        assert!(result.is_err(), "the broken image must fail: {result:?}");
        assert!(!target.exists(), "no target stays after a failure");
        assert!(
            temp_siblings(directory.path())?.is_empty(),
            "no temp sibling stays after a failure"
        );
        Ok(())
    }

    #[test]
    fn exports_hard_links_as_files_with_one_inode() -> Result<()> {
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
        let target = directory.path().join("out");

        let exported = export_to_dir(&qcow2, &target, &Progress::noop())?;

        assert_eq!(exported.entries(), 2, "entry count");
        assert_eq!(exported.bytes(), 6, "regular file bytes");
        assert_eq!(
            std::fs::read_to_string(target.join("hello.txt"))?,
            "hello\n"
        );
        assert_eq!(
            std::fs::read_to_string(target.join("hello-copy.txt"))?,
            "hello\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let first = std::fs::metadata(target.join("hello.txt"))?.ino();
            let second = std::fs::metadata(target.join("hello-copy.txt"))?.ino();
            assert_eq!(first, second, "hard links share one inode");
        }
        Ok(())
    }

    #[test]
    fn exports_a_long_symlink_target() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let link_target = format!("{}/deep/target.txt", "a".repeat(90));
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
                Some(&link_target),
                None,
                None,
                None,
                None,
                None,
            )?;
            Ok(())
        })?;
        let target = directory.path().join("out");

        export_to_dir(&qcow2, &target, &Progress::noop())?;

        #[cfg(unix)]
        assert_eq!(
            std::fs::read_link(target.join("long-link"))?,
            PathBuf::from(&link_target),
            "long symlink target"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn export_masks_setuid_from_the_file_mode() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let qcow2 = volume_qcow2_with(directory.path(), |formatter| {
            let data = b"tool\n";
            let mut cursor = Cursor::new(&data[..]);
            formatter.create(
                "/tool",
                0o104755,
                None,
                None,
                Some(&mut cursor),
                None,
                None,
                None,
            )?;
            Ok(())
        })?;
        let target = directory.path().join("out");

        export_to_dir(&qcow2, &target, &Progress::noop())?;

        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(target.join("tool"))?.permissions().mode();
        assert_eq!(mode & 0o7777, 0o755, "the setuid bit must drop");
        Ok(())
    }

    #[test]
    fn export_skips_a_special_file_and_counts_it() -> Result<()> {
        use std::io::{Seek as _, SeekFrom, Write as _};

        let directory = tempfile::tempdir()?;
        // The formatter cannot create a FIFO inode. The test creates
        // an empty regular file and patches the inode mode in the raw
        // image to a FIFO mode. The export walk then sees a special
        // file.
        let raw = directory.path().join("volume.ext4");
        {
            let mut formatter = arcbox_ext4::Formatter::new(&raw, 4096, MIN_IMAGE_SIZE)?;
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
            formatter.create("/pipe", 0o100644, None, None, None, None, None, None)?;
            formatter.close()?;
        }
        {
            let mut reader = arcbox_ext4::Reader::new(&raw)?;
            let (pipe_inode, _) = reader.stat_no_follow("/pipe")?;
            let group = reader.get_group_descriptor(0)?;
            let superblock = reader.superblock();
            let block_size = 1024_u64 << superblock.log_block_size;
            let index = (u64::from(pipe_inode) - 1) % u64::from(superblock.inodes_per_group);
            let offset = u64::from(group.inode_table_lo) * block_size
                + index * u64::from(superblock.inode_size);
            drop(reader);
            let fifo_mode: u16 = 0o010644;
            let mut file = std::fs::OpenOptions::new().write(true).open(&raw)?;
            file.seek(SeekFrom::Start(offset))?;
            file.write_all(&fifo_mode.to_le_bytes())?;
        }
        let qcow2 = directory.path().join("volume.qcow2");
        convert(&raw, &qcow2)?;
        let target = directory.path().join("out");

        let exported = export_to_dir(&qcow2, &target, &Progress::noop())?;

        assert_eq!(exported.skipped(), 1, "one special file is skipped");
        assert!(!target.join("pipe").exists(), "the fifo is not recreated");
        assert_eq!(
            std::fs::read_to_string(target.join("hello.txt"))?,
            "hello\n"
        );
        Ok(())
    }

    #[test]
    fn extract_rejects_an_entry_with_a_parent_component() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut bytes = Vec::new();
        {
            let mut builder = Builder::new(&mut bytes);
            let mut header = Header::new_gnu();
            header.set_mode(0o644);
            header.set_mtime(0);
            header.set_size(4);
            builder.append_data(&mut header, "evil.txt", b"evil".as_slice())?;
            builder.finish()?;
        }
        // The tar builder rejects a `..` name. Patch the header name
        // field to the unsafe name and recompute the header checksum.
        // The extractor must reject the patched entry.
        bytes[0..11].copy_from_slice(b"../evil.txt");
        bytes[11] = 0;
        for byte in &mut bytes[148..156] {
            *byte = b' ';
        }
        let checksum: u32 = bytes[..512].iter().map(|byte| u32::from(*byte)).sum();
        let field = format!("{checksum:06o}\0 ");
        bytes[148..156].copy_from_slice(field.as_bytes());
        let target = directory.path().join("out");

        let result = extract_tar_to_dir(Cursor::new(bytes), &target);

        assert!(
            matches!(result, Err(Error::InvalidExportEntry(_))),
            "the entry must fail: {result:?}"
        );
        assert!(
            !directory.path().join("evil.txt").exists(),
            "no file escapes the target"
        );
        assert!(!target.exists(), "no target stays after a failure");
        Ok(())
    }

    #[test]
    fn extract_rejects_a_file_under_a_symlink_component() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let outside = directory.path().join("outside");
        std::fs::create_dir(&outside)?;
        let mut bytes = Vec::new();
        {
            let mut builder = Builder::new(&mut bytes);
            add_link(&mut builder, "a", &outside.to_string_lossy())?;
            let mut header = Header::new_gnu();
            header.set_mode(0o644);
            header.set_mtime(0);
            header.set_size(4);
            builder.append_data(&mut header, "a/evil.txt", b"evil".as_slice())?;
            builder.finish()?;
        }
        let target = directory.path().join("out");

        let result = extract_tar_to_dir(Cursor::new(bytes), &target);

        assert!(
            matches!(result, Err(Error::InvalidExportEntry(_))),
            "the entry must fail: {result:?}"
        );
        assert!(
            !outside.join("evil.txt").exists(),
            "no file is written through the symlink"
        );
        Ok(())
    }

    #[test]
    fn extract_skips_a_fifo_entry_and_counts_it() -> Result<()> {
        let mut bytes = Vec::new();
        {
            let mut builder = Builder::new(&mut bytes);
            let mut header = Header::new_gnu();
            header.set_mode(0o644);
            header.set_mtime(0);
            header.set_size(0);
            header.set_entry_type(EntryType::Fifo);
            builder.append_data(&mut header, "pipe", std::io::empty())?;
            builder.finish()?;
        }
        let directory = tempfile::tempdir()?;
        let target = directory.path().join("out");

        let exported = extract_tar_to_dir(Cursor::new(bytes), &target)?;

        assert_eq!(exported.skipped(), 1, "one fifo is skipped");
        assert_eq!(exported.entries(), 0, "no entry is written");
        assert!(!target.join("pipe").exists(), "the fifo is not recreated");
        Ok(())
    }

    #[test]
    fn exported_counts_have_getters() {
        let exported = Exported {
            entries: 3,
            skipped: 1,
            bytes: 42,
        };
        assert_eq!(exported.entries(), 3);
        assert_eq!(exported.skipped(), 1);
        assert_eq!(exported.bytes(), 42);
    }
}
