//! Directory snapshots: spool a host directory to one tar file, then build
//! one qcow2 disk from the tar file.
//!
//! A snapshot is job-scoped and ephemeral. The spool step reads the host
//! directory one time. Host changes after the spool step are not in the
//! snapshot. The disk step writes the slot qcow2 directly to the path that
//! the caller gives. The snapshot tar file and the snapshot qcow2 file
//! never enter the object store.
//!
//! The tar file is an internal spool format only. No user creates a
//! snapshot tar file. No user mounts a tar file.
//!
//! # The `.cakweignore` file
//!
//! The spool step reads `.cakweignore` at the root of the snapshot
//! directory. The spool step also reads `.cakweignore` in each
//! subdirectory it enters. A nested file governs the subtree below
//! its directory. Patterns in a nested file anchor at that directory.
//! A deeper file wins over a shallower file. Each `.cakweignore`
//! file at an entered level enters the tar file as a regular file.
//!
//! Each line holds one pattern. The spool step ignores a blank line. The
//! spool step ignores a line that starts with `#`.
//!
//! A line that starts with `!` negates the pattern. A negated pattern
//! includes a file that an earlier pattern excludes. The last matching
//! pattern decides.
//!
//! A trailing `/` matches directories only.
//!
//! A leading `/` anchors the pattern at the directory that holds the
//! ignore file. A pattern with a `/` in the middle also anchors at
//! that directory. A pattern without a `/` matches the basename at
//! any depth below that directory.
//!
//! The character `*` matches zero or more characters. The character `*`
//! does not cross `/`. The character `?` matches one character. The
//! character `?` does not cross `/`. The text `**` crosses `/`. A
//! character class such as `[a-z]` matches one character in the class.
//!
//! A backslash before a leading `#` or `!` removes the special meaning.
//! The first character is then a literal `#` or `!`.
//!
//! The spool step does not descend into an excluded directory. A negation
//! cannot include a file inside an excluded directory. The traversal
//! never sees the file.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use cakwe_progress::{Progress, ProgressEvent, ProgressThrottle};
use tar::{Builder, EntryType, Header};

use crate::disk::ext4::{Ext4Disk, Ext4Error};
use crate::disk::oci::{TarMeasure, measure_and_digest_file};
use crate::disk::size::{GROUP_ALIGN, plan_size};

/// A result with [`SnapshotError`] as the error type.
pub(crate) type Result<T> = std::result::Result<T, SnapshotError>;

/// An error from the snapshot spool.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SnapshotError {
    /// The snapshot directory does not exist or is not a directory.
    #[error(
        "the snapshot directory `{0}` does not exist or is not a directory. \
         Set `dir` to an existing directory."
    )]
    InvalidSnapshotDir(PathBuf),

    /// The snapshot directory holds a special file.
    #[error(
        "the file `{0}` in the snapshot directory is not a regular file, a directory, \
         or a symbolic link. Remove the file or add the file name to `.cakweignore`."
    )]
    SnapshotSpecialFile(PathBuf),

    /// A path is not valid UTF-8.
    #[error("the path is not valid UTF-8: `{0}`")]
    InvalidPath(PathBuf),

    /// A file read or write failed.
    #[error("the disk builder could not read or write a file: {0}")]
    Io(#[from] std::io::Error),

    /// The ext4 stage returned an error.
    #[error(transparent)]
    Ext4(#[from] crate::disk::ext4::Ext4Error),

    /// The OCI layer stage returned an error.
    #[error(transparent)]
    Oci(#[from] crate::disk::oci::OciError),

    /// A digest operation returned an error.
    #[error("the object store returned an error: {0}")]
    Digest(#[from] crate::store::DigestError),

    /// The filesystem has no space for a snapshot write. The text
    /// matches `DiskError::OutOfSpace`. A pin test in each module
    /// holds the shared text.
    #[error(
        "the disk write to `{path}` failed while {operation}: {source}. Free space at `{path}`."
    )]
    OutOfSpace {
        /// The full path the write needed. The value is the parent
        /// directory when the write failed while creating the
        /// temporary directory.
        path: PathBuf,
        /// The operation that the write served.
        operation: &'static str,
        /// The io error.
        #[source]
        source: std::io::Error,
    },

    /// The snapshot content does not fit the planned image size.
    #[error(
        "the snapshot at `{guest_path}` exceeds the planned image size (files: `{files}`, directories: `{directories}`). Exclude files with `.cakweignore`, or split the directory."
    )]
    SnapshotTooLarge {
        /// The guest mount path of the snapshot.
        guest_path: String,
        /// The measured file count.
        files: u64,
        /// The measured directory count.
        directories: u64,
    },
}

impl SnapshotError {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidSnapshotDir(_) => "disk.invalid_snapshot_dir",
            Self::SnapshotSpecialFile(_) => "disk.snapshot_special_file",
            Self::InvalidPath(_) => "disk.invalid_path",
            Self::Io(_) => "disk.io",
            Self::Ext4(error) => error.code(),
            Self::Oci(error) => error.code(),
            Self::Digest(error) => error.code(),
            Self::SnapshotTooLarge { .. } => "disk.snapshot_too_large",
            Self::OutOfSpace { .. } => "disk.out_of_space",
        }
    }
}

impl From<crate::disk::qcow2::Qcow2Error> for SnapshotError {
    fn from(error: crate::disk::qcow2::Qcow2Error) -> Self {
        match error {
            crate::disk::qcow2::Qcow2Error::Io(io) => Self::Io(io),
        }
    }
}

/// Map one canonicalize failure to a snapshot error.
///
/// A missing source is an invalid snapshot directory. Each other
/// failure is an io error.
fn snapshot_dir_error(error: std::io::Error, source: &Path) -> SnapshotError {
    if error.kind() == std::io::ErrorKind::NotFound {
        SnapshotError::InvalidSnapshotDir(source.to_path_buf())
    } else {
        SnapshotError::Io(error)
    }
}

/// Map one `.cakweignore` metadata failure to a snapshot error.
fn ignore_metadata_error(error: std::io::Error) -> SnapshotError {
    SnapshotError::Io(error)
}

/// The minimum free space beyond the measured snapshot content.
///
/// A snapshot disk is always writable in the guest. Guest tools write
/// caches, temp files, and generated files in the working copy. The
/// disk builder adds at least this much room beyond the measured
/// footprint of the source content. The value is 1 GiB.
const SNAPSHOT_MIN_FREE: u64 = 1024 * 1024 * 1024;

/// Spool the directory at `source` to one plain tar file at `tar_path`.
///
/// The function reports no progress. Use [`spool_dir_with_progress`] to
/// report spool progress.
///
/// # Errors
///
/// Returns the same errors as [`spool_dir_with_progress`].
pub fn spool_dir(source: &Path, tar_path: &Path) -> Result<()> {
    spool_dir_with_progress(
        source,
        tar_path,
        &source.to_string_lossy(),
        &Progress::noop(),
    )
}

/// Spool the directory at `source` to one plain tar file at `tar_path`.
///
/// The function walks the tree in sorted order. The function includes
/// dotfiles. The function preserves empty directories. The function
/// masks each mode to `0o777`. The function preserves each modification
/// time. The function stores a symbolic link as a symbolic link entry.
/// The function never follows a symbolic link. A symbolic link to a
/// directory is not descended. A broken symbolic link is preserved.
///
/// The function reads `.cakweignore` at the root of `source` and in
/// each subdirectory it enters. Each ignore file enters the tar
/// file as a regular entry.
/// The function does not descend into an excluded directory.
///
/// The parent directory of `tar_path` must exist. The function creates
/// `tar_path` and replaces the file at `tar_path` when the file exists.
///
/// The function counts the regular file bytes in the tree first. The
/// count obeys the same ignore rules as the spool walk. The function
/// reports one start event with the count. The function reports
/// periodic progress events while the function copies file data. The
/// function reports one finish event after the tar file is complete.
/// `label` names the snapshot in each event. The caller should pass
/// one stable name for the snapshot.
///
/// # Errors
///
/// Returns [`SnapshotError::InvalidSnapshotDir`] when `source` does not exist or
/// is not a directory.
/// Returns [`SnapshotError::SnapshotSpecialFile`] when the tree holds a FIFO, a
/// socket, or a device file that no pattern excludes. The error names
/// the path inside the snapshot directory.
/// Returns [`crate::SnapshotError::InvalidPath`] when a path in the tree is not valid
/// UTF-8.
/// Returns [`SnapshotError::Io`] when a file operation fails.
pub fn spool_dir_with_progress(
    source: &Path,
    tar_path: &Path,
    label: &str,
    progress: &Progress,
) -> Result<()> {
    let root = std::fs::canonicalize(source).map_err(|error| snapshot_dir_error(error, source))?;
    if !root.is_dir() {
        return Err(SnapshotError::InvalidSnapshotDir(source.to_path_buf()));
    }

    let mut rules = vec![read_rule_set(&root, "")?];
    let total_bytes = snapshot_total_bytes(&root, "", &mut rules)?;
    progress.report(&ProgressEvent::SnapshotSpoolStarted {
        label: label.to_owned(),
        total_bytes,
    });
    let file = File::create(tar_path)?;
    let mut builder = Builder::new(file);
    let mut state = SpoolState {
        label: label.to_owned(),
        total_bytes,
        done_bytes: 0,
        progress: progress.clone(),
        throttle: ProgressThrottle::new(),
    };
    walk(&root, "", &mut rules, &mut builder, &mut state)?;
    builder.finish()?;
    progress.report(&ProgressEvent::SnapshotSpoolFinished {
        label: label.to_owned(),
        done_bytes: state.done_bytes,
        total_bytes,
    });
    Ok(())
}

/// Build one snapshot qcow2 file at `qcow_path` from the tar file at
/// `tar_path`.
///
/// The function measures and hashes the tar file in one pass before it adds
/// the tar entries to the new filesystem. The function reuses the ext4 and
/// qcow2 machinery. The function writes the qcow2 file directly to
/// `qcow_path`. The function stores no bytes in the object store. The parent
/// directory of `qcow_path` must exist.
/// `guest_path` names the snapshot in an overflow error. The caller
/// passes the guest mount path of the snapshot. `guest_path` must
/// not be empty. The tar file must list each directory as an entry.
/// [`spool_dir`] writes such a file. A tar without directory
/// entries undercounts the inode plan. That tar can fail with
/// [`SnapshotError::SnapshotTooLarge`].
///
/// The caller must keep the tar file until this function returns. The
/// caller deletes the tar file after this function returns when the
/// caller no longer needs the tar content.
///
/// The snapshot disk is always writable in the guest. The function
/// sizes the disk with deliberate headroom for in-job writes. The size
/// is the larger of [`plan_size`] for the measured content with the
/// directory entry bytes, the measured content plus at least 1 GiB of
/// free space, and the size that holds one inode per measured entry.
///
/// Return the virtual size of the qcow2 file in bytes.
///
/// # Errors
///
/// Returns [`SnapshotError::SnapshotTooLarge`] when the content does
/// not fit the planned image. The error names `guest_path`, the file
/// count, and the directory count.
/// Returns [`SnapshotError::OutOfSpace`] when a write on the
/// session filesystem finds no space.
/// Returns [`SnapshotError::Io`] when a file operation fails.
/// Returns [`crate::Ext4Error::Format`] when the ext4 formatter fails.
/// Returns [`crate::OciError::Zstd`] when a zstd stream is not valid. A plain tar
/// file from [`spool_dir`] does not produce this error.
pub fn build_snapshot_qcow2(
    tar_path: &Path,
    qcow_path: &Path,
    guest_path: &str,
    progress: &Progress,
) -> Result<u64> {
    let (measured, digest) = measure_and_digest_file(tar_path)?;
    let size = plan_snapshot_size(&measured);

    let mut seed = digest.hex().as_bytes().to_vec();
    seed.push(0);
    seed.extend_from_slice(qcow_path.to_string_lossy().as_bytes());

    let directory = tempfile::tempdir_in(crate::disk::builder::parent_or_current(qcow_path))
        .map_err(|error| {
            match crate::disk::builder::write_error(
                error,
                crate::disk::builder::parent_or_current(qcow_path),
                "creating the raw snapshot tempdir",
            ) {
                crate::DiskError::OutOfSpace {
                    path,
                    operation,
                    source,
                } => SnapshotError::OutOfSpace {
                    path,
                    operation,
                    source,
                },
                crate::DiskError::Io(source) => SnapshotError::Io(source),
                other => SnapshotError::Io(std::io::Error::other(other.to_string())),
            }
        })?;
    let raw = directory.path().join("snapshot.ext4");
    let mut disk = Ext4Disk::create(&raw, size, &seed)
        .map_err(|error| snapshot_overflow(error, &measured, guest_path, &raw))?;
    disk.add_tar(File::open(tar_path)?)
        .map_err(|error| snapshot_overflow(error, &measured, guest_path, &raw))?;
    let image = disk
        .finish()
        .map_err(|error| snapshot_overflow(error, &measured, guest_path, &raw))?;

    let converted = crate::disk::qcow2::convert_with_progress(image.path(), qcow_path, progress)
        .map_err(|error| match error {
            crate::disk::qcow2::Qcow2Error::Io(source)
                if source.kind() == std::io::ErrorKind::StorageFull =>
            {
                SnapshotError::OutOfSpace {
                    path: qcow_path.to_path_buf(),
                    operation: "converting the raw snapshot image",
                    source,
                }
            }
            other => other.into(),
        })?;
    Ok(converted.size())
}

/// Return the snapshot disk size for one measured footprint.
///
/// The byte plan adds the directory entry bytes before slack and
/// rounding. The byte total already holds one legacy block per
/// directory. The overlap stays within the slack. The free space
/// minimum stays on the byte total. The inode plan holds one
/// allocatable inode per file and per non-root directory. The plan
/// adds eleven reserved inodes below the first allocatable inode.
/// The root directory and the `lost+found` directory sit in the
/// reserved range. The return value is a multiple of one block
/// group.
fn plan_snapshot_size(measured: &TarMeasure) -> u64 {
    let planned = plan_size(measured.bytes.saturating_add(measured.directory_bytes));
    let minimum = measured
        .bytes
        .saturating_add(SNAPSHOT_MIN_FREE)
        .div_ceil(GROUP_ALIGN)
        .saturating_mul(GROUP_ALIGN);
    let inodes = measured
        .files
        .saturating_add(measured.directories.saturating_sub(1))
        .saturating_add(11);
    let inode_size = inodes
        .saturating_mul(cakwe_ext4::BYTES_PER_INODE)
        .div_ceil(GROUP_ALIGN)
        .saturating_mul(GROUP_ALIGN);
    planned.max(minimum).max(inode_size)
}

/// Map one ext4 build failure to a snapshot size error.
///
/// A host filesystem out-of-space failure reads as
/// [`SnapshotError::OutOfSpace`] with the write `path`. A size
/// failure at image creation or in the writer reads as
/// [`SnapshotError::SnapshotTooLarge`] with the measured counts.
/// Each other failure keeps the ext4 error.
fn snapshot_overflow(
    error: Ext4Error,
    measured: &TarMeasure,
    guest_path: &str,
    path: &Path,
) -> SnapshotError {
    match error {
        Ext4Error::Io(source) if source.kind() == std::io::ErrorKind::StorageFull => {
            SnapshotError::OutOfSpace {
                path: path.to_path_buf(),
                operation: "writing the raw snapshot image",
                source,
            }
        }
        Ext4Error::Storage(cakwe_ext4::StorageError::Io(source))
            if source.kind() == std::io::ErrorKind::StorageFull =>
        {
            SnapshotError::OutOfSpace {
                path: path.to_path_buf(),
                operation: "writing the raw snapshot image",
                source,
            }
        }
        Ext4Error::Format(cakwe_ext4::WriteError::Storage(cakwe_ext4::StorageError::Io(
            source,
        ))) if source.kind() == std::io::ErrorKind::StorageFull => SnapshotError::OutOfSpace {
            path: path.to_path_buf(),
            operation: "writing the raw snapshot image",
            source,
        },
        Ext4Error::Format(
            cakwe_ext4::WriteError::OutOfSpace | cakwe_ext4::WriteError::OutOfInodes,
        )
        | Ext4Error::Geometry(_)
        | Ext4Error::Size(_)
        | Ext4Error::Storage(cakwe_ext4::StorageError::SizeTooLarge(_)) => {
            SnapshotError::SnapshotTooLarge {
                guest_path: guest_path.to_owned(),
                files: measured.files,
                directories: measured.directories,
            }
        }
        other => SnapshotError::Ext4(other),
    }
}

/// One `.cakweignore` pattern.
#[derive(Debug)]
struct IgnoreRule {
    /// The pattern includes a match. A normal pattern excludes a match.
    negated: bool,
    /// The pattern matches directories only.
    dir_only: bool,
    /// The pattern anchors at the directory that holds the ignore file.
    anchored: bool,
    /// The pattern segments, split at `/`.
    segments: Vec<String>,
}

/// One `.cakweignore` file scope.
///
/// The base is the snapshot-relative directory that holds the file.
/// An empty base is the snapshot root.
struct RuleSet {
    base: String,
    rules: Vec<IgnoreRule>,
}

/// Read the ignore file scope for one directory.
///
/// The function reads `.cakweignore` inside `directory`.
/// A missing file gives an empty rule list.
fn read_rule_set(directory: &Path, base: &str) -> Result<RuleSet> {
    Ok(RuleSet {
        base: base.to_owned(),
        rules: read_ignore_rules(&directory.join(".cakweignore"))?,
    })
}

/// Read the ignore rules from `path`.
///
/// Return no rules when the file does not exist.
/// Return no rules when the path is not a regular file.
/// A symbolic link counts as not a regular file.
/// The walk includes each `.cakweignore` file as a regular entry.
fn read_ignore_rules(path: &Path) -> Result<Vec<IgnoreRule>> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Vec::new());
        }
        Err(error) => return Err(ignore_metadata_error(error)),
    };
    if !metadata.is_file() {
        return Ok(Vec::new());
    }
    let text = std::fs::read_to_string(path)?;
    Ok(parse_ignore_rules(&text))
}

/// Parse `.cakweignore` text into rules, in document order.
fn parse_ignore_rules(text: &str) -> Vec<IgnoreRule> {
    let mut rules = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim_end();
        if line.is_empty() {
            continue;
        }
        let (negated, pattern) = if let Some(rest) = line.strip_prefix("\\#") {
            (false, format!("#{rest}"))
        } else if let Some(rest) = line.strip_prefix("\\!") {
            (false, format!("!{rest}"))
        } else if line.starts_with('#') {
            continue;
        } else if let Some(rest) = line.strip_prefix('!') {
            (true, rest.to_owned())
        } else {
            (false, line.to_owned())
        };

        let (pattern, dir_only) = match pattern.strip_suffix('/') {
            Some(stripped) => (stripped.to_owned(), true),
            None => (pattern, false),
        };
        if pattern.is_empty() {
            continue;
        }
        let (pattern, anchored) = if let Some(rest) = pattern.strip_prefix('/') {
            (rest.to_owned(), true)
        } else if let Some(rest) = pattern.strip_prefix("./") {
            (rest.to_owned(), true)
        } else if pattern.contains('/') {
            (pattern, true)
        } else {
            (pattern, false)
        };
        if pattern.is_empty() {
            continue;
        }
        let segments: Vec<String> = pattern
            .split('/')
            .filter(|segment| !segment.is_empty())
            .map(str::to_owned)
            .collect();
        if segments.is_empty() {
            continue;
        }
        rules.push(IgnoreRule {
            negated,
            dir_only,
            anchored,
            segments,
        });
    }
    rules
}

/// Return `true` when `relative` is excluded by `rule_sets`.
///
/// Sets apply from the shallowest to the deepest directory.
/// The last matching rule decides. A normal rule excludes. A negated
/// rule includes. The `is_dir` value is `true` only for a real directory.
/// A symbolic link to a directory is not a directory for this check.
fn is_ignored(rule_sets: &[RuleSet], relative: &str, is_dir: bool) -> bool {
    let mut ignored = false;
    for set in rule_sets {
        let remainder = if set.base.is_empty() {
            relative
        } else if let Some(rest) = relative
            .strip_prefix(set.base.as_str())
            .and_then(|rest| rest.strip_prefix('/'))
        {
            rest
        } else {
            continue;
        };
        let path_segments: Vec<&str> = remainder.split('/').collect();
        for rule in &set.rules {
            if rule.dir_only && !is_dir {
                continue;
            }
            let matched = if rule.anchored {
                match_segments(&rule.segments, &path_segments)
            } else {
                let basename = path_segments.last().copied().unwrap_or_default();
                segment_match(&rule.segments[0], basename)
            };
            if matched {
                ignored = !rule.negated;
            }
        }
    }
    ignored
}

/// Return `true` when the pattern segments match all path segments.
///
/// A `**` segment matches zero or more path segments. Each other
/// segment matches one path segment with [`segment_match`].
fn match_segments(pattern: &[String], path: &[&str]) -> bool {
    if pattern.is_empty() {
        return path.is_empty();
    }
    if pattern[0] == "**" {
        for count in 0..=path.len() {
            if match_segments(&pattern[1..], &path[count..]) {
                return true;
            }
        }
        return false;
    }
    if path.is_empty() {
        return false;
    }
    segment_match(&pattern[0], path[0]) && match_segments(&pattern[1..], &path[1..])
}

/// Return `true` when the pattern matches the text inside one segment.
///
/// The character `*` matches zero or more characters. The character `?`
/// matches one character. A character class `[a-z]` matches one
/// character in the class. A backslash escapes the next character. The
/// text and the pattern hold no `/` character in this call.
fn segment_match(pattern: &str, text: &str) -> bool {
    let pattern_chars: Vec<char> = pattern.chars().collect();
    let text_chars: Vec<char> = text.chars().collect();
    match_here(&pattern_chars, &text_chars)
}

/// Match the pattern remainder against the text remainder.
fn match_here(pattern: &[char], text: &[char]) -> bool {
    if pattern.is_empty() {
        return text.is_empty();
    }
    match pattern[0] {
        '*' => {
            let mut rest = pattern;
            while rest.first() == Some(&'*') {
                rest = &rest[1..];
            }
            if rest.is_empty() {
                return true;
            }
            for count in 0..=text.len() {
                if match_here(rest, &text[count..]) {
                    return true;
                }
            }
            false
        }
        '?' => !text.is_empty() && match_here(&pattern[1..], &text[1..]),
        '[' => match_class(pattern, text),
        '\\' => {
            if pattern.len() > 1 {
                !text.is_empty() && text[0] == pattern[1] && match_here(&pattern[2..], &text[1..])
            } else {
                !text.is_empty() && text[0] == '\\' && match_here(&pattern[1..], &text[1..])
            }
        }
        character => {
            !text.is_empty() && text[0] == character && match_here(&pattern[1..], &text[1..])
        }
    }
}

/// Match a character class at the start of the pattern.
fn match_class(pattern: &[char], text: &[char]) -> bool {
    if text.is_empty() {
        return false;
    }
    let Some((whether_match, rest)) = class_match(pattern, text[0]) else {
        return text[0] == '[' && match_here(&pattern[1..], &text[1..]);
    };
    whether_match && match_here(rest, &text[1..])
}

/// Parse the character class at the start of `pattern`.
///
/// Return the match result for `character` and the pattern remainder
/// after the class. Return `None` when the class has no closing `]`.
///
fn class_match(pattern: &[char], character: char) -> Option<(bool, &[char])> {
    let mut index = 1;
    let negated = matches!(pattern.get(index), Some('!' | '^'));
    if negated {
        index += 1;
    }
    let start = index;
    if pattern.get(index) == Some(&']') {
        index += 1;
    }
    while index < pattern.len() && pattern[index] != ']' {
        index += 1;
    }
    if index >= pattern.len() {
        return None;
    }
    let content = &pattern[start..index];
    let mut matched = false;
    let mut position = 0;
    while position < content.len() {
        if position + 2 < content.len() && content[position + 1] == '-' {
            let low = content[position];
            let high = content[position + 2];
            if low <= character && character <= high {
                matched = true;
            }
            position += 3;
        } else {
            if content[position] == character {
                matched = true;
            }
            position += 1;
        }
    }
    Some((matched != negated, &pattern[index + 1..]))
}

/// The state of one snapshot spool with progress reports.
struct SpoolState {
    /// The name of the snapshot.
    label: String,
    /// The total regular file bytes in the snapshot directory.
    total_bytes: u64,
    /// The regular file bytes copied so far.
    done_bytes: u64,
    /// The sink for spool progress events.
    progress: Progress,
    /// The gate for periodic progress events.
    throttle: ProgressThrottle,
}

/// A file reader that counts the bytes that the tar writer reads.
///
/// The reader reports progress when the throttle gate is due. The
/// reader reports no progress at the total. The finish event follows
/// the spool walk and reports the final count.
struct CountingReader<'a> {
    /// The snapshot file.
    inner: File,
    /// The spool state.
    state: &'a mut SpoolState,
}

impl Read for CountingReader<'_> {
    /// Read file data and count the bytes that the read returns.
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.inner.read(buffer)?;
        if count > 0 {
            self.state.done_bytes = self
                .state
                .done_bytes
                .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
            let done_bytes = self.state.done_bytes;
            let total_bytes = self.state.total_bytes;
            if done_bytes < total_bytes && self.state.throttle.should_report(done_bytes) {
                let label = self.state.label.clone();
                self.state
                    .progress
                    .report(&ProgressEvent::SnapshotSpoolProgress {
                        label,
                        done_bytes,
                        total_bytes,
                    });
            }
        }
        Ok(count)
    }
}

/// Return the total regular file bytes below `directory`.
///
/// The count obeys the same ignore rules as the spool walk. The count
/// counts each entered `.cakweignore` entry. A symbolic link counts zero
/// bytes. The function does not descend into a symbolic link.
fn snapshot_total_bytes(directory: &Path, prefix: &str, rules: &mut Vec<RuleSet>) -> Result<u64> {
    let mut total = 0_u64;
    let mut entries: Vec<std::fs::DirEntry> = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        entries.push(entry?);
    }
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry
            .file_name()
            .to_str()
            .ok_or_else(|| SnapshotError::InvalidPath(entry.path()))?
            .to_owned();
        let relative = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let metadata = entry.metadata()?;
        let file_type = metadata.file_type();
        let is_dir = file_type.is_dir();
        if is_ignored(rules, &relative, is_dir) {
            continue;
        }

        if is_dir {
            rules.push(read_rule_set(&entry.path(), &relative)?);
            let result = snapshot_total_bytes(&entry.path(), &relative, rules);
            rules.pop();
            total = total.saturating_add(result?);
        } else if file_type.is_symlink() {
            continue;
        } else if file_type.is_file() {
            total = total.saturating_add(metadata.len());
        } else {
            return Err(SnapshotError::SnapshotSpecialFile(PathBuf::from(&relative)));
        }
    }
    Ok(total)
}

/// Walk one directory and append each included entry to the tar writer.
///
/// The `prefix` value is the snapshot-relative path of `directory`, or an
/// empty string for the root. Entries visit in sorted file name order.
fn walk<W: std::io::Write>(
    directory: &Path,
    prefix: &str,
    rules: &mut Vec<RuleSet>,
    builder: &mut Builder<W>,
    state: &mut SpoolState,
) -> Result<()> {
    let mut entries: Vec<std::fs::DirEntry> = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        entries.push(entry?);
    }
    entries.sort_by_key(|entry| entry.file_name());

    for entry in entries {
        let name = entry
            .file_name()
            .to_str()
            .ok_or_else(|| SnapshotError::InvalidPath(entry.path()))?
            .to_owned();
        let relative = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let metadata = entry.metadata()?;
        let file_type = metadata.file_type();
        let is_dir = file_type.is_dir();
        if is_ignored(rules, &relative, is_dir) {
            continue;
        }

        if is_dir {
            append_header(builder, &relative, &metadata, EntryType::Directory, 0)?;
            rules.push(read_rule_set(&entry.path(), &relative)?);
            let result = walk(&entry.path(), &relative, rules, builder, state);
            rules.pop();
            result?;
        } else if file_type.is_symlink() {
            let target = std::fs::read_link(entry.path())?;
            let target_text = target
                .to_str()
                .ok_or_else(|| SnapshotError::InvalidPath(target.clone()))?;
            let mut header = header(&metadata, EntryType::Symlink, 0);
            builder.append_link(&mut header, &relative, target_text)?;
        } else if file_type.is_file() {
            let mut header = header(&metadata, EntryType::Regular, metadata.len());
            let file = File::open(entry.path())?;
            let reader = CountingReader { inner: file, state };
            builder.append_data(&mut header, &relative, reader)?;
        } else {
            return Err(SnapshotError::SnapshotSpecialFile(PathBuf::from(&relative)));
        }
    }
    Ok(())
}

/// Append one directory entry for `relative` to the tar writer.
fn append_header<W: std::io::Write>(
    builder: &mut Builder<W>,
    relative: &str,
    metadata: &std::fs::Metadata,
    entry_type: EntryType,
    size: u64,
) -> Result<()> {
    let mut header = header(metadata, entry_type, size);
    builder.append_data(&mut header, relative, std::io::empty())?;
    Ok(())
}

/// Build a tar header from host metadata.
///
/// The mode is masked to `0o777`. The mask strips setuid and setgid bits.
fn header(metadata: &std::fs::Metadata, entry_type: EntryType, size: u64) -> Header {
    let mut header = Header::new_gnu();
    header.set_mode(mode_of(metadata));
    header.set_mtime(mtime_of(metadata));
    header.set_uid(0);
    header.set_gid(0);
    header.set_entry_type(entry_type);
    header.set_size(size);
    header
}

/// Return the permission bits of a host file, masked to `0o777`.
#[cfg(unix)]
fn mode_of(metadata: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o777
}

/// Return a permissive mode on a host without Unix permission bits.
#[cfg(not(unix))]
fn mode_of(_metadata: &std::fs::Metadata) -> u32 {
    crate::disk::ext4::DEFAULT_FILE_MODE
}

/// Return the modification time in seconds since the Unix epoch.
///
/// Return zero when the host time is before the Unix epoch or is not
/// available.
fn mtime_of(metadata: &std::fs::Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |duration| duration.as_secs())
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    assert_send_sync::<SnapshotError>();
};
#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::path::{Path, PathBuf};

    use tar::{Archive, EntryType};

    use super::{
        IgnoreRule, RuleSet, build_snapshot_qcow2, is_ignored, parse_ignore_rules,
        plan_snapshot_size, snapshot_overflow, spool_dir, spool_dir_with_progress,
    };
    use super::{Result, SnapshotError};
    use crate::disk::export::export_to_dir;
    use crate::disk::oci::TarMeasure;
    use cakwe_progress::{Progress, ProgressEvent};

    /// Create one source directory with the given relative files.
    fn source_with(files: &[(&str, &str)]) -> Result<(tempfile::TempDir, PathBuf)> {
        let directory = tempfile::tempdir()?;
        for (relative, content) in files {
            let path = directory.path().join(relative);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&path, content)?;
        }
        let path = directory.path().to_owned();
        Ok((directory, path))
    }

    /// Spool `source` to a tar file in `directory` and return the tar path.
    fn spool(source: &Path, directory: &Path) -> Result<PathBuf> {
        let tar_path = directory.join("snapshot.tar");
        spool_dir(source, &tar_path)?;
        Ok(tar_path)
    }

    /// Read the entry paths and types of one spool tar file.
    fn tar_entries(tar_path: &Path) -> Result<Vec<(String, EntryType)>> {
        let mut entries = Vec::new();
        for entry in Archive::new(std::fs::File::open(tar_path)?).entries()? {
            let entry = entry?;
            entries.push((
                entry.path()?.to_string_lossy().into_owned(),
                entry.header().entry_type(),
            ));
        }
        Ok(entries)
    }

    /// Read the content of one file entry from one spool tar file.
    fn tar_text(tar_path: &Path, wanted: &str) -> std::io::Result<String> {
        for entry in Archive::new(std::fs::File::open(tar_path)?).entries()? {
            let mut entry = entry?;
            if entry.path()?.to_string_lossy() == wanted {
                let mut text = String::new();
                entry.read_to_string(&mut text)?;
                return Ok(text);
            }
        }
        Err(std::io::Error::other(format!(
            "the tar file has no entry `{wanted}`"
        )))
    }

    /// Spool `source` with progress capture. Return the captured events.
    fn spool_with_progress_capture(source: &Path, directory: &Path) -> Result<Vec<ProgressEvent>> {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = seen.clone();
        let progress = Progress::from_closure(move |event| {
            if let Ok(mut events) = recorded.lock() {
                events.push(event.clone());
            }
        });
        let tar_path = directory.join("snapshot.tar");
        spool_dir_with_progress(source, &tar_path, "/data", &progress)?;
        let events = match seen.lock() {
            Ok(events) => events.clone(),
            Err(_) => {
                return Err(SnapshotError::Io(std::io::Error::other(
                    "the test lock is poisoned",
                )));
            }
        };
        Ok(events)
    }

    /// Return the sorted entry paths of one spool tar file.
    fn tar_paths(source: &Path, directory: &Path) -> Result<Vec<String>> {
        let tar_path = spool(source, directory)?;
        Ok(tar_entries(&tar_path)?
            .into_iter()
            .map(|(path, _)| path)
            .collect())
    }

    #[test]
    fn spool_includes_dotfiles_and_preserves_empty_directories() -> Result<()> {
        let (source_dir, source) = source_with(&[(".hidden", "secret"), ("visible.txt", "hi")])?;
        std::fs::create_dir(source.join("empty"))?;
        let out = tempfile::tempdir()?;

        let paths = tar_paths(&source, out.path())?;

        assert_eq!(paths, [".hidden", "empty", "visible.txt"]);
        drop(source_dir);
        Ok(())
    }

    #[test]
    fn spool_walks_in_sorted_order() -> Result<()> {
        let (source_dir, source) = source_with(&[("b.txt", "b"), ("a.txt", "a")])?;
        std::fs::create_dir(source.join("mid"))?;
        std::fs::write(source.join("mid/c.txt"), "c")?;
        let out = tempfile::tempdir()?;

        let paths = tar_paths(&source, out.path())?;

        assert_eq!(paths, ["a.txt", "b.txt", "mid", "mid/c.txt"]);
        drop(source_dir);
        Ok(())
    }

    #[test]
    fn spool_progress_reports_start_progress_and_finish_for_a_large_snapshot() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("source");
        std::fs::create_dir(&source)?;
        let total = 20 * 1024 * 1024_u64;
        std::fs::write(
            source.join("data.bin"),
            vec![b'x'; usize::try_from(total).unwrap_or(usize::MAX)],
        )?;
        let out = tempfile::tempdir()?;

        let events = spool_with_progress_capture(&source, out.path())?;

        assert!(
            matches!(
                events.first(),
                Some(ProgressEvent::SnapshotSpoolStarted { label, total_bytes })
                    if label == "/data" && *total_bytes == total
            ),
            "the first event must start the spool: {events:?}"
        );
        assert!(
            events.iter().any(|event| matches!(
                event,
                ProgressEvent::SnapshotSpoolProgress { label, done_bytes, total_bytes }
                    if label == "/data"
                        && *done_bytes > 0
                        && *done_bytes < *total_bytes
            )),
            "one progress event must report partial bytes: {events:?}"
        );
        assert!(
            matches!(
                events.last(),
                Some(ProgressEvent::SnapshotSpoolFinished { label, done_bytes, total_bytes })
                    if label == "/data" && *done_bytes == total && *total_bytes == total
            ),
            "the last event must finish the spool: {events:?}"
        );
        drop(directory);
        Ok(())
    }

    #[test]
    fn spool_progress_reports_only_start_and_finish_for_a_small_snapshot() -> Result<()> {
        let (source_dir, source) = source_with(&[("hello.txt", "hello")])?;
        let out = tempfile::tempdir()?;

        let events = spool_with_progress_capture(&source, out.path())?;

        assert_eq!(
            events.len(),
            2,
            "a small snapshot must report no periodic progress: {events:?}"
        );
        assert!(matches!(
            events.first(),
            Some(ProgressEvent::SnapshotSpoolStarted { total_bytes: 5, .. })
        ));
        assert!(matches!(
            events.last(),
            Some(ProgressEvent::SnapshotSpoolFinished {
                done_bytes: 5,
                total_bytes: 5,
                ..
            })
        ));
        drop(source_dir);
        Ok(())
    }

    #[test]
    fn spool_progress_total_obeys_the_ignore_rules() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("source");
        std::fs::create_dir(&source)?;
        std::fs::write(source.join(".cakweignore"), "*.log\n")?;
        std::fs::write(source.join("keep.txt"), "keep")?;
        std::fs::write(source.join("drop.log"), vec![b'x'; 20 * 1024 * 1024])?;
        let out = tempfile::tempdir()?;

        let events = spool_with_progress_capture(&source, out.path())?;

        assert_eq!(
            events.len(),
            2,
            "the ignored file must not count: {events:?}"
        );
        assert!(matches!(
            events.first(),
            Some(ProgressEvent::SnapshotSpoolStarted {
                total_bytes: 10,
                ..
            })
        ));
        drop(directory);
        Ok(())
    }

    #[test]
    fn spool_progress_total_obeys_a_nested_ignore_file() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("source");
        std::fs::create_dir_all(source.join("sub"))?;
        std::fs::write(source.join("sub/.cakweignore"), "*.log\n")?;
        std::fs::write(source.join("sub/keep.txt"), "keep")?;
        std::fs::write(source.join("sub/drop.log"), vec![b'x'; 20 * 1024 * 1024])?;
        std::fs::write(source.join("top.log"), "top")?;
        let out = tempfile::tempdir()?;

        let events = spool_with_progress_capture(&source, out.path())?;

        assert!(
            matches!(
                events.first(),
                Some(ProgressEvent::SnapshotSpoolStarted {
                    total_bytes: 13,
                    ..
                })
            ),
            "the nested ignored file must not count: {events:?}"
        );
        drop(directory);
        Ok(())
    }

    #[test]
    fn spool_includes_a_directory_named_ignore_file() -> Result<()> {
        let (source_dir, source) =
            source_with(&[(".cakweignore/inner.txt", "x"), ("keep.txt", "keep")])?;
        let out = tempfile::tempdir()?;

        let paths = tar_paths(&source, out.path())?;

        assert_eq!(
            paths,
            [".cakweignore", ".cakweignore/inner.txt", "keep.txt"]
        );
        drop(source_dir);
        Ok(())
    }

    #[test]
    fn spool_nested_wildcard_leaves_only_the_holding_directory() -> Result<()> {
        let (source_dir, source) = source_with(&[
            ("sub/.cakweignore", "*\n"),
            ("sub/file.txt", "x"),
            ("top.txt", "top"),
        ])?;
        let out = tempfile::tempdir()?;

        let paths = tar_paths(&source, out.path())?;

        assert_eq!(paths, ["sub", "top.txt"]);
        drop(source_dir);
        Ok(())
    }

    #[test]
    fn spool_includes_ignore_files_at_every_level() -> Result<()> {
        let (source_dir, source) = source_with(&[
            (".cakweignore", "*.log\n"),
            ("a/.cakweignore", "x.txt\n"),
            ("a/x.txt", "x"),
            ("a/b/.cakweignore", "y.txt\n"),
            ("a/b/y.txt", "y"),
            ("a/b/keep.txt", "keep"),
            ("keep.txt", "keep"),
        ])?;
        let out = tempfile::tempdir()?;

        let paths = tar_paths(&source, out.path())?;

        assert_eq!(
            paths,
            [
                ".cakweignore",
                "a",
                "a/.cakweignore",
                "a/b",
                "a/b/.cakweignore",
                "a/b/keep.txt",
                "keep.txt"
            ]
        );
        drop(source_dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn spool_includes_a_symlink_named_ignore_file_as_a_link() -> Result<()> {
        let (source_dir, source) = source_with(&[("keep.txt", "keep"), ("drop.txt", "drop")])?;
        let target = source.join("rules.txt");
        std::fs::write(&target, "drop.txt\n")?;
        std::os::unix::fs::symlink(&target, source.join(".cakweignore"))?;
        let out = tempfile::tempdir()?;

        let paths = tar_paths(&source, out.path())?;

        assert_eq!(paths, [".cakweignore", "drop.txt", "keep.txt", "rules.txt"]);
        drop(source_dir);
        Ok(())
    }

    #[test]
    fn spool_includes_the_ignore_file_itself() -> Result<()> {
        let (source_dir, source) =
            source_with(&[(".cakweignore", "*.log\n"), ("keep.txt", "keep")])?;
        let out = tempfile::tempdir()?;

        let paths = tar_paths(&source, out.path())?;

        assert_eq!(paths, [".cakweignore", "keep.txt"]);
        drop(source_dir);
        Ok(())
    }

    #[test]
    fn spool_ignores_a_basename_pattern_at_any_depth() -> Result<()> {
        let (source_dir, source) = source_with(&[
            (".cakweignore", "*.log\n"),
            ("top.log", "x"),
            ("sub/deep.log", "x"),
            ("sub/keep.txt", "keep"),
        ])?;
        let out = tempfile::tempdir()?;

        let paths = tar_paths(&source, out.path())?;

        assert_eq!(paths, [".cakweignore", "sub", "sub/keep.txt"]);
        drop(source_dir);
        Ok(())
    }

    #[test]
    fn spool_reads_a_nested_ignore_file_in_a_subdirectory() -> Result<()> {
        let (source_dir, source) = source_with(&[
            ("sub/.cakweignore", "*.log\n"),
            ("sub/a.log", "x"),
            ("sub/keep.txt", "keep"),
            ("top.log", "top"),
        ])?;
        let out = tempfile::tempdir()?;

        let paths = tar_paths(&source, out.path())?;

        assert_eq!(
            paths,
            ["sub", "sub/.cakweignore", "sub/keep.txt", "top.log"]
        );
        drop(source_dir);
        Ok(())
    }

    #[test]
    fn spool_nested_negation_overrides_a_root_pattern() -> Result<()> {
        let (source_dir, source) = source_with(&[
            (".cakweignore", "*.log\n"),
            ("sub/.cakweignore", "!keep.log\n"),
            ("sub/keep.log", "keep"),
            ("sub/drop.log", "x"),
            ("top.log", "x"),
        ])?;
        let out = tempfile::tempdir()?;

        let paths = tar_paths(&source, out.path())?;

        assert_eq!(
            paths,
            [".cakweignore", "sub", "sub/.cakweignore", "sub/keep.log"]
        );
        drop(source_dir);
        Ok(())
    }

    #[test]
    fn spool_anchors_a_nested_leading_slash_pattern_at_its_directory() -> Result<()> {
        let (source_dir, source) = source_with(&[
            ("sub/.cakweignore", "/only.txt\n"),
            ("sub/only.txt", "x"),
            ("sub/deep/only.txt", "deep"),
            ("only.txt", "root"),
        ])?;
        let out = tempfile::tempdir()?;

        let paths = tar_paths(&source, out.path())?;

        assert_eq!(
            paths,
            [
                "only.txt",
                "sub",
                "sub/.cakweignore",
                "sub/deep",
                "sub/deep/only.txt"
            ]
        );
        drop(source_dir);
        Ok(())
    }

    #[test]
    fn spool_anchors_a_leading_slash_pattern_at_the_root() -> Result<()> {
        let (source_dir, source) = source_with(&[
            (".cakweignore", "/only.txt\n"),
            ("only.txt", "root"),
            ("sub/only.txt", "nested"),
        ])?;
        let out = tempfile::tempdir()?;

        let paths = tar_paths(&source, out.path())?;

        assert_eq!(paths, [".cakweignore", "sub", "sub/only.txt"]);
        drop(source_dir);
        Ok(())
    }

    #[test]
    fn spool_supports_double_star_patterns() -> Result<()> {
        let (source_dir, source) = source_with(&[
            (".cakweignore", "a/**/skip.txt\n"),
            ("a/skip.txt", "x"),
            ("a/b/skip.txt", "x"),
            ("a/b/keep.txt", "keep"),
            ("top.txt", "top"),
        ])?;
        let out = tempfile::tempdir()?;

        let paths = tar_paths(&source, out.path())?;

        assert_eq!(
            paths,
            [".cakweignore", "a", "a/b", "a/b/keep.txt", "top.txt"]
        );
        drop(source_dir);
        Ok(())
    }

    #[test]
    fn spool_dir_only_patterns_keep_files_with_the_same_name() -> Result<()> {
        let (source_dir, source) = source_with(&[
            (".cakweignore", "cache/\n"),
            ("cache/data.txt", "x"),
            ("sub/cache", "a file"),
        ])?;
        let out = tempfile::tempdir()?;

        let paths = tar_paths(&source, out.path())?;

        assert_eq!(paths, [".cakweignore", "sub", "sub/cache"]);
        drop(source_dir);
        Ok(())
    }

    #[test]
    fn spool_negation_includes_a_matching_file() -> Result<()> {
        let (source_dir, source) = source_with(&[
            (".cakweignore", "*.log\n!keep.log\n"),
            ("keep.log", "keep"),
            ("drop.log", "drop"),
        ])?;
        let out = tempfile::tempdir()?;

        let paths = tar_paths(&source, out.path())?;

        assert_eq!(paths, [".cakweignore", "keep.log"]);
        drop(source_dir);
        Ok(())
    }

    #[test]
    fn spool_prunes_a_directory_so_a_negation_cannot_include_its_files() -> Result<()> {
        let (source_dir, source) = source_with(&[
            (".cakweignore", "secret/\n!secret/keep.txt\n"),
            ("secret/keep.txt", "keep"),
            ("open.txt", "open"),
        ])?;
        let out = tempfile::tempdir()?;

        let paths = tar_paths(&source, out.path())?;

        assert_eq!(paths, [".cakweignore", "open.txt"]);
        drop(source_dir);
        Ok(())
    }

    #[test]
    fn spool_supports_character_classes_and_question_marks() -> Result<()> {
        let (source_dir, source) = source_with(&[
            (".cakweignore", "file[0-9].txt\nitem?.txt\n"),
            ("file1.txt", "x"),
            ("filea.txt", "keep"),
            ("item1.txt", "x"),
            ("item12.txt", "keep"),
        ])?;
        let out = tempfile::tempdir()?;

        let paths = tar_paths(&source, out.path())?;

        assert_eq!(paths, [".cakweignore", "filea.txt", "item12.txt"]);
        drop(source_dir);
        Ok(())
    }

    #[test]
    fn spool_star_does_not_cross_a_slash() -> Result<()> {
        let (source_dir, source) = source_with(&[
            (".cakweignore", "a/*.txt\n"),
            ("a/top.txt", "x"),
            ("a/b/deep.txt", "keep"),
        ])?;
        let out = tempfile::tempdir()?;

        let paths = tar_paths(&source, out.path())?;

        assert_eq!(paths, [".cakweignore", "a", "a/b", "a/b/deep.txt"]);
        drop(source_dir);
        Ok(())
    }

    #[test]
    fn spool_escaped_hash_matches_a_literal_hash_name() -> Result<()> {
        let (source_dir, source) = source_with(&[
            (".cakweignore", "\\#hash.txt\n"),
            ("#hash.txt", "x"),
            ("ok.txt", "ok"),
        ])?;
        let out = tempfile::tempdir()?;

        let paths = tar_paths(&source, out.path())?;

        assert_eq!(paths, [".cakweignore", "ok.txt"]);
        drop(source_dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn spool_preserves_a_symlink_without_following_it() -> Result<()> {
        use std::os::unix::fs::symlink;

        let (source_dir, source) = source_with(&[("real/file.txt", "data")])?;
        symlink("real", source.join("dir-link"))?;
        symlink("real/file.txt", source.join("file-link"))?;
        symlink("no-such-target", source.join("broken-link"))?;
        let out = tempfile::tempdir()?;
        let tar_path = spool(&source, out.path())?;
        let entries = tar_entries(&tar_path)?;

        assert_eq!(
            entries,
            [
                ("broken-link".to_owned(), EntryType::Symlink),
                ("dir-link".to_owned(), EntryType::Symlink),
                ("file-link".to_owned(), EntryType::Symlink),
                ("real".to_owned(), EntryType::Directory),
                ("real/file.txt".to_owned(), EntryType::Regular),
            ]
        );
        drop(source_dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn spool_masks_setuid_from_the_file_mode() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let (source_dir, source) = source_with(&[("tool", "x")])?;
        std::fs::set_permissions(source.join("tool"), std::fs::Permissions::from_mode(0o4755))?;
        let out = tempfile::tempdir()?;
        let tar_path = spool(&source, out.path())?;

        for entry in Archive::new(std::fs::File::open(&tar_path)?).entries()? {
            let entry = entry?;
            assert_eq!(entry.header().mode()?, 0o755, "the setuid bit must drop");
        }
        drop(source_dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn spool_preserves_the_file_mtime() -> Result<()> {
        use std::fs::FileTimes;
        use std::time::{Duration, UNIX_EPOCH};

        let (source_dir, source) = source_with(&[("timed.txt", "x")])?;
        let when = UNIX_EPOCH
            .checked_add(Duration::from_secs(1_700_000_000))
            .unwrap_or(UNIX_EPOCH);
        std::fs::File::options()
            .write(true)
            .open(source.join("timed.txt"))?
            .set_times(FileTimes::new().set_modified(when))?;
        let out = tempfile::tempdir()?;
        let tar_path = spool(&source, out.path())?;

        for entry in Archive::new(std::fs::File::open(&tar_path)?).entries()? {
            let entry = entry?;
            assert_eq!(
                entry.header().mtime()?,
                1_700_000_000,
                "the mtime must stay"
            );
        }
        drop(source_dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn spool_rejects_a_fifo_and_names_the_relative_path() -> Result<()> {
        let (source_dir, source) = source_with(&[("ok.txt", "ok")])?;
        let status = std::process::Command::new("mkfifo")
            .arg(source.join("pipe"))
            .status()?;
        assert!(status.success(), "mkfifo must succeed in the test");
        let out = tempfile::tempdir()?;
        let tar_path = out.path().join("snapshot.tar");

        let result = spool_dir(&source, &tar_path);

        assert!(
            matches!(&result, Err(SnapshotError::SnapshotSpecialFile(path)) if path == Path::new("pipe")),
            "the result must name the fifo: {result:?}"
        );
        drop(source_dir);
        Ok(())
    }

    #[test]
    fn spool_rejects_a_missing_directory() -> Result<()> {
        let out = tempfile::tempdir()?;
        let missing = out.path().join("missing");

        let result = spool_dir(&missing, &out.path().join("snapshot.tar"));

        assert!(
            matches!(result, Err(SnapshotError::InvalidSnapshotDir(_))),
            "the result must reject the missing directory: {result:?}"
        );
        Ok(())
    }

    #[test]
    fn ignore_rules_handle_blank_lines_and_comments() {
        let rules = parse_ignore_rules("\n# a comment\n*.log\n");
        let rule = IgnoreRule {
            negated: false,
            dir_only: false,
            anchored: false,
            segments: vec!["*.log".to_owned()],
        };

        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].segments, rule.segments);
        let sets = vec![RuleSet {
            base: String::new(),
            rules,
        }];
        assert!(is_ignored(&sets, "a/b.log", false));
        assert!(!is_ignored(&sets, "a/b.txt", false));
    }

    #[test]
    fn snapshot_size_includes_write_headroom() {
        for measured in [0_u64, 4096, 10 * 1024 * 1024, 10 * 1024 * 1024 * 1024] {
            let size = plan_snapshot_size(&TarMeasure {
                bytes: measured,
                files: 0,
                directories: 1,
                directory_bytes: 0,
            });

            assert!(
                size >= measured + 1024 * 1024 * 1024,
                "the size has 1 GiB beyond the measured {measured}: {size}"
            );
            assert_eq!(
                size % crate::disk::size::GROUP_ALIGN,
                0,
                "the size is a multiple of one block group: {size}"
            );
        }
    }

    #[test]
    fn snapshot_size_holds_one_inode_per_measured_entry() {
        let measure = TarMeasure {
            bytes: 0,
            files: 70_000,
            directories: 3,
            directory_bytes: 0,
        };

        let size = plan_snapshot_size(&measure);

        let groups = size / crate::disk::size::GROUP_ALIGN;
        let inodes = groups * u64::from(cakwe_ext4::INODES_PER_GROUP);
        assert!(
            inodes >= measure.files + measure.directories,
            "the planned size holds one inode per entry: {inodes}"
        );
        assert_eq!(
            size,
            9 * crate::disk::size::GROUP_ALIGN,
            "70013 inodes need nine groups of 8192 inodes"
        );
    }

    #[test]
    fn snapshot_size_reserves_the_eleven_fixed_inodes() {
        let measure = TarMeasure {
            bytes: 0,
            files: 73_718,
            directories: 1,
            directory_bytes: 0,
        };

        let size = plan_snapshot_size(&measure);

        assert_eq!(
            size,
            10 * crate::disk::size::GROUP_ALIGN,
            "73718 files plus 11 reserved inodes need ten groups"
        );
    }

    #[test]
    fn a_residual_overflow_reads_as_snapshot_too_large() {
        let measure = TarMeasure {
            bytes: 0,
            files: 80_000,
            directories: 2,
            directory_bytes: 0,
        };

        let mapped = snapshot_overflow(
            crate::disk::ext4::Ext4Error::Format(cakwe_ext4::WriteError::OutOfInodes),
            &measure,
            "/data",
            Path::new("/session/snapshot.qcow2"),
        );

        assert_eq!(mapped.code(), "disk.snapshot_too_large");
        let message = mapped.to_string();
        assert!(
            message.contains("`/data`")
                && message.contains("`80000`")
                && message.contains("directories: `2`"),
            "the message names the path and both counts: {message}"
        );
        assert!(
            message.contains("`.cakweignore`"),
            "the message states the remedy: {message}"
        );
        assert!(
            !message.contains(';'),
            "the message must contain no semicolon: {message}"
        );

        let host_full = snapshot_overflow(
            crate::disk::ext4::Ext4Error::Storage(cakwe_ext4::StorageError::Io(
                std::io::Error::from(std::io::ErrorKind::StorageFull),
            )),
            &measure,
            "/data",
            Path::new("/session/snapshot.ext4"),
        );
        assert_eq!(host_full.code(), "disk.out_of_space");
        assert!(
            host_full.to_string().contains("`/session/snapshot.ext4`"),
            "the host-full message names the write path: {host_full}"
        );

        let direct_full = snapshot_overflow(
            crate::disk::ext4::Ext4Error::Io(std::io::Error::from(std::io::ErrorKind::StorageFull)),
            &measure,
            "/data",
            Path::new("/session/snapshot.ext4"),
        );
        assert_eq!(direct_full.code(), "disk.out_of_space");

        let writer_full = snapshot_overflow(
            crate::disk::ext4::Ext4Error::Format(cakwe_ext4::WriteError::Storage(
                cakwe_ext4::StorageError::Io(std::io::Error::from(std::io::ErrorKind::StorageFull)),
            )),
            &measure,
            "/data",
            Path::new("/session/snapshot.ext4"),
        );
        assert_eq!(writer_full.code(), "disk.out_of_space");
    }

    #[test]
    fn snapshot_build_keeps_scratch_in_the_qcow2_parent()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("source");
        std::fs::create_dir(&source)?;
        let mut bytes = vec![0_u8; 32 * 1024 * 1024];
        let mut state = 0x9abc_def0_u32;
        for byte in &mut bytes {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = (state >> 24) as u8;
        }
        std::fs::write(source.join("data.bin"), &bytes)?;
        let out = tempfile::tempdir()?;
        let tar_path = spool(&source, out.path())?;
        let qcow2 = out.path().join("snapshot.qcow2");
        let thread_tar = tar_path.clone();
        let thread_qcow2 = qcow2.clone();
        let building = std::thread::spawn(move || {
            build_snapshot_qcow2(&thread_tar, &thread_qcow2, "/data", &Progress::noop())
        });
        let mut scratch_seen = false;
        for _ in 0..2000 {
            let visible = std::fs::read_dir(out.path())
                .map(|entries| {
                    entries
                        .flatten()
                        .any(|entry| entry.file_name().to_string_lossy().starts_with(".tmp"))
                })
                .unwrap_or(false);
            if visible {
                scratch_seen = true;
                break;
            }
            if building.is_finished() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let size = building
            .join()
            .map_err(|_| "the build thread must finish")??;
        assert!(size > 0, "the build must produce the qcow2 file");
        assert!(
            scratch_seen,
            "the raw image tempdir must sit in the qcow2 parent"
        );
        Ok(())
    }

    #[test]
    fn snapshot_build_produces_a_qcow2_with_the_expected_files()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (source_dir, source) =
            source_with(&[("hello.txt", "hello\n"), ("sub/run.sh", "#!/bin/sh\n")])?;
        let out = tempfile::tempdir()?;
        let tar_path = spool(&source, out.path())?;
        assert_eq!(tar_text(&tar_path, "hello.txt")?, "hello\n");

        let qcow2 = out.path().join("snapshot.qcow2");
        let size = build_snapshot_qcow2(&tar_path, &qcow2, "/data", &Progress::noop())?;

        assert!(size > 0, "the virtual size must be positive");
        assert!(
            size >= 1024 * 1024 * 1024,
            "the snapshot disk has at least 1 GiB of write headroom: {size}"
        );
        assert_eq!(
            size,
            9 * crate::disk::size::GROUP_ALIGN,
            "a small snapshot keeps the legacy planned size"
        );
        assert_eq!(crate::disk::qcow2::size(&qcow2)?, size);

        let extracted = out.path().join("extracted");
        export_to_dir(&qcow2, &extracted, &Progress::noop())?;
        assert_eq!(
            std::fs::read_to_string(extracted.join("hello.txt"))?,
            "hello\n"
        );
        assert_eq!(
            std::fs::read_to_string(extracted.join("sub/run.sh"))?,
            "#!/bin/sh\n"
        );
        drop(source_dir);
        Ok(())
    }

    #[test]
    fn a_snapshot_with_many_empty_files_in_one_directory_holds_every_entry()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("source");
        let many = source.join("many");
        std::fs::create_dir_all(&many)?;
        let count = 80_000_u32;
        for index in 0..count {
            std::fs::write(many.join(format!("f{index:05}")), b"")?;
        }
        let out = tempfile::tempdir()?;
        let tar_path = spool(&source, out.path())?;
        let qcow2 = out.path().join("snapshot.qcow2");

        let size = build_snapshot_qcow2(&tar_path, &qcow2, "/data", &Progress::noop())?;

        assert!(
            size >= 10 * crate::disk::size::GROUP_ALIGN,
            "the size holds one inode per file: {size}"
        );
        let extracted = out.path().join("extracted");
        export_to_dir(&qcow2, &extracted, &Progress::noop())?;
        let held = std::fs::read_dir(extracted.join("many"))?.count();
        assert_eq!(
            held, count as usize,
            "every entry stays in the wide directory"
        );
        drop(directory);
        Ok(())
    }

    #[test]
    fn a_snapshot_build_overflow_returns_snapshot_too_large_through_the_build()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let tar_path = directory.path().join("deep.tar");
        {
            let file = std::fs::File::create(&tar_path)?;
            let mut builder = tar::Builder::new(file);
            for index in 0..40_000_u32 {
                let mut header = tar::Header::new_gnu();
                header.set_size(0);
                header.set_mode(0o644);
                builder.append_data(
                    &mut header,
                    format!("d{index}/e{index}/f"),
                    std::io::empty(),
                )?;
            }
            builder.finish()?;
        }
        let qcow2 = directory.path().join("snapshot.qcow2");

        // The tar has no directory entries. The writer allocates
        // two parent directories per file. The plan counts one
        // root directory only. The build must fail in the writer.
        let result = build_snapshot_qcow2(&tar_path, &qcow2, "/data", &Progress::noop());

        assert!(
            matches!(
                &result,
                Err(SnapshotError::SnapshotTooLarge { guest_path, files: 40_000, directories: 1 })
                    if guest_path == "/data"
            ),
            "the build must map the overflow with the guest path: {result:?}"
        );
        if let Err(error) = &result {
            assert_eq!(
                error.code(),
                "disk.snapshot_too_large",
                "the overflow carries the stable code"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod error_tests {
    // The two-sentence domain messages keep their trailing periods. See the
    // documented exception in the module docs in mod.rs.
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use super::{SnapshotError, ignore_metadata_error, read_ignore_rules, snapshot_dir_error};

    fn all_errors() -> std::result::Result<Vec<SnapshotError>, Box<dyn std::error::Error>> {
        let digest = crate::store::Digest::parse("bad")
            .err()
            .ok_or("the digest parse must fail")?;
        Ok(vec![
            SnapshotError::InvalidSnapshotDir(PathBuf::from("missing")),
            SnapshotError::SnapshotSpecialFile(PathBuf::from("pipe")),
            SnapshotError::InvalidPath(PathBuf::from("path")),
            SnapshotError::Io(std::io::Error::other("test failure")),
            SnapshotError::Ext4(crate::disk::ext4::Ext4Error::SymlinkWithoutTarget(
                "link".to_owned(),
            )),
            SnapshotError::Oci(crate::disk::oci::OciError::EmptyLayer),
            SnapshotError::Digest(digest),
            SnapshotError::SnapshotTooLarge {
                guest_path: "/data".to_owned(),
                files: 80_000,
                directories: 2,
            },
            SnapshotError::OutOfSpace {
                path: PathBuf::from("/cache/volumes/disk.qcow2.zst"),
                operation: "compressing the volume archive",
                source: std::io::Error::from(std::io::ErrorKind::StorageFull),
            },
        ])
    }

    #[test]
    fn codes_are_unique() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let errors = all_errors()?;
        assert_eq!(errors.len(), 9);
        let codes: BTreeSet<_> = errors.iter().map(SnapshotError::code).collect();
        assert_eq!(codes.len(), errors.len());
        Ok(())
    }

    #[test]
    fn messages_have_no_semicolon() -> std::result::Result<(), Box<dyn std::error::Error>> {
        for error in all_errors()? {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
        }
        Ok(())
    }

    #[test]
    fn messages_state_the_fix() {
        assert_eq!(
            SnapshotError::InvalidSnapshotDir(PathBuf::from("missing")).to_string(),
            "the snapshot directory `missing` does not exist or is not a directory. \
             Set `dir` to an existing directory."
        );
        assert_eq!(
            SnapshotError::SnapshotSpecialFile(PathBuf::from("pipe")).to_string(),
            "the file `pipe` in the snapshot directory is not a regular file, a directory, \
             or a symbolic link. Remove the file or add the file name to `.cakweignore`."
        );
        assert_eq!(
            SnapshotError::InvalidPath(PathBuf::from("path")).to_string(),
            "the path is not valid UTF-8: `path`"
        );
        assert_eq!(
            SnapshotError::SnapshotTooLarge {
                guest_path: "/data".to_owned(),
                files: 80_000,
                directories: 2,
            }
            .to_string(),
            "the snapshot at `/data` exceeds the planned image size \
             (files: `80000`, directories: `2`). Exclude files with `.cakweignore`, \
             or split the directory."
        );
        // The shared out-of-space text matches DiskError. The pin
        // test in the builder module holds the same literal.
        assert_eq!(
            SnapshotError::OutOfSpace {
                path: PathBuf::from("/cache/volumes/disk.qcow2.zst"),
                operation: "compressing the volume archive",
                source: std::io::Error::from(std::io::ErrorKind::StorageFull),
            }
            .to_string(),
            "the disk write to `/cache/volumes/disk.qcow2.zst` failed while \
             compressing the volume archive: no storage space. \
             Free space at `/cache/volumes/disk.qcow2.zst`."
        );
        assert_eq!(
            SnapshotError::OutOfSpace {
                path: PathBuf::from("/cache/volumes/disk.qcow2.zst"),
                operation: "compressing the volume archive",
                source: std::io::Error::from(std::io::ErrorKind::StorageFull),
            }
            .code(),
            "disk.out_of_space"
        );
    }

    #[test]
    fn a_missing_source_is_an_invalid_snapshot_dir() {
        let error = std::io::Error::from(std::io::ErrorKind::NotFound);
        let mapped = snapshot_dir_error(error, std::path::Path::new("missing"));
        assert_eq!(mapped.code(), "disk.invalid_snapshot_dir");
    }

    #[test]
    fn another_source_failure_is_an_io_error() {
        let error = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let mapped = snapshot_dir_error(error, std::path::Path::new("missing"));
        assert_eq!(mapped.code(), "disk.io");
        let ignored =
            ignore_metadata_error(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert_eq!(ignored.code(), "disk.io");
    }

    #[test]
    fn a_missing_ignore_file_reads_as_no_rules() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let rules = read_ignore_rules(&directory.path().join("absent"))?;
        assert!(rules.is_empty(), "a missing ignore file has no rules");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_ignore_file_reads_as_no_rules() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let target = directory.path().join("target.txt");
        std::fs::write(&target, "*.log\n")?;
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&target, &link)?;
        let rules = read_ignore_rules(&link)?;
        assert!(rules.is_empty(), "a symlink must give no rules");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_to_a_directory_reads_as_no_rules() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let target = directory.path().join("targetdir");
        std::fs::create_dir(&target)?;
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&target, &link)?;
        let rules = read_ignore_rules(&link)?;
        assert!(
            rules.is_empty(),
            "a symlink to a directory must give no rules"
        );
        Ok(())
    }
}
