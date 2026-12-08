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
//! directory only. The file never enters the guest.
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
//! A leading `/` anchors the pattern at the snapshot root. A pattern with
//! a `/` in the middle also anchors at the snapshot root. A pattern
//! without a `/` matches the basename at any depth.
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
use std::path::{Path, PathBuf};

use cakwe_progress::Progress;
use cakwe_store::Digest;
use tar::{Builder, EntryType, Header};

use crate::error::{Error, Result};
use crate::ext4::Ext4Disk;
use crate::oci::measure_file;
use crate::size::{GROUP_ALIGN, plan_size};

/// The minimum free space beyond the measured snapshot content.
///
/// A snapshot disk is always writable in the guest. Guest tools write
/// caches, temp files, and generated files in the working copy. The
/// disk builder adds at least this much room beyond the measured
/// footprint of the source content. The value is 1 GiB.
const SNAPSHOT_MIN_FREE: u64 = 1024 * 1024 * 1024;

/// Spool the directory at `source` to one plain tar file at `tar_path`.
///
/// The function walks the tree in sorted order. The function includes
/// dotfiles. The function preserves empty directories. The function
/// masks each mode to `0o777`. The function preserves each modification
/// time. The function stores a symbolic link as a symbolic link entry.
/// The function never follows a symbolic link. A symbolic link to a
/// directory is not descended. A broken symbolic link is preserved.
///
/// The function reads `.cakweignore` at the root of `source` only. The
/// `.cakweignore` file never enters the tar file. The function does not
/// descend into an excluded directory.
///
/// The parent directory of `tar_path` must exist. The function creates
/// `tar_path` and replaces the file at `tar_path` when the file exists.
///
/// # Errors
///
/// Returns [`Error::InvalidSnapshotDir`] when `source` does not exist or
/// is not a directory.
/// Returns [`Error::SnapshotSpecialFile`] when the tree holds a FIFO, a
/// socket, or a device file that no pattern excludes. The error names
/// the path inside the snapshot directory.
/// Returns [`Error::InvalidPath`] when a path in the tree is not valid
/// UTF-8.
/// Returns [`Error::Io`] when a file operation fails.
pub fn spool_dir(source: &Path, tar_path: &Path) -> Result<()> {
    let root = std::fs::canonicalize(source)
        .map_err(|_| Error::InvalidSnapshotDir(source.to_path_buf()))?;
    if !root.is_dir() {
        return Err(Error::InvalidSnapshotDir(source.to_path_buf()));
    }

    let rules = read_ignore_rules(&root.join(".cakweignore"))?;
    let file = File::create(tar_path)?;
    let mut builder = Builder::new(file);
    walk(&root, "", &rules, &mut builder)?;
    builder.finish()?;
    Ok(())
}

/// Build one snapshot qcow2 file at `qcow_path` from the tar file at
/// `tar_path`.
///
/// The function reuses the ext4 and qcow2 machinery. The function writes
/// the qcow2 file directly to `qcow_path`. The function stores no bytes
/// in the object store. The parent directory of `qcow_path` must exist.
///
/// The caller must keep the tar file until this function returns. The
/// caller deletes the tar file after this function returns when the
/// caller no longer needs the tar content.
///
/// The snapshot disk is always writable in the guest. The function
/// sizes the disk with deliberate headroom for in-job writes. The size
/// is the larger of [`plan_size`] for the measured content and the
/// measured content plus at least 1 GiB of free space.
///
/// Return the virtual size of the qcow2 file in bytes.
///
/// # Errors
///
/// Returns [`Error::Io`] when a file operation fails.
/// Returns [`Error::Format`] when the ext4 formatter fails.
/// Returns [`Error::Zstd`] when a zstd stream is not valid. A plain tar
/// file from [`spool_dir`] does not produce this error.
pub fn build_snapshot_qcow2(tar_path: &Path, qcow_path: &Path, progress: &Progress) -> Result<u64> {
    let measured = measure_file(tar_path)?;
    let size = plan_snapshot_size(measured);

    let mut seed = Digest::from_reader(File::open(tar_path)?)?
        .hex()
        .as_bytes()
        .to_vec();
    seed.push(0);
    seed.extend_from_slice(qcow_path.to_string_lossy().as_bytes());

    let directory = tempfile::tempdir()?;
    let raw = directory.path().join("snapshot.ext4");
    let mut disk = Ext4Disk::create(&raw, size, &seed)?;
    disk.add_tar(File::open(tar_path)?)?;
    let image = disk.finish()?;

    let converted = crate::qcow2::convert_with_progress(image.path(), qcow_path, progress)?;
    Ok(converted.size())
}

/// Return the snapshot disk size for one measured footprint.
///
/// The return value is a multiple of one block group. The return value
/// is at least the measured footprint plus [`SNAPSHOT_MIN_FREE`].
fn plan_snapshot_size(measured: u64) -> u64 {
    let planned = plan_size(measured);
    let minimum = measured
        .saturating_add(SNAPSHOT_MIN_FREE)
        .div_ceil(GROUP_ALIGN)
        .saturating_mul(GROUP_ALIGN);
    planned.max(minimum)
}

/// One `.cakweignore` pattern.
#[derive(Debug)]
struct IgnoreRule {
    /// The pattern includes a match. A normal pattern excludes a match.
    negated: bool,
    /// The pattern matches directories only.
    dir_only: bool,
    /// The pattern anchors at the snapshot root.
    anchored: bool,
    /// The pattern segments, split at `/`.
    segments: Vec<String>,
}

/// Read the ignore rules from `path`.
///
/// Return no rules when the file does not exist. Return no rules when
/// the path is a directory. The walk excludes the root `.cakweignore`
/// entry in all cases.
fn read_ignore_rules(path: &Path) -> Result<Vec<IgnoreRule>> {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return Ok(Vec::new());
    };
    if metadata.is_dir() {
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

/// Return `true` when `relative` is excluded by `rules`.
///
/// The last matching rule decides. A normal rule excludes. A negated
/// rule includes. The `is_dir` value is `true` only for a real directory.
/// A symbolic link to a directory is not a directory for this check.
fn is_ignored(rules: &[IgnoreRule], relative: &str, is_dir: bool) -> bool {
    let path_segments: Vec<&str> = relative.split('/').collect();
    let mut ignored = false;
    for rule in rules {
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

/// Walk one directory and append each included entry to the tar writer.
///
/// The `prefix` value is the snapshot-relative path of `directory`, or an
/// empty string for the root. Entries visit in sorted file name order.
fn walk<W: std::io::Write>(
    directory: &Path,
    prefix: &str,
    rules: &[IgnoreRule],
    builder: &mut Builder<W>,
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
            .ok_or_else(|| Error::InvalidPath(entry.path()))?
            .to_owned();
        let relative = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if relative == ".cakweignore" {
            continue;
        }

        let metadata = entry.metadata()?;
        let file_type = metadata.file_type();
        let is_dir = file_type.is_dir();
        if is_ignored(rules, &relative, is_dir) {
            continue;
        }

        if is_dir {
            append_header(builder, &relative, &metadata, EntryType::Directory, 0)?;
            walk(&entry.path(), &relative, rules, builder)?;
        } else if file_type.is_symlink() {
            let target = std::fs::read_link(entry.path())?;
            let target_text = target
                .to_str()
                .ok_or_else(|| Error::InvalidPath(target.clone()))?;
            let mut header = header(&metadata, EntryType::Symlink, 0);
            builder.append_link(&mut header, &relative, target_text)?;
        } else if file_type.is_file() {
            let mut header = header(&metadata, EntryType::Regular, metadata.len());
            let file = File::open(entry.path())?;
            builder.append_data(&mut header, &relative, file)?;
        } else {
            return Err(Error::SnapshotSpecialFile(PathBuf::from(&relative)));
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
    0o644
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

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::path::{Path, PathBuf};

    use tar::{Archive, EntryType};

    use super::{
        IgnoreRule, build_snapshot_qcow2, is_ignored, parse_ignore_rules, plan_snapshot_size,
        spool_dir,
    };
    use crate::error::{Error, Result};
    use crate::export::export_to_dir;
    use cakwe_progress::Progress;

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
    fn spool_excludes_the_ignore_file_itself() -> Result<()> {
        let (source_dir, source) =
            source_with(&[(".cakweignore", "*.log\n"), ("keep.txt", "keep")])?;
        let out = tempfile::tempdir()?;

        let paths = tar_paths(&source, out.path())?;

        assert_eq!(paths, ["keep.txt"]);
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

        assert_eq!(paths, ["sub", "sub/keep.txt"]);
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

        assert_eq!(paths, ["sub", "sub/only.txt"]);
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

        assert_eq!(paths, ["a", "a/b", "a/b/keep.txt", "top.txt"]);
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

        assert_eq!(paths, ["sub", "sub/cache"]);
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

        assert_eq!(paths, ["keep.log"]);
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

        assert_eq!(paths, ["open.txt"]);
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

        assert_eq!(paths, ["filea.txt", "item12.txt"]);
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

        assert_eq!(paths, ["a", "a/b", "a/b/deep.txt"]);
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

        assert_eq!(paths, ["ok.txt"]);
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
        let when = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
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
            matches!(&result, Err(Error::SnapshotSpecialFile(path)) if path == Path::new("pipe")),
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
            matches!(result, Err(Error::InvalidSnapshotDir(_))),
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
        assert!(is_ignored(&rules, "a/b.log", false));
        assert!(!is_ignored(&rules, "a/b.txt", false));
    }

    #[test]
    fn snapshot_size_includes_write_headroom() {
        for measured in [0_u64, 4096, 10 * 1024 * 1024, 10 * 1024 * 1024 * 1024] {
            let size = plan_snapshot_size(measured);

            assert!(
                size >= measured + 1024 * 1024 * 1024,
                "the size has 1 GiB beyond the measured {measured}: {size}"
            );
            assert_eq!(
                size % crate::size::GROUP_ALIGN,
                0,
                "the size is a multiple of one block group: {size}"
            );
        }
    }

    #[test]
    fn snapshot_build_produces_a_qcow2_with_the_expected_files() -> Result<()> {
        let (source_dir, source) =
            source_with(&[("hello.txt", "hello\n"), ("sub/run.sh", "#!/bin/sh\n")])?;
        let out = tempfile::tempdir()?;
        let tar_path = spool(&source, out.path())?;
        assert_eq!(tar_text(&tar_path, "hello.txt")?, "hello\n");

        let qcow2 = out.path().join("snapshot.qcow2");
        let size = build_snapshot_qcow2(&tar_path, &qcow2, &Progress::noop())?;

        assert!(size > 0, "the virtual size must be positive");
        assert!(
            size >= 1024 * 1024 * 1024,
            "the snapshot disk has at least 1 GiB of write headroom: {size}"
        );
        assert_eq!(crate::qcow2::size(&qcow2)?, size);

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
}
