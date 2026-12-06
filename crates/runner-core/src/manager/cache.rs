//! Cache stage: one base qcow2 per image manifest.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use runner_disk::DiskBuilder;
use runner_store::Store;

use super::image::ImageRecord;
use crate::error::Result;
use crate::resource::{ImageId, Pruned};

/// The suffix of a finished base disk.
const SUFFIX: &str = ".qcow2";

/// Return the base qcow2 for `image`, building and publishing it once.
///
/// The base is keyed by the manifest digest, so a tag that moves to a new
/// digest does not reuse the old disk. The build writes to a private file and
/// publishes with a rename, so a concurrent job never reads a partial base.
pub(crate) async fn base_disk(store: &Store, bases: &Path, image: &ImageRecord) -> Result<PathBuf> {
    tokio::fs::create_dir_all(bases).await?;

    let key = image.id();
    let path = bases.join(format!("{}{SUFFIX}", key.as_str()));
    if tokio::fs::try_exists(&path).await? {
        return Ok(path);
    }

    let disk = DiskBuilder::new(store.clone())
        .stored_layers(image.layers.iter().cloned())
        .build()
        .await?;

    // The temporary suffix is not `.qcow2`, so `base_stats` and `prune` never
    // mistake an in-flight build (or a crashed one) for a finished base.
    let temporary = tempfile::Builder::new()
        .prefix(key.as_str())
        .suffix(".partial")
        .tempfile_in(bases)?;
    disk.write(temporary.path()).await?;
    temporary.persist(&path).map_err(|error| error.error)?;

    Ok(path)
}

/// Remove the base disk for `id`, if it exists.
pub(crate) async fn remove_base(bases: &Path, id: &ImageId) -> Result<()> {
    let path = bases.join(format!("{}{SUFFIX}", id.as_str()));
    match tokio::fs::remove_file(&path).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Return the number and total size of the finished base disks.
pub(crate) async fn base_stats(bases: &Path) -> Result<(usize, u64)> {
    let mut entries = match tokio::fs::read_dir(bases).await {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(error) => return Err(error.into()),
    };

    let mut count = 0;
    let mut bytes: u64 = 0;
    while let Some(entry) = entries.next_entry().await? {
        if base_stem(&entry.path()).is_some() {
            count += 1;
            bytes = bytes.saturating_add(entry.metadata().await?.len());
        }
    }
    Ok((count, bytes))
}

/// Remove the base disks whose manifest digest is not in `keep`.
///
/// The function ignores anything that is not a finished base, so an in-flight
/// build, a crashed build, and unrelated files stay. A base disk that a running
/// overlay uses is kept only when its image is still in the index; do not
/// remove an image while a session from it is running.
pub(crate) async fn prune(bases: &Path, keep: &HashSet<String>) -> Result<Pruned> {
    let mut pruned = Pruned::default();
    let mut entries = match tokio::fs::read_dir(bases).await {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(pruned),
        Err(error) => return Err(error.into()),
    };

    while let Some(entry) = entries.next_entry().await? {
        let path = entry.path();
        let Some(stem) = base_stem(&path) else {
            continue;
        };
        if keep.contains(stem) {
            continue;
        }

        let size = entry.metadata().await?.len();
        tokio::fs::remove_file(&path).await?;
        pruned.base_disks += 1;
        pruned.base_bytes = pruned.base_bytes.saturating_add(size);
    }

    Ok(pruned)
}

/// Return the manifest hex of a finished base disk, if `path` is one.
fn base_stem(path: &Path) -> Option<&str> {
    let name = path.file_name()?.to_str()?;
    let stem = name.strip_suffix(SUFFIX)?;
    if stem.len() == 64 && stem.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Some(stem)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::base_stem;
    use std::path::Path;

    #[test]
    fn accepts_a_finished_base() {
        let name = format!("{}.qcow2", "a".repeat(64));
        let expected = "a".repeat(64);
        assert_eq!(base_stem(Path::new(&name)), Some(expected.as_str()));
    }

    #[test]
    fn rejects_a_partial_build_and_unrelated_files() {
        assert!(base_stem(Path::new("abc.partial")).is_none());
        assert!(base_stem(Path::new("short.qcow2")).is_none());
        assert!(base_stem(Path::new("notes.txt")).is_none());
    }
}
