//! Cache stage: one base qcow2 per image manifest.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use cakwe_disk::{DiskBuilder, GROUP_ALIGN};
use cakwe_progress::{Progress, ProgressEvent};
use cakwe_store::{Digest, Store};

use super::agent::Agent;
use super::image::ImageRecord;
use crate::error::{Error, Result};
use crate::resource::{BaseDisk, ImageId, Pruned};

/// The suffix of a finished base disk.
const SUFFIX: &str = ".qcow2";

/// Run one disk build on a blocking thread.
///
/// The disk builder does synchronous file and format work. The helper runs
/// the build future on a fresh runtime in a blocking thread.
pub(crate) async fn build_on_blocking_thread<F, Fut, T>(build: F) -> Result<T>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = cakwe_disk::Result<T>> + Send + 'static,
    T: Send + 'static,
{
    let built = tokio::task::spawn_blocking(move || -> cakwe_disk::Result<T> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(build())
    })
    .await
    .map_err(Error::from)?;
    Ok(built?)
}

/// Return the base-disk key for `image` built with `agent`.
///
/// The key is a sha256 over the manifest digest, the injected-layer digest,
/// and the disk size policy, so a new agent, a new qemu binary, or a new
/// policy invalidates every base disk. The injected-layer digest covers the
/// agent and, for a foreign workload, the qemu-user binary. The result is 64
/// hex characters, which keeps the existing finished-base check valid.
pub(crate) fn base_key(image: &ImageId, agent: &Digest, disk_mib: u32) -> String {
    let mut material = Vec::with_capacity(168);
    material.extend_from_slice(image.as_str().as_bytes());
    material.push(b':');
    material.extend_from_slice(agent.hex().as_bytes());
    material.push(b':');
    material.extend_from_slice(&cakwe_disk::PLAN_SLACK_MIN.to_le_bytes());
    material.extend_from_slice(&disk_mib.to_le_bytes());
    Digest::from_bytes(material).hex().to_owned()
}

/// Return the base qcow2 for `image`, building and publishing it once.
///
/// The base is keyed by the manifest digest and the agent digest, so a tag
/// that moves to a new digest or a new agent does not reuse the old disk. The
/// build writes to a private file and publishes with a rename, so a concurrent
/// job never reads a partial base.
pub(crate) async fn base_disk(
    store: &Store,
    bases: &Path,
    image: &ImageRecord,
    agent: &Agent,
    progress: &Progress,
    disk_mib: u32,
) -> Result<PathBuf> {
    tokio::fs::create_dir_all(bases).await?;

    let key = base_key(&image.id(), agent.digest(), disk_mib);
    let path = bases.join(format!("{key}{SUFFIX}"));
    if tokio::fs::try_exists(&path).await? {
        progress.report(&ProgressEvent::BaseDiskCached {
            manifest_digest: image.manifest.to_string(),
        });
        return Ok(path);
    }

    progress.report(&ProgressEvent::BaseDiskBuildStarted {
        reference: image.reference.clone(),
        manifest_digest: image.manifest.to_string(),
        layers: image.layers.len(),
    });
    let (bytes, digest) = agent.layer();
    let store = store.clone();
    let layers = image.layers.clone();
    let build_progress = progress.clone();
    let disk = build_on_blocking_thread(move || async move {
        let mut builder = DiskBuilder::new(store)
            .stored_layers(layers)
            .layer(bytes, digest);
        if disk_mib > 0 {
            let bytes = u64::from(disk_mib) * 1024 * 1024;
            let minimum = bytes.div_ceil(GROUP_ALIGN) * GROUP_ALIGN;
            builder = builder.min_size(minimum);
        }
        builder.progress(build_progress).build().await
    })
    .await?;

    // The temporary suffix is not `.qcow2`, so `base_stats` and `prune` never
    // mistake an in-flight build (or a crashed one) for a finished base.
    let temporary = tempfile::Builder::new()
        .prefix(&key)
        .suffix(".partial")
        .tempfile_in(bases)?;
    disk.write(temporary.path()).await?;
    temporary.persist(&path).map_err(|error| error.error)?;
    progress.report(&ProgressEvent::BaseDiskReady {
        manifest_digest: image.manifest.to_string(),
        virtual_bytes: disk.size(),
        stored_bytes: disk.stored_size(),
    });

    Ok(path)
}

/// Return the path of the finished base disk for `key`.
pub(crate) fn base_path(bases: &Path, key: &str) -> PathBuf {
    bases.join(format!("{key}{SUFFIX}"))
}

/// Remove the base disk for `key`, if it exists.
pub(crate) async fn remove_base(bases: &Path, key: &str) -> Result<()> {
    let path = base_path(bases, key);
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

/// Return every finished base disk, ordered by key.
///
/// `references` maps a base key to the reference of an indexed image.
/// A disk with no entry is not in the index and can be pruned.
pub(crate) async fn base_disks(
    bases: &Path,
    references: &HashMap<String, String>,
) -> Result<Vec<BaseDisk>> {
    let mut disks = Vec::new();
    let mut entries = match tokio::fs::read_dir(bases).await {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(disks),
        Err(error) => return Err(error.into()),
    };

    while let Some(entry) = entries.next_entry().await? {
        let path = entry.path();
        let Some(stem) = base_stem(&path) else {
            continue;
        };
        disks.push(BaseDisk {
            key: stem.to_owned(),
            stored_bytes: entry.metadata().await?.len(),
            reference: references.get(stem).cloned(),
        });
    }

    disks.sort_by(|left, right| left.key.cmp(&right.key));
    Ok(disks)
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
    use std::path::Path;

    use cakwe_store::Digest;

    use super::{base_key, base_stem};
    use crate::error::Result;
    use crate::resource::ImageId;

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

    #[test]
    fn the_base_key_follows_the_agent() -> Result<()> {
        let image: ImageId = "a".repeat(64).parse()?;

        let first = base_key(&image, &Digest::from_bytes(b"one"), 0);
        let second = base_key(&image, &Digest::from_bytes(b"two"), 0);

        assert_eq!(first.len(), 64);
        assert_ne!(first, second);
        assert_eq!(first, base_key(&image, &Digest::from_bytes(b"one"), 0));
        assert_ne!(first, base_key(&image, &Digest::from_bytes(b"one"), 4096));
        Ok(())
    }
}
