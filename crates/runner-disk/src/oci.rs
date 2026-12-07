//! OCI layer resolution and injection.
//!
//! The module knows about stores, digests, and layers. It does not know how an
//! ext4 image is laid out. It hands tar streams to an [`Ext4Disk`].

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use runner_store::{Digest, Store};
use tar::Archive;

use crate::error::{Error, Result};
use crate::ext4::Ext4Disk;
use crate::size::{BLOCK_SIZE, file_footprint, plan_size};
use crate::tar::decompressed;

/// Layers for one disk, in application order.
///
/// Each layer is bytes and a digest, or a digest that is already in the store.
/// [`prepare`](Self::prepare) materializes the layers and measures them.
///
/// ```no_run
/// use runner_disk::{Ext4Disk, OciLayers};
/// use runner_store::{Digest, Store};
///
/// # async fn example(store: Store, digest: Digest) -> Result<(), runner_disk::Error> {
/// let layers = OciLayers::new(store).stored_layer(digest);
/// let prepared = layers.prepare().await?;
///
/// let mut disk = Ext4Disk::create(
///     std::path::Path::new("/tmp/image.ext4"),
///     prepared.plan().planned_size(),
///     prepared.plan().seed(),
/// )?;
/// prepared.inject(&mut disk)?;
/// let image = disk.finish()?;
/// # let _ = image;
/// # Ok(())
/// # }
/// ```
pub struct OciLayers {
    store: Store,
    layers: Vec<LayerInput>,
    workdir: Option<PathBuf>,
}

/// One layer of the build.
enum LayerInput {
    /// Bytes that the builder stores before it uses them.
    Bytes {
        digest: Digest,
        data: Box<dyn Read + Send>,
    },
    /// A layer that is already in the store.
    Stored(Digest),
}

/// The measured size and seed for a layer set.
#[derive(Debug)]
pub struct LayerPlan {
    planned: u64,
    seed: Vec<u8>,
}

impl LayerPlan {
    /// Return the planned disk size in bytes.
    pub fn planned_size(&self) -> u64 {
        self.planned
    }

    /// Return the filesystem UUID seed.
    pub fn seed(&self) -> &[u8] {
        &self.seed
    }
}

/// Layers that are materialized and measured.
///
/// The value keeps the temporary files until it is dropped.
pub struct PreparedLayers {
    files: Vec<PathBuf>,
    plan: LayerPlan,
    _temporary: Option<tempfile::TempDir>,
}

impl PreparedLayers {
    /// Return the measured plan.
    pub fn plan(&self) -> &LayerPlan {
        &self.plan
    }

    /// Apply every layer to `disk`.
    ///
    /// Add the layers in the order that the caller supplied them.
    /// # Errors
    ///
    /// Returns [`crate::Error::Io`] when a layer file cannot be opened or read.
    /// Returns [`crate::Error::Format`] when the formatter rejects a layer.
    /// Returns [`crate::Error::Zstd`] when a zstd layer is not valid.
    pub fn inject(&self, disk: &mut Ext4Disk) -> Result<()> {
        for path in &self.files {
            disk.add_tar(File::open(path)?)?;
        }
        Ok(())
    }
}

impl OciLayers {
    /// Create a layer set that reads from `store`.
    pub fn new(store: Store) -> Self {
        Self {
            store,
            layers: Vec::new(),
            workdir: None,
        }
    }

    /// Add one layer from bytes.
    ///
    /// The builder reads the bytes once, checks them against `digest`, and
    /// stores them when the store does not have the digest.
    pub fn layer(mut self, bytes: impl Read + Send + 'static, digest: Digest) -> Self {
        self.layers.push(LayerInput::Bytes {
            digest,
            data: Box::new(bytes),
        });
        self
    }

    /// Add one layer that is already in the store.
    pub fn stored_layer(mut self, digest: Digest) -> Self {
        self.layers.push(LayerInput::Stored(digest));
        self
    }

    /// Add several layers that are already in the store.
    pub fn stored_layers(mut self, digests: impl IntoIterator<Item = Digest>) -> Self {
        for digest in digests {
            self = self.stored_layer(digest);
        }
        self
    }

    /// Write the temporary files into `path`.
    ///
    /// The layers use a temporary directory when this method is not called.
    pub fn workdir(mut self, path: impl Into<PathBuf>) -> Self {
        self.workdir = Some(path.into());
        self
    }

    /// Materialize and measure the layers.
    /// # Errors
    ///
    /// Returns [`crate::Error::LayerDigest`] when layer bytes do not match a digest.
    /// Returns [`crate::Error::Store`] when a store operation fails.
    /// Returns [`crate::Error::Io`] when a file operation fails.
    /// Returns [`crate::Error::Zstd`] when a zstd layer is not valid.
    pub async fn prepare(self) -> Result<PreparedLayers> {
        let Self {
            store,
            layers: inputs,
            workdir,
        } = self;

        let (directory, temporary) = match workdir {
            Some(path) => (path, None),
            None => {
                let temporary = tempfile::tempdir()?;
                (temporary.path().to_owned(), Some(temporary))
            }
        };

        let mut files = Vec::with_capacity(inputs.len());
        let mut measured = 0_u64;
        let mut seed = Vec::new();

        for (index, input) in inputs.into_iter().enumerate() {
            let path = directory.join(format!("layer-{index}"));
            let digest = match input {
                LayerInput::Bytes { digest, mut data } => {
                    let mut file = File::create(&path)?;
                    std::io::copy(&mut data, &mut file)?;
                    file.sync_all()?;

                    let actual = Digest::from_reader(std::fs::File::open(&path)?)?;
                    if actual != digest {
                        return Err(Error::LayerDigest {
                            expected: digest.clone(),
                            actual,
                        });
                    }

                    if !store.has(&digest).await? {
                        let file = tokio::fs::File::open(&path).await?;
                        store.put(&digest, file).await?;
                    }

                    digest
                }
                LayerInput::Stored(digest) => {
                    let mut file = tokio::fs::File::create(&path).await?;
                    store.get(&digest, &mut file).await?;
                    file.sync_all().await?;
                    drop(file);

                    digest
                }
            };

            measured = measured.saturating_add(measure_file(&path)?);
            seed.extend_from_slice(digest.to_string().as_bytes());
            seed.push(0);
            files.push(path);
        }

        Ok(PreparedLayers {
            files,
            plan: LayerPlan {
                planned: plan_size(measured),
                seed,
            },
            _temporary: temporary,
        })
    }
}

/// Build one tar layer that contains one file.
///
/// The layer stores `bytes` at `path` with `mode`, owner `0:0`, and time 0.
/// The digest is the sha256 of the tar bytes, so the same input always yields
/// the same layer and the same base-disk key.
///
/// `path` must be absolute. The path must not contain parent or current
/// segments. The tar entry drops the leading slash.
/// # Errors
///
/// Returns [`crate::Error::InvalidLayerPath`] when the path is not absolute.
/// Returns [`crate::Error::InvalidLayerPath`] when the path has parent or current segments.
/// Returns [`crate::Error::Io`] when a tar write fails.
pub fn file_layer(path: &str, mode: u32, bytes: &[u8]) -> Result<(Digest, Vec<u8>)> {
    if !path.starts_with('/') || path.len() < 2 {
        return Err(Error::InvalidLayerPath(PathBuf::from(path)));
    }
    // Reject parent and current segments. The component iterator hides a
    // current segment after the root. The segment scan catches that case.
    let has_dot_segment = path
        .split('/')
        .any(|segment| segment == ".." || segment == ".");
    let has_dot_component = Path::new(path).components().any(|component| {
        matches!(
            component,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )
    });
    if has_dot_segment || has_dot_component {
        return Err(Error::InvalidLayerPath(PathBuf::from(path)));
    }

    let mut archive = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut archive);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(bytes.len() as u64);
        header.set_mode(mode);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_cksum();
        builder.append_data(&mut header, path.trim_start_matches('/'), bytes)?;
        builder.finish()?;
    }

    let digest = Digest::from_reader(archive.as_slice())?;
    Ok((digest, archive))
}

/// Return the bytes that one layer needs in the image.
fn measure_file(path: &Path) -> Result<u64> {
    let file = File::open(path)?;
    let mut archive = Archive::new(decompressed(file)?);
    let mut total = 0_u64;

    for entry in archive.entries()? {
        let entry = entry?;
        total = total.saturating_add(file_footprint(entry.size()));
        if entry.header().entry_type().is_dir() {
            total = total.saturating_add(BLOCK_SIZE as u64);
        }
    }

    Ok(total)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use tar::Archive;

    use super::file_layer;
    use crate::error::{Error, Result};
    use runner_store::Digest;

    #[test]
    fn the_file_layer_is_stable() -> Result<()> {
        let first = file_layer("/.runner/agent", 0o755, b"binary")?;
        let second = file_layer("/.runner/agent", 0o755, b"binary")?;

        assert_eq!(first.0, second.0);
        assert_eq!(first.1, second.1);
        assert_eq!(first.0, Digest::from_reader(first.1.as_slice())?);
        Ok(())
    }

    #[test]
    fn the_file_layer_keeps_the_path_mode_and_bytes() -> Result<()> {
        let (_, bytes) = file_layer("/.runner/agent", 0o755, b"binary")?;
        let mut archive = Archive::new(bytes.as_slice());
        let mut entries = archive.entries()?;
        let entry = entries
            .next()
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))??;

        assert_eq!(entry.path()?.as_ref(), Path::new(".runner/agent"));
        assert_eq!(entry.header().mode()?, 0o755);
        assert_eq!(entry.header().uid()?, 0);
        assert_eq!(entry.header().mtime()?, 0);
        Ok(())
    }

    #[test]
    fn a_relative_layer_path_is_rejected() {
        assert!(matches!(
            file_layer("relative", 0o755, b""),
            Err(Error::InvalidLayerPath(_))
        ));
    }

    #[test]
    fn parent_and_current_segments_are_rejected() {
        for path in ["/../escape", "/a/../../escape", "/a/./b", "/./escape"] {
            assert!(
                matches!(
                    file_layer(path, 0o755, b""),
                    Err(Error::InvalidLayerPath(_))
                ),
                "path {path} must fail"
            );
        }
    }
}
