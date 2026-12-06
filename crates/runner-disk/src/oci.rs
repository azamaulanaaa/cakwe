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
        let mut measured = 0;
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

            measured += measure_file(&path)?;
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

/// Return the bytes that one layer needs in the image.
fn measure_file(path: &Path) -> Result<u64> {
    let file = File::open(path)?;
    let mut archive = Archive::new(decompressed(file)?);
    let mut total = 0;

    for entry in archive.entries()? {
        let entry = entry?;
        total += file_footprint(entry.size());
        if entry.header().entry_type().is_dir() {
            total += BLOCK_SIZE as u64;
        }
    }

    Ok(total)
}
