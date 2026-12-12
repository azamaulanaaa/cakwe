//! Store a disk artifact in the object store.

use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use cakwe_progress::{Progress, ProgressEvent};
use cakwe_store::{Digest, Store};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;

use crate::error::{Error, Result};
use crate::qcow2::QcowImage;

/// A qcow2 disk artifact that is in the object store.
///
/// The artifact is the gzip-compressed qcow2 image. The handle owns the store
/// it was built into.
#[derive(Clone)]
pub struct StoredDisk {
    store: Store,
    digest: Digest,
    size: u64,
    stored_size: u64,
}

impl StoredDisk {
    /// Compress a qcow2 image and store it.
    ///
    /// The function writes the gzip archive into `workdir`, stores it, and
    /// returns the handle.
    /// # Errors
    ///
    /// Returns [`crate::Error::Io`] when a file operation fails.
    /// Returns [`crate::Error::Store`] when a store operation fails.
    pub async fn store(store: Store, image: &QcowImage, workdir: &Path) -> Result<Self> {
        Self::store_with_progress(store, image, workdir, &Progress::noop()).await
    }

    /// Compress a qcow2 image and store it. Report the stored artifact.
    ///
    /// The function writes the gzip archive into `workdir`, stores it, and
    /// returns the handle.
    /// # Errors
    ///
    /// Returns [`crate::Error::Io`] when a file operation fails.
    /// Returns [`crate::Error::Store`] when a store operation fails.
    pub async fn store_with_progress(
        store: Store,
        image: &QcowImage,
        workdir: &Path,
        progress: &Progress,
    ) -> Result<Self> {
        let archive = workdir.join("base.qcow2.gz");
        let stored_size = compress(image.path(), &archive)?;

        let digest = Digest::hash_reader(BufReader::new(File::open(&archive)?))?;
        let file = tokio::fs::File::open(&archive).await?;
        store.put(&digest, file).await?;

        progress.report(&ProgressEvent::DiskStored {
            virtual_bytes: image.size(),
            stored_bytes: stored_size,
        });
        Ok(Self {
            store,
            digest,
            size: image.size(),
            stored_size,
        })
    }

    /// Return the digest of the stored artifact.
    pub fn digest(&self) -> &Digest {
        &self.digest
    }

    /// Return the virtual disk size in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Return the stored artifact size in bytes.
    pub fn stored_size(&self) -> u64 {
        self.stored_size
    }

    /// Write the qcow2 image to `path`.
    ///
    /// The function reads the artifact and decompresses it. It returns the
    /// number of bytes written.
    /// # Errors
    ///
    /// Returns [`crate::Error::DiskNotFound`] when the artifact is not in the store.
    /// Returns [`crate::Error::Store`] when a store operation fails.
    /// Returns [`crate::Error::Io`] when a file operation fails.
    pub async fn write(&self, path: &Path) -> Result<u64> {
        let temporary = tempfile::tempdir()?;
        let archive = temporary.path().join("disk.qcow2.gz");
        let file = tokio::fs::File::create(&archive).await?;

        if let Err(error) = self.store.get(&self.digest, file).await {
            return match error {
                cakwe_store::StoreError::NotFound { .. } => {
                    Err(Error::DiskNotFound(self.digest.clone()))
                }
                error => Err(error.into()),
            };
        }

        decompress(&archive, path)
    }
}

/// Compress a file with gzip and return the compressed size.
pub(crate) fn compress(source: &Path, target: &Path) -> Result<u64> {
    let mut input = BufReader::new(File::open(source)?);
    let output = File::create(target)?;
    let mut encoder = GzEncoder::new(output, Compression::default());

    std::io::copy(&mut input, &mut encoder)?;
    encoder.finish()?;

    Ok(std::fs::metadata(target)?.len())
}

/// Decompress a gzip file and return the written size.
pub(crate) fn decompress(source: &Path, target: &Path) -> Result<u64> {
    let input = BufReader::new(File::open(source)?);
    let mut decoder = GzDecoder::new(input);
    let mut output = File::create(target)?;
    let size = std::io::copy(&mut decoder, &mut output)?;

    Ok(size)
}
