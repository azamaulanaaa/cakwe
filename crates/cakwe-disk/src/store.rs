//! Store a disk artifact in the object store.

use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use cakwe_progress::{Progress, ProgressEvent};
use cakwe_store::{Digest, Store};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use sha2::Digest as _;

use crate::builder::{DiskError, Result};
use crate::qcow2::QcowImage;

/// A qcow2 disk artifact that is in the object store.
///
/// The artifact is the gzip-compressed qcow2 image. The handle owns the store
/// it was built into.
#[derive(Clone, Debug)]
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
    /// Returns [`crate::DiskError::Io`] when a file operation fails.
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    pub async fn store(store: Store, image: &QcowImage, workdir: &Path) -> Result<Self> {
        Self::store_with_progress(store, image, workdir, &Progress::noop()).await
    }

    /// Compress a qcow2 image and store it. Report the stored artifact.
    ///
    /// The function writes the gzip archive into `workdir`, stores it, and
    /// returns the handle.
    /// # Errors
    ///
    /// Returns [`crate::DiskError::Io`] when a file operation fails.
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    pub async fn store_with_progress(
        store: Store,
        image: &QcowImage,
        workdir: &Path,
        progress: &Progress,
    ) -> Result<Self> {
        let archive = workdir.join("base.qcow2.gz");
        let (stored_size, _) = compress(image.path(), &archive, &mut |_done| {}, None)?;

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
    #[must_use]
    pub fn digest(&self) -> &Digest {
        &self.digest
    }

    /// Return the virtual disk size in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Return the stored artifact size in bytes.
    #[must_use]
    pub fn stored_size(&self) -> u64 {
        self.stored_size
    }

    /// Write the qcow2 image to `path`.
    ///
    /// The function reads the artifact and decompresses it. It returns the
    /// number of bytes written.
    /// # Errors
    ///
    /// Returns [`crate::DiskError::DiskNotFound`] when the artifact is not in the store.
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    /// Returns [`crate::DiskError::Io`] when a file operation fails.
    pub async fn write(&self, path: &Path) -> Result<u64> {
        let temporary = tempfile::tempdir()?;
        let archive = temporary.path().join("disk.qcow2.gz");
        let file = tokio::fs::File::create(&archive).await?;

        if let Err(error) = self.store.get(&self.digest, file).await {
            return match error {
                cakwe_store::StoreError::NotFound { .. } => {
                    Err(DiskError::DiskNotFound(self.digest.clone()))
                }
                error => Err(error.into()),
            };
        }

        decompress(&archive, path)
    }
}

/// The input byte step between two compress progress reports.
const REPORT_STEP_BYTES: u64 = 16 * 1024 * 1024;

/// The copy buffer size for compression, in bytes.
const COPY_BUFFER_BYTES: usize = 1024 * 1024;

/// Compress a file with gzip.
///
/// The function returns the compressed size and the digest of the raw
/// input. The function calls `report` with the cumulative input byte
/// count. Reports stay at most one per [`REPORT_STEP_BYTES`] of input.
/// One final report carries the full input size. The reported values
/// increase monotonically.
///
/// The function checks `cancelled` once per read chunk and stops
/// with [`crate::DiskError::Cancelled`] when the caller sets the
/// flag. A `None` flag never cancels.
///
/// # Errors
///
/// Returns [`crate::DiskError::Io`] when a file operation fails.
/// Returns [`crate::DiskError::Cancelled`] when the caller sets the
/// cancel flag.
pub(crate) fn compress(
    source: &Path,
    target: &Path,
    report: &mut impl FnMut(u64),
    cancelled: Option<&AtomicBool>,
) -> Result<(u64, Digest)> {
    let mut input = BufReader::new(File::open(source)?);
    let output = File::create(target)?;
    let mut encoder = GzEncoder::new(output, Compression::default());
    let mut hasher = sha2::Sha256::new();

    let mut buffer = vec![0_u8; COPY_BUFFER_BYTES];
    let mut done: u64 = 0;
    let mut reported: u64 = 0;
    loop {
        if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Err(DiskError::Cancelled);
        }
        let read = input.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        encoder.write_all(&buffer[..read])?;
        hasher.update(&buffer[..read]);
        // `read` is at most COPY_BUFFER_BYTES, so the cast cannot overflow.
        done += read as u64;
        if done - reported >= REPORT_STEP_BYTES {
            report(done);
            reported = done;
        }
    }
    encoder.finish()?;
    if done != reported || done == 0 {
        report(done);
    }

    Ok((
        std::fs::metadata(target)?.len(),
        Digest::from_sha256(&hasher.finalize().into()),
    ))
}

/// Decompress a gzip file and return the written size.
///
/// The function writes a temporary file next to `target` and renames
/// it on success. A failure removes the temporary file and leaves a
/// pre-existing file at `target` unchanged.
pub(crate) fn decompress(source: &Path, target: &Path) -> Result<u64> {
    let input = BufReader::new(File::open(source)?);
    let mut decoder = GzDecoder::new(input);
    let parent = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let temporary = tempfile::Builder::new()
        .prefix(".cakwe-decompress-")
        .tempfile_in(parent)?;
    let mut output = temporary.reopen()?;
    let size = std::io::copy(&mut decoder, &mut output)?;
    output.flush()?;
    drop(output);
    std::fs::rename(temporary.path(), target)?;

    Ok(size)
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    assert_send_sync::<StoredDisk>();
};
#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::path::Path;

    use super::decompress;

    #[test]
    fn a_corrupt_archive_leaves_no_target() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("bad.gz");
        std::fs::write(&source, b"not gzip data")?;
        let target = directory.path().join("disk.qcow2");
        let result = decompress(&source, &target);
        assert!(result.is_err(), "the corrupt archive must fail: {result:?}");
        assert!(!target.exists(), "no partial target stays after a failure");
        Ok(())
    }

    #[test]
    fn a_corrupt_archive_keeps_the_existing_target()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("bad.gz");
        std::fs::write(&source, b"not gzip data")?;
        let target = directory.path().join("disk.qcow2");
        std::fs::write(&target, b"keep")?;
        let result = decompress(&source, &target);
        assert!(result.is_err(), "the corrupt archive must fail: {result:?}");
        assert_eq!(std::fs::read(&target)?, b"keep");
        Ok(())
    }

    #[test]
    fn compress_reports_monotonic_bounded_input_bytes()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("big.bin");
        let size = 40 * 1024 * 1024_u64;
        let file = std::fs::File::create(&source)?;
        file.set_len(size)?;

        let target = directory.path().join("big.gz");
        let mut reports: Vec<u64> = Vec::new();
        let (stored, _) = super::compress(&source, &target, &mut |done| reports.push(done), None)?;

        assert!(stored > 0, "the archive must hold bytes");
        assert!(!reports.is_empty(), "at least the final report must fire");
        assert_eq!(reports.last(), Some(&size));
        assert!(
            reports.windows(2).all(|pair| pair[1] > pair[0]),
            "reports must increase strictly: {reports:?}"
        );
        assert!(
            reports.len() <= 3,
            "the 16 MiB step bounds reports on 40 MiB: {reports:?}"
        );
        Ok(())
    }

    #[test]
    fn compress_at_an_exact_step_multiple_reports_no_duplicate()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;

        let source = directory.path().join("exact.bin");
        let file = std::fs::File::create(&source)?;
        file.set_len(32 * 1024 * 1024)?;
        let target = directory.path().join("exact.gz");
        let mut reports: Vec<u64> = Vec::new();
        super::compress(&source, &target, &mut |done| reports.push(done), None)?;
        assert_eq!(
            reports,
            [16 * 1024 * 1024, 32 * 1024 * 1024],
            "an exact multiple must not repeat the final value"
        );

        let empty = directory.path().join("empty.bin");
        std::fs::write(&empty, b"")?;
        let empty_target = directory.path().join("empty.gz");
        let mut empty_reports: Vec<u64> = Vec::new();
        super::compress(
            &empty,
            &empty_target,
            &mut |done| {
                empty_reports.push(done);
            },
            None,
        )?;
        assert_eq!(empty_reports, [0], "an empty input reports one zero");
        Ok(())
    }

    #[test]
    fn compress_returns_the_raw_input_digest() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("input.bin");
        let content = b"raw disk bytes";
        std::fs::write(&source, content)?;
        let target = directory.path().join("input.gz");

        let (_, digest) = super::compress(&source, &target, &mut |_done| {}, None)?;

        assert_eq!(
            digest,
            cakwe_store::Digest::hash_bytes(content),
            "the digest covers the raw input bytes"
        );
        Ok(())
    }

    #[test]
    fn compress_stops_when_the_caller_cancels()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::AtomicBool;

        let directory = tempfile::tempdir()?;
        let source = directory.path().join("input.bin");
        std::fs::write(&source, b"raw disk bytes")?;
        let target = directory.path().join("input.gz");
        let cancelled = AtomicBool::new(true);

        let result = super::compress(&source, &target, &mut |_done| {}, Some(&cancelled));

        assert!(
            matches!(result, Err(crate::DiskError::Cancelled)),
            "a set cancel flag must stop the compression: {result:?}"
        );
        Ok(())
    }

    #[test]
    fn a_valid_archive_replaces_the_target() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        let directory = tempfile::tempdir()?;
        let source = directory.path().join("good.gz");
        {
            let mut encoder =
                GzEncoder::new(std::fs::File::create(&source)?, Compression::default());
            encoder.write_all(b"qcow bytes")?;
            encoder.finish()?;
        }
        let target = directory.path().join("disk.qcow2");
        std::fs::write(&target, b"old")?;
        let size = decompress(&source, &target)?;
        assert_eq!(size, 10);
        assert_eq!(std::fs::read(&target)?, b"qcow bytes");
        assert!(Path::new(&target).exists());
        Ok(())
    }
}
