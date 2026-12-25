//! Store a disk artifact in the object store.

use std::fs::File;
use std::io::{BufReader, Cursor, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use cakwe_progress::{Progress, ProgressEvent};
use cakwe_store::{Digest, Store};
use flate2::read::GzDecoder;
use sha2::Digest as _;
use zstd::stream::read::Decoder as ZstdDecoder;
use zstd::stream::write::Encoder as ZstdEncoder;

use crate::builder::{DiskError, Result};
use crate::qcow2::QcowImage;

/// A qcow2 disk artifact that is in the object store.
///
/// The artifact is the zstd-compressed qcow2 image. Legacy gzip artifacts
/// still load by content detection. The handle owns the store it was built
/// into.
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
    /// The function writes the zstd archive into `workdir`, stores it, and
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
    /// The function writes the zstd archive into `workdir`, stores it, and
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
        let archive = workdir.join("base.qcow2.zst");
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
    /// The function reads the artifact and decompresses it. It accepts zstd
    /// archives and legacy gzip archives. It returns the number of bytes
    /// written.
    /// # Errors
    ///
    /// Returns [`crate::DiskError::DiskNotFound`] when the artifact is not in the store.
    /// Returns [`crate::DiskError::Store`] when a store operation fails.
    /// Returns [`crate::DiskError::Io`] when a file operation fails.
    pub async fn write(&self, path: &Path) -> Result<u64> {
        let temporary = tempfile::tempdir()?;
        let archive = temporary.path().join("disk.qcow2.zst");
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

/// The copy buffer size for compression and decompression, in bytes.
const COPY_BUFFER_BYTES: usize = 1024 * 1024;

/// The zstd compression level for disk archives.
///
/// Level 3 is the zstd default. It balances compression speed and stored size
/// for disk saves.
const ZSTD_COMPRESSION_LEVEL: i32 = 3;

/// The first four bytes of a zstd frame.
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// The first two bytes of a gzip stream.
const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

/// The archive format of a stored disk object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ArchiveFormat {
    /// A zstd frame.
    Zstd,
    /// A legacy gzip stream.
    Gzip,
}

/// A reader that marks errors from the underlying source.
struct SourceReader<R> {
    inner: R,
}

impl<R> SourceReader<R> {
    /// Wrap `inner` so its read errors keep their original kind.
    fn new(inner: R) -> Self {
        Self { inner }
    }
}

impl<R: Read> Read for SourceReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        match self.inner.read(buffer) {
            Ok(read) => Ok(read),
            Err(error) => {
                let kind = error.kind();
                Err(std::io::Error::new(kind, SourceReadError { error }))
            }
        }
    }
}

/// Marks an I/O error that came from the archive source.
#[derive(Debug)]
struct SourceReadError {
    error: std::io::Error,
}

impl std::fmt::Display for SourceReadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.error, formatter)
    }
}

impl std::error::Error for SourceReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// Compress a file with streaming zstd level 3.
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
    let mut encoder = ZstdEncoder::new(output, ZSTD_COMPRESSION_LEVEL)?;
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

/// Decompress a zstd or legacy gzip archive and return the written size.
///
/// The function detects the archive format from the leading magic bytes.
/// It writes a temporary file next to `target` and renames it on success.
/// A failure removes the temporary file and leaves a pre-existing file at
/// `target` unchanged.
///
/// # Errors
///
/// Returns [`crate::DiskError::Io`] when a file operation fails or the
/// archive format is unknown or corrupt.
pub(crate) fn decompress(source: &Path, target: &Path) -> Result<u64> {
    let mut input = BufReader::new(File::open(source)?);
    let mut prefix = [0_u8; ZSTD_MAGIC.len()];
    let mut prefix_len = 0;
    while prefix_len < prefix.len() {
        let read = input.read(&mut prefix[prefix_len..])?;
        if read == 0 {
            break;
        }
        prefix_len += read;
    }
    let prefix = &prefix[..prefix_len];
    let format = detect_format(prefix).ok_or_else(|| {
        DiskError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the archive is not a zstd or gzip stream",
        ))
    })?;
    let reader = SourceReader::new(Cursor::new(prefix.to_vec()).chain(input));
    match format {
        ArchiveFormat::Zstd => decode_archive(ZstdDecoder::new(reader)?, target),
        ArchiveFormat::Gzip => decode_archive(GzDecoder::new(reader), target),
    }
}

/// Detect the archive format from the leading bytes.
fn detect_format(prefix: &[u8]) -> Option<ArchiveFormat> {
    if prefix.starts_with(&ZSTD_MAGIC) {
        Some(ArchiveFormat::Zstd)
    } else if prefix.starts_with(&GZIP_MAGIC) {
        Some(ArchiveFormat::Gzip)
    } else {
        None
    }
}

/// Decode `decoder` into a temporary file and rename it to `target`.
fn decode_archive(mut decoder: impl Read, target: &Path) -> Result<u64> {
    let parent = crate::builder::parent_or_current(target);
    let temporary = tempfile::Builder::new()
        .prefix(".cakwe-decompress-")
        .tempfile_in(parent)?;
    let mut output = temporary.reopen()?;
    let mut buffer = vec![0_u8; COPY_BUFFER_BYTES];
    let mut size: u64 = 0;
    loop {
        let read = match decoder.read(&mut buffer) {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return match unwrap_source_error(error) {
                    Ok(source) => Err(DiskError::Io(source)),
                    Err(decoder_error) => Err(DiskError::Io(archive_format_error(decoder_error))),
                };
            }
        };
        if read == 0 {
            break;
        }
        output.write_all(&buffer[..read])?;
        // `read` is at most COPY_BUFFER_BYTES, so the cast cannot overflow.
        size += read as u64;
    }
    output.flush()?;
    drop(output);
    std::fs::rename(temporary.path(), target)?;

    Ok(size)
}

/// Return the original source error when the decoder only relayed it.
fn unwrap_source_error(
    error: std::io::Error,
) -> std::result::Result<std::io::Error, std::io::Error> {
    if !error
        .get_ref()
        .is_some_and(|inner| inner.is::<SourceReadError>())
    {
        return Err(error);
    }
    let kind = error.kind();
    let Some(inner) = error.into_inner() else {
        return Err(std::io::Error::new(
            kind,
            "the source read error marker was lost",
        ));
    };
    match inner.downcast::<SourceReadError>() {
        Ok(source) => Ok(source.error),
        Err(inner) => Err(std::io::Error::new(kind, inner)),
    }
}

/// Map archive format errors to invalid data and keep other errors unchanged.
fn archive_format_error(error: std::io::Error) -> std::io::Error {
    match error.kind() {
        std::io::ErrorKind::InvalidData
        | std::io::ErrorKind::UnexpectedEof
        | std::io::ErrorKind::InvalidInput
        | std::io::ErrorKind::Other => invalid_data_error(error),
        _ => error,
    }
}

/// Return `error` with the invalid-data kind.
fn invalid_data_error(error: std::io::Error) -> std::io::Error {
    if error.kind() == std::io::ErrorKind::InvalidData {
        error
    } else {
        std::io::Error::new(std::io::ErrorKind::InvalidData, error)
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    assert_send_sync::<StoredDisk>();
};
#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::path::Path;

    use super::decompress;

    /// A reader that always fails with a permission error.
    struct FailingReader;

    impl std::io::Read for FailingReader {
        fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "source denied",
            ))
        }
    }

    /// Return deterministic pseudo-random bytes for archive tests.
    fn test_bytes(size: usize) -> Vec<u8> {
        let mut bytes = vec![0_u8; size];
        let mut state = 0x1234_5678_u32;
        for byte in &mut bytes {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = (state >> 24) as u8;
        }
        bytes
    }

    /// Assert that truncated archive bytes fail and keep the target unchanged.
    fn assert_truncated_archive_fails(
        directory: &Path,
        source_name: &str,
        bytes: &[u8],
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        let source = directory.join(source_name);
        std::fs::write(&source, bytes)?;
        let target = directory.join("disk.qcow2");
        std::fs::write(&target, b"keep")?;
        let result = decompress(&source, &target);
        assert!(
            matches!(
                &result,
                Err(crate::DiskError::Io(error))
                    if error.kind() == std::io::ErrorKind::InvalidData
            ),
            "the truncated archive must fail with invalid data: {result:?}"
        );
        assert_eq!(
            std::fs::read(&target)?,
            b"keep",
            "a failed decode must keep the existing target"
        );
        let mut leftovers = Vec::new();
        for entry in std::fs::read_dir(directory)? {
            let entry = entry?;
            let name = entry.file_name();
            if name.to_string_lossy().starts_with(".cakwe-decompress-") {
                leftovers.push(name);
            }
        }
        assert!(
            leftovers.is_empty(),
            "no decompress temp file may stay after a failure: {leftovers:?}"
        );
        Ok(())
    }

    #[test]
    fn an_unknown_archive_leaves_no_target() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("bad.zst");
        std::fs::write(&source, b"not an archive")?;
        let target = directory.path().join("disk.qcow2");
        let result = decompress(&source, &target);
        assert!(
            matches!(
                &result,
                Err(crate::DiskError::Io(error))
                    if error.kind() == std::io::ErrorKind::InvalidData
            ),
            "the unknown archive must fail with invalid data: {result:?}"
        );
        assert!(!target.exists(), "no partial target stays after a failure");
        Ok(())
    }

    #[test]
    fn a_corrupt_zstd_archive_keeps_the_existing_target()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("corrupt.zst");
        std::fs::write(&source, [0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x01, 0x02])?;
        let target = directory.path().join("disk.qcow2");
        std::fs::write(&target, b"keep")?;
        let result = decompress(&source, &target);
        assert!(
            matches!(
                &result,
                Err(crate::DiskError::Io(error))
                    if error.kind() == std::io::ErrorKind::InvalidData
            ),
            "the corrupt archive must fail with invalid data: {result:?}"
        );
        assert_eq!(std::fs::read(&target)?, b"keep");
        Ok(())
    }

    #[test]
    fn a_truncated_legacy_gzip_archive_fails_and_removes_the_temp()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        let directory = tempfile::tempdir()?;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&test_bytes(64 * 1024))?;
        let complete = encoder.finish()?;
        let truncated = &complete[..complete.len() / 2];
        assert!(truncated.starts_with(&super::GZIP_MAGIC));
        assert_truncated_archive_fails(directory.path(), "truncated.gz", truncated)
    }

    #[test]
    fn a_truncated_zstd_archive_fails_and_removes_the_temp()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let input = directory.path().join("input.bin");
        std::fs::write(&input, test_bytes(64 * 1024))?;
        let archive = directory.path().join("complete.zst");
        super::compress(&input, &archive, &mut |_done| {}, None)?;
        let complete = std::fs::read(&archive)?;
        let truncated = &complete[..complete.len() / 2];
        assert!(truncated.starts_with(&super::ZSTD_MAGIC));
        assert_truncated_archive_fails(directory.path(), "truncated.zst", truncated)
    }

    #[test]
    fn source_read_errors_keep_their_kind() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut reader = super::SourceReader::new(FailingReader);
        let mut buffer = [0_u8; 8];
        let error = match reader.read(&mut buffer) {
            Ok(read) => {
                return Err(std::io::Error::other(format!(
                    "the failing reader returned {read} bytes"
                ))
                .into());
            }
            Err(error) => error,
        };
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        let recovered = match super::unwrap_source_error(error) {
            Ok(error) => error,
            Err(error) => {
                return Err(std::io::Error::other(format!(
                    "the source error was not recovered: {error}"
                ))
                .into());
            }
        };
        assert_eq!(recovered.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(recovered.to_string(), "source denied");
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

        let target = directory.path().join("big.zst");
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
        let target = directory.path().join("exact.zst");
        let mut reports: Vec<u64> = Vec::new();
        super::compress(&source, &target, &mut |done| reports.push(done), None)?;
        assert_eq!(
            reports,
            [16 * 1024 * 1024, 32 * 1024 * 1024],
            "an exact multiple must not repeat the final value"
        );

        let empty = directory.path().join("empty.bin");
        std::fs::write(&empty, b"")?;
        let empty_target = directory.path().join("empty.zst");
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
    fn compress_writes_zstd_that_round_trips() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("input.bin");
        let content = b"raw disk bytes repeated raw disk bytes repeated";
        std::fs::write(&source, content)?;
        let archive = directory.path().join("input.zst");

        let (stored, _) = super::compress(&source, &archive, &mut |_done| {}, None)?;

        let bytes = std::fs::read(&archive)?;
        assert_eq!(
            stored,
            bytes.len() as u64,
            "the stored size matches the file"
        );
        assert!(
            bytes.starts_with(&super::ZSTD_MAGIC),
            "the archive must start with zstd magic: {:?}",
            &bytes[..bytes.len().min(4)]
        );
        assert!(
            !bytes.starts_with(&super::GZIP_MAGIC),
            "the archive must not start with gzip magic"
        );
        let target = directory.path().join("roundtrip.bin");
        let size = decompress(&archive, &target)?;
        assert_eq!(size, content.len() as u64);
        assert_eq!(std::fs::read(&target)?, content);
        Ok(())
    }

    #[test]
    fn compress_returns_the_raw_input_digest() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("input.bin");
        let content = b"raw disk bytes";
        std::fs::write(&source, content)?;
        let target = directory.path().join("input.zst");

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
        let target = directory.path().join("input.zst");
        let cancelled = AtomicBool::new(true);

        let result = super::compress(&source, &target, &mut |_done| {}, Some(&cancelled));

        assert!(
            matches!(result, Err(crate::DiskError::Cancelled)),
            "a set cancel flag must stop the compression: {result:?}"
        );
        Ok(())
    }

    #[test]
    fn legacy_gzip_archive_replaces_the_target()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        let directory = tempfile::tempdir()?;
        let source = directory.path().join("legacy.qcow2.gz");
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
