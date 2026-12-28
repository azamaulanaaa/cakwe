//! Convert a raw image to qcow2 and compact a standalone qcow2 image.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use cakwe_progress::{Progress, ProgressEvent, ProgressThrottle};
use imago::file::File as ImagoFile;
use imago::qcow2::Qcow2;
use imago::{
    DenyImplicitOpenGate, FormatAccess, FormatCreateBuilder, FormatDriverBuilder, Mapping,
    StorageExt,
};

/// The chunk size for the conversion and compaction.
const CHUNK: usize = 1024 * 1024;

/// The qcow2 magic value.
const QCOW2_MAGIC: u32 = 0x5146_49fb;

/// The byte size of a qcow2 v2 header.
const QCOW2_V2_HEADER_SIZE: usize = 72;

/// The byte size of a qcow2 v3 base header.
const QCOW2_V3_HEADER_SIZE: usize = 104;

/// The smallest qcow2 cluster size as a bit shift.
const QCOW2_MIN_CLUSTER_BITS: u32 = 9;

/// The largest qcow2 cluster size as a bit shift.
const QCOW2_MAX_CLUSTER_BITS: u32 = 21;

/// The header extension type for the feature name table.
const QCOW2_FEATURE_NAME_TABLE_EXTENSION: u32 = 0x6803_f857;

/// The header extension type that ends the extension list.
const QCOW2_END_EXTENSION: u32 = 0;

/// A result with [`Qcow2Error`] as the error type.
pub type Result<T> = std::result::Result<T, Qcow2Error>;

/// An error from qcow2 conversion or compaction.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Qcow2Error {
    /// A file read or write failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl Qcow2Error {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "disk.io",
        }
    }
}

/// A finished qcow2 image.
#[derive(Debug)]
pub struct QcowImage {
    path: PathBuf,
    size: u64,
}

impl QcowImage {
    /// Return the image path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return the virtual disk size in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }
}

/// The result of a qcow2 compaction.
#[derive(Debug)]
pub(crate) enum CompactOutcome {
    /// The function wrote the compacted standalone qcow2 image to the target path.
    Compacted(QcowImage),

    /// The source has no zero mapping range to reclaim.
    ///
    /// The source is a supported standalone qcow2 image. The function wrote
    /// no target and reported no compact events.
    Skipped,

    /// The source is not a standalone snapshot-free qcow2 image.
    /// The function wrote no target.
    Unsupported,

    /// The caller cancelled the operation. The function left no target file.
    Cancelled,
}

/// An error from qcow2 compaction.
#[derive(Debug, thiserror::Error)]
pub(crate) enum CompactError {
    /// The source could not be opened or read.
    #[error("the qcow2 source failed: {0}")]
    Source(#[source] std::io::Error),

    /// The target could not be created, written, flushed, or renamed.
    #[error("the qcow2 target failed: {0}")]
    Target(#[source] std::io::Error),
}

/// Read the virtual size from a qcow2 image.
///
/// The function reads the header only. It does not open a backing file.
/// # Errors
///
/// Returns [`Qcow2Error::Io`] when the qcow2 image cannot be read.
pub fn size(path: &Path) -> Result<u64> {
    let file = OpenOptions::new().read(true).open(path)?;
    let storage = ImagoFile::try_from(file)?;
    let driver = Qcow2::<ImagoFile>::builder(storage)
        .backing(None)
        .open(DenyImplicitOpenGate::default())?;

    Ok(FormatAccess::new(driver).size())
}

/// Check one volume image and return its virtual size.
///
/// The function reads the qcow2 header.
/// The function then reads the ext4 superblock at byte offset 1024.
/// The function returns an error when the header does not read.
/// The function returns an error when the superblock does not parse.
/// # Errors
///
/// Returns [`Qcow2Error::Io`] when the qcow2 image cannot be read.
/// Returns [`Qcow2Error::Io`] when the ext4 superblock is not valid.
pub fn check_volume_image(path: &Path) -> Result<u64> {
    let file = OpenOptions::new().read(true).open(path)?;
    let storage = ImagoFile::try_from(file)?;
    let driver = Qcow2::<ImagoFile>::builder(storage)
        .backing(None)
        .open(DenyImplicitOpenGate::default())?;
    let image = FormatAccess::new(driver);
    let size = image.size();
    let mut superblock = [0_u8; cakwe_ext4::SUPERBLOCK_SIZE];
    image.read(&mut superblock[..], cakwe_ext4::SUPERBLOCK_OFFSET)?;
    cakwe_ext4::Superblock::from_bytes(&superblock).map_err(|error| {
        Qcow2Error::Io(std::io::Error::other(format!(
            "the ext4 superblock is not valid: {error}"
        )))
    })?;
    Ok(size)
}

/// One data range in a raw source file.
#[derive(Debug)]
enum DataRange {
    /// A range of allocated data in the source file.
    Range {
        /// The first byte of the range.
        start: u64,
        /// The first byte after the range.
        end: u64,
    },
    /// The source has no more data at or after the offset.
    Empty,
}

/// Return the next range of allocated data at or after `offset`.
///
/// A filesystem without sparse extent support reads the remaining range. A
/// file with no further data returns [`DataRange::Empty`].
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "illumos",
    target_os = "solaris"
))]
fn next_data_range(file: &File, offset: u64, size: u64) -> std::io::Result<DataRange> {
    use rustix::fs::{SeekFrom, seek};

    if offset >= size {
        return Ok(DataRange::Empty);
    }
    let start = match seek(file, SeekFrom::Data(offset)) {
        Ok(start) => start,
        Err(error) if error == rustix::io::Errno::NXIO => return Ok(DataRange::Empty),
        Err(error) if is_unsupported_seek(error) => {
            return Ok(DataRange::Range {
                start: offset,
                end: size,
            });
        }
        Err(error) => return Err(error.into()),
    };
    if start >= size {
        return Ok(DataRange::Empty);
    }
    let end = match seek(file, SeekFrom::Hole(start)) {
        Ok(end) => end.min(size),
        Err(error) if error == rustix::io::Errno::NXIO || is_unsupported_seek(error) => size,
        Err(error) => return Err(error.into()),
    };
    if end <= start {
        return Ok(DataRange::Range { start, end: size });
    }
    Ok(DataRange::Range { start, end })
}

/// Return `true` when the filesystem rejects sparse extent seeks.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "illumos",
    target_os = "solaris"
))]
fn is_unsupported_seek(error: rustix::io::Errno) -> bool {
    error == rustix::io::Errno::INVAL
        || error == rustix::io::Errno::OPNOTSUPP
        || error == rustix::io::Errno::NOTSUP
}

/// Return the whole remaining range on a host without sparse extent seeks.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "illumos",
    target_os = "solaris"
)))]
fn next_data_range(_file: &File, offset: u64, size: u64) -> std::io::Result<DataRange> {
    if offset >= size {
        Ok(DataRange::Empty)
    } else {
        Ok(DataRange::Range {
            start: offset,
            end: size,
        })
    }
}

/// Report one convert progress value when it advances.
fn report_convert_progress(
    progress: &Progress,
    last_reported: &mut u64,
    done_bytes: u64,
    total_bytes: u64,
) {
    let done_bytes = done_bytes.min(total_bytes);
    if done_bytes <= *last_reported {
        return;
    }
    *last_reported = done_bytes;
    progress.report(&ProgressEvent::DiskConvertProgress {
        done_bytes,
        total_bytes,
    });
}

/// Convert a raw image to a standalone qcow2 image.
///
/// The function copies only non-zero chunks, so a sparse raw image stays
/// sparse. On Unix filesystems that support sparse extents, the function
/// skips holes without reading them. The qcow2 image has no backing file.
/// # Errors
///
/// Returns [`Qcow2Error::Io`] when a file operation fails.
pub fn convert(source: &Path, target: &Path) -> Result<QcowImage> {
    convert_with_progress(source, target, &Progress::noop())
}

/// Convert a raw image to a standalone qcow2 image. Report each chunk.
///
/// The function copies only non-zero chunks, so a sparse raw image stays
/// sparse. On Unix filesystems that support sparse extents, the function
/// skips holes without reading them. Progress advances monotonically and
/// ends at the raw image size. The qcow2 image has no backing file.
/// # Errors
///
/// Returns [`Qcow2Error::Io`] when a file operation fails.
pub fn convert_with_progress(
    source: &Path,
    target: &Path,
    progress: &Progress,
) -> Result<QcowImage> {
    let size = std::fs::metadata(source)?.len();

    let mut source_file = OpenOptions::new().read(true).open(source)?;

    let parent = crate::disk::builder::parent_or_current(target);
    let temporary = tempfile::Builder::new()
        .prefix(".cakwe-convert-")
        .suffix(".qcow2")
        .tempfile_in(parent)?;
    let target_file = temporary.reopen()?;
    let target_storage = ImagoFile::try_from(target_file)?;
    let driver = Qcow2::<ImagoFile>::create_builder(target_storage)
        .size(size)
        .create_open(DenyImplicitOpenGate::default(), |image| {
            Ok(Qcow2::<ImagoFile>::builder(image).backing(None).write(true))
        })?;
    let target_driver = FormatAccess::new(driver);

    let mut buffer = vec![0_u8; CHUNK];
    let mut offset = 0_u64;
    let mut last_reported = 0_u64;

    while offset < size {
        let DataRange::Range { start, end } = next_data_range(&source_file, offset, size)? else {
            break;
        };
        if start > offset {
            report_convert_progress(progress, &mut last_reported, start, size);
        }
        source_file.seek(SeekFrom::Start(start))?;
        offset = start;
        while offset < end {
            let length = ((end - offset).min(CHUNK as u64)) as usize;
            source_file.read_exact(&mut buffer[..length])?;
            if buffer[..length].iter().any(|byte| *byte != 0) {
                target_driver.write(&buffer[..length], offset)?;
            }
            offset += length as u64;
            report_convert_progress(progress, &mut last_reported, offset, size);
        }
    }
    if size > 0 {
        report_convert_progress(progress, &mut last_reported, size, size);
    }

    drop(target_driver);
    std::fs::rename(temporary.path(), target)?;

    Ok(QcowImage {
        path: target.to_owned(),
        size,
    })
}

/// Read an unsigned 32-bit big-endian value at `offset`.
fn read_u32_be(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    let array = <[u8; 4]>::try_from(slice).ok()?;
    Some(u32::from_be_bytes(array))
}

/// Read an unsigned 64-bit big-endian value at `offset`.
fn read_u64_be(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let slice = bytes.get(offset..end)?;
    let array = <[u8; 8]>::try_from(slice).ok()?;
    Some(u64::from_be_bytes(array))
}

/// Return `true` when one qcow2 header cluster describes a supported image.
///
/// A supported image is standalone and snapshot-free. It has no backing
/// file, no external data file, no encryption, no snapshots, no feature
/// bits, no unknown header fields, and no unknown header extensions.
fn is_standalone_header(bytes: &[u8]) -> bool {
    if read_u32_be(bytes, 0) != Some(QCOW2_MAGIC) {
        return false;
    }
    let Some(version) = read_u32_be(bytes, 4) else {
        return false;
    };
    let Some(backing_offset) = read_u64_be(bytes, 8) else {
        return false;
    };
    let Some(backing_size) = read_u32_be(bytes, 16) else {
        return false;
    };
    if backing_offset != 0 || backing_size != 0 {
        return false;
    }
    let Some(cluster_bits) = read_u32_be(bytes, 20) else {
        return false;
    };
    if !(QCOW2_MIN_CLUSTER_BITS..=QCOW2_MAX_CLUSTER_BITS).contains(&cluster_bits) {
        return false;
    }
    let cluster_size = 1_usize << cluster_bits;
    if bytes.len() < cluster_size {
        return false;
    }
    let Some(crypt_method) = read_u32_be(bytes, 32) else {
        return false;
    };
    if crypt_method != 0 {
        return false;
    }
    let Some(nb_snapshots) = read_u32_be(bytes, 60) else {
        return false;
    };
    let Some(snapshots_offset) = read_u64_be(bytes, 64) else {
        return false;
    };
    if nb_snapshots != 0 || snapshots_offset != 0 {
        return false;
    }
    match version {
        2 => true,
        3 => {
            let Some(incompatible_features) = read_u64_be(bytes, 72) else {
                return false;
            };
            let Some(compatible_features) = read_u64_be(bytes, 80) else {
                return false;
            };
            let Some(autoclear_features) = read_u64_be(bytes, 88) else {
                return false;
            };
            let Some(header_length) = read_u32_be(bytes, 100) else {
                return false;
            };
            if incompatible_features != 0 || compatible_features != 0 || autoclear_features != 0 {
                return false;
            }
            if header_length as usize != QCOW2_V3_HEADER_SIZE {
                return false;
            }
            let mut offset = header_length as usize;
            loop {
                let Some(extension_type) = read_u32_be(bytes, offset) else {
                    return false;
                };
                let Some(length_offset) = offset.checked_add(4) else {
                    return false;
                };
                let Some(extension_length) = read_u32_be(bytes, length_offset) else {
                    return false;
                };
                if extension_type == QCOW2_END_EXTENSION {
                    return extension_length == 0;
                }
                if extension_type != QCOW2_FEATURE_NAME_TABLE_EXTENSION
                    || !extension_length.is_multiple_of(48)
                {
                    return false;
                }
                let Some(data_start) = offset.checked_add(8) else {
                    return false;
                };
                let Some(data_end) = data_start.checked_add(extension_length as usize) else {
                    return false;
                };
                let Some(padded_end) = data_end.checked_add(7) else {
                    return false;
                };
                let next = padded_end & !7;
                if next > cluster_size || next <= offset {
                    return false;
                }
                offset = next;
            }
        }
        _ => false,
    }
}

/// Return `true` when an io error reports an unusable qcow2 source.
fn is_source_validation_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::InvalidData
            | std::io::ErrorKind::InvalidInput
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::Unsupported
    )
}

/// Return `true` when the source header describes a supported standalone image.
///
/// The function returns `Ok(false)` when the source is not a standalone
/// snapshot-free qcow2 image. It creates no target.
///
/// # Errors
///
/// Returns [`CompactError::Source`] when a source file operation fails.
fn is_standalone_source(source: &Path) -> std::result::Result<bool, CompactError> {
    let mut file = File::open(source).map_err(CompactError::Source)?;
    let length = file.metadata().map_err(CompactError::Source)?.len();
    if length < QCOW2_V2_HEADER_SIZE as u64 {
        return Ok(false);
    }
    let mut header = vec![0_u8; QCOW2_V2_HEADER_SIZE];
    if let Err(error) = file.read_exact(&mut header) {
        return if error.kind() == std::io::ErrorKind::UnexpectedEof {
            Ok(false)
        } else {
            Err(CompactError::Source(error))
        };
    }
    let Some(cluster_bits) = read_u32_be(&header, 20) else {
        return Ok(false);
    };
    if !(QCOW2_MIN_CLUSTER_BITS..=QCOW2_MAX_CLUSTER_BITS).contains(&cluster_bits) {
        return Ok(false);
    }
    let cluster_size = 1_usize << cluster_bits;
    if length < cluster_size as u64 {
        return Ok(false);
    }
    header.resize(cluster_size, 0);
    if let Err(error) = file.read_exact(&mut header[QCOW2_V2_HEADER_SIZE..]) {
        return if error.kind() == std::io::ErrorKind::UnexpectedEof {
            Ok(false)
        } else {
            Err(CompactError::Source(error))
        };
    }
    Ok(is_standalone_header(&header))
}

/// Open a source qcow2 image when compaction supports its layout.
///
/// The function returns `Ok(None)` when the source is not a standalone
/// snapshot-free qcow2 image.
///
/// # Errors
///
/// Returns [`CompactError::Source`] when a source file operation fails.
fn open_standalone_source(
    source: &Path,
) -> std::result::Result<Option<FormatAccess<ImagoFile>>, CompactError> {
    if !is_standalone_source(source)? {
        return Ok(None);
    }
    let source_file = OpenOptions::new()
        .read(true)
        .open(source)
        .map_err(CompactError::Source)?;
    let source_storage = ImagoFile::try_from(source_file).map_err(CompactError::Source)?;
    let driver = match Qcow2::<ImagoFile>::builder(source_storage)
        .backing(None)
        .open(DenyImplicitOpenGate::default())
    {
        Ok(driver) => driver,
        Err(error) if is_source_validation_error(&error) => return Ok(None),
        Err(error) => return Err(CompactError::Source(error)),
    };
    if driver.implicit_backing_file().is_some()
        || driver.implicit_backing_format().is_some()
        || driver.requires_external_data_file()
        || driver.implicit_external_data_file().is_some()
    {
        return Ok(None);
    }
    Ok(Some(FormatAccess::new(driver)))
}

/// The result of the compaction preflight metadata walk.
#[derive(Debug)]
enum CompactPreflight {
    /// The source has a zero mapping range with positive length.
    Reclaimable,

    /// The source has no zero mapping range with positive length.
    NoGain,

    /// The source mapping metadata is unsupported.
    Unsupported,

    /// The caller cancelled the walk.
    Cancelled,
}

/// Decide whether compaction can reclaim space from `source`.
///
/// The function walks only `get_mapping` metadata across `size`. It reads no
/// image data. It stops at the first zero mapping range with positive length.
/// A validation mapping error returns [`CompactPreflight::Unsupported`]. A
/// zero-length mapping before the end of the image returns
/// [`CompactError::Source`].
///
/// # Errors
///
/// Returns [`CompactError::Source`] when a mapping lookup fails outside a
/// qcow2 validation failure or returns a zero-length mapping.
fn check_compact_preflight(
    source: &FormatAccess<ImagoFile>,
    size: u64,
    cancelled: Option<&AtomicBool>,
) -> std::result::Result<CompactPreflight, CompactError> {
    let mut offset = 0_u64;
    while offset < size {
        if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Ok(CompactPreflight::Cancelled);
        }
        let (mapping, mapping_length) = match source.get_mapping(offset, size - offset) {
            Ok(result) => result,
            Err(error) if is_source_validation_error(&error) => {
                return Ok(CompactPreflight::Unsupported);
            }
            Err(error) => return Err(CompactError::Source(error)),
        };
        if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Ok(CompactPreflight::Cancelled);
        }
        let mapping_length = mapping_length.min(size - offset);
        if matches!(&mapping, Mapping::Eof { .. }) {
            break;
        }
        if mapping_length == 0 {
            return Err(CompactError::Source(std::io::Error::other(
                "the qcow2 mapping has zero length before the end of the image",
            )));
        }
        if matches!(&mapping, Mapping::Zero { .. }) {
            return Ok(CompactPreflight::Reclaimable);
        }
        offset += mapping_length;
    }
    if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
        return Ok(CompactPreflight::Cancelled);
    }
    Ok(CompactPreflight::NoGain)
}

/// The progress reporter for one qcow2 compaction.
struct CompactProgress<'a> {
    /// The optional sink and plain volume label.
    sink: Option<(&'a Progress, &'a str)>,
    /// The source virtual disk size in bytes.
    total_bytes: u64,
    /// The covered virtual offset in bytes.
    done_bytes: u64,
    /// The throttle for intermediate progress reports.
    throttle: ProgressThrottle,
    /// The covered offset in bytes of the last progress report.
    last_reported_bytes: u64,
}

impl<'a> CompactProgress<'a> {
    /// Create a reporter for one source virtual size.
    ///
    /// The reporter uses [`ProgressThrottle::new`] for intermittent
    /// progress reports.
    fn new(sink: Option<(&'a Progress, &'a str)>, total_bytes: u64) -> Self {
        Self {
            sink,
            total_bytes,
            done_bytes: 0,
            throttle: ProgressThrottle::new(),
            last_reported_bytes: 0,
        }
    }

    /// Report that compaction starts.
    fn start(&self) {
        let Some((progress, label)) = self.sink else {
            return;
        };
        progress.report(&ProgressEvent::VolumeCompactStarted {
            label: label.to_owned(),
            total_bytes: self.total_bytes,
        });
    }

    /// Advance the covered virtual offset and report when the throttle is due.
    ///
    /// The function clamps `done_bytes` to the total. It updates the offset
    /// only when it grows, so offsets stay monotonic. Intermediate progress
    /// reports obey [`ProgressThrottle`].
    fn advance(&mut self, done_bytes: u64) {
        let done_bytes = done_bytes.min(self.total_bytes);
        if done_bytes <= self.done_bytes {
            return;
        }
        self.done_bytes = done_bytes;
        if self.sink.is_none() {
            return;
        }
        if self.throttle.should_report(done_bytes) {
            self.report_progress(done_bytes);
        }
    }

    /// Report one progress event at `done_bytes`.
    fn report_progress(&mut self, done_bytes: u64) {
        let Some((progress, label)) = self.sink else {
            return;
        };
        self.last_reported_bytes = done_bytes;
        progress.report(&ProgressEvent::VolumeCompactProgress {
            label: label.to_owned(),
            done_bytes,
            total_bytes: self.total_bytes,
        });
    }

    /// Report that compaction finished at `done_bytes`.
    ///
    /// A completed compaction reports a final progress event at
    /// `done_bytes` when no earlier report covered that offset. A
    /// compaction that stops early reports no extra progress event at the
    /// stop offset.
    fn finish(&mut self, done_bytes: u64, completed: bool) {
        let done_bytes = done_bytes.min(self.total_bytes);
        self.done_bytes = done_bytes;
        if self.sink.is_none() {
            return;
        }
        if completed && self.last_reported_bytes < done_bytes {
            self.report_progress(done_bytes);
        }
        let Some((progress, label)) = self.sink else {
            return;
        };
        progress.report(&ProgressEvent::VolumeCompactFinished {
            label: label.to_owned(),
            done_bytes,
            total_bytes: self.total_bytes,
            completed,
        });
    }

    /// Return the covered virtual offset in bytes.
    fn done_bytes(&self) -> u64 {
        self.done_bytes
    }
}

/// Write a standalone qcow2 copy of `source` to `target` with only mapped data.
///
/// A compaction can shrink a standalone qcow2 image only when at least one
/// zero mapping range has positive length. Before it reports progress or
/// creates a target, the function walks the mapping metadata only and stops at
/// the first such range. The walk reads no image data. A supported source with
/// no zero mapping range returns [`CompactOutcome::Skipped`]. A mapping error
/// for invalid qcow2 metadata returns [`CompactOutcome::Unsupported`]. Both
/// results create no target and report no compact events.
///
/// The function accepts only standalone snapshot-free qcow2 images. An
/// image with a backing file, internal snapshots, encryption, feature
/// bits, an external data file, or unknown header metadata returns
/// [`CompactOutcome::Unsupported`] before it creates a target.
///
/// The function opens `source` read-only with no backing image. It walks
/// the qcow2 mapping metadata. It skips zero and unallocated ranges without
/// a read. It copies every nonzero mapped raw, special, and unknown chunk. It
/// reads raw mappings from storage and reads special and unknown mappings
/// through the format layer. It stops at the end of the image. The target has
/// the source virtual size and no backing image.
///
/// When `progress` holds a sink and a label, the function reports
/// [`ProgressEvent::VolumeCompactStarted`] after the preflight accepts the
/// source and after it reads the virtual size. The function advances the
/// covered virtual offset after each read chunk and after each skipped zero or
/// unallocated mapping. A skip can therefore advance progress quickly over a
/// large range. The function reports
/// [`ProgressEvent::VolumeCompactProgress`] through a [`ProgressThrottle`]
/// with the default 16 MiB byte step and one second time step. A completed
/// compaction always reports a final progress event at `total_bytes` when no
/// earlier report covered it.
///
/// `done_bytes` is the covered virtual offset. It includes skipped zero and
/// unallocated ranges, stays monotonic, and is at most `total_bytes`. The
/// function reports [`ProgressEvent::VolumeCompactFinished`] on normal
/// completion with `done_bytes` equal to `total_bytes` and `completed`
/// equal to `true`. It also reports finished on a cancellation or error
/// after the start with the current `done_bytes` and `completed` equal to
/// `false`. A source that the function rejects or skips before the start
/// reports no compact events. An unsupported result during the mapping walk
/// reports finished at the covered offset with `completed` equal to `false`.
/// The label is the plain volume name. A `None` progress reports no compact
/// events.
///
/// The function checks `cancelled` before it opens the source, between
/// preflight mappings, before the compact start, between chunks, and before
/// the final flush. A cancellation before the start returns
/// [`CompactOutcome::Cancelled`] with no target and no compact events. A flag
/// set during flush or rename can still return [`CompactOutcome::Compacted`].
/// A cancelled call returns [`CompactOutcome::Cancelled`] and leaves no
/// target file. A `None` flag never cancels.
///
/// # Errors
///
/// Returns [`CompactError::Source`] when a source read fails outside a
/// qcow2 layout validation failure or a mapping lookup returns a zero-length
/// mapping.
/// Returns [`CompactError::Target`] when the target cannot be created,
/// written, flushed, or renamed.
pub(crate) fn compact_with_cancel(
    source: &Path,
    target: &Path,
    cancelled: Option<&AtomicBool>,
    progress: Option<(&Progress, &str)>,
) -> std::result::Result<CompactOutcome, CompactError> {
    if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
        return Ok(CompactOutcome::Cancelled);
    }
    let Some(source) = open_standalone_source(source)? else {
        return Ok(CompactOutcome::Unsupported);
    };
    let size = source.size();
    match check_compact_preflight(&source, size, cancelled)? {
        CompactPreflight::Reclaimable => {}
        CompactPreflight::NoGain => return Ok(CompactOutcome::Skipped),
        CompactPreflight::Unsupported => return Ok(CompactOutcome::Unsupported),
        CompactPreflight::Cancelled => return Ok(CompactOutcome::Cancelled),
    }
    if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
        return Ok(CompactOutcome::Cancelled);
    }
    let mut reporter = CompactProgress::new(progress, size);
    reporter.start();

    let outcome = compact_open_source(&source, target, size, cancelled, &mut reporter);
    let (finished_done, completed) = match &outcome {
        Ok(CompactOutcome::Compacted(_)) => (size, true),
        _ => (reporter.done_bytes(), false),
    };
    reporter.finish(finished_done, completed);
    outcome
}

/// Compact one open standalone source into `target`.
///
/// The function updates `reporter` as the covered virtual offset advances.
fn compact_open_source(
    source: &FormatAccess<ImagoFile>,
    target: &Path,
    size: u64,
    cancelled: Option<&AtomicBool>,
    reporter: &mut CompactProgress<'_>,
) -> std::result::Result<CompactOutcome, CompactError> {
    let parent = crate::disk::builder::parent_or_current(target);
    let temporary = tempfile::Builder::new()
        .prefix(".cakwe-compact-")
        .suffix(".qcow2")
        .tempfile_in(parent)
        .map_err(CompactError::Target)?;
    let target_file = temporary.reopen().map_err(CompactError::Target)?;
    let target_storage = ImagoFile::try_from(target_file).map_err(CompactError::Target)?;
    let target_driver = Qcow2::<ImagoFile>::create_builder(target_storage)
        .size(size)
        .create_open(DenyImplicitOpenGate::default(), |image| {
            Ok(Qcow2::<ImagoFile>::builder(image).backing(None).write(true))
        })
        .map_err(CompactError::Target)?;
    let target_driver = FormatAccess::new(target_driver);
    if target_driver.size() != size {
        return Err(CompactError::Target(std::io::Error::other(format!(
            "the compacted qcow2 virtual size is {} bytes, expected {size} bytes",
            target_driver.size()
        ))));
    }

    let mut buffer = vec![0_u8; CHUNK];
    let mut offset = 0_u64;
    while offset < size {
        if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Ok(CompactOutcome::Cancelled);
        }
        let (mapping, mapping_length) = match source.get_mapping(offset, size - offset) {
            Ok(result) => result,
            Err(error) if is_source_validation_error(&error) => {
                return Ok(CompactOutcome::Unsupported);
            }
            Err(error) => return Err(CompactError::Source(error)),
        };
        let mapping_length = mapping_length.min(size - offset);
        if matches!(&mapping, Mapping::Eof { .. }) {
            break;
        }
        if mapping_length == 0 {
            return Err(CompactError::Source(std::io::Error::other(
                "the qcow2 mapping has zero length before the end of the image",
            )));
        }
        if matches!(&mapping, Mapping::Zero { .. }) {
            offset += mapping_length;
            reporter.advance(offset);
            continue;
        }

        let mut done = 0_u64;
        while done < mapping_length {
            if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                return Ok(CompactOutcome::Cancelled);
            }
            let length = (mapping_length - done).min(CHUNK as u64) as usize;
            let read_result = match &mapping {
                Mapping::Raw {
                    storage,
                    offset: raw_offset,
                    ..
                } => {
                    let storage = *storage;
                    storage.read(&mut buffer[..length], *raw_offset + done)
                }
                // Special mappings, such as compressed clusters, and future
                // mapping kinds read through the format layer. Imago 0.2.6
                // cannot write compressed clusters, so tests do not cover
                // this branch.
                _ => source.read(&mut buffer[..length], offset + done),
            };
            if let Err(error) = read_result {
                return if is_source_validation_error(&error) {
                    Ok(CompactOutcome::Unsupported)
                } else {
                    Err(CompactError::Source(error))
                };
            }
            target_driver
                .write(&buffer[..length], offset + done)
                .map_err(CompactError::Target)?;
            done += length as u64;
            reporter.advance(offset + done);
        }
        offset += mapping_length;
    }

    if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
        return Ok(CompactOutcome::Cancelled);
    }

    target_driver.flush().map_err(CompactError::Target)?;
    if target_driver.size() != size {
        return Err(CompactError::Target(std::io::Error::other(format!(
            "the compacted qcow2 virtual size is {} bytes, expected {size} bytes",
            target_driver.size()
        ))));
    }
    drop(target_driver);
    std::fs::rename(temporary.path(), target).map_err(CompactError::Target)?;

    Ok(CompactOutcome::Compacted(QcowImage {
        path: target.to_owned(),
        size,
    }))
}

/// Convert a qcow2 image to a raw image. Report each chunk.
///
/// The function walks the qcow2 mappings. It skips zero mappings and
/// unallocated ranges without a read. It copies only non-zero chunks, so
/// unwritten areas stay as holes in the raw file. Progress advances
/// monotonically and ends at the virtual size. The raw image has the virtual
/// size of the qcow2 image. The export path uses the raw image as a scratch
/// file. It is not a public conversion result.
/// # Errors
///
/// Returns [`Qcow2Error::Io`] when a file operation fails.
pub(crate) fn convert_to_raw_with_progress(
    source: &Path,
    target: &Path,
    progress: &Progress,
) -> Result<()> {
    let source_file = OpenOptions::new().read(true).open(source)?;
    let source_storage = ImagoFile::try_from(source_file)?;
    let driver = Qcow2::<ImagoFile>::builder(source_storage)
        .backing(None)
        .open(DenyImplicitOpenGate::default())?;
    let source = FormatAccess::new(driver);
    let size = source.size();

    let mut target_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(target)?;
    target_file.set_len(size)?;

    let mut buffer = vec![0_u8; CHUNK];
    let mut offset = 0_u64;
    let mut last_reported = 0_u64;
    while offset < size {
        let (mapping, mapping_length) = source.get_mapping(offset, size - offset)?;
        let mapping_length = mapping_length.min(size - offset);
        if matches!(&mapping, Mapping::Eof { .. }) {
            break;
        }
        if mapping_length == 0 {
            return Err(Qcow2Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the qcow2 mapping has zero length before the end of the image",
            )));
        }
        if matches!(&mapping, Mapping::Zero { .. }) {
            offset += mapping_length;
            report_convert_progress(progress, &mut last_reported, offset, size);
            continue;
        }

        let mut done = 0_u64;
        while done < mapping_length {
            let length = (mapping_length - done).min(CHUNK as u64) as usize;
            let chunk_offset = offset + done;
            match &mapping {
                Mapping::Raw {
                    storage,
                    offset: raw_offset,
                    ..
                } => {
                    let storage = *storage;
                    storage.read(&mut buffer[..length], *raw_offset + done)?;
                }
                // Special mappings, such as compressed clusters, and future
                // mapping kinds read through the format layer. Imago 0.2.6
                // cannot write compressed clusters, so tests do not cover
                // this branch.
                _ => source.read(&mut buffer[..length], chunk_offset)?,
            }
            if buffer[..length].iter().any(|byte| *byte != 0) {
                target_file.seek(SeekFrom::Start(chunk_offset))?;
                target_file.write_all(&buffer[..length])?;
            }
            done += length as u64;
            report_convert_progress(progress, &mut last_reported, offset + done, size);
        }
        offset += mapping_length;
    }
    if size > 0 {
        report_convert_progress(progress, &mut last_reported, size, size);
    }

    Ok(())
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    assert_send_sync::<QcowImage>();
    assert_send_sync::<Qcow2Error>();
    assert_send_sync::<CompactOutcome>();
    assert_send_sync::<CompactError>();
};

#[cfg(test)]
mod error_tests {
    use std::collections::BTreeSet;

    use super::Qcow2Error;

    fn all_errors() -> Vec<Qcow2Error> {
        vec![Qcow2Error::Io(std::io::Error::other(
            "example qcow2 failure",
        ))]
    }

    #[test]
    fn codes_are_unique() {
        let errors = all_errors();
        assert_eq!(errors.len(), 1);
        let codes: BTreeSet<_> = errors.iter().map(Qcow2Error::code).collect();
        assert_eq!(codes.len(), errors.len());
        assert_eq!(codes.into_iter().next(), Some("disk.io"));
    }

    #[test]
    fn messages_have_no_semicolon_or_trailing_period() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
            assert!(
                !message.ends_with('.'),
                "the message must contain no trailing period: {message}"
            );
        }
    }

    #[test]
    fn the_io_message_passes_through_verbatim() {
        let error = Qcow2Error::Io(std::io::Error::other("example qcow2 failure"));
        assert_eq!(error.to_string(), "example qcow2 failure");
        assert_eq!(error.code(), "disk.io");
    }
}

#[cfg(test)]
mod compact_tests {
    use std::fs::OpenOptions;
    use std::io::{Read as _, Seek, SeekFrom, Write};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use cakwe_progress::{Progress, ProgressEvent};
    use imago::file::File as ImagoFile;
    use imago::qcow2::Qcow2;
    use imago::{
        DenyImplicitOpenGate, FormatAccess, FormatCreateBuilder, FormatDriverBuilder, Mapping,
    };

    use super::{
        CompactError, CompactOutcome, CompactPreflight, check_compact_preflight,
        compact_with_cancel, convert, convert_to_raw_with_progress, convert_with_progress,
        is_standalone_header,
    };
    use crate::disk::size::MIN_IMAGE_SIZE;

    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    const MIB: u64 = 1024 * 1024;
    const DATA_CHUNKS: u64 = 8;
    const DISCARD_START_CHUNK: u64 = 2;
    const DISCARD_END_CHUNK: u64 = 6;
    const DENSE_MIB: u64 = 4;

    /// Create one progress sink that collects every event.
    fn collect_progress() -> (Progress, Arc<Mutex<Vec<ProgressEvent>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = seen.clone();
        let progress = Progress::from_closure(move |event| {
            if let Ok(mut events) = recorded.lock() {
                events.push(event.clone());
            }
        });
        (progress, seen)
    }

    /// Return the events that one progress sink collected.
    fn recorded_events(seen: &Arc<Mutex<Vec<ProgressEvent>>>) -> Result<Vec<ProgressEvent>> {
        match seen.lock() {
            Ok(events) => Ok(events.clone()),
            Err(_) => Err(std::io::Error::other("the progress lock is poisoned").into()),
        }
    }

    /// Return the nonzero data for one 1 MiB source chunk.
    fn chunk_pattern(chunk: u64) -> Vec<u8> {
        let mut data = vec![0_u8; MIB as usize];
        let mut state = 0x9e37_79b9_u32 ^ (chunk as u32).wrapping_mul(0x85eb_ca6b);
        for byte in &mut data {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = (state >> 24) as u8;
        }
        data
    }

    /// Create a sparse qcow2 source with data chunks and an explicit zero range.
    fn create_source(directory: &Path) -> Result<(PathBuf, PathBuf)> {
        let raw = directory.join("source.ext4");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&raw)?;
        file.set_len(MIN_IMAGE_SIZE)?;
        for chunk in 0..DATA_CHUNKS {
            file.seek(SeekFrom::Start(chunk * MIB))?;
            file.write_all(&chunk_pattern(chunk))?;
        }
        file.flush()?;
        drop(file);

        let source = directory.join("source.qcow2");
        convert(&raw, &source)?;

        let file = OpenOptions::new().read(true).write(true).open(&source)?;
        let storage = ImagoFile::try_from(file)?;
        let driver = Qcow2::<ImagoFile>::builder(storage)
            .backing(None)
            .write(true)
            .open(DenyImplicitOpenGate::default())?;
        let mut image = FormatAccess::new(driver);
        let discard_length = (DISCARD_END_CHUNK - DISCARD_START_CHUNK) * MIB;
        image.discard_to_zero(DISCARD_START_CHUNK * MIB, discard_length)?;
        image.flush()?;
        drop(image);

        Ok((raw, source))
    }

    /// Create a standalone qcow2 source with `data_chunks` nonzero 1 MiB chunks.
    fn create_large_source(directory: &Path, data_chunks: u64) -> Result<(PathBuf, PathBuf)> {
        let raw = directory.join("large-source.ext4");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&raw)?;
        file.set_len(MIN_IMAGE_SIZE)?;
        for chunk in 0..data_chunks {
            file.seek(SeekFrom::Start(chunk * MIB))?;
            file.write_all(&chunk_pattern(chunk))?;
        }
        file.flush()?;
        drop(file);

        let source = directory.join("large-source.qcow2");
        convert(&raw, &source)?;
        Ok((raw, source))
    }

    /// Create a standalone qcow2 source with every virtual chunk mapped as raw data.
    fn create_dense_source(directory: &Path) -> Result<(PathBuf, u64)> {
        let size = DENSE_MIB * MIB;
        let source = directory.join("dense-source.qcow2");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&source)?;
        let storage = ImagoFile::try_from(file)?;
        let driver = Qcow2::<ImagoFile>::create_builder(storage)
            .size(size)
            .create_open(DenyImplicitOpenGate::default(), |image| {
                Ok(Qcow2::<ImagoFile>::builder(image).backing(None).write(true))
            })?;
        let image = FormatAccess::new(driver);
        for chunk in 0..DENSE_MIB {
            image.write(&chunk_pattern(chunk), chunk * MIB)?;
        }
        image.flush()?;
        drop(image);
        Ok((source, size))
    }

    /// Assert that `source` has only nonzero mappings across `size`.
    fn assert_dense_source_has_no_zero_mappings(source: &Path, size: u64) -> Result<()> {
        let file = OpenOptions::new().read(true).open(source)?;
        let storage = ImagoFile::try_from(file)?;
        let driver = Qcow2::<ImagoFile>::builder(storage)
            .backing(None)
            .open(DenyImplicitOpenGate::default())?;
        let image = FormatAccess::new(driver);
        let mut offset = 0_u64;
        let mut mappings = 0_usize;
        while offset < size {
            let (mapping, mapping_length) = image.get_mapping(offset, size - offset)?;
            let mapping_length = mapping_length.min(size - offset);
            assert!(
                !matches!(&mapping, Mapping::Zero { .. }),
                "the dense fixture must have no zero mapping at offset {offset}: {mapping:?}"
            );
            assert!(
                !matches!(&mapping, Mapping::Eof { .. }),
                "the dense fixture must not end at offset {offset}"
            );
            assert!(
                mapping_length > 0,
                "the dense fixture mapping at offset {offset} must have positive length"
            );
            mappings += 1;
            offset += mapping_length;
        }
        assert!(
            mappings > 0,
            "the dense fixture must contain at least one mapping"
        );
        Ok(())
    }

    /// Create an empty standalone qcow2 image, optionally with a backing header.
    fn create_empty_qcow2(path: &Path, backing: Option<(&str, &str)>) -> Result<()> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        let storage = ImagoFile::try_from(file)?;
        let builder = Qcow2::<ImagoFile>::create_builder(storage).size(MIN_IMAGE_SIZE);
        let builder = match backing {
            Some((filename, format)) => builder.backing(filename.to_owned(), format.to_owned()),
            None => builder,
        };
        let driver = builder.create_open(DenyImplicitOpenGate::default(), |image| {
            Ok(Qcow2::<ImagoFile>::builder(image).backing(None).write(true))
        })?;
        let image = FormatAccess::new(driver);
        image.flush()?;
        drop(image);
        Ok(())
    }

    /// Write one big-endian 32-bit value into a qcow2 header.
    fn write_header_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }

    /// Write one big-endian 64-bit value into a qcow2 header.
    fn write_header_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
    }

    /// Return a minimal supported standalone qcow2 v3 first cluster.
    fn standalone_header_fixture() -> Vec<u8> {
        let mut header = vec![0_u8; 512];
        write_header_u32(&mut header, 0, super::QCOW2_MAGIC);
        write_header_u32(&mut header, 4, 3);
        write_header_u32(&mut header, 20, 9);
        write_header_u32(&mut header, 96, 4);
        write_header_u32(&mut header, 100, 104);
        write_header_u32(&mut header, 104, super::QCOW2_FEATURE_NAME_TABLE_EXTENSION);
        write_header_u32(&mut header, 108, 0);
        write_header_u32(&mut header, 112, super::QCOW2_END_EXTENSION);
        write_header_u32(&mut header, 116, 0);
        header
    }

    /// Assert that the header classifier rejects the mutated fixture.
    fn assert_header_rejected(label: &str, mutate: impl FnOnce(&mut [u8])) {
        let mut header = standalone_header_fixture();
        mutate(&mut header);
        assert!(
            !is_standalone_header(&header),
            "the classifier must reject {label}"
        );
    }

    /// Patch one big-endian 32-bit header field in an existing image file.
    fn patch_file_u32(path: &Path, offset: u64, value: u32) -> Result<()> {
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(&value.to_be_bytes())?;
        file.flush()?;
        Ok(())
    }

    /// Patch one big-endian 64-bit header field in an existing image file.
    fn patch_file_u64(path: &Path, offset: u64, value: u64) -> Result<()> {
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(&value.to_be_bytes())?;
        file.flush()?;
        Ok(())
    }

    /// Read a byte range from a standalone qcow2 image.
    fn read_qcow2(path: &Path, offset: u64, length: usize) -> Result<Vec<u8>> {
        let file = OpenOptions::new().read(true).open(path)?;
        let storage = ImagoFile::try_from(file)?;
        let driver = Qcow2::<ImagoFile>::builder(storage)
            .backing(None)
            .open(DenyImplicitOpenGate::default())?;
        let image = FormatAccess::new(driver);
        let mut data = vec![0_u8; length];
        image.read(&mut data, offset)?;
        Ok(data)
    }

    /// Return whether the qcow2 mapping at `offset` is a raw mapping.
    fn is_raw_mapping(path: &Path, offset: u64, length: u64) -> Result<bool> {
        let file = OpenOptions::new().read(true).open(path)?;
        let storage = ImagoFile::try_from(file)?;
        let driver = Qcow2::<ImagoFile>::builder(storage)
            .backing(None)
            .open(DenyImplicitOpenGate::default())?;
        let image = FormatAccess::new(driver);
        let (mapping, _) = image.get_mapping(offset, length)?;
        Ok(matches!(mapping, Mapping::Raw { .. }))
    }

    #[test]
    fn compaction_keeps_data_and_shrinks_freed_clusters() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (_, source) = create_source(directory.path())?;
        let source_length = std::fs::metadata(&source)?.len();
        let source_size = super::size(&source)?;
        assert_eq!(source_size, MIN_IMAGE_SIZE, "the source virtual size");
        let target = directory.path().join("compacted.qcow2");

        let outcome = compact_with_cancel(&source, &target, None, None)?;
        let CompactOutcome::Compacted(image) = outcome else {
            return Err(std::io::Error::other("the compaction produced no image").into());
        };

        assert_eq!(
            image.size(),
            source_size,
            "the image keeps the virtual size"
        );
        assert_eq!(
            super::size(image.path())?,
            source_size,
            "the target header keeps the virtual size"
        );
        let target_length = std::fs::metadata(image.path())?.len();
        assert!(
            target_length < source_length,
            "the compacted file ({target_length} bytes) must be smaller than the source ({source_length} bytes)"
        );

        for chunk in 0..DATA_CHUNKS {
            let data = read_qcow2(image.path(), chunk * MIB, MIB as usize)?;
            if (DISCARD_START_CHUNK..DISCARD_END_CHUNK).contains(&chunk) {
                assert!(
                    data.iter().all(|byte| *byte == 0),
                    "the discarded chunk {chunk} must read as zero"
                );
            } else {
                assert_eq!(
                    data,
                    chunk_pattern(chunk),
                    "chunk {chunk} must keep its data"
                );
            }
        }
        let zero = read_qcow2(image.path(), 16 * MIB, 4096)?;
        assert!(
            zero.iter().all(|byte| *byte == 0),
            "an unallocated range must read as zero"
        );
        Ok(())
    }

    #[test]
    fn compaction_keeps_allocated_zero_data_as_a_raw_mapping() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("source-zero-raw.qcow2");
        create_empty_qcow2(&source, None)?;

        let file = OpenOptions::new().read(true).write(true).open(&source)?;
        let storage = ImagoFile::try_from(file)?;
        let driver = Qcow2::<ImagoFile>::builder(storage)
            .backing(None)
            .write(true)
            .open(DenyImplicitOpenGate::default())?;
        let source_image = FormatAccess::new(driver);
        let zeros = vec![0_u8; MIB as usize];
        source_image.write(&zeros[..], 0)?;
        source_image.flush()?;
        drop(source_image);
        assert!(
            is_raw_mapping(&source, 0, MIB)?,
            "the source fixture must have an allocated zero raw mapping"
        );

        let target = directory.path().join("compacted-zero-raw.qcow2");
        let outcome = compact_with_cancel(&source, &target, None, None)?;
        let CompactOutcome::Compacted(image) = outcome else {
            return Err(std::io::Error::other("the compaction produced no image").into());
        };

        let data = read_qcow2(image.path(), 0, MIB as usize)?;
        assert!(
            data.iter().all(|byte| *byte == 0),
            "the compacted zero chunk must read as zero"
        );
        assert!(
            is_raw_mapping(image.path(), 0, MIB)?,
            "the compacted zero chunk must stay an allocated raw mapping"
        );
        Ok(())
    }

    #[test]
    fn compaction_skips_dense_source_without_target_or_events() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (source, size) = create_dense_source(directory.path())?;
        assert_eq!(
            super::size(&source)?,
            size,
            "the dense fixture virtual size must match the requested size"
        );
        assert_dense_source_has_no_zero_mappings(&source, size)?;
        let original = std::fs::read(&source)?;
        let target = directory.path().join("dense-compacted.qcow2");
        let (progress, seen) = collect_progress();

        let outcome = compact_with_cancel(&source, &target, None, Some((&progress, "dense")))?;

        assert!(
            matches!(&outcome, CompactOutcome::Skipped),
            "a dense source with no zero mappings must skip compaction: {outcome:?}"
        );
        assert!(
            !target.exists(),
            "a skipped compaction must leave no target"
        );
        let events = recorded_events(&seen)?;
        assert!(
            events.is_empty(),
            "a skipped compaction must report no compact events: {events:?}"
        );
        assert_eq!(
            std::fs::read(&source)?,
            original,
            "a skipped compaction must not change the source"
        );
        let leftovers: Vec<_> = std::fs::read_dir(directory.path())?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name())
            .filter(|name| name.to_string_lossy().starts_with(".cakwe-compact-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "a skipped compaction must leave no temporary file: {leftovers:?}"
        );
        Ok(())
    }

    #[test]
    fn preflight_cancellation_returns_before_target_or_events() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (source, size) = create_dense_source(directory.path())?;
        let file = OpenOptions::new().read(true).open(&source)?;
        let storage = ImagoFile::try_from(file)?;
        let driver = Qcow2::<ImagoFile>::builder(storage)
            .backing(None)
            .open(DenyImplicitOpenGate::default())?;
        let image = FormatAccess::new(driver);
        let cancelled = AtomicBool::new(true);
        let preflight = check_compact_preflight(&image, size, Some(&cancelled))?;
        assert!(
            matches!(preflight, CompactPreflight::Cancelled),
            "a set cancel flag must stop the preflight walk: {preflight:?}"
        );

        let target = directory.path().join("cancelled-dense.qcow2");
        let (progress, seen) = collect_progress();
        let outcome = compact_with_cancel(
            &source,
            &target,
            Some(&cancelled),
            Some((&progress, "dense")),
        )?;

        assert!(
            matches!(&outcome, CompactOutcome::Cancelled),
            "a cancelled dense compaction must return cancelled: {outcome:?}"
        );
        assert!(
            !target.exists(),
            "a cancelled compaction must leave no target"
        );
        let events = recorded_events(&seen)?;
        assert!(
            events.is_empty(),
            "a cancelled preflight must report no compact events: {events:?}"
        );
        Ok(())
    }

    #[test]
    fn compaction_reports_monotonic_progress_and_finished_total() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (_, source) = create_source(directory.path())?;
        let source_size = super::size(&source)?;
        assert_eq!(
            source_size, MIN_IMAGE_SIZE,
            "the source virtual size must match the disk size"
        );
        let target = directory.path().join("compacted.qcow2");
        let (progress, seen) = collect_progress();

        let outcome = compact_with_cancel(&source, &target, None, Some((&progress, "cache")))?;

        assert!(
            matches!(&outcome, CompactOutcome::Compacted(_)),
            "the compaction must finish: {outcome:?}"
        );
        let events = recorded_events(&seen)?;
        assert_eq!(
            events.first(),
            Some(&ProgressEvent::VolumeCompactStarted {
                label: "cache".to_owned(),
                total_bytes: source_size,
            }),
            "the compaction must start with the source virtual size: {events:?}"
        );
        assert_eq!(
            events.last(),
            Some(&ProgressEvent::VolumeCompactFinished {
                label: "cache".to_owned(),
                done_bytes: source_size,
                total_bytes: source_size,
                completed: true,
            }),
            "normal completion must finish at the source virtual size: {events:?}"
        );
        let progress_events: Vec<(u64, u64)> = events
            .iter()
            .filter_map(|event| match event {
                ProgressEvent::VolumeCompactProgress {
                    label,
                    done_bytes,
                    total_bytes,
                } => {
                    assert_eq!(
                        label, "cache",
                        "the progress event must use the volume label"
                    );
                    Some((*done_bytes, *total_bytes))
                }
                _ => None,
            })
            .collect();
        assert!(
            !progress_events.is_empty(),
            "the compaction must report progress: {events:?}"
        );
        assert_eq!(
            progress_events.last(),
            Some(&(source_size, source_size)),
            "normal completion must report a final progress at the total: {events:?}"
        );
        assert!(
            progress_events.windows(2).all(|pair| pair[1].0 > pair[0].0),
            "progress must grow monotonically: {progress_events:?}"
        );
        assert!(
            progress_events.iter().all(|(done_bytes, total_bytes)| {
                *done_bytes <= *total_bytes && *total_bytes == source_size
            }),
            "progress must stay within the source virtual size: {progress_events:?}"
        );
        Ok(())
    }

    #[test]
    fn compaction_throttles_progress_and_reports_final_event() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let data_chunks = 16_u64;
        let (_, source) = create_large_source(directory.path(), data_chunks)?;
        let source_size = super::size(&source)?;
        let target = directory.path().join("throttled.qcow2");
        let (progress, seen) = collect_progress();

        let outcome = compact_with_cancel(&source, &target, None, Some((&progress, "cache")))?;

        assert!(
            matches!(&outcome, CompactOutcome::Compacted(_)),
            "the compaction must finish: {outcome:?}"
        );
        let events = recorded_events(&seen)?;
        assert_eq!(
            events.first(),
            Some(&ProgressEvent::VolumeCompactStarted {
                label: "cache".to_owned(),
                total_bytes: source_size,
            }),
            "the compaction must start with the source virtual size: {events:?}"
        );
        assert_eq!(
            events.last(),
            Some(&ProgressEvent::VolumeCompactFinished {
                label: "cache".to_owned(),
                done_bytes: source_size,
                total_bytes: source_size,
                completed: true,
            }),
            "normal completion must finish at the source virtual size: {events:?}"
        );
        let progress_events: Vec<(u64, u64)> = events
            .iter()
            .filter_map(|event| match event {
                ProgressEvent::VolumeCompactProgress {
                    done_bytes,
                    total_bytes,
                    ..
                } => Some((*done_bytes, *total_bytes)),
                _ => None,
            })
            .collect();
        assert!(
            progress_events.len() >= 2,
            "the compaction must report intermediate progress and a final event: {progress_events:?}"
        );
        assert!(
            progress_events.len() < data_chunks as usize,
            "the throttle must bound progress below the raw chunk count: {progress_events:?}"
        );
        assert_eq!(
            progress_events.last(),
            Some(&(source_size, source_size)),
            "the final progress must cover the source virtual size: {progress_events:?}"
        );
        assert!(
            progress_events.windows(2).all(|pair| pair[1].0 > pair[0].0),
            "progress must grow monotonically: {progress_events:?}"
        );
        assert!(
            progress_events.iter().all(|(done_bytes, total_bytes)| {
                *done_bytes <= *total_bytes && *total_bytes == source_size
            }),
            "progress must stay within the source virtual size: {progress_events:?}"
        );
        assert!(
            progress_events
                .windows(2)
                .any(|pair| pair[1].0 - pair[0].0 > MIB),
            "a skipped mapping must advance progress by more than one chunk: {progress_events:?}"
        );
        Ok(())
    }

    #[test]
    fn compaction_target_error_reports_stopped_finish_at_zero() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("source.qcow2");
        create_empty_qcow2(&source, None)?;
        let source_size = super::size(&source)?;
        let target = directory.path().join("missing-parent").join("target.qcow2");
        let (progress, seen) = collect_progress();

        let result = compact_with_cancel(&source, &target, None, Some((&progress, "error")));

        let error = result.err().ok_or("a missing target parent must fail")?;
        assert!(
            matches!(
                &error,
                CompactError::Target(source) if source.kind() == std::io::ErrorKind::NotFound
            ),
            "the missing parent must return a target error: {error:?}"
        );
        let events = recorded_events(&seen)?;
        assert_eq!(
            events,
            vec![
                ProgressEvent::VolumeCompactStarted {
                    label: "error".to_owned(),
                    total_bytes: source_size,
                },
                ProgressEvent::VolumeCompactFinished {
                    label: "error".to_owned(),
                    done_bytes: 0,
                    total_bytes: source_size,
                    completed: false,
                },
            ],
            "a target error after start must report a stopped finish at zero"
        );
        Ok(())
    }

    #[test]
    fn compaction_cancellation_reports_finished_at_the_current_offset() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let data_chunks = 16_u64;
        let (_, source) = create_large_source(directory.path(), data_chunks)?;
        let source_size = super::size(&source)?;
        let target = directory.path().join("cancelled-mid.qcow2");
        let cancelled = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let flag = cancelled.clone();
        let recorded = seen.clone();
        let progress = Progress::from_closure(move |event| {
            if let Ok(mut events) = recorded.lock() {
                events.push(event.clone());
            }
            if matches!(event, ProgressEvent::VolumeCompactProgress { .. }) {
                flag.store(true, Ordering::SeqCst);
            }
        });

        let outcome = compact_with_cancel(
            &source,
            &target,
            Some(&cancelled),
            Some((&progress, "cancel")),
        )?;

        assert!(
            matches!(&outcome, CompactOutcome::Cancelled),
            "the progress callback must cancel the compaction: {outcome:?}"
        );
        assert!(
            !target.exists(),
            "a cancelled compaction must leave no target"
        );
        let events = recorded_events(&seen)?;
        assert_eq!(
            events.first(),
            Some(&ProgressEvent::VolumeCompactStarted {
                label: "cancel".to_owned(),
                total_bytes: source_size,
            }),
            "the compaction must start before the cancellation: {events:?}"
        );
        let last_progress = events.iter().rev().find_map(|event| match event {
            ProgressEvent::VolumeCompactProgress { done_bytes, .. } => Some(*done_bytes),
            _ => None,
        });
        let Some(last_progress) = last_progress else {
            return Err(std::io::Error::other(
                "the compaction must report progress before cancellation",
            )
            .into());
        };
        assert!(
            last_progress < source_size,
            "the cancellation must stop before the end: {last_progress}"
        );
        assert_eq!(
            events.last(),
            Some(&ProgressEvent::VolumeCompactFinished {
                label: "cancel".to_owned(),
                done_bytes: last_progress,
                total_bytes: source_size,
                completed: false,
            }),
            "cancellation must finish at the current offset: {events:?}"
        );
        Ok(())
    }

    #[test]
    fn unsupported_sources_report_no_compact_events() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let plain = directory.path().join("plain.bin");
        std::fs::write(&plain, b"not a qcow2 image")?;
        let target = directory.path().join("plain-target.qcow2");
        let (progress, seen) = collect_progress();
        let outcome = compact_with_cancel(&plain, &target, None, Some((&progress, "plain")))?;
        assert!(
            matches!(&outcome, CompactOutcome::Unsupported),
            "a plain file must be unsupported: {outcome:?}"
        );
        let events = recorded_events(&seen)?;
        assert!(
            events.is_empty(),
            "a non-qcow2 source must report no compact events: {events:?}"
        );

        let backing = directory.path().join("backing.qcow2");
        create_empty_qcow2(&backing, Some(("base.qcow2", "qcow2")))?;
        let target = directory.path().join("backing-target.qcow2");
        let (progress, seen) = collect_progress();
        let outcome = compact_with_cancel(&backing, &target, None, Some((&progress, "backing")))?;
        assert!(
            matches!(&outcome, CompactOutcome::Unsupported),
            "a backing file source must be unsupported: {outcome:?}"
        );
        let events = recorded_events(&seen)?;
        assert!(
            events.is_empty(),
            "an unsupported qcow2 source must report no compact events: {events:?}"
        );
        Ok(())
    }

    #[test]
    fn cancellation_leaves_no_target_or_partial_file() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (_, source) = create_source(directory.path())?;
        let target = directory.path().join("cancelled.qcow2");
        let cancelled = AtomicBool::new(true);
        let (progress, seen) = collect_progress();

        let outcome = compact_with_cancel(
            &source,
            &target,
            Some(&cancelled),
            Some((&progress, "cache")),
        )?;

        assert!(
            matches!(&outcome, CompactOutcome::Cancelled),
            "a set cancel flag must cancel the compaction: {outcome:?}"
        );
        assert!(
            !target.exists(),
            "a cancelled compaction must leave no target"
        );
        let events = recorded_events(&seen)?;
        assert!(
            events.is_empty(),
            "a cancellation before start must report no compact events: {events:?}"
        );
        let leftovers: Vec<_> = std::fs::read_dir(directory.path())?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name())
            .filter(|name| name.to_string_lossy().starts_with(".cakwe-compact-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "a cancelled compaction must leave no temporary file: {leftovers:?}"
        );
        Ok(())
    }

    #[test]
    fn standalone_header_classifier_rejects_unsupported_metadata() {
        assert!(
            is_standalone_header(&standalone_header_fixture()),
            "the base fixture must be a supported header"
        );
        assert_header_rejected("a backing file offset", |header| {
            write_header_u64(header, 8, 4096);
        });
        assert_header_rejected("a backing file size", |header| {
            write_header_u32(header, 16, 8);
        });
        assert_header_rejected("snapshots", |header| {
            write_header_u32(header, 60, 1);
        });
        assert_header_rejected("a snapshot table offset", |header| {
            write_header_u64(header, 64, 512);
        });
        assert_header_rejected("encryption", |header| {
            write_header_u32(header, 32, 1);
        });
        assert_header_rejected("incompatible features", |header| {
            write_header_u64(header, 72, 1);
        });
        assert_header_rejected("compatible features", |header| {
            write_header_u64(header, 80, 1);
        });
        assert_header_rejected("autoclear features", |header| {
            write_header_u64(header, 88, 1);
        });
        assert_header_rejected("unknown header bytes", |header| {
            write_header_u32(header, 100, 112);
        });
        assert_header_rejected("an unknown extension", |header| {
            write_header_u32(header, 104, 0x1234_5678);
        });
        assert_header_rejected("a backing format extension", |header| {
            write_header_u32(header, 104, 0xe279_2aca);
        });
        assert_header_rejected("an external data extension", |header| {
            write_header_u32(header, 104, 0x4441_5441);
        });
        assert_header_rejected("an unknown version", |header| {
            write_header_u32(header, 4, 4);
        });
        assert_header_rejected("bad magic", |header| {
            write_header_u32(header, 0, 0);
        });
    }

    #[test]
    fn backing_file_source_is_unsupported_without_target() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("backing.qcow2");
        create_empty_qcow2(&source, Some(("base.qcow2", "qcow2")))?;
        let target = directory.path().join("target.qcow2");

        let outcome = compact_with_cancel(&source, &target, None, None)?;

        assert!(
            matches!(&outcome, CompactOutcome::Unsupported),
            "a backing file source must be unsupported: {outcome:?}"
        );
        assert!(
            !target.exists(),
            "an unsupported source must leave no target"
        );
        let leftovers: Vec<_> = std::fs::read_dir(directory.path())?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name())
            .filter(|name| name.to_string_lossy().starts_with(".cakwe-compact-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "an unsupported source must leave no temporary file: {leftovers:?}"
        );
        Ok(())
    }

    #[test]
    fn snapshot_source_is_unsupported_without_target() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("snapshot.qcow2");
        create_empty_qcow2(&source, None)?;
        patch_file_u32(&source, 60, 1)?;
        patch_file_u64(&source, 64, 512)?;
        let target = directory.path().join("target.qcow2");

        let outcome = compact_with_cancel(&source, &target, None, None)?;

        assert!(
            matches!(&outcome, CompactOutcome::Unsupported),
            "a snapshot source must be unsupported: {outcome:?}"
        );
        assert!(
            !target.exists(),
            "an unsupported source must leave no target"
        );
        Ok(())
    }

    #[test]
    fn source_and_target_errors_keep_their_stage() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let missing_source = directory.path().join("missing.qcow2");
        let target = directory.path().join("target.qcow2");

        let error = compact_with_cancel(&missing_source, &target, None, None)
            .err()
            .ok_or("a missing source must fail")?;
        assert!(
            matches!(
                &error,
                CompactError::Source(source) if source.kind() == std::io::ErrorKind::NotFound
            ),
            "a missing source must return a source error: {error:?}"
        );
        assert!(!target.exists(), "a source error must leave no target");

        let (_, source) = create_source(directory.path())?;
        let missing_parent = directory.path().join("missing-parent");
        let target = missing_parent.join("target.qcow2");
        let error = compact_with_cancel(&source, &target, None, None)
            .err()
            .ok_or("a missing target parent must fail")?;
        assert!(
            matches!(
                &error,
                CompactError::Target(source) if source.kind() == std::io::ErrorKind::NotFound
            ),
            "a missing target parent must return a target error: {error:?}"
        );
        assert!(!target.exists(), "a target error must leave no target");
        Ok(())
    }

    #[test]
    fn convert_skips_raw_holes_and_keeps_data() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let raw = directory.path().join("sparse.ext4");
        let size = 8 * MIB;
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&raw)?;
        file.set_len(size)?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&chunk_pattern(0))?;
        file.seek(SeekFrom::Start(6 * MIB))?;
        file.write_all(&chunk_pattern(7))?;
        file.flush()?;
        drop(file);
        let qcow2 = directory.path().join("sparse.qcow2");
        let (progress, seen) = collect_progress();

        let image = convert_with_progress(&raw, &qcow2, &progress)?;

        assert_eq!(image.size(), size, "the image keeps the raw virtual size");
        assert_eq!(read_qcow2(&qcow2, 0, MIB as usize)?, chunk_pattern(0));
        assert_eq!(read_qcow2(&qcow2, 6 * MIB, MIB as usize)?, chunk_pattern(7));
        let hole = read_qcow2(&qcow2, 3 * MIB, 4096)?;
        assert!(
            hole.iter().all(|byte| *byte == 0),
            "the raw hole must read as zero from the qcow2 image"
        );
        assert!(
            !is_raw_mapping(&qcow2, 3 * MIB, MIB)?,
            "the raw hole must stay unallocated in the qcow2 image"
        );
        let events = recorded_events(&seen)?;
        let progress_events: Vec<(u64, u64)> = events
            .iter()
            .filter_map(|event| match event {
                ProgressEvent::DiskConvertProgress {
                    done_bytes,
                    total_bytes,
                } => Some((*done_bytes, *total_bytes)),
                _ => None,
            })
            .collect();
        assert!(
            !progress_events.is_empty(),
            "the conversion must report progress"
        );
        assert_eq!(
            progress_events.last(),
            Some(&(size, size)),
            "the final progress must cover the raw size: {progress_events:?}"
        );
        assert!(
            progress_events.windows(2).all(|pair| pair[1].0 > pair[0].0),
            "progress must grow monotonically: {progress_events:?}"
        );
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "illumos",
            target_os = "solaris"
        ))]
        assert!(
            progress_events
                .windows(2)
                .any(|pair| pair[1].0 - pair[0].0 > MIB),
            "the conversion must skip the raw hole without per-chunk events: {progress_events:?}"
        );
        Ok(())
    }

    #[test]
    fn convert_to_raw_skips_zero_mappings_and_keeps_data() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (raw, source) = create_source(directory.path())?;
        let size = std::fs::metadata(&raw)?.len();
        let target = directory.path().join("restored.ext4");
        let (progress, seen) = collect_progress();

        convert_to_raw_with_progress(&source, &target, &progress)?;

        assert_eq!(
            std::fs::metadata(&target)?.len(),
            size,
            "the raw output keeps the virtual size"
        );
        let mut file = OpenOptions::new().read(true).open(&target)?;
        for chunk in 0..DATA_CHUNKS {
            let mut data = vec![0_u8; MIB as usize];
            file.seek(SeekFrom::Start(chunk * MIB))?;
            file.read_exact(&mut data)?;
            if (DISCARD_START_CHUNK..DISCARD_END_CHUNK).contains(&chunk) {
                assert!(
                    data.iter().all(|byte| *byte == 0),
                    "the discarded chunk {chunk} must read as zero"
                );
            } else {
                assert_eq!(
                    data,
                    chunk_pattern(chunk),
                    "the data chunk {chunk} must be restored"
                );
            }
        }
        let events = recorded_events(&seen)?;
        let progress_events: Vec<(u64, u64)> = events
            .iter()
            .filter_map(|event| match event {
                ProgressEvent::DiskConvertProgress {
                    done_bytes,
                    total_bytes,
                } => Some((*done_bytes, *total_bytes)),
                _ => None,
            })
            .collect();
        assert!(
            !progress_events.is_empty(),
            "the conversion must report progress"
        );
        assert_eq!(
            progress_events.last(),
            Some(&(size, size)),
            "the final progress must cover the virtual size: {progress_events:?}"
        );
        assert!(
            progress_events.windows(2).all(|pair| pair[1].0 > pair[0].0),
            "progress must grow monotonically: {progress_events:?}"
        );
        assert!(
            progress_events
                .windows(2)
                .any(|pair| pair[1].0 - pair[0].0 > MIB),
            "the conversion must skip zero mappings without per-chunk events: {progress_events:?}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;

            let blocks = std::fs::metadata(&target)?.blocks();
            assert!(
                blocks.saturating_mul(512) < size,
                "the raw output must stay sparse: {blocks} blocks for {size} bytes"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod check_tests {
    use std::path::Path;

    use super::{check_volume_image, convert};
    use crate::disk::ext4::Ext4Disk;
    use crate::disk::size::MIN_IMAGE_SIZE;

    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    /// Build one valid volume image at `directory` and return its qcow2 path.
    fn valid_volume_image(directory: &Path) -> Result<std::path::PathBuf> {
        let raw = directory.join("volume.ext4");
        let disk = Ext4Disk::create(&raw, MIN_IMAGE_SIZE, b"check-test")?;
        let image = disk.finish()?;
        let qcow2 = directory.join("volume.qcow2");
        convert(image.path(), &qcow2)?;
        Ok(qcow2)
    }

    #[test]
    fn a_valid_volume_image_passes_the_check() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let qcow2 = valid_volume_image(directory.path())?;

        assert_eq!(
            check_volume_image(&qcow2)?,
            MIN_IMAGE_SIZE,
            "the check returns the virtual size"
        );
        Ok(())
    }

    #[test]
    fn a_qcow2_image_without_an_ext4_superblock_fails_the_check() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let raw = directory.path().join("zero.ext4");
        let file = std::fs::File::create(&raw)?;
        file.set_len(MIN_IMAGE_SIZE)?;
        drop(file);
        let qcow2 = directory.path().join("zero.qcow2");
        convert(&raw, &qcow2)?;

        let result = check_volume_image(&qcow2);
        assert!(
            result.is_err(),
            "a zeroed virtual disk has no valid superblock: {result:?}"
        );
        Ok(())
    }

    #[test]
    fn a_file_that_is_not_a_qcow2_image_fails_the_check() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let qcow2 = directory.path().join("broken.qcow2");
        std::fs::write(&qcow2, b"not a qcow2 image")?;

        let result = check_volume_image(&qcow2);
        assert!(
            result.is_err(),
            "a file with no qcow2 header must fail: {result:?}"
        );
        Ok(())
    }
}
