//! Convert a raw image to qcow2.

use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use cakwe_progress::{Progress, ProgressEvent};
use imago::file::File as ImagoFile;
use imago::qcow2::Qcow2;
use imago::raw::Raw;
use imago::{DenyImplicitOpenGate, FormatAccess, FormatCreateBuilder, FormatDriverBuilder};

/// The chunk size for the conversion.
const CHUNK: usize = 1024 * 1024;

/// A result with [`Qcow2Error`] as the error type.
pub type Result<T> = std::result::Result<T, Qcow2Error>;

/// An error from qcow2 conversion.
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

/// Convert a raw image to a standalone qcow2 image.
///
/// The function copies only non-zero chunks, so a sparse raw image stays
/// sparse. The qcow2 image has no backing file.
/// # Errors
///
/// Returns [`Qcow2Error::Io`] when a file operation fails.
pub fn convert(source: &Path, target: &Path) -> Result<QcowImage> {
    convert_with_progress(source, target, &Progress::noop())
}

/// Convert a raw image to a standalone qcow2 image. Report each chunk.
///
/// The function copies only non-zero chunks, so a sparse raw image stays
/// sparse. The qcow2 image has no backing file.
/// # Errors
///
/// Returns [`Qcow2Error::Io`] when a file operation fails.
pub fn convert_with_progress(
    source: &Path,
    target: &Path,
    progress: &Progress,
) -> Result<QcowImage> {
    let size = std::fs::metadata(source)?.len();

    let source_file = OpenOptions::new().read(true).open(source)?;
    let source_storage = ImagoFile::try_from(source_file)?;
    let source = Raw::<ImagoFile>::builder(source_storage).open(DenyImplicitOpenGate::default())?;
    let source = FormatAccess::new(source);

    let parent = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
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

    while offset < size {
        let length = ((size - offset).min(CHUNK as u64)) as usize;
        source.read(&mut buffer[..length], offset)?;
        if buffer[..length].iter().any(|byte| *byte != 0) {
            target_driver.write(&buffer[..length], offset)?;
        }
        offset += length as u64;
        progress.report(&ProgressEvent::DiskConvertProgress {
            done_bytes: offset,
            total_bytes: size,
        });
    }

    drop(target_driver);
    std::fs::rename(temporary.path(), target)?;

    Ok(QcowImage {
        path: target.to_owned(),
        size,
    })
}

/// Convert a qcow2 image to a raw image. Report each chunk.
///
/// The function writes only non-zero chunks. Unwritten areas stay as holes
/// in the raw file. The raw image has the virtual size of the qcow2 image.
/// The export path uses the raw image as a scratch file. It is not a
/// public conversion result.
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
    while offset < size {
        let length = ((size - offset).min(CHUNK as u64)) as usize;
        source.read(&mut buffer[..length], offset)?;
        if buffer[..length].iter().any(|byte| *byte != 0) {
            target_file.seek(SeekFrom::Start(offset))?;
            target_file.write_all(&buffer[..length])?;
        }
        offset += length as u64;
        progress.report(&ProgressEvent::DiskConvertProgress {
            done_bytes: offset,
            total_bytes: size,
        });
    }

    Ok(())
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    assert_send_sync::<QcowImage>();
    assert_send_sync::<Qcow2Error>();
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
mod check_tests {
    use std::path::Path;

    use super::{check_volume_image, convert};
    use crate::ext4::Ext4Disk;
    use crate::size::MIN_IMAGE_SIZE;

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
