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
