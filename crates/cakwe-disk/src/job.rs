//! Create the writable job overlay.

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};

use imago::FormatAccess;
use imago::FormatCreateBuilder;
use imago::file::File as ImagoFile;
use imago::qcow2::{Qcow2, Qcow2CreateBuilder};

use crate::builder::DiskBuilder;
use crate::error::{Error, Result};

/// The mode that builds a job overlay over an existing disk.
///
/// Pass this type only when you write an explicit [`DiskBuilder`] type.
pub struct FromBase {
    base: PathBuf,
    path: PathBuf,
}

impl DiskBuilder<FromBase> {
    /// Create a builder for a job overlay.
    ///
    /// `base` is a local qcow2 image. `path` is the overlay to write.
    pub fn job(base: impl Into<PathBuf>, path: impl Into<PathBuf>) -> Self {
        Self {
            mode: FromBase {
                base: base.into(),
                path: path.into(),
            },
        }
    }

    /// Create the overlay.
    ///
    /// The function writes the absolute base path into the overlay header, so
    /// the base must stay at that path while the job runs.
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidPath`] when the base path is not valid UTF-8.
    /// Returns [`crate::Error::Io`] when a file operation fails.
    pub async fn build(self) -> Result<JobDisk> {
        let FromBase { base, path } = self.mode;
        create_job(&base, &path)
    }
}

/// A writable job disk.
///
/// The disk is a qcow2 overlay. Its backing file is a qcow2 base image. The
/// guest writes to the overlay, and the base stays unchanged.
pub struct JobDisk {
    path: PathBuf,
    size: u64,
}

impl JobDisk {
    /// Return the overlay path.
    ///
    /// Boot this file as a qcow2 block device.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return the virtual disk size in bytes.
    ///
    /// The guest cannot write more than this size. The value equals the base
    /// image size.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Delete the overlay.
    ///
    /// The function does not delete the base image. The function succeeds when
    /// the file is already gone.
    /// # Errors
    ///
    /// Returns [`crate::Error::Io`] when the overlay file cannot be removed.
    pub fn remove(self) -> Result<()> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

/// Create a writable qcow2 overlay over a qcow2 base image.
///
/// The function writes the absolute base path into the overlay header, so the
/// base must stay at that path while the job runs.
/// # Errors
///
/// Returns [`crate::Error::InvalidPath`] when the base path is not valid UTF-8.
/// Returns [`crate::Error::Io`] when a file operation fails.
pub fn create_job(base: &Path, job: &Path) -> Result<JobDisk> {
    let size = crate::qcow2::size(base)?;
    let canonical = std::fs::canonicalize(base)?;
    let backing = canonical
        .to_str()
        .ok_or_else(|| Error::InvalidPath(canonical.clone()))?
        .to_owned();

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(job)?;
    let storage = ImagoFile::try_from(file)?;

    let builder: Qcow2CreateBuilder<_, FormatAccess<ImagoFile>> = Qcow2::create_builder(storage)
        .size(size)
        .backing(backing, "qcow2".to_owned());
    builder.create()?;

    Ok(JobDisk {
        path: job.to_owned(),
        size,
    })
}
