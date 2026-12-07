//! Write tar layers into one ext4 image.
//!
//! The module is disk mechanics only. It does not know about OCI, stores, or
//! digests. A caller creates an image, adds tar streams, and finishes.

use std::io::Read;
use std::path::{Path, PathBuf};

use arcbox_ext4::{FormatOptions, Formatter};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::size::{BLOCK_SIZE, GROUP_ALIGN};
use crate::tar::decompressed;

/// A finished ext4 image.
#[derive(Debug)]
pub struct Ext4Image {
    path: PathBuf,
    size: u64,
}

impl Ext4Image {
    /// Return the image path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return the image size in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }
}

/// An open ext4 image that accepts tar streams.
///
/// The caller must know the final size before the first stream. Use
/// [`plan_size`](crate::plan_size) to compute it.
///
/// ```no_run
/// use std::io::Cursor;
///
/// use runner_disk::Ext4Disk;
///
/// # fn example(bytes: Vec<u8>) -> Result<(), runner_disk::Error> {
/// let mut disk = Ext4Disk::create(
///     std::path::Path::new("/tmp/image.ext4"),
///     128 * 1024 * 1024,
///     b"seed",
/// )?;
/// disk.add_tar(Cursor::new(bytes))?;
/// let image = disk.finish()?;
/// println!("{}", image.path().display());
/// # Ok(())
/// # }
/// ```
pub struct Ext4Disk {
    formatter: Formatter,
    path: PathBuf,
    size: u64,
}

impl Ext4Disk {
    /// Create an empty image at `path`.
    ///
    /// `seed` sets the filesystem UUID. The same seed gives the same UUID. The
    /// size must be a multiple of [`GROUP_ALIGN`].
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidSize`] when the size is not a multiple of one block group.
    /// Returns [`crate::Error::Format`] when the ext4 formatter fails.
    pub fn create(path: &Path, size: u64, seed: &[u8]) -> Result<Self> {
        if !size.is_multiple_of(GROUP_ALIGN) {
            return Err(Error::InvalidSize(size));
        }

        let options = FormatOptions {
            block_size: BLOCK_SIZE,
            size,
            uuid: Some(uuid_from_seed(seed)),
            label: None,
        };
        let formatter = Formatter::with_options(path, options)?;

        Ok(Self {
            formatter,
            path: path.to_owned(),
            size,
        })
    }

    /// Return the image size in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Apply one tar stream.
    ///
    /// The reader returns a compressed or uncompressed tar. The function reads
    /// the compression from the header. It applies OCI whiteouts.
    /// # Errors
    ///
    /// Returns [`crate::Error::Format`] when the formatter rejects the tar stream.
    /// Returns [`crate::Error::Io`] when a read fails.
    /// Returns [`crate::Error::Zstd`] when a zstd layer is not valid.
    pub fn add_tar<R: Read>(&mut self, reader: R) -> Result<()> {
        self.formatter.unpack_tar(decompressed(reader)?)?;
        Ok(())
    }

    /// Write the filesystem metadata and close the image.
    /// # Errors
    ///
    /// Returns [`crate::Error::Format`] when the ext4 formatter fails to close the image.
    pub fn finish(self) -> Result<Ext4Image> {
        let Self {
            formatter,
            path,
            size,
        } = self;
        formatter.close()?;
        Ok(Ext4Image { path, size })
    }
}

/// Return a stable UUID for a seed.
fn uuid_from_seed(seed: &[u8]) -> Uuid {
    let digest = Sha256::digest(seed);
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_uuid_is_stable() {
        assert_eq!(uuid_from_seed(b"alpine"), uuid_from_seed(b"alpine"));
        assert_ne!(uuid_from_seed(b"alpine"), uuid_from_seed(b"debian"));
    }

    #[test]
    fn the_uuid_has_version_four() {
        let uuid = uuid_from_seed(b"alpine");
        assert_eq!(uuid.get_version_num(), 4);
    }
}
