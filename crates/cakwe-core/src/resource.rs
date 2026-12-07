//! Resource identities and summaries.
//!
//! These types address the resources that [`crate::Cakwe`] owns. They
//! are plain owned data, so they are also the values a future protocol would
//! carry.

use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{Error, Result};

/// The identity of an image: the hex digest of its manifest.
///
/// The id is content, not a reference. A tag that moves to a new manifest gets
/// a new id, so a cached base disk can never be reused for different content.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ImageId(String);

impl ImageId {
    /// Create an id from the hex part of a manifest digest.
    pub(crate) fn new(hex: impl Into<String>) -> Self {
        Self(hex.into())
    }

    /// Return the hex part of the manifest digest.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for ImageId {
    type Err = Error;

    /// Read an id from 64 hex characters.
    ///
    /// The function accepts uppercase and stores lowercase, so two ids that
    /// name the same digest compare equal.
    fn from_str(text: &str) -> Result<Self> {
        if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(Error::InvalidImageId(text.to_owned()));
        }
        Ok(Self(text.to_ascii_lowercase()))
    }
}

impl fmt::Display for ImageId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The name of a durable volume.
///
/// A volume is a named cache disk that jobs can opt into. The name accepts
/// letters, digits, `-`, `_`, `.`, and `:`. The name is case-sensitive.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VolumeName(String);

impl VolumeName {
    /// Return the name text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for VolumeName {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        if !valid_name(text) {
            return Err(Error::InvalidVolumeName(text.to_owned()));
        }
        Ok(Self(text.to_owned()))
    }
}

impl fmt::Display for VolumeName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A durable volume and its stored size.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Volume {
    /// The volume name.
    pub name: VolumeName,
    /// The stored, compressed size in bytes.
    pub stored_bytes: u64,
}

/// A volume archive that the manager wrote to a host file.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExportedVolume {
    /// The number of entries in the archive.
    pub entries: u64,
    /// The number of special files that the archive does not hold.
    pub skipped: u64,
    /// The archive size in bytes.
    pub bytes: u64,
}

/// The name of a data disk.
///
/// A data disk holds user data for a job. The default mount is read-only. A job
/// can request a writable private copy. The name accepts letters, digits, `-`,
/// `_`, `.`, and `:`. The name is case-sensitive.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DataDiskName(String);

impl DataDiskName {
    /// Return the name text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for DataDiskName {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        if !valid_name(text) {
            return Err(Error::InvalidDataDiskName(text.to_owned()));
        }
        Ok(Self(text.to_owned()))
    }
}

impl fmt::Display for DataDiskName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A data disk and its stored size.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DataDisk {
    /// The data disk name.
    pub name: DataDiskName,
    /// The stored, compressed size in bytes.
    pub stored_bytes: u64,
}

/// Check a volume or data disk name.
fn valid_name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 180
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

/// The identity of one booted VM in this process.
///
/// The value is unique only within the process. A future server prefixes it
/// with an instance id when ids must be unique across processes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VmId(u64);

impl VmId {
    /// Return the next id for this process.
    pub(crate) fn next() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }

    /// Return the numeric value.
    pub fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for VmId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// The state of a [`crate::VmSession`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VmStatus {
    /// The VM is running.
    Running,
    /// The VM is paused.
    Paused,
    /// The VM has stopped.
    Stopped,
    /// The VM reported a state that this crate does not know.
    Unknown,
}

/// A summary of one image in the local index.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Image {
    /// The image id.
    pub id: ImageId,
    /// The normalized reference that pulled the image.
    pub reference: String,
    /// The platform that was resolved, for example `linux/amd64`.
    pub platform: String,
    /// The compressed size of the layers in bytes.
    pub layer_bytes: u64,
}

/// The disk usage that the manager knows about.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stats {
    /// The number of images in the local index.
    pub images: usize,
    /// The compressed size of the layers of every indexed image, in bytes.
    ///
    /// The value does not include manifests, configs, or any disk artifact
    /// derived from the layers.
    pub layer_bytes: u64,
    /// The number of prepared base disks.
    pub base_disks: usize,
    /// The size of the prepared base disks, in bytes.
    pub base_bytes: u64,
    /// The number of durable volumes.
    pub volumes: usize,
    /// The stored size of the durable volumes, in bytes.
    pub volume_bytes: u64,
    /// The number of data disks.
    pub data_disks: usize,
    /// The stored size of the data disks, in bytes.
    pub data_bytes: u64,
}

/// What [`crate::Cakwe::prune`] removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Pruned {
    /// The number of base disks that were removed.
    pub base_disks: usize,
    /// The size of the removed base disks, in bytes.
    pub base_bytes: u64,
}

#[cfg(test)]
mod tests {
    use super::{DataDiskName, ImageId, VolumeName};

    #[test]
    fn parses_a_hex_id() -> crate::error::Result<()> {
        let id: ImageId = "A".repeat(64).parse()?;
        assert_eq!(id.as_str(), "a".repeat(64));
        Ok(())
    }

    #[test]
    fn rejects_a_bad_id() {
        assert!("abc".parse::<ImageId>().is_err());
        assert!("z".repeat(64).parse::<ImageId>().is_err());
    }

    #[test]
    fn parses_a_volume_name() -> crate::error::Result<()> {
        let name: VolumeName = "cargo:test".parse()?;
        assert_eq!(name.as_str(), "cargo:test");
        Ok(())
    }

    #[test]
    fn rejects_a_bad_volume_name() {
        assert!("".parse::<VolumeName>().is_err());
        assert!("bad/name".parse::<VolumeName>().is_err());
        assert!("x".repeat(181).parse::<VolumeName>().is_err());
    }

    #[test]
    fn parses_a_data_disk_name() -> crate::error::Result<()> {
        let name: DataDiskName = "fixtures:one".parse()?;
        assert_eq!(name.as_str(), "fixtures:one");
        Ok(())
    }

    #[test]
    fn rejects_a_bad_data_disk_name() {
        assert!("".parse::<DataDiskName>().is_err());
        assert!("bad/name".parse::<DataDiskName>().is_err());
        assert!("x".repeat(181).parse::<DataDiskName>().is_err());
    }
}
