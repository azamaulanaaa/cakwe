//! Assemble the disks that form the guest root filesystem.
//!
//! The guest boots the upper disk as `vda`. The guest mounts the upper
//! disk read-write. The guest mounts each lower disk read-only. The
//! guest merges the upper disk over the lower disks with overlayfs.
//! The merged filesystem is `/`.
//!
//! The lower disks hold the content. The first lower disk is the
//! rootfs base disk. Each other lower disk is one warm layer. The
//! last lower disk is the newest warm layer. The upper disk holds
//! the writes of one job. The upper disk size limits the writable
//! space of the job.
//!
//! [`RootBuilder`] makes one correct root. The builder rejects a root
//! with a duplicate disk. The builder rejects a root with a missing
//! disk file. The builder rejects a root with too many lower disks.
//! The build method takes the upper disk and the rootfs disk.

use std::io::Cursor;
use std::path::{Path, PathBuf};

use crate::store::Digest;

use crate::disk::ext4::Ext4Disk;

use crate::disk::oci::OciError;

/// A result with [`RootError`] as the error type.
pub(crate) type Result<T> = std::result::Result<T, RootError>;

/// An error from root disk assembly.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RootError {
    /// A root disk file does not exist.
    #[error(
        "the root disk `{0}` does not exist. \
         Build the disk first. Then add the disk to the root."
    )]
    RootDiskMissing(PathBuf),

    /// One root uses the same disk path for two disks.
    #[error(
        "the disk path `{0}` is a duplicate in one root. \
         Use each disk path once."
    )]
    DuplicateRootDisk(PathBuf),

    /// The root has too many lower disks.
    #[error(
        "the root has `{count}` lower disks. \
         The maximum is {limit} lower disks. \
         Remove the oldest warm layers."
    )]
    TooManyLowers {
        /// The number of lower disks in the root.
        count: usize,
        /// The maximum number of lower disks in one root.
        limit: usize,
    },

    /// A file read or write failed.
    #[error("the disk builder could not read or write a file: {0}")]
    Io(#[from] std::io::Error),

    /// The OCI layer stage returned an error.
    #[error(transparent)]
    Oci(#[from] OciError),

    /// The ext4 stage returned an error.
    #[error(transparent)]
    Ext4(#[from] crate::disk::ext4::Ext4Error),
}

impl RootError {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::RootDiskMissing(_) => "disk.root_disk_missing",
            Self::DuplicateRootDisk(_) => "disk.duplicate_root_disk",
            Self::TooManyLowers { .. } => "disk.too_many_lowers",
            Self::Io(_) => "disk.io",
            Self::Oci(error) => error.code(),
            Self::Ext4(error) => error.code(),
        }
    }
}

impl From<crate::disk::qcow2::Qcow2Error> for RootError {
    fn from(error: crate::disk::qcow2::Qcow2Error) -> Self {
        match error {
            crate::disk::qcow2::Qcow2Error::Io(io) => Self::Io(io),
        }
    }
}

/// The maximum number of lower disks in one composed root.
///
/// Each lower disk is one block device in the guest. Volumes and
/// snapshots also need block devices. The limit keeps the total count
/// small and predictable.
pub const MAX_LOWERS: usize = 16;

/// The disks that form the guest root filesystem.
///
/// The guest writes only to the upper disk. The guest reads the lower
/// disks. The first lower disk is the rootfs base disk. The last lower
/// disk is the newest warm layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootDisks {
    upper: PathBuf,
    lowers: Vec<PathBuf>,
}

impl RootDisks {
    /// Return the writable upper disk. The guest boots this disk as `vda`.
    #[must_use]
    pub fn upper(&self) -> &Path {
        &self.upper
    }

    /// Return the read-only lower disks in build order.
    ///
    /// The first disk is the rootfs base disk. The last disk is the
    /// newest warm layer.
    #[must_use]
    pub fn lowers(&self) -> &[PathBuf] {
        &self.lowers
    }
}

/// Build a [`RootDisks`] value in the one correct way.
///
/// The build method takes the upper disk and the rootfs disk.
/// [`RootBuilder::build`] consumes the builder.
/// A builder cannot build twice.
/// The `new` value holds no warm layers.
#[derive(Debug)]
pub struct RootBuilder {
    /// The warm layer disks in promotion order.
    warm_layers: Vec<PathBuf>,
}

impl RootBuilder {
    /// Create a builder with no warm layers.
    #[must_use]
    pub fn new() -> Self {
        Self {
            warm_layers: Vec::new(),
        }
    }

    /// Add one warm layer. Call the method in promotion order.
    ///
    /// The default holds no warm layers. Calls accumulate in call order.
    /// The first warm layer is the oldest layer. The last warm layer
    /// is the newest layer. Each warm layer is one blank upper disk
    /// from one successful job. The guest mounts each warm layer
    /// read-only.
    pub fn warm_layer(mut self, layer: impl Into<PathBuf>) -> Self {
        self.warm_layers.push(layer.into());
        self
    }

    /// Return the root disks. Check the disk files and the counts.
    ///
    /// The method takes the upper disk path and the rootfs disk path.
    /// The rootfs disk is the first lower disk.
    /// The warm layers follow in promotion order.
    ///
    /// # Errors
    ///
    /// Returns [`RootError::DuplicateRootDisk`] when one path appears twice.
    /// Returns [`RootError::TooManyLowers`] when the lower count is too large.
    /// Returns [`RootError::RootDiskMissing`] when one disk file does not exist.
    pub fn build(self, upper: impl Into<PathBuf>, rootfs: impl Into<PathBuf>) -> Result<RootDisks> {
        let upper = upper.into();
        let mut lowers = vec![rootfs.into()];
        lowers.extend(self.warm_layers);
        validate_distinct(&upper, &lowers)?;
        if lowers.len() > MAX_LOWERS {
            return Err(RootError::TooManyLowers {
                count: lowers.len(),
                limit: MAX_LOWERS,
            });
        }
        check_disk_file(&upper)?;
        for lower in &lowers {
            check_disk_file(lower)?;
        }
        Ok(RootDisks { upper, lowers })
    }
}

impl Default for RootBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// A blank writable disk with an empty ext4 filesystem.
///
/// The guest mounts this disk read-write as the overlayfs upper disk.
/// The disk holds no files. The guest writes new files to this disk.
/// The guest copies a lower file to this disk before the guest changes
/// the file.
#[derive(Debug)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the disk tests read the blank upper disk handle; the manager keeps only the path"
    )
)]
pub struct UpperDisk {
    path: PathBuf,
    size: u64,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the disk tests use the blank upper disk handle; the manager keeps only the path"
    )
)]
impl UpperDisk {
    /// Return the blank disk path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return the virtual disk size in bytes.
    ///
    /// The guest cannot write more than this size to this disk.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Delete the blank disk file.
    ///
    /// The function succeeds when the file is already gone.
    /// # Errors
    ///
    /// Returns [`RootError::Io`] when the blank disk file cannot be removed.
    pub fn remove(self) -> Result<()> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

/// Create a blank qcow2 disk with an empty ext4 filesystem at `path`.
///
/// The function injects the agent tar layer into the filesystem. The
/// guest boots this disk first. The guest must reach the agent before
/// the guest composes the root filesystem. So the agent lives in this
/// disk and in the rootfs disk. Both copies have the same bytes.
///
/// The size must be a multiple of one ext4 block group. The minimum
/// size is one block group. The function writes a sparse raw image
/// first. Then the function converts the raw image to qcow2. Then the
/// function deletes the raw image.
///
/// One blank disk can be the template for many job upper disks. Copy
/// the template file for each job. Or make a job overlay over the
/// template file with [`crate::create_job`].
/// # Errors
///
/// Returns [`crate::SizeError::InvalidSize`] when the size is not a multiple of
/// one block group.
/// Returns [`crate::OciError::LayerDigest`] when the agent bytes do not match
/// the agent digest.
/// Returns [`crate::Ext4Error::Format`] when the ext4 formatter fails.
/// Returns [`RootError::Io`] when a file operation fails.
pub fn create_blank_upper(
    path: &Path,
    size: u64,
    agent_tar: &[u8],
    agent_digest: &Digest,
) -> Result<UpperDisk> {
    let actual = Digest::hash_bytes(agent_tar);
    if actual != *agent_digest {
        return Err(OciError::LayerDigest {
            expected: agent_digest.clone(),
            actual,
        }
        .into());
    }

    let mut raw_name = path.as_os_str().to_owned();
    raw_name.push(".ext4");
    let raw = PathBuf::from(raw_name);
    let seed = path.to_string_lossy().into_owned().into_bytes();

    let mut disk = Ext4Disk::create(&raw, size, &seed)?;
    disk.add_tar(Cursor::new(agent_tar))?;
    let image = disk.finish()?;
    let converted = crate::disk::qcow2::convert(image.path(), path)?;

    match std::fs::remove_file(&raw) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(UpperDisk {
        path: path.to_owned(),
        size: converted.size(),
    })
}

/// Return an error when one disk file does not exist.
fn check_disk_file(path: &Path) -> Result<()> {
    match std::fs::metadata(path) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Err(RootError::RootDiskMissing(path.to_owned()))
        }
        Err(error) => Err(error.into()),
    }
}

/// Return an error when the upper path or one lower path is a duplicate.
fn validate_distinct(upper: &Path, lowers: &[PathBuf]) -> Result<()> {
    let mut seen: Vec<&Path> = Vec::with_capacity(lowers.len() + 1);
    seen.push(upper);
    for lower in lowers {
        if seen.contains(&lower.as_path()) {
            return Err(RootError::DuplicateRootDisk(lower.clone()));
        }
        seen.push(lower);
    }
    Ok(())
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    assert_send_sync::<RootError>();
    assert_send_sync::<RootDisks>();
    assert_send_sync::<UpperDisk>();
};
#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{MAX_LOWERS, RootBuilder, check_disk_file, create_blank_upper};
    use crate::disk::Result;
    use crate::disk::size::GROUP_ALIGN;

    fn empty_file(directory: &Path, name: &str) -> Result<std::path::PathBuf> {
        let path = directory.join(name);
        std::fs::write(&path, b"")?;
        Ok(path)
    }

    fn agent_layer() -> Result<(Vec<u8>, crate::store::Digest)> {
        let (digest, bytes) = crate::disk::oci::file_layer("/.cakwe/agent", 0o755, b"test agent")?;
        Ok((bytes, digest))
    }

    fn tar_entries(qcow2: &Path, directory: &Path) -> Result<Vec<String>> {
        let tar_path = directory.join("upper.tar");
        crate::disk::export::write_tar(qcow2, &tar_path, &crate::Progress::noop())?;
        let file = std::fs::File::open(&tar_path)?;
        let mut archive = tar::Archive::new(file);
        let mut names = Vec::new();
        for entry in archive.entries()? {
            names.push(entry?.path()?.to_string_lossy().into_owned());
        }
        Ok(names)
    }

    #[test]
    fn a_blank_upper_has_the_requested_size() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("upper.qcow2");
        let (agent_tar, agent_digest) = agent_layer()?;

        let upper = create_blank_upper(&path, GROUP_ALIGN, &agent_tar, &agent_digest)?;

        assert!(
            tar_entries(&path, directory.path())?
                .iter()
                .any(|name| name == ".cakwe/agent")
        );
        assert_eq!(upper.path(), path.as_path());
        assert_eq!(upper.size(), GROUP_ALIGN);
        assert_eq!(crate::disk::qcow2_size(&path)?, GROUP_ALIGN);
        upper.remove()?;
        assert!(!path.exists(), "the remove call must delete the file");
        Ok(())
    }

    #[test]
    fn a_blank_upper_rejects_a_size_that_is_not_a_group_multiple()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("upper.qcow2");
        let (agent_tar, agent_digest) = agent_layer()?;

        let error = create_blank_upper(&path, GROUP_ALIGN + 1, &agent_tar, &agent_digest)
            .err()
            .ok_or("the size must fail")?;

        assert_eq!(error.code(), "disk.invalid_size");
        assert!(
            error
                .to_string()
                .contains(&format!("`{}` in bytes", GROUP_ALIGN + 1)),
            "the message must name the size: {error}"
        );
        Ok(())
    }

    #[test]
    fn a_blank_upper_rejects_a_mismatched_agent_digest()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("upper.qcow2");
        let (agent_tar, _digest) = agent_layer()?;
        let wrong = crate::store::Digest::hash_bytes(b"other agent");

        let error = create_blank_upper(&path, GROUP_ALIGN, &agent_tar, &wrong)
            .err()
            .ok_or("the digest mismatch must fail")?;

        assert_eq!(error.code(), "disk.layer_digest");
        Ok(())
    }

    #[test]
    fn the_root_keeps_the_builder_order() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let rootfs = empty_file(directory.path(), "rootfs.qcow2")?;
        let oldest = empty_file(directory.path(), "warm-1.qcow2")?;
        let newest = empty_file(directory.path(), "warm-2.qcow2")?;
        let upper = directory.path().join("upper.qcow2");
        let (agent_tar, agent_digest) = agent_layer()?;
        create_blank_upper(&upper, GROUP_ALIGN, &agent_tar, &agent_digest)?;

        let root = RootBuilder::new()
            .warm_layer(&oldest)
            .warm_layer(&newest)
            .build(&upper, &rootfs)?;

        assert_eq!(root.upper(), upper.as_path());
        let expected = vec![rootfs, oldest, newest];
        assert_eq!(root.lowers(), expected.as_slice());
        Ok(())
    }

    #[test]
    fn the_root_builds_with_no_warm_layers() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempfile::tempdir()?;
        let rootfs = empty_file(directory.path(), "rootfs.qcow2")?;
        let upper = empty_file(directory.path(), "upper.qcow2")?;

        let root = RootBuilder::new().build(&upper, &rootfs)?;

        assert_eq!(root.upper(), upper.as_path());
        assert_eq!(root.lowers(), [rootfs].as_slice());
        Ok(())
    }

    #[test]
    fn the_root_rejects_a_duplicate_disk() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let rootfs = empty_file(directory.path(), "rootfs.qcow2")?;
        let upper = empty_file(directory.path(), "upper.qcow2")?;

        let error = RootBuilder::new()
            .warm_layer(&rootfs)
            .build(&upper, &rootfs)
            .err()
            .ok_or("the duplicate disk must fail")?;

        assert_eq!(error.code(), "disk.duplicate_root_disk");
        assert_eq!(
            error.to_string(),
            format!(
                "the disk path `{}` is a duplicate in one root. \
                 Use each disk path once.",
                rootfs.display()
            )
        );
        Ok(())
    }

    #[test]
    fn the_root_rejects_too_many_lowers() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let rootfs = empty_file(directory.path(), "rootfs.qcow2")?;
        let upper = empty_file(directory.path(), "upper.qcow2")?;
        let mut builder = RootBuilder::new();
        for index in 0..MAX_LOWERS {
            let layer = empty_file(directory.path(), &format!("warm-{index}.qcow2"))?;
            builder = builder.warm_layer(layer);
        }

        let error = builder
            .build(&upper, &rootfs)
            .err()
            .ok_or("the lower count must fail")?;

        assert_eq!(error.code(), "disk.too_many_lowers");
        assert_eq!(
            error.to_string(),
            format!(
                "the root has `{}` lower disks. \
                 The maximum is {MAX_LOWERS} lower disks. \
                 Remove the oldest warm layers.",
                MAX_LOWERS + 1
            )
        );
        Ok(())
    }

    #[test]
    fn the_root_rejects_a_missing_lower_disk() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempfile::tempdir()?;
        let upper = empty_file(directory.path(), "upper.qcow2")?;
        let missing = directory.path().join("missing.qcow2");

        let error = RootBuilder::new()
            .build(&upper, &missing)
            .err()
            .ok_or("the missing disk must fail")?;

        assert_eq!(error.code(), "disk.root_disk_missing");
        assert_eq!(
            error.to_string(),
            format!(
                "the root disk `{}` does not exist. \
                 Build the disk first. Then add the disk to the root.",
                missing.display()
            )
        );
        Ok(())
    }

    #[test]
    fn check_disk_file_names_the_missing_path()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let missing = directory.path().join("missing.qcow2");

        let error = check_disk_file(&missing)
            .err()
            .ok_or("the missing file must fail")?;

        assert_eq!(error.code(), "disk.root_disk_missing");
        assert!(
            error.to_string().contains(&missing.display().to_string()),
            "the message must name the path: {error}"
        );
        Ok(())
    }
}

#[cfg(test)]
mod error_tests {
    // The two-sentence domain messages keep their trailing periods. See the
    // documented exception in the module docs in mod.rs.
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use super::RootError;
    use crate::disk::ext4::Ext4Error;
    use crate::disk::oci::OciError;

    #[test]
    fn codes_are_unique() {
        let errors = vec![
            RootError::RootDiskMissing(PathBuf::from("missing.qcow2")),
            RootError::DuplicateRootDisk(PathBuf::from("upper.qcow2")),
            RootError::TooManyLowers {
                count: 17,
                limit: 16,
            },
            RootError::Io(std::io::Error::other("test failure")),
            RootError::Oci(OciError::EmptyLayer),
            RootError::Ext4(Ext4Error::SymlinkWithoutTarget("link".to_owned())),
        ];
        assert_eq!(errors.len(), 6);
        let codes: BTreeSet<_> = errors.iter().map(RootError::code).collect();
        assert_eq!(codes.len(), errors.len());
        for error in &errors {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
        }
    }
}
