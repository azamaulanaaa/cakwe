//! Error and result types.
//!
//! Most messages in this file follow the two-sentence style that
//! states the problem and then the fix. The ext4 wrapper messages
//! follow the concise lowercase style with no trailing period,
//! matching the wrapped cakwe-ext4 messages. That split is
//! deliberate: the pre-existing messages are pinned by tests in
//! this file, and the wrapper messages must not double the periods
//! of the messages they wrap.

use std::path::PathBuf;

use cakwe_store::Digest;

/// An error from the disk build.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The object store returned an error.
    #[error("the object store returned an error: {0}")]
    Store(#[from] cakwe_store::StoreError),

    /// A digest operation returned an error.
    #[error("the object store returned an error: {0}")]
    Digest(#[from] cakwe_store::DigestError),

    /// A file read or write failed.
    #[error("the disk builder could not read or write a file: {0}")]
    Io(#[from] std::io::Error),

    /// The ext4 writer failed.
    #[error("the ext4 writer stopped with an error: {0}")]
    Format(#[from] cakwe_ext4::WriteError),

    /// A zstd layer is not valid.
    #[error("the zstd decoder stopped with an error: {0}")]
    Zstd(#[from] ruzstd::decoding::errors::FrameDecoderError),

    /// The stored disk is not in the store.
    #[error("the stored disk `{0}` is not in the object store")]
    DiskNotFound(Digest),

    /// The requested size is not a multiple of one block group.
    #[error(
        "the size `{0}` in bytes is not a multiple of 128 MiB, the size of one ext4 block group. Use a multiple of 128 MiB."
    )]
    InvalidSize(u64),

    /// The requested size is smaller than the layers need.
    #[error(
        "the requested size `{requested}` in bytes is smaller than the required size `{planned}` in bytes that the layers need"
    )]
    SizeTooSmall {
        /// The size that the layers need.
        planned: u64,
        /// The size that the caller requested.
        requested: u64,
    },

    /// The snapshot directory does not exist or is not a directory.
    #[error(
        "the snapshot directory `{0}` does not exist or is not a directory. \
         Set `dir` to an existing directory."
    )]
    InvalidSnapshotDir(PathBuf),

    /// The snapshot directory holds a special file.
    #[error(
        "the file `{0}` in the snapshot directory is not a regular file, a directory, \
         or a symbolic link. Remove the file. Or add the file name to `.cakweignore`."
    )]
    SnapshotSpecialFile(PathBuf),

    /// A path is not valid UTF-8.
    #[error("the path is not valid UTF-8: `{0}`")]
    InvalidPath(PathBuf),

    /// A layer path is not absolute.
    #[error("the layer path must be absolute: `{0}`")]
    InvalidLayerPath(PathBuf),

    /// A layer has no files.
    #[error("the layer has no files. Add at least one file to the layer.")]
    EmptyLayer,

    /// The layer bytes do not match the layer digest.
    #[error(
        "the layer with digest `{expected}` has different bytes. The actual digest is `{actual}`"
    )]
    LayerDigest {
        /// The digest that the caller supplied.
        expected: Digest,
        /// The digest of the bytes.
        actual: Digest,
    },

    /// The ext4 reader failed.
    #[error("the ext4 reader stopped with an error: {0}")]
    Read(#[from] cakwe_ext4::ReadError),

    /// The ext4 block storage returned an error.
    #[error("the ext4 storage stopped with an error: {0}")]
    Storage(#[from] cakwe_ext4::StorageError),

    /// The ext4 geometry is outside the supported subset.
    #[error("the ext4 geometry stopped with an error: {0}")]
    Geometry(#[from] cakwe_ext4::GeometryError),

    /// A symlink tar entry has no target.
    #[error("the symlink `{0}` has no target")]
    SymlinkWithoutTarget(String),

    /// Hard links in a tar stream form a cycle.
    #[error("the hard link `{0}` forms a cycle")]
    CircularHardLinks(String),

    /// The export target does not satisfy the target policy.
    #[error("`{path}` is not a valid export target. {detail}")]
    InvalidExportTarget {
        /// The export target path.
        path: PathBuf,
        /// One STE sentence that states the problem and the fix.
        detail: String,
    },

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

    /// One tar entry name is not a safe relative path.
    #[error(
        "the export entry `{0}` is not a safe relative path. \
         The entry must contain no absolute prefix and no `..` component."
    )]
    InvalidExportEntry(String),
}

impl Error {
    /// Wrap one ext4 reader error.
    pub(crate) fn read(source: cakwe_ext4::ReadError) -> Self {
        Self::Read(source)
    }

    /// Return a stable code for this error.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Store(_) => "disk.store",
            Self::Digest(_) => "disk.digest",
            Self::Io(_) => "disk.io",
            Self::Format(_) => "disk.format",
            Self::Zstd(_) => "disk.zstd",
            Self::DiskNotFound(_) => "disk.not_found",
            Self::InvalidSnapshotDir(_) => "disk.invalid_snapshot_dir",
            Self::SnapshotSpecialFile(_) => "disk.snapshot_special_file",
            Self::InvalidSize(_) => "disk.invalid_size",
            Self::SizeTooSmall { .. } => "disk.size_too_small",
            Self::InvalidPath(_) => "disk.invalid_path",
            Self::InvalidLayerPath(_) => "disk.invalid_layer_path",
            Self::EmptyLayer => "disk.empty_layer",
            Self::LayerDigest { .. } => "disk.layer_digest",
            Self::Read(_) => "disk.read",
            Self::Storage(_) => "disk.storage",
            Self::Geometry(_) => "disk.geometry",
            Self::SymlinkWithoutTarget(_) => "disk.symlink_without_target",
            Self::CircularHardLinks(_) => "disk.circular_hard_links",
            Self::InvalidExportTarget { .. } => "disk.invalid_export_target",
            Self::InvalidExportEntry(_) => "disk.invalid_export_entry",
            Self::RootDiskMissing(_) => "disk.root_disk_missing",
            Self::DuplicateRootDisk(_) => "disk.duplicate_root_disk",
            Self::TooManyLowers { .. } => "disk.too_many_lowers",
        }
    }
}

/// A result with [`Error`] as the error type.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use cakwe_store::Digest;

    use super::Error;

    fn all_errors() -> std::result::Result<Vec<Error>, Box<dyn std::error::Error>> {
        let store = Digest::parse("bad")
            .err()
            .ok_or("the digest parse must fail")?;
        Ok(vec![
            Error::Store(cakwe_store::StoreError::NotFound {
                key: "key".to_owned(),
            }),
            Error::Digest(store),
            Error::Io(std::io::Error::other("test failure")),
            Error::Format(cakwe_ext4::WriteError::OutOfSpace),
            Error::Zstd(ruzstd::decoding::errors::FrameDecoderError::NotYetInitialized),
            Error::DiskNotFound(Digest::hash_bytes(b"disk")),
            Error::InvalidSnapshotDir(std::path::PathBuf::from("missing")),
            Error::SnapshotSpecialFile(std::path::PathBuf::from("pipe")),
            Error::InvalidSize(1),
            Error::SizeTooSmall {
                planned: 2,
                requested: 1,
            },
            Error::InvalidPath(std::path::PathBuf::from("path")),
            Error::InvalidLayerPath(std::path::PathBuf::from("path")),
            Error::EmptyLayer,
            Error::LayerDigest {
                expected: Digest::hash_bytes(b"expected"),
                actual: Digest::hash_bytes(b"actual"),
            },
            Error::Read(cakwe_ext4::ReadError::Parse(
                cakwe_ext4::ParseError::InvalidSuperblockMagic(0),
            )),
            Error::Storage(cakwe_ext4::StorageError::SizeTooLarge(1024)),
            Error::Geometry(cakwe_ext4::GeometryError::InvalidGroup {
                group: 3,
                groups: 3,
            }),
            Error::SymlinkWithoutTarget("link".to_owned()),
            Error::CircularHardLinks("link".to_owned()),
            Error::InvalidExportTarget {
                path: std::path::PathBuf::from("out"),
                detail: "The target directory is not empty.".to_owned(),
            },
            Error::InvalidExportEntry("../evil".to_owned()),
            Error::RootDiskMissing(std::path::PathBuf::from("missing.qcow2")),
            Error::DuplicateRootDisk(std::path::PathBuf::from("upper.qcow2")),
            Error::TooManyLowers {
                count: 17,
                limit: 16,
            },
        ])
    }

    #[test]
    fn a_read_error_keeps_its_source() {
        let error = Error::read(cakwe_ext4::ReadError::Parse(
            cakwe_ext4::ParseError::InvalidSuperblockMagic(0),
        ));
        let source = std::error::Error::source(&error)
            .and_then(|inner| inner.downcast_ref::<cakwe_ext4::ReadError>());
        assert!(matches!(
            source,
            Some(cakwe_ext4::ReadError::Parse(
                cakwe_ext4::ParseError::InvalidSuperblockMagic(0)
            ))
        ));
    }

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<Error>();
    }

    #[test]
    fn codes_are_unique() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let errors = all_errors()?;
        let codes: BTreeSet<_> = errors.iter().map(Error::code).collect();
        assert_eq!(codes.len(), errors.len());
        Ok(())
    }

    #[test]
    fn messages_have_no_semicolon() -> std::result::Result<(), Box<dyn std::error::Error>> {
        for error in all_errors()? {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
        }
        Ok(())
    }

    #[test]
    fn messages_state_the_fix() {
        assert_eq!(
            Error::EmptyLayer.to_string(),
            "the layer has no files. Add at least one file to the layer."
        );
        assert_eq!(
            Error::InvalidSnapshotDir(std::path::PathBuf::from("missing")).to_string(),
            "the snapshot directory `missing` does not exist or is not a directory. \
             Set `dir` to an existing directory."
        );
        assert_eq!(
            Error::DuplicateRootDisk(std::path::PathBuf::from("upper.qcow2")).to_string(),
            "the disk path `upper.qcow2` is a duplicate in one root. \
             Use each disk path once."
        );
        assert_eq!(
            Error::SymlinkWithoutTarget("link".to_owned()).to_string(),
            "the symlink `link` has no target"
        );
        assert_eq!(
            Error::CircularHardLinks("link".to_owned()).to_string(),
            "the hard link `link` forms a cycle"
        );
    }

    #[test]
    fn digest_mismatch_names_the_expected_digest_first() {
        let expected = Digest::hash_bytes(b"expected");
        let actual = Digest::hash_bytes(b"actual");
        let error = Error::LayerDigest {
            expected: expected.clone(),
            actual: actual.clone(),
        };

        assert_eq!(
            error.to_string(),
            format!(
                "the layer with digest `{expected}` has different bytes. The actual digest is `{actual}`"
            )
        );
        assert_eq!(error.code(), "disk.layer_digest");
    }

    #[test]
    fn invalid_size_states_the_unit_and_the_rule() {
        let error = Error::InvalidSize(1);
        assert_eq!(
            error.to_string(),
            "the size `1` in bytes is not a multiple of 128 MiB, the size of one ext4 block group. Use a multiple of 128 MiB."
        );
    }

    #[test]
    fn invalid_export_target_states_the_problem_and_the_fix() {
        let error = Error::InvalidExportTarget {
            path: std::path::PathBuf::from("out"),
            detail: "The target directory is not empty.".to_owned(),
        };

        assert_eq!(
            error.to_string(),
            "`out` is not a valid export target. The target directory is not empty."
        );
        assert_eq!(error.code(), "disk.invalid_export_target");
        assert!(
            !error.to_string().contains(';'),
            "the message must contain no semicolon: {error}"
        );
    }
}
