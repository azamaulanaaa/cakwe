//! Fixed ext4 subset constants.
//!
//! The values in this module come from the Linux kernel ext4 documentation.
//! The format code in this crate uses only these values.
//! A value outside this module needs a new subset rule first.

/// One block size value from the ext4 specification.
///
/// The enum names each power-of-two value from 1024 to 65536 bytes.
/// Geometry formulas use each value directly.
/// The default is the common 4096-byte block.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum BlockSize {
    /// A 1024-byte block.
    Size1024,
    /// A 2048-byte block.
    Size2048,
    /// A 4096-byte block.
    #[default]
    Size4096,
    /// An 8192-byte block.
    Size8192,
    /// A 16384-byte block.
    Size16384,
    /// A 32768-byte block.
    Size32768,
    /// A 65536-byte block.
    Size65536,
}

impl BlockSize {
    /// Return the block size in bytes.
    #[must_use]
    pub const fn bytes(self) -> u32 {
        match self {
            Self::Size1024 => 1024,
            Self::Size2048 => 2048,
            Self::Size4096 => 4096,
            Self::Size8192 => 8192,
            Self::Size16384 => 16384,
            Self::Size32768 => 32768,
            Self::Size65536 => 65536,
        }
    }
}

/// One inode size value from the ext4 specification.
///
/// The enum names each power-of-two value from 128 to 4096 bytes.
/// A builder rejects an inode size larger than the block size.
/// The default is the common 256-byte inode.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum InodeSize {
    /// A 128-byte inode.
    Size128,
    /// A 256-byte inode.
    #[default]
    Size256,
    /// A 512-byte inode.
    Size512,
    /// A 1024-byte inode.
    Size1024,
    /// A 2048-byte inode.
    Size2048,
    /// A 4096-byte inode.
    Size4096,
}

impl InodeSize {
    /// Return the inode size in bytes.
    #[must_use]
    pub const fn bytes(self) -> u16 {
        match self {
            Self::Size128 => 128,
            Self::Size256 => 256,
            Self::Size512 => 512,
            Self::Size1024 => 1024,
            Self::Size2048 => 2048,
            Self::Size4096 => 4096,
        }
    }

    /// Return the inode size for one byte length.
    ///
    /// The function returns `None` for an unsupported length.
    pub(crate) const fn from_length(length: usize) -> Option<Self> {
        match length {
            128 => Some(Self::Size128),
            256 => Some(Self::Size256),
            512 => Some(Self::Size512),
            1024 => Some(Self::Size1024),
            2048 => Some(Self::Size2048),
            4096 => Some(Self::Size4096),
            _ => None,
        }
    }
}

/// An unsupported block size value.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct InvalidBlockSize(u32);

impl InvalidBlockSize {
    /// Return the unsupported block size in bytes.
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0
    }
}

impl std::fmt::Display for InvalidBlockSize {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "the block size `{}` in bytes is not supported",
            self.0
        )
    }
}

impl std::error::Error for InvalidBlockSize {}

/// An unsupported inode size value.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct InvalidInodeSize(u16);

impl InvalidInodeSize {
    /// Return the unsupported inode size in bytes.
    #[must_use]
    pub const fn value(self) -> u16 {
        self.0
    }
}

impl std::fmt::Display for InvalidInodeSize {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "the inode size `{}` in bytes is not a supported inode size",
            self.0
        )
    }
}

impl std::error::Error for InvalidInodeSize {}

impl TryFrom<u32> for BlockSize {
    type Error = InvalidBlockSize;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1024 => Ok(Self::Size1024),
            2048 => Ok(Self::Size2048),
            4096 => Ok(Self::Size4096),
            8192 => Ok(Self::Size8192),
            16384 => Ok(Self::Size16384),
            32768 => Ok(Self::Size32768),
            65536 => Ok(Self::Size65536),
            _ => Err(InvalidBlockSize(value)),
        }
    }
}

impl TryFrom<u16> for InodeSize {
    type Error = InvalidInodeSize;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        Self::from_length(usize::from(value)).ok_or(InvalidInodeSize(value))
    }
}

/// The default block size in bytes.
pub const BLOCK_SIZE: u32 = BlockSize::Size4096.bytes();

/// The number of blocks in one group with the default block size.
pub const BLOCKS_PER_GROUP: u32 = 8 * BLOCK_SIZE;

/// The size of one group with the default block size in bytes.
pub const GROUP_SIZE: u64 = BLOCKS_PER_GROUP as u64 * BLOCK_SIZE as u64;

/// The default inode size in bytes.
pub const INODE_SIZE: u16 = InodeSize::Size256.bytes();

/// The group bytes that reserve one inode.
pub const BYTES_PER_INODE: u64 = 16384;

/// The number of inodes in one group with 4096-byte blocks.
pub const INODES_PER_GROUP: u32 = 8192;

/// The size of one group descriptor in bytes.
pub const GROUP_DESCRIPTOR_SIZE: u16 = 32;

/// The offset of the superblock in the first block in bytes.
pub const SUPERBLOCK_OFFSET: u64 = 1024;

/// The magic value of the superblock.
pub const SUPERBLOCK_MAGIC: u16 = 0xEF53;

/// The magic value of an extent header.
pub const EXTENT_HEADER_MAGIC: u16 = 0xF30A;

/// The first inode number for regular use.
pub const FIRST_INODE: u32 = 11;

/// The inode number of the root directory.
pub const ROOT_INODE: u32 = 2;

/// The inode number of the lost-and-found directory.
pub const LOST_AND_FOUND_INODE: u32 = FIRST_INODE;

/// The inode flag for an extent tree.
pub const INODE_FLAG_EXTENTS: u32 = 0x0008_0000;

/// The inode flag for an indexed directory.
pub const INODE_FLAG_INDEX: u32 = 0x0000_1000;

/// The inode flag for inline data.
pub const INODE_FLAG_INLINE_DATA: u32 = 0x1000_0000;

/// The file-type mask of an inode mode.
pub const MODE_TYPE_MASK: u16 = 0xF000;

/// The mode type bits of a directory.
pub const MODE_DIRECTORY: u16 = 0x4000;

/// The mode type bits of a regular file.
pub const MODE_REGULAR_FILE: u16 = 0x8000;

/// The mode type bits of a symbolic link.
pub const MODE_SYMBOLIC_LINK: u16 = 0xA000;

/// The mode type bits of a FIFO.
pub const MODE_FIFO: u16 = 0x1000;

/// The mode type bits of a socket.
pub const MODE_SOCKET: u16 = 0xC000;

/// The mode type bits of a block device.
pub const MODE_BLOCK_DEVICE: u16 = 0x6000;

/// The mode type bits of a character device.
pub const MODE_CHAR_DEVICE: u16 = 0x2000;

/// The permission mask of an inode mode.
pub const MODE_PERMISSIONS_MASK: u16 = 0o7777;

/// The file kind named by the type bits of an inode mode.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum ModeKind {
    /// A regular file.
    RegularFile,
    /// A directory.
    Directory,
    /// A symbolic link.
    SymbolicLink,
    /// A FIFO.
    Fifo,
    /// A socket.
    Socket,
    /// A block device.
    BlockDevice,
    /// A character device.
    CharDevice,
    /// An unknown kind carrying the raw type bits.
    Unknown(u16),
}

impl ModeKind {
    /// Return the kind named by one inode mode.
    #[must_use]
    pub const fn from_mode(mode: u16) -> Self {
        match mode & MODE_TYPE_MASK {
            MODE_REGULAR_FILE => Self::RegularFile,
            MODE_DIRECTORY => Self::Directory,
            MODE_SYMBOLIC_LINK => Self::SymbolicLink,
            MODE_FIFO => Self::Fifo,
            MODE_SOCKET => Self::Socket,
            MODE_BLOCK_DEVICE => Self::BlockDevice,
            MODE_CHAR_DEVICE => Self::CharDevice,
            other => Self::Unknown(other),
        }
    }

    /// Return the mode type bits of this kind.
    #[must_use]
    pub const fn bits(self) -> u16 {
        match self {
            Self::RegularFile => MODE_REGULAR_FILE,
            Self::Directory => MODE_DIRECTORY,
            Self::SymbolicLink => MODE_SYMBOLIC_LINK,
            Self::Fifo => MODE_FIFO,
            Self::Socket => MODE_SOCKET,
            Self::BlockDevice => MODE_BLOCK_DEVICE,
            Self::CharDevice => MODE_CHAR_DEVICE,
            Self::Unknown(raw) => raw & MODE_TYPE_MASK,
        }
    }
}

/// The compatible feature flag for extended attributes.
pub const FEATURE_COMPAT_EXT_ATTR: u32 = 0x0008;

/// The compatible feature flag for indexed directories.
pub const FEATURE_COMPAT_DIR_INDEX: u32 = 0x0020;

/// The superblock flag for unsigned directory hashes.
pub const SUPERBLOCK_FLAG_UNSIGNED_HASH: u32 = 0x0002;

/// The incompatible feature flag for file types in directory entries.
pub const FEATURE_INCOMPAT_FILETYPE: u32 = 0x0002;

/// The incompatible feature flag for extents.
pub const FEATURE_INCOMPAT_EXTENTS: u32 = 0x0040;

/// The incompatible feature flag for flexible block groups.
pub const FEATURE_INCOMPAT_FLEX_BG: u32 = 0x0200;

/// The incompatible feature flag for inline data.
pub const FEATURE_INCOMPAT_INLINE_DATA: u32 = 0x8000;

/// The largest supported log2 groups per flex value.
pub const MAX_LOG_GROUPS_PER_FLEX: u8 = 4;

/// The read-only compatible feature flag for sparse superblock backups.
pub const FEATURE_RO_COMPAT_SPARSE_SUPER: u32 = 0x0001;

/// The read-only compatible feature flag for large files.
pub const FEATURE_RO_COMPAT_LARGE_FILE: u32 = 0x0002;

/// The read-only compatible feature flag.
/// Block counts use 512-byte units.
/// The flag widens the stored block count field.
pub const FEATURE_RO_COMPAT_HUGE_FILE: u32 = 0x0008;

/// The read-only compatible feature flag for extra inode fields.
pub const FEATURE_RO_COMPAT_EXTRA_ISIZE: u32 = 0x0040;

/// The compatible features of an image in this subset.
pub const FEATURE_COMPAT: u32 = FEATURE_COMPAT_EXT_ATTR | FEATURE_COMPAT_DIR_INDEX;

/// The incompatible features of an image in this subset.
pub const FEATURE_INCOMPAT: u32 = FEATURE_INCOMPAT_FILETYPE
    | FEATURE_INCOMPAT_EXTENTS
    | FEATURE_INCOMPAT_FLEX_BG
    | FEATURE_INCOMPAT_INLINE_DATA;

/// The read-only compatible features of an image in this subset.
pub const FEATURE_RO_COMPAT: u32 = FEATURE_RO_COMPAT_SPARSE_SUPER
    | FEATURE_RO_COMPAT_LARGE_FILE
    | FEATURE_RO_COMPAT_HUGE_FILE
    | FEATURE_RO_COMPAT_EXTRA_ISIZE;

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static>() {}
    assert_send_sync::<InvalidBlockSize>();
    assert_send_sync::<InvalidInodeSize>();
};

#[cfg(test)]
mod tests {
    use super::{BlockSize, InodeSize, InvalidBlockSize, InvalidInodeSize};

    #[test]
    fn block_size_try_from_accepts_each_spec_value() {
        for (value, expected) in [
            (1024, BlockSize::Size1024),
            (2048, BlockSize::Size2048),
            (4096, BlockSize::Size4096),
            (8192, BlockSize::Size8192),
            (16384, BlockSize::Size16384),
            (32768, BlockSize::Size32768),
            (65536, BlockSize::Size65536),
        ] {
            assert_eq!(BlockSize::try_from(value), Ok(expected), "value {value}");
        }
        assert_eq!(
            BlockSize::try_from(1000),
            Err(InvalidBlockSize(1000)),
            "value 1000 must fail"
        );
        assert_eq!(
            InvalidBlockSize(1000).to_string(),
            "the block size `1000` in bytes is not supported"
        );
    }

    #[test]
    fn inode_size_try_from_accepts_each_spec_value() {
        for (value, expected) in [
            (128, InodeSize::Size128),
            (256, InodeSize::Size256),
            (512, InodeSize::Size512),
            (1024, InodeSize::Size1024),
            (2048, InodeSize::Size2048),
            (4096, InodeSize::Size4096),
        ] {
            assert_eq!(InodeSize::try_from(value), Ok(expected), "value {value}");
        }
        assert_eq!(
            InodeSize::try_from(100),
            Err(InvalidInodeSize(100)),
            "value 100 must fail"
        );
        assert_eq!(
            InvalidInodeSize(100).to_string(),
            "the inode size `100` in bytes is not a supported inode size"
        );
    }
}

#[cfg(test)]
mod invalid_block_size_error_tests {
    use super::{BlockSize, InvalidBlockSize};

    fn all_errors() -> Result<Vec<InvalidBlockSize>, Box<dyn std::error::Error>> {
        Ok(vec![
            BlockSize::try_from(1000)
                .err()
                .ok_or("the block size must fail")?,
        ])
    }

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<InvalidBlockSize>();
    }

    #[test]
    fn all_errors_covers_each_variant() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(all_errors()?.len(), 1);
        Ok(())
    }

    #[test]
    fn messages_have_no_semicolon() -> Result<(), Box<dyn std::error::Error>> {
        for error in all_errors()? {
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
        Ok(())
    }

    #[test]
    fn messages_keep_the_exact_text() -> Result<(), Box<dyn std::error::Error>> {
        let error = BlockSize::try_from(1000)
            .err()
            .ok_or("the block size must fail")?;
        assert_eq!(
            error.to_string(),
            "the block size `1000` in bytes is not supported"
        );
        Ok(())
    }
}

#[cfg(test)]
mod invalid_inode_size_error_tests {
    use super::{InodeSize, InvalidInodeSize};

    fn all_errors() -> Result<Vec<InvalidInodeSize>, Box<dyn std::error::Error>> {
        Ok(vec![
            InodeSize::try_from(100_u16)
                .err()
                .ok_or("the inode size must fail")?,
        ])
    }

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<InvalidInodeSize>();
    }

    #[test]
    fn all_errors_covers_each_variant() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(all_errors()?.len(), 1);
        Ok(())
    }

    #[test]
    fn messages_have_no_semicolon() -> Result<(), Box<dyn std::error::Error>> {
        for error in all_errors()? {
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
        Ok(())
    }

    #[test]
    fn messages_keep_the_exact_text() -> Result<(), Box<dyn std::error::Error>> {
        let error = InodeSize::try_from(100_u16)
            .err()
            .ok_or("the inode size must fail")?;
        assert_eq!(
            error.to_string(),
            "the inode size `100` in bytes is not a supported inode size"
        );
        Ok(())
    }
}
