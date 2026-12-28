//! One ext4 inode.
//!
//! `EncodedExtraTime` and `ExtraTime` are plain data records with public fields.
//! The fields carry the stored and decoded timestamp parts.
//!
//! The inode size is 128 to 4096 bytes.
//! The first 128 bytes use the kernel field offsets.
//! The extra fields start at byte 128 in larger inodes.
//! Each field uses little-endian encoding.
//! The parse function validates the length only.
//! The setters are public.
//! The type is a byte-backed on-disk representation.
//! Image builders encode fields through the setters.
//! The inode type is a deliberate byte-backed on-disk type.
//! The type crosses the on-disk protocol boundary.
//! Each field stays private.
//! Reserved bytes survive a parse and write round trip.
//! A setter can encode a value that validation would reject.
//! Timestamp getters return stored seconds.
//! Extra timestamp fields are exposed separately and return `None`
//! when the extra field area does not cover them.

use crate::binary::{read_u16, read_u32, write_u16, write_u32};
use crate::parse::{ParseError, Result};
use crate::spec::{InodeSize, ModeKind};

/// The size of the extent and symlink area in bytes.
pub const BLOCK_FIELD_SIZE: usize = 60;

const OFF_MODE: usize = 0x00;
const OFF_UID_LO: usize = 0x02;
const OFF_SIZE_LO: usize = 0x04;
const OFF_ATIME: usize = 0x08;
const OFF_CTIME: usize = 0x0C;
const OFF_MTIME: usize = 0x10;
const OFF_DTIME: usize = 0x14;
const OFF_GID_LO: usize = 0x18;
const OFF_LINKS_COUNT: usize = 0x1A;
const OFF_BLOCKS_COUNT_LO: usize = 0x1C;
const OFF_FLAGS: usize = 0x20;
const OFF_BLOCK: usize = 0x28;
const OFF_GENERATION: usize = 0x64;
const OFF_XATTR_BLOCK_LO: usize = 0x68;
const OFF_SIZE_HI: usize = 0x6C;
const OFF_BLOCKS_COUNT_HI: usize = 0x74;
const OFF_XATTR_BLOCK_HI: usize = 0x76;
const OFF_UID_HI: usize = 0x78;
const OFF_GID_HI: usize = 0x7A;
const OFF_EXTRA_ISIZE: usize = 0x80;
const OFF_CTIME_EXTRA: usize = 0x84;
const OFF_MTIME_EXTRA: usize = 0x88;
const OFF_ATIME_EXTRA: usize = 0x8C;
pub(crate) const XATTR_AREA_OFFSET: usize = 160;

/// The magic value at the start of one inline xattr area.
pub(crate) const INLINE_XATTR_MAGIC: u32 = 0xEA02_0000;

/// The xattr name index of the system namespace.
pub(crate) const XATTR_INDEX_SYSTEM: u8 = 7;

/// One inode as on-disk bytes.
///
/// The byte length is the inode size.
/// Getters decode the kernel offsets.
/// Setters encode the kernel offsets.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Inode {
    bytes: Vec<u8>,
}

impl Inode {
    /// Create a zeroed inode with one supported size.
    #[must_use]
    pub fn new(inode_size: InodeSize) -> Self {
        Self {
            bytes: vec![0; usize::from(inode_size.bytes())],
        }
    }

    /// Parse one inode from a supported inode-size buffer.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::InvalidInodeSize`] when the length is not a
    /// supported inode size.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if InodeSize::from_length(bytes.len()).is_none() {
            return Err(ParseError::InvalidInodeSize(bytes.len()));
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    /// Return the inode as on-disk bytes.
    ///
    /// The result borrows the inode storage. The name `as_bytes`
    /// signals the borrowed, low-cost form.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Return the inode size in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Return true when the inode size is zero bytes.
    ///
    /// A constructed inode always returns false.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Return the mode with file type and permission bits.
    #[must_use]
    pub fn mode(&self) -> u16 {
        read_u16(&self.bytes, OFF_MODE)
    }

    /// Set the mode with file type and permission bits.
    pub fn set_mode(&mut self, value: u16) {
        write_u16(&mut self.bytes, OFF_MODE, value);
    }

    /// Return the file kind named by the mode type bits.
    #[must_use]
    pub fn mode_kind(&self) -> ModeKind {
        ModeKind::from_mode(self.mode())
    }

    /// Return true when the mode names a directory.
    #[must_use]
    pub fn is_directory(&self) -> bool {
        self.mode_kind() == ModeKind::Directory
    }

    /// Return true when the mode names a regular file.
    #[must_use]
    pub fn is_regular_file(&self) -> bool {
        self.mode_kind() == ModeKind::RegularFile
    }

    /// Return true when the mode names a symbolic link.
    #[must_use]
    pub fn is_symbolic_link(&self) -> bool {
        self.mode_kind() == ModeKind::SymbolicLink
    }

    /// Return the full user identifier.
    #[must_use]
    pub fn uid(&self) -> u32 {
        u32::from(read_u16(&self.bytes, OFF_UID_LO))
            | (u32::from(read_u16(&self.bytes, OFF_UID_HI)) << 16)
    }

    /// Set the full user identifier.
    pub fn set_uid(&mut self, value: u32) {
        write_u16(&mut self.bytes, OFF_UID_LO, value as u16);
        write_u16(&mut self.bytes, OFF_UID_HI, (value >> 16) as u16);
    }

    /// Return the low 32 bits of the size.
    #[must_use]
    pub fn size_lo(&self) -> u32 {
        read_u32(&self.bytes, OFF_SIZE_LO)
    }

    /// Set the low 32 bits of the size.
    pub fn set_size_lo(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_SIZE_LO, value);
    }

    /// Return the high 32 bits of the size for a regular file.
    #[must_use]
    pub fn size_hi(&self) -> u32 {
        read_u32(&self.bytes, OFF_SIZE_HI)
    }

    /// Set the high 32 bits of the size for a regular file.
    pub fn set_size_hi(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_SIZE_HI, value);
    }

    /// Return the full size.
    ///
    /// A regular file combines the low and high parts.
    /// Each other file type returns the low part only.
    #[must_use]
    pub fn size(&self) -> u64 {
        u64::from(self.size_lo())
            + if self.is_regular_file() {
                u64::from(self.size_hi()) << 32
            } else {
                0
            }
    }

    /// Set the full size for a regular file.
    pub fn set_size(&mut self, value: u64) {
        write_u32(&mut self.bytes, OFF_SIZE_LO, value as u32);
        write_u32(&mut self.bytes, OFF_SIZE_HI, (value >> 32) as u32);
    }

    /// Return the access time as stored seconds.
    #[must_use]
    pub fn atime(&self) -> u32 {
        read_u32(&self.bytes, OFF_ATIME)
    }

    /// Set the access time as stored seconds.
    pub fn set_atime(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_ATIME, value);
    }

    /// Return the change time as stored seconds.
    #[must_use]
    pub fn ctime(&self) -> u32 {
        read_u32(&self.bytes, OFF_CTIME)
    }

    /// Set the change time as stored seconds.
    pub fn set_ctime(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_CTIME, value);
    }

    /// Return the modification time as stored seconds.
    #[must_use]
    pub fn mtime(&self) -> u32 {
        read_u32(&self.bytes, OFF_MTIME)
    }

    /// Set the modification time as stored seconds.
    pub fn set_mtime(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_MTIME, value);
    }

    /// Return the deletion time as stored seconds.
    #[must_use]
    pub fn dtime(&self) -> u32 {
        read_u32(&self.bytes, OFF_DTIME)
    }

    /// Set the deletion time as stored seconds.
    pub fn set_dtime(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_DTIME, value);
    }

    /// Return the full group identifier.
    #[must_use]
    pub fn gid(&self) -> u32 {
        u32::from(read_u16(&self.bytes, OFF_GID_LO))
            | (u32::from(read_u16(&self.bytes, OFF_GID_HI)) << 16)
    }

    /// Set the full group identifier.
    pub fn set_gid(&mut self, value: u32) {
        write_u16(&mut self.bytes, OFF_GID_LO, value as u16);
        write_u16(&mut self.bytes, OFF_GID_HI, (value >> 16) as u16);
    }

    /// Return the hard link count.
    #[must_use]
    pub fn links_count(&self) -> u16 {
        read_u16(&self.bytes, OFF_LINKS_COUNT)
    }

    /// Set the hard link count.
    pub fn set_links_count(&mut self, value: u16) {
        write_u16(&mut self.bytes, OFF_LINKS_COUNT, value);
    }

    /// Return the stored block count.
    ///
    /// The getter always combines the high half into the stored count.
    /// The unit is 512 bytes.
    #[must_use]
    pub fn blocks_count(&self) -> u64 {
        u64::from(read_u32(&self.bytes, OFF_BLOCKS_COUNT_LO))
            | (u64::from(read_u16(&self.bytes, OFF_BLOCKS_COUNT_HI)) << 32)
    }

    /// Set the stored block count after checking the 48-bit range.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::BlocksCountTooLarge`] when the value does
    /// not fit in 48 bits.
    pub fn try_set_blocks_count(&mut self, value: u64) -> Result<()> {
        if value >> 48 != 0 {
            return Err(ParseError::BlocksCountTooLarge(value));
        }
        self.set_blocks_count_unchecked(value);
        Ok(())
    }

    /// Set the stored block count from a raw value without checking.
    ///
    /// This is an unchecked on-disk setter. The value is truncated to
    /// the low 48 bits. Prefer [`Inode::try_set_blocks_count`] for
    /// values that come from a caller.
    pub fn set_blocks_count_unchecked(&mut self, value: u64) {
        write_u32(&mut self.bytes, OFF_BLOCKS_COUNT_LO, value as u32);
        write_u16(&mut self.bytes, OFF_BLOCKS_COUNT_HI, (value >> 32) as u16);
    }

    /// Return the inode flags.
    #[must_use]
    pub fn flags(&self) -> u32 {
        read_u32(&self.bytes, OFF_FLAGS)
    }

    /// Set the inode flags.
    pub fn set_flags(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_FLAGS, value);
    }

    /// Return the 60-byte extent or symlink area.
    #[must_use]
    pub fn block(&self) -> &[u8] {
        &self.bytes[OFF_BLOCK..OFF_BLOCK + BLOCK_FIELD_SIZE]
    }

    /// Return the mutable 60-byte extent or symlink area.
    #[must_use]
    pub fn block_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[OFF_BLOCK..OFF_BLOCK + BLOCK_FIELD_SIZE]
    }

    /// Return the generation number.
    #[must_use]
    pub fn generation(&self) -> u32 {
        read_u32(&self.bytes, OFF_GENERATION)
    }

    /// Set the generation number.
    pub fn set_generation(&mut self, value: u32) {
        write_u32(&mut self.bytes, OFF_GENERATION, value);
    }

    /// Return the extended attribute block number.
    #[must_use]
    pub fn xattr_block(&self) -> u64 {
        u64::from(read_u32(&self.bytes, OFF_XATTR_BLOCK_LO))
            | (u64::from(read_u16(&self.bytes, OFF_XATTR_BLOCK_HI)) << 32)
    }

    /// Set the extended attribute block number after checking the
    /// 48-bit range.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::BlockNumberTooLarge`] when the value does
    /// not fit in 48 bits.
    pub fn try_set_xattr_block(&mut self, value: u64) -> Result<()> {
        if value >> 48 != 0 {
            return Err(ParseError::BlockNumberTooLarge(value));
        }
        self.set_xattr_block_unchecked(value);
        Ok(())
    }

    /// Set the extended attribute block number from a raw value
    /// without checking.
    ///
    /// This is an unchecked on-disk setter. The value is truncated to
    /// the low 48 bits. Prefer [`Inode::try_set_xattr_block`] for
    /// values that come from a caller.
    pub fn set_xattr_block_unchecked(&mut self, value: u64) {
        write_u32(&mut self.bytes, OFF_XATTR_BLOCK_LO, value as u32);
        write_u16(&mut self.bytes, OFF_XATTR_BLOCK_HI, (value >> 32) as u16);
    }

    /// Return the extra field size.
    ///
    /// A 128-byte inode has no extra field and returns `None`.
    #[must_use]
    pub fn extra_isize(&self) -> Option<u16> {
        (self.bytes.len() > 128).then(|| read_u16(&self.bytes, OFF_EXTRA_ISIZE))
    }

    /// Set the extra field size.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::ExtraFieldNotPresent`] for a 128-byte
    /// inode, which has no extra field.
    pub fn try_set_extra_isize(&mut self, value: u16) -> Result<()> {
        if self.bytes.len() <= 128 {
            return Err(ParseError::ExtraFieldNotPresent);
        }
        write_u16(&mut self.bytes, OFF_EXTRA_ISIZE, value);
        Ok(())
    }

    /// Return true when the extra field area covers one field end.
    ///
    /// The end value is the field end offset minus byte 128.
    fn extra_present(&self, end: u16) -> bool {
        self.extra_isize().is_some_and(|extra| extra >= end)
    }

    /// Return the access time extra field.
    ///
    /// The getter returns `None` when `extra_isize` does not cover
    /// the field.
    #[must_use]
    pub fn atime_extra(&self) -> Option<u32> {
        self.extra_present(16)
            .then(|| read_u32(&self.bytes, OFF_ATIME_EXTRA))
    }

    /// Set the access time extra field.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::ExtraFieldNotPresent`] when `extra_isize`
    /// does not cover the field.
    pub fn try_set_atime_extra(&mut self, value: u32) -> Result<()> {
        if !self.extra_present(16) {
            return Err(ParseError::ExtraFieldNotPresent);
        }
        write_u32(&mut self.bytes, OFF_ATIME_EXTRA, value);
        Ok(())
    }

    /// Return the modification time extra field.
    ///
    /// The getter returns `None` when `extra_isize` does not cover
    /// the field.
    #[must_use]
    pub fn mtime_extra(&self) -> Option<u32> {
        self.extra_present(12)
            .then(|| read_u32(&self.bytes, OFF_MTIME_EXTRA))
    }

    /// Set the modification time extra field.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::ExtraFieldNotPresent`] when `extra_isize`
    /// does not cover the field.
    pub fn try_set_mtime_extra(&mut self, value: u32) -> Result<()> {
        if !self.extra_present(12) {
            return Err(ParseError::ExtraFieldNotPresent);
        }
        write_u32(&mut self.bytes, OFF_MTIME_EXTRA, value);
        Ok(())
    }

    /// Return the change time extra field.
    ///
    /// The getter returns `None` when `extra_isize` does not cover
    /// the field.
    #[must_use]
    pub fn ctime_extra(&self) -> Option<u32> {
        self.extra_present(8)
            .then(|| read_u32(&self.bytes, OFF_CTIME_EXTRA))
    }

    /// Set the change time extra field.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::ExtraFieldNotPresent`] when `extra_isize`
    /// does not cover the field.
    pub fn try_set_ctime_extra(&mut self, value: u32) -> Result<()> {
        if !self.extra_present(8) {
            return Err(ParseError::ExtraFieldNotPresent);
        }
        write_u32(&mut self.bytes, OFF_CTIME_EXTRA, value);
        Ok(())
    }

    /// Return the mutable inline extended attribute area.
    ///
    /// A 128-byte inode returns an empty slice.
    pub(crate) fn xattr_area_mut(&mut self) -> &mut [u8] {
        if self.bytes.len() > 128 {
            &mut self.bytes[XATTR_AREA_OFFSET..]
        } else {
            &mut []
        }
    }
}

/// One timestamp encoded for the stored seconds and extra fields.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub struct EncodedExtraTime {
    /// The stored seconds field.
    pub raw_seconds: u32,
    /// The extra field with epoch bits and nanoseconds.
    pub extra: u32,
}

/// One timestamp decoded from the stored seconds and extra fields.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub struct ExtraTime {
    /// The time in seconds since the Unix epoch.
    pub seconds: i64,
    /// The time in nanoseconds within the second, as stored.
    pub nanos: u32,
}

/// The smallest representable timestamp in seconds.
const EXTRA_TIME_MIN_SECONDS: i64 = -2_147_483_648;

/// The largest representable timestamp in seconds.
const EXTRA_TIME_MAX_SECONDS: i64 = 15_032_385_535;

/// Encode one timestamp into stored seconds and an extra field.
///
/// The extra field holds epoch bits and nanoseconds.
///
/// # Errors
///
/// Returns [`ParseError::TimestampOutOfRange`] when the seconds are
/// outside the representable range. Returns [`ParseError::InvalidNanos`]
/// when the nanoseconds exceed 999999999.
pub fn encode_extra_time(seconds: i64, nanos: u32) -> Result<EncodedExtraTime> {
    if !(EXTRA_TIME_MIN_SECONDS..=EXTRA_TIME_MAX_SECONDS).contains(&seconds) {
        return Err(ParseError::TimestampOutOfRange(seconds));
    }
    if nanos > 999_999_999 {
        return Err(ParseError::InvalidNanos(nanos));
    }
    let raw = seconds as u32;
    let delta = seconds.saturating_sub(i64::from(seconds as i32));
    let epoch = ((delta >> 32) as u32) & 3;
    let extra = epoch | (nanos << 2);
    Ok(EncodedExtraTime {
        raw_seconds: raw,
        extra,
    })
}

/// Decode one timestamp from stored seconds and an extra field.
///
/// Nanoseconds above 999999999 are returned as stored.
#[must_use]
pub fn decode_extra_time(raw: u32, extra: u32) -> ExtraTime {
    let seconds = i64::from(raw as i32) + (((extra & 3) as i64) << 32);
    ExtraTime {
        seconds,
        nanos: extra >> 2,
    }
}

impl TryFrom<&[u8]> for Inode {
    type Error = ParseError;

    fn try_from(bytes: &[u8]) -> std::result::Result<Self, Self::Error> {
        Self::from_bytes(bytes)
    }
}
