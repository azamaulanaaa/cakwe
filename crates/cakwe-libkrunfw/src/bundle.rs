//! Bundle a guest kernel image for libkrunfw.
//!
//! The bundler writes two outputs.
//! The `blob.bin` output holds the contiguous kernel image.
//! The `meta.h` output holds the load and entry addresses as C defines.
//! `krunfw_get_kernel` reports those addresses.
//!
//! x86_64 uses an ELF `vmlinux`.
//! arm64 uses the raw `Image` at load address `0x80000000`.
//! The page size is a caller argument.
//! Linux and macOS guests use 64 KiB pages.
//! Windows guests use 4 KiB pages.

use crate::builder::Rebuild;
use crate::cli::{print_bundled, print_cached_bundle};
use crate::fsutil::{Stage, stage_stamp};
use crate::target::Target;
use crate::{DriverError, MAX_BUNDLE_INPUT_BYTES};
use cakwe_clang::fsutil::{
    FsError, path_exists, read_file_limited, sha256_file_hex, stamp_first_line_matches,
    stamp_second_line_matches, write_atomic, write_stamp_atomic,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The kernel bundle format.
///
/// The config `format` values are `elf` and `raw`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BundleFormat {
    /// An ELF64 x86_64 `vmlinux` file.
    #[default]
    Elf,
    /// A raw arm64 `Image` file.
    Raw,
}

impl BundleFormat {
    /// Return the stable format name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Elf => "elf",
            Self::Raw => "raw",
        }
    }

    /// Read one format name.
    ///
    /// The function returns `None` for a name outside the subset.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "elf" => Some(Self::Elf),
            "raw" => Some(Self::Raw),
            _ => None,
        }
    }
}

/// One error of the kernel bundler.
#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    /// The bundle format text is not elf or raw.
    #[error(
        "the bundle format `{value}` is not elf or raw. \
         Pass elf or raw as the bundle format."
    )]
    BundleBadFormat {
        /// The format text that the bundler does not know.
        value: String,
    },
    /// The bundle page size is not a power of two of at least 4096.
    #[error(
        "the page size `{page_size}` is not a power of two of at least 4096. \
         Pass a power-of-two page size of at least 4096."
    )]
    BundleBadPageSize {
        /// The page size value.
        page_size: u64,
    },
    /// The bundle input is empty.
    #[error("the bundle input is empty")]
    BundleEmptyInput,
    /// The bundle input is not a 64-bit little-endian ELF file.
    #[error("the kernel image is not an elf64 little-endian file")]
    BundleNotElf64LittleEndian,
    /// The bundle input ELF file is not an x86_64 file.
    #[error("the kernel image is not an x86_64 elf file (machine `{machine}`)")]
    BundleNotX86_64 {
        /// The ELF machine value.
        machine: u16,
    },
    /// The bundle input ELF file has a bad program header table.
    #[error("the kernel image has a bad elf program header")]
    BundleBadProgramHeader,
    /// The bundle input ELF file has a bad load segment.
    #[error("the kernel image has a bad elf load segment")]
    BundleBadSegment,
    /// The bundle input ELF file has no load segments.
    #[error("the kernel image has no load segments")]
    BundleNoLoadSegments,
    /// The bundle input ELF entry address is outside the load image.
    #[error("the kernel image entry address is outside the load image")]
    BundleBadEntryAddress,
    /// The bundle reads a file that exceeds the size limit.
    #[error("the file `{path}` exceeds the size limit of 512 MiB")]
    BundleInputTooLarge {
        /// The file that exceeds the size limit.
        path: PathBuf,
    },
}

impl BundleError {
    /// Return the stable error name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::BundleBadFormat { .. } => "BadFormat",
            Self::BundleBadPageSize { .. } => "BadPageSize",
            Self::BundleEmptyInput => "EmptyInput",
            Self::BundleNotElf64LittleEndian => "NotElf64LittleEndian",
            Self::BundleNotX86_64 { .. } => "NotX86_64",
            Self::BundleBadProgramHeader => "BadProgramHeader",
            Self::BundleBadSegment => "BadSegment",
            Self::BundleNoLoadSegments => "NoLoadSegments",
            Self::BundleBadEntryAddress => "BadEntryAddress",
            Self::BundleInputTooLarge { .. } => "InputTooLarge",
        }
    }
}

const _: () = {
    const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<BundleError>();
};

/// The load address of a raw arm64 `Image`.
const RAW_LOAD_ADDRESS: u64 = 0x8000_0000;
/// The minimum bundle page size in bytes.
const MIN_PAGE_SIZE: u64 = 4096;

/// The output of one bundle run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleOutput {
    /// The contiguous kernel image bytes.
    pub blob: Vec<u8>,
    /// The load address of the image.
    pub load: u64,
    /// The entry address of the image.
    pub entry: u64,
}

impl BundleOutput {
    /// Return the image size in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.blob.len() as u64
    }

    /// Return the report line for one bundle run.
    pub fn report_line(&self) -> String {
        format!(
            "load=0x{:x} entry=0x{:x} size={}",
            self.load,
            self.entry,
            self.size()
        )
    }

    /// Return the `meta.h` file text.
    #[must_use]
    pub fn meta_text(&self) -> String {
        format!(
            "#define KRUNFW_LOAD 0x{:x}ULL\n#define KRUNFW_ENTRY 0x{:x}ULL\n",
            self.load, self.entry
        )
    }
}

/// Read one bundle format name.
///
/// # Errors
///
/// The function returns `BundleBadFormat` for a name outside the subset.
pub fn parse_format(value: &str) -> Result<BundleFormat, BundleError> {
    BundleFormat::from_name(value).ok_or_else(|| BundleError::BundleBadFormat {
        value: value.to_owned(),
    })
}

/// Bundle one kernel image in memory.
///
/// # Errors
///
/// The function returns `BundleBadPageSize` for a bad page size.
/// The function returns `BundleEmptyInput` for an empty image.
/// The function returns an ELF error for a bad ELF image.
pub fn bundle(
    data: &[u8],
    page_size: u64,
    format: BundleFormat,
) -> Result<BundleOutput, BundleError> {
    if page_size < MIN_PAGE_SIZE || !page_size.is_power_of_two() {
        return Err(BundleError::BundleBadPageSize { page_size });
    }
    if data.is_empty() {
        return Err(BundleError::BundleEmptyInput);
    }
    match format {
        BundleFormat::Raw => bundle_raw(data, page_size),
        BundleFormat::Elf => bundle_elf(data, page_size),
    }
}

/// The default bundle page size, in bytes.
const DEFAULT_PAGE_SIZE: u64 = 65536;

/// The builder of one [`Bundler`].
///
/// The format defaults to ELF.
/// The page size defaults to 65536 bytes.
/// The input name defaults to empty. The input name enters the bundle
/// stamp only. The kernel stage reads the image from the kernel tree.
/// Each setter consumes the builder and returns it.
/// The last call to one setter wins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundlerBuilder {
    format: BundleFormat,
    page_size: u64,
    input: String,
}

impl Default for BundlerBuilder {
    fn default() -> Self {
        Self {
            format: BundleFormat::Elf,
            page_size: DEFAULT_PAGE_SIZE,
            input: String::new(),
        }
    }
}

impl BundlerBuilder {
    /// Build a bundler builder with the default format and page size.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the bundle format.
    ///
    /// The default is ELF.
    /// The last call wins.
    #[must_use]
    pub fn format(mut self, format: BundleFormat) -> Self {
        self.format = format;
        self
    }

    /// Set the guest page size in bytes.
    ///
    /// The default is 65536 bytes.
    /// The last call wins.
    #[must_use]
    pub fn page_size(mut self, page_size: u64) -> Self {
        self.page_size = page_size;
        self
    }

    /// Set the bundle input path name.
    ///
    /// The default is empty.
    /// The name enters the bundle stamp canonical text only.
    /// The last call wins.
    #[must_use]
    pub fn input(mut self, input: impl Into<String>) -> Self {
        self.input = input.into();
        self
    }

    /// Build the bundler.
    ///
    /// The function rejects a page size below 4096 bytes.
    /// The function rejects a page size that is not a power of two.
    ///
    /// # Errors
    ///
    /// The function returns `BundleBadPageSize` for a bad page size.
    pub fn build(self) -> Result<Bundler, BundleError> {
        if self.page_size < MIN_PAGE_SIZE || !self.page_size.is_power_of_two() {
            return Err(BundleError::BundleBadPageSize {
                page_size: self.page_size,
            });
        }
        Ok(Bundler {
            format: self.format,
            page_size: self.page_size,
            input: self.input,
        })
    }
}

/// One kernel image bundler with fixed settings.
///
/// The bundler holds the format, the page size, and the input name.
/// Each method takes the image bytes or the stage paths it needs.
/// This type reads no driver config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundler {
    format: BundleFormat,
    page_size: u64,
    input: String,
}

impl Bundler {
    /// Return the bundle format.
    #[must_use]
    pub const fn format(&self) -> BundleFormat {
        self.format
    }

    /// Return the guest page size in bytes.
    #[must_use]
    pub const fn page_size(&self) -> u64 {
        self.page_size
    }

    /// Return the bundle input path name.
    #[must_use]
    pub fn input(&self) -> &str {
        &self.input
    }

    /// Bundle one kernel image in memory.
    ///
    /// # Errors
    ///
    /// The function returns `BundleBadPageSize` for a bad page size.
    /// The function returns `BundleEmptyInput` for an empty image.
    /// The function returns an ELF error for a bad ELF image.
    pub fn bundle(&self, data: &[u8]) -> Result<BundleOutput, BundleError> {
        bundle(data, self.page_size, self.format)
    }

    /// Run the bundle stage with caching.
    ///
    /// The function returns the bundle stamp text.
    /// The function reuses `blob.bin` and `meta.h` on a stamp match.
    /// The function bundles the preserved kernel image on a miss.
    /// The preserved kernel image sits at `kernel-image` in `out_dir`.
    ///
    /// # Errors
    ///
    /// The function returns the error of the first failed step.
    pub fn run_stage(
        &self,
        driver_dir: &Path,
        out_dir: &Path,
        target: Target,
        artifact_sha: &str,
        rebuild: Rebuild,
    ) -> Result<String, DriverError> {
        let kernel_artifact = out_dir.join("kernel-image");
        let blob = out_dir.join("blob.bin");
        let meta = out_dir.join("meta.h");
        let bundle_stamp_path = out_dir.join(".bundle-stamp");
        let bundle_stamp = stage_stamp(
            driver_dir,
            Stage::Bundle,
            &bundle_stamp_parts(artifact_sha, target, self)?,
        )?;

        let bundle_cached = !rebuild.is_force()
            && stamp_first_line_matches(&bundle_stamp_path, &bundle_stamp)
            && path_exists(&blob)
            && path_exists(&meta)
            && sha256_file_hex(&blob)
                .is_ok_and(|actual| stamp_second_line_matches(&bundle_stamp_path, &actual));

        if bundle_cached {
            print_cached_bundle(&blob);
            return Ok(bundle_stamp);
        }

        let too_large = BundleError::BundleInputTooLarge {
            path: kernel_artifact.clone(),
        };
        if std::fs::metadata(&kernel_artifact)
            .map_err(|source| FsError::ReadFile {
                path: kernel_artifact.clone(),
                source,
            })?
            .len()
            > MAX_BUNDLE_INPUT_BYTES
        {
            return Err(too_large.into());
        }
        let data = read_file_limited(&kernel_artifact, MAX_BUNDLE_INPUT_BYTES)?;
        let output = self.bundle(&data)?;
        write_atomic(&blob, &output.blob)?;
        write_atomic(&meta, output.meta_text().as_bytes())?;
        print_bundled(&output.report_line());

        let blob_sha = sha256_file_hex(&blob)?;
        write_stamp_atomic(&bundle_stamp_path, &format!("{bundle_stamp}\n{blob_sha}\n"))?;
        Ok(bundle_stamp)
    }
}

/// The bundle stamp section of one bundler.
///
/// Field order is the canonical order.
/// The text matches the old bundle config section text.
#[derive(Serialize)]
struct BundleStampSection<'a> {
    format: BundleFormat,
    input: &'a str,
    page_size: u64,
}

/// Return the extra stamp parts of the bundle stage, in stamp order.
///
/// The parts hold the artifact hash, the target tag, and the
/// canonical bundle section.
/// The bundle section holds the format, the input path, and the page size.
///
/// # Errors
///
/// The function returns the config error of a failed serialization.
pub fn bundle_stamp_parts(
    artifact_sha: &str,
    target: Target,
    bundler: &Bundler,
) -> Result<Vec<String>, DriverError> {
    let section = BundleStampSection {
        format: bundler.format,
        input: &bundler.input,
        page_size: bundler.page_size,
    };
    let canonical = serde_json::to_vec(&section).map_err(|error| {
        crate::config::ConfigError::InvalidConfig {
            path: PathBuf::from("<snapshot>"),
            detail: format!("cannot serialize the bundle section: {error}"),
        }
    })?;
    Ok(vec![
        artifact_sha.to_owned(),
        target.name().to_owned(),
        String::from_utf8_lossy(&canonical).into_owned(),
    ])
}

/// Bundle a raw arm64 `Image`.
///
/// The function copies the bytes to the load address.
/// The function pads the copy to a page boundary.
fn bundle_raw(data: &[u8], page: u64) -> Result<BundleOutput, BundleError> {
    let size = round_up(data.len() as u64, page);
    let size = usize::try_from(size).map_err(|_| BundleError::BundleBadSegment)?;
    let mut blob = vec![0u8; size];
    blob[..data.len()].copy_from_slice(data);
    Ok(BundleOutput {
        blob,
        load: RAW_LOAD_ADDRESS,
        entry: RAW_LOAD_ADDRESS,
    })
}

/// Bundle an ELF64 x86_64 `vmlinux`.
///
/// The function flattens the PT_LOAD segments into one image.
fn bundle_elf(data: &[u8], page: u64) -> Result<BundleOutput, BundleError> {
    if data.len() < 64 || &data[0..4] != b"\x7fELF" || data[4] != 2 || data[5] != 1 {
        return Err(BundleError::BundleNotElf64LittleEndian);
    }
    let machine = read_u16(data, 18)?;
    if machine != 62 {
        return Err(BundleError::BundleNotX86_64 { machine });
    }

    let entry_addr = read_u64(data, 24)?;
    let phoff = read_u64(data, 32)?;
    let phentsize = u64::from(read_u16(data, 54)?);
    let phnum = u64::from(read_u16(data, 56)?);
    let data_len = data.len() as u64;

    if phentsize < 56 || phoff > data_len {
        return Err(BundleError::BundleBadProgramHeader);
    }
    if phnum > (data_len - phoff) / phentsize {
        return Err(BundleError::BundleBadProgramHeader);
    }

    let mut found = false;
    let mut load_addr: u64 = 0;
    let mut end_addr: u64 = 0;

    for index in 0..phnum {
        let Some(segment) = load_segment(data, phoff, phentsize, index) else {
            continue;
        };
        let segment = segment?;
        if !segment_fits(data_len, segment.offset, segment.filesz) {
            return Err(BundleError::BundleBadSegment);
        }
        if !found {
            load_addr = segment.paddr;
            found = true;
        } else if segment.paddr < load_addr {
            return Err(BundleError::BundleBadSegment);
        }
        if segment.filesz > u64::MAX - segment.paddr {
            return Err(BundleError::BundleBadSegment);
        }
        if segment.paddr + segment.filesz > end_addr {
            end_addr = segment.paddr + segment.filesz;
        }
    }
    if !found {
        return Err(BundleError::BundleNoLoadSegments);
    }

    let size = round_up(end_addr - load_addr, page);
    let image_end = load_addr
        .checked_add(size)
        .ok_or(BundleError::BundleBadEntryAddress)?;
    if entry_addr < load_addr || entry_addr >= image_end {
        return Err(BundleError::BundleBadEntryAddress);
    }
    let size_usize = usize::try_from(size).map_err(|_| BundleError::BundleBadSegment)?;
    let mut blob = vec![0u8; size_usize];

    for index in 0..phnum {
        let Some(segment) = load_segment(data, phoff, phentsize, index) else {
            continue;
        };
        let segment = segment?;
        if !segment_fits(data_len, segment.offset, segment.filesz) {
            return Err(BundleError::BundleBadSegment);
        }
        if segment.paddr < load_addr {
            return Err(BundleError::BundleBadSegment);
        }
        let start = usize::try_from(segment.offset).map_err(|_| BundleError::BundleBadSegment)?;
        let count = usize::try_from(segment.filesz).map_err(|_| BundleError::BundleBadSegment)?;
        let dst = usize::try_from(segment.paddr - load_addr)
            .map_err(|_| BundleError::BundleBadSegment)?;
        if dst > blob.len() || count > blob.len() - dst {
            return Err(BundleError::BundleBadSegment);
        }
        blob[dst..dst + count].copy_from_slice(&data[start..start + count]);
    }

    Ok(BundleOutput {
        blob,
        load: load_addr,
        entry: entry_addr,
    })
}

/// One PT_LOAD segment of an ELF64 file.
struct LoadSegment {
    offset: u64,
    paddr: u64,
    filesz: u64,
}

/// Return the PT_LOAD segment at `index`, if the entry is a load segment.
///
/// The function returns `None` for a non-load entry.
/// The function returns `BundleBadProgramHeader` for a short read.
fn load_segment(
    data: &[u8],
    phoff: u64,
    phentsize: u64,
    index: u64,
) -> Option<Result<LoadSegment, BundleError>> {
    let base = phoff.checked_add(index.checked_mul(phentsize)?);
    let base = usize::try_from(base?).ok()?;
    let header = data.get(base..base.checked_add(56)?)?;
    let p_type = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    if p_type != 1 {
        return None;
    }
    let read = |at: usize| -> Result<u64, BundleError> {
        let bytes: [u8; 8] = header[at..at + 8]
            .try_into()
            .map_err(|_| BundleError::BundleBadProgramHeader)?;
        Ok(u64::from_le_bytes(bytes))
    };
    Some((|| {
        Ok(LoadSegment {
            offset: read(8)?,
            paddr: read(24)?,
            filesz: read(32)?,
        })
    })())
}

/// Return `true` when a segment fits in the input data.
fn segment_fits(data_len: u64, offset: u64, size: u64) -> bool {
    offset <= data_len && size <= data_len - offset
}

/// Round `value` up to a multiple of `page`.
fn round_up(value: u64, page: u64) -> u64 {
    value.div_ceil(page) * page
}

/// Read one little-endian 16-bit field.
fn read_u16(data: &[u8], offset: usize) -> Result<u16, BundleError> {
    let bytes: [u8; 2] = data
        .get(offset..offset + 2)
        .and_then(|slice| <[u8; 2]>::try_from(slice).ok())
        .ok_or(BundleError::BundleBadProgramHeader)?;
    Ok(u16::from_le_bytes(bytes))
}

/// Read one little-endian 64-bit field.
fn read_u64(data: &[u8], offset: usize) -> Result<u64, BundleError> {
    let bytes: [u8; 8] = data
        .get(offset..offset + 8)
        .and_then(|slice| <[u8; 8]>::try_from(slice).ok())
        .ok_or(BundleError::BundleBadProgramHeader)?;
    Ok(u64::from_le_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::{BundleError, BundleFormat, bundle, parse_format};
    use std::path::PathBuf;

    type TestResult<T> = Result<T, BundleError>;

    /// Build a minimal ELF64 x86_64 file with the given load segments.
    ///
    /// Each segment row holds (paddr, file bytes).
    /// Segment data starts right after the program headers.
    fn synthetic_elf(entry: u64, segments: &[(u64, &[u8])]) -> Vec<u8> {
        let phnum = segments.len();
        let data_start = 64 + 56 * phnum;
        let total: usize = segments.iter().map(|(_, bytes)| bytes.len()).sum();
        let mut buf = vec![0u8; data_start + total];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[18..20].copy_from_slice(&62u16.to_le_bytes());
        buf[24..32].copy_from_slice(&entry.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());
        let mut offset = data_start;
        for (index, (paddr, bytes)) in segments.iter().enumerate() {
            let base = 64 + 56 * index;
            buf[base..base + 4].copy_from_slice(&1u32.to_le_bytes());
            buf[base + 8..base + 16].copy_from_slice(&(offset as u64).to_le_bytes());
            buf[base + 24..base + 32].copy_from_slice(&paddr.to_le_bytes());
            buf[base + 32..base + 40].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
            buf[offset..offset + bytes.len()].copy_from_slice(bytes);
            offset += bytes.len();
        }
        buf
    }

    #[test]
    fn raw_bundle_copies_the_image_to_the_load_address() -> TestResult<()> {
        let output = bundle(b"abc", 4096, BundleFormat::Raw)?;
        assert_eq!(output.load, 0x8000_0000);
        assert_eq!(output.entry, 0x8000_0000);
        assert_eq!(output.size(), 4096);
        assert_eq!(&output.blob[0..3], b"abc");
        assert!(output.blob[3..].iter().all(|byte| *byte == 0));
        assert_eq!(
            output.meta_text(),
            "#define KRUNFW_LOAD 0x80000000ULL\n#define KRUNFW_ENTRY 0x80000000ULL\n"
        );
        assert_eq!(
            output.report_line(),
            "load=0x80000000 entry=0x80000000 size=4096"
        );
        Ok(())
    }

    #[test]
    fn raw_bundle_rounds_the_size_up_to_a_page() -> TestResult<()> {
        let data = vec![7u8; 4097];
        let output = bundle(&data, 4096, BundleFormat::Raw)?;
        assert_eq!(output.size(), 8192);
        assert_eq!(output.blob[4096], 7);
        assert_eq!(output.blob[8191], 0);
        Ok(())
    }

    #[test]
    fn elf_bundle_flattens_one_load_segment() -> TestResult<()> {
        let image = synthetic_elf(0x100000, &[(0x100000, b"ABCD")]);
        let output = bundle(&image, 4096, BundleFormat::Elf)?;
        assert_eq!(output.load, 0x100000);
        assert_eq!(output.entry, 0x100000);
        assert_eq!(output.size(), 4096);
        assert_eq!(&output.blob[0..4], b"ABCD");
        assert!(output.blob[4..].iter().all(|byte| *byte == 0));
        assert_eq!(
            output.meta_text(),
            "#define KRUNFW_LOAD 0x100000ULL\n#define KRUNFW_ENTRY 0x100000ULL\n"
        );
        Ok(())
    }

    #[test]
    fn elf_bundle_places_later_segments_at_the_gap() -> TestResult<()> {
        let image = synthetic_elf(0x1000, &[(0x1000, b"AB"), (0x3000, b"CD")]);
        let output = bundle(&image, 4096, BundleFormat::Elf)?;
        assert_eq!(output.load, 0x1000);
        assert_eq!(output.size(), 0x3000);
        assert_eq!(&output.blob[0..2], b"AB");
        assert!(output.blob[2..0x2000].iter().all(|byte| *byte == 0));
        assert_eq!(&output.blob[0x2000..0x2002], b"CD");
        Ok(())
    }

    #[test]
    fn elf_bundle_rejects_a_bad_magic() {
        let result = bundle(b"not an elf file at all........", 4096, BundleFormat::Elf);
        assert!(matches!(
            result,
            Err(BundleError::BundleNotElf64LittleEndian)
        ));
    }

    #[test]
    fn elf_bundle_rejects_a_non_x86_64_machine() {
        let mut image = synthetic_elf(0x100000, &[(0x100000, b"ABCD")]);
        image[18..20].copy_from_slice(&183u16.to_le_bytes());
        let result = bundle(&image, 4096, BundleFormat::Elf);
        assert!(matches!(
            result,
            Err(BundleError::BundleNotX86_64 { machine: 183 })
        ));
    }

    #[test]
    fn elf_bundle_rejects_a_short_program_header_entry() {
        let mut image = synthetic_elf(0x100000, &[(0x100000, b"ABCD")]);
        image[54..56].copy_from_slice(&40u16.to_le_bytes());
        let result = bundle(&image, 4096, BundleFormat::Elf);
        assert!(matches!(result, Err(BundleError::BundleBadProgramHeader)));
    }

    #[test]
    fn elf_bundle_rejects_a_file_with_no_load_segments() {
        let mut image = synthetic_elf(0x100000, &[(0x100000, b"ABCD")]);
        image[64..68].copy_from_slice(&2u32.to_le_bytes());
        let result = bundle(&image, 4096, BundleFormat::Elf);
        assert!(matches!(result, Err(BundleError::BundleNoLoadSegments)));
    }

    #[test]
    fn elf_bundle_rejects_an_entry_outside_the_image() {
        let image = synthetic_elf(0x200000, &[(0x100000, b"ABCD")]);
        let result = bundle(&image, 4096, BundleFormat::Elf);
        assert!(matches!(result, Err(BundleError::BundleBadEntryAddress)));
    }

    #[test]
    fn elf_bundle_rejects_a_segment_past_the_end_of_the_file() {
        let mut image = synthetic_elf(0x100000, &[(0x100000, b"ABCD")]);
        image[96..104].copy_from_slice(&4096u64.to_le_bytes());
        let result = bundle(&image, 4096, BundleFormat::Elf);
        assert!(matches!(result, Err(BundleError::BundleBadSegment)));
    }

    #[test]
    fn elf_bundle_rejects_a_descending_load_address() {
        let image = synthetic_elf(0x3000, &[(0x3000, b"AB"), (0x1000, b"CD")]);
        let result = bundle(&image, 4096, BundleFormat::Elf);
        assert!(matches!(result, Err(BundleError::BundleBadSegment)));
    }

    #[test]
    fn bundle_rejects_an_empty_input() {
        let result = bundle(&[], 4096, BundleFormat::Raw);
        assert!(matches!(result, Err(BundleError::BundleEmptyInput)));
    }

    #[test]
    fn bundle_rejects_a_bad_page_size() {
        let small = bundle(b"abc", 1000, BundleFormat::Raw);
        assert!(matches!(
            small,
            Err(BundleError::BundleBadPageSize { page_size: 1000 })
        ));
        let zero = bundle(b"abc", 0, BundleFormat::Raw);
        assert!(matches!(
            zero,
            Err(BundleError::BundleBadPageSize { page_size: 0 })
        ));
        let odd = bundle(b"abc", 4097, BundleFormat::Raw);
        assert!(matches!(
            odd,
            Err(BundleError::BundleBadPageSize { page_size: 4097 })
        ));
    }

    #[test]
    fn parse_format_reads_elf_and_raw() -> TestResult<()> {
        assert_eq!(parse_format("elf")?, BundleFormat::Elf);
        assert_eq!(parse_format("raw")?, BundleFormat::Raw);
        let result = parse_format("zip");
        assert!(matches!(result, Err(BundleError::BundleBadFormat { .. })));
        Ok(())
    }

    #[test]
    fn bundler_builder_defaults_to_elf_and_64k_pages() -> TestResult<()> {
        use super::BundlerBuilder;
        let bundler = BundlerBuilder::new().build()?;
        assert_eq!(bundler.format(), BundleFormat::Elf);
        assert_eq!(bundler.page_size(), 65536);
        assert_eq!(bundler.input(), "");
        Ok(())
    }

    #[test]
    fn bundler_builder_setters_keep_the_last_call() -> TestResult<()> {
        use super::BundlerBuilder;
        let bundler = BundlerBuilder::new()
            .format(BundleFormat::Raw)
            .page_size(4096)
            .page_size(8192)
            .input("vmlinux")
            .build()?;
        assert_eq!(bundler.format(), BundleFormat::Raw);
        assert_eq!(bundler.page_size(), 8192);
        assert_eq!(bundler.input(), "vmlinux");
        let output = bundler.bundle(b"abc")?;
        assert_eq!(output.size(), 8192);
        Ok(())
    }

    #[test]
    fn bundler_builder_rejects_a_bad_page_size() {
        use super::BundlerBuilder;
        let result = BundlerBuilder::new().page_size(1000).build();
        assert!(result.is_err(), "a bad page size must fail");
        if let Err(error) = result {
            assert!(matches!(
                error,
                BundleError::BundleBadPageSize { page_size: 1000 }
            ));
        }
    }

    fn all_errors() -> Vec<BundleError> {
        vec![
            BundleError::BundleBadFormat {
                value: "zip".to_owned(),
            },
            BundleError::BundleBadPageSize { page_size: 1000 },
            BundleError::BundleEmptyInput,
            BundleError::BundleNotElf64LittleEndian,
            BundleError::BundleNotX86_64 { machine: 183 },
            BundleError::BundleBadProgramHeader,
            BundleError::BundleBadSegment,
            BundleError::BundleNoLoadSegments,
            BundleError::BundleBadEntryAddress,
            BundleError::BundleInputTooLarge {
                path: PathBuf::from("/tmp/kernel"),
            },
        ]
    }

    #[test]
    fn bundle_error_names_are_unique() {
        let errors = all_errors();
        for (index, error) in errors.iter().enumerate() {
            for earlier in &errors[..index] {
                assert_ne!(
                    error.name(),
                    earlier.name(),
                    "duplicate name {}",
                    error.name()
                );
            }
        }
    }

    #[test]
    fn bundle_error_messages_hold_no_semicolon() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message for {} holds a semicolon: {message}",
                error.name()
            );
        }
    }
}
