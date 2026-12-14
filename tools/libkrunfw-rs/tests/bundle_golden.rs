//! Golden byte tests for the kernel bundler.
//!
//! The expected SHA-256 values come from an independent Python
//! implementation of the bundler algorithm.
//! The values pin the blob bytes for a synthetic raw image and a
//! synthetic ELF image.

use cakwe_libkrunfw_driver::{BundleFormat, DriverError, bundle, sha256_hex};

#[test]
fn golden_raw_image_blob_bytes() -> Result<(), DriverError> {
    let data: Vec<u8> = (0..10_000u32).map(|value| (value % 251) as u8).collect();
    let output = bundle(&data, 65536, BundleFormat::Raw)?;
    assert_eq!(
        sha256_hex(&output.blob),
        "800272fac39f7f138d43e3faffaf184f4c670a0c48ca44bc1c0aec069036f68e"
    );
    assert_eq!(output.size(), 65536);
    assert_eq!(
        output.meta_text(),
        "#define KRUNFW_LOAD 0x80000000ULL\n#define KRUNFW_ENTRY 0x80000000ULL\n"
    );
    assert_eq!(
        output.report_line(),
        "load=0x80000000 entry=0x80000000 size=65536"
    );
    Ok(())
}

#[test]
fn golden_elf_image_blob_bytes() -> Result<(), DriverError> {
    // A minimal ELF64 x86_64 file: one PT_LOAD segment with "ABCD".
    let mut image = vec![0u8; 124];
    image[0..4].copy_from_slice(b"\x7fELF");
    image[4] = 2;
    image[5] = 1;
    image[18..20].copy_from_slice(&62u16.to_le_bytes());
    image[24..32].copy_from_slice(&0x100000u64.to_le_bytes());
    image[32..40].copy_from_slice(&64u64.to_le_bytes());
    image[54..56].copy_from_slice(&56u16.to_le_bytes());
    image[56..58].copy_from_slice(&1u16.to_le_bytes());
    image[64..68].copy_from_slice(&1u32.to_le_bytes());
    image[72..80].copy_from_slice(&120u64.to_le_bytes());
    image[88..96].copy_from_slice(&0x100000u64.to_le_bytes());
    image[96..104].copy_from_slice(&4u64.to_le_bytes());
    image[120..124].copy_from_slice(b"ABCD");

    let output = bundle(&image, 4096, BundleFormat::Elf)?;
    assert_eq!(
        sha256_hex(&output.blob),
        "e64c82dec74b5286c3dba8e7c6fd3b9270d71732a98905a1ceb13dd55abff8a0"
    );
    assert_eq!(output.size(), 4096);
    assert_eq!(
        output.meta_text(),
        "#define KRUNFW_LOAD 0x100000ULL\n#define KRUNFW_ENTRY 0x100000ULL\n"
    );
    Ok(())
}
