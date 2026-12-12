//! Little-endian byte access for on-disk structures.
//!
//! Each function reads or writes at one byte offset.
//! The caller validates the buffer length before each call.
//! The offset plus the value size stays inside the buffer.

/// Read one little-endian `u16` at `offset`.
pub(crate) fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    debug_assert!(
        offset.checked_add(2).is_some_and(|end| end <= bytes.len()),
        "buffer too small for u16 at offset {offset}: {} bytes",
        bytes.len()
    );
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

/// Read one little-endian `u32` at `offset`.
pub(crate) fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    debug_assert!(
        offset.checked_add(4).is_some_and(|end| end <= bytes.len()),
        "buffer too small for u32 at offset {offset}: {} bytes",
        bytes.len()
    );
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

/// Write one little-endian `u16` at `offset`.
pub(crate) fn write_u16(bytes: &mut [u8], offset: usize, value: u16) {
    debug_assert!(
        offset.checked_add(2).is_some_and(|end| end <= bytes.len()),
        "buffer too small for u16 at offset {offset}: {} bytes",
        bytes.len()
    );
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

/// Write one little-endian `u32` at `offset`.
pub(crate) fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
    debug_assert!(
        offset.checked_add(4).is_some_and(|end| end <= bytes.len()),
        "buffer too small for u32 at offset {offset}: {} bytes",
        bytes.len()
    );
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
