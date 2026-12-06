//! Layer decompression.

use std::io::{BufRead, BufReader, Read};

use flate2::read::GzDecoder;
use ruzstd::decoding::StreamingDecoder;

use crate::error::Result;

/// Wrap a reader with the decompressor that the header selects.
///
/// The function reads gzip, zstd, and plain streams.
pub(crate) fn decompressed<'a, R: Read + 'a>(reader: R) -> Result<Box<dyn Read + 'a>> {
    let mut reader = BufReader::new(reader);
    let magic = reader.fill_buf()?;

    if magic.starts_with(&[0x1f, 0x8b]) {
        return Ok(Box::new(GzDecoder::new(reader)));
    }
    if magic.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return Ok(Box::new(StreamingDecoder::new(reader)?));
    }

    Ok(Box::new(reader))
}
