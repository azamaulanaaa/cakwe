//! Layer decompression.

use std::io::{BufRead, BufReader, Read};

use flate2::read::GzDecoder;
use ruzstd::decoding::StreamingDecoder;

/// An error from opening one compressed layer stream.
#[derive(Debug)]
pub(crate) enum DecompressError {
    /// A file read failed.
    Io(std::io::Error),
    /// A zstd layer is not valid.
    Zstd(ruzstd::decoding::errors::FrameDecoderError),
}

impl From<std::io::Error> for DecompressError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<ruzstd::decoding::errors::FrameDecoderError> for DecompressError {
    fn from(error: ruzstd::decoding::errors::FrameDecoderError) -> Self {
        Self::Zstd(error)
    }
}

/// Wrap a reader with the decompressor that the header selects.
///
/// The function reads gzip, zstd, and plain streams.
pub(crate) fn decompressed<'a, R: Read + 'a>(
    reader: R,
) -> std::result::Result<Box<dyn Read + 'a>, DecompressError> {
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
