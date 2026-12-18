//! The payloads embedded by the build.
//!
//! The build writes `payload_data.rs` as a list of payload names, file names,
//! SHA-256 values, and compressed bytes. The list is agnostic: any payload can
//! appear in it.

/// One payload embedded in the CLI binary.
#[derive(Clone, Copy, Debug)]
pub(crate) struct EmbeddedPayload {
    /// The cache directory name.
    pub(crate) cache: &'static str,
    /// The file name on disk.
    pub(crate) file_name: &'static str,
    /// The SHA-256 of the uncompressed payload bytes, as lowercase hex.
    pub(crate) sha256: &'static str,
    /// The zstd-compressed payload bytes.
    pub(crate) compressed: &'static [u8],
}

include!(concat!(env!("OUT_DIR"), "/payload_data.rs"));

/// Return every embedded payload.
pub(crate) fn list() -> &'static [EmbeddedPayload] {
    EMBEDDED_PAYLOADS
}
