//! The payloads embedded by the build.
//!
//! Every embedded CLI payload uses the `cakwe-versions` embedded prebuild
//! container. The container pairs version, SHA-256, and license metadata with
//! zstd-compressed payload bytes. The build writes the payload list into
//! `payload_data.rs` and one binary file for each payload record.
//! A docs build embeds no payload unless an explicit source is set.
//! A build with the `embedded-kernel` CLI feature adds the `cakwe-kernel`
//! payload to the same list.

/// One payload embedded in the CLI binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EmbeddedPayload {
    /// The cache directory name.
    cache: &'static str,
    /// The file name on disk.
    file_name: &'static str,
    /// The payload container with metadata and zstd-compressed bytes.
    payload: cakwe_versions::EmbeddedPayload,
}

impl EmbeddedPayload {
    /// Create one embedded payload with its metadata and compressed bytes.
    #[allow(
        dead_code,
        reason = "a docs build embeds no payloads and constructs no record"
    )]
    pub(crate) fn new(
        cache: &'static str,
        file_name: &'static str,
        version: &str,
        sha256: &str,
        licenses: cakwe_versions::Licenses,
        compressed: &'static [u8],
    ) -> Self {
        let metadata = cakwe_versions::PayloadMetadata::new(version, sha256, licenses);
        Self {
            cache,
            file_name,
            payload: cakwe_versions::EmbeddedPayload::new_zstd(metadata, compressed),
        }
    }

    /// Return the cache directory name.
    pub(crate) fn cache(&self) -> &'static str {
        self.cache
    }

    /// Return the file name on disk.
    pub(crate) fn file_name(&self) -> &'static str {
        self.file_name
    }

    /// Return the embedded payload container.
    pub(crate) fn payload(&self) -> &cakwe_versions::EmbeddedPayload {
        &self.payload
    }

    /// Return the SHA-256 of the uncompressed payload bytes, as lowercase hex.
    pub(crate) fn sha256(&self) -> &str {
        self.payload.metadata().sha256()
    }
}

/// Parse one raw license text, preserving malformed text as a raw expression.
#[allow(
    dead_code,
    reason = "a docs build embeds no payloads and parses no license text"
)]
fn parse_licenses(raw: &str) -> cakwe_versions::Licenses {
    match raw.parse::<cakwe_versions::Licenses>() {
        Ok(licenses) => licenses,
        Err(_) => {
            cakwe_versions::Licenses::from(cakwe_versions::LicenseExpression::Other(raw.to_owned()))
        }
    }
}

include!(concat!(env!("OUT_DIR"), "/payload_data.rs"));

/// Return every embedded CLI payload.
pub(crate) fn list() -> &'static [EmbeddedPayload] {
    EMBEDDED_PAYLOADS.as_slice()
}
