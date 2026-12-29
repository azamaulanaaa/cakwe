//! Payload helpers shared by the build script and the CLI.
//!
//! The default CLI build bundles no payloads. Each `bundle-*` Cargo feature
//! adds one payload. The build side resolves bytes from an explicit file, a
//! direct download, or a file inside a Debian package. The build side
//! compresses each payload with zstd at level 19. Every bundled payload uses
//! the `cakwe-versions` bundled prebuild container, which pairs version,
//! SHA-256, and license metadata with zstd-compressed bytes. The runtime side
//! extracts each compiled payload into a versioned cache directory and
//! preserves the cache layout, quarantine, permission, and version-pruning
//! behavior. The runtime side hashes each extracted file against the bundled
//! SHA-256 before use. A payload without a bundled record resolves an
//! external runtime file. The build side uses a builder.
#![allow(unexpected_cfgs)]

/// Build-time payload support.
///
/// The build script includes this file with `#[path = "src/payload.rs"]` and
/// does not set `cakwe_runtime`. The CLI sets `cakwe_runtime` and uses the
/// runtime types below.
///
/// The `BuildError` type is private to the build script.
/// Cargo does not run tests for a build script, so this type has no unit tests.
/// A message states one problem.
/// A message can state one imperative fix.
/// A fix sentence ends with a period.
/// A problem-only message carries no trailing period.
/// A wrapped error keeps the message of the wrapped error.
/// This is the documented build-script exception to the layer message form.
#[cfg(not(cakwe_runtime))]
#[allow(dead_code, clippy::large_enum_variant, clippy::result_large_err)]
pub(crate) mod build {
    use std::fmt::Write as _;
    use std::io::{Cursor, Read};
    use std::path::{Path, PathBuf};

    /// The zstd compression level for one bundled payload.
    ///
    /// Level 19 is the highest standard level without long-distance mode.
    const COMPRESSION_LEVEL: i32 = 19;

    /// One payload to bundle in the CLI binary.
    pub(crate) struct BuildPayload {
        /// The cache directory name for extraction.
        pub(crate) cache: &'static str,
        /// The file name on disk.
        pub(crate) file_name: String,
        /// The uncompressed payload bytes.
        pub(crate) bytes: Vec<u8>,
        /// The compressed payload bytes.
        pub(crate) compressed: Vec<u8>,
        /// The SHA-256 of the uncompressed payload bytes, as lowercase hex.
        pub(crate) sha256: String,
    }

    /// A source for one build payload.
    pub(crate) enum Source {
        /// Bytes that the caller already loaded.
        Bytes(Vec<u8>),
        /// A file on the host.
        File(PathBuf),
        /// A direct download with a known SHA-256.
        Download {
            /// The download URL.
            url: String,
            /// The expected SHA-256.
            sha256: String,
        },
        /// A member of a Debian package with a known SHA-256.
        Deb {
            /// The package URL.
            url: String,
            /// The expected SHA-256 of the package.
            sha256: String,
            /// The member file name inside the package.
            member: String,
        },
    }

    // The build script context runs no unit tests for this builder.
    /// A builder for one payload that the build bundles.
    ///
    /// Each setter consumes the builder and returns it.
    /// [`BuildPayloadBuilder::resolve`] consumes the builder.
    /// A builder cannot resolve twice.
    /// The `new` value holds no cache root.
    pub(crate) struct BuildPayloadBuilder {
        /// The build cache directory for downloads.
        cache_root: Option<PathBuf>,
    }

    impl BuildPayloadBuilder {
        /// Create a builder with no cache root.
        #[must_use]
        pub(crate) fn new() -> Self {
            Self { cache_root: None }
        }

        /// Set the build cache directory for downloads.
        ///
        /// The default holds no cache root. The last call wins.
        pub(crate) fn cache_root(mut self, root: impl Into<PathBuf>) -> Self {
            self.cache_root = Some(root.into());
            self
        }

        /// Resolve the payload bytes.
        ///
        /// The method takes the cache name, the file name, and the source.
        /// The cache name names the extraction cache directory.
        /// The file name names the file on disk.
        /// The call reads a host file, downloads a payload, or extracts a Debian package.
        /// The call writes verified downloads into the build cache.
        /// The call writes `cargo:rerun-if-changed` lines to standard output
        /// for host files.
        ///
        /// # Errors
        ///
        /// Returns [`BuildError::MissingCacheRoot`] when a download source has no cache root.
        /// Returns [`BuildError::EmptyPayload`] when the resolved bytes are empty.
        /// Returns [`BuildError::ReadFile`] when a host file cannot be read.
        /// Returns [`BuildError::Download`] when a download cannot start.
        /// Returns [`BuildError::DownloadRead`] when a download cannot be read.
        /// Returns [`BuildError::ChecksumMismatch`] when a download has the wrong SHA-256.
        /// Returns [`BuildError::CacheDir`] when a cache directory cannot be created.
        /// Returns [`BuildError::WriteCache`] when a cache file cannot be written.
        /// Returns [`BuildError::Compress`] when the payload cannot be compressed.
        /// Returns [`BuildError::Decompress`] when a Debian package cannot be decompressed.
        /// Returns [`BuildError::ReadDeb`] when a Debian package cannot be read.
        /// Returns [`BuildError::MissingDebMember`] when a Debian package has no `data.tar.xz` member.
        /// Returns [`BuildError::MissingDebFile`] when a Debian package has no matching binary.
        pub(crate) fn resolve(
            self,
            cache: &'static str,
            file_name: impl Into<String>,
            source: Source,
        ) -> Result<BuildPayload, BuildError> {
            let Self { cache_root } = self;
            let file_name = file_name.into();
            let bytes = match source {
                Source::Bytes(bytes) => bytes,
                Source::File(path) => read_file(&path)?,
                Source::Download { url, sha256 } => {
                    fetch_download(cache_root.as_deref(), cache, &file_name, &url, &sha256)?
                }
                Source::Deb {
                    url,
                    sha256,
                    member,
                } => fetch_deb(cache_root.as_deref(), cache, &url, &sha256, &member)?,
            };
            if bytes.is_empty() {
                return Err(BuildError::EmptyPayload { cache });
            }
            let sha256 = sha256_hex(&bytes);
            let compressed = zstd::bulk::compress(&bytes, COMPRESSION_LEVEL)
                .map_err(|source| BuildError::Compress { cache, source })?;
            Ok(BuildPayload {
                cache,
                file_name,
                bytes,
                compressed,
                sha256,
            })
        }
    }

    impl Default for BuildPayloadBuilder {
        fn default() -> Self {
            Self::new()
        }
    }

    /// Download one payload and cache it at `file_name`.
    fn fetch_download(
        cache_root: Option<&Path>,
        cache_name: &'static str,
        file_name: &str,
        url: &str,
        sha256: &str,
    ) -> Result<Vec<u8>, BuildError> {
        let cache = cache_dir(cache_root, cache_name)?;
        let path = cache.join(file_name);
        if path.is_file() {
            let bytes = read_file(&path)?;
            if sha256_hex(&bytes) == sha256 {
                return Ok(bytes);
            }
            let _ = std::fs::remove_file(&path);
        }
        download_verified(url, &path, sha256)
    }

    /// Download one Debian package, extract `member`, and cache both.
    fn fetch_deb(
        cache_root: Option<&Path>,
        cache_name: &'static str,
        url: &str,
        sha256: &str,
        member: &str,
    ) -> Result<Vec<u8>, BuildError> {
        let cache = cache_dir(cache_root, cache_name)?;
        let deb_name = url_file_name(url);
        let deb_path = cache.join(deb_name);
        let deb = if deb_path.is_file() {
            let bytes = read_file(&deb_path)?;
            if sha256_hex(&bytes) == sha256 {
                bytes
            } else {
                let _ = std::fs::remove_file(&deb_path);
                download_verified(url, &deb_path, sha256)?
            }
        } else {
            download_verified(url, &deb_path, sha256)?
        };
        // Re-extract on every hit. The cached member file alone is
        // not proof. Only the deb bytes carry the verified SHA-256.
        let member_path = cache.join(member);
        let bytes = extract_deb(&deb, member)?;
        write_cache(&member_path, &bytes)?;
        Ok(bytes)
    }

    /// Return the cache directory for one payload package and target.
    fn cache_dir(
        cache_root: Option<&Path>,
        cache_name: &'static str,
    ) -> Result<PathBuf, BuildError> {
        let Some(root) = cache_root else {
            return Err(BuildError::MissingCacheRoot { cache: cache_name });
        };
        let directory = root.to_path_buf();
        std::fs::create_dir_all(&directory).map_err(|source| BuildError::CacheDir {
            path: directory.clone(),
            source,
        })?;
        Ok(directory)
    }

    /// An error from resolving a build payload.
    #[derive(Debug)]
    pub(crate) enum BuildError {
        /// The builder has no cache root for a download.
        MissingCacheRoot {
            /// The cache name of the payload.
            cache: &'static str,
        },
        /// The selected source gave no bytes.
        EmptyPayload {
            /// The cache name of the payload.
            cache: &'static str,
        },
        /// A file cannot be read.
        ReadFile {
            /// The file.
            path: PathBuf,
            /// The OS error.
            source: std::io::Error,
        },
        /// A download cannot start.
        Download {
            /// The download URL.
            url: String,
            /// The ureq error.
            source: ureq::Error,
        },
        /// A download cannot be read.
        DownloadRead {
            /// The download URL.
            url: String,
            /// The OS error.
            source: std::io::Error,
        },
        /// A download has the wrong SHA-256.
        ChecksumMismatch {
            /// The download URL.
            url: String,
            /// The expected SHA-256.
            expected: String,
            /// The actual SHA-256.
            actual: String,
        },
        /// A cache directory cannot be created.
        CacheDir {
            /// The cache directory.
            path: PathBuf,
            /// The OS error.
            source: std::io::Error,
        },
        /// A cache file cannot be written.
        WriteCache {
            /// The cache file.
            path: PathBuf,
            /// The OS error.
            source: std::io::Error,
        },
        /// A payload cannot be compressed.
        Compress {
            /// The cache name of the payload.
            cache: &'static str,
            /// The zstd error.
            source: std::io::Error,
        },
        /// A Debian package cannot be decompressed.
        Decompress {
            /// The decompressor error.
            reason: String,
        },
        /// A Debian package cannot be read.
        ReadDeb {
            /// The OS error.
            source: std::io::Error,
        },
        /// A Debian package has no `data.tar.xz` member.
        MissingDebMember {
            /// The member name.
            name: String,
        },
        /// A Debian package has no matching binary.
        MissingDebFile {
            /// The binary name.
            name: String,
        },
    }

    impl std::fmt::Display for BuildError {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::MissingCacheRoot { cache } => write!(
                    formatter,
                    "the {cache} payload needs a build cache directory for its download"
                ),
                Self::EmptyPayload { cache } => {
                    write!(formatter, "the {cache} payload source gave no bytes")
                }
                Self::ReadFile { path, source } => write!(
                    formatter,
                    "the build cannot read `{}`: {source}",
                    path.display()
                ),
                Self::Download { url, source } => {
                    write!(formatter, "the build cannot download `{url}`: {source}")
                }
                Self::DownloadRead { url, source } => write!(
                    formatter,
                    "the build cannot read the download from `{url}`: {source}"
                ),
                Self::ChecksumMismatch {
                    url,
                    expected,
                    actual,
                } => write!(
                    formatter,
                    "the download from `{url}` has SHA-256 `{actual}`, not `{expected}`"
                ),
                Self::CacheDir { path, source } => write!(
                    formatter,
                    "the build cannot use the payload cache `{}`: {source}",
                    path.display()
                ),
                Self::WriteCache { path, source } => write!(
                    formatter,
                    "the build cannot write the payload cache file `{}`: {source}",
                    path.display()
                ),
                Self::Compress { cache, source } => write!(
                    formatter,
                    "the build cannot compress the {cache} payload: {source}"
                ),
                Self::Decompress { reason } => write!(
                    formatter,
                    "the Debian package cannot be decompressed: {reason}"
                ),
                Self::ReadDeb { source } => {
                    write!(formatter, "the Debian package cannot be read: {source}")
                }
                Self::MissingDebMember { name } => {
                    write!(formatter, "the Debian package has no `{name}` member")
                }
                Self::MissingDebFile { name } => {
                    write!(formatter, "the Debian package has no `{name}` binary")
                }
            }
        }
    }

    impl std::error::Error for BuildError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::ReadFile { source, .. }
                | Self::DownloadRead { source, .. }
                | Self::CacheDir { source, .. }
                | Self::WriteCache { source, .. }
                | Self::Compress { source, .. }
                | Self::ReadDeb { source } => Some(source),
                Self::Download { source, .. } => Some(source),
                _ => None,
            }
        }
    }

    /// Read one file and emit a Cargo rebuild trigger.
    fn read_file(path: &Path) -> Result<Vec<u8>, BuildError> {
        println!("cargo:rerun-if-changed={}", path.display());
        std::fs::read(path).map_err(|source| BuildError::ReadFile {
            path: path.to_path_buf(),
            source,
        })
    }

    /// The largest accepted download, in bytes.
    ///
    /// The pinned payloads are qemu-user debs and the libkrunfw and
    /// gvproxy binaries. Each stays well below this cap. The cap
    /// bounds a wrong or hostile URL before memory fills.
    const MAX_DOWNLOAD_SIZE: u64 = 512 * 1024 * 1024;

    /// Read at most `cap` bytes from `reader`.
    ///
    /// A longer stream is an invalid-data error. The caller maps
    /// the error to its download-read error.
    fn read_capped(reader: impl Read, cap: u64) -> std::io::Result<Vec<u8>> {
        let mut data = Vec::new();
        reader.take(cap.saturating_add(1)).read_to_end(&mut data)?;
        if data.len() as u64 > cap {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("the download exceeds the {cap} byte limit"),
            ));
        }
        Ok(data)
    }

    /// Download `url`, check its SHA-256, and cache it at `dest`.
    fn download_verified(url: &str, dest: &Path, expected: &str) -> Result<Vec<u8>, BuildError> {
        let response = ureq::get(url)
            .call()
            .map_err(|source| BuildError::Download {
                url: url.to_owned(),
                source,
            })?;
        let data = read_capped(response.into_reader(), MAX_DOWNLOAD_SIZE).map_err(|source| {
            BuildError::DownloadRead {
                url: url.to_owned(),
                source,
            }
        })?;
        let actual = sha256_hex(&data);
        if actual != expected {
            return Err(BuildError::ChecksumMismatch {
                url: url.to_owned(),
                expected: expected.to_owned(),
                actual,
            });
        }
        write_cache(dest, &data)?;
        Ok(data)
    }

    /// Return the last path segment of `url`.
    fn url_file_name(url: &str) -> &str {
        url.rsplit('/').next().unwrap_or("payload")
    }

    /// Write `bytes` to `path` through a temporary file in the same directory.
    fn write_cache(path: &Path, bytes: &[u8]) -> Result<(), BuildError> {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent).map_err(|source| BuildError::CacheDir {
            path: parent.to_path_buf(),
            source,
        })?;
        let temporary = parent.join(format!(
            ".tmp-{}-{}",
            std::process::id(),
            path.file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("payload")
        ));
        std::fs::write(&temporary, bytes).map_err(|source| BuildError::WriteCache {
            path: temporary.clone(),
            source,
        })?;
        std::fs::rename(&temporary, path).map_err(|source| BuildError::WriteCache {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Return the SHA-256 of `bytes` as lowercase hex.
    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};

        let digest = Sha256::digest(bytes);
        let mut text = String::with_capacity(digest.len() * 2);
        for byte in digest {
            let _ = write!(text, "{byte:02x}");
        }
        text
    }

    /// Extract one file from a Debian package.
    fn extract_deb(deb: &[u8], file_name: &str) -> Result<Vec<u8>, BuildError> {
        let data = ar_member(deb, "data.tar.xz").ok_or(BuildError::MissingDebMember {
            name: "data.tar.xz".to_owned(),
        })?;
        let mut tar_bytes = Vec::new();
        lzma_rs::xz_decompress(&mut Cursor::new(data), &mut tar_bytes).map_err(|source| {
            BuildError::Decompress {
                reason: source.to_string(),
            }
        })?;
        let mut archive = tar::Archive::new(Cursor::new(tar_bytes));
        let entries = archive
            .entries()
            .map_err(|source| BuildError::ReadDeb { source })?;
        for entry in entries {
            let mut entry = entry.map_err(|source| BuildError::ReadDeb { source })?;
            let is_target = {
                let path = entry
                    .path()
                    .map_err(|source| BuildError::ReadDeb { source })?;
                path.file_name().and_then(|name| name.to_str()) == Some(file_name)
                    && entry.header().entry_type().is_file()
            };
            if is_target {
                let mut bytes = Vec::new();
                entry
                    .read_to_end(&mut bytes)
                    .map_err(|source| BuildError::ReadDeb { source })?;
                return Ok(bytes);
            }
        }
        Err(BuildError::MissingDebFile {
            name: file_name.to_owned(),
        })
    }

    /// Return one member of an `ar` archive.
    fn ar_member<'a>(data: &'a [u8], name: &str) -> Option<&'a [u8]> {
        if data.len() < 8 || &data[0..8] != b"!<arch>\n" {
            return None;
        }
        let mut offset = 8;
        while offset + 60 <= data.len() {
            let header = &data[offset..offset + 60];
            let member_name = std::str::from_utf8(&header[0..16]).ok()?.trim_end();
            let member_name = member_name.strip_suffix('/').unwrap_or(member_name);
            let size_text = std::str::from_utf8(&header[48..58]).ok()?.trim();
            let size = size_text.parse::<usize>().ok()?;
            let start = offset.checked_add(60)?;
            let end = start.checked_add(size)?;
            if end > data.len() {
                return None;
            }
            if member_name == name {
                return Some(&data[start..end]);
            }
            offset = end.checked_add(size % 2)?;
        }
        None
    }
}

/// Runtime payload support.
#[cfg(cakwe_runtime)]
mod runtime {
    use std::collections::HashSet;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, SystemTime};

    /// The plain Cargo package version. The payload path holds no build suffix.
    const VERSION: &str = env!("CARGO_PKG_VERSION");

    /// The grace period before an old version directory is deleted.
    const VERSION_GRACE: Duration = Duration::from_secs(7 * 24 * 60 * 60);

    /// The hash prefix length in the mismatch warning.
    const HASH_PREFIX_LEN: usize = 12;

    /// Return the payload root under `cache_dir`.
    fn payload_root(cache_dir: &Path) -> PathBuf {
        cache_dir.join("cakwe")
    }

    /// Return the payload directory for `version` under `cache_dir`.
    fn version_payload_dir(cache_dir: &Path, version: &str) -> PathBuf {
        payload_root(cache_dir).join(version).join("payload")
    }

    /// Return the bundled record for `cache`, if the build bundled it.
    fn record(cache: &str) -> Option<&'static crate::bundle::BundledPayload> {
        crate::bundle::list()
            .iter()
            .find(|bundled| bundled.cache() == cache)
    }

    /// Return the payload directory for `cache` under `cache_dir`.
    ///
    /// The function writes nothing. The caller extracts the payload with
    /// [`ensure`] when a command needs it. The function returns `None`
    /// when the build bundled no payload with that cache name.
    pub(crate) fn directory(cache: &str, cache_dir: &Path) -> Option<PathBuf> {
        record(cache)?;
        Some(version_payload_dir(cache_dir, VERSION))
    }

    /// Decompress and extract the payload for `cache` under `cache_dir`.
    ///
    /// The function returns the payload directory. A file with the wrong
    /// content warns on standard error and moves to a `.bk` file beside
    /// it. The function writes the decompressed bundled bytes in its place.
    /// The payload uses the bundled prebuild container for extraction.
    /// A build with no such payload returns the directory without a write.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Decompress`] when the bundled bytes cannot be decompressed.
    /// Returns [`Error::Io`] when a directory or file operation fails.
    /// Returns [`Error::HashMismatch`] when repeated extraction still
    /// leaves the wrong content.
    pub(crate) fn ensure(cache: &'static str, cache_dir: &Path) -> Result<PathBuf, Error> {
        let Some(record) = record(cache) else {
            return Ok(version_payload_dir(cache_dir, VERSION));
        };
        ensure_payload(cache_dir, VERSION, record)
    }

    /// An error from preparing a bundled payload.
    #[derive(Debug, thiserror::Error)]
    pub(crate) enum Error {
        /// The cache directory cannot be created or written.
        #[error(
            "the {cache} payload cache could not be used: {source}. Check the cache directory permissions."
        )]
        Io {
            /// The cache directory name.
            cache: &'static str,
            /// The OS error.
            #[source]
            source: std::io::Error,
        },
        /// A bundled payload cannot be decompressed.
        #[error("the {cache} payload cannot be decompressed: {source}. Reinstall cakwe.")]
        Decompress {
            /// The cache directory name.
            cache: &'static str,
            /// The zstd error.
            #[source]
            source: std::io::Error,
        },
        /// The file on disk has the wrong SHA-256.
        #[error(
            "the {cache} payload file has the wrong SHA-256. Expected `{expected}`, found `{actual}`. Remove the payload file, or reinstall cakwe."
        )]
        HashMismatch {
            /// The cache directory name.
            cache: &'static str,
            /// The expected SHA-256, as lowercase hex.
            expected: String,
            /// The actual SHA-256, as lowercase hex.
            actual: String,
        },
    }

    /// Extract one bundled payload under the version payload directory.
    ///
    /// The function verifies an existing file against the record SHA-256 on
    /// every call. A long-lived server therefore pays one streaming hash per
    /// payload per job. The stronger check replaces the once-per-process
    /// minimum. A mismatch warns on the logging pipeline, moves the bad file
    /// to `{file_name}.bk`, and extracts again. The function touches the
    /// version marker at most once per process and prunes old version
    /// directories. The bundled container verifies the logical bytes and
    /// writes a temporary file beside the target before the rename.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Decompress`] when the bundled payload cannot be decompressed.
    /// Returns [`Error::Io`] when a directory or file operation fails.
    /// Returns [`Error::HashMismatch`] when repeated extraction still
    /// leaves the wrong content.
    pub(super) fn ensure_payload(
        cache_dir: &Path,
        version: &str,
        record: &crate::bundle::BundledPayload,
    ) -> Result<PathBuf, Error> {
        let cache = record.cache();
        let file_name = record.file_name();
        let payload = record.payload();
        let sha256 = record.sha256();
        let root = payload_root(cache_dir);
        let version_dir = root.join(version);
        let directory = version_dir.join("payload");
        let target = directory.join(file_name);
        let map_io = |source: std::io::Error| Error::Io { cache, source };
        create_private_dir(&root).map_err(map_io)?;
        create_private_dir(&version_dir).map_err(map_io)?;
        create_private_dir(&directory).map_err(map_io)?;

        for _attempt in 0..3 {
            match hash_file(&target) {
                Ok(Some(actual)) if actual == sha256 => {
                    return finish_verified(
                        cache,
                        &root,
                        version,
                        &version_dir,
                        &directory,
                        &target,
                    );
                }
                Ok(Some(actual)) => {
                    warn_mismatch(cache, sha256, &actual, file_name);
                    quarantine(&target).map_err(map_io)?;
                }
                Ok(None) => {}
                Err(source) => return Err(map_io(source)),
            }
            payload
                .extract_to(&target)
                .map_err(|error| map_bundled_error(cache, error))?;
        }

        match hash_file(&target) {
            Ok(Some(actual)) if actual == sha256 => {
                finish_verified(cache, &root, version, &version_dir, &directory, &target)
            }
            Ok(Some(actual)) => Err(Error::HashMismatch {
                cache,
                expected: sha256.to_owned(),
                actual,
            }),
            Ok(None) => Err(Error::Io {
                cache,
                source: std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "the payload file is missing after extraction",
                ),
            }),
            Err(source) => Err(map_io(source)),
        }
    }

    /// Map one bundled payload container error to a runtime payload error.
    fn map_bundled_error(cache: &'static str, error: cakwe_versions::BundledPayloadError) -> Error {
        match error {
            cakwe_versions::BundledPayloadError::ChecksumMismatch { actual, expected } => {
                Error::HashMismatch {
                    cache,
                    expected,
                    actual,
                }
            }
            cakwe_versions::BundledPayloadError::Decompress { source } => {
                Error::Decompress { cache, source }
            }
            cakwe_versions::BundledPayloadError::CreateDirectory { source, .. }
            | cakwe_versions::BundledPayloadError::WriteFile { source, .. }
            | cakwe_versions::BundledPayloadError::SetPermissions { source, .. }
            | cakwe_versions::BundledPayloadError::RenameFile { source, .. } => {
                Error::Io { cache, source }
            }
            cakwe_versions::BundledPayloadError::EmptyPayload => Error::Decompress {
                cache,
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "the bundled payload holds no bytes",
                ),
            },
            other => Error::Io {
                cache,
                source: std::io::Error::other(other),
            },
        }
    }

    /// Mark one verified payload file ready and return its directory.
    fn finish_verified(
        cache: &'static str,
        root: &Path,
        version: &str,
        version_dir: &Path,
        directory: &Path,
        target: &Path,
    ) -> Result<PathBuf, Error> {
        make_executable_best_effort(target);
        touch_marker(version_dir).map_err(|source| Error::Io { cache, source })?;
        prune_versions(root, version, SystemTime::now());
        Ok(directory.to_path_buf())
    }

    /// Return the SHA-256 of the file at `path`, as lowercase hex.
    ///
    /// The function returns `None` when no file sits at `path`.
    fn hash_file(path: &Path) -> std::io::Result<Option<String>> {
        match std::fs::File::open(path) {
            Ok(file) => {
                let digest =
                    cakwe_core::Digest::hash_reader(file).map_err(std::io::Error::other)?;
                Ok(Some(digest.hex().to_owned()))
            }
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(source),
        }
    }

    /// Move the bad file at `target` to `{file_name}.bk` in the same directory.
    fn quarantine(target: &Path) -> std::io::Result<()> {
        let backup_name = format!(
            "{}.bk",
            target
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("payload")
        );
        let backup = target.with_file_name(backup_name);
        // Windows rename does not replace an existing file.
        let _ = std::fs::remove_file(&backup);
        match std::fs::rename(target, &backup) {
            Ok(()) => Ok(()),
            Err(source) if !target.exists() => {
                let _ = source;
                Ok(())
            }
            Err(source) => Err(source),
        }
    }

    /// Emit the warning that the file for `cache` failed its hash check.
    ///
    /// The UI layer renders the warning on standard error in client
    /// mode. The format layer writes the structured event in server
    /// mode.
    fn warn_mismatch(cache: &str, expected: &str, actual: &str, file_name: &str) {
        crate::logging::emit_payload_hash_warning(
            cache,
            hash_prefix(expected),
            hash_prefix(actual),
            file_name,
        );
    }

    /// Return the first `HASH_PREFIX_LEN` characters of `hash`.
    fn hash_prefix(hash: &str) -> &str {
        hash.get(..HASH_PREFIX_LEN).unwrap_or(hash)
    }

    /// Create `path` and each parent. Mark `path` owner-only on Unix.
    ///
    /// The caller creates each level in turn. Each call marks its own
    /// directory.
    fn create_private_dir(path: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }

    /// Version directories already touched in this process.
    static TOUCHED: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();

    /// Create or refresh the `.last-used` marker in `version_dir`.
    ///
    /// The function touches each version directory at most once per process.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal; a poisoned touched set must not skip the marker update silently"
    )]
    fn touch_marker(version_dir: &Path) -> std::io::Result<()> {
        let already = TOUCHED.get_or_init(|| Mutex::new(HashSet::new()));
        {
            let mut guard = already.lock().expect("payload marker lock poisoned");
            if !guard.insert(version_dir.to_path_buf()) {
                return Ok(());
            }
        }
        let marker = version_dir.join(".last-used");
        let result = (|| -> std::io::Result<()> {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .open(marker)?;
            file.set_times(std::fs::FileTimes::new().set_modified(SystemTime::now()))
        })();
        if result.is_err() {
            // A failed touch must not suppress later touches.
            let mut guard = already.lock().expect("payload marker lock poisoned");
            guard.remove(version_dir);
        }
        result
    }

    /// Delete stale sibling version directories under `root`.
    ///
    /// The function keeps `current_version` and the sibling with the newest
    /// marker. The function deletes each other sibling whose marker is older
    /// than the grace period. Deletion is best-effort. A sibling with no
    /// marker stays.
    pub(super) fn prune_versions(root: &Path, current_version: &str, now: SystemTime) {
        let Ok(entries) = std::fs::read_dir(root) else {
            return;
        };
        let mut siblings: Vec<(PathBuf, Option<SystemTime>)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let marker = std::fs::metadata(path.join(".last-used"))
                .and_then(|metadata| metadata.modified())
                .ok();
            siblings.push((path, marker));
        }
        let previous = siblings
            .iter()
            .filter(|(path, _)| {
                path.file_name().and_then(|name| name.to_str()) != Some(current_version)
            })
            .max_by_key(|(_, marker)| *marker)
            .map(|(path, _)| path.clone());
        for (path, marker) in &siblings {
            if path.file_name().and_then(|name| name.to_str()) == Some(current_version) {
                continue;
            }
            if Some(path) == previous.as_ref() {
                continue;
            }
            let Some(marker) = marker else {
                continue;
            };
            let Ok(age) = now.duration_since(*marker) else {
                continue;
            };
            if age >= VERSION_GRACE {
                let _ = std::fs::remove_dir_all(path);
            }
        }
    }

    /// Check the extracted libkrunfw file before the worker loads it.
    ///
    /// The parent puts the payload directory first on the loader search
    /// path. The function hashes the libkrunfw file in that directory and
    /// compares it with the bundled constant. A build with no bundled
    /// libkrunfw, or a start with no loader directory, skips the check.
    ///
    /// # Errors
    ///
    /// Returns [`Error::HashMismatch`] when the file has the wrong content.
    /// Returns [`Error::Io`] when the file cannot be read.
    pub(crate) fn check_bundled_libkrunfw() -> Result<(), Error> {
        let Some(record) = record("cakwe-libkrunfw") else {
            return Ok(());
        };
        let Some(directory) = first_loader_directory() else {
            return Ok(());
        };
        let path = directory.join(record.file_name());
        let actual = hash_file(&path).map_err(|source| Error::Io {
            cache: record.cache(),
            source,
        })?;
        let Some(actual) = actual else {
            return Err(Error::Io {
                cache: record.cache(),
                source: std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "the libkrunfw payload file is missing",
                ),
            });
        };
        if actual == record.sha256() {
            Ok(())
        } else {
            Err(Error::HashMismatch {
                cache: record.cache(),
                expected: record.sha256().to_owned(),
                actual,
            })
        }
    }

    /// Return the first directory on the loader search path.
    ///
    /// The parent prepends the payload directory on the platform loader
    /// key: `LD_LIBRARY_PATH` on Linux, `DYLD_LIBRARY_PATH` on macOS, and
    /// `PATH` on Windows.
    fn first_loader_directory() -> Option<PathBuf> {
        #[cfg(all(unix, not(target_os = "macos")))]
        let (key, separator) = ("LD_LIBRARY_PATH", ':');
        #[cfg(target_os = "macos")]
        let (key, separator) = ("DYLD_LIBRARY_PATH", ':');
        #[cfg(windows)]
        let (key, separator) = ("PATH", ';');

        let value = std::env::var_os(key)?;
        let text = value.to_str()?;
        let first = text.split(separator).next()?;
        (!first.is_empty()).then(|| PathBuf::from(first))
    }

    /// Try to mark one extracted payload file executable on Unix hosts.
    ///
    /// Payloads are binaries or shared libraries. A payload that the
    /// host runs directly, such as the network proxy, needs the
    /// execute bits. A failure is not fatal here: the caller reports
    /// the spawn failure with the same path when the bits stay unset.
    #[cfg(unix)]
    fn make_executable_best_effort(path: &Path) {
        use std::os::unix::fs::PermissionsExt;

        if let Ok(metadata) = std::fs::metadata(path)
            && metadata.permissions().mode() & 0o111 == 0
        {
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755));
        }
    }

    /// Do nothing on non-Unix hosts.
    ///
    /// Windows has no execute permission bits.
    /// The operating system runs the file by its name.
    #[cfg(not(unix))]
    fn make_executable_best_effort(_path: &Path) {}
}

#[cfg(cakwe_runtime)]
pub(crate) use runtime::{Error, check_bundled_libkrunfw, directory, ensure};

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    use super::runtime::{Error, ensure_payload, prune_versions};

    /// The fast zstd level for test payloads.
    const TEST_COMPRESSION_LEVEL: i32 = 3;

    /// The large payload size for streaming tests, in bytes.
    const STREAM_PAYLOAD_SIZE: usize = 128 * 1024;

    /// Return the SHA-256 of `bytes`, as lowercase hex.
    fn sha256(bytes: &[u8]) -> String {
        cakwe_core::Digest::hash_bytes(bytes).hex().to_owned()
    }

    /// Compress `bytes` for one test payload.
    fn compress(bytes: &[u8]) -> std::io::Result<Vec<u8>> {
        zstd::bulk::compress(bytes, TEST_COMPRESSION_LEVEL)
    }

    /// Return deterministic payload bytes larger than one copy buffer.
    fn large_payload() -> Vec<u8> {
        (0..STREAM_PAYLOAD_SIZE)
            .map(|index| (index % 251) as u8)
            .collect()
    }

    /// Build one bundled test payload from already-compressed bytes.
    fn bundled_with(
        cache: &'static str,
        file_name: &'static str,
        compressed: &[u8],
        checksum: &str,
    ) -> Result<crate::bundle::BundledPayload, Box<dyn std::error::Error>> {
        let compressed: &'static [u8] = Box::leak(compressed.to_vec().into_boxed_slice());
        let licenses: cakwe_versions::Licenses = "GPL-2.0-only".parse()?;
        Ok(crate::bundle::BundledPayload::new(
            cache, file_name, "1.2.3", checksum, licenses, compressed,
        ))
    }

    /// Build one bundled test payload with the checksum of its bytes.
    fn bundled_payload(
        cache: &'static str,
        file_name: &'static str,
        bytes: &[u8],
    ) -> Result<crate::bundle::BundledPayload, Box<dyn std::error::Error>> {
        bundled_with(cache, file_name, &compress(bytes)?, &sha256(bytes))
    }

    /// Extract `bytes` for `version` under `cache_dir`. Return the payload directory.
    fn ensure_fake(
        cache_dir: &Path,
        version: &str,
        bytes: &[u8],
    ) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
        let bundled = bundled_payload("cakwe-payload-test", "payload.bin", bytes)?;
        Ok(ensure_payload(cache_dir, version, &bundled)?)
    }

    /// Build one bundled qemu payload with an explicit metadata checksum.
    fn bundled_qemu_with_checksum(
        bytes: &[u8],
        checksum: &str,
    ) -> Result<crate::bundle::BundledPayload, Box<dyn std::error::Error>> {
        bundled_with(
            "cakwe-qemu",
            "qemu-aarch64-static",
            &compress(bytes)?,
            checksum,
        )
    }

    /// Extract one bundled qemu test payload for `version` under `cache_dir`.
    fn ensure_bundled_fake(
        cache_dir: &Path,
        version: &str,
        bytes: &[u8],
    ) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
        let bundled = bundled_qemu_with_checksum(bytes, &sha256(bytes))?;
        let directory = ensure_payload(cache_dir, version, &bundled)?;
        Ok(directory)
    }

    #[test]
    fn ensure_bundled_payload_extracts_and_sets_layout() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let cache_dir = root.path().join("cache");
        let bytes = large_payload();

        let directory = ensure_bundled_fake(&cache_dir, "1.2.3", &bytes)?;

        assert_eq!(
            directory,
            cache_dir.join("cakwe").join("1.2.3").join("payload")
        );
        let target = directory.join("qemu-aarch64-static");
        assert_eq!(std::fs::read(&target)?, bytes);
        assert!(
            cache_dir.join("cakwe/1.2.3/.last-used").is_file(),
            "extraction must create the version marker"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            for path in [
                cache_dir.join("cakwe"),
                cache_dir.join("cakwe/1.2.3"),
                directory.clone(),
            ] {
                let mode = std::fs::metadata(&path)?.permissions().mode();
                assert_eq!(
                    mode & 0o777,
                    0o700,
                    "the directory must be owner-only: {path:?}"
                );
            }
            let file_mode = std::fs::metadata(&target)?.permissions().mode();
            assert_ne!(
                file_mode & 0o111,
                0,
                "the extracted payload must be executable"
            );
        }
        Ok(())
    }

    #[test]
    fn ensure_bundled_payload_replaces_a_corrupt_same_length_file()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let cache_dir = root.path().join("cache");
        let bytes: &[u8] = b"fake payload";
        let directory = ensure_bundled_fake(&cache_dir, "1.2.3", bytes)?;
        let target = directory.join("qemu-aarch64-static");
        std::fs::write(&target, b"Fake payload")?;

        let again = ensure_bundled_fake(&cache_dir, "1.2.3", bytes)?;

        assert_eq!(again, directory);
        assert_eq!(std::fs::read(&target)?, bytes);
        assert_eq!(
            std::fs::read(directory.join("qemu-aarch64-static.bk"))?,
            b"Fake payload",
            "the bad file must stay as the .bk copy"
        );
        Ok(())
    }

    #[test]
    fn ensure_bundled_payload_maps_container_errors() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let cache_dir = root.path().join("cache");

        let bad = bundled_with(
            "cakwe-qemu",
            "qemu-aarch64-static",
            b"not zstd",
            &sha256(b"abc"),
        )?;
        let error = ensure_payload(&cache_dir, "1.2.3", &bad)
            .err()
            .ok_or("invalid compressed bytes must fail")?;
        assert!(
            matches!(error, Error::Decompress { .. }),
            "unexpected error: {error}"
        );

        let mismatch = bundled_qemu_with_checksum(b"wrong", &sha256(b"abc"))?;
        let error = ensure_payload(&cache_dir, "1.2.3", &mismatch)
            .err()
            .ok_or("a checksum mismatch must fail")?;
        assert!(
            matches!(error, Error::HashMismatch { .. }),
            "unexpected error: {error}"
        );

        let empty = bundled_with("cakwe-qemu", "qemu-aarch64-static", b"", &sha256(b"abc"))?;
        let error = ensure_payload(&cache_dir, "1.2.3", &empty)
            .err()
            .ok_or("an empty payload must fail")?;
        match error {
            Error::Decompress { source, .. } => {
                assert_eq!(source.kind(), std::io::ErrorKind::InvalidData);
                assert_eq!(source.to_string(), "the bundled payload holds no bytes");
            }
            other => return Err(format!("unexpected error: {other}").into()),
        }
        let directory = cache_dir.join("cakwe/1.2.3/payload");
        let entries: Vec<_> = std::fs::read_dir(&directory)?
            .filter_map(Result::ok)
            .map(|entry| entry.file_name())
            .collect();
        assert!(
            entries.is_empty(),
            "failed extractions must leave no file: {entries:?}"
        );
        Ok(())
    }

    #[test]
    fn ensure_extracts_under_the_version_payload_dir() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let cache_dir = root.path().join("cache");

        let directory = ensure_fake(&cache_dir, "1.2.3", b"fake payload")?;

        assert_eq!(
            directory,
            cache_dir.join("cakwe").join("1.2.3").join("payload")
        );
        let extracted = std::fs::read(directory.join("payload.bin"))?;
        assert_eq!(
            extracted, b"fake payload",
            "extracted file must hold the bundled bytes"
        );
        assert!(
            cache_dir.join("cakwe/1.2.3/.last-used").is_file(),
            "extraction must create the version marker"
        );
        Ok(())
    }

    #[test]
    fn ensure_replaces_a_corrupt_same_length_file() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let cache_dir = root.path().join("cache");
        let directory = ensure_fake(&cache_dir, "1.2.3", b"fake payload")?;
        let target = directory.join("payload.bin");
        std::fs::write(&target, b"Fake payload")?;

        let again = ensure_fake(&cache_dir, "1.2.3", b"fake payload")?;

        assert_eq!(again, directory);
        assert_eq!(std::fs::read(&target)?, b"fake payload");
        assert_eq!(
            std::fs::read(directory.join("payload.bin.bk"))?,
            b"Fake payload",
            "the bad file must stay as the .bk copy"
        );
        Ok(())
    }

    #[test]
    fn ensure_keeps_version_directories_side_by_side() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let cache_dir = root.path().join("cache");

        let first = ensure_fake(&cache_dir, "1.0.0", b"first bytes")?;
        let second = ensure_fake(&cache_dir, "2.0.0", b"second bytes!")?;
        // A downgrade reuses its intact old directory.
        let downgraded = ensure_fake(&cache_dir, "1.0.0", b"first bytes")?;

        assert_eq!(downgraded, first);
        assert_eq!(std::fs::read(first.join("payload.bin"))?, b"first bytes");
        assert_eq!(std::fs::read(second.join("payload.bin"))?, b"second bytes!");
        assert!(
            !first.join("payload.bin.bk").exists(),
            "a version change must not warn or quarantine"
        );
        Ok(())
    }

    #[test]
    fn ensure_decompresses_a_payload_larger_than_one_buffer()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let cache_dir = root.path().join("cache");
        let bytes = large_payload();

        let directory = ensure_fake(&cache_dir, "1.2.3", &bytes)?;

        let extracted = std::fs::read(directory.join("payload.bin"))?;
        assert!(
            extracted == bytes,
            "a large payload must decompress across the copy buffer boundary"
        );
        Ok(())
    }

    #[test]
    fn ensure_removes_partial_output_after_truncated_compressed_payload()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let cache_dir = root.path().join("cache");
        let bytes = large_payload();
        let compressed = compress(&bytes)?;
        let truncated = &compressed[..compressed.len() / 2];
        let digest = sha256(&bytes);

        let bundled = bundled_with("cakwe-payload-test", "payload.bin", truncated, &digest)?;
        let result = ensure_payload(&cache_dir, "1.2.3", &bundled);

        assert!(
            matches!(result, Err(Error::Decompress { .. })),
            "truncated compressed bytes must return a decompress error"
        );
        let directory = cache_dir.join("cakwe/1.2.3/payload");
        assert!(
            !directory.join("payload.bin").exists(),
            "truncated compressed bytes must not publish a payload"
        );
        let entries: Vec<_> = std::fs::read_dir(&directory)?
            .filter_map(Result::ok)
            .map(|entry| entry.file_name())
            .collect();
        assert!(
            entries.is_empty(),
            "truncated compressed bytes must remove the temporary file: {entries:?}"
        );
        Ok(())
    }

    #[test]
    fn ensure_rejects_invalid_compressed_payload() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let cache_dir = root.path().join("cache");
        let digest = sha256(b"fake payload");

        let bundled = bundled_with("cakwe-payload-test", "payload.bin", b"not zstd", &digest)?;
        let result = ensure_payload(&cache_dir, "1.2.3", &bundled);

        assert!(
            matches!(result, Err(Error::Decompress { .. })),
            "invalid compressed bytes must return a decompress error"
        );
        let directory = cache_dir.join("cakwe/1.2.3/payload");
        assert!(
            !directory.join("payload.bin").exists(),
            "invalid compressed bytes must not publish a payload"
        );
        let entries: Vec<_> = std::fs::read_dir(&directory)?
            .filter_map(Result::ok)
            .map(|entry| entry.file_name())
            .collect();
        assert!(
            entries.is_empty(),
            "invalid compressed bytes must remove the temporary file: {entries:?}"
        );
        Ok(())
    }

    /// Create one version directory with a marker at `modified`.
    fn version_dir(root: &Path, version: &str, modified: SystemTime) -> Result<(), std::io::Error> {
        let directory = root.join(version);
        std::fs::create_dir_all(&directory)?;
        let marker = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(directory.join(".last-used"))?;
        marker.set_times(std::fs::FileTimes::new().set_modified(modified))
    }

    #[test]
    fn prune_keeps_current_previous_and_recent_versions() -> Result<(), Box<dyn std::error::Error>>
    {
        let root = tempfile::tempdir()?;
        let versions = root.path().join("cakwe");
        let now = SystemTime::now();
        let day = Duration::from_secs(24 * 60 * 60);
        version_dir(&versions, "2.0.0", now)?;
        version_dir(&versions, "1.9.0", now - Duration::from_secs(3600))?;
        version_dir(&versions, "1.8.0", now - 8 * day)?;
        version_dir(&versions, "1.7.0", now - day)?;
        // A directory with no marker is not a version directory. It stays.
        std::fs::create_dir_all(versions.join("other"))?;

        prune_versions(&versions, "2.0.0", now);

        assert!(versions.join("2.0.0").is_dir(), "the current version stays");
        assert!(
            versions.join("1.9.0").is_dir(),
            "the previous version stays"
        );
        assert!(!versions.join("1.8.0").exists(), "the stale version goes");
        assert!(
            versions.join("1.7.0").is_dir(),
            "a recent version stays inside the grace period"
        );
        assert!(
            versions.join("other").is_dir(),
            "an unmarked directory stays"
        );
        Ok(())
    }

    // Two threads share the process statics. Two processes differ only
    // in the pid term of the temporary file name. The rename plus the
    // re-hash loop covers the process race by construction.
    #[test]
    fn ensure_concurrent_extracts_of_one_payload_both_succeed()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let cache_dir = root.path().join("cache");
        let bytes: &[u8] = b"shared payload bytes";
        let digest = sha256(bytes);
        let compressed: &'static [u8] =
            Box::leak(zstd::bulk::compress(bytes, TEST_COMPRESSION_LEVEL)?.into_boxed_slice());
        let records: Vec<_> = (0..2)
            .map(|_| -> Result<_, Box<dyn std::error::Error>> {
                let licenses: cakwe_versions::Licenses = "GPL-2.0-only".parse()?;
                Ok(crate::bundle::BundledPayload::new(
                    "cakwe-payload-test",
                    "payload.bin",
                    "1.2.3",
                    &digest,
                    licenses,
                    compressed,
                ))
            })
            .collect::<Result<_, _>>()?;

        let results: Vec<Result<std::path::PathBuf, Error>> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for record in &records {
                let cache_dir = &cache_dir;
                handles.push(scope.spawn(move || ensure_payload(cache_dir, "1.2.3", record)));
            }
            handles
                .into_iter()
                .filter_map(|handle| handle.join().ok())
                .collect()
        });

        assert_eq!(results.len(), 2, "both extract threads must finish");
        for result in &results {
            let directory = result.as_ref().map_err(|error| error.to_string())?;
            assert_eq!(
                std::fs::read(directory.join("payload.bin"))?,
                bytes,
                "each extract must leave the bundled bytes"
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn ensure_marks_the_payload_directories_owner_only() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir()?;
        let cache_dir = root.path().join("cache");
        let directory = ensure_fake(&cache_dir, "1.2.3", b"fake payload")?;
        let file_mode = std::fs::metadata(directory.join("payload.bin"))?
            .permissions()
            .mode();

        for path in [
            cache_dir.join("cakwe"),
            cache_dir.join("cakwe/1.2.3"),
            directory,
        ] {
            let mode = std::fs::metadata(&path)?.permissions().mode();
            assert_eq!(
                mode & 0o777,
                0o700,
                "the directory must be owner-only: {path:?}"
            );
        }
        assert_ne!(
            file_mode & 0o111,
            0,
            "the extracted payload must be executable"
        );
        Ok(())
    }

    fn all_runtime_errors() -> Vec<Error> {
        vec![
            Error::Io {
                cache: "cakwe-test",
                source: std::io::Error::other("test failure"),
            },
            Error::Decompress {
                cache: "cakwe-test",
                source: std::io::Error::other("test failure"),
            },
            Error::HashMismatch {
                cache: "cakwe-test",
                expected: "0".repeat(64),
                actual: "1".repeat(64),
            },
        ]
    }

    #[test]
    fn payload_error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<Error>();
    }

    #[test]
    fn all_runtime_errors_covers_each_variant() {
        assert_eq!(all_runtime_errors().len(), 3);
    }

    #[test]
    fn io_message_states_the_cache_and_permission_fix() {
        let error = Error::Io {
            cache: "cakwe-qemu",
            source: std::io::Error::other("permission denied"),
        };
        assert_eq!(
            error.to_string(),
            "the cakwe-qemu payload cache could not be used: permission denied. Check the cache directory permissions."
        );
    }

    #[test]
    fn decompress_message_states_the_cache_and_reinstall_fix() {
        let error = Error::Decompress {
            cache: "cakwe-qemu",
            source: std::io::Error::other("bad frame"),
        };
        assert_eq!(
            error.to_string(),
            "the cakwe-qemu payload cannot be decompressed: bad frame. Reinstall cakwe."
        );
    }

    #[test]
    fn hash_mismatch_message_states_the_expected_and_actual_hash() {
        let error = Error::HashMismatch {
            cache: "cakwe-libkrunfw",
            expected: "aaaa".to_owned(),
            actual: "bbbb".to_owned(),
        };
        assert_eq!(
            error.to_string(),
            "the cakwe-libkrunfw payload file has the wrong SHA-256. Expected `aaaa`, found `bbbb`. Remove the payload file, or reinstall cakwe."
        );
    }

    #[test]
    fn payload_error_messages_have_no_semicolon() {
        for error in all_runtime_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
        }
    }
}
