//! Payload helpers shared by the build script and the CLI.
//!
//! The build side resolves bytes from an explicit file, a direct download, or
//! a file inside a Debian package. The runtime side extracts embedded bytes to
//! a content-addressed directory. Both sides use a builder.
#![allow(unexpected_cfgs)]

/// Build-time payload support.
///
/// The build script includes this file with `#[path = "src/payload.rs"]` and
/// does not set `cakwe_runtime`. The CLI sets `cakwe_runtime` and uses the
/// runtime types below.
#[cfg(not(cakwe_runtime))]
#[allow(dead_code, clippy::large_enum_variant, clippy::result_large_err)]
pub(crate) mod build {
    use std::fmt::Write as _;
    use std::io::{Cursor, Read};
    use std::path::{Path, PathBuf};

    /// One payload to embed in the CLI binary.
    pub(crate) struct BuildPayload {
        /// The cache directory name for extraction.
        pub(crate) cache: &'static str,
        /// The file name on disk.
        pub(crate) file_name: String,
        /// The payload bytes.
        pub(crate) bytes: Vec<u8>,
    }

    /// A source for one build payload.
    enum Source {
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

    /// A builder for one payload that the build embeds.
    pub(crate) struct BuildPayloadBuilder {
        /// The cache directory name for extraction.
        cache: &'static str,
        /// The file name on disk.
        file_name: String,
        /// The build cache directory for downloads.
        cache_root: Option<PathBuf>,
        /// The payload source.
        source: Option<Source>,
    }

    impl BuildPayloadBuilder {
        /// Create a builder for one payload.
        pub(crate) fn new(cache: &'static str, file_name: impl Into<String>) -> Self {
            Self {
                cache,
                file_name: file_name.into(),
                cache_root: None,
                source: None,
            }
        }

        /// Set the build cache directory for downloads.
        pub(crate) fn cache_root(mut self, root: impl Into<PathBuf>) -> Self {
            self.cache_root = Some(root.into());
            self
        }

        /// Use bytes that the caller already loaded.
        pub(crate) fn bytes(mut self, bytes: Vec<u8>) -> Self {
            self.source = Some(Source::Bytes(bytes));
            self
        }

        /// Read the payload from a host file.
        pub(crate) fn file(mut self, path: impl Into<PathBuf>) -> Self {
            self.source = Some(Source::File(path.into()));
            self
        }

        /// Download the payload and check its SHA-256.
        pub(crate) fn download(
            mut self,
            url: impl Into<String>,
            sha256: impl Into<String>,
        ) -> Self {
            self.source = Some(Source::Download {
                url: url.into(),
                sha256: sha256.into(),
            });
            self
        }

        /// Download a Debian package and extract `member` from it.
        pub(crate) fn download_deb(
            mut self,
            url: impl Into<String>,
            sha256: impl Into<String>,
            member: impl Into<String>,
        ) -> Self {
            self.source = Some(Source::Deb {
                url: url.into(),
                sha256: sha256.into(),
                member: member.into(),
            });
            self
        }

        /// Resolve the payload bytes.
        pub(crate) fn build(self) -> Result<BuildPayload, BuildError> {
            let Self {
                cache,
                file_name,
                cache_root,
                source,
            } = self;
            let Some(source) = source else {
                return Err(BuildError::MissingSource { cache });
            };
            let bytes = match source {
                Source::Bytes(bytes) => bytes,
                Source::File(path) => read_file(&path)?,
                Source::Download { url, sha256 } => {
                    fetch_download(cache_root.as_deref(), cache, &url, &sha256)?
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
            Ok(BuildPayload {
                cache,
                file_name,
                bytes,
            })
        }
    }

    /// Download one payload and cache it by SHA-256.
    fn fetch_download(
        cache_root: Option<&Path>,
        cache_name: &'static str,
        url: &str,
        sha256: &str,
    ) -> Result<Vec<u8>, BuildError> {
        let cache = cache_dir(cache_root, cache_name, sha256)?;
        let file_name = url_file_name(url);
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
        let cache = cache_dir(cache_root, cache_name, sha256)?;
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

    /// Return the cache directory for one SHA-256.
    fn cache_dir(
        cache_root: Option<&Path>,
        cache_name: &'static str,
        sha256: &str,
    ) -> Result<PathBuf, BuildError> {
        let Some(root) = cache_root else {
            return Err(BuildError::MissingCacheRoot { cache: cache_name });
        };
        let directory = root.join(sha256);
        std::fs::create_dir_all(&directory).map_err(|source| BuildError::CacheDir {
            path: directory.clone(),
            source,
        })?;
        Ok(directory)
    }

    /// An error from resolving a build payload.
    #[derive(Debug)]
    pub(crate) enum BuildError {
        /// The builder has no source.
        MissingSource {
            /// The cache name of the payload.
            cache: &'static str,
        },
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
                Self::MissingSource { cache } => write!(
                    formatter,
                    "The {cache} payload has no source. Set its file or download URL."
                ),
                Self::MissingCacheRoot { cache } => write!(
                    formatter,
                    "The {cache} payload needs a build cache directory for its download."
                ),
                Self::EmptyPayload { cache } => {
                    write!(formatter, "The {cache} payload source gave no bytes.")
                }
                Self::ReadFile { path, source } => write!(
                    formatter,
                    "The build cannot read `{}`: {source}",
                    path.display()
                ),
                Self::Download { url, source } => {
                    write!(formatter, "The build cannot download `{url}`: {source}")
                }
                Self::DownloadRead { url, source } => write!(
                    formatter,
                    "The build cannot read the download from `{url}`: {source}"
                ),
                Self::ChecksumMismatch {
                    url,
                    expected,
                    actual,
                } => write!(
                    formatter,
                    "The download from `{url}` has SHA-256 {actual}, not {expected}."
                ),
                Self::CacheDir { path, source } => write!(
                    formatter,
                    "The build cannot use the payload cache `{}`: {source}",
                    path.display()
                ),
                Self::WriteCache { path, source } => write!(
                    formatter,
                    "The build cannot write the payload cache file `{}`: {source}",
                    path.display()
                ),
                Self::Decompress { reason } => write!(
                    formatter,
                    "The Debian package cannot be decompressed: {reason}"
                ),
                Self::ReadDeb { source } => {
                    write!(formatter, "The Debian package cannot be read: {source}")
                }
                Self::MissingDebMember { name } => {
                    write!(formatter, "The Debian package has no `{name}` member.")
                }
                Self::MissingDebFile { name } => {
                    write!(formatter, "The Debian package has no `{name}` binary.")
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
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;

    /// A builder for one extracted payload.
    ///
    /// Set the bytes, cache name, and file name. The builder extracts the
    /// bytes as a real file on the host at a stable path.
    pub(crate) struct PayloadBuilder {
        /// The payload bytes.
        bytes: Option<&'static [u8]>,
        /// The cache directory name.
        cache: Option<&'static str>,
        /// The file name on disk.
        file_name: Option<&'static str>,
    }

    impl PayloadBuilder {
        /// Create an empty payload builder.
        pub(crate) fn new() -> Self {
            Self {
                bytes: None,
                cache: None,
                file_name: None,
            }
        }

        /// Set the payload bytes.
        pub(crate) fn bytes(mut self, bytes: &'static [u8]) -> Self {
            self.bytes = Some(bytes);
            self
        }

        /// Set the cache directory name.
        pub(crate) fn cache(mut self, cache: &'static str) -> Self {
            self.cache = Some(cache);
            self
        }

        /// Set the file name on disk.
        pub(crate) fn file_name(mut self, file_name: &'static str) -> Self {
            self.file_name = Some(file_name);
            self
        }

        /// Extract the payload and return its directory.
        ///
        /// The call returns `None` when the builder sets no bytes.
        pub(crate) fn build(self) -> Result<Option<Payload>, Error> {
            let Some(bytes) = self.bytes else {
                return Ok(None);
            };
            let cache = self.cache.ok_or(Error::MissingCache)?;
            let file_name = self.file_name.ok_or(Error::MissingFileName)?;
            let directory = ensure_extracted(cache, file_name, bytes)
                .map_err(|source| Error::Io { cache, source })?;
            Ok(Some(Payload { directory }))
        }
    }

    /// One extracted payload.
    #[derive(Debug)]
    pub(crate) struct Payload {
        /// The extracted directory.
        directory: PathBuf,
    }

    impl Payload {
        /// Return the extracted directory.
        pub(crate) fn directory(&self) -> &Path {
            &self.directory
        }
    }

    /// An error from preparing an embedded payload.
    #[derive(Debug, thiserror::Error)]
    pub(crate) enum Error {
        /// The builder has no cache directory name.
        #[error("the payload cache name is not set. Set the cache name before the build.")]
        MissingCache,
        /// The builder has no file name.
        #[error("the payload file name is not set. Set the file name before the build.")]
        MissingFileName,
        /// The cache directory cannot be created or written.
        #[error(
            "the {cache} payload cache could not be used: {source}. Check the temp directory permissions."
        )]
        Io {
            /// The cache directory name.
            cache: &'static str,
            /// The OS error.
            #[source]
            source: std::io::Error,
        },
    }

    impl Error {
        /// Return a stable code for this error.
        pub(crate) fn code(&self) -> &str {
            match self {
                Self::MissingCache => "cli.missing_payload_cache",
                Self::MissingFileName => "cli.missing_payload_file_name",
                Self::Io { .. } => "cli.io",
            }
        }
    }

    /// Extract `bytes` as `file_name` under the temporary `root` directory.
    ///
    /// The directory is keyed by length and an FNV-1a hash of the bytes, so a
    /// rebuilt binary with a newer payload extracts beside the old one instead of
    /// racing it. An existing file of the right length is reused without a
    /// rewrite: the name is content-addressed, and the consumers only read it.
    fn ensure_extracted(
        root: &str,
        file_name: &str,
        bytes: &[u8],
    ) -> Result<PathBuf, std::io::Error> {
        let dir =
            std::env::temp_dir()
                .join(root)
                .join(format!("{:016x}-{}", fnv1a(bytes), bytes.len()));
        let target = dir.join(file_name);
        if std::fs::metadata(&target).is_ok_and(|meta| meta.len() == bytes.len() as u64) {
            make_executable_best_effort(&target);
            return Ok(dir);
        }

        std::fs::create_dir_all(&dir)?;
        let tmp = dir.join(format!(".tmp-{}-{file_name}", std::process::id()));
        std::fs::write(&tmp, bytes)?;
        match std::fs::rename(&tmp, &target) {
            Ok(()) => {}
            Err(_) => {
                // Another worker extracted the same content first.
                let _ = std::fs::remove_file(&tmp);
                if !target.is_file() {
                    std::fs::write(&target, bytes)?;
                }
            }
        }
        make_executable_best_effort(&target);
        Ok(dir)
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

    /// FNV-1a offset basis: the hash state before the first byte.
    const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    /// FNV-1a prime: the multiplier applied after each byte.
    const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

    /// FNV-1a 64-bit hash, enough to key the extraction directory.
    pub(super) fn fnv1a(bytes: &[u8]) -> u64 {
        let mut hash = FNV1A_OFFSET_BASIS;
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(FNV1A_PRIME);
        }
        hash
    }

    /// The extracted directory for each payload in this CLI process.
    static DIRECTORIES: OnceLock<BTreeMap<&'static str, PathBuf>> = OnceLock::new();

    /// Extract every embedded payload and record its directory.
    pub(crate) fn prepare_all() -> Result<(), Error> {
        let mut directories = BTreeMap::new();
        for embedded in crate::embedded::list() {
            let Some(payload) = PayloadBuilder::new()
                .bytes(embedded.bytes)
                .cache(embedded.cache)
                .file_name(embedded.file_name)
                .build()?
            else {
                continue;
            };
            directories.insert(embedded.cache, payload.directory().to_path_buf());
        }
        let _ = DIRECTORIES.set(directories);
        Ok(())
    }

    /// Return the extracted directory for `cache`, if the build embedded it.
    pub(crate) fn directory(cache: &str) -> Option<PathBuf> {
        DIRECTORIES.get()?.get(cache).cloned()
    }
}

#[cfg(cakwe_runtime)]
pub(crate) use runtime::{directory, prepare_all};

#[cfg(test)]
mod tests {
    use super::runtime::{Error, PayloadBuilder, fnv1a};

    #[test]
    fn fnv1a_is_stable() {
        // FNV-1a of "cakwe" under the standard parameters.
        assert_eq!(fnv1a(b"cakwe"), 0xd728_893a_8ee3_0692);
    }

    #[test]
    fn builder_extracts_the_named_file() -> Result<(), Box<dyn std::error::Error>> {
        let payload = PayloadBuilder::new()
            .bytes(b"fake payload")
            .cache("cakwe-payload-test")
            .file_name("payload.bin")
            .build()?;
        assert!(payload.is_some(), "the builder must return a payload");
        let Some(payload) = payload else {
            return Ok(());
        };

        let extracted = std::fs::read(payload.directory().join("payload.bin"))?;
        assert_eq!(
            extracted, b"fake payload",
            "extracted file must hold the embedded bytes"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn builder_marks_the_extracted_file_executable() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        let payload = PayloadBuilder::new()
            .bytes(b"fake payload")
            .cache("cakwe-payload-test-exec")
            .file_name("payload.bin")
            .build()?;
        assert!(payload.is_some(), "the builder must return a payload");
        let Some(payload) = payload else {
            return Ok(());
        };
        let mode = std::fs::metadata(payload.directory().join("payload.bin"))?
            .permissions()
            .mode();
        assert_ne!(mode & 0o111, 0, "the extracted payload must be executable");
        Ok(())
    }

    #[test]
    fn builder_requires_a_cache_and_file_name() -> Result<(), Box<dyn std::error::Error>> {
        assert!(matches!(
            PayloadBuilder::new().bytes(b"fake").build(),
            Err(Error::MissingCache)
        ));
        assert!(matches!(
            PayloadBuilder::new()
                .bytes(b"fake")
                .cache("cakwe-test")
                .build(),
            Err(Error::MissingFileName)
        ));
        Ok(())
    }

    #[test]
    fn builder_returns_none_without_bytes() -> Result<(), Box<dyn std::error::Error>> {
        assert!(PayloadBuilder::new().build()?.is_none());
        Ok(())
    }

    fn all_runtime_errors() -> Vec<Error> {
        vec![
            Error::MissingCache,
            Error::MissingFileName,
            Error::Io {
                cache: "cakwe-test",
                source: std::io::Error::other("test failure"),
            },
        ]
    }

    #[test]
    fn payload_error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<Error>();
    }

    #[test]
    fn payload_error_codes_are_unique() {
        let errors = all_runtime_errors();
        let codes: std::collections::BTreeSet<_> = errors.iter().map(Error::code).collect();
        assert_eq!(codes.len(), errors.len());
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
