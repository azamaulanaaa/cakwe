//! Source downloads for the cakwe-clang helper.
//!
//! The downloader builder holds the download timing values.
//! The builder defaults the connect timeout to 30 seconds.
//! The builder defaults the retry count to 3.
//! The builder defaults the overall time limit to 600 seconds.
//! The built downloader fetches one verified file at a time.
//! This module depends on paths and hashes only.
//! The module reads no driver config.
//!
//! File downloads run in process through `ureq`.
//! No download tool subprocess runs.

use crate::fsutil;
use crate::fsutil::FsError;
use std::path::Path;

/// The download connect timeout, in seconds.
const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 30;
/// The download retry count.
const DEFAULT_RETRIES: u64 = 3;
/// The download overall time limit, in seconds.
///
/// The downloads are tarballs of tens to hundreds of
/// mebibytes. Six hundred seconds covers a slow link without
/// letting a stalled download hang the build for good.
const DEFAULT_MAX_TIME_SECS: u64 = 600;

/// The largest file that one download writes, in bytes.
pub const MAX_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;

/// The maximum redirect count that the download HTTP agent follows.
///
/// The value matches the ureq default of 5. A smaller value rejects
/// longer redirect chains sooner.
const MAX_REDIRECTS: u32 = 5;

/// The download stream buffer size in bytes.
///
/// The value sets the per-read stack buffer and chunk size. A larger value
/// increases stack use per reader and reduces read and write calls. Each
/// response read fills this stack buffer before the copy loop writes the
/// chunk to the temporary file.
const DOWNLOAD_BUFFER_BYTES: usize = 64 * 1024;

/// One error of the downloader.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DownloaderError {
    /// The downloaded file does not match the expected SHA-256 value.
    #[error("the download sha256 is `{actual}` but the pin is `{expected}`")]
    ChecksumMismatch {
        /// The SHA-256 value that the file holds.
        actual: String,
        /// The pinned SHA-256 value.
        expected: String,
    },
    /// A download timeout value is zero.
    #[error(
        "the download timeout `{seconds}` is zero. \
         Set a positive download timeout."
    )]
    InvalidTimeout {
        /// The timeout value in seconds.
        seconds: u64,
    },
    /// The download request failed.
    #[error("the download from `{url}` failed: {message}")]
    DownloadFailed {
        /// The URL that the download failed to fetch.
        url: String,
        /// The HTTP client error text.
        message: String,
    },
    /// The download exceeds the size limit.
    #[error("the download from `{url}` exceeds the size limit of 512 MiB")]
    DownloadTooLarge {
        /// The URL that exceeds the size limit.
        url: String,
    },
    /// A file system error of a cache or download step.
    #[error(transparent)]
    Fs(#[from] FsError),
}

const _: () = {
    const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<DownloaderError>();
};

/// The builder of one [`Downloader`].
///
/// The connect timeout defaults to 30 seconds.
/// The retry count defaults to 3.
/// The overall time limit defaults to 600 seconds.
/// Each setter consumes the builder and returns it.
/// The last call to one setter wins.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct DownloaderBuilder {
    connect_timeout_secs: u64,
    retries: u64,
    max_time_secs: u64,
}

impl Default for DownloaderBuilder {
    fn default() -> Self {
        Self {
            connect_timeout_secs: DEFAULT_CONNECT_TIMEOUT_SECS,
            retries: DEFAULT_RETRIES,
            max_time_secs: DEFAULT_MAX_TIME_SECS,
        }
    }
}

impl DownloaderBuilder {
    /// Build a downloader builder with the default timing values.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the download connect timeout in seconds.
    ///
    /// The default is 30 seconds.
    /// The last call wins.
    #[must_use]
    pub fn connect_timeout_secs(mut self, seconds: u64) -> Self {
        self.connect_timeout_secs = seconds;
        self
    }

    /// Set the download retry count.
    ///
    /// The default is 3 retries.
    /// Zero retries is valid.
    /// The last call wins.
    #[must_use]
    pub fn retries(mut self, retries: u64) -> Self {
        self.retries = retries;
        self
    }

    /// Set the download overall time limit in seconds.
    ///
    /// The default is 600 seconds.
    /// The last call wins.
    #[must_use]
    pub fn max_time_secs(mut self, seconds: u64) -> Self {
        self.max_time_secs = seconds;
        self
    }

    /// Build the downloader.
    ///
    /// The function rejects a zero connect timeout.
    /// The function rejects a zero overall time limit.
    ///
    /// # Errors
    ///
    /// The function returns `InvalidTimeout` for a zero timeout value.
    pub fn build(self) -> Result<Downloader, DownloaderError> {
        if self.connect_timeout_secs == 0 {
            return Err(DownloaderError::InvalidTimeout {
                seconds: self.connect_timeout_secs,
            });
        }
        if self.max_time_secs == 0 {
            return Err(DownloaderError::InvalidTimeout {
                seconds: self.max_time_secs,
            });
        }
        Ok(Downloader {
            connect_timeout_secs: self.connect_timeout_secs,
            retries: self.retries,
            max_time_secs: self.max_time_secs,
        })
    }
}

/// One downloader with fixed download timing values.
///
/// The downloader holds no paths and no pins.
/// Each method takes the paths and the pins it needs.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct Downloader {
    connect_timeout_secs: u64,
    retries: u64,
    max_time_secs: u64,
}

impl Downloader {
    /// Ensure the tarball at `tarball` matches `expected_sha`.
    ///
    /// The name stays tarball-wide. The logic is the generic
    /// verified download in [`Downloader::download`]. Only the
    /// progress messages name the tarball cache step.
    /// A matching cached tarball returns at once.
    /// A wrong cached tarball is deleted and downloaded again.
    /// The download lands in a temporary file first.
    /// The temporary file is verified and renamed.
    ///
    /// # Errors
    ///
    /// The function returns `ChecksumMismatch` for a wrong download.
    /// The function returns `DownloadFailed` for a failed request.
    pub fn ensure_tarball(
        &self,
        tarball: &Path,
        url: &str,
        expected_sha: &str,
    ) -> Result<(), DownloaderError> {
        if fsutil::path_exists(tarball) {
            let actual = fsutil::sha256_file_hex(tarball)?;
            if actual == expected_sha {
                return Ok(());
            }
            eprintln!("The tarball has the wrong SHA-256. The build downloads it again.");
            std::fs::remove_file(tarball).map_err(|source| FsError::WriteFile {
                path: tarball.to_path_buf(),
                source,
            })?;
        }

        println!("The build downloads the tarball.");
        self.download(url, tarball, expected_sha)
    }

    /// Download one file from `url` to `dest` and verify its SHA-256.
    ///
    /// A matching cached file at `dest` returns at once.
    /// A wrong cached file is deleted and downloaded again.
    /// The download lands in a unique temporary file first.
    /// The temporary file sits in the `dest` directory.
    /// The temporary file is verified and renamed to `dest`.
    /// A failed attempt deletes its temporary file.
    /// A failed request retries up to the retry count.
    /// A checksum mismatch does not retry.
    ///
    /// # Errors
    ///
    /// The function returns `ChecksumMismatch` for a wrong download.
    /// The function returns `DownloadFailed` for a failed request.
    /// The function returns `DownloadTooLarge` past the size limit.
    pub fn download(
        &self,
        url: &str,
        dest: &Path,
        expected_sha: &str,
    ) -> Result<(), DownloaderError> {
        if fsutil::path_exists(dest) {
            let actual = fsutil::sha256_file_hex(dest)?;
            if actual == expected_sha {
                return Ok(());
            }
            std::fs::remove_file(dest).map_err(|source| FsError::WriteFile {
                path: dest.to_path_buf(),
                source,
            })?;
        }

        let parent_dir = dest
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::create_dir_all(parent_dir).map_err(|source| FsError::CreateDir {
            path: parent_dir.to_path_buf(),
            source,
        })?;

        let agent = ureq::AgentBuilder::new()
            .timeout_connect(std::time::Duration::from_secs(self.connect_timeout_secs))
            .timeout(std::time::Duration::from_secs(self.max_time_secs))
            .redirects(MAX_REDIRECTS)
            .build();
        let mut attempt: u64 = 0;
        let mut temp = loop {
            // One unique temporary file per attempt. The file deletes
            // itself when the attempt ends without a persist.
            let mut candidate = tempfile::NamedTempFile::new_in(parent_dir).map_err(|source| {
                FsError::WriteFile {
                    path: parent_dir.to_path_buf(),
                    source,
                }
            })?;
            let candidate_path = candidate.path().to_path_buf();
            match fetch_to_temp(&agent, url, candidate.as_file_mut(), &candidate_path) {
                Ok(()) => break candidate,
                Err(error @ DownloaderError::DownloadFailed { .. }) => {
                    if attempt >= self.retries {
                        return Err(error);
                    }
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        };

        let actual = fsutil::sha256_file_hex(temp.path())?;
        if actual != expected_sha {
            return Err(DownloaderError::ChecksumMismatch {
                actual,
                expected: expected_sha.to_owned(),
            });
        }
        let temp_path = temp.path().to_path_buf();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            temp.as_file_mut()
                .set_permissions(std::fs::Permissions::from_mode(0o644))
                .map_err(|source| FsError::WriteFile {
                    path: temp_path.clone(),
                    source,
                })?;
        }
        temp.persist(dest).map_err(|error| FsError::WriteFile {
            path: dest.to_path_buf(),
            source: error.error,
        })?;
        Ok(())
    }
}

/// Fetch one URL into one open temporary file.
///
/// The function streams the response body to the file.
/// The function stops past the download size limit.
///
/// # Errors
///
/// The function returns `DownloadFailed` for a failed request.
/// The function returns `DownloadTooLarge` past the size limit.
/// The function returns `WriteFile` for a write failure.
fn fetch_to_temp(
    agent: &ureq::Agent,
    url: &str,
    file: &mut std::fs::File,
    temp_path: &Path,
) -> Result<(), DownloaderError> {
    use std::io::{Read, Write};

    let response = agent
        .get(url)
        .call()
        .map_err(|source| DownloaderError::DownloadFailed {
            url: url.to_owned(),
            message: source.to_string(),
        })?;
    let mut reader = response.into_reader();
    let limit = MAX_DOWNLOAD_BYTES;
    let mut total: u64 = 0;
    let mut buffer = [0u8; DOWNLOAD_BUFFER_BYTES];
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|source| DownloaderError::DownloadFailed {
                url: url.to_owned(),
                message: source.to_string(),
            })?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > limit {
            return Err(DownloaderError::DownloadTooLarge {
                url: url.to_owned(),
            });
        }
        file.write_all(&buffer[..read])
            .map_err(|source| FsError::WriteFile {
                path: temp_path.to_path_buf(),
                source,
            })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{DownloaderBuilder, DownloaderError};
    use crate::fsutil;
    use std::path::PathBuf;

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    fn default_downloader() -> TestResult<super::Downloader> {
        Ok(DownloaderBuilder::new().build()?)
    }

    /// Serve `body` once over local HTTP and return the URL.
    fn serve_once(body: Vec<u8>) -> TestResult<String> {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut request = [0u8; 2048];
                let _ = stream.read(&mut request);
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });
        Ok(format!("http://{addr}/fixture.tar.gz"))
    }

    #[test]
    fn downloader_builder_defaults_match_the_download_values() {
        let builder = DownloaderBuilder::new();
        assert_eq!(builder.connect_timeout_secs, 30);
        assert_eq!(builder.retries, 3);
        assert_eq!(builder.max_time_secs, 600);
    }

    #[test]
    fn downloader_builder_setters_keep_the_last_call() {
        let builder = DownloaderBuilder::new()
            .connect_timeout_secs(10)
            .connect_timeout_secs(20)
            .retries(1)
            .retries(0)
            .max_time_secs(120);
        assert_eq!(builder.connect_timeout_secs, 20);
        assert_eq!(builder.retries, 0);
        assert_eq!(builder.max_time_secs, 120);
    }

    #[test]
    fn downloader_builder_rejects_a_zero_timeout() {
        let result = DownloaderBuilder::new().connect_timeout_secs(0).build();
        assert!(result.is_err(), "a zero connect timeout must fail");
        if let Err(error) = result {
            assert!(matches!(
                error,
                DownloaderError::InvalidTimeout { seconds: 0 }
            ));
            assert_eq!(
                error.to_string(),
                "the download timeout `0` is zero. Set a positive download timeout."
            );
        }
        let result = DownloaderBuilder::new().max_time_secs(0).build();
        assert!(result.is_err(), "a zero time limit must fail");
    }

    #[test]
    fn ensure_tarball_accepts_a_matching_cache() -> TestResult<()> {
        let dir = std::env::temp_dir().join(format!("cakwe-clang-download-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("tarballs"))?;
        let tarball = dir.join("tarballs/payload.tar.gz");
        std::fs::write(&tarball, b"fake tarball")?;
        let expected = fsutil::sha256_file_hex(&tarball)?;
        // The url is never read because the cache matches.
        default_downloader()?.ensure_tarball(&tarball, "invalid://unused", &expected)?;
        assert!(tarball.is_file());
        Ok(())
    }

    #[test]
    fn ensure_tarball_rejects_a_checksum_mismatch_download() -> TestResult<()> {
        let dir = std::env::temp_dir().join(format!(
            "cakwe-clang-download-mismatch-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        let fixture: PathBuf = dir.join("fixture.tar.gz");
        std::fs::write(&fixture, b"fixture bytes")?;
        let tarball: PathBuf = dir.join("payload.tar.gz");
        let url = serve_once(std::fs::read(&fixture)?)?;
        let result = default_downloader()?.ensure_tarball(
            &tarball,
            &url,
            "0000000000000000000000000000000000000000000000000000000000000000",
        );
        assert!(result.is_err(), "a wrong checksum must fail");
        if let Err(error) = result {
            assert!(
                matches!(error, DownloaderError::ChecksumMismatch { .. }),
                "{error}"
            );
            let actual = fsutil::sha256_file_hex(&fixture)?;
            assert!(
                error.to_string().contains(&actual),
                "message {error} must state the actual checksum {actual}"
            );
        }
        assert!(!tarball.exists(), "a rejected download must not install");
        Ok(())
    }

    #[test]
    fn ensure_tarball_rejects_a_wrong_download() -> TestResult<()> {
        let dir =
            std::env::temp_dir().join(format!("cakwe-clang-download-wrong-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let tarball: PathBuf = dir.join("payload.tar.gz");
        // A request against an invalid url fails before any checksum.
        let result = default_downloader()?.ensure_tarball(&tarball, "invalid://unused", "00");
        assert!(result.is_err(), "a failed download must fail");
        Ok(())
    }

    fn test_io_error() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::NotFound, "test error")
    }

    fn all_errors() -> Vec<DownloaderError> {
        vec![
            DownloaderError::ChecksumMismatch {
                actual: "aaaa".to_owned(),
                expected: "bbbb".to_owned(),
            },
            DownloaderError::InvalidTimeout { seconds: 0 },
            DownloaderError::DownloadFailed {
                url: "https://example.invalid/payload.tar.gz".to_owned(),
                message: "test error".to_owned(),
            },
            DownloaderError::DownloadTooLarge {
                url: "https://example.invalid/payload.tar.gz".to_owned(),
            },
            DownloaderError::Fs(crate::fsutil::FsError::ReadFile {
                path: PathBuf::from("/tmp/input"),
                source: test_io_error(),
            }),
            DownloaderError::Fs(crate::fsutil::FsError::WriteFile {
                path: PathBuf::from("/tmp/output"),
                source: test_io_error(),
            }),
            DownloaderError::Fs(crate::fsutil::FsError::CreateDir {
                path: PathBuf::from("/tmp/dir"),
                source: test_io_error(),
            }),
        ]
    }

    #[test]
    fn downloader_error_messages_hold_no_semicolon() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message for {error} holds a semicolon: {message}"
            );
        }
    }

    #[test]
    fn download_too_large_message_states_the_limit() {
        let error = DownloaderError::DownloadTooLarge {
            url: "https://example.invalid/payload.tar.gz".to_owned(),
        };
        assert_eq!(
            error.to_string(),
            "the download from `https://example.invalid/payload.tar.gz` exceeds the size limit of 512 MiB"
        );
    }
}
