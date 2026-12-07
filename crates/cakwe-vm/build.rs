//! Reject hosts that libkrun cannot run on, and embed libkrunfw when asked.
//!
//! Supported hosts are Unix (KVM on Linux, HVF on macOS) and Windows
//! (Windows Hypervisor Platform). The guest control transport is the
//! AF_UNIX socket the VMM maps to the guest control vsock port: a real
//! Unix socket on Unix hosts, and WinSock AF_UNIX (Windows 10 1809+) on
//! Windows hosts.
//!
//! # Embedding libkrunfw
//!
//! Which libkrunfw gets embedded is decided in this order:
//!
//! 1. `CAKWE_LIBKRUNFW_BIN` names a libkrunfw shared library for the
//!    target. That file is embedded.
//! 2. Otherwise the pinned artifact for the target is downloaded from
//!    `CAKWE_LIBKRUNFW_URL_BASE` (or the default release location).
//!    Its SHA-256 is verified. It is embedded. A mismatch fails the
//!    build. This tier is the default.
//! 3. Docs.rs builds embed nothing. Docs.rs has no network access
//!    and builds no runnable binary.
//!
//! The build always embeds libkrunfw, except on docs.rs.
//! `CAKWE_LIBKRUNFW_DOWNLOAD=0` without the file variable fails the
//! build. It cannot select the system library at runtime.
//!
//! Build every variant from source with `scripts/build-libkrunfw.sh`.
//! It writes the three artifacts and their SHA-256 sums. Publish them
//! at the release location below (or any static file host) for tier 2.
//!
//! The embedded library must match the pinned libkrun's expectations:
//! libkrunfw ABI 6 (`krunfw_get_version() == 6`). A library built for a
//! different ABI is rejected by libkrun at VM start. The parent
//! process extracts the embedded copy at VM start and points the
//! worker's loader search path at the extraction directory.

use std::fmt;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

/// Default location of the pinned libkrunfw artifacts.
///
/// Publish the files named by [`PinnedArtifact::file_name`] there.
/// Override with `CAKWE_LIBKRUNFW_URL_BASE` for mirrors or local test
/// servers.
const DEFAULT_URL_BASE: &str =
    "https://github.com/azamaulanaaa/cakwe/releases/download/libkrunfw-v0.1.0";

/// SHA-256 of `libkrunfw-x86_64-linux.so.6.0.0` from `scripts/build-libkrunfw.sh`.
const SHA256_X86_64_LINUX: &str =
    "48f7c55dfc0889cc716e69423ef7fd322f90511679e46964bc5d0459cd029ada";
/// SHA-256 of `libkrunfw-aarch64-linux.so.6.0.0` from `scripts/build-libkrunfw.sh`.
const SHA256_AARCH64_LINUX: &str =
    "a79932889823034273d9466bae45c18dbd1c8c6cd8a3d0648cade3ce67f855e1";
/// SHA-256 of `libkrunfw-x86_64-windows.dll` from `scripts/build-libkrunfw.sh`.
const SHA256_X86_64_WINDOWS: &str =
    "0489e1460c3a345381abaf455c3d77accdddf0648aeb06c7245f212550a7ac1d";
/// SHA-256 of `libkrunfw-aarch64-windows.dll` from `scripts/build-libkrunfw.sh`.
const SHA256_AARCH64_WINDOWS: &str =
    "1ac2a48798df081f718012ff52e260d6f18a1a86eaad1e6dc58ceacc579b62b1";
/// SHA-256 of `libkrunfw-aarch64-macos.dylib` from `scripts/build-libkrunfw.sh`.
const SHA256_AARCH64_MACOS: &str =
    "c82bfa4bbdbd7a9c26b86623db974883e849e692488816667cf692501749bbf8";

/// Upper bound for a libkrunfw download, in bytes (64 MiB).
///
/// The library embeds a guest kernel image and is roughly 25 MiB.
/// The bound sits well above that. It stops a hostile or broken
/// mirror from filling the build machine's disk.
const MAX_LIBKRUNFW_BYTES: u64 = 64 * 1024 * 1024;

fn main() {
    if let Err(error) = try_main() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn try_main() -> Result<(), BuildError> {
    if std::env::var_os("CARGO_CFG_UNIX").is_none()
        && std::env::var_os("CARGO_CFG_WINDOWS").is_none()
    {
        return Err(BuildError::UnsupportedHost);
    }

    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").ok_or(BuildError::MissingOutDir)?);
    let data_file = out_dir.join("kernel_data.rs");

    println!("cargo:rerun-if-env-changed=CAKWE_LIBKRUNFW_BIN");
    println!("cargo:rerun-if-env-changed=CAKWE_LIBKRUNFW_DOWNLOAD");
    println!("cargo:rerun-if-env-changed=CAKWE_LIBKRUNFW_URL_BASE");

    // Docs.rs builds documentation only. It has no network access and
    // runs no binary. Embedding there would only add a download that
    // cannot succeed, so docs.rs is the one no-embed exception. An
    // explicit file variable still embeds there when set.
    let docs_build =
        std::env::var_os("DOCS_RS").is_some() && std::env::var_os("CAKWE_LIBKRUNFW_BIN").is_none();
    let data = if docs_build {
        None
    } else {
        let source = Source::from_env()?;
        let data = source.load()?;
        if data.is_empty() {
            let origin = source.origin();
            return Err(BuildError::EmptyArtifact {
                origin: origin.to_owned(),
            });
        }
        Some(data)
    };

    let embedded = match data {
        Some(data) => {
            let dest = out_dir.join("libkrunfw.bin");
            std::fs::write(&dest, &data).map_err(|source| BuildError::CopyToOutDir { source })?;
            Some(dest)
        }
        None => None,
    };

    let body = match embedded {
        Some(_) => {
            "pub(crate) static EMBEDDED_LIBKRUNFW: Option<&[u8]> = \
                    Some(include_bytes!(\"libkrunfw.bin\"));\n"
        }
        None => "pub(crate) static EMBEDDED_LIBKRUNFW: Option<&[u8]> = None;\n",
    };
    std::fs::write(&data_file, body).map_err(|source| BuildError::WriteGenerated { source })?;

    Ok(())
}

/// Where the embedded libkrunfw bytes come from.
///
/// The build always embeds libkrunfw. An explicit file wins over the
/// download. The download is the default. See the module docs.
enum Source {
    /// Read the file named by `CAKWE_LIBKRUNFW_BIN`.
    Explicit(PathBuf),
    /// Download the pinned artifact for this target.
    Download,
}

impl Source {
    /// Decide the source from the environment.
    ///
    /// `CAKWE_LIBKRUNFW_BIN` wins when set. Otherwise the download
    /// applies. The one opt-out is an error: `CAKWE_LIBKRUNFW_DOWNLOAD=0`
    /// without the file variable cannot select a source, because the
    /// build must embed. Docs.rs never reaches this function (see
    /// `try_main`).
    fn from_env() -> Result<Self, BuildError> {
        if let Some(path) = std::env::var_os("CAKWE_LIBKRUNFW_BIN") {
            return Ok(Self::Explicit(PathBuf::from(path)));
        }
        if download_opted_out() {
            return Err(BuildError::EmbeddingRequired);
        }
        Ok(Self::Download)
    }

    /// Return a short name for this source, for error messages.
    fn origin(&self) -> &'static str {
        match self {
            Self::Explicit(_) => "CAKWE_LIBKRUNFW_BIN",
            Self::Download => "the libkrunfw download",
        }
    }

    /// Load the bytes for this source.
    fn load(&self) -> Result<Vec<u8>, BuildError> {
        match self {
            Self::Explicit(path) => {
                // Rebuild when the artifact itself changes, not only
                // when the variable changes: pointing the variable at a
                // rebuilt libkrunfw must re-embed it.
                println!("cargo:rerun-if-changed={}", path.display());
                let data = std::fs::read(path).map_err(|source| BuildError::ReadArtifact {
                    path: path.clone(),
                    source,
                })?;
                Ok(data)
            }
            Self::Download => download_pinned(),
        }
    }
}

/// Return `true` when `CAKWE_LIBKRUNFW_DOWNLOAD` opts out explicitly.
///
/// The values `0`, `false`, `no`, and `off` (and the empty string)
/// opt out. With no file variable, opting out fails the build: the
/// build must embed libkrunfw.
fn download_opted_out() -> bool {
    match std::env::var_os("CAKWE_LIBKRUNFW_DOWNLOAD") {
        Some(value) => matches!(
            value.to_string_lossy().as_ref(),
            "" | "0" | "false" | "no" | "off"
        ),
        None => false,
    }
}

/// A libkrunfw artifact pinned for one host target.
enum PinnedArtifact {
    /// `libkrunfw-x86_64-linux.so.6.0.0` for Linux x86_64 hosts.
    LinuxX86_64,
    /// `libkrunfw-aarch64-linux.so.6.0.0` for Linux arm64 hosts.
    LinuxAarch64,
    /// `libkrunfw-x86_64-windows.dll` for Windows x86_64 hosts.
    WindowsX86_64,
    /// `libkrunfw-aarch64-windows.dll` for Windows arm64 hosts.
    WindowsAarch64,
    /// `libkrunfw-aarch64-macos.dylib` for macOS arm64 hosts.
    MacosAarch64,
}

impl PinnedArtifact {
    /// Return the pinned artifact for `target`, if one exists.
    fn for_target(target: &str) -> Option<Self> {
        match target {
            "x86_64-unknown-linux-gnu" | "x86_64-unknown-linux-musl" => Some(Self::LinuxX86_64),
            "aarch64-unknown-linux-gnu" | "aarch64-unknown-linux-musl" => Some(Self::LinuxAarch64),
            "x86_64-pc-windows-gnu" | "x86_64-pc-windows-msvc" => Some(Self::WindowsX86_64),
            "aarch64-pc-windows-msvc" => Some(Self::WindowsAarch64),
            "aarch64-apple-darwin" => Some(Self::MacosAarch64),
            _ => None,
        }
    }

    /// Return the published file name for this artifact.
    fn file_name(&self) -> &'static str {
        match self {
            Self::LinuxX86_64 => "libkrunfw-x86_64-linux.so.6.0.0",
            Self::LinuxAarch64 => "libkrunfw-aarch64-linux.so.6.0.0",
            Self::WindowsX86_64 => "libkrunfw-x86_64-windows.dll",
            Self::WindowsAarch64 => "libkrunfw-aarch64-windows.dll",
            Self::MacosAarch64 => "libkrunfw-aarch64-macos.dylib",
        }
    }

    /// Return the expected SHA-256 of this artifact, as lowercase hex.
    fn sha256(&self) -> &'static str {
        match self {
            Self::LinuxX86_64 => SHA256_X86_64_LINUX,
            Self::LinuxAarch64 => SHA256_AARCH64_LINUX,
            Self::WindowsX86_64 => SHA256_X86_64_WINDOWS,
            Self::WindowsAarch64 => SHA256_AARCH64_WINDOWS,
            Self::MacosAarch64 => SHA256_AARCH64_MACOS,
        }
    }
}

/// Download the pinned artifact for this target and verify its hash.
fn download_pinned() -> Result<Vec<u8>, BuildError> {
    let target = std::env::var("TARGET").unwrap_or_default();
    let artifact =
        PinnedArtifact::for_target(&target).ok_or_else(|| BuildError::NoPinnedArtifact {
            target: target.clone(),
        })?;
    let base = std::env::var_os("CAKWE_LIBKRUNFW_URL_BASE").map_or_else(
        || DEFAULT_URL_BASE.to_owned(),
        |value| value.to_string_lossy().into_owned(),
    );
    let url = format!(
        "{}/{file_name}",
        base.trim_end_matches('/'),
        file_name = artifact.file_name()
    );

    let mut response = ureq::get(&url)
        .call()
        .map_err(|source| BuildError::Download {
            url: url.clone(),
            source,
        })?;
    let data = response
        .body_mut()
        .with_config()
        .limit(MAX_LIBKRUNFW_BYTES)
        .read_to_vec()
        .map_err(|source| BuildError::ReadDownload {
            url: url.clone(),
            source,
        })?;

    let actual = format!("{:x}", Sha256::digest(&data));
    let expected = artifact.sha256();
    if actual != expected {
        return Err(BuildError::HashMismatch {
            url,
            expected: expected.to_owned(),
            actual,
        });
    }
    Ok(data)
}

/// An error from this build script.
///
/// Messages use short active sentences. Each sentence has one idea.
#[derive(Debug)]
enum BuildError {
    /// The host is neither Unix nor Windows.
    UnsupportedHost,
    /// Cargo did not set `OUT_DIR`.
    MissingOutDir,
    /// The explicit libkrunfw file cannot be read.
    ReadArtifact {
        /// The file that cannot be read.
        path: PathBuf,
        /// The OS error.
        source: std::io::Error,
    },
    /// The selected libkrunfw source gave no bytes.
    EmptyArtifact {
        /// Where the bytes were supposed to come from.
        origin: String,
    },
    /// The embedded copy cannot be written into `OUT_DIR`.
    CopyToOutDir {
        /// The OS error.
        source: std::io::Error,
    },
    /// The generated data file cannot be written.
    WriteGenerated {
        /// The OS error.
        source: std::io::Error,
    },
    /// The libkrunfw download cannot start or complete.
    Download {
        /// The URL that failed.
        url: String,
        /// The transport error.
        source: ureq::Error,
    },
    /// The libkrunfw download body cannot be read.
    ReadDownload {
        /// The URL that failed.
        url: String,
        /// The transport error.
        source: ureq::Error,
    },
    /// The download does not match the pinned SHA-256.
    HashMismatch {
        /// The URL that gave the wrong bytes.
        url: String,
        /// The pinned hash, as lowercase hex.
        expected: String,
        /// The hash of the downloaded bytes, as lowercase hex.
        actual: String,
    },
    /// No pinned artifact exists for the build target.
    NoPinnedArtifact {
        /// The build target triple.
        target: String,
    },
    /// The developer opted out of embedding without giving a file.
    EmbeddingRequired,
}

impl fmt::Display for BuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedHost => formatter.write_str(
                "The build requires a Unix or Windows host. \
                 Libkrun boots VMs through KVM or HVF on Unix hosts. \
                 Libkrun boots VMs through WHP on Windows hosts.",
            ),
            Self::MissingOutDir => formatter.write_str("Cargo did not set OUT_DIR."),
            Self::ReadArtifact { path, source } => {
                write!(
                    formatter,
                    "The build cannot read `{}`: {source}",
                    path.display()
                )
            }
            Self::EmptyArtifact { origin } => write!(
                formatter,
                "The libkrunfw source {origin} gave no bytes. \
                 Point CAKWE_LIBKRUNFW_BIN at a libkrunfw shared library for this target (ABI 6)"
            ),
            Self::CopyToOutDir { source } => {
                write!(
                    formatter,
                    "The build cannot copy libkrunfw into OUT_DIR: {source}"
                )
            }
            Self::WriteGenerated { source } => {
                write!(formatter, "The build cannot write kernel_data.rs: {source}")
            }
            Self::Download { url, source } => {
                write!(
                    formatter,
                    "The build cannot download libkrunfw from {url}: {source}. \
                     Set CAKWE_LIBKRUNFW_BIN to a locally built libkrunfw file instead."
                )
            }
            Self::ReadDownload { url, source } => write!(
                formatter,
                "The build cannot read the libkrunfw download from {url}: {source}"
            ),
            Self::HashMismatch {
                url,
                expected,
                actual,
            } => write!(
                formatter,
                "The libkrunfw download from {url} failed SHA-256 verification. \
                 The expected hash is {expected}. The actual hash is {actual}. \
                 The build refuses to embed an unverified library."
            ),
            Self::NoPinnedArtifact { target } => write!(
                formatter,
                "The build has no pinned libkrunfw download for target {target}. \
                 Build it with scripts/build-libkrunfw.sh. \
                 Set CAKWE_LIBKRUNFW_BIN to the built file."
            ),
            Self::EmbeddingRequired => formatter.write_str(
                "The build must embed libkrunfw. \
                 It cannot use the system library at runtime. \
                 Remove CAKWE_LIBKRUNFW_DOWNLOAD=0. \
                 Or set CAKWE_LIBKRUNFW_BIN to a libkrunfw file.",
            ),
        }
    }
}

impl std::error::Error for BuildError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ReadArtifact { source, .. }
            | Self::CopyToOutDir { source }
            | Self::WriteGenerated { source } => Some(source),
            Self::Download { source, .. } | Self::ReadDownload { source, .. } => Some(source),
            _ => None,
        }
    }
}
