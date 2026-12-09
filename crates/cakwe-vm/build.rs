//! Validate the host, then embed libkrunfw from a file or a source build.
//!
//! The supported hosts are Unix: KVM on Linux and HVF on macOS. Windows builds
//! with a warning: the current libkrun/WHP VM path does not boot a guest, and
//! the control channel is reset with `os error 10054`. Musl hosts are blocked
//! because the default musl target is static, and static musl cannot load
//! libkrunfw with `dlopen`. AArch64 Linux builds with a warning: the VM starts,
//! but the guest control server never answers. The guest control transport is
//! the AF_UNIX socket the VMM maps to the guest control vsock port.
//!
//! # Embedding libkrunfw
//!
//! Which libkrunfw gets embedded is decided in this order:
//!
//! 1. `CAKWE_LIBKRUNFW_BIN` names a libkrunfw shared library for the
//!    target. That file is embedded.
//! 2. For a known target, the build runs
//!    `zig build -Dlibkrunfw-target=<name>`. That compiles the guest
//!    kernel and the libkrunfw ABI from source with Zig and installs the
//!    library under `target/libkrunfw-zig/zig-install/`.
//! 3. Docs.rs builds embed nothing. Docs.rs has no network access and
//!    builds no runnable binary.
//!
//! Other targets require `CAKWE_LIBKRUNFW_BIN`. Build a library for any
//! target on an x86_64 Linux host with `zig build -Dlibkrunfw-target=<name>`.
//!
//! The embedded library must match the pinned libkrun's expectations:
//! libkrunfw ABI 6 (`krunfw_get_version() == 6`). A library built for a
//! different ABI is rejected by libkrun at VM start. The parent process
//! extracts the embedded copy at VM start and points the worker's loader
//! search path at the extraction directory.

use std::env;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The known state of one target platform.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PlatformState {
    /// The VM path was exercised successfully.
    Tested,
    /// A library exists, but runtime support is not validated.
    Experimental,
    /// A known blocker stops the build before libkrunfw work.
    Blocked,
    /// No source build or runtime support is defined.
    Unsupported,
}

impl PlatformState {
    /// Return the stable status name used in build output.
    fn label(self) -> &'static str {
        match self {
            Self::Tested => "tested",
            Self::Experimental => "experimental",
            Self::Blocked => "blocked",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Return the known status for `target`.
fn platform_state(target: &str) -> PlatformState {
    if target.contains("musl") {
        PlatformState::Blocked
    } else if target.starts_with("x86_64-unknown-linux") {
        PlatformState::Tested
    } else if target.starts_with("aarch64-unknown-linux")
        || target == "aarch64-apple-darwin"
        || target.contains("windows")
    {
        PlatformState::Experimental
    } else {
        PlatformState::Unsupported
    }
}

fn platform_note(state: PlatformState, target: &str) -> &'static str {
    match state {
        PlatformState::Tested => "VM boot verified",
        PlatformState::Experimental => {
            if target.starts_with("aarch64-unknown-linux") {
                "guest control server does not answer; build allowed for testing"
            } else if target == "aarch64-apple-darwin" {
                "no successful build or runtime test yet"
            } else if target.contains("windows") {
                "WHP guest boot fails at VM start (os error 10054)"
            } else {
                "Zig cross-build; runtime untested"
            }
        }
        PlatformState::Blocked => "static musl cannot load libkrunfw at runtime",
        PlatformState::Unsupported => "no source build or runtime support",
    }
}

/// Report the selected platform.
///
/// Tested platforms stay quiet. Every other state prints one cargo warning so
/// the reason is visible in build logs.
fn report_platform(target: &str) -> PlatformState {
    let state = platform_state(target);
    if state != PlatformState::Tested {
        println!(
            "cargo:warning=libkrunfw platform {target}: {} ({})",
            state.label(),
            platform_note(state, target)
        );
    }
    state
}

fn main() {
    if let Err(error) = try_main() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn try_main() -> Result<(), BuildError> {
    let target = env::var("TARGET").unwrap_or_default();
    let platform = report_platform(&target);

    // Musl is the only hard block: the static target cannot load libkrunfw.
    if platform == PlatformState::Blocked {
        return Err(BuildError::MuslBlocked);
    }
    if env::var_os("CARGO_CFG_UNIX").is_none() && env::var_os("CARGO_CFG_WINDOWS").is_none() {
        return Err(BuildError::UnsupportedHost);
    }

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").ok_or(BuildError::MissingOutDir)?);
    let data_file = out_dir.join("kernel_data.rs");

    println!("cargo:rerun-if-env-changed=CAKWE_LIBKRUNFW_BIN");
    println!(
        "cargo:rustc-env=CAKWE_LIBKRUNFW_PLATFORM_STATUS={}",
        platform.label()
    );

    // Docs.rs builds documentation only. It has no network access and
    // runs no binary. Embedding there would require a source build that
    // cannot succeed, so docs.rs is the one no-embed exception. An
    // explicit file variable still embeds there when set.
    let docs_build =
        env::var_os("DOCS_RS").is_some() && env::var_os("CAKWE_LIBKRUNFW_BIN").is_none();
    let data = if docs_build {
        None
    } else {
        let source = Source::from_env()?;
        let data = source.load()?;
        if data.is_empty() {
            return Err(BuildError::EmptyArtifact {
                origin: source.origin().to_owned(),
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
enum Source {
    /// Read the file named by `CAKWE_LIBKRUNFW_BIN`.
    Explicit(PathBuf),
    /// Build the target library with the Zig build.
    Build {
        /// The workspace root that holds `tools/libkrunfw-zig`.
        workspace: PathBuf,
        /// The install prefix for `zig build --prefix`.
        prefix: PathBuf,
        /// The build target triple.
        target: String,
    },
}

impl Source {
    /// Decide the source from the environment.
    fn from_env() -> Result<Self, BuildError> {
        if let Some(path) = env::var_os("CAKWE_LIBKRUNFW_BIN") {
            return Ok(Self::Explicit(PathBuf::from(path)));
        }

        let target = env::var("TARGET").map_err(|_| BuildError::MissingTarget)?;
        if !supported_source_target(&target) {
            return Err(BuildError::UnsupportedTarget {
                target: target.clone(),
            });
        }

        // The Zig source build cross-builds every target from x86_64 Linux.
        // Other hosts must provide a library with CAKWE_LIBKRUNFW_BIN. A musl
        // host is blocked earlier: its default static binary cannot dlopen.
        let host = env::var("HOST").unwrap_or_default();
        if host != "x86_64-unknown-linux-gnu" {
            return Err(BuildError::SourceHostUnsupported {
                host,
                target: target.clone(),
            });
        }

        let manifest_dir =
            PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").ok_or(BuildError::MissingManifest)?);
        let workspace = manifest_dir
            .parent()
            .and_then(Path::parent)
            .ok_or(BuildError::MissingWorkspace)?
            .to_path_buf();
        let prefix = workspace
            .join("target/libkrunfw-zig/zig-install")
            .join(&target);

        Ok(Self::Build {
            workspace,
            prefix,
            target,
        })
    }

    /// Return a short name for this source, for error messages.
    fn origin(&self) -> &'static str {
        match self {
            Self::Explicit(_) => "CAKWE_LIBKRUNFW_BIN",
            Self::Build { .. } => "the Zig source build",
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
                check_artifact(&data, path, &env::var("TARGET").unwrap_or_default())?;
                Ok(data)
            }
            Self::Build {
                workspace,
                prefix,
                target,
            } => {
                let driver_dir = workspace.join("tools/libkrunfw-zig");
                println!(
                    "cargo:rerun-if-changed={}",
                    driver_dir.join("build.zig").display()
                );
                println!("cargo:rerun-if-changed={}", driver_dir.display());
                println!(
                    "cargo:rerun-if-changed={}",
                    workspace.join("target/libkrunfw-zig/zig").display()
                );
                println!(
                    "cargo:rerun-if-changed={}",
                    workspace
                        .join("target/libkrunfw-zig/src/libkrunfw/tarballs")
                        .display()
                );
                println!("cargo:rerun-if-env-changed=LIBKRUNFW_DIR");
                println!("cargo:rerun-if-env-changed=ZIG");
                println!("cargo:rerun-if-env-changed=CAKWE_LIBKRUNFW_ZIG_CACHE");
                println!("cargo:rerun-if-changed={}", prefix.join("lib").display());

                let zig = env::var_os("ZIG")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("zig"));
                let option = format!("-Dlibkrunfw-target={target}");
                let status = Command::new(&zig)
                    .arg("build")
                    .arg("--prefix")
                    .arg(prefix)
                    .arg(option)
                    .current_dir(&driver_dir)
                    .status()
                    .map_err(|source| BuildError::RunZig {
                        zig: zig.clone(),
                        source,
                    })?;
                if !status.success() {
                    return Err(BuildError::ZigBuildFailed {
                        target: target.clone(),
                        status,
                    });
                }
                let lib = find_installed_lib(&prefix.join("lib"))?;
                let data = std::fs::read(&lib).map_err(|source| BuildError::ReadArtifact {
                    path: lib.clone(),
                    source,
                })?;
                check_artifact(&data, &lib, target)?;
                Ok(data)
            }
        }
    }
}

fn supported_source_target(target: &str) -> bool {
    matches!(
        target,
        "x86_64-unknown-linux-gnu"
            | "aarch64-unknown-linux-gnu"
            | "aarch64-apple-darwin"
            | "x86_64-pc-windows-gnu"
            | "x86_64-pc-windows-msvc"
            | "aarch64-pc-windows-gnu"
            | "aarch64-pc-windows-msvc"
    )
}

fn find_installed_lib(dir: &Path) -> Result<PathBuf, BuildError> {
    let entries = std::fs::read_dir(dir).map_err(|_| BuildError::MissingBuiltArtifact {
        path: dir.to_path_buf(),
    })?;
    for entry in entries.flatten() {
        let path = entry.path();
        let is_lib = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("libkrunfw"));
        if is_lib && path.is_file() {
            return Ok(path);
        }
    }
    Err(BuildError::MissingBuiltArtifact {
        path: dir.to_path_buf(),
    })
}

/// A target architecture that the embedded library must match.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Arch {
    X86_64,
    Aarch64,
}

fn expected_arch(target: &str) -> Option<Arch> {
    if target.starts_with("x86_64") {
        Some(Arch::X86_64)
    } else if target.starts_with("aarch64") {
        Some(Arch::Aarch64)
    } else {
        None
    }
}

fn artifact_arch(data: &[u8]) -> Option<Arch> {
    if data.len() >= 20 && &data[0..4] == b"\x7fELF" && data[4] == 2 && data[5] == 1 {
        let machine = u16::from_le_bytes([data[18], data[19]]);
        return match machine {
            62 => Some(Arch::X86_64),
            183 => Some(Arch::Aarch64),
            _ => None,
        };
    }
    if data.len() >= 0x40 && &data[0..2] == b"MZ" {
        let pe = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
        if pe + 6 <= data.len() && &data[pe..pe + 4] == b"PE\0\0" {
            let machine = u16::from_le_bytes([data[pe + 4], data[pe + 5]]);
            return match machine {
                0x8664 => Some(Arch::X86_64),
                0xAA64 => Some(Arch::Aarch64),
                _ => None,
            };
        }
    }
    if data.len() >= 8 && &data[0..4] == [0xcf, 0xfa, 0xed, 0xfe] {
        let cpu = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        return match cpu {
            0x0100_0007 => Some(Arch::X86_64),
            0x0100_000C => Some(Arch::Aarch64),
            _ => None,
        };
    }
    None
}

fn check_artifact(data: &[u8], path: &Path, target: &str) -> Result<(), BuildError> {
    let Some(expected) = expected_arch(target) else {
        return Ok(());
    };
    if artifact_arch(data) == Some(expected) {
        return Ok(());
    }
    Err(BuildError::ArtifactMismatch {
        path: path.to_path_buf(),
        target: target.to_owned(),
    })
}

/// An error from this build script.
///
/// Messages use short active sentences. Each sentence has one idea.
#[derive(Debug)]
enum BuildError {
    /// Musl host builds are blocked because they cannot load libkrunfw.
    MuslBlocked,
    /// The host is not Unix or Windows.
    UnsupportedHost,
    /// Cargo did not set `OUT_DIR`.
    MissingOutDir,
    /// Cargo did not set `TARGET`.
    MissingTarget,
    /// Cargo did not set `CARGO_MANIFEST_DIR`.
    MissingManifest,
    /// The workspace root cannot be found.
    MissingWorkspace,
    /// No source build exists for this target.
    UnsupportedTarget {
        /// The build target triple.
        target: String,
    },
    /// The source build only runs on x86_64 Linux.
    SourceHostUnsupported {
        /// The build host triple.
        host: String,
        /// The build target triple.
        target: String,
    },
    /// A libkrunfw file does not match the target architecture.
    ArtifactMismatch {
        /// The file that does not match.
        path: PathBuf,
        /// The build target triple.
        target: String,
    },
    /// A libkrunfw file cannot be read.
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
    /// The Zig build cannot start.
    RunZig {
        /// The Zig executable that cannot start.
        zig: PathBuf,
        /// The OS error.
        source: std::io::Error,
    },
    /// The Zig build exited unsuccessfully.
    ZigBuildFailed {
        /// The build target triple.
        target: String,
        /// The exit status.
        status: std::process::ExitStatus,
    },
    /// The Zig build did not install the expected library.
    MissingBuiltArtifact {
        /// The missing library path.
        path: PathBuf,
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
}

impl fmt::Display for BuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MuslBlocked => formatter.write_str(
                "Musl host builds are blocked.\n\
                 \n\
                 The default musl target is fully static. libkrun loads libkrunfw\n\
                 with dlopen, and static musl does not support dynamic loading, so\n\
                 the VM cannot start.\n\
                 \n\
                 Build for a glibc Linux target instead. Alpine OCI images still run\n\
                 as guests; this only blocks cakwe running on a musl host.",
            ),
            Self::UnsupportedHost => formatter.write_str(
                "The build requires a Unix or Windows host. \
                 Libkrun targets KVM, HVF, and WHP.",
            ),
            Self::MissingOutDir => formatter.write_str("Cargo did not set OUT_DIR."),
            Self::MissingTarget => formatter.write_str("Cargo did not set TARGET."),
            Self::MissingManifest => formatter.write_str("Cargo did not set CARGO_MANIFEST_DIR."),
            Self::MissingWorkspace => formatter.write_str("The workspace root cannot be found."),
            Self::UnsupportedTarget { target } => write!(
                formatter,
                "The build cannot compile libkrunfw from source for {target}. \
                 Set CAKWE_LIBKRUNFW_BIN to a libkrunfw library for this target. \
                 Build every variant with `zig build -Dlibkrunfw-target=all`."
            ),
            Self::SourceHostUnsupported { host, target } => write!(
                formatter,
                "The libkrunfw source build for {target} requires an x86_64 Linux host. \
                 The current host is {host}. \
                 Set CAKWE_LIBKRUNFW_BIN to a libkrunfw library for this target."
            ),
            Self::ArtifactMismatch { path, target } => write!(
                formatter,
                "`{}` is not a libkrunfw library for {target}. \
                 Set CAKWE_LIBKRUNFW_BIN to a library that matches the target.",
                path.display()
            ),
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
            Self::RunZig { zig, source } => write!(
                formatter,
                "The build cannot run `{}`: {source}. \
                 Set CAKWE_LIBKRUNFW_BIN to a libkrunfw library instead.",
                zig.display()
            ),
            Self::ZigBuildFailed { target, status } => write!(
                formatter,
                "The libkrunfw Zig build for {target} failed with {status}. \
                 Set CAKWE_LIBKRUNFW_BIN to a libkrunfw library instead."
            ),
            Self::MissingBuiltArtifact { path } => write!(
                formatter,
                "The libkrunfw source build did not install a library in `{}`. \
                 Set CAKWE_LIBKRUNFW_BIN to a libkrunfw library instead.",
                path.display()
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
        }
    }
}

impl std::error::Error for BuildError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ReadArtifact { source, .. }
            | Self::RunZig { source, .. }
            | Self::CopyToOutDir { source }
            | Self::WriteGenerated { source } => Some(source),
            _ => None,
        }
    }
}
