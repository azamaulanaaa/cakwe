//! Validate the host for the VM layer.
//!
//! The supported hosts are Unix: KVM on Linux and HVF on macOS. Windows builds
//! with a warning. Windows support is experimental. The VM boots under WHP on
//! x86_64 with the `windows-gnu` target and runs steps. The `windows-msvc`
//! targets are unsupported. They have never been built. Whether libkrunfw
//! works there is unknown.
//! Musl hosts build with
//! a warning: the default musl target is static, and static musl cannot load
//! libkrunfw with `dlopen`. AArch64 Linux builds with a warning. The VM starts.
//! The guest control server never answers. No platform state stops the build.
//! Every non-tested state warns and proceeds.
//!
//! libkrunfw itself is not built or embedded here. The `cakwe` CLI owns the
//! libkrunfw build and embedding. This crate loads the system library by
//! soname, or a directory that the application sets at runtime.
//!
//! The script also builds the guest agent for the musl target of the host
//! architecture and embeds it in this crate. A later cycle will apply
//! the agent bytes as the guest init in the worker. `cakwe-core` reuses
//! the same bytes for the agent layer in every base image. Set
//! `CAKWE_AGENT_BIN` to a static binary to skip the nested build. A
//! docs.rs build without `CAKWE_AGENT_BIN` embeds an empty file.

use std::env;
use std::fmt;
use std::path::PathBuf;
use std::process::Command;

/// The known state of one target platform.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PlatformState {
    /// The VM path was exercised successfully.
    Tested,
    /// A library exists, but runtime support is not validated.
    Experimental,
    /// A known runtime limitation. The build warns and proceeds.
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
    } else if target.contains("windows") && target.contains("msvc") {
        PlatformState::Unsupported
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

/// Return one sentence that explains the platform state.
fn platform_note(state: PlatformState, target: &str) -> &'static str {
    match state {
        PlatformState::Tested => "VM boot verified",
        PlatformState::Experimental => {
            if target.starts_with("aarch64-unknown-linux") {
                "guest control server does not answer"
            } else if target == "aarch64-apple-darwin" {
                "no successful build or runtime test yet"
            } else if target == "x86_64-pc-windows-gnu" {
                "VM boots under WHP on x86_64 and runs steps (gnu target)"
            } else {
                "runtime untested"
            }
        }
        PlatformState::Blocked => "static musl cannot load libkrunfw at runtime",
        PlatformState::Unsupported => {
            if target.contains("msvc") {
                "libkrunfw use on windows-msvc is unproven"
            } else {
                "no source build or runtime support"
            }
        }
    }
}

fn main() {
    if let Err(error) = try_main() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn try_main() -> Result<(), BuildError> {
    println!("cargo:rerun-if-changed=build.rs");

    let target = env::var("TARGET").map_err(|_| BuildError::MissingTarget)?;
    let state = platform_state(&target);
    if state != PlatformState::Tested {
        println!(
            "cargo:warning=libkrunfw platform {target}: {} ({})",
            state.label(),
            platform_note(state, &target)
        );
    }

    println!(
        "cargo:rustc-env=CAKWE_LIBKRUNFW_PLATFORM_STATUS={}",
        state.label()
    );

    build_agent()
}

/// Build the guest agent and embed it in this crate.
///
/// The guest platform follows the host architecture. The host
/// architecture is also the architecture that the guest runs. The
/// agent must be static. By default the script builds the agent for
/// the musl target with a nested cargo build. `CAKWE_AGENT_BIN` set
/// copies that static binary instead of the nested build. A docs.rs
/// build without `CAKWE_AGENT_BIN` writes an empty file. The script
/// passes the embedded path to the crate as `CAKWE_AGENT_BIN`.
fn build_agent() -> Result<(), BuildError> {
    println!("cargo:rerun-if-changed=../cakwe-agent/src");
    println!("cargo:rerun-if-changed=../cakwe-agent/Cargo.toml");
    println!("cargo:rerun-if-changed=../../Cargo.lock");
    println!("cargo:rerun-if-env-changed=CAKWE_AGENT_BIN");
    println!("cargo:rerun-if-env-changed=DOCS_RS");

    let out = PathBuf::from(std::env::var("OUT_DIR").map_err(|_| BuildError::MissingOutDir)?);
    let embedded = out.join("cakwe-agent");

    if let Ok(source) = std::env::var("CAKWE_AGENT_BIN") {
        println!("cargo:rerun-if-changed={source}");
        let source = PathBuf::from(source);
        std::fs::copy(&source, &embedded).map_err(|error| BuildError::CopyAgentBinary {
            path: source.clone(),
            source: error,
        })?;
        println!("cargo:rustc-env=CAKWE_AGENT_BIN={}", embedded.display());
        return Ok(());
    }

    // A docs.rs build embeds no payloads. The empty file keeps the
    // `include_bytes!` in the crate valid.
    if std::env::var_os("DOCS_RS").is_some() {
        std::fs::write(&embedded, []).map_err(|error| BuildError::WriteAgentFile {
            path: embedded.clone(),
            source: error,
        })?;
        println!("cargo:rustc-env=CAKWE_AGENT_BIN={}", embedded.display());
        return Ok(());
    }

    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").map_err(|_| BuildError::MissingTargetArch)?;
    let target = format!("{arch}-unknown-linux-musl");
    let target_dir = out.join("agent-target");

    let status = Command::new(std::env::var("CARGO").map_err(|_| BuildError::MissingCargo)?)
        .args([
            "build",
            "--release",
            "--package",
            "cakwe-agent",
            "--target",
            &target,
            "--target-dir",
        ])
        .arg(&target_dir)
        .status()
        .map_err(|error| BuildError::RunAgentBuild { source: error })?;

    if !status.success() {
        return Err(BuildError::AgentBuildFailed { target });
    }

    let built = target_dir.join(&target).join("release").join("cakwe-agent");
    std::fs::copy(&built, &embedded).map_err(|error| BuildError::CopyAgentBinary {
        path: built.clone(),
        source: error,
    })?;
    println!("cargo:rustc-env=CAKWE_AGENT_BIN={}", embedded.display());
    Ok(())
}

/// An error from this build script.
#[derive(Debug)]
enum BuildError {
    /// Cargo did not set `TARGET`.
    MissingTarget,
    /// Cargo did not set `OUT_DIR`.
    MissingOutDir,
    /// Cargo did not set `CARGO_CFG_TARGET_ARCH`.
    MissingTargetArch,
    /// Cargo did not set `CARGO`.
    MissingCargo,
    /// The nested agent build stopped with an error.
    AgentBuildFailed {
        /// The musl target of the agent build.
        target: String,
    },
    /// The agent binary copy stopped with an error.
    CopyAgentBinary {
        /// The agent binary path.
        path: PathBuf,
        /// The copy error.
        source: std::io::Error,
    },
    /// The empty agent file write stopped with an error.
    WriteAgentFile {
        /// The agent file path.
        path: PathBuf,
        /// The write error.
        source: std::io::Error,
    },
    /// The nested agent build command did not run.
    RunAgentBuild {
        /// The command error.
        source: std::io::Error,
    },
}

impl fmt::Display for BuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingTarget => formatter.write_str("the `TARGET` variable is not set"),
            Self::MissingOutDir => formatter.write_str("the `OUT_DIR` variable is not set"),
            Self::MissingTargetArch => {
                formatter.write_str("the `CARGO_CFG_TARGET_ARCH` variable is not set")
            }
            Self::MissingCargo => formatter.write_str("the `CARGO` variable is not set"),
            Self::AgentBuildFailed { target } => write!(
                formatter,
                "the guest agent did not build for `{target}`. \
                 Install the target with `rustup target add {target}`, \
                 or set CAKWE_AGENT_BIN to a static binary."
            ),
            Self::CopyAgentBinary { path, source } => write!(
                formatter,
                "could not copy the agent binary from `{}`: {source}",
                path.display()
            ),
            Self::WriteAgentFile { path, source } => write!(
                formatter,
                "could not write the agent file at `{}`: {source}",
                path.display()
            ),
            Self::RunAgentBuild { source } => {
                write!(formatter, "could not run the agent build command: {source}")
            }
        }
    }
}

impl std::error::Error for BuildError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CopyAgentBinary { source, .. }
            | Self::WriteAgentFile { source, .. }
            | Self::RunAgentBuild { source } => Some(source),
            Self::MissingTarget
            | Self::MissingOutDir
            | Self::MissingTargetArch
            | Self::MissingCargo
            | Self::AgentBuildFailed { .. } => None,
        }
    }
}
