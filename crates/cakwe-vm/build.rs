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

use std::env;
use std::fmt;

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
            } else if target.contains("windows") {
                "runtime untested"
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

fn main() -> Result<(), BuildError> {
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
    Ok(())
}

/// An error from this build script.
#[derive(Debug)]
enum BuildError {
    /// Cargo did not set `TARGET`.
    MissingTarget,
}

impl fmt::Display for BuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingTarget => formatter.write_str("Cargo did not set TARGET."),
        }
    }
}

impl std::error::Error for BuildError {}
