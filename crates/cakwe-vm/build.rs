//! Validate the host for the VM layer.
//!
//! The supported hosts are Unix: KVM on Linux and HVF on macOS. Windows builds
//! with a warning: the current libkrun/WHP VM path does not boot a guest, and
//! the control channel is reset with `os error 10054`. Musl hosts are blocked
//! because the default musl target is static, and static musl cannot load
//! libkrunfw with `dlopen`. AArch64 Linux builds with a warning: the VM starts,
//! but the guest control server never answers.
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
    /// A known blocker stops the build.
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

/// Return one sentence that explains the platform state.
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

    if state == PlatformState::Blocked {
        return Err(BuildError::MuslBlocked);
    }
    if env::var_os("CARGO_CFG_UNIX").is_none() && env::var_os("CARGO_CFG_WINDOWS").is_none() {
        return Err(BuildError::UnsupportedHost);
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
    /// Musl host builds are blocked because they cannot load libkrunfw.
    MuslBlocked,
    /// The host is not Unix or Windows.
    UnsupportedHost,
    /// Cargo did not set `TARGET`.
    MissingTarget,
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
            Self::MissingTarget => formatter.write_str("Cargo did not set TARGET."),
        }
    }
}

impl std::error::Error for BuildError {}
