//! Validate the host for the VM layer.
//!
//! The supported hosts are Unix: KVM on Linux and HVF on macOS. The x86_64
//! Windows GNU target is tested. The VM boots under WHP on x86_64 and runs
//! steps. The `windows-msvc` targets are unsupported. They have never been
//! built. Whether libkrunfw works there is unknown.
//! Musl hosts build with
//! a warning: the default musl target is static, and static musl cannot load
//! libkrunfw with `dlopen`. AArch64 Linux is tested. The VM starts and
//! the guest control server answers. No platform state stops the build.
//! Every non-tested state warns and proceeds.
//!
//! libkrunfw itself is not built or bundled here. The `cakwe` CLI owns the
//! libkrunfw build and bundling. This crate loads the system library by
//! soname, or a directory that the application sets at runtime.
//!
//! The guest agent is not built or bundled here. The application supplies
//! the static agent file to `cakwe_vm::VmBuilder::build` or
//! `cakwe_vm::VmBuilder::start`.
//!
//! The `BuildError` type is private to this build script.
//! Cargo does not run tests for a build script, so this type has no unit tests.
//! The `main` function prints each error message once and then exits.
//! A problem-only message carries no trailing period.
//! The Cargo-owned environment error states the problem only.
//! The reader cannot set the Cargo-owned variable.
//! This is the documented build-script exception to the layer message form.

use std::env;

/// The known state of one target platform.
///
/// Each variant carries the note text for its row of the platform mapping.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PlatformState {
    /// The VM path was exercised successfully.
    Tested(&'static str),
    /// A library exists, but runtime support is not validated.
    Experimental(&'static str),
    /// A known runtime limitation. The build warns and proceeds.
    Blocked(&'static str),
    /// No source build or runtime support is defined.
    Unsupported(&'static str),
}

impl PlatformState {
    /// Return the stable status name used in build output.
    fn label(self) -> &'static str {
        match self {
            Self::Tested(_) => "tested",
            Self::Experimental(_) => "experimental",
            Self::Blocked(_) => "blocked",
            Self::Unsupported(_) => "unsupported",
        }
    }

    /// Return the note text for this state.
    fn note(self) -> &'static str {
        match self {
            Self::Tested(note)
            | Self::Experimental(note)
            | Self::Blocked(note)
            | Self::Unsupported(note) => note,
        }
    }
}

/// Return the known status for `target`.
///
/// The function parses the target once. The returned state carries the
/// note text for the matched row.
fn platform_state(target: &str) -> PlatformState {
    if target.contains("musl") {
        PlatformState::Blocked("static musl cannot load libkrunfw at runtime")
    } else if target.contains("windows") && target.contains("msvc") {
        PlatformState::Unsupported("libkrunfw use on windows-msvc is unproven")
    } else if target.starts_with("x86_64-unknown-linux")
        || target.starts_with("aarch64-unknown-linux")
    {
        PlatformState::Tested("VM boot verified")
    } else if target == "aarch64-apple-darwin" {
        PlatformState::Experimental("no successful build or runtime test yet")
    } else if target == "x86_64-pc-windows-gnu" {
        PlatformState::Tested("VM boots under WHP on x86_64 and runs steps (gnu target)")
    } else if target.contains("windows") {
        PlatformState::Experimental("runtime untested")
    } else if target.contains("msvc") {
        PlatformState::Unsupported("libkrunfw use on windows-msvc is unproven")
    } else {
        PlatformState::Unsupported("no source build or runtime support")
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
    if !matches!(state, PlatformState::Tested(_)) {
        println!(
            "cargo:warning=libkrunfw platform {target}: {} ({})",
            state.label(),
            state.note()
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

impl std::fmt::Display for BuildError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingTarget => formatter.write_str("cargo did not set `TARGET`"),
        }
    }
}

impl std::error::Error for BuildError {}
