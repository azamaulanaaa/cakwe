//! Prepare the cross unwinder for an aarch64 Linux guest agent build.
//!
//! The build runs only when `TARGET` is `aarch64-unknown-linux-gnu`.
//! The helper builds or reuses a static libunwind archive.
//! The build emits the compatibility directory as a native link search path.
//!
//! The `BuildError` type is private to this build script.
//! The `main` function prints the error code and message once and then exits.
//! A wrapped error keeps the message of the wrapped error.
//! Cargo does not run tests for a build script, so this type has no unit tests.
//! The reader cannot set the cargo-owned variables.

use cakwe_clang::{Arch, ClangBuilder, ClangError, Os, Target, UnwindError, prepare_unwind};
use std::path::PathBuf;

fn main() {
    if let Err(error) = run() {
        eprintln!("{}: {error}", error.code());
        std::process::exit(1);
    }
}

fn run() -> Result<(), BuildError> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CAKWE_UNWIND_CACHE");
    let target_text = std::env::var("TARGET")?;
    if target_text != "aarch64-unknown-linux-gnu" {
        return Ok(());
    }
    let target = Target::new(Arch::Aarch64, Os::Linux);
    let clang = ClangBuilder::new().target(target).build()?;
    let work_dir = unwind_work_dir()?;
    let compatibility_dir = prepare_unwind(&clang, &target, &work_dir)?;
    println!(
        "cargo:rustc-link-search=native={}",
        compatibility_dir.display()
    );
    Ok(())
}

/// One error of the cross unwinder build script.
#[derive(Debug, thiserror::Error)]
enum BuildError {
    /// The build cannot read the target triple variable.
    #[error("the build cannot read the `TARGET` variable: {0}")]
    TargetVariable(#[from] std::env::VarError),
    /// Cargo did not set the output directory.
    #[error("cargo did not set `OUT_DIR`")]
    MissingOutputDirectory,
    /// A clang helper error.
    #[error(transparent)]
    Clang(#[from] ClangError),
    /// An unwinder build error.
    #[error(transparent)]
    Unwind(#[from] UnwindError),
}

const _: () = {
    const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<BuildError>();
};

impl BuildError {
    /// Return the stable error code.
    fn code(&self) -> &'static str {
        match self {
            Self::TargetVariable(_) => "agent.target_variable",
            Self::MissingOutputDirectory => "agent.missing_output_directory",
            Self::Clang(_) => "agent.clang",
            Self::Unwind(_) => "agent.unwind",
        }
    }
}

fn unwind_work_dir() -> Result<PathBuf, BuildError> {
    if let Some(dir) = std::env::var_os("CAKWE_UNWIND_CACHE")
        && !dir.is_empty()
    {
        return Ok(PathBuf::from(dir));
    }
    if let Some(dir) = std::env::var_os("CARGO_TARGET_DIR")
        && !dir.is_empty()
    {
        return Ok(PathBuf::from(dir).join("unwind/aarch64-unknown-linux-gnu"));
    }
    let out_dir = std::env::var_os("OUT_DIR").ok_or(BuildError::MissingOutputDirectory)?;
    Ok(PathBuf::from(out_dir).join("unwind/aarch64-unknown-linux-gnu"))
}
