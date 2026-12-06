//! Build the guest agent and embed it in this crate.
//!
//! The manager writes the agent into every base image, so the binary must be
//! static. The script builds the agent for the musl target and passes its path
//! to the crate as `RUNNER_AGENT_BIN`.
//!
//! Set `RUNNER_AGENT_BIN` to a static binary to skip the nested build. CI that
//! builds the agent in a separate step uses that override.

use std::path::PathBuf;
use std::process::Command;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../runner-agent/src");
    println!("cargo:rerun-if-changed=../runner-agent/Cargo.toml");
    println!("cargo:rerun-if-env-changed=RUNNER_AGENT_BIN");

    let out = PathBuf::from(std::env::var("OUT_DIR")?);
    let embedded = out.join("runner-agent");

    if let Ok(source) = std::env::var("RUNNER_AGENT_BIN") {
        std::fs::copy(source, &embedded)?;
        println!("cargo:rustc-env=RUNNER_AGENT_BIN={}", embedded.display());
        return Ok(());
    }

    // The guest platform follows the host architecture, so the host
    // architecture is also the architecture that the guest runs.
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH")?;
    let target = format!("{arch}-unknown-linux-musl");
    let target_dir = out.join("agent-target");

    let status = Command::new(std::env::var("CARGO")?)
        .args([
            "build",
            "--release",
            "--package",
            "runner-agent",
            "--target",
            &target,
            "--target-dir",
        ])
        .arg(&target_dir)
        .status()?;

    if !status.success() {
        return Err(format!(
            "the runner agent did not build for {target}. Install the target with \
             `rustup target add {target}`, or set RUNNER_AGENT_BIN to a static binary."
        )
        .into());
    }

    let built = target_dir
        .join(&target)
        .join("release")
        .join("runner-agent");
    std::fs::copy(built, &embedded)?;
    println!("cargo:rustc-env=RUNNER_AGENT_BIN={}", embedded.display());
    Ok(())
}
