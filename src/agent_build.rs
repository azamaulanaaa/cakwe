//! Select the guest agent payload source for the root build.
//!
//! The root build script includes this module. The crate tests include it too,
//! so the source selection rules are pinned without running the build script.

use std::io::Write as _;
use std::path::{Path, PathBuf};

/// The build target architecture for the guest agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AgentArch {
    /// The x86_64 target architecture.
    X86_64,
    /// The aarch64 target architecture.
    Aarch64,
}

/// The selected source for the guest agent payload.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AgentSource {
    /// Read the file named by `CAKWE_AGENT_BIN`.
    File(PathBuf),
    /// Compile the guest agent for one accepted GNU triple.
    Build {
        /// The accepted GNU guest triple.
        triple: &'static str,
    },
}

/// Why the build cannot select an agent source.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AgentSourceError {
    /// The build needs a Linux host when `CAKWE_AGENT_BIN` is unset.
    NeedsLinuxHost,
    /// The target architecture is outside the accepted set.
    UnsupportedTarget,
}

/// Select the guest agent payload source.
///
/// An explicit `CAKWE_AGENT_BIN` path wins on every host and target. Without
/// it, the build needs a Linux host and an accepted target architecture.
pub(crate) fn select_agent_source(
    explicit: Option<PathBuf>,
    host_linux: bool,
    arch: Option<AgentArch>,
) -> Result<AgentSource, AgentSourceError> {
    if let Some(path) = explicit {
        return Ok(AgentSource::File(path));
    }
    if !host_linux {
        return Err(AgentSourceError::NeedsLinuxHost);
    }
    match arch {
        Some(AgentArch::X86_64) => Ok(AgentSource::Build {
            triple: "x86_64-unknown-linux-gnu",
        }),
        Some(AgentArch::Aarch64) => Ok(AgentSource::Build {
            triple: "aarch64-unknown-linux-gnu",
        }),
        None => Err(AgentSourceError::UnsupportedTarget),
    }
}

/// Detach a copied package manifest from an ancestor workspace.
///
/// The function appends an empty `[workspace]` table to `manifest` when the
/// manifest has no workspace table. Cargo then treats the copied package as
/// its own workspace root.
///
/// # Errors
///
/// Returns the OS error when the manifest cannot be read or written.
pub(crate) fn detach_workspace_manifest(manifest: &Path) -> std::io::Result<()> {
    let text = std::fs::read_to_string(manifest)?;
    if text.lines().any(|line| line.trim() == "[workspace]") {
        return Ok(());
    }
    let mut file = std::fs::OpenOptions::new().append(true).open(manifest)?;
    file.write_all(b"\n[workspace]\n")
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::process::Command;

    use super::{
        AgentArch, AgentSource, AgentSourceError, detach_workspace_manifest, select_agent_source,
    };

    #[test]
    fn an_explicit_file_wins_on_every_host_and_target() {
        let path = PathBuf::from("/opt/cakwe-agent");
        let source = select_agent_source(Some(path.clone()), false, None);
        assert_eq!(source, Ok(AgentSource::File(path)));
    }

    #[test]
    fn a_linux_host_selects_the_gnu_triple_for_the_target_arch() {
        assert_eq!(
            select_agent_source(None, true, Some(AgentArch::X86_64)),
            Ok(AgentSource::Build {
                triple: "x86_64-unknown-linux-gnu"
            })
        );
        assert_eq!(
            select_agent_source(None, true, Some(AgentArch::Aarch64)),
            Ok(AgentSource::Build {
                triple: "aarch64-unknown-linux-gnu"
            })
        );
    }

    #[test]
    fn a_non_linux_host_without_an_explicit_file_fails() {
        assert_eq!(
            select_agent_source(None, false, Some(AgentArch::X86_64)),
            Err(AgentSourceError::NeedsLinuxHost)
        );
    }

    #[test]
    fn an_unsupported_target_arch_fails() {
        assert_eq!(
            select_agent_source(None, true, None),
            Err(AgentSourceError::UnsupportedTarget)
        );
    }

    #[test]
    fn the_copied_manifest_is_detached_from_an_ancestor_workspace()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        std::fs::write(
            root.path().join("Cargo.toml"),
            "[workspace]\nresolver = \"3\"\nmembers = []\n",
        )?;
        let copied = root.path().join("target/agent-source");
        std::fs::create_dir_all(copied.join("src"))?;
        let manifest = copied.join("Cargo.toml");
        std::fs::write(
            &manifest,
            "[package]\nname = \"copied-agent\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )?;
        std::fs::write(copied.join("src/lib.rs"), "")?;

        detach_workspace_manifest(&manifest)?;

        let text = std::fs::read_to_string(&manifest)?;
        assert!(
            text.lines().any(|line| line.trim() == "[workspace]"),
            "the copied manifest must hold a [workspace] table: {text}"
        );
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let output = Command::new(cargo)
            .args([
                "metadata",
                "--manifest-path",
                manifest.to_str().ok_or("the manifest path must be UTF-8")?,
                "--no-deps",
                "--offline",
                "--format-version",
                "1",
            ])
            .output()?;
        assert!(
            output.status.success(),
            "cargo metadata must accept the detached manifest: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }
}
