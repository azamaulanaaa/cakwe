//! The injected guest agent: one static binary, one tar layer.

use std::io::Cursor;
use std::path::Path;

use cakwe_disk::{LayerFile, file_layer, files_layer};
use cakwe_store::Digest;

use super::emulator::Emulator;
use crate::error::{Error, InputError, Result};

/// The agent path inside the guest.
pub(crate) const PATH: &str = "/.cakwe/agent";

/// The executable mode of the agent.
const MODE: u32 = 0o755;

/// The agent layer and its content digest.
///
/// The manager builds one value and shares it across clones, so the tar is
/// written once and every base image uses the same digest.
pub(crate) struct Agent {
    digest: Digest,
    bytes: Vec<u8>,
}

impl Agent {
    /// Build the layer from the agent file at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Input`] with [`InputError::InvalidAgent`] when the
    /// file cannot be read or is empty. The error names the path.
    pub(crate) fn new(path: &Path) -> Result<Self> {
        let binary = read_agent(path)?;
        let (digest, bytes) = file_layer(PATH, MODE, &binary)?;
        Ok(Self { digest, bytes })
    }

    /// Build the layer with the agent and one qemu-user binary.
    ///
    /// The qemu binary lands at `/.cakwe/qemu-<target>-static`. The layer
    /// digest then covers both binaries, so a base disk built for a foreign
    /// platform is invalidated when the agent or the emulator changes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Input`] with [`InputError::InvalidAgent`] when the
    /// agent file cannot be read or is empty. The error names the path.
    pub(crate) fn with_emulator(path: &Path, emulator: &Emulator) -> Result<Self> {
        let binary = read_agent(path)?;
        let (digest, bytes) = files_layer(&[
            LayerFile::new(PATH, MODE, &binary),
            LayerFile::new(emulator.guest_path(), MODE, emulator.bytes()),
        ])?;
        Ok(Self { digest, bytes })
    }

    /// Return the content digest of the layer.
    pub(crate) fn digest(&self) -> &Digest {
        &self.digest
    }

    /// Return the layer as a builder input.
    pub(crate) fn layer(&self) -> (Cursor<Vec<u8>>, Digest) {
        (Cursor::new(self.bytes.clone()), self.digest.clone())
    }
}

/// Read the static agent file at `path`.
///
/// The function rejects an empty file.
///
/// # Errors
///
/// Returns [`Error::Input`] with [`InputError::InvalidAgent`] when the file
/// cannot be read or is empty. The error names the path.
fn read_agent(path: &Path) -> Result<Vec<u8>> {
    let bytes = std::fs::read(path).map_err(|source| {
        Error::Input(InputError::InvalidAgent {
            path: path.display().to_string(),
            reason: source.to_string(),
        })
    })?;
    if bytes.is_empty() {
        return Err(Error::Input(InputError::InvalidAgent {
            path: path.display().to_string(),
            reason: "the file is empty".to_owned(),
        }));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::{Agent, read_agent};

    #[test]
    fn the_layer_has_a_content_digest() -> crate::error::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("cakwe-agent");
        std::fs::write(&path, b"agent bytes")?;
        let agent = Agent::new(&path)?;
        let (bytes, digest) = agent.layer();

        assert_eq!(&digest, agent.digest());
        assert!(!bytes.into_inner().is_empty());
        Ok(())
    }

    #[test]
    fn the_agent_file_errors_name_the_path() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempfile::tempdir()?;
        let missing = directory.path().join("missing-agent");
        let error = Agent::new(&missing)
            .err()
            .ok_or("the missing agent must fail")?;
        assert!(
            error.to_string().contains("missing-agent"),
            "the error must name the path: {error}"
        );

        let empty = directory.path().join("empty-agent");
        std::fs::write(&empty, [])?;
        let error = read_agent(&empty)
            .err()
            .ok_or("the empty agent must fail")?;
        assert!(
            error.to_string().contains("empty-agent"),
            "the error must name the path: {error}"
        );
        Ok(())
    }
}
