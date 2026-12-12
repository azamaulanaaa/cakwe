//! The injected guest agent: one static binary, one tar layer.

use std::io::Cursor;

use cakwe_disk::{LayerFile, file_layer, files_layer};
use cakwe_store::Digest;

use super::emulator::Emulator;
use crate::error::Result;

/// The agent path inside the guest.
pub(crate) const PATH: &str = "/.cakwe/agent";

/// The executable mode of the agent.
const MODE: u32 = 0o755;

/// The static agent binary for the build target.
///
/// `cakwe-vm` builds the agent and embeds it in that crate. This
/// crate reuses the same bytes for the agent layer.
const BINARY: &[u8] = cakwe_vm::AGENT_BINARY;

/// The agent layer and its content digest.
///
/// The manager builds one value and shares it across clones, so the tar is
/// written once and every base image uses the same digest.
pub(crate) struct Agent {
    digest: Digest,
    bytes: Vec<u8>,
}

impl Agent {
    /// Build the layer from the embedded binary.
    pub(crate) fn new() -> Result<Self> {
        let (digest, bytes) = file_layer(PATH, MODE, BINARY)?;
        Ok(Self { digest, bytes })
    }

    /// Build the layer with the agent and one qemu-user binary.
    ///
    /// The qemu binary lands at `/.cakwe/qemu-<target>-static`. The layer
    /// digest then covers both binaries, so a base disk built for a foreign
    /// platform is invalidated when the agent or the emulator changes.
    pub(crate) fn with_emulator(emulator: &Emulator) -> Result<Self> {
        let (digest, bytes) = files_layer(&[
            LayerFile::new(PATH, MODE, BINARY),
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

#[cfg(test)]
mod tests {
    use super::Agent;

    #[test]
    fn the_layer_has_a_content_digest() -> crate::error::Result<()> {
        let agent = Agent::new()?;
        let (bytes, digest) = agent.layer();

        assert_eq!(&digest, agent.digest());
        assert!(!bytes.into_inner().is_empty());
        Ok(())
    }
}
