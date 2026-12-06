//! The injected guest agent: one static binary, one tar layer.

use std::io::Cursor;

use runner_disk::file_layer;
use runner_store::Digest;

use crate::error::Result;

/// The agent path inside the guest.
pub(crate) const PATH: &str = "/.runner/agent";

/// The executable mode of the agent.
const MODE: u32 = 0o755;

/// The static agent binary for the build target.
const BINARY: &[u8] = include_bytes!(env!("RUNNER_AGENT_BIN"));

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
