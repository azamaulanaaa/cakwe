use serde::Deserialize;

use crate::error::Result;

/// The runner configuration.
///
/// The `version` field selects the configuration variant.
#[derive(Debug, Deserialize)]
#[serde(tag = "version")]
#[non_exhaustive]
pub enum RunnerConfig {
    /// Configuration for version 1.
    #[serde(rename = "1")]
    V1 {
        /// The OCI (Open Container Initiative) image.
        image: String,
        /// The runner runs these steps in serial.
        steps: Vec<RunnerConfigStep>,
    },
}

impl RunnerConfig {
    /// Parse a runner configuration from YAML text.
    /// # Errors
    ///
    /// Returns [`crate::Error::Yaml`] when the YAML text is not valid.
    pub fn from_yaml(text: &str) -> Result<Self> {
        serde_norway::from_str(text).map_err(Into::into)
    }
}

/// One step in the runner configuration.
#[derive(Debug, Deserialize)]
pub struct RunnerConfigStep {
    /// The step name.
    pub name: String,
    /// The command to run in the step.
    pub cmd: Vec<String>,
}
