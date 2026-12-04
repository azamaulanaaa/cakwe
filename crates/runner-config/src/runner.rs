use serde::Deserialize;

/// The runner configuration.
///
/// The `version` field selects the configuration variant.
#[derive(Debug, Deserialize)]
#[serde(tag = "version")]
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

/// One step in the runner configuration.
#[derive(Debug, Deserialize)]
pub struct RunnerConfigStep {
    /// The step name.
    pub name: String,
    /// The command to run in the step.
    pub cmd: Vec<String>,
}
