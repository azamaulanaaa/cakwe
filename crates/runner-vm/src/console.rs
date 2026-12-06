//! Console output configuration.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Where the worker sends one console stream.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ConsoleOutput {
    /// Inherit the parent's stream.
    #[default]
    Inherit,
    /// Discard the stream.
    Null,
    /// Append the stream to a file.
    File(PathBuf),
}

/// Console stdout and stderr configuration.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Console {
    stdout: ConsoleOutput,
    stderr: ConsoleOutput,
}

impl Console {
    /// Create a console that inherits the parent's stdout and stderr.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the stdout destination.
    pub fn stdout(mut self, output: ConsoleOutput) -> Self {
        self.stdout = output;
        self
    }

    /// Set the stderr destination.
    pub fn stderr(mut self, output: ConsoleOutput) -> Self {
        self.stderr = output;
        self
    }

    /// Return the stdout destination.
    pub fn stdout_output(&self) -> &ConsoleOutput {
        &self.stdout
    }

    /// Return the stderr destination.
    pub fn stderr_output(&self) -> &ConsoleOutput {
        &self.stderr
    }
}
