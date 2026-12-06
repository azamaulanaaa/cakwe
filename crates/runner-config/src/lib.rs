//! Configuration types for `runner`.
//!
//! The configuration defines the OCI image and the steps that `runner` runs in
//! serial. Use [`RunnerConfig::from_yaml`] to parse a configuration.

pub mod error;

/// The runner configuration model.
pub mod runner;
pub use error::{Error, Result};
pub use runner::RunnerConfig;
