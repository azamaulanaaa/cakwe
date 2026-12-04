//! Configuration types for `runner`.
//!
//! The configuration defines the OCI image and the steps that `runner` runs in
//! serial. Use [`RunnerConfig`] to deserialize a configuration.

/// The runner configuration model.
pub mod runner;
pub use runner::RunnerConfig;
