//! Configuration types for `cakwe`.
//!
//! The configuration defines the OCI image and the steps that `cakwe` runs
//! in serial. Use [`CakweConfig::from_yaml`] to parse a configuration.
//! `from_yaml` also checks the values in the configuration.
//!
//! ```yaml
//! version: "1"
//! image: alpine:3.20
//! env:
//!   CI: "true"
//! steps:
//!   - name: test
//!     run: cargo test --locked
//!     timeout: "300s"
//! ```
//!
//! A minimal configuration sets no optional field:
//!
//! ```yaml
//! version: 1
//! image: alpine
//! steps:
//!   - name: hello
//!     cmd: ["echo", "hello world"]
//! ```
//!
//! Use [`format_yaml`] to format YAML text. The function keeps comments.
//! The function keeps block scalars, quoting, and flow style. The function
//! formats the syntax only. The function does not check the values.
//!
//! # Environment variables
//!
//! The OCI image variables form the lowest layer. The top-level `env` and
//! `env_unset` fields form the job layer. The step `env` and `env_unset`
//! fields form the step layer. A value in a higher layer replaces the
//! value below it. A name in an `env_unset` list removes the value below
//! it. Step variables apply to one step only. Step variables do not leak
//! to the next step. This crate keeps each layer separate. `cakwe-core`
//! combines the layers when a step runs.
//!
//! # Volumes
//!
//! The job-level `volumes` list mounts volumes for the whole job. A step
//! `volumes` list mounts volumes for that step only. Each entry sets `name`
//! and `path`. The optional `size` sets the virtual disk size in bytes. The
//! size must be a multiple of 128 MiB. `cakwe` creates a missing volume and
//! rejects a stored volume with a different size.
//!
//! # Resources
//!
//! The `resources` field sets the VM limits. `vcpus` sets the number of
//! virtual CPUs. `memory_mib` sets the guest memory in MiB. `network`
//! sets guest network access. A VM gets network access only if the job
//! and the manager both enable it.

pub(crate) mod error;

mod format;

/// The cakwe configuration model.
pub(crate) mod cakwe;
pub use cakwe::ConfigError;
pub use cakwe::{
    CakweConfig, CakweConfigStep, Resources, SnapshotMount, VolumeMount, parse_size, parse_timeout,
    validate_cwd, validate_env_name, validate_mount_path,
};
pub use error::{Error, Result};
pub use format::FormatError;
pub use format::{FormatOptions, FormatOptionsBuilder, LineBreak, format_yaml};
