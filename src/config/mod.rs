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
//! to the next step. This module keeps each layer separate. `cakwe-core`
//! combines the layers when a step runs.
//!
//! # Volumes
//!
//! The job-level `volumes` list mounts volumes for the whole job. A step
//! `volumes` list mounts volumes for that step only. Each entry sets `name`
//! and `path`. The optional `size` sets the virtual disk size as a byte size
//! string or an integer byte count. The size must be a multiple of 128 MiB.
//! `cakwe` creates a missing volume and rejects a stored volume with a
//! different size.
//!
//! # Resources
//!
//! The `resources` field sets the VM limits. `vcpus` sets the number of
//! virtual CPUs. `memory` and `disk` accept a byte size string in the
//! [`parse_size`] syntax or an integer byte count. A string uses `Ki`, `Mi`,
//! `Gi`, or `Ti`, with an optional `B`, such as `4GiB`. The size must be a
//! whole number of MiB. A string must be greater than zero. `memory`
//! defaults to 2048 MiB and must be positive. `disk` defaults to zero and
//! sets the minimum writable upper disk size. Use the integer `0` for an
//! unset disk.
//! The Rust fields [`Resources::memory_mib`] and [`Resources::disk_mib`]
//! store the values in MiB. `network` sets guest network access. A VM gets
//! network access only if the job and the manager both enable it.

pub(crate) mod error;

mod format;

#[cfg(test)]
mod tests;

/// The cakwe configuration model.
pub(crate) mod cakwe;
#[cfg_attr(
    not(test),
    expect(
        unused_imports,
        reason = "ConfigError is re-exported for the config tests"
    )
)]
pub use cakwe::ConfigError;
#[cfg_attr(
    not(test),
    expect(
        unused_imports,
        reason = "Resources is re-exported for the config tests"
    )
)]
pub use cakwe::Resources;
#[expect(
    unused_imports,
    reason = "SnapshotMount stays part of the crate-internal config API"
)]
pub use cakwe::SnapshotMount;
pub use cakwe::{
    CakweConfig, CakweConfigStep, VolumeMount, parse_size, parse_timeout, validate_cwd,
    validate_env_name, validate_mount_path,
};
pub use error::Error;
#[expect(
    unused_imports,
    reason = "the config Result alias stays part of the crate-internal config API"
)]
pub use error::Result;
#[expect(
    unused_imports,
    reason = "FormatOptionsBuilder stays part of the crate-internal formatting API"
)]
pub use format::FormatOptionsBuilder;
#[expect(
    unused_imports,
    reason = "LineBreak stays part of the crate-internal formatting API"
)]
pub use format::LineBreak;
pub use format::{FormatError, FormatOptions, format_yaml};
