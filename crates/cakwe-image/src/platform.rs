//! The guest and workload platforms for image resolution.
//!
//! The types live in the small [`cakwe_platform`] crate, so the configuration
//! and CLI layers share the same parser and architecture table. This module
//! re-exports them under the image path for compatibility.

pub use cakwe_platform::{
    Architecture, Binfmt, Error as WorkloadError, Execution, Os, Platform, PlatformError,
};
