//! The guest and workload platforms for image resolution.
//!
//! The types live in the small [`cakwe_platform`] crate, so the configuration
//! and CLI layers share the same parser and architecture table. This module
//! re-exports the platform types that the image module uses under the image
//! path.

pub(crate) use cakwe_platform::{Architecture, Os, Platform};
