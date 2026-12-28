//! Kernel bundle format names shared by the driver and the build script.
//!
//! The format is the `bundle.format` value of one target config file.
//! The config parser deserializes this type.

use serde::{Deserialize, Serialize};

/// The kernel bundle format.
///
/// The config `format` values are `elf` and `raw`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum BundleFormat {
    /// An ELF64 x86_64 `vmlinux` file.
    #[default]
    Elf,
    /// A raw arm64 `Image` file.
    Raw,
}

impl BundleFormat {
    /// Return the stable format name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Elf => "elf",
            Self::Raw => "raw",
        }
    }

    /// Read one format name.
    ///
    /// The function returns `None` for a name outside the subset.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "elf" => Some(Self::Elf),
            "raw" => Some(Self::Raw),
            _ => None,
        }
    }
}
