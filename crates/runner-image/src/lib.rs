//! OCI image resolution and pulling for `runner`.
//!
//! The crate has two stages:
//!
//! 1. [`Resolver::resolve`] reads the manifest and the image config. It returns
//!    [`ResolvedImage`]: the platform metadata and the raw bytes.
//! 2. [`ImageBuilder::pull`] stores the manifest, the config, and every layer in
//!    the [`Store`]. A layer that is already in the store is not downloaded
//!    again. The returned [`PulledImage`] owns the store it was pulled into.
//!
//! [`ImageMetadata`] contains these items:
//!
//! - the digest of the platform manifest
//! - the digest of the image config
//! - the image config
//! - the layer list in application order
//!
//! Each layer contains the compressed digest, the uncompressed `diff_id`, the
//! media type, and the size. The crate does not build a rootfs. The crate does
//! not boot a virtual machine.
//!
//! # Example
//!
//! ```no_run
//! use runner_image::{ImageBuilder, Store};
//!
//! # async fn example(store: Store) -> Result<(), runner_image::Error> {
//! let image = ImageBuilder::new("alpine:3.20", store)?
//!     .pull()
//!     .await?;
//! println!("{} layers", image.metadata().layers.len());
//! # Ok(())
//! # }
//! ```

pub mod builder;
pub mod error;
pub mod metadata;
pub mod platform;
pub mod resolve;

pub use builder::{ImageBuilder, PulledImage};
pub use error::{Error, PlatformError, Result};
pub use metadata::{ImageConfig, ImageMetadata, ImageSource, LayerMetadata, MediaType};
pub use platform::{Architecture, Os, Platform};
pub use resolve::{ResolvedImage, Resolver};
pub use runner_store::{Digest, Store};

pub use oci_client::Reference;
pub use oci_client::secrets::RegistryAuth;
