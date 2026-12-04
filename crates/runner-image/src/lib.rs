//! OCI image resolution for `runner`.
//!
//! This crate resolves an OCI image reference to image metadata.
//!
//! The crate has one stage:
//!
//! 1. [`ImageSource::parse`] reads the reference. It stores the reference and
//!    the guest [`Platform`].
//! 2. [`Resolver::resolve`] reads the manifest. It selects the manifest for the
//!    platform. It reads the image config. It returns [`ImageMetadata`].
//!
//! [`ImageMetadata`] contains these items:
//!
//! - the digest of the platform manifest
//! - the digest of the image config
//! - the image config
//! - the layer list in application order
//!
//! Each layer contains the compressed digest, the uncompressed `diff_id`, the
//! media type, and the size. The crate does not download layer blobs. The crate
//! does not build a rootfs. The crate does not boot a virtual machine.
//!
//! # Example
//!
//! ```no_run
//! use runner_image::{ImageSource, Platform, RegistryAuth, Resolver};
//!
//! # async fn example() -> Result<(), runner_image::Error> {
//! let source = ImageSource::parse("alpine:3.20", Platform::guest())?;
//! let image = Resolver::new()
//!     .resolve(&source, &RegistryAuth::Anonymous)
//!     .await?;
//! println!(
//!     "{} layers, {} compressed bytes",
//!     image.layers.len(),
//!     image.total_layer_bytes()
//! );
//! # Ok(())
//! # }
//! ```

pub mod digest;
pub mod error;
pub mod metadata;
pub mod platform;
pub mod resolve;

pub use digest::Digest;
pub use error::{Error, PlatformError, Result};
pub use metadata::{ImageConfig, ImageMetadata, ImageSource, LayerMetadata, MediaType};
pub use platform::{Architecture, Os, Platform};
pub use resolve::Resolver;

pub use oci_client::Reference;
pub use oci_client::secrets::RegistryAuth;
