//! OCI image resolution and pulling for `cakwe`.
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
//! # Terms
//!
//! - *OCI* is the Open Container Initiative image format.
//! - A *registry* is the server that stores and serves OCI images.
//! - A *manifest* lists the config and the layers of one image.
//! - A *config* holds the runtime settings of one image.
//! - A *layer* is one compressed tar archive in an image.
//! - A *platform* is the operating system and CPU architecture, for example
//!   `linux/amd64`.
//!
//! # Example
//!
//! ```no_run
//! use cakwe_image::{ImageBuilder, Store};
//!
//! # async fn example(store: Store) -> Result<(), cakwe_image::PullError> {
//! let image = ImageBuilder::new().pull("alpine:3.20", store).await?;
//! println!("{} layers", image.metadata().layers.len());
//! # Ok(())
//! # }
//! ```

pub(crate) mod builder;
pub(crate) mod metadata;
pub(crate) mod platform;
pub(crate) mod resolve;

pub use builder::{
    DEFAULT_LAYER_DOWNLOADS_IN_FLIGHT, DEFAULT_PARTS_PER_LAYER, ImageBuilder, LayerDedup,
    PullError, PulledImage,
};
pub use cakwe_progress::{Progress, ProgressEvent};
pub use cakwe_store::{Digest, DigestError, Store, StoreError};
pub use metadata::{ImageConfig, ImageMetadata, ImageSource, LayerMetadata, MediaType};
pub use oci_client::errors::OciDistributionError;
pub use platform::{Architecture, Binfmt, Execution, Os, Platform, PlatformError, WorkloadError};
pub use resolve::{ResolveError, ResolvedImage, Resolver};

pub use oci_client::Reference;
pub use oci_client::secrets::RegistryAuth;
