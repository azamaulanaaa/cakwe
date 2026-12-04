//! Content-addressed object storage for `runner`.
//!
//! The store keeps one content-addressed set. Every object is keyed by its
//! SHA-256 digest: layers, packs, manifests, and configs. The store does not
//! keep mutable names, tags, or pointers.
//!
//! The caller chooses the backend: `LocalFileSystem`, `InMemory`, S3, or a
//! custom store. The store does not create directories or choose a location.
//!
//! # Layout
//!
//! ```text
//! blobs/sha256/<hex>   every content-addressed object
//! ```
//!
//! Tags and rootfs pointers are not content-addressed. They belong to a
//! separate catalog.
//!
//! # Example
//!
//! ```no_run
//! use runner_store::{Digest, Store};
//!
//! # async fn example(store: Store) -> Result<(), runner_store::Error> {
//! let bytes = b"{}";
//! let digest = Digest::from_bytes(bytes);
//! store.put_bytes(&digest, bytes).await?;
//! # Ok(())
//! # }
//! ```

pub mod digest;
pub mod error;
pub mod store;

pub use digest::Digest;
pub use error::{Error, Result};
pub use store::{Reader, Store, Writer};
