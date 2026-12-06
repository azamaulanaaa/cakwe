//! Content-addressed object storage for `runner`.
//!
//! The store keeps one content-addressed set. Every object is keyed by its
//! SHA-256 digest: layers, packs, manifests, and configs.
//!
//! The store also keeps a small named set for mutable caches. Named objects
//! are not content-addressed and are not verified. Use them for values that
//! change, such as job caches. Use the digest set for image content.
//!
//! The caller chooses the backend: `LocalFileSystem`, `InMemory`, S3, or a
//! custom store. The store does not create directories or choose a location.
//!
//! # Layout
//!
//! ```text
//! blobs/sha256/<hex>   content-addressed objects
//! named/<name>         named, mutable objects
//! ```
//!
//! Tags and other pointers are not content-addressed. They belong to the named
//! set.
//!
//! # Terms
//!
//! - A *blob* is one content-addressed object, keyed by its SHA-256 digest.
//! - An *object* is one value in the store, either content-addressed or named.
//! - A *digest* is the OCI text `sha256:` followed by 64 hexadecimal characters.
//! - A *named object* is a mutable object that is not content-addressed.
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
