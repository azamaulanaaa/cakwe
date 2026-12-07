//! gRPC protocol types for `cakwe`.
//!
//! The server runs jobs on the host with the store, the cache, and the
//! VM worker. The client sends a [`pb::Job`] and reads
//! [`pb::RunJobEvent`] values as the server produces the values. The
//! protocol version is package `cakwe.v1` in `proto/cakwe.proto`.

/// The generated message types, client, and server for `cakwe.v1`.
#[allow(missing_docs)]
pub mod pb {
    tonic::include_proto!("cakwe.v1");
}

pub use pb::cakwe_client::CakweClient;
pub use pb::cakwe_server::{Cakwe, CakweServer};
