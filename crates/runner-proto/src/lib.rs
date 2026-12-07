//! gRPC protocol types for `runner`.
//!
//! The server runs jobs on the host with the store, the cache, and the
//! VM worker. The client sends a [`pb::Job`] and reads
//! [`pb::RunJobEvent`] values as the server produces the values. The
//! protocol version is package `runner.v1` in `proto/runner.proto`.

/// The generated message types, client, and server for `runner.v1`.
#[allow(missing_docs)]
pub mod pb {
    tonic::include_proto!("runner.v1");
}

pub use pb::runner_client::RunnerClient;
pub use pb::runner_server::{Runner, RunnerServer};
