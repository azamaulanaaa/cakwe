// SPDX-License-Identifier: MIT OR Apache-2.0
//! The guest control protocol, host client, and guest server for cakwe.
//!
//! The protocol types and wire codec are always available. The protocol uses
//! protobuf messages from `cakwe.guest.v1` with a big-endian length-prefixed
//! frame. The `client` feature adds the host-side client. The `server` feature
//! adds the guest-side server. With no feature, only the protocol types and
//! codec compile.

pub mod protocol;

#[cfg(feature = "client")]
pub mod client;
#[cfg(feature = "server")]
pub mod server;

pub use protocol::{
    DEFAULT_VSOCK_PORT, ExecSpec, ExitStatus, Failure, IO_CHUNK_LEN, MAX_MESSAGE_LEN,
    PROTOCOL_VERSION, Request, Response, STDIN_WINDOW, WindowSize, encode, read, write,
};
