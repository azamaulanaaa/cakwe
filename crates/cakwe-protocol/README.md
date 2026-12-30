# cakwe-protocol

This crate provides the guest control protocol, host client, and guest server for cakwe.

The protocol uses protobuf messages from `cakwe.guest.v1`.
Each frame is a big-endian `u32` payload length followed by the payload.
A connection starts with a Hello exchange and then carries an exec session or an entrypoint signal.

## Main API

The protocol types and frame codec are always available:

- `Request` and `Response` are the protocol messages.
- `ExecSpec`, `ExitStatus`, `Failure`, and `WindowSize` are protocol data types.
- `protocol::Message` is the encode and decode trait for one message type.
- `encode`, `write`, and `read` encode and decode one framed message.
- `PROTOCOL_VERSION`, `DEFAULT_VSOCK_PORT`, `MAX_MESSAGE_LEN`, `IO_CHUNK_LEN`, and `STDIN_WINDOW` are protocol constants.

The `client` feature adds the host client:

- `client::Controller` connects to the guest control socket with `open`, `exec_pipes`, and `signal_entrypoint`.
- `client::ControlError` is the client error type.
- `client::Process` and `client::ProcessAbort` control one guest process.

The `server` feature adds the guest server:

- `server::Server` binds with `Server::bind(port)` and starts the accept thread with `Server::start(workload)`.

## Usage

```rust
use cakwe_protocol::{PROTOCOL_VERSION, Request, Response, encode, read};

fn example() -> Result<(), Box<dyn std::error::Error>> {
    let frame = encode(&Request::Hello {
        version: PROTOCOL_VERSION,
    });
    let mut bytes = frame.as_slice();
    let request = read::<Request>(&mut bytes)?;
    assert_eq!(
        request,
        Request::Hello {
            version: PROTOCOL_VERSION
        }
    );

    let frame = encode(&Response::Ok);
    let mut bytes = frame.as_slice();
    let response = read::<Response>(&mut bytes)?;
    assert_eq!(response, Response::Ok);
    Ok(())
}
```

## Features and platforms

The default feature set is empty.
The default build provides only the protocol types and frame codec.

- `client` enables the host client and adds `libc`, `socket2`, and `thiserror`.
- `server` enables the guest server and adds `libc`.

The protocol types and codec compile on every host.
The client uses AF_UNIX sockets on Unix hosts and WinSock AF_UNIX sockets on Windows 10 1809 and later.
The server targets Linux guests and uses Linux vsock, pidfd, fork, exec, and pty calls.

The build script uses the vendored protoc binary unless the builder sets `PROTOC`.

## Documentation

- [Documentation index](../../docs/README.md)
- [Rust SDK](../../docs/sdk.md)
- [Development and supported platforms](../../docs/development.md#supported-platforms)

## License

This crate is dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
