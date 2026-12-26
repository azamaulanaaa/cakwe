// SPDX-License-Identifier: MIT OR Apache-2.0
//! Guest control protocol types and frame codec.
//!
//! Each payload is a protobuf message from package `cakwe.guest.v1` in
//! `proto/cakwe_guest.proto`. A frame is a big-endian `u32` payload length
//! followed by the payload. The payload length must not exceed
//! [`MAX_MESSAGE_LEN`].
//!
//! A connection starts with a [`Request::Hello`] and [`Response::Hello`]
//! exchange. It then carries one of:
//!
//! - a [`Request::Exec`] followed by stdin, resize, and signal requests,
//!   answered by output, stdin credit, and finally [`Response::Exited`].
//! - a [`Request::SignalEntrypoint`], answered by [`Response::Ok`] or
//!   [`Response::Failed`].
//!
//! Public message and data types have public fields because they are protocol
//! data types that cross the crate boundary. Each one is `#[non_exhaustive]`,
//! so the crate can add a field or variant later.

use std::io::{self, Read, Write};

/// The control protocol version both sides send in the hello exchange.
pub const PROTOCOL_VERSION: u32 = 1;

/// Default guest vsock port of the control server (ASCII `CAKW`).
pub const DEFAULT_VSOCK_PORT: u32 = 0x4341_4b57;

/// Upper bound for one message payload.
pub const MAX_MESSAGE_LEN: usize = 1 << 20;

/// Payload size used for stdio chunks.
pub const IO_CHUNK_LEN: usize = 64 * 1024;

/// Maximum outstanding stdin bytes in the guest.
pub const STDIN_WINDOW: usize = 256 * 1024;

/// Generated protobuf types for package `cakwe.guest.v1`.
#[allow(missing_docs)]
mod wire {
    include!(concat!(env!("OUT_DIR"), "/cakwe.guest.v1.rs"));
}

/// One message that can be encoded and decoded on the wire.
pub trait Message: Sized {
    /// Append the protobuf payload bytes for this message.
    fn encode_body(&self, out: &mut Vec<u8>);

    /// Decode one complete payload.
    ///
    /// # Errors
    ///
    /// Returns an error when the payload is not a valid protobuf message for
    /// this type.
    fn decode_body(data: &[u8]) -> io::Result<Self>;
}

/// A terminal size.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct WindowSize {
    /// Terminal rows.
    pub rows: u16,
    /// Terminal columns.
    pub cols: u16,
}

/// What to run and how, mirroring the OCI process spec as far as the guest
/// applies it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExecSpec {
    /// Path of the executable. `args[0]` is only what the process sees as argv[0].
    pub program: Vec<u8>,
    /// Arguments after the program path.
    pub args: Vec<String>,
    /// Environment entries in `KEY=value` form.
    pub env: Vec<String>,
    /// Working directory.
    pub cwd: Option<Vec<u8>>,
    /// User id.
    pub uid: Option<u32>,
    /// Group id.
    pub gid: Option<u32>,
    /// Supplementary group ids.
    pub additional_gids: Vec<u32>,
    /// Process umask.
    pub umask: Option<u32>,
    /// Allocate a pseudo-terminal of this size instead of pipes.
    pub tty: Option<WindowSize>,
}

/// A request from the host to the guest.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Request {
    /// Start a connection with the host protocol version.
    Hello {
        /// Host protocol version.
        version: u32,
    },
    /// Start one process.
    Exec(ExecSpec),
    /// Deliver a signal to the guest entrypoint.
    SignalEntrypoint {
        /// Signal number.
        signal: i32,
    },
    /// Forward stdin bytes.
    Stdin(Vec<u8>),
    /// End stdin.
    StdinEof,
    /// Resize the guest pseudo-terminal.
    Resize(WindowSize),
    /// Deliver a signal to the guest process.
    Signal {
        /// Signal number.
        signal: i32,
    },
}

/// How the guest process ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExitStatus {
    /// The process exited with this code.
    Exited(i32),
    /// The process ended by this signal.
    Signaled(i32),
}

impl ExitStatus {
    /// The code a shell would report: the exit code, or 128 plus the signal.
    #[must_use]
    pub fn shell_code(self) -> i32 {
        match self {
            ExitStatus::Exited(code) => code & 0xff,
            ExitStatus::Signaled(signal) => 128 + signal,
        }
    }
}

/// Why the guest could not carry out a request.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Failure {
    /// OS error number.
    pub errno: i32,
    /// Human-readable message.
    pub message: String,
}

/// A response from the guest to the host.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Response {
    /// Reply to hello with the guest protocol version.
    Hello {
        /// Guest protocol version.
        version: u32,
    },
    /// The process started with this guest pid.
    Started {
        /// Guest pid.
        pid: i32,
    },
    /// Standard output bytes.
    Stdout(Vec<u8>),
    /// Standard error bytes.
    Stderr(Vec<u8>),
    /// Additional stdin credit.
    StdinCredit(u32),
    /// The process ended.
    Exited(ExitStatus),
    /// The request failed.
    Failed(Failure),
    /// The request succeeded.
    Ok,
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn encode_wire<M: prost::Message>(value: &M, out: &mut Vec<u8>) {
    out.extend_from_slice(&value.encode_to_vec());
}

fn decode_wire<M: prost::Message + Default>(data: &[u8]) -> io::Result<M> {
    <M as prost::Message>::decode(data).map_err(|_| invalid("control message is malformed"))
}

fn window_from_parts(rows: u32, cols: u32) -> io::Result<WindowSize> {
    let rows = u16::try_from(rows).map_err(|_| invalid("terminal row count exceeds 65535"))?;
    let cols = u16::try_from(cols).map_err(|_| invalid("terminal column count exceeds 65535"))?;
    Ok(WindowSize { rows, cols })
}

fn window_to_wire(size: WindowSize) -> wire::WindowSize {
    wire::WindowSize {
        rows: u32::from(size.rows),
        cols: u32::from(size.cols),
    }
}

fn window_from_wire(size: wire::WindowSize) -> io::Result<WindowSize> {
    window_from_parts(size.rows, size.cols)
}

fn exec_spec_to_wire(spec: &ExecSpec) -> wire::ExecSpec {
    wire::ExecSpec {
        program: spec.program.clone(),
        args: spec.args.clone(),
        env: spec.env.clone(),
        cwd: spec.cwd.clone(),
        uid: spec.uid,
        gid: spec.gid,
        additional_gids: spec.additional_gids.clone(),
        umask: spec.umask,
        tty: spec.tty.map(window_to_wire),
    }
}

fn exec_spec_from_wire(spec: wire::ExecSpec) -> io::Result<ExecSpec> {
    Ok(ExecSpec {
        program: spec.program,
        args: spec.args,
        env: spec.env,
        cwd: spec.cwd,
        uid: spec.uid,
        gid: spec.gid,
        additional_gids: spec.additional_gids,
        umask: spec.umask,
        tty: spec.tty.map(window_from_wire).transpose()?,
    })
}

fn exit_status_to_wire(status: ExitStatus) -> wire::ExitStatus {
    let kind = match status {
        ExitStatus::Exited(code) => wire::exit_status::Kind::ExitCode(code),
        ExitStatus::Signaled(signal) => wire::exit_status::Kind::Signal(signal),
    };
    wire::ExitStatus { kind: Some(kind) }
}

fn exit_status_from_wire(status: wire::ExitStatus) -> io::Result<ExitStatus> {
    match status.kind {
        Some(wire::exit_status::Kind::ExitCode(code)) => Ok(ExitStatus::Exited(code)),
        Some(wire::exit_status::Kind::Signal(signal)) => Ok(ExitStatus::Signaled(signal)),
        None => Err(invalid("control message has no exit status")),
    }
}

fn failure_to_wire(failure: &Failure) -> wire::Failure {
    wire::Failure {
        errno: failure.errno,
        message: failure.message.clone(),
    }
}

fn failure_from_wire(failure: wire::Failure) -> Failure {
    Failure {
        errno: failure.errno,
        message: failure.message,
    }
}

fn request_to_wire(request: &Request) -> wire::Request {
    use wire::request::Body;

    let body = match request {
        Request::Hello { version } => Body::Hello(wire::Hello { version: *version }),
        Request::Exec(spec) => Body::Exec(exec_spec_to_wire(spec)),
        Request::SignalEntrypoint { signal } => {
            Body::SignalEntrypoint(wire::SignalEntrypoint { signal: *signal })
        }
        Request::Stdin(bytes) => Body::Stdin(wire::Stdin {
            data: bytes.clone(),
        }),
        Request::StdinEof => Body::StdinEof(wire::StdinEof {}),
        Request::Resize(size) => Body::Resize(wire::Resize {
            rows: u32::from(size.rows),
            cols: u32::from(size.cols),
        }),
        Request::Signal { signal } => Body::Signal(wire::Signal { signal: *signal }),
    };
    wire::Request { body: Some(body) }
}

fn request_from_wire(request: wire::Request) -> io::Result<Request> {
    let Some(body) = request.body else {
        return Err(invalid("control message has no request"));
    };
    match body {
        wire::request::Body::Hello(hello) => Ok(Request::Hello {
            version: hello.version,
        }),
        wire::request::Body::Exec(spec) => Ok(Request::Exec(exec_spec_from_wire(spec)?)),
        wire::request::Body::SignalEntrypoint(request) => Ok(Request::SignalEntrypoint {
            signal: request.signal,
        }),
        wire::request::Body::Stdin(request) => Ok(Request::Stdin(request.data)),
        wire::request::Body::StdinEof(_) => Ok(Request::StdinEof),
        wire::request::Body::Resize(request) => Ok(Request::Resize(window_from_parts(
            request.rows,
            request.cols,
        )?)),
        wire::request::Body::Signal(request) => Ok(Request::Signal {
            signal: request.signal,
        }),
    }
}

fn response_to_wire(response: &Response) -> wire::Response {
    use wire::response::Body;

    let body = match response {
        Response::Hello { version } => Body::Hello(wire::Hello { version: *version }),
        Response::Started { pid } => Body::Started(wire::Started { pid: *pid }),
        Response::Stdout(bytes) => Body::Stdout(wire::Stdout {
            data: bytes.clone(),
        }),
        Response::Stderr(bytes) => Body::Stderr(wire::Stderr {
            data: bytes.clone(),
        }),
        Response::StdinCredit(amount) => Body::StdinCredit(wire::StdinCredit { amount: *amount }),
        Response::Exited(status) => Body::Exited(exit_status_to_wire(*status)),
        Response::Failed(failure) => Body::Failed(failure_to_wire(failure)),
        Response::Ok => Body::Ok(wire::Ok {}),
    };
    wire::Response { body: Some(body) }
}

fn response_from_wire(response: wire::Response) -> io::Result<Response> {
    let Some(body) = response.body else {
        return Err(invalid("control message has no response"));
    };
    match body {
        wire::response::Body::Hello(hello) => Ok(Response::Hello {
            version: hello.version,
        }),
        wire::response::Body::Started(started) => Ok(Response::Started { pid: started.pid }),
        wire::response::Body::Stdout(stdout) => Ok(Response::Stdout(stdout.data)),
        wire::response::Body::Stderr(stderr) => Ok(Response::Stderr(stderr.data)),
        wire::response::Body::StdinCredit(credit) => Ok(Response::StdinCredit(credit.amount)),
        wire::response::Body::Exited(status) => {
            Ok(Response::Exited(exit_status_from_wire(status)?))
        }
        wire::response::Body::Failed(failure) => Ok(Response::Failed(failure_from_wire(failure))),
        wire::response::Body::Ok(_) => Ok(Response::Ok),
    }
}

impl Message for Request {
    fn encode_body(&self, out: &mut Vec<u8>) {
        encode_wire(&request_to_wire(self), out);
    }

    fn decode_body(data: &[u8]) -> io::Result<Self> {
        request_from_wire(decode_wire(data)?)
    }
}

impl Message for Response {
    fn encode_body(&self, out: &mut Vec<u8>) {
        encode_wire(&response_to_wire(self), out);
    }

    fn decode_body(data: &[u8]) -> io::Result<Self> {
        response_from_wire(decode_wire(data)?)
    }
}

/// Encode one message with its length prefix.
///
/// The function does not enforce [`MAX_MESSAGE_LEN`]. [`write`] does.
#[must_use]
pub fn encode<M: Message>(value: &M) -> Vec<u8> {
    let mut body = Vec::new();
    value.encode_body(&mut body);
    let mut frame = Vec::with_capacity(body.len() + 4);
    let len = u32::try_from(body.len()).unwrap_or(u32::MAX);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&body);
    frame
}

/// Write one framed message.
///
/// # Errors
///
/// Returns an error when the payload exceeds [`MAX_MESSAGE_LEN`] or the
/// stream write fails.
pub fn write<M: Message>(writer: &mut impl Write, value: &M) -> io::Result<()> {
    let mut body = Vec::new();
    value.encode_body(&mut body);
    if body.len() > MAX_MESSAGE_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "control message exceeds the maximum length",
        ));
    }
    let len = u32::try_from(body.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "control message is too large"))?;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(&body)
}

/// Read one framed message.
///
/// # Errors
///
/// Returns an error when the stream ends, the frame exceeds
/// [`MAX_MESSAGE_LEN`], or the payload is malformed.
pub fn read<M: Message>(reader: &mut impl Read) -> io::Result<M> {
    let mut header = [0_u8; 4];
    reader.read_exact(&mut header)?;
    let len = u32::from_be_bytes(header) as usize;
    if len > MAX_MESSAGE_LEN {
        return Err(invalid("control message exceeds the maximum length"));
    }
    let mut body = vec![0_u8; len];
    reader.read_exact(&mut body)?;
    M::decode_body(&body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message as _;

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(body.len() + 4);
        let len = u32::try_from(body.len()).unwrap_or(u32::MAX);
        bytes.extend_from_slice(&len.to_be_bytes());
        bytes.extend_from_slice(body);
        bytes
    }

    #[test]
    fn roundtrip_through_a_stream() -> TestResult<()> {
        let spec = ExecSpec {
            program: b"/bin/\xff".to_vec(),
            args: vec!["sh".into(), "-c".into(), "exit 7".into()],
            env: vec!["FOO=bar".into()],
            cwd: Some(b"/tmp/\xfe".to_vec()),
            uid: Some(1000),
            gid: None,
            additional_gids: vec![10, 20],
            umask: Some(0o22),
            tty: Some(WindowSize { rows: 24, cols: 80 }),
        };
        let mut buf = Vec::new();
        write(
            &mut buf,
            &Request::Hello {
                version: PROTOCOL_VERSION,
            },
        )?;
        write(&mut buf, &Request::Exec(spec.clone()))?;
        write(&mut buf, &Request::Stdin(vec![0_u8; 3]))?;

        let mut reader = buf.as_slice();
        assert_eq!(
            read::<Request>(&mut reader)?,
            Request::Hello {
                version: PROTOCOL_VERSION
            }
        );
        assert_eq!(read::<Request>(&mut reader)?, Request::Exec(spec));
        assert_eq!(read::<Request>(&mut reader)?, Request::Stdin(vec![0_u8; 3]));
        let error = read::<Request>(&mut reader).err();
        assert!(
            error.is_some_and(|error| error.kind() == io::ErrorKind::UnexpectedEof),
            "truncated stream must end with UnexpectedEof"
        );
        Ok(())
    }

    #[test]
    fn every_request_roundtrips_through_write_and_read() -> TestResult<()> {
        let requests = [
            Request::Hello {
                version: PROTOCOL_VERSION,
            },
            Request::Exec(ExecSpec {
                program: b"/bin/echo".to_vec(),
                args: vec!["echo".into(), "hello".into()],
                env: vec!["FOO=bar".into()],
                cwd: Some(b"/work".to_vec()),
                uid: Some(1000),
                gid: Some(100),
                additional_gids: vec![10, 20],
                umask: Some(0o22),
                tty: Some(WindowSize { rows: 24, cols: 80 }),
            }),
            Request::Exec(ExecSpec {
                program: b"/bin/true".to_vec(),
                ..ExecSpec::default()
            }),
            Request::SignalEntrypoint { signal: 15 },
            Request::Stdin(b"abc".to_vec()),
            Request::Stdin(Vec::new()),
            Request::StdinEof,
            Request::Resize(WindowSize { rows: 24, cols: 80 }),
            Request::Signal { signal: 9 },
        ];
        for request in requests {
            let mut encoded = Vec::new();
            write(&mut encoded, &request)?;
            let decoded = read::<Request>(&mut encoded.as_slice())?;
            assert_eq!(decoded, request, "request must round-trip");
        }
        Ok(())
    }

    #[test]
    fn every_response_roundtrips_through_write_and_read() -> TestResult<()> {
        let responses = [
            Response::Hello {
                version: PROTOCOL_VERSION,
            },
            Response::Started { pid: 42 },
            Response::Stdout(vec![1, 2, 3]),
            Response::Stdout(Vec::new()),
            Response::Stderr(vec![4, 5]),
            Response::StdinCredit(1024),
            Response::Exited(ExitStatus::Exited(7)),
            Response::Exited(ExitStatus::Signaled(15)),
            Response::Failed(Failure {
                errno: 2,
                message: "missing".into(),
            }),
            Response::Ok,
        ];
        for response in responses {
            let mut encoded = Vec::new();
            write(&mut encoded, &response)?;
            let decoded = read::<Response>(&mut encoded.as_slice())?;
            assert_eq!(decoded, response, "response must round-trip");
        }
        Ok(())
    }

    #[test]
    fn oversized_write_returns_invalid_input() {
        let mut frame = Vec::new();
        let error = write(
            &mut frame,
            &Response::Stdout(vec![1_u8; MAX_MESSAGE_LEN + 1]),
        )
        .err();
        assert!(
            error.is_some_and(|error| error.kind() == io::ErrorKind::InvalidInput),
            "oversized write must return InvalidInput"
        );
        assert!(frame.is_empty(), "oversized write must emit no bytes");
    }

    #[test]
    fn oversized_read_returns_invalid_data_before_payload_read() {
        let header = u32::try_from(MAX_MESSAGE_LEN + 1)
            .map(u32::to_be_bytes)
            .unwrap_or([0; 4]);
        let error = read::<Response>(&mut header.as_slice()).err();
        assert!(
            error.is_some_and(|error| error.kind() == io::ErrorKind::InvalidData),
            "oversized frame header must return InvalidData before allocation"
        );
    }

    #[test]
    fn short_frame_returns_unexpected_eof() {
        let encoded = encode(&Response::Ok);
        for cut in [0, 2, 4, encoded.len() - 1] {
            let error = read::<Response>(&mut &encoded[..cut]).err();
            assert!(
                error.is_some_and(|error| error.kind() == io::ErrorKind::UnexpectedEof),
                "short frame at {cut} bytes must return UnexpectedEof"
            );
        }
    }

    #[test]
    fn malformed_payload_returns_invalid_data() {
        for body in [vec![0xff_u8], vec![0x0f_u8], vec![0x0a, 0x05, 0x08]] {
            let encoded = frame(&body);
            let request = read::<Request>(&mut encoded.as_slice()).err();
            assert!(
                request.is_some_and(|error| error.kind() == io::ErrorKind::InvalidData),
                "malformed request body {body:?} must return InvalidData"
            );
            let response = read::<Response>(&mut encoded.as_slice()).err();
            assert!(
                response.is_some_and(|error| error.kind() == io::ErrorKind::InvalidData),
                "malformed response body {body:?} must return InvalidData"
            );
        }
    }

    #[test]
    fn missing_body_returns_invalid_data() {
        let encoded = frame(&[]);
        let request = read::<Request>(&mut encoded.as_slice()).err();
        assert!(
            request.is_some_and(|error| error.kind() == io::ErrorKind::InvalidData),
            "empty request body must return InvalidData"
        );
        let response = read::<Response>(&mut encoded.as_slice()).err();
        assert!(
            response.is_some_and(|error| error.kind() == io::ErrorKind::InvalidData),
            "empty response body must return InvalidData"
        );
    }

    #[test]
    fn unknown_fields_are_ignored() -> TestResult<()> {
        let mut request_body = Vec::new();
        encode_wire(
            &request_to_wire(&Request::Hello {
                version: PROTOCOL_VERSION,
            }),
            &mut request_body,
        );
        request_body.extend_from_slice(&[0x78, 0x01]);
        let decoded = read::<Request>(&mut frame(&request_body).as_slice())?;
        assert_eq!(
            decoded,
            Request::Hello {
                version: PROTOCOL_VERSION
            }
        );

        let mut response_body = Vec::new();
        encode_wire(&response_to_wire(&Response::Ok), &mut response_body);
        response_body.extend_from_slice(&[0x78, 0x01]);
        let decoded = read::<Response>(&mut frame(&response_body).as_slice())?;
        assert_eq!(decoded, Response::Ok);
        Ok(())
    }

    #[test]
    fn missing_exit_status_returns_invalid_data() {
        let message = wire::Response {
            body: Some(wire::response::Body::Exited(wire::ExitStatus {
                kind: None,
            })),
        };
        let encoded = frame(&message.encode_to_vec());
        let error = read::<Response>(&mut encoded.as_slice()).err();
        assert!(
            error.is_some_and(|error| error.kind() == io::ErrorKind::InvalidData),
            "missing exit status must return InvalidData"
        );
    }

    #[test]
    fn out_of_range_terminal_size_returns_invalid_data() {
        let message = wire::Request {
            body: Some(wire::request::Body::Resize(wire::Resize {
                rows: 70_000,
                cols: 80,
            })),
        };
        let encoded = frame(&message.encode_to_vec());
        let error = read::<Request>(&mut encoded.as_slice()).err();
        assert!(
            error.is_some_and(|error| error.kind() == io::ErrorKind::InvalidData),
            "out-of-range terminal size must return InvalidData"
        );
    }

    #[test]
    fn invalid_utf8_failure_message_returns_invalid_data() {
        // Response.failed (field 7), Failure.message (field 2), byte 0xff.
        let encoded = frame(&[0x3a, 0x03, 0x12, 0x01, 0xff]);
        let error = read::<Response>(&mut encoded.as_slice()).err();
        assert!(
            error.is_some_and(|error| error.kind() == io::ErrorKind::InvalidData),
            "invalid UTF-8 failure message must return InvalidData"
        );
    }

    #[test]
    fn shell_code_matches_the_exit_status() {
        assert_eq!(ExitStatus::Exited(7).shell_code(), 7);
        assert_eq!(ExitStatus::Signaled(15).shell_code(), 143);
    }

    #[test]
    fn default_vsock_port_spells_cakw() {
        assert_eq!(DEFAULT_VSOCK_PORT.to_be_bytes(), *b"CAKW");
    }

    #[test]
    fn golden_encoding_is_stable() {
        assert_eq!(
            encode(&Request::Hello {
                version: PROTOCOL_VERSION
            }),
            [0, 0, 0, 4, 0x0a, 0x02, 0x08, 0x01]
        );
        assert_eq!(
            encode(&Response::Hello {
                version: PROTOCOL_VERSION
            }),
            [0, 0, 0, 4, 0x0a, 0x02, 0x08, 0x01]
        );
        assert_eq!(encode(&Response::Ok), [0, 0, 0, 2, 0x42, 0x00]);
        assert_eq!(
            encode(&Response::Started { pid: 42 }),
            [0, 0, 0, 4, 0x12, 0x02, 0x08, 0x2a]
        );
        assert_eq!(
            encode(&Response::Stdout(b"hi".to_vec())),
            [0, 0, 0, 6, 0x1a, 0x04, 0x0a, 0x02, b'h', b'i']
        );
    }
}
