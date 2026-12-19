//! Wire protocol between the cakwe host client and guest server.
//!
//! Every message is a big-endian `u32` payload length followed by the
//! payload. The length must not exceed [`MAX_MESSAGE_LEN`]. Integers are
//! big-endian and fixed width. Byte strings and UTF-8 strings carry a `u32`
//! length. An optional value is one tag byte (`0` or `1`) followed by the
//! value when present.
//!
//! A connection starts with a [`Request::Hello`] / [`Response::Hello`]
//! exchange. It then carries one of:
//!
//! - a [`Request::Exec`] followed by stdin, resize, and signal requests,
//!   answered by output, stdin credit, and finally [`Response::Exited`].
//! - a [`Request::SignalEntrypoint`], answered by [`Response::Ok`] or
//!   [`Response::Failed`].
//!
//! The message and data types use public fields on purpose. They are
//! protocol data types that cross the crate boundary. Every one of them
//! is `#[non_exhaustive]`, so the crate can add a field or variant later.

use std::io::{self, Read, Write};

/// The control protocol version both sides send in the hello exchange.
pub const PROTOCOL_VERSION: u32 = 3;

/// Default guest vsock port of the control server.
pub const DEFAULT_VSOCK_PORT: u32 = 0x4b52_554e;

/// Upper bound for one message payload.
pub const MAX_MESSAGE_LEN: usize = 1 << 20;

/// Payload size used for stdio chunks.
pub const IO_CHUNK_LEN: usize = 64 * 1024;

/// Maximum outstanding stdin bytes in the guest.
pub const STDIN_WINDOW: usize = 256 * 1024;

/// One message that can be encoded and decoded on the wire.
pub trait Message: Sized {
    /// Append the payload bytes for this message.
    fn encode_body(&self, out: &mut Vec<u8>);

    /// Decode one complete payload.
    ///
    /// # Errors
    ///
    /// Returns an error when the payload is malformed or has trailing bytes.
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

const REQUEST_HELLO: u8 = 1;
const REQUEST_EXEC: u8 = 2;
const REQUEST_SIGNAL_ENTRYPOINT: u8 = 3;
const REQUEST_STDIN: u8 = 4;
const REQUEST_STDIN_EOF: u8 = 5;
const REQUEST_RESIZE: u8 = 6;
const REQUEST_SIGNAL: u8 = 7;

const RESPONSE_HELLO: u8 = 1;
const RESPONSE_STARTED: u8 = 2;
const RESPONSE_STDOUT: u8 = 3;
const RESPONSE_STDERR: u8 = 4;
const RESPONSE_STDIN_CREDIT: u8 = 5;
const RESPONSE_EXITED: u8 = 6;
const RESPONSE_FAILED: u8 = 7;
const RESPONSE_OK: u8 = 8;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn put_u8(out: &mut Vec<u8>, value: u8) {
    out.push(value);
}

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_i32(out: &mut Vec<u8>, value: i32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_bytes(out: &mut Vec<u8>, value: &[u8]) {
    let len = u32::try_from(value.len()).unwrap_or(u32::MAX);
    put_u32(out, len);
    out.extend_from_slice(value);
}

fn put_string(out: &mut Vec<u8>, value: &str) {
    put_bytes(out, value.as_bytes());
}

fn put_strings(out: &mut Vec<u8>, values: &[String]) {
    let count = u32::try_from(values.len()).unwrap_or(u32::MAX);
    put_u32(out, count);
    for value in values {
        put_string(out, value);
    }
}

fn put_u32s(out: &mut Vec<u8>, values: &[u32]) {
    let count = u32::try_from(values.len()).unwrap_or(u32::MAX);
    put_u32(out, count);
    for value in values {
        put_u32(out, *value);
    }
}

fn put_option_u32(out: &mut Vec<u8>, value: Option<u32>) {
    match value {
        Some(value) => {
            put_u8(out, 1);
            put_u32(out, value);
        }
        None => put_u8(out, 0),
    }
}

fn put_option_bytes(out: &mut Vec<u8>, value: Option<&[u8]>) {
    match value {
        Some(value) => {
            put_u8(out, 1);
            put_bytes(out, value);
        }
        None => put_u8(out, 0),
    }
}

fn put_window_size(out: &mut Vec<u8>, size: WindowSize) {
    put_u16(out, size.rows);
    put_u16(out, size.cols);
}

fn put_option_window(out: &mut Vec<u8>, size: Option<WindowSize>) {
    match size {
        Some(size) => {
            put_u8(out, 1);
            put_window_size(out, size);
        }
        None => put_u8(out, 0),
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn take(&mut self, len: usize) -> io::Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| invalid("message length overflow"))?;
        if end > self.data.len() {
            return Err(invalid("truncated control message"));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> io::Result<u8> {
        let bytes = self.take(1)?;
        Ok(bytes[0])
    }

    fn u16(&mut self) -> io::Result<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> io::Result<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn i32(&mut self) -> io::Result<i32> {
        let bytes = self.take(4)?;
        Ok(i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn bytes(&mut self) -> io::Result<Vec<u8>> {
        let len = self.u32()? as usize;
        if len > MAX_MESSAGE_LEN {
            return Err(invalid("control message field is too large"));
        }
        Ok(self.take(len)?.to_vec())
    }

    fn string(&mut self) -> io::Result<String> {
        let bytes = self.bytes()?;
        String::from_utf8(bytes).map_err(|_| invalid("control message string is not UTF-8"))
    }

    fn strings(&mut self) -> io::Result<Vec<String>> {
        let count = self.u32()? as usize;
        if count > self.remaining() / 4 {
            return Err(invalid("truncated string list"));
        }
        let mut values = Vec::with_capacity(count);
        for _ in 0..count {
            values.push(self.string()?);
        }
        Ok(values)
    }

    fn u32s(&mut self) -> io::Result<Vec<u32>> {
        let count = self.u32()? as usize;
        if count > self.remaining() / 4 {
            return Err(invalid("truncated integer list"));
        }
        let mut values = Vec::with_capacity(count);
        for _ in 0..count {
            values.push(self.u32()?);
        }
        Ok(values)
    }

    fn option_u32(&mut self) -> io::Result<Option<u32>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.u32()?)),
            _ => Err(invalid("invalid option tag")),
        }
    }

    fn option_bytes(&mut self) -> io::Result<Option<Vec<u8>>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.bytes()?)),
            _ => Err(invalid("invalid option tag")),
        }
    }

    fn window_size(&mut self) -> io::Result<WindowSize> {
        Ok(WindowSize {
            rows: self.u16()?,
            cols: self.u16()?,
        })
    }

    fn option_window(&mut self) -> io::Result<Option<WindowSize>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.window_size()?)),
            _ => Err(invalid("invalid option tag")),
        }
    }

    fn finish(self) -> io::Result<()> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(invalid("trailing bytes in control message"))
        }
    }
}

impl ExecSpec {
    fn encode(&self, out: &mut Vec<u8>) {
        put_bytes(out, &self.program);
        put_strings(out, &self.args);
        put_strings(out, &self.env);
        put_option_bytes(out, self.cwd.as_deref());
        put_option_u32(out, self.uid);
        put_option_u32(out, self.gid);
        put_u32s(out, &self.additional_gids);
        put_option_u32(out, self.umask);
        put_option_window(out, self.tty);
    }

    fn decode(reader: &mut Reader<'_>) -> io::Result<Self> {
        Ok(Self {
            program: reader.bytes()?,
            args: reader.strings()?,
            env: reader.strings()?,
            cwd: reader.option_bytes()?,
            uid: reader.option_u32()?,
            gid: reader.option_u32()?,
            additional_gids: reader.u32s()?,
            umask: reader.option_u32()?,
            tty: reader.option_window()?,
        })
    }
}

impl ExitStatus {
    fn encode(self, out: &mut Vec<u8>) {
        match self {
            ExitStatus::Exited(code) => {
                put_u8(out, 1);
                put_i32(out, code);
            }
            ExitStatus::Signaled(signal) => {
                put_u8(out, 2);
                put_i32(out, signal);
            }
        }
    }

    fn decode(reader: &mut Reader<'_>) -> io::Result<Self> {
        match reader.u8()? {
            1 => Ok(ExitStatus::Exited(reader.i32()?)),
            2 => Ok(ExitStatus::Signaled(reader.i32()?)),
            _ => Err(invalid("invalid exit status tag")),
        }
    }
}

impl Failure {
    fn encode(&self, out: &mut Vec<u8>) {
        put_i32(out, self.errno);
        put_string(out, &self.message);
    }

    fn decode(reader: &mut Reader<'_>) -> io::Result<Self> {
        Ok(Self {
            errno: reader.i32()?,
            message: reader.string()?,
        })
    }
}

impl Message for Request {
    fn encode_body(&self, out: &mut Vec<u8>) {
        match self {
            Request::Hello { version } => {
                put_u8(out, REQUEST_HELLO);
                put_u32(out, *version);
            }
            Request::Exec(spec) => {
                put_u8(out, REQUEST_EXEC);
                spec.encode(out);
            }
            Request::SignalEntrypoint { signal } => {
                put_u8(out, REQUEST_SIGNAL_ENTRYPOINT);
                put_i32(out, *signal);
            }
            Request::Stdin(bytes) => {
                put_u8(out, REQUEST_STDIN);
                put_bytes(out, bytes);
            }
            Request::StdinEof => put_u8(out, REQUEST_STDIN_EOF),
            Request::Resize(size) => {
                put_u8(out, REQUEST_RESIZE);
                put_window_size(out, *size);
            }
            Request::Signal { signal } => {
                put_u8(out, REQUEST_SIGNAL);
                put_i32(out, *signal);
            }
        }
    }

    fn decode_body(data: &[u8]) -> io::Result<Self> {
        let mut reader = Reader::new(data);
        let request = match reader.u8()? {
            REQUEST_HELLO => Request::Hello {
                version: reader.u32()?,
            },
            REQUEST_EXEC => Request::Exec(ExecSpec::decode(&mut reader)?),
            REQUEST_SIGNAL_ENTRYPOINT => Request::SignalEntrypoint {
                signal: reader.i32()?,
            },
            REQUEST_STDIN => Request::Stdin(reader.bytes()?),
            REQUEST_STDIN_EOF => Request::StdinEof,
            REQUEST_RESIZE => Request::Resize(reader.window_size()?),
            REQUEST_SIGNAL => Request::Signal {
                signal: reader.i32()?,
            },
            _ => return Err(invalid("unknown request tag")),
        };
        reader.finish()?;
        Ok(request)
    }
}

impl Message for Response {
    fn encode_body(&self, out: &mut Vec<u8>) {
        match self {
            Response::Hello { version } => {
                put_u8(out, RESPONSE_HELLO);
                put_u32(out, *version);
            }
            Response::Started { pid } => {
                put_u8(out, RESPONSE_STARTED);
                put_i32(out, *pid);
            }
            Response::Stdout(bytes) => {
                put_u8(out, RESPONSE_STDOUT);
                put_bytes(out, bytes);
            }
            Response::Stderr(bytes) => {
                put_u8(out, RESPONSE_STDERR);
                put_bytes(out, bytes);
            }
            Response::StdinCredit(amount) => {
                put_u8(out, RESPONSE_STDIN_CREDIT);
                put_u32(out, *amount);
            }
            Response::Exited(status) => {
                put_u8(out, RESPONSE_EXITED);
                status.encode(out);
            }
            Response::Failed(failure) => {
                put_u8(out, RESPONSE_FAILED);
                failure.encode(out);
            }
            Response::Ok => put_u8(out, RESPONSE_OK),
        }
    }

    fn decode_body(data: &[u8]) -> io::Result<Self> {
        let mut reader = Reader::new(data);
        let response = match reader.u8()? {
            RESPONSE_HELLO => Response::Hello {
                version: reader.u32()?,
            },
            RESPONSE_STARTED => Response::Started { pid: reader.i32()? },
            RESPONSE_STDOUT => Response::Stdout(reader.bytes()?),
            RESPONSE_STDERR => Response::Stderr(reader.bytes()?),
            RESPONSE_STDIN_CREDIT => Response::StdinCredit(reader.u32()?),
            RESPONSE_EXITED => Response::Exited(ExitStatus::decode(&mut reader)?),
            RESPONSE_FAILED => Response::Failed(Failure::decode(&mut reader)?),
            RESPONSE_OK => Response::Ok,
            _ => return Err(invalid("unknown response tag")),
        };
        reader.finish()?;
        Ok(response)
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

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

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
            Request::Hello { version: 3 },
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
            Request::SignalEntrypoint { signal: 15 },
            Request::Stdin(b"abc".to_vec()),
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
            Response::Hello { version: 3 },
            Response::Started { pid: 42 },
            Response::Stdout(vec![1, 2, 3]),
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
    fn unknown_tag_returns_invalid_data() {
        let mut frame = Vec::new();
        let body = vec![0xff_u8];
        frame.extend_from_slice(&u32::try_from(body.len()).unwrap_or(0).to_be_bytes());
        frame.extend_from_slice(&body);
        let request = read::<Request>(&mut frame.as_slice()).err();
        assert!(
            request.is_some_and(|error| error.kind() == io::ErrorKind::InvalidData),
            "unknown request tag must return InvalidData"
        );
        let response = read::<Response>(&mut frame.as_slice()).err();
        assert!(
            response.is_some_and(|error| error.kind() == io::ErrorKind::InvalidData),
            "unknown response tag must return InvalidData"
        );
    }

    #[test]
    fn trailing_payload_byte_returns_invalid_data() {
        let mut body = Vec::new();
        Response::Ok.encode_body(&mut body);
        body.push(0);
        let mut frame = Vec::new();
        frame.extend_from_slice(&u32::try_from(body.len()).unwrap_or(0).to_be_bytes());
        frame.extend_from_slice(&body);
        let error = read::<Response>(&mut frame.as_slice()).err();
        assert!(
            error.is_some_and(|error| error.kind() == io::ErrorKind::InvalidData),
            "trailing payload byte must return InvalidData"
        );
    }

    #[test]
    fn invalid_option_tag_returns_invalid_data() {
        let mut body = Vec::new();
        body.push(REQUEST_EXEC);
        put_bytes(&mut body, b"/bin/true");
        put_u32(&mut body, 0);
        put_u32(&mut body, 0);
        body.push(2);
        let mut frame = Vec::new();
        frame.extend_from_slice(&u32::try_from(body.len()).unwrap_or(0).to_be_bytes());
        frame.extend_from_slice(&body);
        let error = read::<Request>(&mut frame.as_slice()).err();
        assert!(
            error.is_some_and(|error| error.kind() == io::ErrorKind::InvalidData),
            "invalid option tag must return InvalidData"
        );
    }

    #[test]
    fn shell_code_matches_the_exit_status() {
        assert_eq!(ExitStatus::Exited(7).shell_code(), 7);
        assert_eq!(ExitStatus::Signaled(15).shell_code(), 143);
    }

    #[test]
    fn golden_encoding_is_stable() {
        assert_eq!(
            encode(&Request::Hello {
                version: PROTOCOL_VERSION
            }),
            [0, 0, 0, 5, 1, 0, 0, 0, 3]
        );
        assert_eq!(
            encode(&Response::Hello {
                version: PROTOCOL_VERSION
            }),
            [0, 0, 0, 5, 1, 0, 0, 0, 3]
        );
        assert_eq!(encode(&Response::Ok), [0, 0, 0, 1, 8]);
        assert_eq!(
            encode(&Response::Started { pid: 42 }),
            [0, 0, 0, 5, 2, 0, 0, 0, 42]
        );
    }
}
