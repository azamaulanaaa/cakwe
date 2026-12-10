//! VM stage: build and start the supervised VM.

use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use cakwe_disk::RootDisks;
use cakwe_vm::{Console, ConsoleOutput, Control, DiskAttachment, Vm, VmBuilder};

use crate::error::{Error, HostError};
use crate::job::Resources;

/// The maximum number of lines in a console tail.
const CONSOLE_TAIL_MAX_LINES: usize = 20;

/// The maximum number of bytes in a console tail.
const CONSOLE_TAIL_MAX_BYTES: usize = 4096;

/// The maximum number of console bytes that a read loads.
/// The value exceeds the tail limit.
/// The reader then keeps the correct end of the log.
const CONSOLE_TAIL_READ_BYTES: u64 = 64 * 1024;

/// Start a VM over `root` and probe the guest entrypoint.
///
/// The guest boots the upper disk of `root` as `vda`. `disks` are
/// attached after the root disk, as `vdb`, `vdc`, and so on. The first
/// entries in `disks` are the lower disks of `root`, in order. The
/// caller owns the per-job directory that holds the upper disk, the
/// lower disks, the volume images, the control socket, and the console
/// log. `network` sets guest network access at VM boot. `resources`
/// sets the vCPU count and the guest memory.
///
/// The caller maps a failure with [`start_error`] before the directory drops.
pub(crate) struct VmStart<'a> {
    /// The disks that form the guest root filesystem.
    pub(crate) root: &'a RootDisks,
    /// The host control socket.
    pub(crate) socket: &'a Path,
    /// The guest console log.
    pub(crate) console: &'a Path,
    /// The idle entrypoint, when the job sets one.
    pub(crate) idle: Option<&'a [String]>,
    /// Extra directories for the worker's loader search path.
    pub(crate) library_dirs: &'a [PathBuf],
    /// Enable guest network access.
    pub(crate) network: bool,
    /// The VM resource limits.
    pub(crate) resources: Resources,
    /// The attached data disks.
    pub(crate) disks: Vec<DiskAttachment>,
}

pub(crate) fn start(start: VmStart<'_>) -> std::result::Result<Vm, cakwe_vm::Error> {
    let VmStart {
        root,
        socket,
        console,
        idle,
        library_dirs,
        network,
        resources,
        disks,
    } = start;
    let mut builder = VmBuilder::new(root.upper().to_path_buf())
        .control(Control::unix_socket(socket.to_path_buf()))
        .network(network)
        .vcpus(resources.vcpus)
        .memory_mib(resources.memory_mib)
        .dns_servers(host_dns_servers())
        .console(
            Console::new()
                .stdout(ConsoleOutput::File(console.to_path_buf()))
                .stderr(ConsoleOutput::File(console.to_path_buf())),
        )
        .disks(disks);
    if let Some(idle) = idle {
        builder = builder.idle(idle.iter().map(String::as_str));
    }
    for directory in library_dirs {
        builder = builder.library_dir(directory);
    }

    let vm = builder.start()?;
    vm.probe()?;
    Ok(vm)
}

/// Return the DNS servers from the host resolver file.
///
/// The guest agent writes these servers to `/etc/resolv.conf`.
/// A missing or unreadable file gives no servers.
/// Non-Unix hosts have no resolver file path here. They give none.
fn host_dns_servers() -> Vec<IpAddr> {
    #[cfg(unix)]
    {
        let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
        parse_resolv_conf(&text)
    }
    #[cfg(not(unix))]
    {
        Vec::new()
    }
}

/// Parse the nameserver addresses from one resolver file text.
///
/// Comment lines and invalid addresses drop out. Duplicates drop
/// out. Order stays as in the file.
fn parse_resolv_conf(text: &str) -> Vec<IpAddr> {
    let mut servers: Vec<IpAddr> = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("nameserver") {
            continue;
        }
        let Some(address) = fields.next() else {
            continue;
        };
        if let Ok(server) = address.parse::<IpAddr>()
            && !servers.contains(&server)
        {
            servers.push(server);
        }
    }
    servers
}

/// Return a core error for a VM start failure.
///
/// The function reads the guest console tail at `console`.
/// The caller must call the function before the session directory drops.
/// The function returns a plain VM error when the tail is empty.
pub(crate) fn start_error(source: cakwe_vm::Error, console: &Path) -> Error {
    let console_tail = read_console_tail(console);
    if console_tail.is_empty() {
        Error::Host(HostError::Vm(source))
    } else {
        Error::Host(HostError::VmStart {
            source,
            console_tail,
        })
    }
}

/// Read the guest console tail at `path`.
///
/// Return an empty string when the file is missing or unreadable.
/// Read at most the last [`CONSOLE_TAIL_READ_BYTES`] bytes of the file.
fn read_console_tail(path: &Path) -> String {
    let Ok(mut file) = std::fs::File::open(path) else {
        return String::new();
    };
    let Ok(metadata) = file.metadata() else {
        return String::new();
    };
    let start = metadata.len().saturating_sub(CONSOLE_TAIL_READ_BYTES);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut bytes = Vec::new();
    if file
        .take(CONSOLE_TAIL_READ_BYTES)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return String::new();
    }
    console_tail(&bytes)
}

/// Return the tail of a guest console log.
///
/// Keep at most the last 20 lines.
/// Keep at most 4096 bytes after the line limit.
/// Replace bytes that are not valid UTF-8 with the replacement character.
fn console_tail(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let lines = text.lines().collect::<Vec<_>>();
    let first = lines.len().saturating_sub(CONSOLE_TAIL_MAX_LINES);
    let tail = lines[first..].join("\n");
    if tail.len() <= CONSOLE_TAIL_MAX_BYTES {
        return tail;
    }
    let mut start = tail.len() - CONSOLE_TAIL_MAX_BYTES;
    while !tail.is_char_boundary(start) {
        start += 1;
    }
    tail[start..].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vm_error() -> std::result::Result<cakwe_vm::Error, Box<dyn std::error::Error>> {
        cakwe_vm::VmBuilder::new("/missing/job.qcow2")
            .control(cakwe_vm::Control::unix_socket("/tmp/cakwe.sock"))
            .vcpus(0)
            .build()
            .err()
            .ok_or_else(|| "the vm config must fail".into())
    }

    #[test]
    fn tail_keeps_the_last_twenty_lines() {
        let input = (0..25)
            .map(|index| format!("line-{index}"))
            .collect::<Vec<_>>()
            .join("\n");
        let expected = (5..25)
            .map(|index| format!("line-{index}"))
            .collect::<Vec<_>>()
            .join("\n");

        assert_eq!(console_tail(input.as_bytes()), expected);
    }

    #[test]
    fn tail_keeps_at_most_4096_bytes() {
        let input = "a".repeat(5000);

        let result = console_tail(input.as_bytes());

        assert_eq!(result.len(), 4096, "the tail must keep at most 4096 bytes");
        assert_eq!(result, "a".repeat(4096));
    }

    #[test]
    fn tail_respects_the_line_limit_and_the_byte_limit() {
        let lines = (0..25)
            .map(|index| format!("{index:02}:{}", "x".repeat(297)))
            .collect::<Vec<_>>();
        let input = lines.join("\n");

        let result = console_tail(input.as_bytes());

        assert!(
            result.len() <= 4096,
            "the tail must keep at most 4096 bytes: {}",
            result.len()
        );
        assert!(
            result.lines().count() <= 20,
            "the tail must keep at most 20 lines: {}",
            result.lines().count()
        );
        assert!(
            lines.last().is_some_and(|last| result.ends_with(last)),
            "the tail must end with the last line"
        );
    }

    #[test]
    fn tail_returns_an_empty_string_for_empty_input() {
        assert_eq!(console_tail(b""), "");
    }

    #[test]
    fn tail_keeps_a_final_line_without_a_newline() {
        assert_eq!(console_tail(b"first\nsecond"), "first\nsecond");
    }

    #[test]
    fn tail_replaces_non_utf8_bytes() {
        assert_eq!(console_tail(b"ok\xffbad\nlast"), "ok\u{fffd}bad\nlast");
    }

    #[test]
    fn byte_limit_keeps_a_character_boundary() {
        let input = format!("\u{e9}{}", "a".repeat(4095));

        let result = console_tail(input.as_bytes());

        assert_eq!(result, "a".repeat(4095));
        assert!(
            result.len() <= 4096,
            "the tail must keep a character boundary"
        );
    }

    #[test]
    fn read_tail_returns_an_empty_string_for_a_missing_file()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("missing.log");

        assert_eq!(read_console_tail(&path), "");
        Ok(())
    }

    #[test]
    fn read_tail_returns_an_empty_string_for_an_empty_file()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("console.log");
        std::fs::write(&path, b"")?;

        assert_eq!(read_console_tail(&path), "");
        Ok(())
    }

    #[test]
    fn read_tail_keeps_the_end_of_a_long_file()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("console.log");
        std::fs::write(&path, format!("{}END", "a".repeat(70_000)))?;

        let result = read_console_tail(&path);

        assert_eq!(result, format!("{}END", "a".repeat(4093)));
        Ok(())
    }

    #[test]
    fn start_error_attaches_the_console_tail() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("console.log");
        std::fs::write(&path, b"guest line one\nguest line two\n")?;

        let error = start_error(vm_error()?, &path);
        let message = error.to_string();

        assert_eq!(error.code(), "core.vm_start");
        assert!(
            message.contains("guest line one"),
            "the message must carry the first tail line: {message}"
        );
        assert!(
            message.contains("guest line two"),
            "the message must carry the last tail line: {message}"
        );
        assert!(
            !message.contains(';'),
            "the message must contain no semicolon: {message}"
        );
        assert!(
            <Error as std::error::Error>::source(&error).is_some(),
            "the error must keep the VM error as the source"
        );
        Ok(())
    }

    #[test]
    fn start_error_returns_a_plain_vm_error_for_a_missing_console()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("missing.log");

        let error = start_error(vm_error()?, &path);

        assert!(
            matches!(error, Error::Host(HostError::Vm(_))),
            "the error must stay a plain VM error"
        );
        assert_eq!(error.code(), "core.vm");
        Ok(())
    }

    #[test]
    fn start_error_returns_a_plain_vm_error_for_an_empty_console()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("console.log");
        std::fs::write(&path, b"")?;

        let error = start_error(vm_error()?, &path);

        assert!(
            matches!(error, Error::Host(HostError::Vm(_))),
            "the error must stay a plain VM error"
        );
        assert_eq!(error.code(), "core.vm");
        Ok(())
    }

    #[test]
    fn resolv_conf_nameservers_parse_in_order() {
        let text = "nameserver 100.96.0.1\nnameserver 2001:4860:4860::8888\n";
        let servers = parse_resolv_conf(text);
        assert_eq!(servers.len(), 2, "both servers must parse: {servers:?}");
        assert_eq!(servers[0].to_string(), "100.96.0.1");
        assert_eq!(servers[1].to_string(), "2001:4860:4860::8888");
    }

    #[test]
    fn resolv_conf_parser_skips_comments_and_bad_lines() {
        let text = "# comment\n; comment\nnameserver\nnameserver not-an-ip\nsearch example.com\nnameserver 8.8.8.8 extra\nnameserver 8.8.8.8\n";
        let servers = parse_resolv_conf(text);
        assert_eq!(
            servers.len(),
            1,
            "one valid server must remain: {servers:?}"
        );
        assert_eq!(servers[0].to_string(), "8.8.8.8");
    }
}
