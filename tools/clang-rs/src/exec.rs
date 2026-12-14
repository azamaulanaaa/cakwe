//! Process and output helpers for the clang toolkit.
//!
//! The helpers run one command with captured or logged output.
//! Bounded runs enforce a timeout and a capture cap.

use crate::fsutil::FsError;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// One error of the process helpers.
#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    /// A build command failed.
    #[error("the command `{program}` failed with {status}")]
    CommandFailed {
        /// The program name of the failed command.
        program: String,
        /// The exit status text of the failed command.
        status: String,
    },
    /// The build cannot start a command.
    #[error("the build cannot start `{program}`: {source}")]
    StartCommand {
        /// The program name that the build cannot start.
        program: String,
        /// The OS error.
        #[source]
        source: std::io::Error,
    },
    /// A file system error of a log write.
    #[error(transparent)]
    Fs(#[from] FsError),
}

impl ExecError {
    /// Return the stable error name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::CommandFailed { .. } => "CommandFailed",
            Self::StartCommand { .. } => "StartCommand",
            Self::Fs(error) => error.name(),
        }
    }
}

const _: () = {
    const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<ExecError>();
};

/// The largest log file that `print_tail` reads, in bytes.
const MAX_TAIL_BYTES: u64 = 32 << 20;

/// The default timeout for probe commands, in seconds.
///
/// Version probes and `git rev-parse` checks finish well inside it.
pub const PROBE_TIMEOUT_SECS: u64 = 120;

/// The default timeout for other bounded commands, in seconds.
///
/// The curl download cap is 600 seconds. This margin covers the
/// download plus the git and tar steps around it.
pub const COMMAND_TIMEOUT_SECS: u64 = 900;

/// The largest captured output kept per stream, in bytes.
///
/// An eternal `sleep` probe or an unbounded `yes` must fail loud instead
/// of hanging the build or filling memory.
/// Probe output stays far below this cap.
/// Output past the cap is drained and discarded, so the child never
/// blocks on a full pipe.
pub const CAPTURE_LIMIT_BYTES: usize = 8 * 1024 * 1024;

/// The interval between timeout polls of a running child.
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// The lines shown from a failed logged command.
const ERROR_TAIL_LINES: usize = 40;

/// Build a `CommandFailed` error for one finished command.
fn command_failed(program: &str, status: std::process::ExitStatus) -> ExecError {
    ExecError::CommandFailed {
        program: program.to_owned(),
        status: status.to_string(),
    }
}

/// Print one failed command with its captured stderr.
fn report_failure(argv: &[&str], status: std::process::ExitStatus, stderr: &[u8]) {
    eprint!("The command failed ({status}):");
    for arg in argv {
        eprint!(" {arg}");
    }
    eprintln!("\n{}", String::from_utf8_lossy(stderr));
}

/// The bounded output of one finished command.
struct BoundedOutput {
    status: std::process::ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Build the error for an empty command line.
fn empty_argv_error() -> ExecError {
    ExecError::StartCommand {
        program: String::new(),
        source: std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the command line is empty",
        ),
    }
}

/// Drain one pipe, keeping at most `cap` bytes.
///
/// The function keeps reading past the cap and discards the extra
/// bytes, so the child never blocks on a full pipe.
fn drain_capped(pipe: Option<impl Read>, cap: usize) -> Vec<u8> {
    let mut kept: Vec<u8> = Vec::new();
    let Some(mut pipe) = pipe else {
        return kept;
    };
    let mut buffer = [0u8; 8192];
    loop {
        match pipe.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                let data = &buffer[..read];
                let room = cap.saturating_sub(kept.len());
                if room > 0 {
                    let take = room.min(data.len());
                    kept.extend_from_slice(&data[..take]);
                }
            }
            Err(_) => break,
        }
    }
    kept
}

/// Run one command with a timeout and a capture cap.
///
/// The function spawns the child with piped stdout and stderr.
/// Reader threads drain both streams and keep at most `cap` bytes
/// of each. The poll loop waits until `timeout` passes. On timeout
/// the function kills the child, reaps it, and returns
/// `CommandFailed` with a timeout status text.
///
/// # Errors
///
/// The function returns `StartCommand` for an empty command line
/// or a spawn failure.
/// The function returns `CommandFailed` on timeout.
fn run_bounded(
    argv: &[&str],
    dir: Option<&Path>,
    envs: &[(&str, &str)],
    clear_env: bool,
    timeout: Duration,
    cap: usize,
) -> Result<BoundedOutput, ExecError> {
    let Some(program) = argv.first().copied() else {
        return Err(empty_argv_error());
    };
    let mut command = Command::new(program);
    if clear_env {
        command.env_clear();
    }
    command
        .args(&argv[1..])
        .envs(envs.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = dir {
        command.current_dir(dir);
    }
    let mut child = command.spawn().map_err(|source| ExecError::StartCommand {
        program: program.to_owned(),
        source,
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_thread = std::thread::spawn(move || drain_capped(stdout_pipe, cap));
    let stderr_thread = std::thread::spawn(move || drain_capped(stderr_pipe, cap));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    // Detach the readers instead of joining them. A
                    // grandchild that inherited the pipes (for
                    // example a git transport helper) must not hold
                    // the deadline hostage. Each reader owns its
                    // pipe and its local buffer, and a detached
                    // reader thread ends at EOF when the grandchild
                    // closes the fd or exits, so the wait stays
                    // bounded by the pipe close.
                    drop(stdout_thread);
                    drop(stderr_thread);
                    return Err(ExecError::CommandFailed {
                        program: program.to_owned(),
                        status: format!("timed out after {timeout:?}"),
                    });
                }
                std::thread::sleep(POLL_INTERVAL);
            }
            Err(source) => {
                // Best effort: reap the child and detach the
                // readers, then report the wait failure. The
                // readers end at EOF once the pipes close.
                let _ = child.kill();
                let _ = child.wait();
                drop(stdout_thread);
                drop(stderr_thread);
                return Err(ExecError::StartCommand {
                    program: program.to_owned(),
                    source,
                });
            }
        }
    };

    let stdout = stdout_thread.join().unwrap_or_default();
    let stderr = stderr_thread.join().unwrap_or_default();
    Ok(BoundedOutput {
        status,
        stdout,
        stderr,
    })
}

/// Check one bounded output and report a failure with its stderr.
fn check_bounded(argv: &[&str], output: &BoundedOutput) -> Result<(), ExecError> {
    if !output.status.success() {
        report_failure(argv, output.status, &output.stderr);
        let program = argv.first().copied().unwrap_or_default();
        return Err(command_failed(program, output.status));
    }
    Ok(())
}

/// Run a command and discard its output on success.
///
/// The function prints the command and its stderr on failure.
/// The command times out after [`COMMAND_TIMEOUT_SECS`].
///
/// # Errors
///
/// The function returns `StartCommand` when the spawn fails.
/// The function returns `CommandFailed` when the command fails or
/// times out.
pub fn run(argv: &[&str]) -> Result<(), ExecError> {
    run_with_env(argv, &[])
}

/// Run a command in one directory and discard its output on success.
///
/// The function prints the command and its stderr on failure.
/// The command times out after [`COMMAND_TIMEOUT_SECS`].
///
/// # Errors
///
/// The function returns `StartCommand` when the spawn fails.
/// The function returns `CommandFailed` when the command fails or
/// times out.
pub fn run_in_dir(argv: &[&str], dir: &Path) -> Result<(), ExecError> {
    let output = run_bounded(
        argv,
        Some(dir),
        &[],
        false,
        Duration::from_secs(COMMAND_TIMEOUT_SECS),
        CAPTURE_LIMIT_BYTES,
    )?;
    check_bounded(argv, &output)
}

/// Run a command with extra environment entries and discard its output.
///
/// The function prints the command and its stderr on failure.
/// The command times out after [`COMMAND_TIMEOUT_SECS`].
///
/// # Errors
///
/// The function returns `StartCommand` when the spawn fails.
/// The function returns `CommandFailed` when the command fails or
/// times out.
pub fn run_with_env(argv: &[&str], envs: &[(&str, &str)]) -> Result<(), ExecError> {
    let output = run_bounded(
        argv,
        None,
        envs,
        false,
        Duration::from_secs(COMMAND_TIMEOUT_SECS),
        CAPTURE_LIMIT_BYTES,
    )?;
    check_bounded(argv, &output)
}

/// Run a command with a cleared environment and discard its output.
///
/// The function removes every inherited environment entry first.
/// The function then applies `envs` as the allowlist.
/// The function prints the command and its stderr on failure.
/// The command times out after [`COMMAND_TIMEOUT_SECS`].
///
/// # Errors
///
/// The function returns `StartCommand` when the spawn fails.
/// The function returns `CommandFailed` when the command fails or
/// times out.
pub fn run_env_cleared(argv: &[&str], envs: &[(&str, &str)]) -> Result<(), ExecError> {
    let output = run_bounded(
        argv,
        None,
        envs,
        true,
        Duration::from_secs(COMMAND_TIMEOUT_SECS),
        CAPTURE_LIMIT_BYTES,
    )?;
    check_bounded(argv, &output)
}

/// Run a command and return its trimmed stdout.
///
/// The command times out after [`PROBE_TIMEOUT_SECS`].
///
/// # Errors
///
/// The function returns `StartCommand` when the spawn fails.
/// The function returns `CommandFailed` when the command fails or
/// times out.
pub fn run_capture(argv: &[&str]) -> Result<String, ExecError> {
    run_capture_with_env(argv, &[])
}

/// Run a command with extra environment entries and return trimmed stdout.
///
/// The command times out after [`PROBE_TIMEOUT_SECS`].
///
/// # Errors
///
/// The function returns `StartCommand` when the spawn fails.
/// The function returns `CommandFailed` when the command fails or
/// times out.
pub fn run_capture_with_env(argv: &[&str], envs: &[(&str, &str)]) -> Result<String, ExecError> {
    let output = run_bounded(
        argv,
        None,
        envs,
        false,
        Duration::from_secs(PROBE_TIMEOUT_SECS),
        CAPTURE_LIMIT_BYTES,
    )?;
    check_bounded(argv, &output)?;
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(text.trim_matches([' ', '\t', '\r', '\n']).to_owned())
}

/// Run a command with a cleared environment and return trimmed stdout.
///
/// The function removes every inherited environment entry first.
/// The function then applies `envs` as the allowlist.
/// The command times out after [`PROBE_TIMEOUT_SECS`].
///
/// # Errors
///
/// The function returns `StartCommand` when the spawn fails.
/// The function returns `CommandFailed` when the command fails or
/// times out.
pub fn run_capture_env_cleared(argv: &[&str], envs: &[(&str, &str)]) -> Result<String, ExecError> {
    let output = run_bounded(
        argv,
        None,
        envs,
        true,
        Duration::from_secs(PROBE_TIMEOUT_SECS),
        CAPTURE_LIMIT_BYTES,
    )?;
    check_bounded(argv, &output)?;
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(text.trim_matches([' ', '\t', '\r', '\n']).to_owned())
}

/// Run a command, streaming its output to a log file and live to the terminal.
///
/// The log stays complete.
/// A failed build prints the tail of the log.
/// No synthetic progress lines are added.
/// The log is the output.
///
/// # Errors
///
/// The function returns `WriteFile` for a log failure.
/// The function returns `StartCommand` when the spawn fails.
/// The function returns `CommandFailed` when the command fails.
pub fn run_logged(argv: &[&str], log_path: &Path, envs: &[(&str, &str)]) -> Result<(), ExecError> {
    run_logged_inner(argv, log_path, envs, false)
}

/// Run a command with a cleared environment, streaming output to a log file.
///
/// The function removes every inherited environment entry first.
/// The function then applies `envs` as the allowlist.
/// The log stays complete.
/// A failed build prints the tail of the log.
///
/// # Errors
///
/// The function returns `WriteFile` for a log failure.
/// The function returns `StartCommand` when the spawn fails.
/// The function returns `CommandFailed` when the command fails.
pub fn run_logged_env_cleared(
    argv: &[&str],
    log_path: &Path,
    envs: &[(&str, &str)],
) -> Result<(), ExecError> {
    run_logged_inner(argv, log_path, envs, true)
}

/// Run one logged command with an optional cleared environment.
fn run_logged_inner(
    argv: &[&str],
    log_path: &Path,
    envs: &[(&str, &str)],
    clear_env: bool,
) -> Result<(), ExecError> {
    let Some(program) = argv.first().copied() else {
        return Err(empty_argv_error());
    };
    let log = std::fs::File::create(log_path).map_err(|source| FsError::WriteFile {
        path: log_path.to_path_buf(),
        source,
    })?;
    let log_for_stderr = log.try_clone().map_err(|source| FsError::WriteFile {
        path: log_path.to_path_buf(),
        source,
    })?;

    let mut command = Command::new(program);
    if clear_env {
        command.env_clear();
    }
    command
        .args(&argv[1..])
        .envs(envs.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|source| ExecError::StartCommand {
        program: program.to_owned(),
        source,
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_thread = std::thread::spawn(move || pump(stdout_pipe, log, std::io::stdout()));
    let stderr_thread =
        std::thread::spawn(move || pump(stderr_pipe, log_for_stderr, std::io::stderr()));

    let stdout_error = stdout_thread.join().ok().flatten();
    let stderr_error = stderr_thread.join().ok().flatten();

    let status = child.wait().map_err(|source| ExecError::StartCommand {
        program: program.to_owned(),
        source,
    })?;
    // A log failure is the root cause. Report it before the command
    // status. The child already drained to EOF, so no SIGPIPE masks it.
    if let Some(source) = stdout_error.or(stderr_error) {
        return Err(ExecError::Fs(FsError::WriteFile {
            path: log_path.to_path_buf(),
            source,
        }));
    }
    if !status.success() {
        eprintln!("The command failed ({status}): {program}");
        print_tail(log_path, ERROR_TAIL_LINES);
        return Err(command_failed(program, status));
    }
    Ok(())
}

/// Copy one pipe to a log file and to the terminal until EOF.
///
/// The function keeps draining the pipe after a log error.
/// The function discards later log writes after the first error.
/// The function returns the first log error, if one occurred.
/// Draining matters: a dropped pipe kills the child with SIGPIPE,
/// and the log error (for example a full disk) surfaces instead.
fn pump(
    pipe: Option<impl Read>,
    mut log: std::fs::File,
    mut terminal: impl Write,
) -> Option<std::io::Error> {
    let mut pipe = pipe?;
    let mut first_error: Option<std::io::Error> = None;
    let mut buffer = [0u8; 8192];
    loop {
        match pipe.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                let data = &buffer[..read];
                if first_error.is_none()
                    && let Err(error) = log.write_all(data).and_then(|()| log.flush())
                {
                    first_error = Some(error);
                }
                if terminal.write_all(data).is_ok() {
                    let _ = terminal.flush();
                }
            }
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(error);
                }
                break;
            }
        }
    }
    first_error
}

/// Print the last `max_lines` lines of the file at `path`.
pub fn print_tail(path: &Path, max_lines: usize) {
    if let Some(text) = read_tail(path, max_lines, MAX_TAIL_BYTES) {
        eprintln!("{text}");
    }
}

/// Read the last lines of a file from its final `window` bytes.
///
/// The function seeks to the window start.
/// The function reads only the window, never the whole file.
/// The first line in the window is partial when the window cuts a line.
/// The line walk starts after that partial line.
///
/// The function returns `None` for a read failure.
fn read_tail(path: &Path, max_lines: usize, window: u64) -> Option<String> {
    use std::io::Seek;

    let mut file = std::fs::File::open(path).ok()?;
    let length = file.metadata().ok()?.len();
    let offset = length.saturating_sub(window);
    if offset > 0 {
        file.seek(std::io::SeekFrom::Start(offset)).ok()?;
    }
    let mut data = Vec::new();
    file.take(window).read_to_end(&mut data).ok()?;

    let mut start = data.len();
    if start > 0 && data[start - 1] == b'\n' {
        start -= 1;
    }
    let mut lines = 0;
    while start > 0 {
        start -= 1;
        if data[start] != b'\n' {
            continue;
        }
        lines += 1;
        if lines == max_lines {
            start += 1;
            break;
        }
    }
    Some(String::from_utf8_lossy(&data[start..]).into_owned())
}

#[cfg(test)]
mod tests {
    use super::{
        ExecError, print_tail, read_tail, run, run_bounded, run_capture, run_capture_env_cleared,
        run_logged,
    };
    use crate::fsutil::FsError;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    #[test]
    fn run_capture_trims_the_stdout() -> Result<(), Box<dyn std::error::Error>> {
        let text = run_capture(&["echo", "hello"])?;
        assert_eq!(text, "hello");
        Ok(())
    }

    #[test]
    fn run_reports_a_failed_command() {
        let result = run(&["false"]);
        assert!(result.is_err(), "a failing command must fail");
        if let Err(error) = result {
            assert!(matches!(error, ExecError::CommandFailed { .. }));
        }
    }

    #[test]
    fn print_tail_prints_the_last_lines() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "cakwe-clang-rs-exec-{label}-{}",
            std::process::id(),
            label = "tail"
        ));
        std::fs::create_dir_all(&dir)?;
        let path: PathBuf = dir.join("log");
        let mut text = String::new();
        for index in 0..50 {
            text.push_str(&format!("line {index}\n"));
        }
        std::fs::write(&path, &text)?;
        print_tail(&path, 3);
        Ok(())
    }

    #[test]
    fn read_tail_seeks_to_the_last_window() -> Result<(), Box<dyn std::error::Error>> {
        let dir =
            std::env::temp_dir().join(format!("cakwe-clang-rs-exec-window-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let path: PathBuf = dir.join("log");
        std::fs::write(&path, "aaa\nbbb\nccc\nddd\n")?;
        // The window holds "ccc\nddd\n". One line back is "ddd\n".
        assert_eq!(read_tail(&path, 1, 8).as_deref(), Some("ddd\n"));
        // A window past the file start reads the whole file.
        assert_eq!(read_tail(&path, 2, 1024).as_deref(), Some("ccc\nddd\n"));
        Ok(())
    }

    #[test]
    fn run_bounded_rejects_an_empty_argv() {
        let result = run(&[]);
        assert!(matches!(result, Err(ExecError::StartCommand { .. })));
    }

    #[cfg(unix)]
    #[test]
    fn run_bounded_times_out_and_kills_the_child() {
        let started = Instant::now();
        let result = run_bounded(
            &["sleep", "5"],
            None,
            &[],
            false,
            Duration::from_millis(50),
            1024,
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the timeout must kill the child at once"
        );
        assert!(
            matches!(&result, Err(ExecError::CommandFailed { status, .. }) if status.contains("timed out")),
            "a timed out command must fail with a timeout status"
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_bounded_timeout_detaches_readers_behind_a_grandchild() {
        // The grandchild `sleep` inherits the pipes and keeps them
        // open past the killed shell. The timeout must still
        // return at once instead of joining the detached readers.
        let started = Instant::now();
        let result = run_bounded(
            &["sh", "-c", "sleep 5 & sleep 5"],
            None,
            &[],
            false,
            Duration::from_millis(50),
            1024,
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "detached readers must not hold the deadline"
        );
        assert!(
            matches!(&result, Err(ExecError::CommandFailed { status, .. }) if status.contains("timed out")),
            "a timed out command must fail with a timeout status"
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_bounded_caps_captured_output_and_drains_the_rest()
    -> Result<(), Box<dyn std::error::Error>> {
        let output = run_bounded(
            &["sh", "-c", "head -c 1000000 /dev/zero"],
            None,
            &[],
            false,
            Duration::from_secs(30),
            65536,
        )?;
        assert!(output.status.success(), "status: {}", output.status);
        assert_eq!(output.stdout.len(), 65536);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn run_logged_reports_a_log_write_failure() {
        // /dev/full accepts no writes. The child still runs to EOF.
        // The log error surfaces instead of a masked command failure.
        let result = run_logged(&["echo", "hello"], Path::new("/dev/full"), &[]);
        assert!(result.is_err(), "a full log device must fail");
        if let Err(error) = result {
            assert!(
                matches!(error, ExecError::Fs(FsError::WriteFile { .. })),
                "{error}"
            );
            assert_eq!(error.name(), "WriteFile");
        }
    }

    #[cfg(unix)]
    #[test]
    fn run_capture_env_cleared_applies_only_the_allowlist() -> Result<(), Box<dyn std::error::Error>>
    {
        let marker = run_capture_env_cleared(
            &["sh", "-c", "printf %s \"$CLANG_RS_MARKER\""],
            &[("CLANG_RS_MARKER", "yes")],
        )?;
        assert_eq!(marker, "yes", "the allowlist entry must reach the child");
        let home = run_capture_env_cleared(&["sh", "-c", "printf %s \"$HOME\""], &[])?;
        assert_eq!(home, "", "the cleared run must not inherit HOME");
        Ok(())
    }

    fn test_io_error() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::NotFound, "test error")
    }

    fn all_errors() -> Vec<ExecError> {
        vec![
            ExecError::CommandFailed {
                program: "make".to_owned(),
                status: "exit status: 2".to_owned(),
            },
            ExecError::StartCommand {
                program: "make".to_owned(),
                source: test_io_error(),
            },
            ExecError::Fs(FsError::WriteFile {
                path: PathBuf::from("/tmp/output"),
                source: test_io_error(),
            }),
        ]
    }

    #[test]
    fn exec_error_names_are_unique() {
        let errors = all_errors();
        for (index, error) in errors.iter().enumerate() {
            for earlier in &errors[..index] {
                assert_ne!(
                    error.name(),
                    earlier.name(),
                    "duplicate name {}",
                    error.name()
                );
            }
        }
    }

    #[test]
    fn exec_error_messages_hold_no_semicolon() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message for {} holds a semicolon: {message}",
                error.name()
            );
        }
    }
}
