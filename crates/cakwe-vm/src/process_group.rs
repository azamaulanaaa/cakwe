//! Process-group signaling and child cleanup for supervised processes.
//!
//! On Unix, the worker and the network proxy each start in their own
//! process group, with the child process id as the group id. Group
//! signals reach descendants that stay in that process group. A
//! descendant that starts a new process group or session is not
//! reached. On Windows, the children start in a new process group, but
//! this crate has no group signal path. Cleanup and freeze reach only
//! the child process on Windows, so a descendant can outlive a stopped
//! worker or proxy there.

use std::process::{Child, ExitStatus};

#[cfg(unix)]
use nix::sys::signal::{Signal, killpg};
#[cfg(unix)]
use nix::unistd::Pid;

/// Send `signal` to the process group led by `pid`.
///
/// `pid` must be positive and fit in the signed process id type. A zero
/// group id would target the caller's own process group.
///
/// # Errors
///
/// Returns an [`std::io::ErrorKind::InvalidInput`] error when `pid` is
/// zero or exceeds the signed process id range.
/// Returns the signal error when the signal call fails.
#[cfg(unix)]
pub(crate) fn signal_group(pid: u32, signal: Signal) -> std::io::Result<()> {
    if pid == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the process group id must be positive",
        ));
    }
    let raw = i32::try_from(pid).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("the process id `{pid}` exceeds the signed process id range"),
        )
    })?;
    killpg(Pid::from_raw(raw), signal).map_err(std::io::Error::from)
}

/// The child operations used by cleanup code.
pub(crate) trait ChildProcess {
    /// Return `Some(status)` when the child has exited.
    fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>>;
    /// Kill the child and, on Unix, every process in its process group.
    fn kill(&mut self) -> std::io::Result<()>;
    /// Wait for the child exit and reap it.
    fn wait(&mut self) -> std::io::Result<ExitStatus>;
}

impl ChildProcess for Child {
    fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        Child::try_wait(self)
    }

    fn kill(&mut self) -> std::io::Result<()> {
        kill_child(self)
    }

    fn wait(&mut self) -> std::io::Result<ExitStatus> {
        Child::wait(self)
    }
}

/// Kill `child` and, on Unix, every process in its process group.
///
/// On Unix the function sends `SIGKILL` to the process group first. It
/// then calls [`Child::kill`] for the child when the group signal fails.
/// Other platforms kill only the child. The function does not wait.
///
/// # Errors
///
/// Returns an I/O error when the child kill fails.
pub(crate) fn kill_child(child: &mut Child) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        if signal_group(child.id(), Signal::SIGKILL).is_ok() {
            return Ok(());
        }
    }
    child.kill()
}

/// Kill and reap `child` without blocking after a failed kill.
///
/// Return `true` when the child is reaped. When the kill fails, the
/// function checks for exit once. A live child stays unreaped so a later
/// call can retry.
pub(crate) fn kill_and_reap(child: &mut impl ChildProcess) -> bool {
    if child.kill().is_ok() {
        return child.wait().is_ok();
    }
    matches!(child.try_wait(), Ok(Some(_)))
}

/// Kill a child after a shutdown timeout and return its exit status.
///
/// A successful kill waits for the child. When the kill fails, the
/// function checks for exit once instead of blocking in `wait`. The
/// `reaped` flag becomes `true` only after the child is reaped.
///
/// # Errors
///
/// Returns the kill error when the kill fails and the child stays live.
/// Returns the wait error when a successful kill is not followed by a
/// wait.
pub(crate) fn terminate_after_timeout(
    child: &mut impl ChildProcess,
    reaped: &mut bool,
) -> std::io::Result<ExitStatus> {
    match child.kill() {
        Ok(()) => {
            let status = child.wait()?;
            *reaped = true;
            Ok(status)
        }
        Err(kill_error) => match child.try_wait() {
            Ok(Some(status)) => {
                *reaped = true;
                Ok(status)
            }
            Ok(None) | Err(_) => Err(kill_error),
        },
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::io::BufRead as _;
    use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use nix::sys::signal::Signal;

    use super::*;

    fn wait_for_process_gone(pid: u32) -> std::result::Result<(), Box<dyn std::error::Error>> {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if !std::path::Path::new(&format!("/proc/{pid}")).exists() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(format!("the descendant process {pid} is still present").into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn a_zero_process_id_is_rejected() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let error = match signal_group(0, Signal::SIGKILL) {
            Err(error) => error,
            Ok(()) => return Err("the zero process id must fail".into()),
        };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), "the process group id must be positive");
        Ok(())
    }

    #[test]
    fn an_out_of_range_process_id_is_rejected()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let error = match signal_group(u32::MAX, Signal::SIGKILL) {
            Err(error) => error,
            Ok(()) => return Err("the out of range process id must fail".into()),
        };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "the process id `4294967295` exceeds the signed process id range"
        );
        Ok(())
    }

    #[test]
    fn a_group_signal_kills_and_reaps_a_descendant()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut child = Command::new("sh")
            .arg("-c")
            .arg("sleep 30 & echo $!; exec sleep 30")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()?;
        let Some(stdout) = child.stdout.take() else {
            let _ = kill_and_reap(&mut child);
            return Err("the child stdout pipe is missing".into());
        };
        let mut line = String::new();
        if let Err(error) = std::io::BufReader::new(stdout).read_line(&mut line) {
            let _ = kill_and_reap(&mut child);
            return Err(error.into());
        }
        let descendant = match line.trim().parse::<u32>() {
            Ok(pid) => pid,
            Err(error) => {
                let _ = kill_and_reap(&mut child);
                return Err(error.into());
            }
        };

        if let Err(error) = signal_group(child.id(), Signal::SIGKILL) {
            let _ = kill_and_reap(&mut child);
            return Err(error.into());
        }
        let status = child.wait()?;
        assert_eq!(
            status.signal(),
            Some(Signal::SIGKILL as i32),
            "the leader must die from the group signal"
        );
        wait_for_process_gone(descendant)?;
        Ok(())
    }
}
