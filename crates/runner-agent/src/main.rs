//! The guest agent that runner injects into every base image.
//!
//! The agent replaces the guest tools that the volume path used to need. It
//! mounts and unmounts an ext4 block device with system calls. It keeps a VM
//! alive as the idle workload. It uses no shell and no other program in the
//! image, so a distroless image can mount a volume.
//!
//! The manager invokes the agent at `/.runner/agent` with one subcommand:
//!
//! - `mount <device> <path>` creates `path` and mounts `device` on it
//! - `umount <path>` unmounts `path`
//! - `idle` keeps the process alive until the VM stops
//!
//! The binary is statically linked, so it runs in a musl image and in a glibc
//! image.

use std::ffi::CString;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};

/// Mount volumes and keep a VM alive without guest tools.
#[derive(Debug, Parser)]
#[command(name = "runner-agent", disable_version_flag = true)]
struct Cli {
    /// The request to run.
    #[command(subcommand)]
    command: Command,
}

/// One request from the manager.
#[derive(Debug, PartialEq, Eq, Subcommand)]
enum Command {
    /// Create the mount point and mount the device on it.
    Mount {
        /// The guest block device, for example /dev/vdb.
        device: String,
        /// The mount point inside the guest.
        path: String,
        /// Mount the filesystem read-only.
        #[arg(long)]
        read_only: bool,
    },
    /// Unmount the mount point.
    Umount {
        /// The mount point inside the guest.
        path: String,
    },
    /// Keep the process alive until the VM stops.
    Idle,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    let result = match cli.command {
        Command::Mount {
            device,
            path,
            read_only,
        } => mount_volume(&device, &path, read_only),
        Command::Umount { path } => unmount_volume(&path),
        Command::Idle => return idle(),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("runner-agent: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Create `path` when it is missing and mount `device` on it.
///
/// The mount refuses setuid binaries and device nodes. It still permits
/// execution, because build caches hold programs such as
/// `node_modules/.bin/tsc`.
fn mount_volume(device: &str, path: &str, read_only: bool) -> std::io::Result<()> {
    std::fs::create_dir_all(path)?;

    let device = cstring(device)?;
    let path = cstring(path)?;

    let mut flags = MountFlags::NOSUID | MountFlags::NODEV;
    if read_only {
        flags |= MountFlags::RDONLY;
    }

    mount(&device, &path, c"ext4", flags, c"").map_err(std::io::Error::from)
}

/// Unmount `path`.
fn unmount_volume(path: &str) -> std::io::Result<()> {
    let path = cstring(path)?;
    unmount(&path, UnmountFlags::empty()).map_err(std::io::Error::from)
}

/// Keep the process alive until the VM stops.
///
/// The default `SIGTERM` action ends the process. That is the same contract as
/// the shell idle workload that the agent replaces.
fn idle() -> ExitCode {
    loop {
        std::thread::park();
    }
}

/// Convert `text` into a C string.
fn cstring(text: &str) -> std::io::Result<CString> {
    CString::new(text).map_err(|_| std::io::ErrorKind::InvalidInput.into())
}

#[cfg(test)]
mod tests {
    use super::{Cli, Command};
    use clap::Parser;

    #[test]
    fn parses_mount() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from(["runner-agent", "mount", "/dev/vdb", "/cache"])?;
        assert_eq!(
            cli.command,
            Command::Mount {
                device: "/dev/vdb".to_owned(),
                path: "/cache".to_owned(),
                read_only: false,
            }
        );
        Ok(())
    }

    #[test]
    fn parses_a_read_only_mount() -> Result<(), clap::Error> {
        let cli =
            Cli::try_parse_from(["runner-agent", "mount", "/dev/vdb", "/data", "--read-only"])?;
        assert_eq!(
            cli.command,
            Command::Mount {
                device: "/dev/vdb".to_owned(),
                path: "/data".to_owned(),
                read_only: true,
            }
        );
        Ok(())
    }

    #[test]
    fn parses_umount() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from(["runner-agent", "umount", "/cache"])?;
        assert_eq!(
            cli.command,
            Command::Umount {
                path: "/cache".to_owned(),
            }
        );
        Ok(())
    }

    #[test]
    fn parses_idle() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from(["runner-agent", "idle"])?;
        assert_eq!(cli.command, Command::Idle);
        Ok(())
    }

    #[test]
    fn rejects_unknown_and_incomplete_requests() {
        for values in [
            &["runner-agent"][..],
            &["runner-agent", "mount"][..],
            &["runner-agent", "mount", "/dev/vdb"][..],
            &["runner-agent", "umount"][..],
            &["runner-agent", "idle", "extra"][..],
            &[
                "runner-agent",
                "mount",
                "/dev/vdb",
                "/cache",
                "--read-only",
                "extra",
            ][..],
            &["runner-agent", "unknown"][..],
        ] {
            assert!(Cli::try_parse_from(values).is_err(), "{values:?}");
        }
    }
}
