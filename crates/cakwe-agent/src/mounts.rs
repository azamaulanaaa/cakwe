//! Boot mounts and the block-root pivot for the PID 1 personality.
//!
//! The functions mount the standard filesystems of the guest. The
//! functions also mount the block root device and pivot into it.
//! The PID 1 personality will call the functions during guest boot.
//! A later cycle wires the calls into the agent entry point.

use std::ffi::CStr;
use std::io;

use rustix::mount::{MountFlags, mount, mount_move};

/// Mount flags for devpts and tmpfs.
const BASE_FLAGS: MountFlags = MountFlags::NOEXEC
    .union(MountFlags::NOSUID)
    .union(MountFlags::RELATIME);

/// Mount flags for proc, sysfs, and cgroup2.
const VIRTUAL_FS_FLAGS: MountFlags = BASE_FLAGS.union(MountFlags::NODEV);

/// Return `true` when `error` is the already-mounted error.
fn is_busy(error: &io::Error) -> bool {
    error.raw_os_error() == Some(rustix::io::Errno::BUSY.raw_os_error())
}

/// Mount with the already-mounted case as success.
fn mount_or_busy(
    source: &CStr,
    target: &CStr,
    file_system_type: &CStr,
    flags: MountFlags,
) -> io::Result<()> {
    match mount(source, target, file_system_type, flags, None::<&CStr>) {
        Ok(()) => Ok(()),
        Err(error) => {
            let error = io::Error::from(error);
            if is_busy(&error) { Ok(()) } else { Err(error) }
        }
    }
}

/// Mount the standard guest filesystems.
///
/// The function creates `/dev`, `/proc`, and `/sys` when the
/// directories are missing. The function mounts devtmpfs on `/dev`.
/// The function sets mode 0666 on `/dev/kvm` when the device exists.
/// A missing device is not an error. Other chmod failures only
/// write to standard error. The function mounts proc on `/proc`.
/// The function mounts sysfs on `/sys`. The function mounts
/// cgroup2 on `/sys/fs/cgroup`. The function creates `/dev/pts`
/// and `/dev/shm` when the directories are missing. The function
/// mounts devpts on `/dev/pts`. The function mounts tmpfs on
/// `/dev/shm`. The function links `/dev/fd` to `/proc/self/fd`
/// when the link is missing. An already-mounted target is success.
/// A failed mount is an error.
#[must_use = "the mount result must not be discarded"]
pub(crate) fn mount_filesystems() -> io::Result<()> {
    crate::step("create /dev", std::fs::create_dir_all("/dev"))?;
    crate::step("create /proc", std::fs::create_dir_all("/proc"))?;
    crate::step("create /sys", std::fs::create_dir_all("/sys"))?;

    crate::step(
        "mount /dev",
        mount_or_busy(c"devtmpfs", c"/dev", c"devtmpfs", MountFlags::RELATIME),
    )?;

    // Best effort: allow nested virtualization by unprivileged
    // processes. A missing device is not an error.
    match std::fs::set_permissions(
        "/dev/kvm",
        std::os::unix::fs::PermissionsExt::from_mode(0o666),
    ) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => eprintln!("cakwe-agent: cannot chmod `/dev/kvm`: {error}"),
    }

    crate::step(
        "mount /proc",
        mount_or_busy(c"proc", c"/proc", c"proc", VIRTUAL_FS_FLAGS),
    )?;
    crate::step(
        "mount /sys",
        mount_or_busy(c"sysfs", c"/sys", c"sysfs", VIRTUAL_FS_FLAGS),
    )?;
    crate::step(
        "mount /sys/fs/cgroup",
        mount_or_busy(c"cgroup2", c"/sys/fs/cgroup", c"cgroup2", VIRTUAL_FS_FLAGS),
    )?;

    crate::step("create /dev/pts", std::fs::create_dir_all("/dev/pts"))?;
    crate::step("create /dev/shm", std::fs::create_dir_all("/dev/shm"))?;

    crate::step(
        "mount /dev/pts",
        mount_or_busy(c"devpts", c"/dev/pts", c"devpts", BASE_FLAGS),
    )?;
    crate::step(
        "mount /dev/shm",
        mount_or_busy(c"tmpfs", c"/dev/shm", c"tmpfs", BASE_FLAGS),
    )?;

    // Best effort: the link may already exist.
    let _ = std::os::unix::fs::symlink("/proc/self/fd", "/dev/fd");

    Ok(())
}

/// Return the mountable filesystem types from `/proc/filesystems` text.
///
/// A line that starts with `nodev` names a virtual filesystem. The
/// function skips each virtual filesystem line. Each other line
/// gives one filesystem type.
fn parse_filesystems(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| !line.starts_with("nodev"))
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect()
}

/// Mount `source` on `target` with type `file_system_type` or a probed type.
///
/// A set `file_system_type` mounts with that type only. An unset
/// type tries each filesystem type from `/proc/filesystems`. The
/// first successful mount returns success.
fn try_mount(
    source: &str,
    target: &str,
    file_system_type: Option<&str>,
    data: Option<&str>,
) -> io::Result<()> {
    let source = crate::cstring(source)?;
    let target = crate::cstring(target)?;
    let data = match data {
        Some(data) => Some(crate::cstring(data)?),
        None => None,
    };
    let mount_with = |file_system_type: &CStr| {
        mount(
            &source,
            &target,
            file_system_type,
            MountFlags::empty(),
            data.as_deref(),
        )
        .map_err(io::Error::from)
    };

    if let Some(file_system_type) = file_system_type {
        let step_name = format!(
            "mount `{}` on `{}` as `{file_system_type}`",
            source.to_string_lossy(),
            target.to_string_lossy()
        );
        let file_system_type = crate::cstring(file_system_type)?;
        return crate::step(&step_name, mount_with(&file_system_type));
    }

    let filesystems = std::fs::read_to_string("/proc/filesystems").map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("read `/proc/filesystems` failed: {error}"),
        )
    })?;
    for probed_file_system_type in parse_filesystems(&filesystems) {
        let file_system_type = crate::cstring(probed_file_system_type)?;
        if mount_with(&file_system_type).is_ok() {
            return Ok(());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "no supported filesystem found for `{}`",
            source.to_string_lossy()
        ),
    ))
}

/// Mount the block root device and pivot into it.
///
/// The function reads the `KRUN_BLOCK_ROOT_DEVICE` environment
/// variable. An unset variable returns success without a mount.
/// The variable names the block device, for example `/dev/vda`.
/// `KRUN_BLOCK_ROOT_FSTYPE` sets the filesystem type. An unset type
/// probes the types in `/proc/filesystems`.
/// `KRUN_BLOCK_ROOT_OPTIONS` sets the mount data. The probe path
/// reads `/proc/filesystems` before the pivot. The file must be
/// readable at that point. The function mounts the device on
/// `/newroot`. The function moves `/newroot` onto `/`. The
/// function changes the root to `.`. The function does not mark
/// the root mount shared. The function mounts the standard
/// filesystems again in the new root.
#[must_use = "the mount result must not be discarded"]
pub(crate) fn mount_block_root() -> io::Result<()> {
    let Some(device) = std::env::var_os("KRUN_BLOCK_ROOT_DEVICE") else {
        return Ok(());
    };
    let device = device.to_string_lossy().into_owned();

    crate::step("create /newroot", std::fs::create_dir_all("/newroot"))?;

    let file_system_type = std::env::var("KRUN_BLOCK_ROOT_FSTYPE").ok();
    let options = std::env::var("KRUN_BLOCK_ROOT_OPTIONS").ok();
    try_mount(
        &device,
        "/newroot",
        file_system_type.as_deref(),
        options.as_deref(),
    )?;

    crate::step("chdir /newroot", std::env::set_current_dir("/newroot"))?;
    crate::step(
        "pivot root MS_MOVE",
        mount_move(".", "/").map_err(io::Error::from),
    )?;
    crate::step(
        "chroot after block root pivot",
        rustix::process::chroot(".").map_err(io::Error::from),
    )?;

    mount_filesystems()
}

#[cfg(test)]
mod tests {
    use super::{is_busy, parse_filesystems};
    use std::io;

    #[test]
    fn parse_filesystems_skips_virtual_filesystems() {
        let text = "nodev\tsysfs\n\text4\n\n\t\nnodev\tdevpts\nxfs\n\text2\n";
        assert_eq!(
            parse_filesystems(text),
            vec!["ext4", "xfs", "ext2"],
            "input {text:?}"
        );
    }

    #[test]
    fn is_busy_accepts_the_already_mounted_error() {
        let error = io::Error::from_raw_os_error(rustix::io::Errno::BUSY.raw_os_error());
        assert!(is_busy(&error), "the busy error must count as mounted");
    }

    #[test]
    fn is_busy_rejects_other_errors() {
        let error = io::Error::from_raw_os_error(rustix::io::Errno::INVAL.raw_os_error());
        assert!(!is_busy(&error), "another error must not count as mounted");
        let error = io::Error::from(io::ErrorKind::PermissionDenied);
        assert!(
            !is_busy(&error),
            "an error without a raw OS code must not count as mounted"
        );
    }
}
