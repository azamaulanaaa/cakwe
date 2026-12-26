//! The guest agent that cakwe injects into every base image.
//!
//! The agent replaces the guest tools that the volume path used to need. It
//! mounts and unmounts an ext4 block device with system calls. It keeps a VM
//! alive as the idle workload. It uses no shell and no other program in the
//! image, so a distroless image can mount a volume.
//!
//! The manager invokes the agent at `/.cakwe/agent` with one subcommand:
//!
//! - `mount <device> <path> [--fresh] [--overlay]` creates `path` and mounts `device` on it. A writable ext4 mount uses the `discard` option, so freed blocks are discarded on the volume device. A read-only ext4 mount does not use `discard`. With `--fresh`, the agent wipes the volume contents at mount time. On a plain mount, the wipe runs after the mount. On an overlay mount, the wipe runs before the overlay mount. With `--overlay`, the volume mounts as the writable upper layer.
//! - `umount <path>` unmounts `path`
//! - `compose-root --lower <device>…` merges the lower disks under the
//!   current root with overlayfs and pivots to the merged root
//! - `idle` keeps the process alive until the VM stops
//! - `serve` binds the guest control server and keeps the process alive
//! - `stats [paths...]` prints one JSON monitor snapshot
//! - `watch-stats [--interval-ms N] [paths...]` streams one JSON monitor snapshot per interval
//! - `reset-peaks` writes zero to the cgroup peak files
//! - `binfmt register` registers one qemu-user interpreter. `binfmt status` lists the registered interpreters.
//!
//! The binary is statically linked, so it runs in a musl image and in a glibc
//! image.

use std::ffi::{CStr, CString};
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use rustix::mount::{
    MountFlags, MountPropagationFlags, UnmountFlags, mount, mount_change, mount_move, unmount,
};
use serde::Serialize;

mod dhcp;
mod guest_config;
mod mounts;
mod pid1;

/// Mount volumes and keep a VM alive without guest tools.
#[derive(Debug, Parser)]
#[command(name = "cakwe-agent", disable_version_flag = true)]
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
        /// Wipe the volume contents at mount time.
        #[arg(long)]
        fresh: bool,
        /// Mount the volume through an overlay filesystem.
        #[arg(long)]
        overlay: bool,
    },
    /// Unmount the mount point.
    Umount {
        /// The mount point inside the guest.
        path: String,
    },
    /// Merge the lower disks under the current root with overlayfs.
    ///
    /// The current root is the blank upper disk. The command mounts
    /// each lower disk read-only. Then the command mounts overlayfs
    /// over the lowers with the current root as the upper filesystem.
    /// Then the command pivots to the merged root. The command moves
    /// the proc, sys, dev, and tmp mounts to the merged root.
    ComposeRoot {
        /// One lower block device, for example `/dev/vdb`.
        ///
        /// Give the devices in build order. The first device is the
        /// rootfs disk. The last device is the newest warm layer.
        #[arg(long = "lower", value_name = "DEVICE")]
        lowers: Vec<String>,
    },
    /// Keep the process alive until the VM stops.
    Idle,
    /// Bind the guest control server. Keep the process alive.
    Serve,
    /// Print one JSON monitor snapshot to standard output.
    Stats {
        /// The mount paths to measure. The default path is `/` when the list is empty.
        #[arg(value_name = "PATH")]
        paths: Vec<String>,
    },
    /// Stream one JSON monitor snapshot per interval to standard output.
    WatchStats {
        /// The mount paths to measure. The default path is `/` when the list is empty.
        #[arg(value_name = "PATH")]
        paths: Vec<String>,
        /// The interval between two snapshots in milliseconds. The minimum is 100.
        #[arg(long, default_value_t = DEFAULT_WATCH_INTERVAL_MS, value_name = "MILLIS")]
        interval_ms: u64,
    },
    /// Write zero to the cgroup peak files when the files exist.
    ResetPeaks,
    /// Manage the qemu-user `binfmt_misc` interpreters.
    Binfmt {
        /// The binfmt request to run.
        #[command(subcommand)]
        command: BinfmtCommand,
    },
}

/// One `binfmt_misc` request.
#[derive(Debug, PartialEq, Eq, Subcommand)]
enum BinfmtCommand {
    /// Register the interpreter for one architecture.
    Register {
        /// The qemu target name, for example `aarch64`.
        target: String,
        /// The magic bytes as lowercase hex.
        magic: String,
        /// The mask bytes as lowercase hex.
        mask: String,
        /// The interpreter path inside the guest.
        interpreter: String,
    },
    /// Print the registered qemu entries.
    Status,
}

fn main() -> ExitCode {
    // The kernel gives PID 1 no subcommand. The personality check
    // runs before the argument parse.
    if rustix::process::getpid().as_raw_pid() == 1 {
        pid1::run();
    }

    let cli = Cli::parse();

    let result = match cli.command {
        Command::Mount {
            device,
            path,
            read_only,
            fresh,
            overlay,
        } => mount_volume(&device, &path, read_only, fresh, overlay),
        Command::Umount { path } => unmount_volume(&path),
        Command::ComposeRoot { lowers } => compose_root(&lowers),
        Command::Idle => return idle(),
        Command::Serve => return serve(),
        Command::Stats { paths } => print_stats(&paths),
        Command::WatchStats { paths, interval_ms } => watch_stats(&paths, interval_ms),
        Command::ResetPeaks => reset_peaks(),
        Command::Binfmt { command } => match command {
            BinfmtCommand::Register {
                target,
                magic,
                mask,
                interpreter,
            } => register_binfmt(&target, &magic, &mask, &interpreter),
            BinfmtCommand::Status => print_binfmt_status(),
        },
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("cakwe-agent: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Create `path` when it is missing and mount `device` on it.
///
/// A writable mount enables ext4 `discard`, so freed blocks are discarded
/// on the volume device. A read-only mount does not enable `discard`.
/// A fresh plain mount wipes the directory contents after the mount.
/// A fresh overlay mount wipes the volume contents before the overlay mount.
/// An overlay mount presents the volume through an overlay filesystem.
/// The mount refuses setuid binaries and device nodes. It still permits
/// execution, because build caches hold programs such as
/// `node_modules/.bin/tsc`.
fn mount_volume(
    device: &str,
    path: &str,
    read_only: bool,
    fresh: bool,
    overlay: bool,
) -> std::io::Result<()> {
    if fresh && read_only {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "a fresh mount cannot be read-only",
        ));
    }
    std::fs::create_dir_all(path)?;

    let device = cstring(device)?;
    let path_c = cstring(path)?;

    if overlay {
        return mount_overlay_volume(&device, path, &path_c, read_only, fresh);
    }

    let mut flags = MountFlags::NOSUID | MountFlags::NODEV;
    if read_only {
        flags |= MountFlags::RDONLY;
    }

    mount(&device, &path_c, c"ext4", flags, ext4_mount_data(read_only))
        .map_err(std::io::Error::from)?;
    if fresh && let Err(error) = wipe_directory_contents(Path::new(path)) {
        let _ = unmount(&path_c, UnmountFlags::empty());
        return Err(error);
    }
    Ok(())
}

/// Mount `device` as the upper layer of an overlay mount at `path`.
///
/// The plain directory at `path` binds as the lower layer.
/// A writable ext4 upper mount enables `discard`, so freed blocks are
/// discarded on the volume device. A read-only upper mount does not enable
/// `discard`.
/// Guest writes persist in the volume.
/// A fresh mount wipes the volume contents before the overlay mount.
fn mount_overlay_volume(
    device: &CStr,
    path: &str,
    path_c: &CStr,
    read_only: bool,
    fresh: bool,
) -> std::io::Result<()> {
    let (lower_path, upper_path) = overlay_paths(path);
    let result = (|| -> std::io::Result<()> {
        std::fs::create_dir_all(&lower_path)?;
        std::fs::create_dir_all(&upper_path)?;
        let lower_c = cstring(&lower_path)?;
        let upper_c = cstring(&upper_path)?;
        mount(path_c, &lower_c, c"", MountFlags::BIND, c"").map_err(std::io::Error::from)?;
        let mut upper_flags = MountFlags::NOSUID | MountFlags::NODEV;
        if read_only {
            upper_flags |= MountFlags::RDONLY;
        }
        mount(
            device,
            &upper_c,
            c"ext4",
            upper_flags,
            ext4_mount_data(read_only),
        )
        .map_err(std::io::Error::from)?;
        if fresh {
            wipe_directory_contents(Path::new(&upper_path))?;
        }
        let upper_dir = Path::new(&upper_path).join("upper");
        let work_dir = Path::new(&upper_path).join("work");
        std::fs::create_dir_all(&upper_dir)?;
        std::fs::create_dir_all(&work_dir)?;
        // A past mount can leave scratch files in the work directory.
        // Clear the scratch files before the overlay mount.
        wipe_directory_contents(&work_dir)?;
        let data = overlay_mount_data(Path::new(&lower_path), &upper_dir, &work_dir);
        let data_c = cstring(&data)?;
        let mut flags = MountFlags::NOSUID | MountFlags::NODEV;
        if read_only {
            flags |= MountFlags::RDONLY;
        }
        mount(c"overlay", path_c, c"overlay", flags, data_c.as_c_str())
            .map_err(std::io::Error::from)?;
        Ok(())
    })();
    if result.is_err() {
        remove_staging_mount(&upper_path);
        remove_staging_mount(&lower_path);
    }
    result
}

/// Return the ext4 mount data for a writable or read-only volume mount.
///
/// A writable mount returns `discard`, so ext4 sends discard requests for
/// freed blocks to the block device. A read-only mount returns empty mount data.
fn ext4_mount_data(read_only: bool) -> &'static CStr {
    if read_only { c"" } else { c"discard" }
}

/// Return the staging paths for one overlay mount point.
///
/// The plain directory binds at the lower path.
/// The volume mounts at the upper path.
fn overlay_paths(path: &str) -> (String, String) {
    let base = path.trim_end_matches('/');
    let base = if base.is_empty() { "/" } else { base };
    (format!("{base}.cakwe-lower"), format!("{base}.cakwe-upper"))
}

/// Return the mount data for one overlay volume mount.
///
/// The data names the lower, upper, and work directories.
fn overlay_mount_data(lower_path: &Path, upper_dir: &Path, work_dir: &Path) -> String {
    format!(
        "lowerdir={},upperdir={},workdir={}",
        overlay_option_value(lower_path),
        overlay_option_value(upper_dir),
        overlay_option_value(work_dir)
    )
}

/// Escape the overlay option separators in one path value.
///
/// Overlayfs splits option values on unescaped commas and colons.
fn overlay_option_value(path: &Path) -> String {
    let mut escaped = String::with_capacity(path.as_os_str().len());
    for character in path.to_string_lossy().chars() {
        if matches!(character, '\\' | ',' | ':') {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

/// Wipe each entry inside `path`. The function keeps `path` itself.
///
/// The function does not follow symlinks. A symlink entry removes the link itself.
fn wipe_directory_contents(path: &Path) -> std::io::Result<()> {
    let mut directories = Vec::new();
    let mut files = Vec::new();
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            directories.push(entry.path());
        } else {
            files.push(entry.path());
        }
    }
    for directory in directories {
        std::fs::remove_dir_all(directory)?;
    }
    for file in files {
        std::fs::remove_file(file)?;
    }
    Ok(())
}

/// Unmount `path` and remove the overlay staging mounts for `path`.
///
/// A plain mount has no staging mounts.
/// Staging cleanup runs after the main unmount attempt, even when the main unmount fails.
/// The function returns the main unmount result.
/// Staging errors do not change the result.
/// Staging removal runs only after a staging unmount succeeds.
fn unmount_volume(path: &str) -> std::io::Result<()> {
    let (lower_path, upper_path) = overlay_paths(path);
    let path_c = cstring(path)?;
    let result = unmount(&path_c, UnmountFlags::empty()).map_err(std::io::Error::from);
    remove_staging_mount(&upper_path);
    remove_staging_mount(&lower_path);
    result
}

/// Unmount one staging path.
///
/// Remove the staging directory only after the unmount succeeds.
fn remove_staging_mount(path: &str) {
    let Ok(path_c) = cstring(path) else {
        return;
    };
    if unmount(&path_c, UnmountFlags::empty()).is_ok() {
        let _ = std::fs::remove_dir_all(path);
    }
}

/// The directory that holds the lower mount points.
const LOWER_DIR: &str = "/run/cakwe/lowers";
/// The mount point of the merged overlay filesystem.
const MERGED_DIR: &str = "/run/cakwe/merged";
/// The overlayfs upper directory on the boot filesystem.
///
/// The upper directory is a child directory of the boot root. The boot
/// root itself cannot be the upper directory. The merged mount point
/// sits outside the upper directory.
const UPPER_DIR: &str = "/upper-root";
/// The overlayfs work directory on the boot filesystem.
///
/// The work directory is a sibling of [`UPPER_DIR`]. The kernel
/// rejects a work directory inside the upper directory. The two
/// directories must be separate subtrees on the same filesystem.
const WORK_DIR: &str = "/upper-work";
/// The old root path after the pivot. The path lives in the merged root.
const OLD_DIR: &str = "/.cakwe-oldroot";

/// Merge the lower disks under the current root and pivot to the merge.
///
/// The current root is the blank upper filesystem. Each lower disk
/// mounts read-only. The overlayfs upper filesystem is the
/// [`UPPER_DIR`] directory in the boot filesystem. Guest writes land
/// on the upper disk. Reads
/// fall through to the newest warm layer, then to older layers, then
/// to the rootfs disk.
///
/// The function calls `pivot_root` in the shared mount namespace.
/// PID 1 and later steps see the merged root after the call.
fn compose_root(lowers: &[String]) -> std::io::Result<()> {
    if lowers.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "compose-root needs at least one --lower device. Pass one `--lower` device per disk.",
        ));
    }

    // Make every mount private first. pivot_root rejects shared mounts
    // in this setup. The guest init marks the root mount shared.
    step(
        "make the root mounts private",
        mount_change(
            "/",
            MountPropagationFlags::REC | MountPropagationFlags::PRIVATE,
        )
        .map_err(std::io::Error::from),
    )?;

    let mut mount_points = Vec::with_capacity(lowers.len());
    for (index, device) in lowers.iter().enumerate() {
        let mount_point = format!("{LOWER_DIR}/{index}");
        std::fs::create_dir_all(&mount_point)?;
        let device = cstring(device)?;
        let target = cstring(&mount_point)?;
        step(
            "mount a lower disk",
            mount(&device, &target, c"ext4", MountFlags::RDONLY, c"").map_err(std::io::Error::from),
        )?;
        mount_points.push(mount_point);
    }

    // Hard link the agent into the upper directory when the boot
    // filesystem allows it. A cross-device or unsupported link falls
    // back to a copy. The merged root shows the upper directory
    // content. Later agent calls run this entry. Also copy the two
    // files that init and idle wrote on this root.
    std::fs::create_dir_all(format!("{UPPER_DIR}/.cakwe"))?;
    let agent_copy = format!("{UPPER_DIR}/.cakwe/agent");
    install_agent(&std::env::current_exe()?, std::path::Path::new(&agent_copy))?;
    for name in ["resolv.conf", "hostname"] {
        let source = format!("/etc/{name}");
        if std::path::Path::new(&source).exists() {
            std::fs::create_dir_all(format!("{UPPER_DIR}/etc"))?;
            // Best effort: a failed copy keeps the boot working.
            let _ = std::fs::copy(&source, format!("{UPPER_DIR}/etc/{name}"));
        }
    }

    std::fs::create_dir_all(MERGED_DIR)?;
    std::fs::create_dir_all(WORK_DIR)?;

    // overlayfs reads lowers in order. The first name is the top layer.
    // The caller gives the rootfs first. So reverse the list here.
    let mut lowerdir = String::new();
    for mount_point in mount_points.iter().rev() {
        if !lowerdir.is_empty() {
            lowerdir.push(':');
        }
        lowerdir.push_str(mount_point);
    }
    let base_data = format!("lowerdir={lowerdir},upperdir={UPPER_DIR},workdir={WORK_DIR}");

    // Try the mount twice. The second try uses user xattrs instead of
    // trusted xattrs for overlay private data. Some kernels reject
    // trusted xattrs on the upper filesystem and fail with EINVAL.
    let mut attempts: Vec<String> = Vec::new();
    let mounted = try_overlay_mount("ext4", MERGED_DIR, &base_data, &mut attempts)
        || try_overlay_mount(
            "userxattr",
            MERGED_DIR,
            &format!("{base_data},userxattr"),
            &mut attempts,
        );
    if !mounted {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "mount overlayfs failed. Kernel log: {}. Attempts: {}",
                kernel_overlay_log(),
                attempts.join("; ")
            ),
        ));
    }
    let merged_dir = MERGED_DIR.to_owned();

    let old_root = format!("{merged_dir}{OLD_DIR}");
    std::fs::create_dir_all(&old_root)?;
    std::env::set_current_dir(&merged_dir)?;
    step(
        "pivot to the merged root",
        rustix::process::pivot_root(&merged_dir, &old_root).map_err(std::io::Error::from),
    )?;
    std::env::set_current_dir("/")?;

    // Keep the runtime mounts from the old root. Move each mount to
    // the same path in the merged root. Remount fresh on failure.
    for name in ["proc", "sys", "dev", "tmp"] {
        move_mount(name);
    }

    step(
        "detach the old root",
        unmount(OLD_DIR, UnmountFlags::DETACH).map_err(std::io::Error::from),
    )?;
    // Best effort: the empty old-root directory may stay behind.
    let _ = std::fs::remove_dir(OLD_DIR);
    Ok(())
}

/// Try one overlayfs mount. Record the label and the result.
fn try_overlay_mount(
    label: &str,
    mount_point: &str,
    data_text: &str,
    attempts: &mut Vec<String>,
) -> bool {
    let result = (|| -> std::io::Result<()> {
        let data = cstring(data_text)?;
        let target = cstring(mount_point)?;
        mount(
            &cstring("overlay")?,
            &target,
            c"overlay",
            MountFlags::empty(),
            data.as_c_str(),
        )
        .map_err(std::io::Error::from)
    })();
    match result {
        Ok(()) => {
            attempts.push(format!("{label}=ok"));
            true
        }
        Err(error) => {
            attempts.push(format!("{label}={error}"));
            false
        }
    }
}

/// Read the newest overlayfs lines from the kernel ring buffer.
///
/// The kernel logs the reason for a failed overlay mount there.
/// Return the last matching lines joined in one line. Return empty
/// text when the log cannot be read.
fn kernel_overlay_log() -> String {
    use std::io::Read as _;

    let flags = rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK;
    let Ok(fd) = rustix::fs::open("/dev/kmsg", flags, rustix::fs::Mode::empty()) else {
        return "unavailable".to_owned();
    };
    let mut file = std::fs::File::from(fd);
    let mut text = String::new();
    let mut buffer = [0_u8; 4096];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => text.push_str(&String::from_utf8_lossy(&buffer[..count])),
            Err(_) => break,
        }
    }
    if text.is_empty() {
        return "unavailable".to_owned();
    }
    let mut lines: Vec<&str> = text
        .lines()
        .filter(|line| line.to_lowercase().contains("overlay"))
        .collect();
    if lines.len() > 12 {
        lines.drain(..lines.len() - 12);
    }
    if lines.is_empty() {
        "no overlay lines".to_owned()
    } else {
        lines.join(" | ")
    }
}

/// Add the step name to one compose failure.
fn step(name: &str, result: std::io::Result<()>) -> std::io::Result<()> {
    result.map_err(|error| std::io::Error::new(error.kind(), format!("{name} failed: {error}")))
}

/// Move one runtime mount from the old root to the merged root.
///
/// A failed move remounts a fresh filesystem for proc, sys, and dev.
/// A failed move for tmp leaves the plain directory in place.
fn move_mount(name: &str) {
    let source = format!("{OLD_DIR}/{name}");
    let target = format!("/{name}");
    if std::fs::create_dir_all(&target).is_ok() && mount_move(&source, &target).is_ok() {
        return;
    }
    match name {
        "proc" => {
            let _ = mount(c"proc", c"/proc", c"proc", MountFlags::empty(), c"");
        }
        "sys" => {
            let _ = mount(c"sysfs", c"/sys", c"sysfs", MountFlags::empty(), c"");
        }
        "dev" => {
            let _ = mount(c"devtmpfs", c"/dev", c"devtmpfs", MountFlags::empty(), c"");
        }
        _ => {}
    }
}

/// Reset the guest cgroup peaks in the default cgroup directory.
///
/// A missing or unwritable peak file is not an error.
fn reset_peaks() -> std::io::Result<()> {
    reset_peak_files(std::path::Path::new("/sys/fs/cgroup"));
    Ok(())
}

/// Write zero to the peak files in `directory` when the files exist.
///
/// A missing or unwritable peak file is not an error.
fn reset_peak_files(directory: &std::path::Path) {
    let path = directory.join("memory.peak");
    if path.exists() {
        let _ = std::fs::write(&path, "0");
    }
}

/// The `binfmt_misc` mount point.
const BINFMT_DIR: &str = "/proc/sys/fs/binfmt_misc";

/// Register the qemu-user interpreter for one architecture.
///
/// The function mounts `binfmt_misc` when it is missing and writes the entry
/// for the target. The entry uses the `F` flag, so the kernel pins the
/// interpreter at registration. A second registration of the same name
/// replaces the first entry. The caller passes the qemu magic and mask, so the
/// table has one source in the manager.
fn register_binfmt(
    target: &str,
    magic: &str,
    mask: &str,
    interpreter: &str,
) -> std::io::Result<()> {
    if !valid_target(target) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("`{target}` is not a qemu target name. Use ASCII letters, digits, or `_`."),
        ));
    }

    ensure_binfmt_misc()?;

    let name = format!("qemu-{target}");
    let entry = format!(
        ":{name}:M::{}:{}:{interpreter}:F\n",
        escape_hex(magic)?,
        escape_hex(mask)?
    );
    match write_binfmt(&entry) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            // A stale entry can keep an old interpreter. Remove it and retry.
            let _ = std::fs::remove_file(format!("{BINFMT_DIR}/{name}"));
            write_binfmt(&entry)
        }
        Err(error) => Err(error),
    }
}

/// Print the registered qemu entries, one per line.
fn print_binfmt_status() -> std::io::Result<()> {
    let directory = std::fs::read_dir(BINFMT_DIR)?;
    for entry in directory {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_string_lossy().starts_with("qemu-") {
            println!("{}", name.to_string_lossy());
        }
    }
    Ok(())
}

/// Mount `binfmt_misc` when its register file is missing.
///
/// The function mounts first, because procfs can reject a new directory. It
/// creates the mount point only when procfs reports that the directory is
/// missing.
fn ensure_binfmt_misc() -> std::io::Result<()> {
    let directory = std::path::Path::new(BINFMT_DIR);
    if directory.join("register").exists() {
        return Ok(());
    }
    match mount_binfmt() {
        Ok(()) => Ok(()),
        Err(error) if error == rustix::io::Errno::NOENT => {
            std::fs::create_dir_all(directory)?;
            match mount_binfmt() {
                Ok(()) => Ok(()),
                Err(error) if error == rustix::io::Errno::BUSY => Ok(()),
                Err(error) => Err(error.into()),
            }
        }
        Err(error) if error == rustix::io::Errno::BUSY => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Mount the `binfmt_misc` filesystem.
fn mount_binfmt() -> rustix::io::Result<()> {
    mount(
        c"binfmt_misc",
        c"/proc/sys/fs/binfmt_misc",
        c"binfmt_misc",
        MountFlags::empty(),
        c"",
    )
}

/// Write one entry to the binfmt register file.
fn write_binfmt(entry: &str) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(format!("{BINFMT_DIR}/register"))?;
    file.write_all(entry.as_bytes())
}

/// Check that the target name is safe for a binfmt entry.
///
/// A target name cannot contain the colon that separates the entry fields.
fn valid_target(target: &str) -> bool {
    !target.is_empty()
        && target
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Encode hex bytes for the binfmt register file.
///
/// The caller passes lowercase or uppercase hex. The kernel accepts `\xHH`
/// escapes for any byte. The encoding keeps the line free of whitespace and
/// colons.
fn escape_hex(hex: &str) -> std::io::Result<String> {
    if !hex.len().is_multiple_of(2) || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the binfmt magic or mask is not even-length hex. Use two hex digits for each byte.",
        ));
    }
    let mut text = String::with_capacity(hex.len() * 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        text.push_str("\\x");
        text.push(char::from(pair[0]));
        text.push(char::from(pair[1]));
    }
    Ok(text)
}

/// The divisor for sysinfo load values. The kernel scales loads by 65536.
const LOAD_SCALE: f64 = 65536.0;

/// One monitor snapshot for the JSON output.
#[derive(Debug, Default, Serialize)]
struct Snapshot {
    /// The clock ticks per second in the guest.
    ticks_per_second: u64,
    /// The guest uptime in seconds.
    uptime_secs: u64,
    /// The load averages for one, five, and fifteen minutes.
    load_avg: [f64; 3],
    /// The total RAM in bytes.
    mem_total_bytes: u64,
    /// The free RAM in bytes.
    mem_free_bytes: u64,
    /// The available RAM in bytes.
    mem_available_bytes: Option<u64>,
    /// The CPU counters from the proc file.
    cpu: CpuSnapshot,
    /// The network counters per interface.
    net: Vec<NetSnapshot>,
    /// The disk counters per virtual disk.
    disks: Vec<DiskSnapshot>,
    /// The mount usage per path.
    mounts: Vec<MountSnapshot>,
    /// The optional cgroup v2 values.
    cgroup: CgroupSnapshot,
}

/// The CPU tick counters from one snapshot.
#[derive(Debug, Default, Serialize)]
struct CpuSnapshot {
    /// The sum of all tick fields on the aggregate line.
    total_ticks: u64,
    /// The sum of all tick fields minus idle and iowait.
    busy_ticks: u64,
    /// The total ticks per CPU, in CPU order.
    per_cpu_total_ticks: Vec<u64>,
    /// The busy ticks per CPU, in CPU order.
    per_cpu_busy_ticks: Vec<u64>,
}

/// The network counters for one interface.
#[derive(Debug, Default, Serialize)]
struct NetSnapshot {
    /// The interface name.
    name: String,
    /// The received bytes.
    rx_bytes: u64,
    /// The received packets.
    rx_packets: u64,
    /// The receive errors.
    rx_errors: u64,
    /// The receive drops.
    rx_drops: u64,
    /// The sent bytes.
    tx_bytes: u64,
    /// The sent packets.
    tx_packets: u64,
    /// The send errors.
    tx_errors: u64,
    /// The send drops.
    tx_drops: u64,
}

/// The disk counters for one virtual disk.
#[derive(Debug, Default, Serialize)]
struct DiskSnapshot {
    /// The device name, for example `vdb`.
    name: String,
    /// The reads that completed.
    reads_completed: u64,
    /// The sectors that the guest read.
    sectors_read: u64,
    /// The writes that completed.
    writes_completed: u64,
    /// The sectors that the guest wrote.
    sectors_written: u64,
}

/// The usage of one mount path.
#[derive(Debug, Default, Serialize)]
struct MountSnapshot {
    /// The mount path inside the guest.
    path: String,
    /// The block size in bytes.
    block_size_bytes: u64,
    /// The total bytes on the mount.
    total_bytes: u64,
    /// The free bytes on the mount.
    free_bytes: u64,
    /// The bytes that an unprivileged user can use.
    available_bytes: u64,
    /// The total files on the mount.
    total_files: u64,
    /// The free files on the mount.
    free_files: u64,
}

/// The optional cgroup v2 values from one snapshot.
#[derive(Debug, Default, Serialize)]
struct CgroupSnapshot {
    /// The current memory use in bytes.
    memory_current_bytes: Option<u64>,
    /// The peak memory use in bytes since guest boot.
    memory_peak_bytes: Option<u64>,
    /// The CPU usage in microseconds.
    cpu_usage_usec: Option<u64>,
    /// The sum of read bytes over all io cgroup lines.
    io_read_bytes: Option<u64>,
    /// The sum of written bytes over all io cgroup lines.
    io_written_bytes: Option<u64>,
}

/// Install the agent binary at `destination`.
///
/// A hard link shares the executable inode when both paths are on one
/// filesystem. A failed link falls back to a copy, so a cross-device
/// upper root still receives the agent. The installed path keeps mode
/// `0755`.
fn install_agent(source: &std::path::Path, destination: &std::path::Path) -> std::io::Result<()> {
    install_agent_with(source, destination, |source, destination| {
        std::fs::hard_link(source, destination)
    })
}

/// Install the agent binary with one link operation.
///
/// The link operation receives `source` and `destination`. A failed
/// link falls back to a copy. Tests pass a failing link to pin the
/// cross-device fallback.
fn install_agent_with(
    source: &std::path::Path,
    destination: &std::path::Path,
    link: impl FnOnce(&std::path::Path, &std::path::Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    if link(source, destination).is_ok() {
        let mode =
            std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(destination)?.permissions());
        if mode & 0o7777 == 0o755 {
            return Ok(());
        }
        // A hard link shares the inode mode with the source. A source
        // with another mode keeps its mode and the destination becomes
        // a copy instead of changing the source mode.
        std::fs::remove_file(destination)?;
    } else {
        match std::fs::remove_file(destination) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    std::fs::copy(source, destination)?;
    std::fs::set_permissions(
        destination,
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
}

/// The default interval between two monitor snapshots in milliseconds.
const DEFAULT_WATCH_INTERVAL_MS: u64 = 1000;

/// The minimum interval between two monitor snapshots in milliseconds.
///
/// The floor stops a zero or tiny interval from a tight guest loop.
const MIN_WATCH_INTERVAL_MS: u64 = 100;

/// Return the monitor snapshot interval for `interval_ms`.
#[must_use]
fn watch_interval(interval_ms: u64) -> std::time::Duration {
    std::time::Duration::from_millis(interval_ms.max(MIN_WATCH_INTERVAL_MS))
}

/// Print one JSON monitor snapshot to standard output.
///
/// A missing proc file gives empty or zero fields.
/// A missing proc file does not fail the snapshot.
fn print_stats(paths: &[String]) -> std::io::Result<()> {
    let text = snapshot_json(paths)?;
    let mut output = std::io::stdout().lock();
    output.write_all(text.as_bytes())?;
    output.write_all(b"\n")?;
    Ok(())
}

/// Serialize one monitor snapshot for `paths` as one JSON object.
fn snapshot_json(paths: &[String]) -> std::io::Result<String> {
    let snapshot = collect_snapshot(paths);
    serde_json::to_string(&snapshot).map_err(std::io::Error::other)
}

/// Stream one JSON monitor snapshot per interval to standard output.
///
/// The first snapshot follows one interval. The interval is at least
/// [`MIN_WATCH_INTERVAL_MS`]. A closed output stream ends the loop
/// without an error. A write failure returns the error.
fn watch_stats(paths: &[String], interval_ms: u64) -> std::io::Result<()> {
    let interval = watch_interval(interval_ms);
    let mut output = std::io::stdout().lock();
    loop {
        std::thread::sleep(interval);
        let text = snapshot_json(paths)?;
        if let Err(error) = output
            .write_all(text.as_bytes())
            .and_then(|()| output.write_all(b"\n"))
            .and_then(|()| output.flush())
        {
            if error.kind() == std::io::ErrorKind::BrokenPipe {
                return Ok(());
            }
            return Err(error);
        }
    }
}

/// Collect one monitor snapshot for `paths`.
///
/// The default path is `/` when the list is empty.
fn collect_snapshot(paths: &[String]) -> Snapshot {
    let wanted: Vec<String> = if paths.is_empty() {
        vec!["/".to_owned()]
    } else {
        paths.to_vec()
    };
    let info = rustix::system::sysinfo();
    let unit = u64::from(info.mem_unit);
    let io_text = read_optional_file("/sys/fs/cgroup/io.stat");
    let (io_read, io_written) = io_text.as_deref().map_or((None, None), parse_cgroup_io);
    Snapshot {
        ticks_per_second: rustix::param::clock_ticks_per_second(),
        uptime_secs: u64::try_from(info.uptime).unwrap_or(0),
        load_avg: info.loads.map(|load| load as f64 / LOAD_SCALE),
        mem_total_bytes: info.totalram.saturating_mul(unit),
        mem_free_bytes: info.freeram.saturating_mul(unit),
        mem_available_bytes: parse_mem_available(&read_text_or_empty("/proc/meminfo")),
        cpu: parse_cpu_stat(&read_text_or_empty("/proc/stat")),
        net: parse_net_dev(&read_text_or_empty("/proc/net/dev")),
        disks: parse_disk_stats(&read_text_or_empty("/proc/diskstats")),
        mounts: wanted
            .iter()
            .filter_map(|path| mount_snapshot(path))
            .collect(),
        cgroup: CgroupSnapshot {
            memory_current_bytes: read_value_file("/sys/fs/cgroup/memory.current"),
            memory_peak_bytes: read_value_file("/sys/fs/cgroup/memory.peak"),
            cpu_usage_usec: read_optional_file("/sys/fs/cgroup/cpu.stat")
                .and_then(|text| parse_cgroup_cpu_usage(&text)),
            io_read_bytes: io_read,
            io_written_bytes: io_written,
        },
    }
}

/// Measure one mount path with statfs. Return `None` for a failed path.
fn mount_snapshot(path: &str) -> Option<MountSnapshot> {
    let stat = rustix::fs::statfs(std::path::Path::new(path)).ok()?;
    Some(mount_from_fields(
        path,
        u64::try_from(stat.f_bsize).unwrap_or(0),
        stat.f_blocks,
        stat.f_bfree,
        stat.f_bavail,
        stat.f_files,
        stat.f_ffree,
    ))
}

/// Build one mount snapshot from statfs fields.
fn mount_from_fields(
    path: &str,
    block_size: u64,
    blocks: u64,
    free_blocks: u64,
    available_blocks: u64,
    files: u64,
    free_files: u64,
) -> MountSnapshot {
    MountSnapshot {
        path: path.to_owned(),
        block_size_bytes: block_size,
        total_bytes: blocks.saturating_mul(block_size),
        free_bytes: free_blocks.saturating_mul(block_size),
        available_bytes: available_blocks.saturating_mul(block_size),
        total_files: files,
        free_files,
    }
}

/// Read a text file. Return `None` when the file is missing.
fn read_optional_file(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// Read a text file. Return an empty string when the file is missing.
fn read_text_or_empty(path: &str) -> String {
    read_optional_file(path).unwrap_or_default()
}

/// Read one numeric cgroup value file. Return `None` when the file is missing.
fn read_value_file(path: &str) -> Option<u64> {
    read_optional_file(path).and_then(|text| parse_cgroup_value(&text))
}

/// Parse one numeric cgroup value. Return `None` for bad text.
fn parse_cgroup_value(text: &str) -> Option<u64> {
    text.trim().parse::<u64>().ok()
}

/// Parse CPU ticks from the proc stat text.
///
/// The busy count excludes idle and iowait ticks.
fn parse_cpu_stat(text: &str) -> CpuSnapshot {
    let mut result = CpuSnapshot::default();
    let mut per_cpu: Vec<(u64, u64, u64)> = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let per_index = if name == "cpu" {
            None
        } else {
            name.strip_prefix("cpu")
                .and_then(|suffix| suffix.parse::<u64>().ok())
        };
        if name != "cpu" && per_index.is_none() {
            continue;
        }
        let values: Vec<u64> = parts.map(parse_u64).collect();
        if values.is_empty() {
            continue;
        }
        let total = values
            .iter()
            .fold(0_u64, |sum, value| sum.saturating_add(*value));
        let idle = values.get(3).copied().unwrap_or(0);
        let iowait = values.get(4).copied().unwrap_or(0);
        let busy = total.saturating_sub(idle).saturating_sub(iowait);
        match per_index {
            Some(index) => per_cpu.push((index, total, busy)),
            None => {
                result.total_ticks = total;
                result.busy_ticks = busy;
            }
        }
    }
    per_cpu.sort_by_key(|entry| entry.0);
    result.per_cpu_total_ticks = per_cpu.iter().map(|entry| entry.1).collect();
    result.per_cpu_busy_ticks = per_cpu.iter().map(|entry| entry.2).collect();
    result
}

/// Parse the MemAvailable value in bytes from the proc meminfo text.
fn parse_mem_available(text: &str) -> Option<u64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let kibibytes = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            return Some(kibibytes.saturating_mul(1024));
        }
    }
    None
}

/// Parse network counters from the proc net dev text.
fn parse_net_dev(text: &str) -> Vec<NetSnapshot> {
    let mut interfaces = Vec::new();
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() || name.contains(' ') || name.contains('|') {
            continue;
        }
        let values: Vec<u64> = rest.split_whitespace().map(parse_u64).collect();
        if values.len() < 16 {
            continue;
        }
        interfaces.push(NetSnapshot {
            name: name.to_owned(),
            rx_bytes: field(&values, 0),
            rx_packets: field(&values, 1),
            rx_errors: field(&values, 2),
            rx_drops: field(&values, 3),
            tx_bytes: field(&values, 8),
            tx_packets: field(&values, 9),
            tx_errors: field(&values, 10),
            tx_drops: field(&values, 11),
        });
    }
    interfaces
}

/// Parse virtual disk counters from the proc diskstats text.
///
/// The function keeps devices with a name that starts with `vd`.
fn parse_disk_stats(text: &str) -> Vec<DiskSnapshot> {
    let mut disks = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let name = fields[2];
        if !name.starts_with("vd") {
            continue;
        }
        disks.push(DiskSnapshot {
            name: name.to_owned(),
            reads_completed: parse_u64(fields[3]),
            sectors_read: parse_u64(fields[5]),
            writes_completed: parse_u64(fields[7]),
            sectors_written: parse_u64(fields[9]),
        });
    }
    disks
}

/// Parse the cpu usage value in microseconds from cgroup cpu.stat text.
fn parse_cgroup_cpu_usage(text: &str) -> Option<u64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("usage_usec") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

/// Sum the read bytes and the written bytes from cgroup io.stat text.
fn parse_cgroup_io(text: &str) -> (Option<u64>, Option<u64>) {
    let mut read_total = 0_u64;
    let mut written_total = 0_u64;
    let mut read_found = false;
    let mut written_found = false;
    for line in text.lines() {
        for token in line.split_whitespace() {
            if let Some(value) = token.strip_prefix("rbytes=") {
                read_found = true;
                read_total = read_total.saturating_add(parse_u64(value));
            } else if let Some(value) = token.strip_prefix("wbytes=") {
                written_found = true;
                written_total = written_total.saturating_add(parse_u64(value));
            }
        }
    }
    (
        if read_found { Some(read_total) } else { None },
        if written_found {
            Some(written_total)
        } else {
            None
        },
    )
}

/// Parse one unsigned number. Bad text gives zero.
fn parse_u64(text: &str) -> u64 {
    text.parse::<u64>().unwrap_or(0)
}

/// Return one field from `values` at `index`. A missing field gives zero.
fn field(values: &[u64], index: usize) -> u64 {
    values.get(index).copied().unwrap_or(0)
}

/// Keep the process alive until the VM stops.
///
/// The default `SIGTERM` action ends the process. That is the same contract as
/// the shell idle workload that the agent replaces.
fn idle() -> ExitCode {
    write_resolv_conf();
    loop {
        std::thread::park();
    }
}

/// Serve the guest control channel. Park the process.
///
/// The function writes the resolver file first.
/// The function binds the control server on the default vsock port.
/// The function starts the server with the agent process id.
/// The default `SIGTERM` action ends the process.
fn serve() -> ExitCode {
    write_resolv_conf();
    let server = match cakwe_protocol::server::Server::bind(cakwe_protocol::DEFAULT_VSOCK_PORT) {
        Ok(server) => server,
        Err(error) => {
            eprintln!(
                "cakwe-agent: cannot bind the control server: {error}. Free the vsock port and retry."
            );
            return ExitCode::FAILURE;
        }
    };
    let pid = match i32::try_from(std::process::id()) {
        Ok(pid) => pid,
        Err(error) => {
            eprintln!(
                "cakwe-agent: cannot start the control server: {error}. Restart the agent and retry."
            );
            return ExitCode::FAILURE;
        }
    };
    if let Err(error) = server.start(pid) {
        eprintln!(
            "cakwe-agent: cannot start the control server: {error}. Restart the agent and retry."
        );
        return ExitCode::FAILURE;
    }
    loop {
        std::thread::park();
    }
}

/// Write the DNS servers from the environment to the resolver file.
///
/// The manager passes the fixed guest servers in `CAKWE_DNS_SERVERS`.
/// A file with content stays unchanged. A missing file gets the
/// servers. A failure to write stays silent. The idle loop still
/// keeps the VM alive.
fn write_resolv_conf() {
    let value = std::env::var("CAKWE_DNS_SERVERS").unwrap_or_default();
    let servers = dns_servers_from_env(&value);
    let _written = write_resolv_conf_at(std::path::Path::new("/etc/resolv.conf"), &servers);
}

/// Parse comma separated DNS server addresses.
///
/// Invalid entries drop out. Order stays as in the value.
fn dns_servers_from_env(value: &str) -> Vec<IpAddr> {
    value
        .split(',')
        .filter_map(|part| part.trim().parse::<IpAddr>().ok())
        .collect()
}

/// Return the resolver file content for `servers`.
fn resolv_conf_content(servers: &[IpAddr]) -> String {
    let mut content = String::new();
    for server in servers {
        content.push_str(&format!("nameserver {server}\n"));
    }
    content
}

/// Write the resolver file at `path` when it has no content.
///
/// Return `true` when the function wrote the file. Return `false`
/// for no servers and for a file with content already.
fn write_resolv_conf_at(path: &std::path::Path, servers: &[IpAddr]) -> std::io::Result<bool> {
    if servers.is_empty() {
        return Ok(false);
    }
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    if !existing.trim().is_empty() {
        return Ok(false);
    }
    // The guest boots a blank upper disk. The parent directory may
    // not exist yet. Create the parent before the write.
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, resolv_conf_content(servers))?;
    Ok(true)
}

/// Convert `text` into a C string.
fn cstring(text: &str) -> std::io::Result<CString> {
    CString::new(text).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("`{text}` contains a NUL byte. Remove the NUL byte from the value."),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::{
        Cli, Command, Path, dns_servers_from_env, escape_hex, ext4_mount_data, install_agent_with,
        mount_from_fields, mount_volume, overlay_mount_data, overlay_paths, parse_cgroup_cpu_usage,
        parse_cgroup_io, parse_cpu_stat, parse_disk_stats, parse_mem_available, parse_net_dev,
        reset_peak_files, snapshot_json, valid_target, wipe_directory_contents,
        write_resolv_conf_at,
    };
    use clap::Parser;

    #[test]
    fn parses_mount() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from(["cakwe-agent", "mount", "/dev/vdb", "/cache"])?;
        assert_eq!(
            cli.command,
            Command::Mount {
                device: "/dev/vdb".to_owned(),
                path: "/cache".to_owned(),
                read_only: false,
                fresh: false,
                overlay: false,
            }
        );
        Ok(())
    }

    #[test]
    fn parses_a_read_only_mount() -> Result<(), clap::Error> {
        let cli =
            Cli::try_parse_from(["cakwe-agent", "mount", "/dev/vdb", "/data", "--read-only"])?;
        assert_eq!(
            cli.command,
            Command::Mount {
                device: "/dev/vdb".to_owned(),
                path: "/data".to_owned(),
                read_only: true,
                fresh: false,
                overlay: false,
            }
        );
        Ok(())
    }

    #[test]
    fn parses_a_fresh_mount() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from(["cakwe-agent", "mount", "/dev/vdb", "/data", "--fresh"])?;
        assert_eq!(
            cli.command,
            Command::Mount {
                device: "/dev/vdb".to_owned(),
                path: "/data".to_owned(),
                read_only: false,
                fresh: true,
                overlay: false,
            }
        );
        Ok(())
    }

    #[test]
    fn parses_an_overlay_mount() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from(["cakwe-agent", "mount", "/dev/vdb", "/data", "--overlay"])?;
        assert_eq!(
            cli.command,
            Command::Mount {
                device: "/dev/vdb".to_owned(),
                path: "/data".to_owned(),
                read_only: false,
                fresh: false,
                overlay: true,
            }
        );
        Ok(())
    }

    #[test]
    fn parses_a_fresh_overlay_mount() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from([
            "cakwe-agent",
            "mount",
            "/dev/vdb",
            "/data",
            "--fresh",
            "--overlay",
        ])?;
        assert_eq!(
            cli.command,
            Command::Mount {
                device: "/dev/vdb".to_owned(),
                path: "/data".to_owned(),
                read_only: false,
                fresh: true,
                overlay: true,
            }
        );
        Ok(())
    }

    #[test]
    fn a_fresh_read_only_mount_is_rejected() {
        let path = "/tmp/cakwe-agent-fresh-read-only";
        let _ = std::fs::remove_dir_all(path);
        let result = mount_volume("/dev/vdb", path, true, true, false);
        let error = result.err();
        assert_eq!(
            error.as_ref().map(|error| error.to_string()).as_deref(),
            Some("a fresh mount cannot be read-only")
        );
        assert!(
            matches!(error, Some(ref error) if error.kind() == std::io::ErrorKind::InvalidInput),
            "a fresh read-only mount must fail with InvalidInput"
        );
        assert!(
            !std::path::Path::new(path).exists(),
            "a rejected mount must not create the mount path"
        );
    }

    #[test]
    fn a_writable_ext4_mount_uses_discard() {
        assert_eq!(ext4_mount_data(false), c"discard");
    }

    #[test]
    fn a_read_only_ext4_mount_does_not_use_discard() {
        assert_eq!(ext4_mount_data(true), c"");
    }

    #[test]
    fn parses_umount() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from(["cakwe-agent", "umount", "/cache"])?;
        assert_eq!(
            cli.command,
            Command::Umount {
                path: "/cache".to_owned(),
            }
        );
        Ok(())
    }

    #[test]
    fn parses_compose_root() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from([
            "cakwe-agent",
            "compose-root",
            "--lower",
            "/dev/vdb",
            "--lower",
            "/dev/vdc",
        ])?;
        assert_eq!(
            cli.command,
            Command::ComposeRoot {
                lowers: vec!["/dev/vdb".to_owned(), "/dev/vdc".to_owned()],
            }
        );
        Ok(())
    }

    #[test]
    fn parses_idle() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from(["cakwe-agent", "idle"])?;
        assert_eq!(cli.command, Command::Idle);
        Ok(())
    }

    #[test]
    fn parses_serve() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from(["cakwe-agent", "serve"])?;
        assert_eq!(cli.command, Command::Serve);
        Ok(())
    }

    #[test]
    fn parses_stats_paths() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from(["cakwe-agent", "stats"])?;
        assert_eq!(cli.command, Command::Stats { paths: Vec::new() });

        let cli = Cli::try_parse_from(["cakwe-agent", "stats", "/", "/data"])?;
        assert_eq!(
            cli.command,
            Command::Stats {
                paths: vec!["/".to_owned(), "/data".to_owned()]
            }
        );
        Ok(())
    }

    #[test]
    fn parses_watch_stats_with_default_and_explicit_interval() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from(["cakwe-agent", "watch-stats", "/", "/data"])?;
        assert_eq!(
            cli.command,
            Command::WatchStats {
                paths: vec!["/".to_owned(), "/data".to_owned()],
                interval_ms: super::DEFAULT_WATCH_INTERVAL_MS,
            }
        );

        let cli = Cli::try_parse_from([
            "cakwe-agent",
            "watch-stats",
            "--interval-ms",
            "250",
            "/data",
        ])?;
        assert_eq!(
            cli.command,
            Command::WatchStats {
                paths: vec!["/data".to_owned()],
                interval_ms: 250,
            }
        );
        Ok(())
    }

    #[test]
    fn watch_interval_clamps_to_the_minimum() {
        let minimum = std::time::Duration::from_millis(super::MIN_WATCH_INTERVAL_MS);
        assert_eq!(super::watch_interval(0), minimum, "zero must clamp");
        assert_eq!(super::watch_interval(1), minimum, "one ms must clamp");
        assert_eq!(
            super::watch_interval(99),
            minimum,
            "below the minimum must clamp"
        );
        assert_eq!(
            super::watch_interval(250),
            std::time::Duration::from_millis(250),
            "a value above the minimum must keep its value"
        );
    }

    #[test]
    fn snapshot_json_keeps_the_monitor_schema() -> Result<(), Box<dyn std::error::Error>> {
        let text = snapshot_json(&["/".to_owned()])?;
        let value: serde_json::Value = serde_json::from_str(&text)?;
        let object = value
            .as_object()
            .ok_or("the snapshot must be a JSON object")?;
        for field in [
            "ticks_per_second",
            "uptime_secs",
            "load_avg",
            "mem_total_bytes",
            "mem_free_bytes",
            "mem_available_bytes",
            "cpu",
            "net",
            "disks",
            "mounts",
            "cgroup",
        ] {
            assert!(
                object.contains_key(field),
                "the snapshot misses `{field}`: {text}"
            );
        }
        assert!(
            !text.contains('\n'),
            "one snapshot line must hold no newline: {text}"
        );
        Ok(())
    }

    #[test]
    fn install_agent_falls_back_to_a_copy_when_linking_fails()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = test_dir("agent-fallback");
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory)?;
        let source = directory.join("source-agent");
        let destination = directory.join("installed-agent");
        std::fs::write(&source, b"agent payload")?;

        install_agent_with(&source, &destination, |_source, _destination| {
            Err(std::io::Error::from_raw_os_error(libc::EXDEV))
        })?;

        assert_eq!(std::fs::read(&destination)?, b"agent payload");
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&destination)?.permissions(),
        );
        assert_eq!(mode & 0o777, 0o755, "the fallback copy must be executable");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_ne!(
                std::fs::metadata(&source)?.ino(),
                std::fs::metadata(&destination)?.ino(),
                "the fallback copy must own a separate inode"
            );
        }
        std::fs::remove_dir_all(&directory)?;
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn install_agent_links_an_identical_executable_on_one_filesystem()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::MetadataExt;

        let directory = test_dir("agent-link");
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory)?;
        let source = directory.join("source-agent");
        let destination = directory.join("installed-agent");
        std::fs::write(&source, b"linked agent payload")?;
        std::fs::set_permissions(&source, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;

        super::install_agent(&source, &destination)?;

        assert_eq!(std::fs::read(&destination)?, b"linked agent payload");
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&destination)?.permissions(),
        );
        assert_eq!(mode & 0o777, 0o755, "the linked agent must be executable");
        assert_eq!(
            std::fs::metadata(&source)?.ino(),
            std::fs::metadata(&destination)?.ino(),
            "a same-filesystem install must hard link the agent inode"
        );
        std::fs::remove_dir_all(&directory)?;
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn install_agent_copies_when_the_source_has_special_mode_bits()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::MetadataExt;

        let directory = test_dir("agent-special-mode");
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory)?;
        let source = directory.join("source-agent");
        let destination = directory.join("installed-agent");
        std::fs::write(&source, b"special mode agent payload")?;
        std::fs::set_permissions(
            &source,
            std::os::unix::fs::PermissionsExt::from_mode(0o4755),
        )?;

        super::install_agent(&source, &destination)?;

        let destination_mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&destination)?.permissions(),
        );
        assert_eq!(
            destination_mode & 0o7777,
            0o755,
            "the installed agent must drop special mode bits"
        );
        assert_ne!(
            std::fs::metadata(&source)?.ino(),
            std::fs::metadata(&destination)?.ino(),
            "a source with special mode bits must copy into a separate inode"
        );
        std::fs::remove_dir_all(&directory)?;
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn install_agent_copies_when_the_source_is_not_executable()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::MetadataExt;

        let directory = test_dir("agent-mode");
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory)?;
        let source = directory.join("source-agent");
        let destination = directory.join("installed-agent");
        std::fs::write(&source, b"copy agent payload")?;
        std::fs::set_permissions(&source, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;

        super::install_agent(&source, &destination)?;

        let source_mode =
            std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&source)?.permissions());
        let destination_mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&destination)?.permissions(),
        );
        assert_eq!(
            source_mode & 0o777,
            0o644,
            "the install must not change the source mode"
        );
        assert_eq!(
            destination_mode & 0o777,
            0o755,
            "the installed fallback copy must be executable"
        );
        assert_ne!(
            std::fs::metadata(&source)?.ino(),
            std::fs::metadata(&destination)?.ino(),
            "the mode fallback must copy into a separate inode"
        );
        std::fs::remove_dir_all(&directory)?;
        Ok(())
    }

    #[test]
    fn parses_reset_peaks() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from(["cakwe-agent", "reset-peaks"])?;
        assert_eq!(cli.command, Command::ResetPeaks);
        Ok(())
    }

    #[test]
    fn overlay_paths_derive_staging_paths_from_the_mount_point() {
        assert_eq!(
            overlay_paths("/data"),
            (
                "/data.cakwe-lower".to_owned(),
                "/data.cakwe-upper".to_owned()
            )
        );
        assert_eq!(
            overlay_paths("/data/"),
            (
                "/data.cakwe-lower".to_owned(),
                "/data.cakwe-upper".to_owned()
            )
        );
        assert_eq!(
            overlay_paths("/"),
            ("/.cakwe-lower".to_owned(), "/.cakwe-upper".to_owned())
        );
    }

    #[test]
    fn overlay_mount_data_escapes_separator_characters() {
        let data = overlay_mount_data(
            Path::new("/a:b.cakwe-lower"),
            Path::new("/a,b.cakwe-upper/upper"),
            Path::new("/a\\b.cakwe-upper/work"),
        );

        assert_eq!(
            data,
            "lowerdir=/a\\:b.cakwe-lower,upperdir=/a\\,b.cakwe-upper/upper,\
             workdir=/a\\\\b.cakwe-upper/work"
        );
    }

    #[test]
    #[cfg(unix)]
    fn wipe_directory_contents_removes_entries_without_following_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        let mount = test_dir("clear-mount");
        let outside = test_dir("clear-outside");
        let _ = std::fs::remove_dir_all(&mount);
        let _ = std::fs::remove_dir_all(&outside);
        std::fs::create_dir_all(mount.join("sub"))?;
        std::fs::write(mount.join("file.txt"), b"data")?;
        std::fs::write(mount.join("sub/nested.txt"), b"nested")?;
        std::fs::create_dir_all(&outside)?;
        std::fs::write(outside.join("keeper.txt"), b"keep")?;
        std::os::unix::fs::symlink(outside.join("keeper.txt"), mount.join("link-file"))?;
        std::os::unix::fs::symlink(&outside, mount.join("link-dir"))?;
        std::os::unix::fs::symlink(&outside, mount.join("sub/link-dir"))?;

        wipe_directory_contents(&mount)?;

        assert!(mount.exists(), "the mount point stays");
        assert_eq!(
            std::fs::read_dir(&mount)?.count(),
            0,
            "all entries are removed"
        );
        assert_eq!(
            std::fs::read(outside.join("keeper.txt"))?,
            b"keep",
            "the symlink target stays intact"
        );
        let _ = std::fs::remove_dir_all(&mount);
        let _ = std::fs::remove_dir_all(&outside);
        Ok(())
    }

    fn test_dir(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("cakwe-agent-{label}-{}", std::process::id()))
    }

    #[test]
    fn reset_peaks_writes_zero_to_existing_files() -> Result<(), Box<dyn std::error::Error>> {
        let directory = test_dir("reset");
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory)?;
        std::fs::write(directory.join("memory.peak"), "4096")?;

        reset_peak_files(&directory);

        assert_eq!(std::fs::read_to_string(directory.join("memory.peak"))?, "0");
        std::fs::remove_dir_all(&directory)?;
        Ok(())
    }

    #[test]
    fn reset_peaks_ignores_missing_files() -> Result<(), Box<dyn std::error::Error>> {
        let directory = test_dir("reset-missing");
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory)?;

        reset_peak_files(&directory);

        assert!(!directory.join("memory.peak").exists());
        std::fs::remove_dir_all(&directory)?;
        Ok(())
    }

    #[test]
    fn parses_cpu_stat_lines() {
        let text = "cpu 100 0 100 700 100 0 0 0 0 0\n\
            cpu1 30 0 30 30 10 0 0 0 0 0\n\
            cpu0 10 0 10 70 10 0 0 0 0 0\n\
            intr 1\n";
        let cpu = parse_cpu_stat(text);
        assert_eq!(cpu.total_ticks, 1000);
        assert_eq!(cpu.busy_ticks, 200);
        assert_eq!(cpu.per_cpu_total_ticks, [100, 100]);
        assert_eq!(cpu.per_cpu_busy_ticks, [20, 60]);
    }

    #[test]
    fn reads_mem_available_value() {
        assert_eq!(
            parse_mem_available("MemTotal: 2048 kB\nMemAvailable: 512 kB\n"),
            Some(512 * 1024)
        );
        assert_eq!(parse_mem_available("MemTotal: 2048 kB\n"), None);
    }

    #[test]
    fn parses_net_device_lines() {
        let text = "Inter-|   Receive                                                |  Transmit\n\
            face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n\
             eth0: 1000 10 1 2 0 0 0 0 2000 20 3 4 0 0 0 0\n";
        let net = parse_net_dev(text);
        assert_eq!(net.len(), 1);
        assert_eq!(net[0].name, "eth0");
        assert_eq!(net[0].rx_bytes, 1000);
        assert_eq!(net[0].rx_packets, 10);
        assert_eq!(net[0].rx_errors, 1);
        assert_eq!(net[0].rx_drops, 2);
        assert_eq!(net[0].tx_bytes, 2000);
        assert_eq!(net[0].tx_packets, 20);
        assert_eq!(net[0].tx_errors, 3);
        assert_eq!(net[0].tx_drops, 4);
    }

    #[test]
    fn keeps_only_virtual_disks() {
        let text = " 254 0 vda 10 0 100 0 20 0 200 0 0 0 0\n\
            8 0 sda 99 0 999 0 99 0 999 0 0 0 0\n\
            254 16 vdb 1 0 5 0 2 0 6 0 0 0 0\n";
        let disks = parse_disk_stats(text);
        assert_eq!(disks.len(), 2);
        assert_eq!(disks[0].name, "vda");
        assert_eq!(disks[0].reads_completed, 10);
        assert_eq!(disks[0].sectors_read, 100);
        assert_eq!(disks[0].writes_completed, 20);
        assert_eq!(disks[0].sectors_written, 200);
        assert_eq!(disks[1].name, "vdb");
    }

    #[test]
    fn reads_cgroup_cpu_usage() {
        assert_eq!(
            parse_cgroup_cpu_usage("nr_periods 1\nusage_usec 12345\n"),
            Some(12345)
        );
        assert_eq!(parse_cgroup_cpu_usage("nr_periods 1\n"), None);
    }

    #[test]
    fn sums_cgroup_io_bytes() {
        let text = "254:0 rbytes=100 wbytes=200 rios=1 wios=2\n\
            254:16 rbytes=50 wbytes=70 rios=1 wios=1\n";
        assert_eq!(parse_cgroup_io(text), (Some(150), Some(270)));
        assert_eq!(parse_cgroup_io(""), (None, None));
    }

    #[test]
    fn mount_bytes_use_block_size() {
        let mount = mount_from_fields("/", 4096, 100, 25, 20, 10, 8);
        assert_eq!(mount.total_bytes, 4096 * 100);
        assert_eq!(mount.free_bytes, 4096 * 25);
        assert_eq!(mount.available_bytes, 4096 * 20);
        assert_eq!(mount.total_files, 10);
        assert_eq!(mount.free_files, 8);
    }

    #[test]
    fn empty_input_gives_zero_counters() {
        let cpu = parse_cpu_stat("");
        assert_eq!(cpu.total_ticks, 0);
        assert_eq!(cpu.busy_ticks, 0);
        assert!(cpu.per_cpu_total_ticks.is_empty());
        assert!(parse_net_dev("").is_empty());
        assert!(parse_disk_stats("").is_empty());
    }

    #[test]
    fn rejects_unknown_and_incomplete_requests() {
        for values in [
            &["cakwe-agent"][..],
            &["cakwe-agent", "mount"][..],
            &["cakwe-agent", "mount", "/dev/vdb"][..],
            &["cakwe-agent", "umount"][..],
            &["cakwe-agent", "idle", "extra"][..],
            &["cakwe-agent", "serve", "extra"][..],
            &[
                "cakwe-agent",
                "mount",
                "/dev/vdb",
                "/cache",
                "--read-only",
                "extra",
            ][..],
            &["cakwe-agent", "unknown"][..],
        ] {
            assert!(Cli::try_parse_from(values).is_err(), "{values:?}");
        }
    }

    #[test]
    fn dns_servers_parse_from_the_env_value() {
        let servers = dns_servers_from_env("100.96.0.1, 2001:4860:4860::8888,bad,,8.8.8.8");
        assert_eq!(servers.len(), 3, "valid servers must remain: {servers:?}");
        assert_eq!(servers[0].to_string(), "100.96.0.1");
        assert_eq!(servers[1].to_string(), "2001:4860:4860::8888");
        assert!(dns_servers_from_env("").is_empty());
    }

    #[test]
    fn resolv_conf_writes_only_when_empty() -> Result<(), Box<dyn std::error::Error>> {
        let directory = test_dir("resolv");
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory)?;
        let servers = dns_servers_from_env("100.96.0.1,8.8.8.8");
        let path = directory.join("resolv.conf");

        assert!(
            write_resolv_conf_at(&path, &servers)?,
            "missing file must be written"
        );
        assert_eq!(
            std::fs::read_to_string(&path)?,
            "nameserver 100.96.0.1\nnameserver 8.8.8.8\n"
        );

        let again = write_resolv_conf_at(&path, &servers)?;
        assert!(!again, "a full file must stay unchanged");
        assert_eq!(
            std::fs::read_to_string(&path)?,
            "nameserver 100.96.0.1\nnameserver 8.8.8.8\n"
        );

        std::fs::write(&path, "nameserver 1.1.1.1\n")?;
        let kept = write_resolv_conf_at(&path, &servers)?;
        assert!(!kept, "an existing file must stay unchanged");
        assert_eq!(std::fs::read_to_string(&path)?, "nameserver 1.1.1.1\n");

        let empty = directory.join("empty.conf");
        std::fs::write(&empty, "")?;
        assert!(
            write_resolv_conf_at(&empty, &servers)?,
            "empty file must be written"
        );

        let none = directory.join("none.conf");
        assert!(
            !write_resolv_conf_at(&none, &[])?,
            "no servers must write nothing"
        );
        assert!(!none.exists(), "no file must appear without servers");

        let nested = directory.join("etc/resolv.conf");
        assert!(
            write_resolv_conf_at(&nested, &servers)?,
            "a missing parent directory must be created"
        );
        assert_eq!(
            std::fs::read_to_string(&nested)?,
            "nameserver 100.96.0.1\nnameserver 8.8.8.8\n"
        );

        std::fs::remove_dir_all(&directory)?;
        Ok(())
    }

    #[test]
    fn escapes_hex_for_the_binfmt_register_file() -> std::io::Result<()> {
        assert_eq!(escape_hex("7f454c46")?, "\\x7f\\x45\\x4c\\x46");
        assert_eq!(escape_hex("")?, "");
        Ok(())
    }

    #[test]
    fn rejects_bad_hex_for_the_binfmt_register_file() {
        assert!(escape_hex("7f4").is_err());
        assert!(escape_hex("zz").is_err());
    }

    #[test]
    fn cstring_rejects_a_nul_byte_with_context() {
        let error = super::cstring("a\0b").err();
        assert!(
            matches!(error, Some(ref error) if error.kind() == std::io::ErrorKind::InvalidInput)
        );
        let message = match &error {
            Some(error) => error.to_string(),
            None => String::new(),
        };
        assert!(
            message.contains("contains a NUL byte"),
            "the error must name the problem: {message}"
        );
        assert!(
            message.contains("a\0b"),
            "the error must carry the offending value verbatim: {message}"
        );
        assert!(super::cstring("plain").is_ok());
    }

    #[test]
    fn parse_cgroup_value_reads_one_number() {
        assert_eq!(super::parse_cgroup_value("4096\n"), Some(4096));
        assert_eq!(super::parse_cgroup_value(" 42 "), Some(42));
        assert_eq!(super::parse_cgroup_value(""), None);
        assert_eq!(super::parse_cgroup_value("nope"), None);
    }

    #[test]
    fn a_binfmt_target_has_no_separator() {
        assert!(valid_target("aarch64"));
        assert!(valid_target("x86_64"));
        assert!(!valid_target("aarch64:bad"));
        assert!(!valid_target(""));
    }
}
