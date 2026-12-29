//! The command line interface for `cakwe`.
//!
//! The commands follow the Docker command line style. The interface adds
//! cakwe features that Docker does not have: a configuration file mode, a
//! job environment layer, step timeouts, and directory snapshots.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};

/// Run jobs in lightweight virtual machines.
#[derive(Debug, Parser)]
#[command(name = "cakwe", version, about, arg_required_else_help = true)]
pub(crate) struct Cli {
    /// The directory for the local object store.
    ///
    /// The environment variable `CAKWE_STORE_DIR` sets the same value.
    #[arg(long, env = "CAKWE_STORE_DIR", value_name = "DIR")]
    pub(crate) store_dir: Option<PathBuf>,

    /// The directory for the local disk cache.
    ///
    /// The environment variable `CAKWE_CACHE_DIR` sets the same value.
    #[arg(long, env = "CAKWE_CACHE_DIR", value_name = "DIR")]
    pub(crate) cache_dir: Option<PathBuf>,

    /// The directory that holds qemu-user binaries for foreign workloads.
    ///
    /// The directory must contain `qemu-<target>-static` files. The
    /// environment variable `CAKWE_QEMU_DIR` sets the same value. The default
    /// is the qemu binary bundled by the `bundle-qemu` feature when present,
    /// then the directory next to the executable.
    #[arg(long = "qemu-dir", env = "CAKWE_QEMU_DIR", value_name = "DIR")]
    pub(crate) qemu_dir: Option<PathBuf>,

    /// Send commands to a cakwe server instead of a local store.
    ///
    /// Use a value such as `http://127.0.0.1:50051` or `127.0.0.1:50051`.
    /// The environment variable `CAKWE_ADDR` sets the same value. When the
    /// value is set, cakwe acts as a client and connects to that address.
    /// Without this option, the commands run in this process against the
    /// local store.
    #[arg(long, env = "CAKWE_ADDR", value_name = "URL")]
    pub(crate) server: Option<String>,

    /// The bearer token for the cakwe server.
    ///
    /// The environment variable `CAKWE_TOKEN` sets the same value. A server
    /// and a client can both read the token from the environment. For
    /// the `serve` command, this value is the token that clients must
    /// send. The `serve` command also accepts `--token` after `serve`.
    #[arg(
        long,
        env = "CAKWE_TOKEN",
        value_name = "TOKEN",
        hide_env_values = true
    )]
    pub(crate) token: Option<String>,

    /// Show cached layers and disk details in the progress output.
    #[arg(long = "verbose")]
    pub(crate) verbose: bool,

    /// The command to run.
    #[command(subcommand)]
    pub(crate) command: Command,
}

/// One command for `cakwe`.
#[derive(Debug, PartialEq, Eq, Subcommand)]
pub(crate) enum Command {
    /// Run a configuration file, or run one command in an image.
    Run(Box<RunArgs>),

    /// Pull an OCI image into the local store.
    Pull {
        /// The image reference, for example `alpine:3.20`.
        image: String,

        /// The workload platform to pull, for example `linux/arm64`.
        ///
        /// The default is `linux/<host architecture>`. A different platform
        /// needs a static qemu-user binary only when a job runs the image.
        #[arg(long = "platform", value_name = "OS/ARCH")]
        platform: Option<String>,
    },

    /// Manage images in the local store.
    Image {
        /// The image command to run.
        #[command(subcommand)]
        command: ImageCommand,
    },

    /// Stream realtime stats from the active server job.
    ///
    /// The command needs a server. It prints the table header and one row
    /// per monitor sample.
    Stats,

    /// Manage durable volumes.
    Volume {
        /// The volume command to run.
        #[command(subcommand)]
        command: VolumeCommand,
    },

    /// Manage the prepared base disk cache.
    Cache {
        /// The cache command to run.
        #[command(subcommand)]
        command: CacheCommand,
    },

    /// Manage configuration files.
    Config {
        /// The configuration command to run.
        #[command(subcommand)]
        command: ConfigCommand,
    },

    /// Start a cakwe server on this host.
    ///
    /// The server holds the store, the cache, and the VM worker. Clients
    /// connect with `--server`.
    Serve(ServeArgs),

    /// Print the bundled payload versions for this binary.
    ///
    /// A payload with no bundled record prints as not bundled.
    /// With a server, the command also prints the server versions.
    Version,

    /// Print a shell completion script to standard output.
    Completions {
        /// The shell for the completion script.
        #[arg(value_name = "SHELL")]
        shell: clap_complete::Shell,
    },
}

/// The arguments for the `serve` command.
#[derive(Debug, PartialEq, Eq, clap::Args)]
pub(crate) struct ServeArgs {
    /// The listen address and port.
    #[arg(
        long = "listen",
        value_name = "ADDR",
        default_value = "127.0.0.1:50051"
    )]
    pub(crate) listen: std::net::SocketAddr,

    /// Disable guest network access in every job VM.
    #[arg(long = "no-network")]
    pub(crate) no_network: bool,

    /// The bearer token that clients must send in the `Authorization`
    /// header.
    ///
    /// The environment variable `CAKWE_TOKEN` sets the same value. Set
    /// the token here or with the global `--token` option. Do not set
    /// two different values. The token is sent in cleartext. Use it
    /// only on trusted networks or through a loopback tunnel.
    #[arg(
        long = "token",
        env = "CAKWE_TOKEN",
        value_name = "TOKEN",
        hide_env_values = true
    )]
    pub(crate) token: Option<String>,

    /// Set the operator vCPU limit for admission.
    ///
    /// A job that requests more vCPUs fails at once.
    /// The host budget still applies without this option.
    #[arg(long = "max-vcpus", value_name = "N")]
    pub(crate) max_vcpus: Option<u32>,

    /// Set the operator memory limit for admission in MiB.
    ///
    /// A job that requests more memory fails at once.
    /// The host budget still applies without this option.
    #[arg(long = "max-memory-mib", value_name = "MIB")]
    pub(crate) max_memory_mib: Option<u32>,

    /// Set the concurrent job limit for admission.
    ///
    /// Without this option, the host CPU and memory budgets alone
    /// limit concurrent jobs.
    #[arg(long = "max-jobs", value_name = "N")]
    pub(crate) max_jobs: Option<usize>,

    /// Set the queued job limit for admission.
    ///
    /// A job that must wait fails when the queue is full.
    /// No limit on the queue applies without this option.
    #[arg(long = "max-queued-jobs", value_name = "N")]
    pub(crate) max_queued_jobs: Option<usize>,

    /// Set how admission treats a job that does not fit.
    ///
    /// The value `wait` waits with no timeout.
    /// The value `fail-fast` returns an error at once.
    /// The value `unlimited` skips admission completely.
    #[arg(long = "admission-mode", value_name = "MODE")]
    pub(crate) admission_mode: Option<AdmissionModeArg>,
}

/// The admission mode from the serve command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum AdmissionModeArg {
    /// Wait until the job fits.
    Wait,
    /// Return an error when the job does not fit.
    #[value(name = "fail-fast")]
    FailFast,
    /// Run the job with no admission check.
    Unlimited,
}

impl AdmissionModeArg {
    /// Return the core admission mode for this value.
    pub(crate) fn core_mode(self) -> cakwe_core::AdmissionMode {
        match self {
            Self::Wait => cakwe_core::AdmissionMode::Wait,
            Self::FailFast => cakwe_core::AdmissionMode::FailFast,
            Self::Unlimited => cakwe_core::AdmissionMode::Unlimited,
        }
    }
}

/// The arguments for the `run` command.
#[derive(Debug, PartialEq, Eq, clap::Args)]
pub(crate) struct RunArgs {
    /// Read the job from a configuration file. Use `-` to read the standard input.
    ///
    /// The `--env`, `--env-file`, `--env-unset`, `--vcpus`, `--memory-mib`,
    /// and `--disk-mib` options override the matching file values.
    /// The image name and the other run options conflict with this option.
    #[arg(short = 'f', long = "file", value_name = "FILE")]
    pub(crate) file: Option<PathBuf>,

    /// The image reference, for example `alpine:3.20`.
    #[arg(value_name = "IMAGE", required_unless_present = "file")]
    pub(crate) image: Option<String>,

    /// The program and the arguments to run in the guest.
    ///
    /// The first value is the program. The cakwe passes the rest of the
    /// values as arguments. The cakwe uses no shell for this form.
    #[arg(
        value_name = "COMMAND",
        trailing_var_arg = true,
        allow_hyphen_values = true,
        conflicts_with = "run"
    )]
    pub(crate) command: Vec<String>,

    /// Run a shell script in the guest with `/bin/sh -c`.
    ///
    /// The image must contain `/bin/sh`. This option conflicts with the
    /// command position.
    #[arg(long = "run", value_name = "SCRIPT", conflicts_with = "command")]
    pub(crate) run: Option<String>,

    /// Set an environment variable for the step. Repeat the option for
    /// more variables. Use the form `NAME=value`.
    /// In file mode, the option sets a job environment variable.
    #[arg(short = 'e', long = "env", value_name = "NAME=value")]
    pub(crate) env: Vec<String>,

    /// Read environment variables from a file. Repeat for more files.
    ///
    /// Each line has the form `NAME=value`. Blank lines and lines that
    /// start with `#` are ignored. A later file replaces an earlier name.
    /// The `-e` option replaces a file value.
    /// In file mode, the option sets job environment variables.
    #[arg(long = "env-file", value_name = "FILE")]
    pub(crate) env_file: Vec<PathBuf>,

    /// Remove an environment variable for the step. Repeat the option
    /// for more names.
    /// In file mode, the option removes a job environment variable.
    #[arg(long = "env-unset", value_name = "NAME")]
    pub(crate) env_unset: Vec<String>,

    /// Set the working directory in the guest.
    #[arg(short = 'w', long = "workdir", value_name = "PATH")]
    pub(crate) workdir: Option<String>,

    /// Set the step time limit. Use a value such as `300s`, `5m`, or `1h`.
    #[arg(long = "timeout", value_name = "DURATION", value_parser = parse_timeout)]
    pub(crate) timeout: Option<Duration>,

    /// Mount a volume in the step. Repeat the option for more volumes.
    /// Use the form `NAME:/path`.
    #[arg(short = 'v', long = "volume", value_name = "NAME:/path")]
    pub(crate) volumes: Vec<String>,

    /// Mount a snapshot of a host directory for the whole job. Repeat the
    /// option for more directories. Use `HOSTDIR:/path`. The host
    /// directory resolves against the current directory. The cakwe
    /// spools the directory before the job starts. The snapshot is not
    /// a live mount. The mount is always writable in the guest.
    #[arg(long = "data-dir", value_name = "HOSTDIR:/path")]
    pub(crate) data_dir: Vec<String>,

    /// Set the number of virtual CPUs for the job VM.
    ///
    /// The default is the `cakwe-core` default. The value must be
    /// from 1 to 255.
    /// In file mode, the option replaces the file value.
    #[arg(long = "vcpus", value_name = "N")]
    pub(crate) vcpus: Option<u8>,

    /// Set the guest memory size for the job VM, in MiB.
    ///
    /// The default is the `cakwe-core` default. The value must
    /// be greater than zero.
    /// In file mode, the option replaces the file value.
    #[arg(long = "memory-mib", value_name = "MIB")]
    pub(crate) memory_mib: Option<u32>,

    /// Set the minimum upper disk size for the job VM, in MiB.
    ///
    /// The upper disk is the writable root disk of the job. Zero, the
    /// default, uses the rootfs base size. A nonzero value rounds up
    /// to a whole 128 MiB group. The larger of the base size and this
    /// minimum wins. The value never changes the cached rootfs disk.
    /// In file mode, the option replaces the file value.
    #[arg(long = "disk-mib", value_name = "MIB")]
    pub(crate) disk_mib: Option<u32>,

    /// Enable guest network access.
    ///
    /// Guest network access is disabled by default. Pass this option
    /// to enable it.
    #[arg(long = "network")]
    pub(crate) network: bool,

    /// Run the image of another platform, for example `linux/arm64`.
    ///
    /// The guest kernel stays native. The image content and the step programs
    /// run under qemu-user. The CLI bundles qemu for the opposite architecture.
    /// Set `CAKWE_QEMU_BIN`, or install `qemu-<arch>-static`, for another
    /// architecture.
    #[arg(long = "platform", value_name = "OS/ARCH")]
    pub(crate) platform: Option<String>,
}

impl RunArgs {
    /// Return `true` when an option conflicts with file mode.
    ///
    /// The image name, the command, and the `--run`, `--workdir`,
    /// `--timeout`, `--volume`, `--data-dir`, `--platform`, and
    /// `--network` options conflict.
    /// The environment and resource options do not conflict.
    pub(crate) fn conflicts_with_file_mode(&self) -> bool {
        self.image.is_some()
            || !self.command.is_empty()
            || self.run.is_some()
            || self.workdir.is_some()
            || self.timeout.is_some()
            || !self.volumes.is_empty()
            || !self.data_dir.is_empty()
            || self.network
            || self.platform.is_some()
    }

    /// Return the guest network setting for the job.
    ///
    /// Network access is disabled by default. Only the `--network`
    /// option enables it.
    pub(crate) fn network_enabled(&self) -> bool {
        self.network
    }
}

/// One image command.
#[derive(Debug, PartialEq, Eq, Subcommand)]
pub(crate) enum ImageCommand {
    /// List images in the local store.
    #[command(alias = "list")]
    Ls,

    /// Print the record for one image.
    Inspect {
        /// The image id. The id is the manifest digest.
        id: String,
    },

    /// Remove one image from the local index, or every image with `--all`.
    #[command(alias = "remove")]
    Rm {
        /// The image id. The id is the manifest digest.
        /// The value is required unless `--all` is set.
        #[arg(value_name = "ID", required_unless_present = "all")]
        id: Option<String>,

        /// Remove every indexed image.
        #[arg(short = 'a', long = "all", conflicts_with = "id")]
        all: bool,
    },
}

/// One volume command.
#[derive(Debug, PartialEq, Eq, Subcommand)]
pub(crate) enum VolumeCommand {
    /// Create an empty volume.
    Create {
        /// The volume name.
        name: String,

        /// The volume size. Use a number with a `Ki`, `KiB`, `Mi`, `MiB`,
        /// `Gi`, `GiB`, `Ti`, or `TiB` suffix. Use a plain number for bytes.
        /// The size must be a multiple of 128 MiB. The default is `1GiB`.
        #[arg(long = "size", value_name = "SIZE")]
        size: Option<String>,
    },

    /// List volumes.
    #[command(alias = "list")]
    Ls,

    /// Print the record for one volume.
    Inspect {
        /// The volume name.
        name: String,
    },

    /// Remove a volume and the data in the volume, or every volume with `--all`.
    #[command(alias = "remove")]
    Rm {
        /// The volume name.
        /// The value is required unless `--all` is set.
        #[arg(value_name = "NAME", required_unless_present = "all")]
        name: Option<String>,

        /// Remove every volume that no session holds.
        #[arg(short = 'a', long = "all", conflicts_with = "name")]
        all: bool,
    },

    /// Write a volume to a directory on this host.
    Export {
        /// The volume name.
        name: String,

        /// The target directory to write. The target must not exist, or
        /// must be an existing empty directory.
        #[arg(value_name = "DIR")]
        dir: PathBuf,
    },
}

/// One cache command.
#[derive(Debug, PartialEq, Eq, Subcommand)]
pub(crate) enum CacheCommand {
    /// List the prepared base disks.
    #[command(alias = "list")]
    Ls,

    /// Remove one prepared base disk, or every unreferenced disk with `--all`.
    #[command(alias = "remove")]
    Rm {
        /// The base disk key from `cakwe cache ls`.
        /// The value is required unless `--all` is set.
        #[arg(value_name = "KEY", required_unless_present = "all")]
        key: Option<String>,

        /// Remove every prepared base disk that no indexed image needs.
        #[arg(short = 'a', long = "all", conflicts_with = "key")]
        all: bool,
    },
}

/// One configuration command.
#[derive(Debug, PartialEq, Eq, Subcommand)]
pub(crate) enum ConfigCommand {
    /// Read and check a configuration file. The command runs no job.
    Check {
        /// The configuration file path. Use `-` to read the standard input.
        #[arg(value_name = "FILE")]
        file: PathBuf,
    },

    /// Format configuration files in place.
    Fmt {
        /// Write nothing. Exit with code 1 when a file differs from the
        /// formatted text.
        #[arg(long = "check")]
        check: bool,

        /// The configuration file paths to format. The command rewrites
        /// each file in place. Use `-` as the only operand to write the
        /// formatted text to standard output.
        #[arg(value_name = "FILE", num_args = 1.., required = true)]
        files: Vec<PathBuf>,
    },
}

impl Cli {
    /// Return the store directory. Return the default directory when the
    /// command line and the environment set no directory.
    pub(crate) fn store_dir(&self) -> PathBuf {
        self.store_dir.clone().unwrap_or_else(default_store_dir)
    }

    /// Return the cache directory. Return the default directory when the
    /// command line and the environment set no directory.
    pub(crate) fn cache_dir(&self) -> PathBuf {
        self.cache_dir.clone().unwrap_or_else(default_cache_dir)
    }

    /// Return the qemu directory.
    ///
    /// An explicit directory wins. Then the bundled qemu directory when the
    /// `bundle-qemu` feature bundles one. Then the directory next to the
    /// executable.
    pub(crate) fn qemu_dir(&self) -> Option<PathBuf> {
        self.qemu_dir
            .clone()
            .or_else(|| crate::payload::directory("cakwe-qemu", &self.cache_dir()))
            .or_else(default_qemu_dir)
    }

    /// Return the guest network proxy binary.
    ///
    /// The file named by `CAKWE_GVPROXY_BIN` wins. The bundled proxy
    /// directory is next when the `bundle-gvproxy` feature bundles one.
    /// A non-empty proxy file next to the executable is last.
    /// The VM supervisor falls back to the environment and `PATH`
    /// itself. `None` is not an error here.
    pub(crate) fn gvproxy_bin(&self) -> Option<PathBuf> {
        if let Some(path) = std::env::var_os("CAKWE_GVPROXY_BIN") {
            return Some(PathBuf::from(path));
        }
        if let Some(directory) = crate::payload::directory("cakwe-gvproxy", &self.cache_dir()) {
            return Some(directory.join(gvproxy_file_name()));
        }
        let executable = std::env::current_exe().ok()?;
        let candidate = executable.parent()?.join(gvproxy_file_name());
        crate::payload_paths::is_non_empty_file(&candidate).then_some(candidate)
    }
}

/// Return the guest network proxy file name for this host.
fn gvproxy_file_name() -> &'static str {
    if cfg!(windows) {
        "gvproxy.exe"
    } else {
        "gvproxy"
    }
}

/// Return the directory next to the executable for external qemu files.
///
/// The release can place `qemu-<target>-static` in `qemu/` or directly next
/// to the binary. The manager checks the specific target file.
fn default_qemu_dir() -> Option<PathBuf> {
    let executable = std::env::current_exe().ok()?;
    let directory = executable.parent()?;
    let nested = directory.join("qemu");
    if nested.is_dir() {
        Some(nested)
    } else {
        Some(directory.to_path_buf())
    }
}

/// Read a timeout value such as `300s`, `5m`, or `1h` as a duration.
///
/// The parsing rule lives in the config module, so the command line and the
/// configuration file read the same values. The function also rejects a
/// zero duration. The value must contain one number and one suffix. The
/// suffix `s` means seconds. The suffix `m` means minutes. The suffix `h`
/// means hours.
///
/// # Errors
///
/// Returns [`crate::error::Error::Config`] when the text is not a timeout.
/// Returns [`crate::error::Error::ZeroTimeout`] when the timeout is zero.
pub(crate) fn parse_timeout(text: &str) -> crate::error::Result<Duration> {
    let duration = crate::config::parse_timeout(text)
        .map_err(crate::config::Error::from)
        .map_err(crate::error::Error::from)?;
    if duration.is_zero() {
        return Err(crate::error::Error::ZeroTimeout(text.to_owned()));
    }
    Ok(duration)
}

/// Return the default store directory.
fn default_store_dir() -> PathBuf {
    xdg_dir("XDG_DATA_HOME", ".local/share").join("cakwe/store")
}

/// Return the default cache directory.
fn default_cache_dir() -> PathBuf {
    xdg_dir("XDG_CACHE_HOME", ".cache").join("cakwe/cache")
}

/// Return the base directory for `variable`. Return the home directory
/// plus `fallback_suffix` when the variable has no value. Return a local
/// `.cakwe` directory when the process has no home directory.
fn xdg_dir(variable: &str, fallback_suffix: &str) -> PathBuf {
    if let Some(value) = std::env::var_os(variable)
        && !value.is_empty()
    {
        return PathBuf::from(value);
    }
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home).join(fallback_suffix);
    }
    PathBuf::from(".cakwe")
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use clap::Parser;

    use super::{
        CacheCommand, Cli, Command, ConfigCommand, ImageCommand, VolumeCommand, parse_timeout,
        xdg_dir,
    };

    #[test]
    fn parses_global_directories() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from([
            "cakwe",
            "--store-dir",
            "/tmp/store",
            "--cache-dir",
            "/tmp/cache",
            "image",
            "ls",
        ])?;

        assert_eq!(
            cli.store_dir.as_deref(),
            Some(std::path::Path::new("/tmp/store"))
        );
        assert_eq!(
            cli.cache_dir.as_deref(),
            Some(std::path::Path::new("/tmp/cache"))
        );
        assert_eq!(
            cli.command,
            Command::Image {
                command: ImageCommand::Ls
            }
        );
        Ok(())
    }

    #[test]
    fn parses_a_run_command_with_trailing_arguments() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from(["cakwe", "run", "alpine:3.20", "echo", "-n", "hello"])?;

        let Command::Run(args) = &cli.command else {
            return Err(clap::Error::raw(
                clap::error::ErrorKind::WrongNumberOfValues,
                "the test expects a run command",
            ));
        };
        assert_eq!(args.image.as_deref(), Some("alpine:3.20"));
        assert_eq!(args.command, ["echo", "-n", "hello"]);
        assert!(
            !args.network_enabled(),
            "network access is disabled by default"
        );
        Ok(())
    }

    #[test]
    fn parses_a_run_shell_script() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from(["cakwe", "run", "--run", "echo hello", "alpine:3.20"])?;

        let Command::Run(args) = &cli.command else {
            return Err(clap::Error::raw(
                clap::error::ErrorKind::WrongNumberOfValues,
                "the test expects a run command",
            ));
        };
        assert_eq!(args.run.as_deref(), Some("echo hello"));
        assert!(!args.network_enabled());
        Ok(())
    }

    #[test]
    fn parses_run_resource_and_network_flags() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from([
            "cakwe",
            "run",
            "--vcpus",
            "4",
            "--memory-mib",
            "4096",
            "--disk-mib",
            "8192",
            "--network",
            "alpine:3.20",
            "true",
        ])?;
        let Command::Run(args) = &cli.command else {
            return Err(clap::Error::raw(
                clap::error::ErrorKind::WrongNumberOfValues,
                "the test expects a run command",
            ));
        };
        assert_eq!(args.vcpus, Some(4));
        assert_eq!(args.memory_mib, Some(4096));
        assert_eq!(args.disk_mib, Some(8192));
        assert!(args.network_enabled());
        assert!(
            args.conflicts_with_file_mode(),
            "--network conflicts with file mode"
        );

        let plain = Cli::try_parse_from(["cakwe", "run", "alpine:3.20", "true"])?;
        let Command::Run(plain) = &plain.command else {
            return Err(clap::Error::raw(
                clap::error::ErrorKind::WrongNumberOfValues,
                "the test expects a run command",
            ));
        };
        assert_eq!(plain.vcpus, None);
        assert_eq!(plain.memory_mib, None);
        assert_eq!(plain.disk_mib, None);
        assert!(!plain.network_enabled());

        assert!(
            Cli::try_parse_from(["cakwe", "run", "--no-network", "alpine:3.20", "true"]).is_err(),
            "the removed no-network flag must not parse for ad-hoc run"
        );
        Ok(())
    }

    #[test]
    fn file_mode_allows_env_and_resource_overrides() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from([
            "cakwe",
            "run",
            "--file",
            "cakwe.yaml",
            "--env",
            "NAME=value",
            "--env-file",
            "job.env",
            "--env-unset",
            "OLD_NAME",
            "--vcpus",
            "4",
            "--memory-mib",
            "4096",
            "--disk-mib",
            "8192",
        ])?;
        let Command::Run(args) = &cli.command else {
            return Err(clap::Error::raw(
                clap::error::ErrorKind::WrongNumberOfValues,
                "the test expects a run command",
            ));
        };
        assert!(
            !args.conflicts_with_file_mode(),
            "the env and resource options override file mode"
        );

        let cli = Cli::try_parse_from(["cakwe", "run", "--file", "cakwe.yaml", "--workdir", "/x"])?;
        let Command::Run(args) = &cli.command else {
            return Err(clap::Error::raw(
                clap::error::ErrorKind::WrongNumberOfValues,
                "the test expects a run command",
            ));
        };
        assert!(
            args.conflicts_with_file_mode(),
            "--workdir conflicts with file mode"
        );
        Ok(())
    }

    #[test]
    fn parses_volume_commands() -> Result<(), clap::Error> {
        let volume = Cli::try_parse_from([
            "cakwe",
            "volume",
            "create",
            "build-cache",
            "--size",
            "128MiB",
        ])?;
        assert!(matches!(volume.command, Command::Volume { .. }));

        let export =
            Cli::try_parse_from(["cakwe", "volume", "export", "build-cache", "cache-out"])?;
        let Command::Volume {
            command: super::VolumeCommand::Export { name, dir },
        } = &export.command
        else {
            return Err(clap::Error::raw(
                clap::error::ErrorKind::WrongNumberOfValues,
                "the test expects a volume export command",
            ));
        };
        assert_eq!(name, "build-cache");
        assert_eq!(dir, std::path::Path::new("cache-out"));

        let images = Cli::try_parse_from(["cakwe", "image", "ls"])?;
        assert!(matches!(images.command, Command::Image { .. }));

        Ok(())
    }

    #[test]
    fn parses_data_dir_forms_and_rejects_the_old_data_flag() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from([
            "cakwe",
            "run",
            "--data-dir",
            "fixtures:/data",
            "--data-dir",
            "./local:/input",
            "alpine:3.20",
            "true",
        ])?;
        let Command::Run(args) = &cli.command else {
            return Err(clap::Error::raw(
                clap::error::ErrorKind::WrongNumberOfValues,
                "the test expects a run command",
            ));
        };
        assert_eq!(args.data_dir, ["fixtures:/data", "./local:/input"]);

        assert!(
            Cli::try_parse_from(["cakwe", "run", "--data", "fixtures:/data", "alpine", "true"])
                .is_err(),
            "the old data flag must fail as an unknown argument"
        );
        assert!(
            Cli::try_parse_from(["cakwe", "data-disk", "ls"]).is_err(),
            "the old data disk command must fail as an unknown command"
        );
        Ok(())
    }

    #[test]
    fn parses_cache_commands() -> Result<(), clap::Error> {
        let list = Cli::try_parse_from(["cakwe", "cache", "ls"])?;
        assert_eq!(
            list.command,
            Command::Cache {
                command: CacheCommand::Ls
            }
        );

        let remove = Cli::try_parse_from(["cakwe", "cache", "rm", "abc"])?;
        assert_eq!(
            remove.command,
            Command::Cache {
                command: CacheCommand::Rm {
                    key: Some("abc".to_owned()),
                    all: false
                }
            }
        );
        Ok(())
    }

    #[test]
    fn parses_rm_all_forms_and_rejects_prune_and_conflicts() -> Result<(), clap::Error> {
        let image = Cli::try_parse_from(["cakwe", "image", "rm", "--all"])?;
        assert_eq!(
            image.command,
            Command::Image {
                command: ImageCommand::Rm {
                    id: None,
                    all: true
                }
            }
        );

        let volume = Cli::try_parse_from(["cakwe", "volume", "rm", "-a"])?;
        assert_eq!(
            volume.command,
            Command::Volume {
                command: VolumeCommand::Rm {
                    name: None,
                    all: true
                }
            }
        );

        let cache = Cli::try_parse_from(["cakwe", "cache", "rm", "--all"])?;
        assert_eq!(
            cache.command,
            Command::Cache {
                command: CacheCommand::Rm {
                    key: None,
                    all: true
                }
            }
        );

        for values in [
            &["cakwe", "prune"][..],
            &["cakwe", "cache", "prune"][..],
            &["cakwe", "image", "rm"][..],
            &["cakwe", "volume", "rm"][..],
            &["cakwe", "cache", "rm"][..],
            &["cakwe", "image", "rm", "abc", "--all"][..],
            &["cakwe", "volume", "rm", "data", "-a"][..],
            &["cakwe", "cache", "rm", "abc", "--all"][..],
        ] {
            assert!(
                Cli::try_parse_from(values).is_err(),
                "the command line must fail: {values:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn parses_a_config_check_command() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from(["cakwe", "config", "check", "examples/zig/cakwe.yaml"])?;
        assert_eq!(
            cli.command,
            Command::Config {
                command: ConfigCommand::Check {
                    file: std::path::PathBuf::from("examples/zig/cakwe.yaml")
                }
            }
        );

        let stdin = Cli::try_parse_from(["cakwe", "config", "check", "-"])?;
        assert_eq!(
            stdin.command,
            Command::Config {
                command: ConfigCommand::Check {
                    file: std::path::PathBuf::from("-")
                }
            }
        );

        assert!(
            Cli::try_parse_from(["cakwe", "config"]).is_err(),
            "bare `config` must fail as an incomplete command"
        );
        assert!(
            Cli::try_parse_from(["cakwe", "validate", "-"]).is_err(),
            "`validate` must fail as an unknown command"
        );
        Ok(())
    }

    #[test]
    fn parses_a_config_fmt_command() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from(["cakwe", "config", "fmt", "cakwe.yaml"])?;
        assert_eq!(
            cli.command,
            Command::Config {
                command: ConfigCommand::Fmt {
                    check: false,
                    files: vec![std::path::PathBuf::from("cakwe.yaml")]
                }
            }
        );

        let check = Cli::try_parse_from([
            "cakwe",
            "config",
            "fmt",
            "--check",
            "examples/zig/cakwe.yaml",
            "other.yaml",
        ])?;
        assert_eq!(
            check.command,
            Command::Config {
                command: ConfigCommand::Fmt {
                    check: true,
                    files: vec![
                        std::path::PathBuf::from("examples/zig/cakwe.yaml"),
                        std::path::PathBuf::from("other.yaml")
                    ]
                }
            }
        );

        let stdin = Cli::try_parse_from(["cakwe", "config", "fmt", "-"])?;
        assert_eq!(
            stdin.command,
            Command::Config {
                command: ConfigCommand::Fmt {
                    check: false,
                    files: vec![std::path::PathBuf::from("-")]
                }
            }
        );

        assert!(
            Cli::try_parse_from(["cakwe", "config", "fmt"]).is_err(),
            "bare `config fmt` must fail as an incomplete command"
        );
        assert!(
            Cli::try_parse_from(["cakwe", "config", "fmt", "--check"]).is_err(),
            "`config fmt --check` with no file must fail as an incomplete command"
        );
        Ok(())
    }

    #[test]
    fn parses_stats() -> Result<(), clap::Error> {
        let parsed = Cli::try_parse_from(["cakwe", "stats"])?;
        assert_eq!(parsed.command, Command::Stats);
        Ok(())
    }

    #[test]
    fn rejects_unknown_and_incomplete_commands() {
        for values in [
            &["cakwe"][..],
            &["cakwe", "unknown"][..],
            &["cakwe", "run"][..],
            &["cakwe", "pull"][..],
            &["cakwe", "volume"][..],
            &[
                "cakwe", "run", "--run", "echo hi", "alpine", "echo", "hello",
            ][..],
            &["cakwe", "run", "--no-network", "alpine", "true"][..],
            &["cakwe", "run", "--vcpus", "256", "alpine", "true"][..],
            &["cakwe", "run", "--timeout", "later", "alpine", "true"][..],
        ] {
            assert!(
                Cli::try_parse_from(values).is_err(),
                "the command line must fail: {values:?}"
            );
        }
    }

    #[test]
    fn xdg_dir_uses_the_variable_value() -> Result<(), Box<dyn std::error::Error>> {
        let expected =
            std::env::var_os("PATH").ok_or("the PATH variable must exist in the test process")?;
        assert_eq!(
            xdg_dir("PATH", ".local/share"),
            std::path::PathBuf::from(expected)
        );
        Ok(())
    }

    #[test]
    fn parses_server_globals_and_the_serve_command() -> Result<(), clap::Error> {
        let client = Cli::try_parse_from([
            "cakwe",
            "--server",
            "http://127.0.0.1:50051",
            "--token",
            "secret",
            "image",
            "ls",
        ])?;
        assert_eq!(client.server.as_deref(), Some("http://127.0.0.1:50051"));
        assert_eq!(client.token.as_deref(), Some("secret"));

        let server = Cli::try_parse_from(["cakwe", "serve", "--token", "secret"])?;
        let Command::Serve(args) = server.command else {
            return Err(clap::Error::raw(
                clap::error::ErrorKind::WrongNumberOfValues,
                "the test expects a serve command",
            ));
        };
        assert_eq!(args.listen.to_string(), "127.0.0.1:50051");
        assert!(!args.no_network);
        assert_eq!(args.token.as_deref(), Some("secret"));
        assert_eq!(args.max_vcpus, None);
        assert_eq!(args.max_memory_mib, None);
        assert_eq!(args.max_jobs, None);
        assert_eq!(args.max_queued_jobs, None);
        assert_eq!(args.admission_mode, None);
        Ok(())
    }

    #[test]
    fn parses_serve_admission_flags() -> Result<(), clap::Error> {
        use super::AdmissionModeArg;

        let server = Cli::try_parse_from([
            "cakwe",
            "serve",
            "--max-vcpus",
            "4",
            "--max-memory-mib",
            "8192",
            "--max-jobs",
            "2",
            "--max-queued-jobs",
            "8",
            "--admission-mode",
            "fail-fast",
        ])?;
        let Command::Serve(args) = server.command else {
            return Err(clap::Error::raw(
                clap::error::ErrorKind::WrongNumberOfValues,
                "the test expects a serve command",
            ));
        };
        assert_eq!(args.max_vcpus, Some(4));
        assert_eq!(args.max_memory_mib, Some(8192));
        assert_eq!(args.max_jobs, Some(2));
        assert_eq!(args.max_queued_jobs, Some(8));
        assert_eq!(args.admission_mode, Some(AdmissionModeArg::FailFast));
        assert!(Cli::try_parse_from(["cakwe", "serve", "--admission-mode", "later"]).is_err());
        Ok(())
    }

    #[test]
    fn parses_the_verbose_flag_and_rejects_the_quiet_flag() -> Result<(), clap::Error> {
        let verbose = Cli::try_parse_from(["cakwe", "--verbose", "pull", "alpine:3.20"])?;
        assert!(verbose.verbose);

        assert!(
            Cli::try_parse_from(["cakwe", "-q", "image", "ls"]).is_err(),
            "the quiet flag must not parse"
        );
        Ok(())
    }

    #[test]
    fn parses_a_completions_command() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from(["cakwe", "completions", "bash"])?;
        assert_eq!(
            cli.command,
            Command::Completions {
                shell: clap_complete::Shell::Bash
            }
        );
        assert!(Cli::try_parse_from(["cakwe", "completions", "unknownshell"]).is_err());
        assert!(Cli::try_parse_from(["cakwe", "completions"]).is_err());
        Ok(())
    }

    #[test]
    fn version_flags_are_clap_display_version_requests() -> Result<(), clap::Error> {
        for values in [&["cakwe", "-V"][..], &["cakwe", "--version"][..]] {
            let Err(error) = Cli::try_parse_from(values) else {
                return Err(clap::Error::raw(
                    clap::error::ErrorKind::WrongNumberOfValues,
                    "the version flags must stop parsing as a display version request",
                ));
            };
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::DisplayVersion,
                "the flag must be a clap display version request: {values:?}"
            );
        }

        let subcommand = Cli::try_parse_from(["cakwe", "version"])?;
        assert_eq!(subcommand.command, Command::Version);
        Ok(())
    }

    #[test]
    fn timeout_values_use_seconds_minutes_and_hours() {
        for (text, seconds) in [("45s", 45), ("5m", 300), ("1h", 3600)] {
            let parsed = parse_timeout(text);
            assert!(
                matches!(parsed, Ok(duration) if duration == Duration::from_secs(seconds)),
                "the timeout must parse: {text}"
            );
        }
        for text in ["300", "5x", "0s", "-5s", "1.5h"] {
            assert!(
                parse_timeout(text).is_err(),
                "the timeout must fail: {text}"
            );
        }
    }

    #[test]
    fn timeout_errors_use_typed_messages() -> Result<(), Box<dyn std::error::Error>> {
        let invalid = parse_timeout("later")
            .err()
            .ok_or("the invalid timeout must fail")?;
        assert!(
            matches!(
                &invalid,
                crate::error::Error::Config(crate::config::Error::Config(
                    crate::config::ConfigError::InvalidTimeout(_)
                ))
            ),
            "the error must be a typed config timeout error: {invalid}"
        );
        assert_eq!(
            invalid.to_string(),
            "`later` is not a valid timeout. Use a value such as `300s`, `5m`, or `1h`."
        );

        let zero = parse_timeout("0s")
            .err()
            .ok_or("the zero timeout must fail")?;
        assert!(
            matches!(&zero, crate::error::Error::ZeroTimeout(_)),
            "the error must be a typed zero timeout error: {zero}"
        );
        assert_eq!(
            zero.to_string(),
            "`0s` is not a valid timeout. Use a timeout greater than zero."
        );
        Ok(())
    }
}
