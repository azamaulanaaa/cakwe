//! Configuration for one job VM.

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::console::Console;
use crate::control::Control;
use crate::disk::DiskAttachment;

/// A result with [`ConfigError`] as the error type.
pub(crate) type Result<T> = std::result::Result<T, ConfigError>;

/// An error from VM configuration validation.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// The root disk path does not name a regular file.
    #[error("the root disk `{0}` does not exist or is not a regular file")]
    MissingRootDisk(PathBuf),
    /// A path is not valid UTF-8.
    #[error("the path is not valid UTF-8: `{0}`")]
    NonUtf8Path(PathBuf),
    /// The number of vCPUs is zero.
    #[error("the number of vCPUs is zero, but it must be greater than zero")]
    InvalidVcpus,
    /// The guest memory is zero.
    #[error("the guest memory is zero, but it must be greater than zero")]
    InvalidMemory,
    /// The idle command is empty.
    #[error("the idle command is empty")]
    EmptyIdle,
    /// The control endpoint is not set.
    #[error("the control endpoint is not set")]
    MissingControl,
    /// A disk id is empty.
    #[error("the disk id is empty")]
    DiskIdEmpty,
    /// A disk id names the root disk.
    #[error("the disk id `vda` names the root disk")]
    DiskIdIsRoot,
    /// A disk id is a duplicate.
    #[error("the VM configuration uses the duplicate disk id `{id}`")]
    DuplicateDiskId {
        /// The repeated disk id.
        id: String,
    },
    /// A disk path does not name a regular file.
    #[error("the disk path `{}` does not exist or is not a regular file", path.display())]
    MissingDisk {
        /// The disk path.
        path: PathBuf,
    },
    /// A timeout does not fit in the API or in an instant.
    #[error("the timeout is too large: {} ms", .0.as_millis())]
    InvalidTimeout(Duration),
    /// The control socket path is too long for the host socket address.
    #[error("the control socket path `{0}` exceeds the host address limit")]
    InvalidControlPath(PathBuf),
}

impl ConfigError {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingRootDisk(_) => "vm.missing_root_disk",
            Self::NonUtf8Path(_) => "vm.non_utf8_path",
            Self::InvalidVcpus => "vm.invalid_vcpus",
            Self::InvalidMemory => "vm.invalid_memory",
            Self::EmptyIdle => "vm.empty_idle",
            Self::MissingControl => "vm.missing_control",
            Self::DiskIdEmpty => "vm.disk_id_empty",
            Self::DiskIdIsRoot => "vm.disk_id_is_root",
            Self::DuplicateDiskId { .. } => "vm.duplicate_disk_id",
            Self::MissingDisk { .. } => "vm.missing_disk",
            Self::InvalidTimeout(_) => "vm.invalid_timeout",
            Self::InvalidControlPath(_) => "vm.invalid_control_path",
        }
    }

    /// Return the process exit code for this error.
    ///
    /// Configuration errors use code 2. The missing root disk and
    /// non-UTF8 path errors use code 1.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::MissingRootDisk(_) | Self::NonUtf8Path(_) => 1,
            Self::InvalidVcpus
            | Self::InvalidMemory
            | Self::EmptyIdle
            | Self::MissingControl
            | Self::DiskIdEmpty
            | Self::DiskIdIsRoot
            | Self::DuplicateDiskId { .. }
            | Self::MissingDisk { .. }
            | Self::InvalidTimeout(_)
            | Self::InvalidControlPath(_) => 2,
        }
    }
}

/// The default idle command.
///
/// The shell replaces itself with `sleep`, so `SIGTERM` reaches the process
/// that is actually running. A `trap` around a foreground `sleep` would defer
/// the trap until the sleep returns and make a graceful stop impossible.
const DEFAULT_IDLE: &[&str] = &["/bin/sh", "-c", "exec sleep 3600"];

/// Guest network access at VM boot.
///
/// The default is [`Network::Enabled`]. A VM reads the value at boot.
/// Code cannot change the value for a running VM. An enabled VM gets
/// a virtio-net device through the guest network proxy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Network {
    /// Guest network access is enabled.
    #[default]
    Enabled,
    /// Guest network access is disabled.
    Disabled,
}

impl Network {
    /// Return `true` when guest network access is enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        matches!(self, Self::Enabled)
    }

    /// Return the setting for one enabled flag.
    ///
    /// The function converts a wire or file flag to the enum.
    /// Builders take the enum. The flag form stays at the edge.
    pub const fn from_enabled(enabled: bool) -> Self {
        if enabled {
            Self::Enabled
        } else {
            Self::Disabled
        }
    }
}

/// The largest socket path length in bytes for the host socket address.
///
/// The host AF_UNIX address holds at most 107 path bytes plus the
/// terminating null byte on Unix hosts and on Windows. Both socket
/// path checks in this crate share the limit so the two cannot drift.
pub(crate) const MAX_SOCKET_PATH_BYTES: usize = 107;

/// Configuration for one job VM.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VmConfig {
    pub(crate) root_disk: PathBuf,
    pub(crate) control: Control,
    pub(crate) vcpus: u8,
    pub(crate) memory_mib: u32,
    pub(crate) control_timeout: Duration,
    pub(crate) shutdown_timeout: Duration,
    pub(crate) idle: Vec<String>,
    pub(crate) network: Network,
    pub(crate) console: Console,
    pub(crate) disks: Vec<DiskAttachment>,
    #[serde(default)]
    pub(crate) dns_servers: Vec<IpAddr>,
    /// The guest network proxy binary for the supervisor to spawn.
    ///
    /// The supervisor reads the value at VM start. It spawns the proxy
    /// only when guest network access is enabled.
    #[serde(default)]
    pub(crate) network_proxy: Option<PathBuf>,
    /// The network proxy socket for the worker.
    ///
    /// The supervisor sets the value after it spawns the proxy. The
    /// worker attaches a virtio-net device backed by the socket.
    #[serde(default)]
    pub(crate) network_socket: Option<PathBuf>,
    /// Extra directories for the worker's dynamic-loader search path.
    #[serde(default)]
    pub(crate) library_dirs: Vec<PathBuf>,
}

impl VmConfig {
    /// Return the console configuration.
    #[must_use]
    pub fn console(&self) -> &Console {
        &self.console
    }

    /// Return the attached disks.
    #[must_use]
    pub fn disks(&self) -> &[DiskAttachment] {
        &self.disks
    }

    /// Check the configuration structure.
    ///
    /// The check does not touch the filesystem. File checks stay in
    /// [`validate`](Self::validate).
    pub(crate) fn validate_structure(&self) -> Result<()> {
        if self.vcpus == 0 {
            return Err(ConfigError::InvalidVcpus);
        }
        if self.memory_mib == 0 {
            return Err(ConfigError::InvalidMemory);
        }
        if self.idle.is_empty() {
            return Err(ConfigError::EmptyIdle);
        }
        if Instant::now().checked_add(self.shutdown_timeout).is_none() {
            return Err(ConfigError::InvalidTimeout(self.shutdown_timeout));
        }

        // The host AF_UNIX address (`sun_path`) holds at most 107 path
        // bytes on Unix hosts and on Windows. libkrun truncates longer
        // Windows paths instead of failing, so reject them here where
        // the caller can still pick a shorter socket path.
        if let Control::UnixSocket(path) = &self.control
            && path
                .to_str()
                .is_some_and(|path| path.len() > MAX_SOCKET_PATH_BYTES)
        {
            return Err(ConfigError::InvalidControlPath(path.clone()));
        }

        let mut ids = std::collections::BTreeSet::new();
        for disk in &self.disks {
            if disk.id().is_empty() {
                return Err(ConfigError::DiskIdEmpty);
            }
            if disk.id() == "vda" {
                return Err(ConfigError::DiskIdIsRoot);
            }
            if !ids.insert(disk.id()) {
                return Err(ConfigError::DuplicateDiskId {
                    id: disk.id().to_owned(),
                });
            }
        }

        Ok(())
    }

    /// Check the full configuration before starting a worker.
    pub(crate) fn validate(&self) -> Result<()> {
        self.validate_structure()?;
        if !self.root_disk.is_file() {
            return Err(ConfigError::MissingRootDisk(self.root_disk.clone()));
        }
        for disk in &self.disks {
            if !disk.path().is_file() {
                return Err(ConfigError::MissingDisk {
                    path: disk.path().to_owned(),
                });
            }
        }

        Ok(())
    }
}

impl VmBuilder {
    /// Create a builder for `root_disk`.
    pub fn new(root_disk: impl Into<PathBuf>) -> Self {
        Self {
            root_disk: root_disk.into(),
            control: None,
            vcpus: 2,
            memory_mib: 2048,
            control_timeout: Duration::from_secs(30),
            shutdown_timeout: Duration::from_secs(10),
            idle: DEFAULT_IDLE.iter().map(|arg| (*arg).to_owned()).collect(),
            network: Network::Enabled,
            console: Console::new(),
            disks: Vec::new(),
            dns_servers: Vec::new(),
            network_proxy: None,
            library_dirs: Vec::new(),
        }
    }
}

impl VmConfig {
    /// Return the control endpoint.
    #[must_use]
    pub fn control(&self) -> &Control {
        &self.control
    }

    /// Return `true` when the worker enables guest network access at VM boot.
    #[must_use]
    pub fn network_enabled(&self) -> bool {
        self.network.is_enabled()
    }

    /// Return the number of vCPUs in the configuration.
    #[must_use]
    pub fn vcpus(&self) -> u8 {
        self.vcpus
    }

    /// Return the guest memory in MiB in the configuration.
    #[must_use]
    pub fn memory_mib(&self) -> u32 {
        self.memory_mib
    }

    /// Return the DNS servers for the guest resolver.
    #[must_use]
    pub fn dns_servers(&self) -> &[IpAddr] {
        &self.dns_servers
    }

    /// Return the extra directories for the worker's loader search path.
    #[must_use]
    pub fn library_dirs(&self) -> &[PathBuf] {
        &self.library_dirs
    }
}

/// Builds a [`crate::Vm`] or its [`VmConfig`].
///
/// Each setter consumes the builder and returns it. The last call
/// to one setter wins. [`VmBuilder::build`] consumes the builder.
/// A builder cannot build twice.
#[derive(Clone, Debug)]
pub struct VmBuilder {
    root_disk: PathBuf,
    control: Option<Control>,
    vcpus: u8,
    memory_mib: u32,
    control_timeout: Duration,
    shutdown_timeout: Duration,
    idle: Vec<String>,
    network: Network,
    console: Console,
    disks: Vec<DiskAttachment>,
    dns_servers: Vec<IpAddr>,
    network_proxy: Option<PathBuf>,
    library_dirs: Vec<PathBuf>,
}

impl VmBuilder {
    /// Set the host control endpoint.
    pub fn control(mut self, control: Control) -> Self {
        self.control = Some(control);
        self
    }

    /// Set the number of vCPUs.
    pub fn vcpus(mut self, vcpus: u8) -> Self {
        self.vcpus = vcpus;
        self
    }

    /// Set the guest memory in MiB.
    pub fn memory_mib(mut self, memory_mib: u32) -> Self {
        self.memory_mib = memory_mib;
        self
    }

    /// Set how long to wait for the guest control endpoint.
    pub fn control_timeout(mut self, timeout: Duration) -> Self {
        self.control_timeout = timeout;
        self
    }

    /// Set how long to wait for a graceful stop before killing the worker.
    pub fn shutdown_timeout(mut self, timeout: Duration) -> Self {
        self.shutdown_timeout = timeout;
        self
    }

    /// Set the idle workload that keeps the guest alive.
    pub fn idle(mut self, argv: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.idle = argv.into_iter().map(Into::into).collect();
        self
    }

    /// Set guest network access at VM boot.
    ///
    /// The supervisor spawns the network proxy from
    /// [`Self::network_proxy`] and the worker attaches a virtio-net device.
    /// The default is [`Network::Enabled`]. The last call wins.
    /// The worker reads this value at VM boot. Code cannot change this
    /// value for a running VM.
    pub fn network(mut self, network: Network) -> Self {
        self.network = network;
        self
    }

    /// Set the DNS servers for the guest resolver.
    ///
    /// The worker reads this value at VM boot. The guest agent
    /// writes the servers to `/etc/resolv.conf` when the file has
    /// no content. Code cannot change this value for a running VM.
    pub fn dns_servers(mut self, servers: impl IntoIterator<Item = IpAddr>) -> Self {
        self.dns_servers = servers.into_iter().collect();
        self
    }

    /// Set the guest network proxy binary for the supervisor.
    ///
    /// The supervisor spawns the binary for each VM with guest
    /// network access enabled. The worker attaches a virtio-net
    /// device backed by the proxy. Without a value the supervisor reads
    /// `CAKWE_GVPROXY_BIN`, then a `gvproxy` binary on `PATH`.
    /// The binary is `gvproxy.exe` on Windows.
    /// The default is no value. The last call wins.
    pub fn network_proxy(mut self, binary: impl Into<PathBuf>) -> Self {
        self.network_proxy = Some(binary.into());
        self
    }

    /// Add a directory to the worker's dynamic-loader search path.
    ///
    /// The directory is prepended before the worker starts. This is the
    /// generic hook for a runtime library such as libkrunfw. Add the system
    /// default by leaving the list empty. Multiple directories are prepended
    /// in call order, so the last directory has the highest priority.
    pub fn library_dir(mut self, directory: impl Into<PathBuf>) -> Self {
        self.library_dirs.push(directory.into());
        self
    }

    /// Set the console output destinations.
    pub fn console(mut self, console: Console) -> Self {
        self.console = console;
        self
    }

    /// Attach one qcow2 block device.
    pub fn disk(mut self, disk: DiskAttachment) -> Self {
        self.disks.push(disk);
        self
    }

    /// Attach several qcow2 block devices.
    pub fn disks(mut self, disks: impl IntoIterator<Item = DiskAttachment>) -> Self {
        self.disks.extend(disks);
        self
    }

    /// Build the configuration.
    ///
    /// The control endpoint is required.
    /// # Errors
    ///
    /// Returns [`crate::ConfigError::MissingControl`] when no control endpoint is set.
    /// Returns [`crate::ConfigError::InvalidVcpus`] when the vCPU count is zero.
    /// Returns [`crate::ConfigError::InvalidMemory`] when the memory is zero.
    /// Returns [`crate::ConfigError::EmptyIdle`] when the idle command is empty.
    /// Returns [`crate::ConfigError::InvalidTimeout`] when a timeout is too large.
    /// Returns disk id errors when an attachment id is not valid.
    pub fn build(self) -> Result<VmConfig> {
        let Self {
            root_disk,
            control,
            vcpus,
            memory_mib,
            control_timeout,
            shutdown_timeout,
            idle,
            network,
            console,
            disks,
            dns_servers,
            network_proxy,
            library_dirs,
        } = self;
        let control = control.ok_or(ConfigError::MissingControl)?;

        let config = VmConfig {
            root_disk,
            control,
            vcpus,
            memory_mib,
            control_timeout,
            shutdown_timeout,
            idle,
            network,
            console,
            disks,
            dns_servers,
            network_proxy,
            network_socket: None,
            library_dirs,
        };
        config.validate_structure()?;
        Ok(config)
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    assert_send_sync::<VmBuilder>();
    assert_send_sync::<VmConfig>();
    assert_send_sync::<Network>();
};
#[cfg(test)]
mod tests {
    use super::*;
    use crate::console::ConsoleOutput;

    #[test]
    fn builder_requires_a_control_endpoint() {
        let result = VmBuilder::new("/missing/job.qcow2").build();
        assert!(matches!(result, Err(ConfigError::MissingControl)));
    }

    #[test]
    fn the_builder_rejects_zero_vcpus() {
        let result = VmBuilder::new("/missing/job.qcow2")
            .control(Control::unix_socket("/tmp/cakwe.sock"))
            .vcpus(0)
            .build();
        assert!(matches!(result, Err(ConfigError::InvalidVcpus)));
    }

    #[test]
    fn builder_accepts_a_control_endpoint() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let config = VmBuilder::new("/missing/job.qcow2")
            .control(Control::unix_socket("/tmp/cakwe.sock"))
            .build()?;
        assert_eq!(
            config.control(),
            &Control::UnixSocket(PathBuf::from("/tmp/cakwe.sock"))
        );
        Ok(())
    }

    #[test]
    fn includes_console_configuration() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let file = tempfile::NamedTempFile::new()?;
        let console = Console::new().stdout(ConsoleOutput::Null);
        let config = VmBuilder::new(file.path())
            .control(Control::unix_socket("/tmp/cakwe.sock"))
            .console(console)
            .build()?;

        assert!(matches!(
            config.console().stdout_output(),
            ConsoleOutput::Null
        ));
        Ok(())
    }

    #[test]
    fn includes_library_directories() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let config = VmBuilder::new("/missing/job.qcow2")
            .control(Control::unix_socket("/tmp/cakwe.sock"))
            .library_dir("/tmp/cakwe-lib")
            .build()?;
        assert_eq!(config.library_dirs(), [PathBuf::from("/tmp/cakwe-lib")]);
        Ok(())
    }

    #[test]
    fn validates_disk_attachments() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::NamedTempFile::new()?;
        let disk = tempfile::NamedTempFile::new()?;
        let config = VmBuilder::new(root.path())
            .control(Control::unix_socket("/tmp/cakwe.sock"))
            .disk(DiskAttachment::new("vdb", disk.path()))
            .build()?;

        config.validate()?;
        Ok(())
    }

    #[test]
    fn rejects_the_root_device_as_an_attachment()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::NamedTempFile::new()?;
        let disk = tempfile::NamedTempFile::new()?;
        let result = VmBuilder::new(root.path())
            .control(Control::unix_socket("/tmp/cakwe.sock"))
            .disk(DiskAttachment::new("vda", disk.path()))
            .build();

        assert!(matches!(result, Err(ConfigError::DiskIdIsRoot)));
        Ok(())
    }

    #[test]
    fn rejects_a_missing_root_disk() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let config = VmBuilder::new("/missing/job.qcow2")
            .control(Control::unix_socket("/tmp/cakwe.sock"))
            .build()?;
        assert!(matches!(
            config.validate(),
            Err(ConfigError::MissingRootDisk(_))
        ));
        Ok(())
    }

    #[test]
    fn rejects_zero_vcpus() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let file = tempfile::NamedTempFile::new()?;
        let result = VmBuilder::new(file.path())
            .control(Control::unix_socket("/tmp/cakwe.sock"))
            .vcpus(0)
            .build();
        assert!(matches!(result, Err(ConfigError::InvalidVcpus)));
        Ok(())
    }

    #[test]
    fn rejects_a_shutdown_timeout_that_overflows_an_instant()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let file = tempfile::NamedTempFile::new()?;
        let result = VmBuilder::new(file.path())
            .control(Control::unix_socket("/tmp/cakwe.sock"))
            .shutdown_timeout(Duration::MAX)
            .build();
        assert!(matches!(result, Err(ConfigError::InvalidTimeout(_))));
        Ok(())
    }

    #[test]
    fn rejects_an_empty_idle_command() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let file = tempfile::NamedTempFile::new()?;
        let result = VmBuilder::new(file.path())
            .control(Control::unix_socket("/tmp/cakwe.sock"))
            .idle(Vec::<String>::new())
            .build();
        assert!(matches!(result, Err(ConfigError::EmptyIdle)));
        Ok(())
    }

    #[test]
    fn round_trips_through_the_worker_config() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let file = tempfile::NamedTempFile::new()?;
        let disk = tempfile::NamedTempFile::new()?;
        let config = VmBuilder::new(file.path())
            .control(Control::unix_socket("/tmp/cakwe.sock"))
            .shutdown_timeout(Duration::from_secs(3))
            .disk(DiskAttachment::new("vdb", disk.path()))
            .build()?;

        let json = serde_json::to_vec(&config)?;
        let decoded: VmConfig = serde_json::from_slice(&json)?;

        assert_eq!(decoded.control(), config.control());
        assert_eq!(decoded.shutdown_timeout, config.shutdown_timeout);
        assert_eq!(decoded.disks[0].id(), "vdb");
        Ok(())
    }

    #[test]
    fn network_proxy_fields_round_trip_through_the_worker_config()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let file = tempfile::NamedTempFile::new()?;
        let config = VmBuilder::new(file.path())
            .control(Control::unix_socket("/tmp/cakwe.sock"))
            .network_proxy("/opt/gvproxy")
            .build()?;

        let json = serde_json::to_vec(&config)?;
        let decoded: VmConfig = serde_json::from_slice(&json)?;

        assert_eq!(
            decoded.network_proxy.as_deref(),
            Some(std::path::Path::new("/opt/gvproxy")),
            "the proxy binary must reach the worker config"
        );
        assert_eq!(decoded.network_socket, None, "the socket starts unset");
        Ok(())
    }

    #[test]
    fn rejects_an_overlong_control_socket_path() {
        let long = format!("/{}.sock", "x".repeat(108));
        let result = VmBuilder::new("/missing/job.qcow2")
            .control(Control::unix_socket(long))
            .build();
        assert!(
            matches!(result, Err(ConfigError::InvalidControlPath(_))),
            "a 108+ byte socket path must be rejected"
        );
    }

    #[test]
    fn network_is_enabled_by_default() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let config = VmBuilder::new("/missing/job.qcow2")
            .control(Control::unix_socket("/tmp/cakwe.sock"))
            .build()?;
        assert!(config.network_enabled());
        Ok(())
    }

    #[test]
    fn network_proxy_is_unset_by_default() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let config = VmBuilder::new("/missing/job.qcow2")
            .control(Control::unix_socket("/tmp/cakwe.sock"))
            .build()?;
        assert_eq!(config.network_proxy, None, "the proxy binary starts unset");
        Ok(())
    }

    #[test]
    fn network_proxy_last_call_wins() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let config = VmBuilder::new("/missing/job.qcow2")
            .control(Control::unix_socket("/tmp/cakwe.sock"))
            .network_proxy("/first/gvproxy")
            .network_proxy("/second/gvproxy")
            .build()?;
        assert_eq!(
            config.network_proxy.as_deref(),
            Some(std::path::Path::new("/second/gvproxy")),
            "the last proxy binary must win"
        );
        Ok(())
    }

    #[test]
    fn network_last_call_wins() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let config = VmBuilder::new("/missing/job.qcow2")
            .control(Control::unix_socket("/tmp/cakwe.sock"))
            .network(Network::Disabled)
            .network(Network::Enabled)
            .build()?;

        assert!(config.network_enabled());
        Ok(())
    }

    #[test]
    fn disabled_network_round_trips_through_the_worker_config()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let config = VmBuilder::new("/missing/job.qcow2")
            .control(Control::unix_socket("/tmp/cakwe.sock"))
            .network(Network::Disabled)
            .build()?;

        let json = serde_json::to_vec(&config)?;
        let decoded: VmConfig = serde_json::from_slice(&json)?;

        assert!(!decoded.network_enabled());
        Ok(())
    }

    #[test]
    fn dns_servers_round_trip_through_the_worker_config()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let file = tempfile::NamedTempFile::new()?;
        let dns: Vec<IpAddr> = ["100.96.0.1", "2001:4860:4860::8888"]
            .iter()
            .map(|text| text.parse())
            .collect::<std::result::Result<_, _>>()?;
        let config = VmBuilder::new(file.path())
            .control(Control::unix_socket("/tmp/cakwe.sock"))
            .dns_servers(dns.iter().copied())
            .build()?;

        let json = serde_json::to_vec(&config)?;
        let decoded: VmConfig = serde_json::from_slice(&json)?;

        assert_eq!(decoded.dns_servers(), dns.as_slice());
        Ok(())
    }
}

#[cfg(test)]
mod error_tests {
    use std::collections::BTreeSet;
    use std::time::Duration;

    use super::ConfigError;

    fn all_errors() -> Vec<ConfigError> {
        vec![
            ConfigError::MissingRootDisk(std::path::PathBuf::from("disk")),
            ConfigError::NonUtf8Path(std::path::PathBuf::from("path")),
            ConfigError::InvalidVcpus,
            ConfigError::InvalidMemory,
            ConfigError::EmptyIdle,
            ConfigError::MissingControl,
            ConfigError::DiskIdEmpty,
            ConfigError::DiskIdIsRoot,
            ConfigError::DuplicateDiskId {
                id: "vdb".to_owned(),
            },
            ConfigError::MissingDisk {
                path: std::path::PathBuf::from("disk"),
            },
            ConfigError::InvalidTimeout(Duration::from_secs(1)),
            ConfigError::InvalidControlPath(std::path::PathBuf::from("control.sock")),
        ]
    }

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<ConfigError>();
    }

    #[test]
    fn codes_are_unique() {
        let errors = all_errors();
        assert_eq!(errors.len(), 12);
        let codes: BTreeSet<_> = errors.iter().map(ConfigError::code).collect();
        assert_eq!(codes.len(), errors.len());
    }

    #[test]
    fn messages_have_no_semicolon_or_trailing_period() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
            assert!(
                !message.ends_with('.'),
                "the message must contain no trailing period: {message}"
            );
        }
    }

    #[test]
    fn duplicate_disk_id_states_the_problem() {
        let error = ConfigError::DuplicateDiskId {
            id: "vdb".to_owned(),
        };
        assert_eq!(
            error.to_string(),
            "the VM configuration uses the duplicate disk id `vdb`"
        );
        assert_eq!(error.code(), "vm.duplicate_disk_id");
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn invalid_timeout_states_the_limit() {
        let error = ConfigError::InvalidTimeout(Duration::from_millis(u64::from(u32::MAX) + 1));
        assert!(error.to_string().contains("4294967296"));
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn exit_codes_match_the_old_table() {
        let expected = [
            (
                ConfigError::MissingRootDisk(std::path::PathBuf::from("disk")),
                1,
            ),
            (
                ConfigError::NonUtf8Path(std::path::PathBuf::from("path")),
                1,
            ),
            (ConfigError::InvalidVcpus, 2),
            (ConfigError::InvalidMemory, 2),
            (ConfigError::EmptyIdle, 2),
            (ConfigError::MissingControl, 2),
            (ConfigError::DiskIdEmpty, 2),
            (ConfigError::DiskIdIsRoot, 2),
            (
                ConfigError::DuplicateDiskId {
                    id: "vdb".to_owned(),
                },
                2,
            ),
            (
                ConfigError::MissingDisk {
                    path: std::path::PathBuf::from("disk"),
                },
                2,
            ),
            (ConfigError::InvalidTimeout(Duration::from_secs(1)), 2),
            (
                ConfigError::InvalidControlPath(std::path::PathBuf::from("control.sock")),
                2,
            ),
        ];
        for (error, exit_code) in expected {
            assert_eq!(error.exit_code(), exit_code, "wrong exit code for {error}");
        }
    }
}
