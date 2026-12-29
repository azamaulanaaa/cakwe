//! Measured VM data from the guest agent.
//!
//! The `GuestSnapshot`, `CpuSnapshot`, `NetInterfaceSnapshot`, `DiskSnapshot`,
//! `MountSnapshot`, `CgroupSnapshot`, `VmAllocation`, `VmMonitorSample`,
//! `MountUsage`, `StepReport`, `MountStepReport`, `JobReport`,
//! `HostDiskUsage`, `BootPhaseReport`, and `BootReport` structs are
//! deliberate data records and expose public fields.
//!
//! The accumulator stores data only.
//! The accumulator prints nothing.
//! The caller prints the data or uses the data in code.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// One guest monitor snapshot from the agent JSON output.
///
/// The host sets the receipt time. The host does not trust the guest clock
/// for elapsed time.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GuestSnapshot {
    /// The clock ticks per second in the guest.
    #[serde(default)]
    pub ticks_per_second: u64,
    /// The guest uptime in seconds.
    #[serde(default)]
    pub uptime_secs: u64,
    /// The load averages for one, five, and fifteen minutes.
    #[serde(default)]
    pub load_avg: [f64; 3],
    /// The total RAM in bytes.
    #[serde(default)]
    pub mem_total_bytes: u64,
    /// The free RAM in bytes.
    #[serde(default)]
    pub mem_free_bytes: u64,
    /// The available RAM in bytes. The value is `None` when the guest omits it.
    #[serde(default)]
    pub mem_available_bytes: Option<u64>,
    /// The CPU counters from the proc file.
    #[serde(default)]
    pub cpu: CpuSnapshot,
    /// The network counters per interface.
    #[serde(default)]
    pub net: Vec<NetInterfaceSnapshot>,
    /// The disk counters per virtual disk.
    #[serde(default)]
    pub disks: Vec<DiskSnapshot>,
    /// The mount usage per path.
    #[serde(default)]
    pub mounts: Vec<MountSnapshot>,
    /// The optional cgroup v2 values.
    #[serde(default)]
    pub cgroup: CgroupSnapshot,
}

impl GuestSnapshot {
    /// Return the RAM that the guest uses in bytes.
    ///
    /// RAM used equals total minus MemAvailable.
    /// RAM used equals total minus free when MemAvailable is missing.
    pub fn ram_used_bytes(&self) -> u64 {
        match self.mem_available_bytes {
            Some(available) => self.mem_total_bytes.saturating_sub(available),
            None => self.mem_total_bytes.saturating_sub(self.mem_free_bytes),
        }
    }

    /// Return the total received bytes over all interfaces.
    pub fn net_rx_total_bytes(&self) -> u64 {
        self.net
            .iter()
            .fold(0_u64, |total, entry| total.saturating_add(entry.rx_bytes))
    }

    /// Return the total sent bytes over all interfaces.
    pub fn net_tx_total_bytes(&self) -> u64 {
        self.net
            .iter()
            .fold(0_u64, |total, entry| total.saturating_add(entry.tx_bytes))
    }

    /// Return the total bytes that the guest read from disks.
    ///
    /// One sector holds 512 bytes.
    pub fn disk_read_total_bytes(&self) -> u64 {
        self.disks.iter().fold(0_u64, |total, entry| {
            total.saturating_add(entry.sectors_read.saturating_mul(SECTOR_BYTES))
        })
    }

    /// Return the total bytes that the guest wrote to disks.
    ///
    /// One sector holds 512 bytes.
    pub fn disk_written_total_bytes(&self) -> u64 {
        self.disks.iter().fold(0_u64, |total, entry| {
            total.saturating_add(entry.sectors_written.saturating_mul(SECTOR_BYTES))
        })
    }
}

/// The CPU tick counters from one guest snapshot.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CpuSnapshot {
    /// The sum of all tick fields on the aggregate line.
    #[serde(default)]
    pub total_ticks: u64,
    /// The sum of all tick fields minus idle and iowait on the aggregate line.
    #[serde(default)]
    pub busy_ticks: u64,
    /// The total ticks per CPU, in CPU order.
    #[serde(default)]
    pub per_cpu_total_ticks: Vec<u64>,
    /// The busy ticks per CPU, in CPU order.
    #[serde(default)]
    pub per_cpu_busy_ticks: Vec<u64>,
}

/// The network counters for one interface.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct NetInterfaceSnapshot {
    /// The interface name.
    #[serde(default)]
    pub name: String,
    /// The received bytes.
    #[serde(default)]
    pub rx_bytes: u64,
    /// The received packets.
    #[serde(default)]
    pub rx_packets: u64,
    /// The receive errors.
    #[serde(default)]
    pub rx_errors: u64,
    /// The receive drops.
    #[serde(default)]
    pub rx_drops: u64,
    /// The sent bytes.
    #[serde(default)]
    pub tx_bytes: u64,
    /// The sent packets.
    #[serde(default)]
    pub tx_packets: u64,
    /// The send errors.
    #[serde(default)]
    pub tx_errors: u64,
    /// The send drops.
    #[serde(default)]
    pub tx_drops: u64,
}

/// The disk counters for one virtual disk.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DiskSnapshot {
    /// The device name, for example `vdb`.
    #[serde(default)]
    pub name: String,
    /// The reads that completed.
    #[serde(default)]
    pub reads_completed: u64,
    /// The sectors that the guest read.
    #[serde(default)]
    pub sectors_read: u64,
    /// The writes that completed.
    #[serde(default)]
    pub writes_completed: u64,
    /// The sectors that the guest wrote.
    #[serde(default)]
    pub sectors_written: u64,
}

/// The usage of one mount path.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct MountSnapshot {
    /// The mount path inside the guest.
    #[serde(default)]
    pub path: String,
    /// The block size in bytes.
    #[serde(default)]
    pub block_size_bytes: u64,
    /// The total bytes on the mount.
    #[serde(default)]
    pub total_bytes: u64,
    /// The free bytes on the mount.
    #[serde(default)]
    pub free_bytes: u64,
    /// The bytes that an unprivileged user can use.
    #[serde(default)]
    pub available_bytes: u64,
    /// The total files on the mount.
    #[serde(default)]
    pub total_files: u64,
    /// The free files on the mount.
    #[serde(default)]
    pub free_files: u64,
}

/// The optional cgroup v2 values from one guest snapshot.
///
/// A missing file gives a `None` value.
/// The peak values count from the session reset.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CgroupSnapshot {
    /// The current memory use in bytes.
    #[serde(default)]
    pub memory_current_bytes: Option<u64>,
    /// The peak memory use in bytes since the session reset.
    #[serde(default)]
    pub memory_peak_bytes: Option<u64>,
    /// The CPU usage in microseconds.
    #[serde(default)]
    pub cpu_usage_usec: Option<u64>,
    /// The sum of read bytes over all io cgroup lines.
    #[serde(default)]
    pub io_read_bytes: Option<u64>,
    /// The sum of written bytes over all io cgroup lines.
    #[serde(default)]
    pub io_written_bytes: Option<u64>,
}

/// The VM allocation that the session knows at boot.
///
/// A field is `None` when the session does not know the value.
/// The monitor reports no RAM percent then.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct VmAllocation {
    /// The number of vCPUs in the allocation.
    pub vcpus: Option<u64>,
    /// The allocated RAM in bytes.
    pub memory_bytes: Option<u64>,
}

/// One realtime monitor sample.
///
/// The values compare against the previous sample.
/// The rate values use the time between the two receipt times.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct VmMonitorSample {
    /// The host receipt time of the guest snapshot.
    pub received_at: Instant,
    /// The name of the current step. The value is `None` outside a step.
    pub step_name: Option<String>,
    /// The elapsed time in the current step.
    pub elapsed_in_step: Duration,
    /// The elapsed time in the job.
    pub elapsed_in_job: Duration,
    /// The CPU percent since the previous sample.
    ///
    /// The percent comes from counter deltas only.
    /// The value 100.0 means all guest CPUs were busy.
    pub cpu_percent: f64,
    /// The busy CPU time since the previous sample.
    pub cpu_seconds_since_previous: Duration,
    /// The RAM used at this sample in bytes.
    pub ram_used_bytes: u64,
    /// The allocated RAM in bytes. The value is `None` when the session does not know it.
    pub ram_alloc_bytes: Option<u64>,
    /// The RAM percent of the allocation. The value is `None` without an allocation.
    pub ram_percent: Option<f64>,
    /// The peak RAM in bytes over all samples so far.
    pub ram_peak_bytes: u64,
    /// The total received bytes over all interfaces.
    pub net_rx_total_bytes: u64,
    /// The total sent bytes over all interfaces.
    pub net_tx_total_bytes: u64,
    /// The received bytes per second since the previous sample.
    pub net_rx_bytes_per_second: f64,
    /// The sent bytes per second since the previous sample.
    pub net_tx_bytes_per_second: f64,
    /// The total bytes that the guest read from disks.
    pub disk_read_total_bytes: u64,
    /// The total bytes that the guest wrote to disks.
    pub disk_written_total_bytes: u64,
    /// The read bytes per second since the previous sample.
    pub disk_read_bytes_per_second: f64,
    /// The written bytes per second since the previous sample.
    pub disk_written_bytes_per_second: f64,
    /// The mount usage at this sample.
    pub mounts: Vec<MountUsage>,
}

impl Default for VmMonitorSample {
    /// Return a zero sample with the current receipt time.
    fn default() -> Self {
        Self {
            received_at: Instant::now(),
            step_name: None,
            elapsed_in_step: Duration::ZERO,
            elapsed_in_job: Duration::ZERO,
            cpu_percent: 0.0,
            cpu_seconds_since_previous: Duration::ZERO,
            ram_used_bytes: 0,
            ram_alloc_bytes: None,
            ram_percent: None,
            ram_peak_bytes: 0,
            net_rx_total_bytes: 0,
            net_tx_total_bytes: 0,
            net_rx_bytes_per_second: 0.0,
            net_tx_bytes_per_second: 0.0,
            disk_read_total_bytes: 0,
            disk_written_total_bytes: 0,
            disk_read_bytes_per_second: 0.0,
            disk_written_bytes_per_second: 0.0,
            mounts: Vec::new(),
        }
    }
}

/// The usage of one mount at one point in time.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct MountUsage {
    /// The mount path inside the guest.
    pub path: String,
    /// The total bytes on the mount.
    pub total_bytes: u64,
    /// The free bytes on the mount.
    pub free_bytes: u64,
    /// The bytes that an unprivileged user can use.
    pub available_bytes: u64,
    /// The used bytes on the mount.
    pub used_bytes: u64,
    /// The total files on the mount.
    pub total_files: u64,
    /// The free files on the mount.
    pub free_files: u64,
}

/// The measured report for one completed step.
///
/// The time taken covers the whole step call in the session.
/// The call includes the mounts and the unmounts.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct StepReport {
    /// The step name. The session uses the step name, or the program when the name is empty.
    pub step_name: String,
    /// The whole step time, mounts included.
    pub time_taken: Duration,
    /// The busy CPU time during the step.
    pub cpu_seconds: Duration,
    /// The average CPU percent during the step.
    ///
    /// The percent comes from counter deltas only.
    /// The value 100.0 means all guest CPUs were busy.
    pub cpu_percent_avg: f64,
    /// The peak CPU percent over the samples during the step.
    ///
    /// The value 100.0 means all guest CPUs were busy.
    pub cpu_peak_percent: f64,
    /// The peak RAM in bytes during the step.
    pub ram_peak_bytes: u64,
    /// The received bytes during the step.
    pub net_rx_bytes: u64,
    /// The sent bytes during the step.
    pub net_tx_bytes: u64,
    /// The bytes that the guest read during the step.
    pub disk_read_bytes: u64,
    /// The bytes that the guest wrote during the step.
    pub disk_written_bytes: u64,
    /// The per-mount usage when the guest reports mounts.
    pub mounts: Vec<MountStepReport>,
}

/// The per-mount report for one step.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct MountStepReport {
    /// The mount path inside the guest.
    pub path: String,
    /// The used bytes at the end of the step.
    pub used_bytes: u64,
    /// The peak used bytes during the step.
    pub peak_used_bytes: u64,
    /// The used bytes at the end minus the used bytes at the start.
    pub delta_used_bytes: u64,
    /// The total bytes on the mount.
    pub total_bytes: u64,
    /// The available bytes at the end of the step.
    pub available_bytes: u64,
}

/// The measured report for the whole job.
///
/// The time taken runs from VM session creation to the job_report call.
/// The `root`, `monitor`, `mounts`, and `network` boot phases also count
/// in this time. The `disk`, `vm`, and `guest` boot phases do not count
/// in this time. Do not add the boot report total to this value.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct JobReport {
    /// The time from session creation to the job_report call.
    ///
    /// The `root`, `monitor`, `mounts`, and `network` boot phases overlap
    /// this value. The `disk`, `vm`, and `guest` phases do not.
    pub time_taken: Duration,
    /// The reports of the completed steps, in order.
    pub steps: Vec<StepReport>,
    /// The total busy CPU time over the first-to-last counter delta.
    pub cpu_seconds_total: Duration,
    /// The average CPU percent over the first-to-last counter delta.
    pub cpu_percent_avg: f64,
    /// The peak CPU percent over all samples.
    ///
    /// The value 100.0 means all guest CPUs were busy.
    pub cpu_peak_percent: f64,
    /// The peak RAM in bytes over all samples.
    pub ram_peak_bytes: u64,
    /// The step name at the peak RAM sample. The value is `None` outside a step.
    pub ram_peak_step: Option<String>,
    /// The received bytes over the whole job.
    pub net_rx_bytes: u64,
    /// The sent bytes over the whole job.
    pub net_tx_bytes: u64,
    /// The received plus sent bytes over the whole job.
    pub net_total_bytes: u64,
    /// The bytes that the guest read over the whole job.
    pub disk_read_bytes: u64,
    /// The bytes that the guest wrote over the whole job.
    pub disk_written_bytes: u64,
    /// The read plus written bytes over the whole job.
    pub disk_total_bytes: u64,
    /// The mount usage at the last sample.
    pub mounts: Vec<MountUsage>,
    /// The host disk file sizes at the report time.
    pub host_disks: Vec<HostDiskUsage>,
    /// The sum of the known host disk sizes in bytes.
    pub host_total_bytes: u64,
    /// The host size change since session start in bytes.
    ///
    /// The value is `None` when no disk has a start size and an end size.
    pub host_delta_bytes: Option<i64>,
}

/// The size of one host disk file.
///
/// The delta is the end size minus the start size.
/// The delta is `None` when the start size or the end size is missing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct HostDiskUsage {
    /// The disk role. The value is `root`, `volume`, or `data`.
    pub role: String,
    /// The disk name. The root overlay uses the name `root`.
    pub name: String,
    /// The disk file name. The value holds no directory path.
    pub file_name: String,
    /// The disk file size in bytes. The value is `None` for a missing file.
    pub size_bytes: Option<u64>,
    /// The size change since session start in bytes.
    pub delta_bytes: Option<i64>,
}

/// An unknown boot phase or outcome name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootNameError {
    /// The unknown name text.
    value: String,
}

impl BootNameError {
    /// Create one error for `value`.
    fn new(value: &str) -> Self {
        Self {
            value: value.to_owned(),
        }
    }

    /// Return the unknown name text.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl std::fmt::Display for BootNameError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "unknown boot name `{}`", self.value)
    }
}

impl std::error::Error for BootNameError {}

/// One measured boot phase.
///
/// The phases have a fixed order from [`BootPhase::Disk`] to
/// [`BootPhase::Network`].
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum BootPhase {
    /// Root disk assembly and lower disk lists.
    #[default]
    Disk,
    /// Worker launch.
    Vm,
    /// Entrypoint probe wait.
    Guest,
    /// Root compose and emulation registration.
    Root,
    /// Peak reset.
    Monitor,
    /// Snapshot mounts and job volume mounts.
    Mounts,
    /// Network proxy freeze.
    Network,
}

impl BootPhase {
    /// Every boot phase in the fixed report order.
    pub const ALL: [Self; 7] = [
        Self::Disk,
        Self::Vm,
        Self::Guest,
        Self::Root,
        Self::Monitor,
        Self::Mounts,
        Self::Network,
    ];

    /// Return the lower-case wire and display name of the phase.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disk => "disk",
            Self::Vm => "vm",
            Self::Guest => "guest",
            Self::Root => "root",
            Self::Monitor => "monitor",
            Self::Mounts => "mounts",
            Self::Network => "network",
        }
    }

    /// Return the phase for a lower-case name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        name.parse().ok()
    }
}

impl FromStr for BootPhase {
    type Err = BootNameError;

    fn from_str(name: &str) -> std::result::Result<Self, Self::Err> {
        match name {
            "disk" => Ok(Self::Disk),
            "vm" => Ok(Self::Vm),
            "guest" => Ok(Self::Guest),
            "root" => Ok(Self::Root),
            "monitor" => Ok(Self::Monitor),
            "mounts" => Ok(Self::Mounts),
            "network" => Ok(Self::Network),
            _ => Err(BootNameError::new(name)),
        }
    }
}

impl std::fmt::Display for BootPhase {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The outcome of one boot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum BootOutcome {
    /// The VM session is ready.
    #[default]
    Ok,
    /// A boot phase failed.
    Failed,
    /// The caller cancelled the boot.
    Cancelled,
}

impl BootOutcome {
    /// Return the lower-case wire and display name of the outcome.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    /// Return the outcome for a lower-case name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        name.parse().ok()
    }
}

impl FromStr for BootOutcome {
    type Err = BootNameError;

    fn from_str(name: &str) -> std::result::Result<Self, Self::Err> {
        match name {
            "ok" => Ok(Self::Ok),
            "failed" => Ok(Self::Failed),
            "cancelled" => Ok(Self::Cancelled),
            _ => Err(BootNameError::new(name)),
        }
    }
}

/// One boot event for the run callback.
///
/// The callback receives [`BootEvent::Started`] before boot work starts.
/// The callback receives [`BootEvent::Report`] with the final report on
/// success, failure, and cancel.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum BootEvent {
    /// Boot work is about to start.
    Started,
    /// Boot ended with the final report.
    Report(BootReport),
}

/// The measured time of one completed boot phase.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BootPhaseReport {
    /// The completed phase.
    pub phase: BootPhase,
    /// The time spent in the completed phase.
    pub time_taken: Duration,
}

/// The measured report for one boot.
///
/// Boot starts at root disk assembly and ends when the VM session is ready.
/// The `root`, `monitor`, `mounts`, and `network` phases overlap
/// [`JobReport::time_taken`]. The `disk`, `vm`, and `guest` phases do
/// not overlap the job time.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BootReport {
    /// The boot outcome.
    pub outcome: BootOutcome,
    /// The failed or cancelled phase. The value is `None` on success.
    pub phase: Option<BootPhase>,
    /// The whole boot time.
    pub time_taken: Duration,
    /// The completed phases, in the fixed phase order.
    ///
    /// A phase that boot did not complete is absent.
    pub phases: Vec<BootPhaseReport>,
}

impl BootReport {
    /// Return the duration of one completed phase.
    #[must_use]
    pub fn phase_time(&self, phase: BootPhase) -> Option<Duration> {
        self.phases
            .iter()
            .find(|report| report.phase == phase)
            .map(|report| report.time_taken)
    }
}

/// The accumulator that measures the boot phases.
///
/// The timer stores data only. Each phase is entered before its work and
/// completed after its work. A failed or cancelled phase stays incomplete.
#[derive(Debug)]
pub(crate) struct BootTimer {
    started_at: Instant,
    phases: Vec<BootPhaseReport>,
    current: Option<BootPhase>,
    phase_started_at: Option<Instant>,
}

impl BootTimer {
    /// Create a timer that starts at `started_at`.
    pub(crate) fn new(started_at: Instant) -> Self {
        Self {
            started_at,
            phases: Vec::with_capacity(BootPhase::ALL.len()),
            current: None,
            phase_started_at: None,
        }
    }

    /// Enter `phase` at `started_at`.
    ///
    /// The caller must complete the phase before it enters the next phase.
    pub(crate) fn enter(&mut self, phase: BootPhase, started_at: Instant) {
        debug_assert!(
            self.current.is_none(),
            "boot phase {} started before the previous phase completed",
            phase
        );
        self.current = Some(phase);
        self.phase_started_at = Some(started_at);
    }

    /// Complete the current phase at `finished_at`.
    ///
    /// The call does nothing when no phase is active.
    pub(crate) fn complete(&mut self, finished_at: Instant) {
        let Some(phase) = self.current.take() else {
            return;
        };
        let Some(started_at) = self.phase_started_at.take() else {
            return;
        };
        self.phases.push(BootPhaseReport {
            phase,
            time_taken: finished_at.saturating_duration_since(started_at),
        });
    }

    /// Finish the boot with `outcome` at `now`.
    ///
    /// A successful boot completes the current phase. A failed or cancelled
    /// boot keeps the current phase incomplete and records its name.
    pub(crate) fn finish(mut self, outcome: BootOutcome, now: Instant) -> BootReport {
        let phase = if outcome == BootOutcome::Ok {
            self.complete(now);
            None
        } else {
            self.current.take()
        };
        BootReport {
            outcome,
            phase,
            time_taken: now.saturating_duration_since(self.started_at),
            phases: self.phases,
        }
    }
}

/// The bytes in one guest disk sector for diskstats counters.
const SECTOR_BYTES: u64 = 512;

/// One guest snapshot with the host receipt time.
#[derive(Clone, Debug)]
pub(crate) struct TakenSnapshot {
    /// The guest snapshot values.
    pub(crate) snapshot: GuestSnapshot,
    /// The host receipt time.
    pub(crate) received_at: Instant,
}

/// Convert busy ticks to a duration. The rate zero uses 100 ticks per second.
fn ticks_to_duration(ticks: u64, ticks_per_second: u64) -> Duration {
    let rate = if ticks_per_second == 0 {
        100
    } else {
        ticks_per_second
    };
    let nanos = u128::from(ticks) * 1_000_000_000_u128 / u128::from(rate);
    let capped = u64::try_from(nanos).unwrap_or(u64::MAX);
    Duration::from_nanos(capped)
}

/// Return the CPU percent from busy and total tick deltas.
fn percent_from_deltas(busy_delta: u64, total_delta: u64) -> f64 {
    if total_delta == 0 {
        0.0
    } else {
        busy_delta as f64 / total_delta as f64 * 100.0
    }
}

/// Return bytes per second for one delta over one elapsed duration.
fn bytes_per_second(delta: u64, elapsed: Duration) -> f64 {
    if elapsed.is_zero() {
        0.0
    } else {
        delta as f64 / elapsed.as_secs_f64()
    }
}

/// Return the peak RAM candidate from one snapshot.
///
/// The candidate is the true maximum of the sampled use and the cgroup peak.
fn ram_peak_candidate(snapshot: &GuestSnapshot) -> u64 {
    snapshot
        .ram_used_bytes()
        .max(snapshot.cgroup.memory_peak_bytes.unwrap_or(0))
}

/// Convert mount snapshots to mount usages.
fn mount_usages(snapshot: &GuestSnapshot) -> Vec<MountUsage> {
    snapshot
        .mounts
        .iter()
        .map(|mount| MountUsage {
            path: mount.path.clone(),
            total_bytes: mount.total_bytes,
            free_bytes: mount.free_bytes,
            available_bytes: mount.available_bytes,
            used_bytes: mount.total_bytes.saturating_sub(mount.free_bytes),
            total_files: mount.total_files,
            free_files: mount.free_files,
        })
        .collect()
}

/// Return the used bytes of one mount path in a snapshot.
fn mount_used(snapshot: &GuestSnapshot, path: &str) -> u64 {
    snapshot
        .mounts
        .iter()
        .find(|mount| mount.path == path)
        .map_or(0, |mount| {
            mount.total_bytes.saturating_sub(mount.free_bytes)
        })
}

/// The display identity of one sample for duplicate suppression.
///
/// The fields follow the realtime line fields in order.
pub(crate) type SampleLineKey = (String, u64, u64, Option<u64>, u64, u64, u64, u64, u64);

/// Return the display identity of `sample` at realtime line precision.
pub(crate) fn sample_line_key(sample: &VmMonitorSample) -> SampleLineKey {
    let elapsed = if sample.step_name.is_some() {
        sample.elapsed_in_step.as_secs()
    } else {
        sample.elapsed_in_job.as_secs()
    };
    (
        sample.step_name.clone().unwrap_or_default(),
        elapsed,
        (sample.cpu_percent * 10.0).round() as u64,
        sample.ram_alloc_bytes,
        sample.ram_used_bytes,
        sample.net_rx_total_bytes,
        sample.net_tx_total_bytes,
        sample.disk_read_bytes_per_second as u64,
        sample.disk_written_bytes_per_second as u64,
    )
}

/// Measure the size of one host disk file.
///
/// A missing file gives `None`.
/// A directory gives `None`.
pub(crate) fn measure_host_disk(path: &Path) -> Option<u64> {
    let metadata = std::fs::metadata(path).ok()?;
    if metadata.is_file() {
        Some(metadata.len())
    } else {
        None
    }
}

/// Return the signed byte change from `start` to `end`.
fn signed_delta(start: u64, end: u64) -> i64 {
    let delta = i128::from(end) - i128::from(start);
    i64::try_from(delta).unwrap_or(if delta < 0 { i64::MIN } else { i64::MAX })
}

/// One host disk size captured at session start.
#[derive(Clone, Debug)]
pub(crate) struct HostDiskStart {
    role: String,
    name: String,
    path: PathBuf,
    size_bytes: Option<u64>,
}

impl HostDiskStart {
    /// Capture the current size of the disk file at `path`.
    pub(crate) fn capture(role: &str, name: &str, path: &Path) -> Self {
        Self {
            role: role.to_owned(),
            name: name.to_owned(),
            path: path.to_path_buf(),
            size_bytes: measure_host_disk(path),
        }
    }

    /// Measure the disk file now and compare the size with the start size.
    pub(crate) fn usage(&self) -> HostDiskUsage {
        let size_bytes = measure_host_disk(&self.path);
        let delta_bytes = match (self.size_bytes, size_bytes) {
            (Some(start), Some(end)) => Some(signed_delta(start, end)),
            _ => None,
        };
        HostDiskUsage {
            role: self.role.clone(),
            name: self.name.clone(),
            file_name: self
                .path
                .file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned()),
            size_bytes,
            delta_bytes,
        }
    }
}

/// The pure monitor accumulator for one VM session.
///
/// The accumulator holds samples and peaks.
/// The accumulator holds no VM and prints nothing.
#[derive(Debug)]
pub(crate) struct MonitorAccumulator {
    started_at: Instant,
    allocation: VmAllocation,
    first: Option<TakenSnapshot>,
    last: Option<TakenSnapshot>,
    samples: Vec<VmMonitorSample>,
    ram_peak_bytes: u64,
    ram_peak_step: Option<String>,
    cpu_peak_percent: f64,
    mount_peaks: BTreeMap<String, u64>,
    step_reports: Vec<StepReport>,
    current_step: Option<String>,
    current_step_started_at: Option<Instant>,
    current_step_paths: Vec<String>,
    step_ram_peak_bytes: u64,
    step_cpu_peak_percent: f64,
    step_mount_peaks: BTreeMap<String, u64>,
    host_starts: Vec<HostDiskStart>,
}

impl MonitorAccumulator {
    /// Create an accumulator for a session that starts at `started_at`.
    pub(crate) fn new(started_at: Instant, allocation: VmAllocation) -> Self {
        Self {
            started_at,
            allocation,
            first: None,
            last: None,
            samples: Vec::new(),
            ram_peak_bytes: 0,
            ram_peak_step: None,
            cpu_peak_percent: 0.0,
            mount_peaks: BTreeMap::new(),
            step_reports: Vec::new(),
            current_step: None,
            current_step_started_at: None,
            current_step_paths: Vec::new(),
            step_ram_peak_bytes: 0,
            step_cpu_peak_percent: 0.0,
            step_mount_peaks: BTreeMap::new(),
            host_starts: Vec::new(),
        }
    }

    /// Return the session start instant.
    pub(crate) fn started_at(&self) -> Instant {
        self.started_at
    }

    /// Return the allocation that the session knows.
    pub(crate) fn allocation(&self) -> VmAllocation {
        self.allocation.clone()
    }

    /// Set the host disk sizes that the session captured at start.
    pub(crate) fn set_host_disks(&mut self, starts: Vec<HostDiskStart>) {
        self.host_starts = starts;
    }

    /// Return the mount paths of the current step.
    pub(crate) fn current_step_paths(&self) -> &[String] {
        &self.current_step_paths
    }

    /// Mark the start of one step.
    ///
    /// The call resets the per-step peaks.
    pub(crate) fn begin_step(&mut self, name: String, started_at: Instant, paths: Vec<String>) {
        self.current_step = Some(name);
        self.current_step_started_at = Some(started_at);
        self.current_step_paths = paths;
        self.step_ram_peak_bytes = 0;
        self.step_cpu_peak_percent = 0.0;
        self.step_mount_peaks.clear();
    }

    /// Clear the current step markers.
    pub(crate) fn clear_current_step(&mut self) {
        self.current_step = None;
        self.current_step_started_at = None;
        self.current_step_paths.clear();
    }

    /// Record one snapshot and return the realtime sample.
    pub(crate) fn record(
        &mut self,
        snapshot: GuestSnapshot,
        received_at: Instant,
    ) -> VmMonitorSample {
        self.record_taken(TakenSnapshot {
            snapshot,
            received_at,
        })
    }

    /// Record one taken snapshot and return the realtime sample.
    pub(crate) fn record_taken(&mut self, taken: TakenSnapshot) -> VmMonitorSample {
        let previous = self.last.clone();
        let ram_used = taken.snapshot.ram_used_bytes();
        let ram_candidate = ram_peak_candidate(&taken.snapshot);

        if ram_candidate > self.ram_peak_bytes {
            self.ram_peak_bytes = ram_candidate;
            self.ram_peak_step = self.current_step.clone();
        }
        if self.current_step.is_some() {
            self.step_ram_peak_bytes = self.step_ram_peak_bytes.max(ram_candidate);
        }
        for mount in &taken.snapshot.mounts {
            let used = mount.total_bytes.saturating_sub(mount.free_bytes);
            let overall = self.mount_peaks.entry(mount.path.clone()).or_insert(0);
            *overall = (*overall).max(used);
            if self.current_step.is_some() {
                let step_peak = self.step_mount_peaks.entry(mount.path.clone()).or_insert(0);
                *step_peak = (*step_peak).max(used);
            }
        }

        let (cpu_percent, cpu_seconds_since_previous, elapsed) = match &previous {
            Some(previous) => {
                let busy_delta = taken
                    .snapshot
                    .cpu
                    .busy_ticks
                    .saturating_sub(previous.snapshot.cpu.busy_ticks);
                let total_delta = taken
                    .snapshot
                    .cpu
                    .total_ticks
                    .saturating_sub(previous.snapshot.cpu.total_ticks);
                let rate = if taken.snapshot.ticks_per_second == 0 {
                    previous.snapshot.ticks_per_second
                } else {
                    taken.snapshot.ticks_per_second
                };
                (
                    percent_from_deltas(busy_delta, total_delta),
                    ticks_to_duration(busy_delta, rate),
                    taken
                        .received_at
                        .saturating_duration_since(previous.received_at),
                )
            }
            None => (0.0, Duration::ZERO, Duration::ZERO),
        };
        self.cpu_peak_percent = self.cpu_peak_percent.max(cpu_percent);
        if self.current_step.is_some() {
            self.step_cpu_peak_percent = self.step_cpu_peak_percent.max(cpu_percent);
        }

        let net_rx_delta = previous.as_ref().map_or(0, |previous| {
            taken
                .snapshot
                .net_rx_total_bytes()
                .saturating_sub(previous.snapshot.net_rx_total_bytes())
        });
        let net_tx_delta = previous.as_ref().map_or(0, |previous| {
            taken
                .snapshot
                .net_tx_total_bytes()
                .saturating_sub(previous.snapshot.net_tx_total_bytes())
        });
        let disk_read_delta = previous.as_ref().map_or(0, |previous| {
            taken
                .snapshot
                .disk_read_total_bytes()
                .saturating_sub(previous.snapshot.disk_read_total_bytes())
        });
        let disk_written_delta = previous.as_ref().map_or(0, |previous| {
            taken
                .snapshot
                .disk_written_total_bytes()
                .saturating_sub(previous.snapshot.disk_written_total_bytes())
        });

        let ram_percent = self
            .allocation
            .memory_bytes
            .filter(|bytes| *bytes > 0)
            .map(|allocation| ram_used as f64 / allocation as f64 * 100.0);
        let sample = VmMonitorSample {
            received_at: taken.received_at,
            step_name: self.current_step.clone(),
            elapsed_in_step: self
                .current_step_started_at
                .map_or(Duration::ZERO, |started| {
                    taken.received_at.saturating_duration_since(started)
                }),
            elapsed_in_job: taken.received_at.saturating_duration_since(self.started_at),
            cpu_percent,
            cpu_seconds_since_previous,
            ram_used_bytes: ram_used,
            ram_alloc_bytes: self.allocation.memory_bytes,
            ram_percent,
            ram_peak_bytes: self.ram_peak_bytes,
            net_rx_total_bytes: taken.snapshot.net_rx_total_bytes(),
            net_tx_total_bytes: taken.snapshot.net_tx_total_bytes(),
            net_rx_bytes_per_second: bytes_per_second(net_rx_delta, elapsed),
            net_tx_bytes_per_second: bytes_per_second(net_tx_delta, elapsed),
            disk_read_total_bytes: taken.snapshot.disk_read_total_bytes(),
            disk_written_total_bytes: taken.snapshot.disk_written_total_bytes(),
            disk_read_bytes_per_second: bytes_per_second(disk_read_delta, elapsed),
            disk_written_bytes_per_second: bytes_per_second(disk_written_delta, elapsed),
            mounts: mount_usages(&taken.snapshot),
        };

        self.samples.push(sample.clone());
        if self.first.is_none() {
            self.first = Some(taken.clone());
        }
        self.last = Some(taken);
        sample
    }

    /// Build and store the report for one step.
    ///
    /// The report uses the before and after snapshots when both exist.
    /// The report uses the first and last samples of the step when one snapshot does not exist.
    /// The report gives zero deltas without step samples.
    /// The peak values keep the last known step peaks.
    pub(crate) fn finish_step(
        &mut self,
        step_name: &str,
        before: Option<&TakenSnapshot>,
        after: Option<&TakenSnapshot>,
        time_taken: Duration,
    ) -> StepReport {
        let (busy_delta, total_delta, rate) = match (before, after) {
            (Some(before), Some(after)) => (
                after
                    .snapshot
                    .cpu
                    .busy_ticks
                    .saturating_sub(before.snapshot.cpu.busy_ticks),
                after
                    .snapshot
                    .cpu
                    .total_ticks
                    .saturating_sub(before.snapshot.cpu.total_ticks),
                if after.snapshot.ticks_per_second == 0 {
                    before.snapshot.ticks_per_second
                } else {
                    after.snapshot.ticks_per_second
                },
            ),
            _ => (0, 0, 0),
        };
        let paired_snapshots = before.is_some() && after.is_some();

        // The fallback range reads the samples that the step recorded.
        // The sampler samples join the main samples at the merge.
        // The range starts at the step start time.
        // The range ends at the last sample of the step.
        let step_samples: Vec<&VmMonitorSample> = if paired_snapshots {
            Vec::new()
        } else {
            self.samples
                .iter()
                .filter(|sample| {
                    sample.step_name.as_deref() == Some(step_name)
                        && self
                            .current_step_started_at
                            .is_none_or(|started_at| sample.received_at >= started_at)
                })
                .collect()
        };
        let mut fallback_cpu_seconds = Duration::ZERO;
        let mut fallback_cpu_elapsed = Duration::ZERO;
        for pair in step_samples.windows(2) {
            let elapsed = pair[1]
                .received_at
                .saturating_duration_since(pair[0].received_at);
            fallback_cpu_elapsed += elapsed;
            let percent = pair[1].cpu_percent;
            if percent.is_finite() && percent > 0.0 {
                let busy_seconds = elapsed.as_secs_f64() * percent / 100.0;
                if let Ok(busy) = Duration::try_from_secs_f64(busy_seconds) {
                    fallback_cpu_seconds += busy;
                }
            }
        }
        let fallback_cpu_percent = if fallback_cpu_elapsed.is_zero() {
            0.0
        } else {
            fallback_cpu_seconds.as_secs_f64() / fallback_cpu_elapsed.as_secs_f64() * 100.0
        };
        let (fallback_net_rx, fallback_net_tx, fallback_disk_read, fallback_disk_written) =
            match (step_samples.first(), step_samples.last()) {
                (Some(first), Some(last)) => (
                    last.net_rx_total_bytes
                        .saturating_sub(first.net_rx_total_bytes),
                    last.net_tx_total_bytes
                        .saturating_sub(first.net_tx_total_bytes),
                    last.disk_read_total_bytes
                        .saturating_sub(first.disk_read_total_bytes),
                    last.disk_written_total_bytes
                        .saturating_sub(first.disk_written_total_bytes),
                ),
                _ => (0, 0, 0, 0),
            };
        let fallback_mounts: Vec<MountStepReport> = if paired_snapshots {
            Vec::new()
        } else {
            match (step_samples.first(), step_samples.last()) {
                (Some(first), Some(last)) => last
                    .mounts
                    .iter()
                    .map(|mount| {
                        let first_used = first
                            .mounts
                            .iter()
                            .find(|candidate| candidate.path == mount.path)
                            .map_or(0, |candidate| candidate.used_bytes);
                        let peak = self
                            .step_mount_peaks
                            .get(&mount.path)
                            .copied()
                            .unwrap_or(0)
                            .max(mount.used_bytes)
                            .max(first_used);
                        MountStepReport {
                            path: mount.path.clone(),
                            used_bytes: mount.used_bytes,
                            peak_used_bytes: peak,
                            delta_used_bytes: if step_samples.len() >= 2 {
                                mount.used_bytes.saturating_sub(first_used)
                            } else {
                                0
                            },
                            total_bytes: mount.total_bytes,
                            available_bytes: mount.available_bytes,
                        }
                    })
                    .collect(),
                _ => Vec::new(),
            }
        };

        let mut ram_peak = self.step_ram_peak_bytes;
        if let Some(taken) = before {
            ram_peak = ram_peak.max(ram_peak_candidate(&taken.snapshot));
        }
        if let Some(taken) = after {
            ram_peak = ram_peak.max(ram_peak_candidate(&taken.snapshot));
        }

        let base_mounts: &[MountSnapshot] = match after {
            Some(taken) => &taken.snapshot.mounts,
            None => match before {
                Some(taken) => &taken.snapshot.mounts,
                None => &[],
            },
        };
        // The sample fallback mounts replace the mounts from a single snapshot.
        // One snapshot gives no mount delta.
        // The samples give an approximate mount delta.
        let mut mounts = if fallback_mounts.is_empty() {
            Vec::with_capacity(base_mounts.len())
        } else {
            fallback_mounts
        };
        for mount in base_mounts {
            if !mounts.is_empty() {
                break;
            }
            let used = mount.total_bytes.saturating_sub(mount.free_bytes);
            let before_used = before.map_or(0, |taken| mount_used(&taken.snapshot, &mount.path));
            let peak = self
                .step_mount_peaks
                .get(&mount.path)
                .copied()
                .unwrap_or(0)
                .max(used)
                .max(before_used);
            mounts.push(MountStepReport {
                path: mount.path.clone(),
                used_bytes: used,
                peak_used_bytes: peak,
                delta_used_bytes: if before.is_some() && after.is_some() {
                    used.saturating_sub(before_used)
                } else {
                    0
                },
                total_bytes: mount.total_bytes,
                available_bytes: mount.available_bytes,
            });
        }

        let report = StepReport {
            step_name: step_name.to_owned(),
            time_taken,
            cpu_seconds: if paired_snapshots {
                ticks_to_duration(busy_delta, rate)
            } else {
                fallback_cpu_seconds
            },
            cpu_percent_avg: if paired_snapshots {
                percent_from_deltas(busy_delta, total_delta)
            } else {
                fallback_cpu_percent
            },
            cpu_peak_percent: self.step_cpu_peak_percent,
            ram_peak_bytes: ram_peak,
            net_rx_bytes: match (before, after) {
                (Some(before), Some(after)) => after
                    .snapshot
                    .net_rx_total_bytes()
                    .saturating_sub(before.snapshot.net_rx_total_bytes()),
                _ => fallback_net_rx,
            },
            net_tx_bytes: match (before, after) {
                (Some(before), Some(after)) => after
                    .snapshot
                    .net_tx_total_bytes()
                    .saturating_sub(before.snapshot.net_tx_total_bytes()),
                _ => fallback_net_tx,
            },
            disk_read_bytes: match (before, after) {
                (Some(before), Some(after)) => after
                    .snapshot
                    .disk_read_total_bytes()
                    .saturating_sub(before.snapshot.disk_read_total_bytes()),
                _ => fallback_disk_read,
            },
            disk_written_bytes: match (before, after) {
                (Some(before), Some(after)) => after
                    .snapshot
                    .disk_written_total_bytes()
                    .saturating_sub(before.snapshot.disk_written_total_bytes()),
                _ => fallback_disk_written,
            },
            mounts,
        };
        self.step_reports.push(report.clone());
        report
    }

    /// Merge samples and peaks from a second accumulator for the same step.
    ///
    /// The sample order stays in receipt time order.
    /// The peaks take the true maximum of the two accumulators.
    pub(crate) fn merge_from(&mut self, mut other: MonitorAccumulator) {
        let base_ram_peak = self.ram_peak_bytes;
        let other_first = other.first.take();
        let other_last = other.last.take();
        if other.ram_peak_bytes > self.ram_peak_bytes {
            self.ram_peak_bytes = other.ram_peak_bytes;
            self.ram_peak_step = std::mem::take(&mut other.ram_peak_step);
        }
        self.step_ram_peak_bytes = self.step_ram_peak_bytes.max(other.step_ram_peak_bytes);
        self.cpu_peak_percent = self.cpu_peak_percent.max(other.cpu_peak_percent);
        self.step_cpu_peak_percent = self.step_cpu_peak_percent.max(other.step_cpu_peak_percent);
        for (path, peak) in &other.mount_peaks {
            let entry = self.mount_peaks.entry(path.clone()).or_insert(0);
            *entry = (*entry).max(*peak);
        }
        for (path, peak) in &other.step_mount_peaks {
            let entry = self.step_mount_peaks.entry(path.clone()).or_insert(0);
            *entry = (*entry).max(*peak);
        }
        for mut sample in other.samples {
            sample.ram_peak_bytes = sample.ram_peak_bytes.max(base_ram_peak);
            self.samples.push(sample);
        }
        self.samples.sort_by_key(|sample| sample.received_at);
        self.step_reports.extend(other.step_reports);
        if self.first.is_none() {
            self.first = other_first;
        }
        if let Some(other_last) = other_last {
            let replace = match &self.last {
                Some(current) => other_last.received_at > current.received_at,
                None => true,
            };
            if replace {
                self.last = Some(other_last);
            }
        }
    }

    /// Return the stored step reports.
    pub(crate) fn step_reports(&self) -> &[StepReport] {
        &self.step_reports
    }

    /// Return the stored realtime samples.
    pub(crate) fn samples(&self) -> &[VmMonitorSample] {
        &self.samples
    }

    /// Build the job report at `now`.
    ///
    /// The time taken runs from session creation to this call.
    /// The totals use the first-to-last counter delta.
    pub(crate) fn job_report(&self, now: Instant) -> JobReport {
        let (cpu_seconds_total, cpu_percent_avg, net_rx, net_tx, disk_read, disk_written) =
            match (&self.first, &self.last) {
                (Some(first), Some(last)) => {
                    let busy_delta = last
                        .snapshot
                        .cpu
                        .busy_ticks
                        .saturating_sub(first.snapshot.cpu.busy_ticks);
                    let total_delta = last
                        .snapshot
                        .cpu
                        .total_ticks
                        .saturating_sub(first.snapshot.cpu.total_ticks);
                    let rate = if last.snapshot.ticks_per_second == 0 {
                        first.snapshot.ticks_per_second
                    } else {
                        last.snapshot.ticks_per_second
                    };
                    (
                        ticks_to_duration(busy_delta, rate),
                        percent_from_deltas(busy_delta, total_delta),
                        last.snapshot
                            .net_rx_total_bytes()
                            .saturating_sub(first.snapshot.net_rx_total_bytes()),
                        last.snapshot
                            .net_tx_total_bytes()
                            .saturating_sub(first.snapshot.net_tx_total_bytes()),
                        last.snapshot
                            .disk_read_total_bytes()
                            .saturating_sub(first.snapshot.disk_read_total_bytes()),
                        last.snapshot
                            .disk_written_total_bytes()
                            .saturating_sub(first.snapshot.disk_written_total_bytes()),
                    )
                }
                _ => (Duration::ZERO, 0.0, 0, 0, 0, 0),
            };

        let host_disks: Vec<HostDiskUsage> =
            self.host_starts.iter().map(HostDiskStart::usage).collect();
        let host_total_bytes = host_disks.iter().fold(0_u64, |total, disk| {
            total.saturating_add(disk.size_bytes.unwrap_or(0))
        });
        let mut host_delta_bytes: Option<i64> = None;
        for disk in &host_disks {
            if let Some(delta) = disk.delta_bytes {
                host_delta_bytes = Some(host_delta_bytes.unwrap_or(0).saturating_add(delta));
            }
        }

        JobReport {
            time_taken: now.saturating_duration_since(self.started_at),
            steps: self.step_reports.clone(),
            cpu_seconds_total,
            cpu_percent_avg,
            cpu_peak_percent: self.cpu_peak_percent,
            ram_peak_bytes: self.ram_peak_bytes,
            ram_peak_step: self.ram_peak_step.clone(),
            net_rx_bytes: net_rx,
            net_tx_bytes: net_tx,
            net_total_bytes: net_rx.saturating_add(net_tx),
            disk_read_bytes: disk_read,
            disk_written_bytes: disk_written,
            disk_total_bytes: disk_read.saturating_add(disk_written),
            mounts: self
                .last
                .as_ref()
                .map_or_else(Vec::new, |taken| mount_usages(&taken.snapshot)),
            host_disks,
            host_total_bytes,
            host_delta_bytes,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{
        BootOutcome, BootPhase, BootTimer, CgroupSnapshot, CpuSnapshot, DiskSnapshot,
        GuestSnapshot, HostDiskStart, MonitorAccumulator, MountSnapshot, NetInterfaceSnapshot,
        VmAllocation, VmMonitorSample, sample_line_key,
    };

    fn base_time() -> Instant {
        Instant::now()
    }

    fn allocation() -> VmAllocation {
        VmAllocation {
            vcpus: Some(2),
            memory_bytes: Some(2048 * 1024 * 1024),
        }
    }

    fn snapshot() -> GuestSnapshot {
        GuestSnapshot {
            ticks_per_second: 100,
            uptime_secs: 10,
            load_avg: [0.0, 0.0, 0.0],
            mem_total_bytes: 2048 * 1024 * 1024,
            mem_free_bytes: 1024 * 1024 * 1024,
            mem_available_bytes: Some(1536 * 1024 * 1024),
            cpu: CpuSnapshot {
                total_ticks: 1000,
                busy_ticks: 200,
                per_cpu_total_ticks: vec![500, 500],
                per_cpu_busy_ticks: vec![100, 100],
            },
            net: vec![NetInterfaceSnapshot {
                name: "eth0".to_owned(),
                rx_bytes: 1000,
                rx_packets: 10,
                rx_errors: 0,
                rx_drops: 0,
                tx_bytes: 2000,
                tx_packets: 20,
                tx_errors: 0,
                tx_drops: 0,
            }],
            disks: vec![DiskSnapshot {
                name: "vda".to_owned(),
                reads_completed: 1,
                sectors_read: 10,
                writes_completed: 1,
                sectors_written: 20,
            }],
            mounts: vec![MountSnapshot {
                path: "/".to_owned(),
                block_size_bytes: 4096,
                total_bytes: 4096 * 100,
                free_bytes: 4096 * 25,
                available_bytes: 4096 * 20,
                total_files: 100,
                free_files: 90,
            }],
            cgroup: CgroupSnapshot::default(),
        }
    }

    #[test]
    fn ram_used_uses_mem_available() {
        let mut snap = snapshot();
        assert_eq!(snap.ram_used_bytes(), 512 * 1024 * 1024);
        snap.mem_available_bytes = None;
        assert_eq!(snap.ram_used_bytes(), 1024 * 1024 * 1024);
    }

    #[test]
    fn peaks_track_the_cgroup_peak() {
        let start = base_time();
        let mut monitor = MonitorAccumulator::new(start, allocation());
        let mut snap = snapshot();
        snap.cgroup.memory_peak_bytes = Some(900 * 1024 * 1024);
        let sample = monitor.record(snap, start + Duration::from_secs(1));
        assert_eq!(sample.ram_peak_bytes, 900 * 1024 * 1024);
    }

    #[test]
    fn cpu_peaks_track_step_and_job_samples() {
        let start = base_time();
        let mut monitor = MonitorAccumulator::new(start, allocation());
        monitor.begin_step("build".to_owned(), start, Vec::new());
        monitor.record(snapshot(), start + Duration::from_secs(1));

        let mut busy = snapshot();
        busy.cpu.busy_ticks = 1000;
        busy.cpu.total_ticks = 2000;
        monitor.record(busy, start + Duration::from_secs(2));

        let step = monitor.finish_step("build", None, None, Duration::from_secs(2));
        assert_eq!(
            step.cpu_peak_percent, 80.0,
            "step peak must keep the busy sample"
        );

        monitor.begin_step(
            "lint".to_owned(),
            start + Duration::from_secs(2),
            Vec::new(),
        );
        let mut quiet = snapshot();
        quiet.cpu.busy_ticks = 1010;
        quiet.cpu.total_ticks = 3000;
        monitor.record(quiet, start + Duration::from_secs(3));
        let lint = monitor.finish_step("lint", None, None, Duration::from_secs(1));
        assert_eq!(
            lint.cpu_peak_percent, 1.0,
            "step peak must reset at the next step"
        );

        let job = monitor.job_report(start + Duration::from_secs(4));
        assert_eq!(
            job.cpu_peak_percent, 80.0,
            "job peak must keep the highest sample"
        );
        assert_eq!(job.steps.len(), 2);
    }

    #[test]
    fn rates_use_elapsed_time_and_counter_deltas() {
        let start = base_time();
        let mut monitor = MonitorAccumulator::new(start, allocation());
        let first = snapshot();
        let first_received = start + Duration::from_secs(1);
        monitor.record(first, first_received);

        let mut second = snapshot();
        second.cpu.total_ticks = 3000;
        second.cpu.busy_ticks = 700;
        second.net[0].rx_bytes = 3000;
        second.net[0].tx_bytes = 6000;
        second.disks[0].sectors_read = 30;
        second.disks[0].sectors_written = 60;
        let sample = monitor.record(second, first_received + Duration::from_secs(2));

        // Busy delta 500 ticks is 5 seconds of CPU time.
        // Total delta is 2000 ticks.
        // The percent is 25.0.
        assert_eq!(sample.cpu_percent, 25.0);
        assert_eq!(sample.cpu_seconds_since_previous, Duration::from_secs(5));
        assert_eq!(sample.net_rx_bytes_per_second, 1000.0);
        assert_eq!(sample.net_tx_bytes_per_second, 2000.0);
        assert_eq!(sample.disk_read_bytes_per_second, 5120.0);
        assert_eq!(sample.disk_written_bytes_per_second, 10240.0);
        assert_eq!(sample.ram_percent, Some(25.0));
    }

    #[test]
    fn counter_deltas_saturate_at_zero() {
        let start = base_time();
        let mut monitor = MonitorAccumulator::new(start, allocation());
        monitor.record(snapshot(), start);
        let mut smaller = snapshot();
        smaller.cpu.busy_ticks = 10;
        smaller.cpu.total_ticks = 20;
        smaller.net[0].rx_bytes = 1;
        smaller.net[0].tx_bytes = 1;
        smaller.disks[0].sectors_read = 0;
        smaller.disks[0].sectors_written = 0;
        let sample = monitor.record(smaller, start + Duration::from_secs(1));
        assert_eq!(sample.cpu_percent, 0.0);
        assert_eq!(sample.net_rx_bytes_per_second, 0.0);
        assert_eq!(sample.disk_read_bytes_per_second, 0.0);
    }

    #[test]
    fn step_report_reports_deltas_and_peaks() {
        let start = base_time();
        let mut monitor = MonitorAccumulator::new(start, allocation());
        let before_time = start + Duration::from_secs(1);
        let before_sample = monitor.record(snapshot(), before_time);
        assert_eq!(before_sample.received_at, before_time);

        let mut after_snap = snapshot();
        after_snap.cpu.total_ticks = 2000;
        after_snap.cpu.busy_ticks = 400;
        after_snap.mem_available_bytes = Some(1024 * 1024 * 1024);
        after_snap.net[0].rx_bytes = 3000;
        after_snap.net[0].tx_bytes = 5000;
        after_snap.disks[0].sectors_read = 30;
        after_snap.disks[0].sectors_written = 50;
        after_snap.mounts[0].free_bytes = 4096 * 10;
        monitor.begin_step("build".to_owned(), before_time, vec!["/".to_owned()]);
        monitor.record(after_snap.clone(), before_time + Duration::from_secs(3));

        // Rebuild the taken values in the same order the session uses.
        // The before snapshot is the first record.
        // The after snapshot is the record in the step.
        let report = monitor.finish_step(
            "build",
            Some(&super::TakenSnapshot {
                snapshot: snapshot(),
                received_at: before_time,
            }),
            Some(&super::TakenSnapshot {
                snapshot: after_snap,
                received_at: before_time + Duration::from_secs(3),
            }),
            Duration::from_secs(4),
        );

        assert_eq!(report.step_name, "build");
        assert_eq!(report.time_taken, Duration::from_secs(4));
        assert_eq!(report.cpu_seconds, Duration::from_secs(2));
        assert_eq!(report.cpu_percent_avg, 20.0);
        assert_eq!(report.ram_peak_bytes, 1024 * 1024 * 1024);
        assert_eq!(report.net_rx_bytes, 2000);
        assert_eq!(report.net_tx_bytes, 3000);
        assert_eq!(report.disk_read_bytes, 20 * 512);
        assert_eq!(report.disk_written_bytes, 30 * 512);
        assert_eq!(report.mounts.len(), 1);
        assert_eq!(report.mounts[0].delta_used_bytes, 4096 * 15);
        assert_eq!(report.mounts[0].peak_used_bytes, 4096 * 90);
    }

    #[test]
    fn step_report_falls_back_to_step_samples() {
        let start = base_time();
        let mut monitor = MonitorAccumulator::new(start, allocation());
        monitor.begin_step("build".to_owned(), start, vec!["/".to_owned()]);
        monitor.record(snapshot(), start + Duration::from_secs(1));

        let mut after_snap = snapshot();
        after_snap.cpu.total_ticks = 2000;
        after_snap.cpu.busy_ticks = 400;
        after_snap.net[0].rx_bytes = 3000;
        after_snap.net[0].tx_bytes = 5000;
        after_snap.disks[0].sectors_read = 30;
        after_snap.disks[0].sectors_written = 50;
        after_snap.mounts[0].free_bytes = 4096 * 10;
        monitor.record(after_snap, start + Duration::from_secs(3));

        let report = monitor.finish_step("build", None, None, Duration::from_secs(4));

        assert_eq!(report.disk_read_bytes, 20 * 512);
        assert_eq!(report.disk_written_bytes, 30 * 512);
        assert_eq!(report.net_rx_bytes, 2000);
        assert_eq!(report.net_tx_bytes, 3000);
        assert!(
            report.cpu_seconds.abs_diff(Duration::from_millis(400)) < Duration::from_millis(1),
            "cpu_seconds must cover the busy sample interval: {:?}",
            report.cpu_seconds
        );
        assert!(
            report.cpu_percent_avg > 19.9 && report.cpu_percent_avg < 20.1,
            "cpu_percent_avg must match the busy sample: {}",
            report.cpu_percent_avg
        );
        assert_eq!(report.mounts.len(), 1);
        assert_eq!(report.mounts[0].delta_used_bytes, 4096 * 15);
    }

    #[test]
    fn job_report_uses_first_to_last_totals() {
        let start = base_time();
        let mut monitor = MonitorAccumulator::new(start, allocation());
        monitor.record(snapshot(), start + Duration::from_secs(1));

        monitor.begin_step(
            "build".to_owned(),
            start + Duration::from_secs(1),
            Vec::new(),
        );
        let mut mid = snapshot();
        mid.mem_available_bytes = Some(512 * 1024 * 1024);
        mid.net[0].rx_bytes = 9999;
        let mid_time = start + Duration::from_secs(2);
        let mid_sample = monitor.record(mid, mid_time);
        assert_eq!(mid_sample.ram_peak_bytes, 1536 * 1024 * 1024);

        let mut last = snapshot();
        last.cpu.total_ticks = 3000;
        last.cpu.busy_ticks = 1000;
        last.net[0].rx_bytes = 4000;
        last.net[0].tx_bytes = 8000;
        last.disks[0].sectors_read = 50;
        last.disks[0].sectors_written = 90;
        monitor.record(last, start + Duration::from_secs(5));
        monitor.clear_current_step();

        let report = monitor.job_report(start + Duration::from_secs(9));
        assert_eq!(report.time_taken, Duration::from_secs(9));
        assert_eq!(report.ram_peak_bytes, 1536 * 1024 * 1024);
        assert_eq!(report.ram_peak_step.as_deref(), Some("build"));
        assert_eq!(report.cpu_seconds_total, Duration::from_secs(8));
        assert_eq!(report.cpu_percent_avg, 40.0);
        assert_eq!(report.net_rx_bytes, 3000);
        assert_eq!(report.net_tx_bytes, 6000);
        assert_eq!(report.net_total_bytes, 9000);
        assert_eq!(report.disk_read_bytes, 40 * 512);
        assert_eq!(report.disk_written_bytes, 70 * 512);
        assert_eq!(report.disk_total_bytes, 110 * 512);
        assert_eq!(report.mounts.len(), 1);
        assert_eq!(report.mounts[0].used_bytes, 4096 * 75);
        assert_eq!(report.mounts[0].available_bytes, 4096 * 20);
        assert!(report.host_disks.is_empty());
        assert_eq!(report.host_total_bytes, 0);
        assert_eq!(report.host_delta_bytes, None);
    }

    #[test]
    fn merge_keeps_sampler_peaks_and_order() {
        let start = base_time();
        let mut monitor = MonitorAccumulator::new(start, allocation());
        let before_time = start + Duration::from_secs(1);
        monitor.record(snapshot(), before_time);

        let mut sampler = MonitorAccumulator::new(start, allocation());
        sampler.begin_step("build".to_owned(), before_time, Vec::new());
        let mut mid = snapshot();
        mid.mem_available_bytes = Some(512 * 1024 * 1024);
        mid.net[0].rx_bytes = 5000;
        let mid_time = before_time + Duration::from_secs(1);
        sampler.record(mid, mid_time);
        let mut later = snapshot();
        later.net[0].rx_bytes = 7000;
        let later_time = mid_time + Duration::from_secs(1);
        sampler.record(later, later_time);

        monitor.merge_from(sampler);

        let received: Vec<Instant> = monitor
            .samples()
            .iter()
            .map(|sample| sample.received_at)
            .collect();
        assert_eq!(received, [before_time, mid_time, later_time]);
        let report = monitor.job_report(later_time + Duration::from_secs(1));
        assert_eq!(report.ram_peak_bytes, 1536 * 1024 * 1024);
        assert_eq!(report.ram_peak_step.as_deref(), Some("build"));
        assert_eq!(report.net_rx_bytes, 6000);
    }

    fn display_sample(cpu_percent: f64, disk_rate: f64, ram_used_bytes: u64) -> VmMonitorSample {
        VmMonitorSample {
            received_at: Instant::now(),
            step_name: Some("build".to_owned()),
            elapsed_in_step: Duration::ZERO,
            elapsed_in_job: Duration::from_secs(5),
            cpu_percent,
            cpu_seconds_since_previous: Duration::ZERO,
            ram_used_bytes,
            ram_alloc_bytes: Some(2048 * 1024 * 1024),
            ram_percent: None,
            ram_peak_bytes: ram_used_bytes,
            net_rx_total_bytes: 1000,
            net_tx_total_bytes: 2000,
            net_rx_bytes_per_second: 0.0,
            net_tx_bytes_per_second: 0.0,
            disk_read_total_bytes: 4096,
            disk_written_total_bytes: 8192,
            disk_read_bytes_per_second: disk_rate,
            disk_written_bytes_per_second: 0.0,
            mounts: Vec::new(),
        }
    }

    #[test]
    fn sample_line_keys_match_on_rounded_display_values() {
        let first = display_sample(0.04, 512.9, 1024);
        let mut second = display_sample(0.0, 512.1, 1024);
        second.received_at = first.received_at + Duration::from_millis(10);
        assert_eq!(
            sample_line_key(&first),
            sample_line_key(&second),
            "rounded display values must match"
        );
        let third = display_sample(0.0, 512.1, 2048);
        assert_ne!(
            sample_line_key(&first),
            sample_line_key(&third),
            "different ram use must differ"
        );
    }

    #[test]
    fn cpu_seconds_and_percent_share_one_delta() {
        let start = base_time();
        let mut monitor = MonitorAccumulator::new(start, allocation());
        let before_time = start + Duration::from_secs(1);
        monitor.record(snapshot(), before_time);
        let mut later = snapshot();
        later.cpu.busy_ticks += 6;
        later.cpu.total_ticks += 10;
        let later_time = before_time + Duration::from_secs(1);
        let sample = monitor.record(later, later_time);
        assert_eq!(
            sample.cpu_seconds_since_previous,
            Duration::from_millis(60),
            "six ticks at 100 ticks per second"
        );
        assert_eq!(
            sample.cpu_percent, 60.0,
            "six busy ticks of ten total ticks"
        );
    }

    #[test]
    fn sample_mounts_report_used_and_available_bytes() {
        let start = base_time();
        let mut monitor = MonitorAccumulator::new(start, allocation());
        let sample = monitor.record(snapshot(), start + Duration::from_secs(1));
        assert_eq!(sample.mounts.len(), 1);
        assert_eq!(sample.mounts[0].path, "/");
        assert_eq!(sample.mounts[0].total_bytes, 4096 * 100);
        assert_eq!(sample.mounts[0].used_bytes, 4096 * 75);
        assert_eq!(sample.mounts[0].available_bytes, 4096 * 20);
    }

    #[test]
    fn host_disk_sizes_measure_delta_and_missing_files() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let overlay = directory.path().join("job.qcow2");
        std::fs::write(&overlay, vec![0_u8; 100])?;
        let missing = directory.path().join("gone.qcow2");

        let start = base_time();
        let mut monitor = MonitorAccumulator::new(start, allocation());
        monitor.set_host_disks(vec![
            HostDiskStart::capture("root", "root", &overlay),
            HostDiskStart::capture("volume", "cache", &missing),
        ]);
        std::fs::write(&overlay, vec![0_u8; 160])?;

        let report = monitor.job_report(start + Duration::from_secs(1));
        assert_eq!(report.host_disks.len(), 2);
        assert_eq!(report.host_disks[0].role, "root");
        assert_eq!(report.host_disks[0].file_name, "job.qcow2");
        assert_eq!(report.host_disks[0].size_bytes, Some(160));
        assert_eq!(report.host_disks[0].delta_bytes, Some(60));
        assert_eq!(report.host_disks[1].role, "volume");
        assert_eq!(report.host_disks[1].name, "cache");
        assert_eq!(report.host_disks[1].size_bytes, None);
        assert_eq!(report.host_disks[1].delta_bytes, None);
        assert_eq!(report.host_total_bytes, 160);
        assert_eq!(report.host_delta_bytes, Some(60));
        Ok(())
    }

    #[test]
    fn job_report_without_samples_is_zero() {
        let start = base_time();
        let monitor = MonitorAccumulator::new(start, allocation());
        let report = monitor.job_report(start + Duration::from_secs(2));
        assert_eq!(report.time_taken, Duration::from_secs(2));
        assert_eq!(report.ram_peak_bytes, 0);
        assert_eq!(report.net_total_bytes, 0);
        assert!(report.steps.is_empty());
        assert!(report.mounts.is_empty());
    }

    #[test]
    fn boot_names_parse_from_text() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!("guest".parse::<BootPhase>()?, BootPhase::Guest);
        assert_eq!("failed".parse::<BootOutcome>()?, BootOutcome::Failed);
        let error = "future"
            .parse::<BootOutcome>()
            .err()
            .ok_or("an unknown boot outcome must fail")?;
        assert_eq!(error.value(), "future");
        assert_eq!(error.to_string(), "unknown boot name `future`");
        Ok(())
    }

    #[test]
    fn boot_timer_records_the_fixed_phase_order() {
        let start = base_time();
        let mut timer = BootTimer::new(start);
        for (index, phase) in BootPhase::ALL.into_iter().enumerate() {
            let phase_start = start + Duration::from_secs(index as u64 * 2);
            timer.enter(phase, phase_start);
            timer.complete(phase_start + Duration::from_millis((index as u64 + 1) * 100));
        }
        let now = start + Duration::from_millis(3200);

        let report = timer.finish(BootOutcome::Ok, now);

        assert_eq!(report.outcome, BootOutcome::Ok);
        assert_eq!(report.phase, None);
        assert_eq!(report.time_taken, Duration::from_millis(3200));
        let phases: Vec<BootPhase> = report.phases.iter().map(|entry| entry.phase).collect();
        assert_eq!(phases, BootPhase::ALL);
        for (index, entry) in report.phases.iter().enumerate() {
            let expected = Duration::from_millis((index as u64 + 1) * 100);
            assert_eq!(
                entry.time_taken, expected,
                "phase {} must keep its duration",
                entry.phase
            );
            assert_eq!(report.phase_time(entry.phase), Some(expected));
        }
    }

    #[test]
    fn boot_timer_marks_the_incomplete_failed_phase() {
        let start = base_time();
        let mut timer = BootTimer::new(start);
        timer.enter(BootPhase::Disk, start);
        timer.complete(start + Duration::from_secs(1));
        timer.enter(BootPhase::Vm, start + Duration::from_secs(1));
        timer.complete(start + Duration::from_secs(3));
        timer.enter(BootPhase::Guest, start + Duration::from_secs(3));

        let report = timer.finish(BootOutcome::Failed, start + Duration::from_secs(5));

        assert_eq!(report.outcome, BootOutcome::Failed);
        assert_eq!(report.phase, Some(BootPhase::Guest));
        assert_eq!(report.time_taken, Duration::from_secs(5));
        let phases: Vec<BootPhase> = report.phases.iter().map(|entry| entry.phase).collect();
        assert_eq!(phases, [BootPhase::Disk, BootPhase::Vm]);
        assert_eq!(
            report.phase_time(BootPhase::Disk),
            Some(Duration::from_secs(1))
        );
        assert_eq!(
            report.phase_time(BootPhase::Vm),
            Some(Duration::from_secs(2))
        );
        assert_eq!(report.phase_time(BootPhase::Guest), None);
    }

    #[test]
    fn boot_timer_marks_the_incomplete_cancelled_phase() {
        let start = base_time();
        let mut timer = BootTimer::new(start);
        timer.enter(BootPhase::Disk, start);
        timer.complete(start + Duration::from_secs(1));
        timer.enter(BootPhase::Vm, start + Duration::from_secs(1));

        let report = timer.finish(BootOutcome::Cancelled, start + Duration::from_secs(2));

        assert_eq!(report.outcome, BootOutcome::Cancelled);
        assert_eq!(report.phase, Some(BootPhase::Vm));
        assert_eq!(report.time_taken, Duration::from_secs(2));
        assert_eq!(report.phases.len(), 1);
        assert_eq!(report.phases[0].phase, BootPhase::Disk);
        assert_eq!(report.phases[0].time_taken, Duration::from_secs(1));
    }

    #[test]
    fn guest_snapshot_parses_agent_json() -> Result<(), Box<dyn std::error::Error>> {
        let text = r#"{
            "ticks_per_second": 100,
            "uptime_secs": 42,
            "load_avg": [0.5, 0.25, 0.0],
            "mem_total_bytes": 2048,
            "mem_free_bytes": 1024,
            "mem_available_bytes": 1536,
            "cpu": {"total_ticks": 1000, "busy_ticks": 200},
            "net": [{"name": "eth0", "rx_bytes": 7, "tx_bytes": 8}],
            "disks": [{"name": "vdb", "sectors_read": 3, "sectors_written": 4}],
            "mounts": [{"path": "/", "total_bytes": 4096, "free_bytes": 1024}]
        }"#;
        let parsed: GuestSnapshot = serde_json::from_str(text)?;
        assert_eq!(parsed.ticks_per_second, 100);
        assert_eq!(parsed.ram_used_bytes(), 512);
        assert_eq!(parsed.net[0].rx_bytes, 7);
        assert_eq!(parsed.disk_read_total_bytes(), 3 * 512);
        Ok(())
    }
}
