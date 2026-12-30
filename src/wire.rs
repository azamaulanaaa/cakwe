//! Conversion between `cakwe-core` values and gRPC wire values.
//!
//! The conversion keeps the job and step environment layers separate.
//! The conversion also keeps the step names from a configuration file.
//! Core steps have no name. The wire step carries the name next to the
//! core step.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use crate::config::CakweConfig;
use cakwe_core::{
    BaseDisk, BootOutcome, BootPhase, BootPhaseReport, BootReport, HostDiskUsage, Image, Job,
    JobReport, MountStepReport, MountUsage, Outcome, OutputStream, ProgressEvent, QueuedNotice,
    QueuedReason, Resources, SnapshotMount, StartedStep, Step, StepOutputChunk, StepReport,
    StepResult, VmMonitorSample, Volume, VolumeMount, VolumeName,
};

use crate::error::{Error, Result};

/// The exit code for a step that times out with a zero result code.
pub(crate) const TIMEOUT_EXIT_CODE: i32 = 124;

/// Return the process exit code for a finished job.
///
/// The code is the first failing step code. The code is 124 for a timed
/// out step with a zero code. The code is 0 for a successful job.
pub(crate) fn job_exit_code(outcome: &Outcome) -> i32 {
    match outcome.failed() {
        Some(step) if step.timed_out => TIMEOUT_EXIT_CODE,
        Some(step) => step.code,
        None => 0,
    }
}

/// Return the step names from a parsed configuration, in step order.
///
/// Return an empty list for a configuration version that this binary
/// does not know. The job conversion reports that version as an error.
#[expect(
    unreachable_patterns,
    reason = "CakweConfig has one variant today; keep the fallback for future versions"
)]
pub(crate) fn config_step_names(config: &CakweConfig) -> Vec<String> {
    match config {
        CakweConfig::V1 { steps, .. } => steps.iter().map(|step| step.name.clone()).collect(),
        _ => Vec::new(),
    }
}

/// Return the unique snapshot spools of a job with the wire id of each.
///
/// The list holds each distinct spool path one time, in first use
/// order. The id has the form `snapshot-N`. Two mounts with the same
/// spool path share one id and one spool stream.
pub(crate) fn unique_spools(job: &Job) -> Vec<(String, PathBuf)> {
    let mut spools: Vec<(String, PathBuf)> = Vec::new();
    for mount in &job.snapshots {
        if !spools.iter().any(|(_, spool)| spool == &mount.spool) {
            let id = format!("snapshot-{}", spools.len());
            spools.push((id, mount.spool.clone()));
        }
    }
    spools
}

/// Return the wire id for one snapshot spool path in `spools`.
fn snapshot_id_for(spools: &[(String, PathBuf)], spool: &PathBuf) -> String {
    spools
        .iter()
        .find(|(_, candidate)| candidate == spool)
        .map(|(id, _)| id.clone())
        .unwrap_or_default()
}

/// Convert a core job to a wire job.
///
/// The `step_names` list carries the name for each step, in step order.
/// The list can be short. A missing name converts to an empty string.
/// Each snapshot mount carries the wire id of its spool file. Two
/// mounts with one spool file carry the same id.
pub(crate) fn job_to_proto(job: &Job, step_names: &[String]) -> crate::proto::pb::Job {
    let spools = unique_spools(job);
    crate::proto::pb::Job {
        image: job.image.clone(),
        platform: job.platform.as_ref().map(ToString::to_string),
        steps: job
            .steps
            .iter()
            .enumerate()
            .map(|(index, step)| crate::proto::pb::NamedStep {
                name: step_names.get(index).cloned().unwrap_or_default(),
                step: Some(step_to_proto(step)),
            })
            .collect(),
        env: env_to_proto(&job.env),
        env_unset: job.env_unset.clone(),
        snapshots: job
            .snapshots
            .iter()
            .map(|mount| crate::proto::pb::SnapshotMount {
                snapshot_id: snapshot_id_for(&spools, &mount.spool),
                path: mount.path.clone(),
            })
            .collect(),
        network: Some(job.network),
        volumes: job.volumes.iter().map(volume_mount_to_proto).collect(),
        resources: Some(resources_to_proto(&job.resources)),
    }
}

/// Convert a wire job to a core job and the step names, in step order.
///
/// The `spools` map carries the local spool file path for each
/// snapshot id. An id in the job without a spool path is an error.
pub(crate) fn job_from_proto(
    job: crate::proto::pb::Job,
    spools: &BTreeMap<String, PathBuf>,
) -> Result<(Job, Vec<String>)> {
    let mut core = Job::new(job.image);
    if let Some(platform) = job.platform {
        core = core.platform(crate::convert::parse_platform(&platform)?);
    }
    for entry in job.env {
        core = core.env(entry.name, entry.value);
    }
    for name in job.env_unset {
        core = core.env_unset(name);
    }
    for mount in job.snapshots {
        let spool = spools
            .get(&mount.snapshot_id)
            .cloned()
            .ok_or_else(|| Error::UnknownSnapshotId(mount.snapshot_id.clone()))?;
        core = core.snapshot(SnapshotMount::new(spool, mount.path));
    }
    for mount in job.volumes {
        core = core.volume(volume_mount_from_proto(mount)?);
    }
    if let Some(resources) = job.resources {
        core = core.resources(resources_from_proto(resources)?);
    }

    let mut names = Vec::with_capacity(job.steps.len());
    for named in job.steps {
        let step = named.step.ok_or(Error::MissingRunCommand)?;
        let name = named.name;
        let mut converted = step_from_proto(step)?;
        converted = converted.name(name.clone());
        core = core.step(converted);
        names.push(name);
    }

    if let Some(enabled) = job.network {
        core = core.network(enabled);
    }
    Ok((core, names))
}

/// Convert one core step to a wire step.
fn step_to_proto(step: &Step) -> crate::proto::pb::Step {
    crate::proto::pb::Step {
        program: step.program.clone(),
        args: step.args.clone(),
        env: env_to_proto(&step.env),
        env_unset: step.env_unset.clone(),
        cwd: step.cwd.clone(),
        timeout_millis: step.timeout.map(millis),
        volumes: step.volumes.iter().map(volume_mount_to_proto).collect(),
        network: step.network,
    }
}

/// Convert one wire step to a core step.
fn step_from_proto(step: crate::proto::pb::Step) -> Result<Step> {
    if step.program.is_empty() {
        return Err(Error::MissingRunCommand);
    }
    let mut core = Step::new(step.program);
    for arg in step.args {
        core = core.arg(arg);
    }
    for entry in step.env {
        core = core.env(entry.name, entry.value);
    }
    for name in step.env_unset {
        core = core.env_unset(name);
    }
    if let Some(cwd) = step.cwd {
        core = core.cwd(cwd);
    }
    if let Some(millis) = step.timeout_millis {
        core = core.timeout(Duration::from_millis(millis));
    }
    for mount in step.volumes {
        core = core.volume(volume_mount_from_proto(mount)?);
    }
    if let Some(enabled) = step.network {
        core = core.network(enabled);
    }
    Ok(core)
}

/// Convert one core volume mount to a wire volume mount.
fn volume_mount_to_proto(mount: &VolumeMount) -> crate::proto::pb::VolumeMount {
    crate::proto::pb::VolumeMount {
        name: mount.volume.as_str().to_owned(),
        path: mount.path.clone(),
        size: mount.size,
        fresh: mount.fresh,
        overlay: mount.overlay,
    }
}

/// Convert one wire volume mount to a core volume mount.
fn volume_mount_from_proto(mount: crate::proto::pb::VolumeMount) -> Result<VolumeMount> {
    let name: VolumeName = mount.name.parse()?;
    let size = mount.size;
    let mut mount = VolumeMount::new(name, mount.path)
        .fresh(mount.fresh)
        .overlay(mount.overlay);
    if let Some(size) = size {
        mount = mount.size(size);
    }
    Ok(mount)
}

/// Convert core resources to the wire form.
fn resources_to_proto(resources: &Resources) -> crate::proto::pb::Resources {
    crate::proto::pb::Resources {
        vcpus: u32::from(resources.vcpus),
        memory_mib: resources.memory_mib,
        disk_mib: resources.disk_mib,
    }
}

/// Convert wire resources to the core form.
///
/// Zero vCPUs pass through. The server resolves zero to its host
/// budget. A vCPU count above 255 is an error. A zero `memory_mib`
/// value is an error.
fn resources_from_proto(resources: crate::proto::pb::Resources) -> Result<Resources> {
    let vcpus = u8::try_from(resources.vcpus)
        .ok()
        .ok_or_else(|| Error::InvalidResource {
            field: "vcpus",
            value: u64::from(resources.vcpus),
            max: u64::from(u8::MAX),
        })?;
    if resources.memory_mib == 0 {
        return Err(Error::InvalidResource {
            field: "memory_mib",
            value: 0,
            max: u64::from(u32::MAX),
        });
    }
    let disk_mib = resources.disk_mib;
    Ok(Resources::new(vcpus, resources.memory_mib).with_disk_mib(disk_mib))
}

/// Convert env pairs to wire entries. The order stays as in the list.
fn env_to_proto(env: &[(String, String)]) -> Vec<crate::proto::pb::EnvEntry> {
    env.iter()
        .map(|(name, value)| crate::proto::pb::EnvEntry {
            name: name.clone(),
            value: value.clone(),
        })
        .collect()
}

/// Convert a duration to milliseconds for the wire. A duration past the
/// `u64` range converts to `u64::MAX` milliseconds.
fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Convert one core started step to a wire started step.
pub(crate) fn step_started_to_proto(step: &StartedStep) -> crate::proto::pb::StepStarted {
    crate::proto::pb::StepStarted {
        index: step.index,
        name: step.name.clone(),
    }
}

/// Convert one wire started step to a core started step.
pub(crate) fn step_started_from_proto(step: crate::proto::pb::StepStarted) -> StartedStep {
    StartedStep::new(step.index, step.name)
}

/// Convert one step result to a wire step result.
pub(crate) fn step_result_to_proto(result: &StepResult) -> crate::proto::pb::StepResult {
    crate::proto::pb::StepResult {
        program: result.program.clone(),
        code: result.code,
        timed_out: result.timed_out,
        stdout: result.stdout.clone(),
        stderr: result.stderr.clone(),
        stdout_truncated: result.stdout_truncated,
        stderr_truncated: result.stderr_truncated,
    }
}

/// Convert one owned core output chunk to a wire output chunk.
///
/// The `name` value carries the step name from the client configuration.
/// The name can be empty. The conversion moves the chunk bytes into the
/// wire value and avoids a second copy.
pub(crate) fn step_output_chunk_into_proto(
    chunk: StepOutputChunk,
    name: &str,
) -> crate::proto::pb::StepOutputChunk {
    crate::proto::pb::StepOutputChunk {
        index: chunk.index,
        name: name.to_owned(),
        stream: output_stream_to_proto(chunk.stream) as i32,
        data: chunk.data,
    }
}

/// Convert one wire output chunk to a core output chunk and the step name.
///
/// An unknown stream converts to standard output.
pub(crate) fn step_output_chunk_from_proto(
    chunk: crate::proto::pb::StepOutputChunk,
) -> (StepOutputChunk, String) {
    (
        StepOutputChunk::new(
            chunk.index,
            output_stream_from_proto(chunk.stream),
            chunk.data,
        ),
        chunk.name,
    )
}

/// Convert a core output stream to a wire output stream.
fn output_stream_to_proto(stream: OutputStream) -> crate::proto::pb::StepOutputStream {
    match stream {
        OutputStream::Stdout => crate::proto::pb::StepOutputStream::Stdout,
        OutputStream::Stderr => crate::proto::pb::StepOutputStream::Stderr,
        _ => crate::proto::pb::StepOutputStream::Unspecified,
    }
}

/// Convert a wire output stream to a core output stream.
///
/// An unknown stream converts to standard output.
fn output_stream_from_proto(stream: i32) -> OutputStream {
    if stream == crate::proto::pb::StepOutputStream::Stderr as i32 {
        OutputStream::Stderr
    } else {
        OutputStream::Stdout
    }
}

/// Return the text form of one queued reason.
///
/// The resources reason converts to `resources`.
/// The volume reason converts to `volume {name}`.
pub(crate) fn queued_reason_text(reason: &QueuedReason) -> String {
    match reason {
        QueuedReason::Resources => "resources".to_owned(),
        QueuedReason::Volume(volume) => format!("volume {volume}"),
        _ => "resources".to_owned(),
    }
}

/// One queued notice from the wire.
///
/// The reason keeps the wire text form.
/// The waited time is absent for an old server.
/// The position is absent for an old server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QueuedWireNotice {
    /// The wait reason text. The text is `resources` or `volume {name}`.
    pub reason: String,
    /// The waited time from the server. The value is `None` for an old server.
    pub waited: Option<Duration>,
    /// The 1-based queue position. The value is `None` for an old server.
    pub position: Option<u32>,
}

/// Convert one queued notice to the wire form.
pub(crate) fn job_queued_to_proto(notice: &QueuedNotice) -> crate::proto::pb::JobQueued {
    crate::proto::pb::JobQueued {
        reason: queued_reason_text(&notice.reason),
        waited_millis: Some(millis(notice.waited)),
        position: Some(notice.position),
    }
}

/// Convert one wire queued event to a wire notice.
///
/// Absent fields stay absent. An old server sends no waited time.
/// An old server sends no position.
pub(crate) fn job_queued_from_proto(queued: crate::proto::pb::JobQueued) -> QueuedWireNotice {
    QueuedWireNotice {
        reason: queued.reason,
        waited: queued.waited_millis.map(duration_from_millis),
        position: queued.position,
    }
}

/// Convert milliseconds from the wire to a duration.
fn duration_from_millis(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

/// Convert one core boot report to a wire boot report.
pub(crate) fn boot_report_to_proto(report: &BootReport) -> crate::proto::pb::BootReport {
    crate::proto::pb::BootReport {
        outcome: report.outcome.as_str().to_owned(),
        phase: report.phase.map(|phase| phase.as_str().to_owned()),
        time_taken_millis: millis(report.time_taken),
        disk_millis: report.phase_time(BootPhase::Disk).map(millis),
        vm_millis: report.phase_time(BootPhase::Vm).map(millis),
        guest_millis: report.phase_time(BootPhase::Guest).map(millis),
        root_millis: report.phase_time(BootPhase::Root).map(millis),
        monitor_millis: report.phase_time(BootPhase::Monitor).map(millis),
        mounts_millis: report.phase_time(BootPhase::Mounts).map(millis),
        network_millis: report.phase_time(BootPhase::Network).map(millis),
    }
}

/// Convert one wire boot report to a core boot report.
///
/// Return `None` when the outcome name is unknown. An unknown phase name
/// stays absent. A future server outcome must not read as success.
pub(crate) fn boot_report_from_proto(report: crate::proto::pb::BootReport) -> Option<BootReport> {
    let mut core = BootReport::default();
    core.outcome = report.outcome.parse::<BootOutcome>().ok()?;
    core.phase = report
        .phase
        .as_deref()
        .and_then(|phase| phase.parse::<BootPhase>().ok());
    core.time_taken = duration_from_millis(report.time_taken_millis);
    let values = [
        (BootPhase::Disk, report.disk_millis),
        (BootPhase::Vm, report.vm_millis),
        (BootPhase::Guest, report.guest_millis),
        (BootPhase::Root, report.root_millis),
        (BootPhase::Monitor, report.monitor_millis),
        (BootPhase::Mounts, report.mounts_millis),
        (BootPhase::Network, report.network_millis),
    ];
    for (phase, value) in values {
        let Some(value) = value else {
            continue;
        };
        let mut entry = BootPhaseReport::default();
        entry.phase = phase;
        entry.time_taken = duration_from_millis(value);
        core.phases.push(entry);
    }
    Some(core)
}

/// Convert one core step report to a wire step report.
pub(crate) fn step_report_to_proto(report: &StepReport) -> crate::proto::pb::StepReport {
    crate::proto::pb::StepReport {
        step_name: report.step_name.clone(),
        time_taken_millis: millis(report.time_taken),
        cpu_seconds_millis: millis(report.cpu_seconds),
        cpu_percent_avg: report.cpu_percent_avg,
        ram_peak_bytes: report.ram_peak_bytes,
        net_rx_bytes: report.net_rx_bytes,
        net_tx_bytes: report.net_tx_bytes,
        disk_read_bytes: report.disk_read_bytes,
        disk_written_bytes: report.disk_written_bytes,
        mounts: report.mounts.iter().map(mount_step_to_proto).collect(),
        cpu_peak_percent: report.cpu_peak_percent,
    }
}

/// Convert one wire step report to a core step report.
pub(crate) fn step_report_from_proto(report: crate::proto::pb::StepReport) -> StepReport {
    let mut core = StepReport::default();
    core.step_name = report.step_name;
    core.time_taken = duration_from_millis(report.time_taken_millis);
    core.cpu_seconds = duration_from_millis(report.cpu_seconds_millis);
    core.cpu_percent_avg = report.cpu_percent_avg;
    core.ram_peak_bytes = report.ram_peak_bytes;
    core.net_rx_bytes = report.net_rx_bytes;
    core.net_tx_bytes = report.net_tx_bytes;
    core.disk_read_bytes = report.disk_read_bytes;
    core.disk_written_bytes = report.disk_written_bytes;
    core.cpu_peak_percent = report.cpu_peak_percent;
    core.mounts = report
        .mounts
        .into_iter()
        .map(mount_step_from_proto)
        .collect();
    core
}

/// Convert one core job report to a wire job report.
pub(crate) fn job_report_to_proto(report: &JobReport) -> crate::proto::pb::JobReport {
    crate::proto::pb::JobReport {
        time_taken_millis: millis(report.time_taken),
        steps: report.steps.iter().map(step_report_to_proto).collect(),
        cpu_seconds_millis: millis(report.cpu_seconds_total),
        cpu_percent_avg: report.cpu_percent_avg,
        ram_peak_bytes: report.ram_peak_bytes,
        ram_peak_step: report.ram_peak_step.clone(),
        net_rx_bytes: report.net_rx_bytes,
        net_tx_bytes: report.net_tx_bytes,
        net_total_bytes: report.net_total_bytes,
        disk_read_bytes: report.disk_read_bytes,
        disk_written_bytes: report.disk_written_bytes,
        disk_total_bytes: report.disk_total_bytes,
        mounts: report.mounts.iter().map(mount_usage_to_proto).collect(),
        host_disks: report.host_disks.iter().map(host_disk_to_proto).collect(),
        host_total_bytes: report.host_total_bytes,
        host_delta_bytes: report.host_delta_bytes,
        cpu_peak_percent: report.cpu_peak_percent,
    }
}

/// Convert one wire job report to a core job report.
pub(crate) fn job_report_from_proto(report: crate::proto::pb::JobReport) -> JobReport {
    let mut core = JobReport::default();
    core.time_taken = duration_from_millis(report.time_taken_millis);
    core.steps = report
        .steps
        .into_iter()
        .map(step_report_from_proto)
        .collect();
    core.cpu_seconds_total = duration_from_millis(report.cpu_seconds_millis);
    core.cpu_percent_avg = report.cpu_percent_avg;
    core.ram_peak_bytes = report.ram_peak_bytes;
    core.ram_peak_step = report.ram_peak_step;
    core.net_rx_bytes = report.net_rx_bytes;
    core.net_tx_bytes = report.net_tx_bytes;
    core.net_total_bytes = report.net_total_bytes;
    core.disk_read_bytes = report.disk_read_bytes;
    core.disk_written_bytes = report.disk_written_bytes;
    core.disk_total_bytes = report.disk_total_bytes;
    core.mounts = report
        .mounts
        .into_iter()
        .map(mount_usage_from_proto)
        .collect();
    core.host_disks = report
        .host_disks
        .into_iter()
        .map(host_disk_from_proto)
        .collect();
    core.host_total_bytes = report.host_total_bytes;
    core.host_delta_bytes = report.host_delta_bytes;
    core.cpu_peak_percent = report.cpu_peak_percent;
    core
}

/// Convert one core monitor sample to a wire monitor sample.
///
/// The `job_id` value names the server job that produced the sample.
/// The field stays absent for a sample without a job.
pub(crate) fn monitor_sample_to_proto(
    sample: &VmMonitorSample,
    job_id: Option<u64>,
) -> crate::proto::pb::MonitorSample {
    crate::proto::pb::MonitorSample {
        job_id,
        step_name: sample.step_name.clone(),
        elapsed_in_step_millis: millis(sample.elapsed_in_step),
        elapsed_in_job_millis: millis(sample.elapsed_in_job),
        cpu_percent: sample.cpu_percent,
        cpu_seconds_since_previous_millis: millis(sample.cpu_seconds_since_previous),
        ram_used_bytes: sample.ram_used_bytes,
        ram_alloc_bytes: sample.ram_alloc_bytes,
        ram_percent: sample.ram_percent,
        ram_peak_bytes: sample.ram_peak_bytes,
        net_rx_total_bytes: sample.net_rx_total_bytes,
        net_tx_total_bytes: sample.net_tx_total_bytes,
        net_rx_bytes_per_second: sample.net_rx_bytes_per_second,
        net_tx_bytes_per_second: sample.net_tx_bytes_per_second,
        disk_read_total_bytes: sample.disk_read_total_bytes,
        disk_written_total_bytes: sample.disk_written_total_bytes,
        disk_read_bytes_per_second: sample.disk_read_bytes_per_second,
        disk_written_bytes_per_second: sample.disk_written_bytes_per_second,
        mounts: sample.mounts.iter().map(mount_usage_to_proto).collect(),
    }
}

/// Convert one wire monitor sample to a core monitor sample.
///
/// The receipt time is the client receipt time.
pub(crate) fn monitor_sample_from_proto(
    sample: crate::proto::pb::MonitorSample,
) -> VmMonitorSample {
    let mut core = VmMonitorSample::default();
    core.step_name = sample.step_name;
    core.elapsed_in_step = duration_from_millis(sample.elapsed_in_step_millis);
    core.elapsed_in_job = duration_from_millis(sample.elapsed_in_job_millis);
    core.cpu_percent = sample.cpu_percent;
    core.cpu_seconds_since_previous =
        duration_from_millis(sample.cpu_seconds_since_previous_millis);
    core.ram_used_bytes = sample.ram_used_bytes;
    core.ram_alloc_bytes = sample.ram_alloc_bytes;
    core.ram_percent = sample.ram_percent;
    core.ram_peak_bytes = sample.ram_peak_bytes;
    core.net_rx_total_bytes = sample.net_rx_total_bytes;
    core.net_tx_total_bytes = sample.net_tx_total_bytes;
    core.net_rx_bytes_per_second = sample.net_rx_bytes_per_second;
    core.net_tx_bytes_per_second = sample.net_tx_bytes_per_second;
    core.disk_read_total_bytes = sample.disk_read_total_bytes;
    core.disk_written_total_bytes = sample.disk_written_total_bytes;
    core.disk_read_bytes_per_second = sample.disk_read_bytes_per_second;
    core.disk_written_bytes_per_second = sample.disk_written_bytes_per_second;
    core.mounts = sample
        .mounts
        .into_iter()
        .map(mount_usage_from_proto)
        .collect();
    core
}

/// Convert one progress event to a wire progress event.
///
/// Fields that the event kind does not use stay at the zero value.
pub(crate) fn progress_to_proto(event: &ProgressEvent) -> crate::proto::pb::ProgressEvent {
    use crate::proto::pb::ProgressKind;

    let mut wire = crate::proto::pb::ProgressEvent {
        kind: ProgressKind::Unspecified as i32,
        ..Default::default()
    };
    match event {
        ProgressEvent::PullStarted { reference } => {
            wire.kind = ProgressKind::PullStarted as i32;
            wire.reference = reference.clone();
        }
        ProgressEvent::ManifestResolved {
            manifest_digest,
            platform,
            layers,
            total_layer_bytes,
        } => {
            wire.kind = ProgressKind::ManifestResolved as i32;
            wire.manifest_digest = manifest_digest.clone();
            wire.platform = platform.clone();
            wire.layers = count32(*layers);
            wire.total_bytes = *total_layer_bytes;
        }
        ProgressEvent::LayerDownloadStarted {
            index,
            total,
            digest,
            total_bytes,
        } => {
            wire.kind = ProgressKind::LayerDownloadStarted as i32;
            wire.index = count32(*index);
            wire.total = count32(*total);
            wire.digest = digest.clone();
            wire.size = *total_bytes;
        }
        ProgressEvent::LayerDownloadProgress {
            index,
            total,
            digest,
            done_bytes,
            total_bytes,
        } => {
            wire.kind = ProgressKind::LayerDownloadProgress as i32;
            wire.index = count32(*index);
            wire.total = count32(*total);
            wire.digest = digest.clone();
            wire.done_bytes = *done_bytes;
            wire.total_bytes = *total_bytes;
        }
        ProgressEvent::LayerDownloaded {
            index,
            total,
            digest,
            total_bytes,
            elapsed,
        } => {
            wire.kind = ProgressKind::LayerDownloaded as i32;
            wire.index = count32(*index);
            wire.total = count32(*total);
            wire.digest = digest.clone();
            wire.size = *total_bytes;
            wire.elapsed_millis = millis(*elapsed);
        }
        ProgressEvent::LayerCached {
            index,
            total,
            digest,
            total_bytes,
        } => {
            wire.kind = ProgressKind::LayerCached as i32;
            wire.index = count32(*index);
            wire.total = count32(*total);
            wire.digest = digest.clone();
            wire.size = *total_bytes;
        }
        ProgressEvent::PullFinished {
            reference,
            manifest_digest,
            downloaded_layers,
            cached_layers,
            image_existed,
        } => {
            wire.kind = ProgressKind::PullFinished as i32;
            wire.reference = reference.clone();
            wire.manifest_digest = manifest_digest.clone();
            wire.downloaded = count32(*downloaded_layers);
            wire.cached = count32(*cached_layers);
            wire.image_existed = *image_existed;
        }
        ProgressEvent::BaseDiskBuildStarted {
            reference,
            manifest_digest,
            layers,
        } => {
            wire.kind = ProgressKind::BaseDiskBuildStarted as i32;
            wire.reference = reference.clone();
            wire.manifest_digest = manifest_digest.clone();
            wire.layers = count32(*layers);
        }
        ProgressEvent::LayerExtractStarted {
            index,
            total,
            digest,
        } => {
            wire.kind = ProgressKind::LayerExtractStarted as i32;
            wire.index = count32(*index);
            wire.total = count32(*total);
            wire.digest = digest.clone();
        }
        ProgressEvent::LayerExtractProgress {
            index,
            total,
            digest,
            done_bytes,
            total_bytes,
        } => {
            wire.kind = ProgressKind::LayerExtractProgress as i32;
            wire.index = count32(*index);
            wire.total = count32(*total);
            wire.digest = digest.clone();
            wire.done_bytes = *done_bytes;
            wire.total_bytes = *total_bytes;
        }
        ProgressEvent::LayerExtracted {
            index,
            total,
            digest,
            elapsed,
        } => {
            wire.kind = ProgressKind::LayerExtracted as i32;
            wire.index = count32(*index);
            wire.total = count32(*total);
            wire.digest = digest.clone();
            wire.elapsed_millis = millis(*elapsed);
        }
        ProgressEvent::DiskConvertProgress {
            done_bytes,
            total_bytes,
        } => {
            wire.kind = ProgressKind::DiskConvertProgress as i32;
            wire.done_bytes = *done_bytes;
            wire.total_bytes = *total_bytes;
        }
        ProgressEvent::ExportStarted { total_bytes } => {
            wire.kind = ProgressKind::ExportStarted as i32;
            wire.total_bytes = *total_bytes;
        }
        ProgressEvent::ExportProgress {
            done_bytes,
            total_bytes,
        } => {
            wire.kind = ProgressKind::ExportProgress as i32;
            wire.done_bytes = *done_bytes;
            wire.total_bytes = *total_bytes;
        }
        ProgressEvent::ExportFinished {
            done_bytes,
            total_bytes,
        } => {
            wire.kind = ProgressKind::ExportFinished as i32;
            wire.done_bytes = *done_bytes;
            wire.total_bytes = *total_bytes;
        }
        ProgressEvent::VolumeCompactStarted { label, total_bytes } => {
            wire.kind = ProgressKind::VolumeCompactStarted as i32;
            wire.label = label.clone();
            wire.total_bytes = *total_bytes;
        }
        ProgressEvent::VolumeCompactProgress {
            label,
            done_bytes,
            total_bytes,
        } => {
            wire.kind = ProgressKind::VolumeCompactProgress as i32;
            wire.label = label.clone();
            wire.done_bytes = *done_bytes;
            wire.total_bytes = *total_bytes;
        }
        ProgressEvent::VolumeCompactFinished {
            label,
            done_bytes,
            total_bytes,
            completed,
        } => {
            wire.kind = ProgressKind::VolumeCompactFinished as i32;
            wire.label = label.clone();
            wire.done_bytes = *done_bytes;
            wire.total_bytes = *total_bytes;
            wire.completed = *completed;
        }
        ProgressEvent::VolumeSaveStarted { label, total_bytes } => {
            wire.kind = ProgressKind::VolumeSaveStarted as i32;
            wire.label = label.clone();
            wire.total_bytes = *total_bytes;
        }
        ProgressEvent::VolumeSaveProgress {
            label,
            done_bytes,
            total_bytes,
        } => {
            wire.kind = ProgressKind::VolumeSaveProgress as i32;
            wire.label = label.clone();
            wire.done_bytes = *done_bytes;
            wire.total_bytes = *total_bytes;
        }
        ProgressEvent::VolumeSaveFinished {
            label,
            done_bytes,
            total_bytes,
            stored_bytes,
        } => {
            wire.kind = ProgressKind::VolumeSaveFinished as i32;
            wire.label = label.clone();
            wire.done_bytes = *done_bytes;
            wire.total_bytes = *total_bytes;
            wire.stored_bytes = *stored_bytes;
        }
        ProgressEvent::VolumeSaveCancelled {
            label,
            done_bytes,
            total_bytes,
        } => {
            wire.kind = ProgressKind::VolumeSaveCancelled as i32;
            wire.label = label.clone();
            wire.done_bytes = *done_bytes;
            wire.total_bytes = *total_bytes;
        }
        ProgressEvent::DiskStored {
            virtual_bytes,
            stored_bytes,
        } => {
            wire.kind = ProgressKind::DiskStored as i32;
            wire.virtual_bytes = *virtual_bytes;
            wire.stored_bytes = *stored_bytes;
        }
        ProgressEvent::BaseDiskReady {
            manifest_digest,
            virtual_bytes,
            stored_bytes,
        } => {
            wire.kind = ProgressKind::BaseDiskReady as i32;
            wire.manifest_digest = manifest_digest.clone();
            wire.virtual_bytes = *virtual_bytes;
            wire.stored_bytes = *stored_bytes;
        }
        ProgressEvent::BaseDiskCached { manifest_digest } => {
            wire.kind = ProgressKind::BaseDiskCached as i32;
            wire.manifest_digest = manifest_digest.clone();
        }
        ProgressEvent::PrepareStarted { volumes, snapshots } => {
            wire.kind = ProgressKind::PrepareStarted as i32;
            wire.volumes = count32(*volumes);
            wire.snapshots = count32(*snapshots);
        }
        ProgressEvent::PrepareFinished { elapsed, completed } => {
            wire.kind = ProgressKind::PrepareFinished as i32;
            wire.elapsed_millis = millis(*elapsed);
            wire.completed = *completed;
        }
        ProgressEvent::VolumePrepareStarted { label, total_bytes } => {
            wire.kind = ProgressKind::VolumePrepareStarted as i32;
            wire.label = label.clone();
            wire.total_bytes = *total_bytes;
        }
        ProgressEvent::VolumePrepareProgress {
            label,
            done_bytes,
            total_bytes,
        } => {
            wire.kind = ProgressKind::VolumePrepareProgress as i32;
            wire.label = label.clone();
            wire.done_bytes = *done_bytes;
            wire.total_bytes = *total_bytes;
        }
        ProgressEvent::VolumePrepareFinished {
            label,
            done_bytes,
            total_bytes,
            elapsed,
            completed,
        } => {
            wire.kind = ProgressKind::VolumePrepareFinished as i32;
            wire.label = label.clone();
            wire.done_bytes = *done_bytes;
            wire.total_bytes = *total_bytes;
            wire.elapsed_millis = millis(*elapsed);
            wire.completed = *completed;
        }
        ProgressEvent::SnapshotPrepareStarted { label } => {
            wire.kind = ProgressKind::SnapshotPrepareStarted as i32;
            wire.label = label.clone();
        }
        ProgressEvent::SnapshotPrepareProgress {
            label,
            done_bytes,
            total_bytes,
        } => {
            wire.kind = ProgressKind::SnapshotPrepareProgress as i32;
            wire.label = label.clone();
            wire.done_bytes = *done_bytes;
            wire.total_bytes = *total_bytes;
        }
        ProgressEvent::SnapshotPrepareFinished {
            label,
            done_bytes,
            total_bytes,
            elapsed,
            completed,
        } => {
            wire.kind = ProgressKind::SnapshotPrepareFinished as i32;
            wire.label = label.clone();
            wire.done_bytes = *done_bytes;
            wire.total_bytes = *total_bytes;
            wire.elapsed_millis = millis(*elapsed);
            wire.completed = *completed;
        }
        // Snapshot spool and upload progress stays on the client.
        // The wire format carries the prepare events, not the snapshot
        // spool and upload events. The server reports its own receive
        // progress in the server log.
        ProgressEvent::SnapshotSpoolStarted { .. }
        | ProgressEvent::SnapshotSpoolProgress { .. }
        | ProgressEvent::SnapshotSpoolFinished { .. }
        | ProgressEvent::SnapshotUploadStarted { .. }
        | ProgressEvent::SnapshotUploadProgress { .. }
        | ProgressEvent::SnapshotUploadFinished { .. } => {}
        _ => {}
    }
    wire
}

/// Convert one wire progress event to a progress event.
///
/// The function returns `None` for an unspecified or unknown kind.
/// A client can ignore a future kind from a newer server.
pub(crate) fn progress_from_proto(wire: crate::proto::pb::ProgressEvent) -> Option<ProgressEvent> {
    use crate::proto::pb::ProgressKind;

    let index = wire.index as usize;
    let total = wire.total as usize;
    let elapsed = duration_from_millis(wire.elapsed_millis);
    let event = match wire.kind {
        x if x == ProgressKind::PullStarted as i32 => ProgressEvent::PullStarted {
            reference: wire.reference,
        },
        x if x == ProgressKind::ManifestResolved as i32 => ProgressEvent::ManifestResolved {
            manifest_digest: wire.manifest_digest,
            platform: wire.platform,
            layers: wire.layers as usize,
            total_layer_bytes: wire.total_bytes,
        },
        x if x == ProgressKind::LayerDownloadStarted as i32 => {
            ProgressEvent::LayerDownloadStarted {
                index,
                total,
                digest: wire.digest,
                total_bytes: wire.size,
            }
        }
        x if x == ProgressKind::LayerDownloadProgress as i32 => {
            ProgressEvent::LayerDownloadProgress {
                index,
                total,
                digest: wire.digest,
                done_bytes: wire.done_bytes,
                total_bytes: wire.total_bytes,
            }
        }
        x if x == ProgressKind::LayerDownloaded as i32 => ProgressEvent::LayerDownloaded {
            index,
            total,
            digest: wire.digest,
            total_bytes: wire.size,
            elapsed,
        },
        x if x == ProgressKind::LayerCached as i32 => ProgressEvent::LayerCached {
            index,
            total,
            digest: wire.digest,
            total_bytes: wire.size,
        },
        x if x == ProgressKind::PullFinished as i32 => ProgressEvent::PullFinished {
            reference: wire.reference,
            manifest_digest: wire.manifest_digest,
            downloaded_layers: wire.downloaded as usize,
            cached_layers: wire.cached as usize,
            image_existed: wire.image_existed,
        },
        x if x == ProgressKind::BaseDiskBuildStarted as i32 => {
            ProgressEvent::BaseDiskBuildStarted {
                reference: wire.reference,
                manifest_digest: wire.manifest_digest,
                layers: wire.layers as usize,
            }
        }
        x if x == ProgressKind::LayerExtractStarted as i32 => ProgressEvent::LayerExtractStarted {
            index,
            total,
            digest: wire.digest,
        },
        x if x == ProgressKind::LayerExtractProgress as i32 => {
            ProgressEvent::LayerExtractProgress {
                index,
                total,
                digest: wire.digest,
                done_bytes: wire.done_bytes,
                total_bytes: wire.total_bytes,
            }
        }
        x if x == ProgressKind::LayerExtracted as i32 => ProgressEvent::LayerExtracted {
            index,
            total,
            digest: wire.digest,
            elapsed,
        },
        x if x == ProgressKind::DiskConvertProgress as i32 => ProgressEvent::DiskConvertProgress {
            done_bytes: wire.done_bytes,
            total_bytes: wire.total_bytes,
        },
        x if x == ProgressKind::ExportStarted as i32 => ProgressEvent::ExportStarted {
            total_bytes: wire.total_bytes,
        },
        x if x == ProgressKind::ExportProgress as i32 => ProgressEvent::ExportProgress {
            done_bytes: wire.done_bytes,
            total_bytes: wire.total_bytes,
        },
        x if x == ProgressKind::ExportFinished as i32 => ProgressEvent::ExportFinished {
            done_bytes: wire.done_bytes,
            total_bytes: wire.total_bytes,
        },
        x if x == ProgressKind::VolumeCompactStarted as i32 => {
            ProgressEvent::VolumeCompactStarted {
                label: wire.label,
                total_bytes: wire.total_bytes,
            }
        }
        x if x == ProgressKind::VolumeCompactProgress as i32 => {
            ProgressEvent::VolumeCompactProgress {
                label: wire.label,
                done_bytes: wire.done_bytes,
                total_bytes: wire.total_bytes,
            }
        }
        x if x == ProgressKind::VolumeCompactFinished as i32 => {
            ProgressEvent::VolumeCompactFinished {
                label: wire.label,
                done_bytes: wire.done_bytes,
                total_bytes: wire.total_bytes,
                completed: wire.completed,
            }
        }
        x if x == ProgressKind::VolumeSaveStarted as i32 => ProgressEvent::VolumeSaveStarted {
            label: wire.label,
            total_bytes: wire.total_bytes,
        },
        x if x == ProgressKind::VolumeSaveProgress as i32 => ProgressEvent::VolumeSaveProgress {
            label: wire.label,
            done_bytes: wire.done_bytes,
            total_bytes: wire.total_bytes,
        },
        x if x == ProgressKind::VolumeSaveFinished as i32 => ProgressEvent::VolumeSaveFinished {
            label: wire.label,
            done_bytes: wire.done_bytes,
            total_bytes: wire.total_bytes,
            stored_bytes: wire.stored_bytes,
        },
        x if x == ProgressKind::VolumeSaveCancelled as i32 => ProgressEvent::VolumeSaveCancelled {
            label: wire.label,
            done_bytes: wire.done_bytes,
            total_bytes: wire.total_bytes,
        },
        x if x == ProgressKind::DiskStored as i32 => ProgressEvent::DiskStored {
            virtual_bytes: wire.virtual_bytes,
            stored_bytes: wire.stored_bytes,
        },
        x if x == ProgressKind::BaseDiskReady as i32 => ProgressEvent::BaseDiskReady {
            manifest_digest: wire.manifest_digest,
            virtual_bytes: wire.virtual_bytes,
            stored_bytes: wire.stored_bytes,
        },
        x if x == ProgressKind::BaseDiskCached as i32 => ProgressEvent::BaseDiskCached {
            manifest_digest: wire.manifest_digest,
        },
        x if x == ProgressKind::PrepareStarted as i32 => ProgressEvent::PrepareStarted {
            volumes: wire.volumes as usize,
            snapshots: wire.snapshots as usize,
        },
        x if x == ProgressKind::PrepareFinished as i32 => ProgressEvent::PrepareFinished {
            elapsed,
            completed: wire.completed,
        },
        x if x == ProgressKind::VolumePrepareStarted as i32 => {
            ProgressEvent::VolumePrepareStarted {
                label: wire.label,
                total_bytes: wire.total_bytes,
            }
        }
        x if x == ProgressKind::VolumePrepareProgress as i32 => {
            ProgressEvent::VolumePrepareProgress {
                label: wire.label,
                done_bytes: wire.done_bytes,
                total_bytes: wire.total_bytes,
            }
        }
        x if x == ProgressKind::VolumePrepareFinished as i32 => {
            ProgressEvent::VolumePrepareFinished {
                label: wire.label,
                done_bytes: wire.done_bytes,
                total_bytes: wire.total_bytes,
                elapsed,
                completed: wire.completed,
            }
        }
        x if x == ProgressKind::SnapshotPrepareStarted as i32 => {
            ProgressEvent::SnapshotPrepareStarted { label: wire.label }
        }
        x if x == ProgressKind::SnapshotPrepareProgress as i32 => {
            ProgressEvent::SnapshotPrepareProgress {
                label: wire.label,
                done_bytes: wire.done_bytes,
                total_bytes: wire.total_bytes,
            }
        }
        x if x == ProgressKind::SnapshotPrepareFinished as i32 => {
            ProgressEvent::SnapshotPrepareFinished {
                label: wire.label,
                done_bytes: wire.done_bytes,
                total_bytes: wire.total_bytes,
                elapsed,
                completed: wire.completed,
            }
        }
        _ => return None,
    };
    Some(event)
}

/// Convert a count to the wire count type. A huge count becomes the maximum.
fn count32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

/// Convert one core host disk usage to a wire host disk usage.
fn host_disk_to_proto(disk: &HostDiskUsage) -> crate::proto::pb::HostDiskUsage {
    crate::proto::pb::HostDiskUsage {
        role: disk.role.clone(),
        name: disk.name.clone(),
        file_name: disk.file_name.clone(),
        size_bytes: disk.size_bytes,
        delta_bytes: disk.delta_bytes,
    }
}

/// Convert one wire host disk usage to a core host disk usage.
fn host_disk_from_proto(disk: crate::proto::pb::HostDiskUsage) -> HostDiskUsage {
    let mut core = HostDiskUsage::default();
    core.role = disk.role;
    core.name = disk.name;
    core.file_name = disk.file_name;
    core.size_bytes = disk.size_bytes;
    core.delta_bytes = disk.delta_bytes;
    core
}

/// Convert one core mount usage to a wire mount usage.
fn mount_usage_to_proto(mount: &MountUsage) -> crate::proto::pb::MountUsage {
    crate::proto::pb::MountUsage {
        path: mount.path.clone(),
        total_bytes: mount.total_bytes,
        free_bytes: mount.free_bytes,
        available_bytes: mount.available_bytes,
        used_bytes: mount.used_bytes,
        total_files: mount.total_files,
        free_files: mount.free_files,
    }
}

/// Convert one wire mount usage to a core mount usage.
fn mount_usage_from_proto(mount: crate::proto::pb::MountUsage) -> MountUsage {
    let mut core = MountUsage::default();
    core.path = mount.path;
    core.total_bytes = mount.total_bytes;
    core.free_bytes = mount.free_bytes;
    core.available_bytes = mount.available_bytes;
    core.used_bytes = mount.used_bytes;
    core.total_files = mount.total_files;
    core.free_files = mount.free_files;
    core
}

/// Convert one core mount step report to a wire mount step report.
fn mount_step_to_proto(mount: &MountStepReport) -> crate::proto::pb::MountStepReport {
    crate::proto::pb::MountStepReport {
        path: mount.path.clone(),
        used_bytes: mount.used_bytes,
        peak_used_bytes: mount.peak_used_bytes,
        delta_used_bytes: mount.delta_used_bytes,
        total_bytes: mount.total_bytes,
        available_bytes: mount.available_bytes,
    }
}

/// Convert one wire mount step report to a core mount step report.
fn mount_step_from_proto(mount: crate::proto::pb::MountStepReport) -> MountStepReport {
    let mut core = MountStepReport::default();
    core.path = mount.path;
    core.used_bytes = mount.used_bytes;
    core.peak_used_bytes = mount.peak_used_bytes;
    core.delta_used_bytes = mount.delta_used_bytes;
    core.total_bytes = mount.total_bytes;
    core.available_bytes = mount.available_bytes;
    core
}

/// Convert one image record to a wire image.
pub(crate) fn image_to_proto(image: &Image) -> crate::proto::pb::Image {
    crate::proto::pb::Image {
        id: image.id.as_str().to_owned(),
        reference: image.reference.clone(),
        platform: image.platform.clone(),
        layer_bytes: image.layer_bytes,
    }
}

/// Convert one volume record to a wire volume.
pub(crate) fn volume_to_proto(volume: &Volume) -> crate::proto::pb::Volume {
    crate::proto::pb::Volume {
        name: volume.name.as_str().to_owned(),
        stored_bytes: volume.stored_bytes,
    }
}

/// Convert one base disk record to a wire base disk.
pub(crate) fn base_disk_to_proto(disk: &BaseDisk) -> crate::proto::pb::BaseDisk {
    crate::proto::pb::BaseDisk {
        key: disk.key.clone(),
        stored_bytes: disk.stored_bytes,
        reference: disk.reference.clone(),
    }
}

/// Convert one exported volume result to a wire value.
pub(crate) fn exported_volume_to_proto(
    exported: &cakwe_core::ExportedVolume,
) -> crate::proto::pb::ExportedVolume {
    crate::proto::pb::ExportedVolume {
        entries: exported.entries,
        skipped: exported.skipped,
        bytes: exported.bytes,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        boot_report_from_proto, boot_report_to_proto, config_step_names, job_from_proto,
        job_queued_from_proto, job_queued_to_proto, job_report_from_proto, job_report_to_proto,
        job_to_proto, monitor_sample_from_proto, monitor_sample_to_proto, progress_from_proto,
        progress_to_proto, resources_from_proto, resources_to_proto, step_output_chunk_from_proto,
        step_output_chunk_into_proto, step_report_from_proto, step_report_to_proto,
        step_started_from_proto, step_started_to_proto,
    };
    use crate::config::CakweConfig;
    use crate::error::Result;
    use cakwe_core::{
        BootOutcome, BootPhase, BootPhaseReport, BootReport, Job, OutputStream, ProgressEvent,
        QueuedNotice, QueuedReason, Resources, SnapshotMount, StartedStep, Step, VolumeMount,
        VolumeName,
    };

    #[test]
    fn job_round_trips_through_the_wire() -> Result<()> {
        let volume: VolumeName = "cargo:test".parse()?;
        let spool = std::path::PathBuf::from("/tmp/snapshot-0.tar");
        let mut sized = VolumeMount::new(volume.clone(), "/job-cache");
        sized = sized.size(cakwe_core::MIN_IMAGE_SIZE);
        sized = sized.overlay(true);
        let mut inner = VolumeMount::new(volume, "/cache");
        inner = inner.size(2 * cakwe_core::MIN_IMAGE_SIZE);
        inner = inner.fresh(true);
        let mut step = Step::sh("cargo test");
        step = step.env("RUSTFLAGS", "-D warnings");
        step = step.env_unset("CI");
        step = step.cwd("/work");
        step = step.timeout(std::time::Duration::from_secs(300));
        step = step.volume(inner);
        step = step.network(true);
        let mut job = Job::new("alpine:3.20");
        job = job.platform(crate::convert::parse_platform("linux/arm64")?);
        job = job.env("CI", "true");
        job = job.env_unset("IMAGE_ONLY");
        job = job.snapshot(SnapshotMount::new(spool.clone(), "/data"));
        job = job.snapshot(SnapshotMount::new(spool.clone(), "/input"));
        job = job.volume(sized);
        job = job.resources(Resources::new(4, 4096));
        job = job.step(step);
        job = job.network(false);
        let names = ["test".to_owned()];

        let wire = job_to_proto(&job, &names);
        assert_eq!(wire.snapshots.len(), 2);
        assert_eq!(wire.snapshots[0].snapshot_id, "snapshot-0");
        assert_eq!(
            wire.snapshots[1].snapshot_id, "snapshot-0",
            "one spool file shares one snapshot id"
        );
        let mut spools = std::collections::BTreeMap::new();
        spools.insert("snapshot-0".to_owned(), spool.clone());
        let (back, back_names) = job_from_proto(wire, &spools)?;

        assert_eq!(back_names, ["test"]);
        assert_eq!(back.image, "alpine:3.20");
        assert_eq!(
            back.platform.as_ref().map(ToString::to_string).as_deref(),
            Some("linux/arm64")
        );
        assert!(!back.network, "the job network value must stay false");
        assert_eq!(back.env, [("CI".to_owned(), "true".to_owned())]);
        assert_eq!(back.env_unset, ["IMAGE_ONLY"]);
        assert_eq!(back.snapshots.len(), 2);
        assert_eq!(back.snapshots[0].spool, spool);
        assert_eq!(back.snapshots[0].path, "/data");
        assert_eq!(back.snapshots[1].path, "/input");
        assert_eq!(back.volumes.len(), 1);
        assert_eq!(back.volumes[0].path, "/job-cache");
        assert_eq!(back.volumes[0].size, Some(cakwe_core::MIN_IMAGE_SIZE));
        assert!(!back.volumes[0].fresh, "the job volume keeps its contents");
        assert!(
            back.volumes[0].overlay,
            "the job volume mounts as an overlay"
        );
        assert_eq!(back.resources, Resources::new(4, 4096));
        assert_eq!(back.steps.len(), 1);
        let step = &back.steps[0];
        assert_eq!(step.name, "test");
        assert_eq!(step.program, "/bin/sh");
        assert_eq!(step.args, ["-c", "cargo test"]);
        assert_eq!(
            step.env,
            [("RUSTFLAGS".to_owned(), "-D warnings".to_owned())]
        );
        assert_eq!(step.env_unset, ["CI"]);
        assert_eq!(step.cwd.as_deref(), Some("/work"));
        assert_eq!(step.timeout, Some(std::time::Duration::from_secs(300)));
        assert_eq!(step.volumes.len(), 1);
        assert_eq!(step.volumes[0].volume.as_str(), "cargo:test");
        assert_eq!(step.volumes[0].size, Some(2 * cakwe_core::MIN_IMAGE_SIZE));
        assert!(step.volumes[0].fresh, "the step volume wipes at mount");
        assert!(
            !step.volumes[0].overlay,
            "the step volume mounts as a plain directory"
        );
        assert_eq!(step.network, Some(true));
        Ok(())
    }

    #[test]
    fn resources_from_proto_rejects_out_of_range_values() {
        let zero = resources_from_proto(crate::proto::pb::Resources {
            vcpus: 0,
            memory_mib: 2048,
            disk_mib: 0,
        });
        assert!(
            matches!(zero, Ok(resources) if resources.vcpus == 0),
            "zero vCPUs must pass through for server-side resolution: {zero:?}"
        );
        assert!(matches!(
            resources_from_proto(crate::proto::pb::Resources {
                vcpus: 256,
                memory_mib: 2048,
                disk_mib: 0,
            }),
            Err(crate::error::Error::InvalidResource { field: "vcpus", .. })
        ));
        assert!(matches!(
            resources_from_proto(crate::proto::pb::Resources {
                vcpus: 2,
                memory_mib: 0,
                disk_mib: 0,
            }),
            Err(crate::error::Error::InvalidResource {
                field: "memory_mib",
                ..
            })
        ));
    }

    #[test]
    fn resources_round_trip_through_the_wire() -> Result<()> {
        let core = Resources::new(4, 4096).with_disk_mib(8192);
        let wire = resources_to_proto(&core);
        assert_eq!(
            wire.disk_mib, 8192,
            "the wire value must carry the disk size"
        );
        let back = resources_from_proto(wire)?;
        assert_eq!(back, core, "the round trip must keep the disk size");
        Ok(())
    }

    #[test]
    fn job_from_proto_rejects_an_unknown_snapshot_id() {
        let wire = crate::proto::pb::Job {
            image: "alpine:3.20".to_owned(),
            platform: None,
            steps: Vec::new(),
            env: Vec::new(),
            env_unset: Vec::new(),
            snapshots: vec![crate::proto::pb::SnapshotMount {
                snapshot_id: "snapshot-9".to_owned(),
                path: "/data".to_owned(),
            }],
            network: Some(true),
            volumes: Vec::new(),
            resources: None,
        };
        let spools = std::collections::BTreeMap::new();

        let result = job_from_proto(wire, &spools);

        assert!(
            matches!(result, Err(crate::error::Error::UnknownSnapshotId(_))),
            "an unknown snapshot id must fail: {result:?}"
        );
    }

    #[test]
    fn job_from_proto_defaults_an_absent_network_to_enabled() -> Result<()> {
        let wire = crate::proto::pb::Job {
            image: "alpine:3.20".to_owned(),
            platform: None,
            steps: Vec::new(),
            env: Vec::new(),
            env_unset: Vec::new(),
            snapshots: Vec::new(),
            network: None,
            volumes: Vec::new(),
            resources: None,
        };
        let spools = std::collections::BTreeMap::new();

        let (job, _names) = job_from_proto(wire, &spools)?;

        assert_eq!(
            job.network,
            Job::default().network,
            "an absent network field must keep the core default"
        );
        Ok(())
    }

    #[test]
    fn config_step_names_come_from_the_configuration() -> Result<()> {
        let config = CakweConfig::from_yaml(
            "version: \"1\"\nimage: alpine\nsteps:\n  - name: one\n    cmd: [\"true\"]\n  - name: two\n    cmd: [\"true\"]\n",
        )?;

        assert_eq!(config_step_names(&config), ["one", "two"]);
        Ok(())
    }

    #[test]
    fn reports_round_trip_through_the_wire() {
        use crate::proto::pb;

        let wire_step = pb::StepReport {
            step_name: "build".to_owned(),
            time_taken_millis: 12500,
            cpu_seconds_millis: 3000,
            cpu_percent_avg: 24.0,
            ram_peak_bytes: 1024,
            net_rx_bytes: 1000,
            net_tx_bytes: 2000,
            disk_read_bytes: 512,
            disk_written_bytes: 1024,
            mounts: vec![pb::MountStepReport {
                path: "/cache".to_owned(),
                used_bytes: 4096,
                peak_used_bytes: 8192,
                delta_used_bytes: 1024,
                total_bytes: 16384,
                available_bytes: 12288,
            }],
            cpu_peak_percent: 75.0,
        };
        let wire_job = pb::JobReport {
            time_taken_millis: 30000,
            steps: vec![wire_step],
            cpu_seconds_millis: 6000,
            cpu_percent_avg: 20.0,
            ram_peak_bytes: 2048,
            ram_peak_step: Some("build".to_owned()),
            net_rx_bytes: 1000,
            net_tx_bytes: 2000,
            net_total_bytes: 3000,
            disk_read_bytes: 512,
            disk_written_bytes: 1024,
            disk_total_bytes: 1536,
            mounts: vec![pb::MountUsage {
                path: "/".to_owned(),
                total_bytes: 16384,
                free_bytes: 8192,
                available_bytes: 8192,
                used_bytes: 8192,
                total_files: 100,
                free_files: 90,
            }],
            host_disks: vec![pb::HostDiskUsage {
                role: "root".to_owned(),
                name: "root".to_owned(),
                file_name: "job.qcow2".to_owned(),
                size_bytes: Some(2048),
                delta_bytes: Some(512),
            }],
            host_total_bytes: 2048,
            host_delta_bytes: Some(512),
            cpu_peak_percent: 90.0,
        };
        let job = job_report_from_proto(wire_job.clone());

        let back = job_report_from_proto(job_report_to_proto(&job));

        assert_eq!(back, job);
        assert_eq!(job_report_to_proto(&job), wire_job);
        assert_eq!(back.steps[0].step_name, "build");
        assert_eq!(back.steps[0].mounts[0].peak_used_bytes, 8192);
        assert_eq!(back.host_disks[0].delta_bytes, Some(512));
    }

    #[test]
    fn boot_report_round_trips_through_the_wire()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut report = BootReport::default();
        report.outcome = BootOutcome::Failed;
        report.phase = Some(BootPhase::Root);
        report.time_taken = std::time::Duration::from_millis(700);
        for (phase, millis) in [
            (BootPhase::Disk, 100),
            (BootPhase::Vm, 200),
            (BootPhase::Guest, 300),
        ] {
            let mut entry = BootPhaseReport::default();
            entry.phase = phase;
            entry.time_taken = std::time::Duration::from_millis(millis);
            report.phases.push(entry);
        }

        let wire = boot_report_to_proto(&report);
        let back =
            boot_report_from_proto(wire.clone()).ok_or("the known boot report must decode")?;

        assert_eq!(wire.outcome, "failed");
        assert_eq!(wire.phase.as_deref(), Some("root"));
        assert_eq!(wire.time_taken_millis, 700);
        assert_eq!(wire.disk_millis, Some(100));
        assert_eq!(wire.root_millis, None);
        assert_eq!(back, report);
        assert_eq!(boot_report_to_proto(&back), wire);
        Ok(())
    }

    #[test]
    fn boot_report_with_unknown_outcome_does_not_decode_as_ok() {
        let wire = crate::proto::pb::BootReport {
            outcome: "future".to_owned(),
            phase: None,
            time_taken_millis: 100,
            disk_millis: Some(100),
            vm_millis: None,
            guest_millis: None,
            root_millis: None,
            monitor_millis: None,
            mounts_millis: None,
            network_millis: None,
        };

        assert_eq!(boot_report_from_proto(wire), None);
    }

    #[test]
    fn boot_report_with_all_phases_round_trips_through_the_wire()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut report = BootReport::default();
        report.outcome = BootOutcome::Ok;
        report.phase = None;
        report.time_taken = std::time::Duration::from_millis(2800);
        for (index, phase) in BootPhase::ALL.into_iter().enumerate() {
            let mut entry = BootPhaseReport::default();
            entry.phase = phase;
            entry.time_taken =
                std::time::Duration::from_millis(u64::try_from(index + 1).unwrap_or(1) * 100);
            report.phases.push(entry);
        }

        let wire = boot_report_to_proto(&report);
        let back = boot_report_from_proto(wire).ok_or("the boot report must decode")?;

        assert_eq!(back, report);
        Ok(())
    }

    #[test]
    fn monitor_sample_round_trips_through_the_wire() {
        use std::time::Duration;

        use crate::proto::pb;

        let wire_sample = pb::MonitorSample {
            step_name: Some("build".to_owned()),
            elapsed_in_step_millis: 12000,
            elapsed_in_job_millis: 30000,
            cpu_percent: 42.5,
            cpu_seconds_since_previous_millis: 1000,
            ram_used_bytes: 1024,
            ram_alloc_bytes: Some(2048),
            ram_percent: Some(50.0),
            ram_peak_bytes: 1536,
            net_rx_total_bytes: 1000,
            net_tx_total_bytes: 2000,
            net_rx_bytes_per_second: 100.0,
            net_tx_bytes_per_second: 200.0,
            disk_read_total_bytes: 5120,
            disk_written_total_bytes: 10240,
            disk_read_bytes_per_second: 512.0,
            disk_written_bytes_per_second: 1024.0,
            mounts: vec![pb::MountUsage {
                path: "/".to_owned(),
                total_bytes: 4096,
                free_bytes: 2048,
                available_bytes: 2048,
                used_bytes: 2048,
                total_files: 10,
                free_files: 9,
            }],
            job_id: None,
        };
        let sample = monitor_sample_from_proto(wire_sample.clone());

        let back_wire = monitor_sample_to_proto(&sample, None);
        assert_eq!(
            monitor_sample_to_proto(&sample, Some(7)).job_id,
            Some(7),
            "the converter must carry the server job id"
        );
        let back = monitor_sample_from_proto(back_wire.clone());

        assert_eq!(back_wire, wire_sample);
        assert_eq!(back.step_name.as_deref(), Some("build"));
        assert_eq!(back.elapsed_in_job, Duration::from_millis(30000));
        assert_eq!(back.cpu_percent, 42.5);
        assert_eq!(back.ram_alloc_bytes, Some(2048));
        assert_eq!(back.ram_percent, Some(50.0));
        assert_eq!(back.mounts[0].used_bytes, 2048);
    }

    #[test]
    fn progress_events_round_trip_through_the_wire() {
        let events = [
            ProgressEvent::PullStarted {
                reference: "docker.io/library/alpine:3.20".to_owned(),
            },
            ProgressEvent::LayerDownloadProgress {
                index: 0,
                total: 2,
                digest: "sha256:abc".to_owned(),
                done_bytes: 512,
                total_bytes: 1024,
            },
            ProgressEvent::PullFinished {
                reference: "docker.io/library/alpine:3.20".to_owned(),
                manifest_digest: "sha256:def".to_owned(),
                downloaded_layers: 1,
                cached_layers: 1,
                image_existed: false,
            },
            ProgressEvent::BaseDiskReady {
                manifest_digest: "sha256:def".to_owned(),
                virtual_bytes: 4096,
                stored_bytes: 1024,
            },
            ProgressEvent::ExportStarted { total_bytes: 1024 },
            ProgressEvent::ExportProgress {
                done_bytes: 512,
                total_bytes: 1024,
            },
            ProgressEvent::ExportFinished {
                done_bytes: 1024,
                total_bytes: 1024,
            },
            ProgressEvent::VolumeCompactStarted {
                label: "build-cache".to_owned(),
                total_bytes: 8192,
            },
            ProgressEvent::VolumeCompactProgress {
                label: "build-cache".to_owned(),
                done_bytes: 4096,
                total_bytes: 8192,
            },
            ProgressEvent::VolumeCompactFinished {
                label: "build-cache".to_owned(),
                done_bytes: 8192,
                total_bytes: 8192,
                completed: true,
            },
            ProgressEvent::VolumeCompactFinished {
                label: "cancel-cache".to_owned(),
                done_bytes: 4096,
                total_bytes: 8192,
                completed: false,
            },
            ProgressEvent::VolumeSaveStarted {
                label: "build-cache".to_owned(),
                total_bytes: 4096,
            },
            ProgressEvent::VolumeSaveProgress {
                label: "build-cache".to_owned(),
                done_bytes: 2048,
                total_bytes: 4096,
            },
            ProgressEvent::VolumeSaveFinished {
                label: "build-cache".to_owned(),
                done_bytes: 4096,
                total_bytes: 4096,
                stored_bytes: 512,
            },
            ProgressEvent::VolumeSaveCancelled {
                label: "build-cache".to_owned(),
                done_bytes: 2048,
                total_bytes: 4096,
            },
            ProgressEvent::PrepareStarted {
                volumes: 2,
                snapshots: 1,
            },
            ProgressEvent::PrepareFinished {
                elapsed: Duration::from_millis(1200),
                completed: true,
            },
            ProgressEvent::VolumePrepareStarted {
                label: "build-cache".to_owned(),
                total_bytes: 8192,
            },
            ProgressEvent::VolumePrepareProgress {
                label: "build-cache".to_owned(),
                done_bytes: 4096,
                total_bytes: 8192,
            },
            ProgressEvent::VolumePrepareFinished {
                label: "build-cache".to_owned(),
                done_bytes: 8192,
                total_bytes: 8192,
                elapsed: Duration::from_millis(1200),
                completed: true,
            },
            ProgressEvent::SnapshotPrepareStarted {
                label: "/data".to_owned(),
            },
            ProgressEvent::SnapshotPrepareProgress {
                label: "/data".to_owned(),
                done_bytes: 4096,
                total_bytes: 8192,
            },
            ProgressEvent::SnapshotPrepareFinished {
                label: "/data".to_owned(),
                done_bytes: 8192,
                total_bytes: 8192,
                elapsed: Duration::from_millis(1200),
                completed: false,
            },
        ];

        for event in &events {
            let back = progress_from_proto(progress_to_proto(event));
            assert_eq!(
                back.as_ref(),
                Some(event),
                "event must round-trip: {event:?}"
            );
        }
    }

    #[test]
    fn step_output_chunk_into_proto_keeps_every_field() {
        let chunk = cakwe_core::StepOutputChunk::new(3, OutputStream::Stderr, b"data\n".to_vec());
        let actual = step_output_chunk_into_proto(chunk, "build");
        assert_eq!(actual.index, 3);
        assert_eq!(actual.name, "build");
        assert_eq!(
            actual.stream,
            crate::proto::pb::StepOutputStream::Stderr as i32
        );
        assert_eq!(actual.data, b"data\n");
    }

    #[test]
    fn step_output_chunk_round_trips_through_the_wire() {
        use crate::proto::pb;

        let wires = [
            pb::StepOutputChunk {
                index: 2,
                name: "build".to_owned(),
                stream: pb::StepOutputStream::Stdout as i32,
                data: b"hello\n".to_vec(),
            },
            pb::StepOutputChunk {
                index: 1,
                name: String::new(),
                stream: pb::StepOutputStream::Stderr as i32,
                data: vec![0xff, 0x00, b'a'],
            },
        ];

        for wire in &wires {
            let (chunk, name) = step_output_chunk_from_proto(wire.clone());

            assert_eq!(chunk.index, wire.index, "index must round-trip: {wire:?}");
            assert_eq!(name, wire.name, "name must round-trip: {wire:?}");
            assert_eq!(chunk.data, wire.data, "data must round-trip: {wire:?}");
            if wire.stream == pb::StepOutputStream::Stderr as i32 {
                assert_eq!(chunk.stream, OutputStream::Stderr);
            } else {
                assert_eq!(chunk.stream, OutputStream::Stdout);
            }

            let back = step_output_chunk_into_proto(chunk, &name);
            assert_eq!(back, *wire, "chunk must round-trip: {wire:?}");
        }
    }

    #[test]
    fn step_started_round_trips_through_the_wire() {
        let started = StartedStep::new(2, "build");

        let wire = step_started_to_proto(&started);
        let back = step_started_from_proto(wire);

        assert_eq!(back, started, "the started step must round-trip");
        assert_eq!(back.index, 2);
        assert_eq!(back.name, "build");
    }

    #[test]
    fn step_finished_report_round_trips_through_the_wire() {
        use crate::proto::pb;
        use cakwe_core::StepReport;

        let mut report = StepReport::default();
        report.step_name = "build".to_owned();
        report.time_taken = std::time::Duration::from_millis(12500);
        report.cpu_seconds = std::time::Duration::from_millis(3000);
        report.cpu_percent_avg = 24.0;
        report.cpu_peak_percent = 75.0;
        report.ram_peak_bytes = 1024;
        report.net_rx_bytes = 1000;
        report.net_tx_bytes = 2000;
        report.disk_read_bytes = 512;
        report.disk_written_bytes = 1024;
        let finished = pb::StepFinished {
            index: 1,
            name: "build".to_owned(),
            result: Some(pb::StepResult {
                program: "/bin/sh".to_owned(),
                code: 0,
                timed_out: false,
                stdout: b"out\n".to_vec(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
            }),
            report: Some(step_report_to_proto(&report)),
        };

        let back = finished.report.clone().map(step_report_from_proto);

        assert_eq!(back.as_ref(), Some(&report));
        assert_eq!(
            back.map(|value| step_report_to_proto(&value)),
            finished.report
        );
        assert_eq!(finished.index, 1);
    }

    #[test]
    fn queued_notice_round_trips_through_the_wire() -> Result<()> {
        let volume: VolumeName = "cache".parse()?;
        let notice = QueuedNotice::new(
            QueuedReason::Volume(volume),
            3,
            std::time::Duration::from_millis(65000),
        );

        let wire = job_queued_to_proto(&notice);
        let back = job_queued_from_proto(wire);

        assert_eq!(back.reason, "volume cache");
        assert_eq!(back.waited, Some(std::time::Duration::from_millis(65000)));
        assert_eq!(back.position, Some(3));
        Ok(())
    }

    #[test]
    fn queued_reason_round_trips_through_the_wire() -> Result<()> {
        let volume: VolumeName = "cache".parse()?;
        let notice = QueuedNotice::new(QueuedReason::Volume(volume), 1, std::time::Duration::ZERO);

        let wire = job_queued_to_proto(&notice);

        assert_eq!(job_queued_from_proto(wire).reason, "volume cache");
        Ok(())
    }

    #[test]
    fn queued_notice_without_new_fields_decodes_as_unknown_position_and_wait() {
        let wire = crate::proto::pb::JobQueued {
            reason: "resources".to_owned(),
            waited_millis: None,
            position: None,
        };

        let back = job_queued_from_proto(wire);

        assert_eq!(back.reason, "resources");
        assert_eq!(back.waited, None);
        assert_eq!(back.position, None);
    }

    #[test]
    fn unknown_progress_kind_is_ignored() {
        let back = progress_from_proto(crate::proto::pb::ProgressEvent {
            kind: 999,
            ..Default::default()
        });
        assert_eq!(back, None, "an unknown kind must not map to an event");
    }
}
