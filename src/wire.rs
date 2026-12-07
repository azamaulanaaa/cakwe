//! Conversion between `cakwe-core` values and gRPC wire values.
//!
//! The conversion keeps the job and step environment layers separate.
//! The conversion also keeps the step names from a configuration file.
//! Core steps have no name. The wire step carries the name next to the
//! core step.

use std::time::{Duration, Instant};

use cakwe_config::CakweConfig;
use cakwe_core::{
    DataDisk, DataDiskName, DataMount, HostDiskUsage, Image, Job, JobReport, MountStepReport,
    MountUsage, Outcome, Step, StepReport, StepResult, VmMonitorSample, Volume, VolumeName,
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
pub(crate) fn config_step_names(config: &CakweConfig) -> Vec<String> {
    match config {
        CakweConfig::V1 { steps, .. } => steps.iter().map(|step| step.name.clone()).collect(),
        _ => Vec::new(),
    }
}

/// Convert a core job to a wire job.
///
/// The `step_names` list carries the name for each step, in step order.
/// The list can be short. A missing name converts to an empty string.
pub(crate) fn job_to_proto(job: &Job, step_names: &[String]) -> cakwe_proto::pb::Job {
    cakwe_proto::pb::Job {
        image: job.image.clone(),
        steps: job
            .steps
            .iter()
            .enumerate()
            .map(|(index, step)| cakwe_proto::pb::NamedStep {
                name: step_names.get(index).cloned().unwrap_or_default(),
                step: Some(step_to_proto(step)),
            })
            .collect(),
        env: env_to_proto(&job.env),
        env_unset: job.env_unset.clone(),
        data: job
            .data
            .iter()
            .map(|mount| cakwe_proto::pb::DataMount {
                name: mount.disk.as_str().to_owned(),
                path: mount.path.clone(),
                read_only: mount.read_only,
            })
            .collect(),
        network: job.network,
    }
}

/// Convert a wire job to a core job and the step names, in step order.
pub(crate) fn job_from_proto(job: cakwe_proto::pb::Job) -> Result<(Job, Vec<String>)> {
    let mut core = Job::new(job.image);
    for entry in job.env {
        core = core.env(entry.name, entry.value);
    }
    for name in job.env_unset {
        core = core.env_unset(name);
    }
    for mount in job.data {
        let name: DataDiskName = mount.name.parse()?;
        let core_mount = DataMount::new(name, mount.path);
        let core_mount = if mount.read_only {
            core_mount
        } else {
            core_mount.writable()
        };
        core = core.data_disk(core_mount);
    }

    let mut names = Vec::with_capacity(job.steps.len());
    for named in job.steps {
        let step = named.step.ok_or(Error::MissingRunCommand)?;
        names.push(named.name);
        core = core.step(step_from_proto(step)?);
    }

    Ok((core.network(job.network), names))
}

/// Convert one core step to a wire step.
fn step_to_proto(step: &Step) -> cakwe_proto::pb::Step {
    cakwe_proto::pb::Step {
        program: step.program.clone(),
        args: step.args.clone(),
        env: env_to_proto(&step.env),
        env_unset: step.env_unset.clone(),
        cwd: step.cwd.clone(),
        timeout_millis: step.timeout.map(millis),
        volumes: step
            .volumes
            .iter()
            .map(|mount| cakwe_proto::pb::VolumeMount {
                name: mount.volume.as_str().to_owned(),
                path: mount.path.clone(),
            })
            .collect(),
    }
}

/// Convert one wire step to a core step.
fn step_from_proto(step: cakwe_proto::pb::Step) -> Result<Step> {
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
        let name: VolumeName = mount.name.parse()?;
        core = core.volume(name, mount.path);
    }
    Ok(core)
}

/// Convert env pairs to wire entries. The order stays as in the list.
fn env_to_proto(env: &[(String, String)]) -> Vec<cakwe_proto::pb::EnvEntry> {
    env.iter()
        .map(|(name, value)| cakwe_proto::pb::EnvEntry {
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

/// Convert one step result to a wire step result.
pub(crate) fn step_result_to_proto(result: &StepResult) -> cakwe_proto::pb::StepResult {
    cakwe_proto::pb::StepResult {
        program: result.program.clone(),
        code: result.code,
        timed_out: result.timed_out,
        stdout: result.stdout.clone(),
        stderr: result.stderr.clone(),
        stdout_truncated: result.stdout_truncated,
        stderr_truncated: result.stderr_truncated,
    }
}

/// Convert milliseconds from the wire to a duration.
fn duration_from_millis(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

/// Convert one core step report to a wire step report.
pub(crate) fn step_report_to_proto(report: &StepReport) -> cakwe_proto::pb::StepReport {
    cakwe_proto::pb::StepReport {
        step_name: report.step_name.clone(),
        time_taken_millis: millis(report.time_taken),
        cpu_seconds_millis: millis(report.cpu_seconds),
        cpu_percent_avg: report.cpu_percent_avg,
        ram_peak_bytes: report.ram_peak_bytes,
        swap_peak_bytes: report.swap_peak_bytes,
        net_rx_bytes: report.net_rx_bytes,
        net_tx_bytes: report.net_tx_bytes,
        disk_read_bytes: report.disk_read_bytes,
        disk_written_bytes: report.disk_written_bytes,
        mounts: report.mounts.iter().map(mount_step_to_proto).collect(),
    }
}

/// Convert one wire step report to a core step report.
pub(crate) fn step_report_from_proto(report: cakwe_proto::pb::StepReport) -> StepReport {
    StepReport {
        step_name: report.step_name,
        time_taken: duration_from_millis(report.time_taken_millis),
        cpu_seconds: duration_from_millis(report.cpu_seconds_millis),
        cpu_percent_avg: report.cpu_percent_avg,
        ram_peak_bytes: report.ram_peak_bytes,
        swap_peak_bytes: report.swap_peak_bytes,
        net_rx_bytes: report.net_rx_bytes,
        net_tx_bytes: report.net_tx_bytes,
        disk_read_bytes: report.disk_read_bytes,
        disk_written_bytes: report.disk_written_bytes,
        mounts: report
            .mounts
            .into_iter()
            .map(mount_step_from_proto)
            .collect(),
    }
}

/// Convert one core job report to a wire job report.
pub(crate) fn job_report_to_proto(report: &JobReport) -> cakwe_proto::pb::JobReport {
    cakwe_proto::pb::JobReport {
        time_taken_millis: millis(report.time_taken),
        steps: report.steps.iter().map(step_report_to_proto).collect(),
        cpu_seconds_millis: millis(report.cpu_seconds_total),
        cpu_percent_avg: report.cpu_percent_avg,
        ram_peak_bytes: report.ram_peak_bytes,
        ram_peak_step: report.ram_peak_step.clone(),
        swap_peak_bytes: report.swap_peak_bytes,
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
    }
}

/// Convert one wire job report to a core job report.
pub(crate) fn job_report_from_proto(report: cakwe_proto::pb::JobReport) -> JobReport {
    JobReport {
        time_taken: duration_from_millis(report.time_taken_millis),
        steps: report
            .steps
            .into_iter()
            .map(step_report_from_proto)
            .collect(),
        cpu_seconds_total: duration_from_millis(report.cpu_seconds_millis),
        cpu_percent_avg: report.cpu_percent_avg,
        ram_peak_bytes: report.ram_peak_bytes,
        ram_peak_step: report.ram_peak_step,
        swap_peak_bytes: report.swap_peak_bytes,
        net_rx_bytes: report.net_rx_bytes,
        net_tx_bytes: report.net_tx_bytes,
        net_total_bytes: report.net_total_bytes,
        disk_read_bytes: report.disk_read_bytes,
        disk_written_bytes: report.disk_written_bytes,
        disk_total_bytes: report.disk_total_bytes,
        mounts: report
            .mounts
            .into_iter()
            .map(mount_usage_from_proto)
            .collect(),
        host_disks: report
            .host_disks
            .into_iter()
            .map(host_disk_from_proto)
            .collect(),
        host_total_bytes: report.host_total_bytes,
        host_delta_bytes: report.host_delta_bytes,
    }
}

/// Convert one core monitor sample to a wire monitor sample.
pub(crate) fn monitor_sample_to_proto(sample: &VmMonitorSample) -> cakwe_proto::pb::MonitorSample {
    cakwe_proto::pb::MonitorSample {
        step_name: sample.step_name.clone(),
        elapsed_in_step_millis: millis(sample.elapsed_in_step),
        elapsed_in_job_millis: millis(sample.elapsed_in_job),
        cpu_percent: sample.cpu_percent,
        cpu_seconds_since_previous_millis: millis(sample.cpu_seconds_since_previous),
        ram_used_bytes: sample.ram_used_bytes,
        ram_alloc_bytes: sample.ram_alloc_bytes,
        ram_percent: sample.ram_percent,
        ram_peak_bytes: sample.ram_peak_bytes,
        swap_used_bytes: sample.swap_used_bytes,
        swap_peak_bytes: sample.swap_peak_bytes,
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
pub(crate) fn monitor_sample_from_proto(sample: cakwe_proto::pb::MonitorSample) -> VmMonitorSample {
    VmMonitorSample {
        received_at: Instant::now(),
        step_name: sample.step_name,
        elapsed_in_step: duration_from_millis(sample.elapsed_in_step_millis),
        elapsed_in_job: duration_from_millis(sample.elapsed_in_job_millis),
        cpu_percent: sample.cpu_percent,
        cpu_seconds_since_previous: duration_from_millis(sample.cpu_seconds_since_previous_millis),
        ram_used_bytes: sample.ram_used_bytes,
        ram_alloc_bytes: sample.ram_alloc_bytes,
        ram_percent: sample.ram_percent,
        ram_peak_bytes: sample.ram_peak_bytes,
        swap_used_bytes: sample.swap_used_bytes,
        swap_peak_bytes: sample.swap_peak_bytes,
        net_rx_total_bytes: sample.net_rx_total_bytes,
        net_tx_total_bytes: sample.net_tx_total_bytes,
        net_rx_bytes_per_second: sample.net_rx_bytes_per_second,
        net_tx_bytes_per_second: sample.net_tx_bytes_per_second,
        disk_read_total_bytes: sample.disk_read_total_bytes,
        disk_written_total_bytes: sample.disk_written_total_bytes,
        disk_read_bytes_per_second: sample.disk_read_bytes_per_second,
        disk_written_bytes_per_second: sample.disk_written_bytes_per_second,
        mounts: sample
            .mounts
            .into_iter()
            .map(mount_usage_from_proto)
            .collect(),
    }
}

/// Convert one core host disk usage to a wire host disk usage.
fn host_disk_to_proto(disk: &HostDiskUsage) -> cakwe_proto::pb::HostDiskUsage {
    cakwe_proto::pb::HostDiskUsage {
        role: disk.role.clone(),
        name: disk.name.clone(),
        file_name: disk.file_name.clone(),
        size_bytes: disk.size_bytes,
        delta_bytes: disk.delta_bytes,
    }
}

/// Convert one wire host disk usage to a core host disk usage.
fn host_disk_from_proto(disk: cakwe_proto::pb::HostDiskUsage) -> HostDiskUsage {
    HostDiskUsage {
        role: disk.role,
        name: disk.name,
        file_name: disk.file_name,
        size_bytes: disk.size_bytes,
        delta_bytes: disk.delta_bytes,
    }
}

/// Convert one core mount usage to a wire mount usage.
fn mount_usage_to_proto(mount: &MountUsage) -> cakwe_proto::pb::MountUsage {
    cakwe_proto::pb::MountUsage {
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
fn mount_usage_from_proto(mount: cakwe_proto::pb::MountUsage) -> MountUsage {
    MountUsage {
        path: mount.path,
        total_bytes: mount.total_bytes,
        free_bytes: mount.free_bytes,
        available_bytes: mount.available_bytes,
        used_bytes: mount.used_bytes,
        total_files: mount.total_files,
        free_files: mount.free_files,
    }
}

/// Convert one core mount step report to a wire mount step report.
fn mount_step_to_proto(mount: &MountStepReport) -> cakwe_proto::pb::MountStepReport {
    cakwe_proto::pb::MountStepReport {
        path: mount.path.clone(),
        used_bytes: mount.used_bytes,
        peak_used_bytes: mount.peak_used_bytes,
        delta_used_bytes: mount.delta_used_bytes,
        total_bytes: mount.total_bytes,
        available_bytes: mount.available_bytes,
    }
}

/// Convert one wire mount step report to a core mount step report.
fn mount_step_from_proto(mount: cakwe_proto::pb::MountStepReport) -> MountStepReport {
    MountStepReport {
        path: mount.path,
        used_bytes: mount.used_bytes,
        peak_used_bytes: mount.peak_used_bytes,
        delta_used_bytes: mount.delta_used_bytes,
        total_bytes: mount.total_bytes,
        available_bytes: mount.available_bytes,
    }
}

/// Convert one image record to a wire image.
pub(crate) fn image_to_proto(image: &Image) -> cakwe_proto::pb::Image {
    cakwe_proto::pb::Image {
        id: image.id.as_str().to_owned(),
        reference: image.reference.clone(),
        platform: image.platform.clone(),
        layer_bytes: image.layer_bytes,
    }
}

/// Convert one volume record to a wire volume.
pub(crate) fn volume_to_proto(volume: &Volume) -> cakwe_proto::pb::Volume {
    cakwe_proto::pb::Volume {
        name: volume.name.as_str().to_owned(),
        stored_bytes: volume.stored_bytes,
    }
}

/// Convert one data disk record to a wire data disk.
pub(crate) fn data_disk_to_proto(disk: &DataDisk) -> cakwe_proto::pb::DataDisk {
    cakwe_proto::pb::DataDisk {
        name: disk.name.as_str().to_owned(),
        stored_bytes: disk.stored_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        config_step_names, job_from_proto, job_report_from_proto, job_report_to_proto,
        job_to_proto, monitor_sample_from_proto, monitor_sample_to_proto,
    };
    use crate::error::Result;
    use cakwe_config::CakweConfig;
    use cakwe_core::{DataMount, Job, Step, VolumeName};

    #[test]
    fn job_round_trips_through_the_wire() -> Result<()> {
        let volume: VolumeName = "cargo:test".parse()?;
        let job = Job::new("alpine:3.20")
            .env("CI", "true")
            .env_unset("IMAGE_ONLY")
            .data_disk(DataMount::new("fixtures".parse()?, "/data").writable())
            .step(
                Step::sh("cargo test")
                    .env("RUSTFLAGS", "-D warnings")
                    .env_unset("CI")
                    .cwd("/work")
                    .timeout(std::time::Duration::from_secs(300))
                    .volume(volume, "/cache"),
            )
            .network(false);
        let names = ["test".to_owned()];

        let wire = job_to_proto(&job, &names);
        let (back, back_names) = job_from_proto(wire)?;

        assert_eq!(back_names, ["test"]);
        assert_eq!(back.image, "alpine:3.20");
        assert!(!back.network);
        assert_eq!(back.env, [("CI".to_owned(), "true".to_owned())]);
        assert_eq!(back.env_unset, ["IMAGE_ONLY"]);
        assert_eq!(back.data.len(), 1);
        assert!(!back.data[0].read_only);
        assert_eq!(back.steps.len(), 1);
        let step = &back.steps[0];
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
        use cakwe_proto::pb;

        let wire_step = pb::StepReport {
            step_name: "build".to_owned(),
            time_taken_millis: 12500,
            cpu_seconds_millis: 3000,
            cpu_percent_avg: 24.0,
            ram_peak_bytes: 1024,
            swap_peak_bytes: 64,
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
        };
        let wire_job = pb::JobReport {
            time_taken_millis: 30000,
            steps: vec![wire_step],
            cpu_seconds_millis: 6000,
            cpu_percent_avg: 20.0,
            ram_peak_bytes: 2048,
            ram_peak_step: Some("build".to_owned()),
            swap_peak_bytes: 128,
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
    fn monitor_sample_round_trips_through_the_wire() {
        use std::time::Duration;

        use cakwe_proto::pb;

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
            swap_used_bytes: 128,
            swap_peak_bytes: 256,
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
        };
        let sample = monitor_sample_from_proto(wire_sample.clone());

        let back_wire = monitor_sample_to_proto(&sample);
        let back = monitor_sample_from_proto(back_wire.clone());

        assert_eq!(back_wire, wire_sample);
        assert_eq!(back.step_name.as_deref(), Some("build"));
        assert_eq!(back.elapsed_in_job, Duration::from_millis(30000));
        assert_eq!(back.cpu_percent, 42.5);
        assert_eq!(back.ram_alloc_bytes, Some(2048));
        assert_eq!(back.ram_percent, Some(50.0));
        assert_eq!(back.mounts[0].used_bytes, 2048);
    }
}
