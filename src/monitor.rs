//! Monitor line formatting for the main crate.
//!
//! The SDK returns measured data only.
//! This module prints the data as compact text lines.
//! The lines use ASCII only.

use std::time::Duration;

use cakwe_core::{JobReport, StepReport, VmMonitorSample};

/// The bytes in one GiB for display conversion.
const GIB_BYTES: f64 = 1_073_741_824.0;
/// The bytes in one MiB for display conversion.
const MIB_BYTES: f64 = 1_048_576.0;
/// The bytes in one KiB for display conversion.
const KIB_BYTES: f64 = 1_024.0;

/// Format one realtime sample as one line.
///
/// The elapsed time is the step elapsed time inside a step.
/// The elapsed time is the job elapsed time outside a step.
/// The RAM allocation falls back to the used bytes without an allocation.
/// The storage field lists each mount used and total size.
/// The storage field is absent without mount data.
pub(crate) fn format_sample(sample: &VmMonitorSample) -> String {
    let step = sample.step_name.as_deref().unwrap_or("-");
    let elapsed = if sample.step_name.is_some() {
        sample.elapsed_in_step.as_secs()
    } else {
        sample.elapsed_in_job.as_secs()
    };
    let alloc = sample.ram_alloc_bytes.unwrap_or(sample.ram_used_bytes);
    let storage = if sample.mounts.is_empty() {
        String::new()
    } else {
        let parts: Vec<String> = sample
            .mounts
            .iter()
            .map(|mount| {
                format!(
                    "{} {:.2}/{:.2}GiB",
                    mount.path,
                    gib(mount.used_bytes),
                    gib(mount.total_bytes)
                )
            })
            .collect();
        format!(" storage: {}", parts.join(", "))
    };
    format!(
        "[cakwe] vm {step} {elapsed}s cpu={:.1}% ram={:.2}/{:.2}GiB net-rx={} net-tx={} disk-r={} disk-w={}{storage}",
        sample.cpu_percent,
        gib(sample.ram_used_bytes),
        gib(alloc),
        human_bytes(sample.net_rx_total_bytes),
        human_bytes(sample.net_tx_total_bytes),
        human_rate(sample.disk_read_bytes_per_second),
        human_rate(sample.disk_written_bytes_per_second),
    )
}

/// Format one step report as one line.
///
/// The storage field lists each mount delta in GiB.
/// The storage field is absent without mount data.
pub(crate) fn format_step_report(report: &StepReport) -> String {
    let storage = if report.mounts.is_empty() {
        String::new()
    } else {
        let parts: Vec<String> = report
            .mounts
            .iter()
            .map(|mount| format!("{} +{:.2}GiB", mount.path, gib(mount.delta_used_bytes)))
            .collect();
        format!(" storage: {}", parts.join(", "))
    };
    format!(
        "[cakwe] step {} time={}s cpu={}s cpu-peak={:.1}% ram-peak={:.2}GiB net={:.2}GiB disk-io={:.2}GiB{storage}",
        report.step_name,
        seconds(report.time_taken),
        cpu_seconds(report.cpu_seconds),
        report.cpu_peak_percent,
        gib(report.ram_peak_bytes),
        gib(report.net_rx_bytes.saturating_add(report.net_tx_bytes)),
        gib(report
            .disk_read_bytes
            .saturating_add(report.disk_written_bytes)),
    )
}

/// Format one job report as one line.
///
/// The storage field shows the host total and the host delta.
/// The storage field is absent without host disk data.
pub(crate) fn format_job_report(report: &JobReport) -> String {
    let storage = if report.host_disks.is_empty() {
        String::new()
    } else {
        match report.host_delta_bytes {
            Some(delta) => format!(
                " storage={:.2}GiB ({})",
                gib(report.host_total_bytes),
                signed_gib(delta)
            ),
            None => format!(" storage={:.2}GiB", gib(report.host_total_bytes)),
        }
    };
    format!(
        "[cakwe] vm job time={}s cpu={}s ({:.1}%) cpu-peak={:.1}% ram-peak={:.2}GiB net={:.2}GiB disk-io={:.2}GiB (r {:.2}GiB / w {:.2}GiB){storage}",
        seconds(report.time_taken),
        cpu_seconds(report.cpu_seconds_total),
        report.cpu_percent_avg,
        report.cpu_peak_percent,
        gib(report.ram_peak_bytes),
        gib(report.net_total_bytes),
        gib(report.disk_total_bytes),
        gib(report.disk_read_bytes),
        gib(report.disk_written_bytes),
    )
}

/// Format a duration in seconds with one decimal place.
fn seconds(duration: Duration) -> String {
    format!("{:.1}", duration.as_secs_f64())
}

/// Format a CPU duration in seconds with two decimal places.
///
/// The extra digit keeps subsecond CPU time visible next to the percent.
fn cpu_seconds(duration: Duration) -> String {
    format!("{:.2}", duration.as_secs_f64())
}

/// Convert a byte count to GiB.
fn gib(bytes: u64) -> f64 {
    bytes as f64 / GIB_BYTES
}

/// Format a byte count in human units.
///
/// Counts under one KiB stay exact. Larger counts use two decimals.
fn human_bytes(bytes: u64) -> String {
    let value = bytes as f64;
    if bytes >= 1_073_741_824 {
        format!("{:.2}GiB", value / GIB_BYTES)
    } else if bytes >= 1_048_576 {
        format!("{:.2}MiB", value / MIB_BYTES)
    } else if bytes >= 1_024 {
        format!("{:.2}KiB", value / KIB_BYTES)
    } else {
        format!("{bytes}B")
    }
}

/// Format a byte rate in human units per second.
///
/// A negative or non-finite rate reports as zero.
fn human_rate(bytes_per_second: f64) -> String {
    if !bytes_per_second.is_finite() || bytes_per_second <= 0.0 {
        return "0B/s".to_owned();
    }
    if bytes_per_second >= GIB_BYTES {
        format!("{:.2}GiB/s", bytes_per_second / GIB_BYTES)
    } else if bytes_per_second >= MIB_BYTES {
        format!("{:.2}MiB/s", bytes_per_second / MIB_BYTES)
    } else if bytes_per_second >= KIB_BYTES {
        format!("{:.2}KiB/s", bytes_per_second / KIB_BYTES)
    } else {
        format!("{bytes_per_second:.0}B/s")
    }
}

/// Format a signed byte delta in GiB with a sign.
fn signed_gib(delta: i64) -> String {
    let sign = if delta < 0 { "-" } else { "+" };
    format!("{sign}{:.2}GiB", gib(delta.unsigned_abs()))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use cakwe_core::{JobReport, StepReport, VmMonitorSample};
    use cakwe_proto::pb;

    use super::{format_job_report, format_sample, format_step_report, human_bytes, human_rate};
    use crate::wire::{job_report_from_proto, monitor_sample_from_proto, step_report_from_proto};

    fn pb_sample() -> pb::MonitorSample {
        pb::MonitorSample {
            step_name: Some("build".to_owned()),
            elapsed_in_step_millis: 12_000,
            elapsed_in_job_millis: 30_000,
            cpu_percent: 42.5,
            cpu_seconds_since_previous_millis: 1000,
            ram_used_bytes: 1024 * 1024 * 1024,
            ram_alloc_bytes: Some(2 * 1024 * 1024 * 1024),
            ram_percent: Some(50.0),
            ram_peak_bytes: 1536 * 1024 * 1024,
            net_rx_total_bytes: 1000,
            net_tx_total_bytes: 2000,
            net_rx_bytes_per_second: 100.0,
            net_tx_bytes_per_second: 200.0,
            disk_read_total_bytes: 5000,
            disk_written_total_bytes: 6000,
            disk_read_bytes_per_second: 512.9,
            disk_written_bytes_per_second: 1024.0,
            mounts: Vec::new(),
        }
    }

    fn sample() -> VmMonitorSample {
        monitor_sample_from_proto(pb_sample())
    }

    fn pb_step_report() -> pb::StepReport {
        pb::StepReport {
            step_name: "build".to_owned(),
            time_taken_millis: 12_500,
            cpu_seconds_millis: 3000,
            cpu_percent_avg: 25.0,
            ram_peak_bytes: 1024 * 1024 * 1024,
            net_rx_bytes: 1000,
            net_tx_bytes: 2000,
            disk_read_bytes: 512,
            disk_written_bytes: 1024,
            mounts: Vec::new(),
            cpu_peak_percent: 75.0,
        }
    }

    fn step_report() -> StepReport {
        step_report_from_proto(pb_step_report())
    }

    fn job_report() -> JobReport {
        job_report_from_proto(pb::JobReport {
            time_taken_millis: 30_000,
            steps: vec![pb_step_report()],
            cpu_seconds_millis: 60_000,
            cpu_percent_avg: 50.0,
            ram_peak_bytes: 1024 * 1024 * 1024,
            ram_peak_step: Some("build".to_owned()),
            net_rx_bytes: 1000,
            net_tx_bytes: 2000,
            net_total_bytes: 3000,
            disk_read_bytes: 512,
            disk_written_bytes: 1024,
            disk_total_bytes: 1536,
            mounts: Vec::new(),
            host_disks: vec![pb::HostDiskUsage {
                role: "root".to_owned(),
                name: "root".to_owned(),
                file_name: "job.qcow2".to_owned(),
                size_bytes: Some(1_610_612_736),
                delta_bytes: Some(536_870_912),
            }],
            host_total_bytes: 1_610_612_736,
            host_delta_bytes: Some(536_870_912),
            cpu_peak_percent: 90.0,
        })
    }

    #[test]
    fn formats_a_realtime_sample_line() {
        assert_eq!(
            format_sample(&sample()),
            "[cakwe] vm build 12s cpu=42.5% ram=1.00/2.00GiB net-rx=1000B net-tx=1.95KiB disk-r=513B/s disk-w=1.00KiB/s"
        );
    }

    #[test]
    fn formats_an_idle_sample_line() {
        let mut idle = sample();
        idle.step_name = None;
        idle.ram_alloc_bytes = None;
        assert_eq!(
            format_sample(&idle),
            "[cakwe] vm - 30s cpu=42.5% ram=1.00/1.00GiB net-rx=1000B net-tx=1.95KiB disk-r=513B/s disk-w=1.00KiB/s"
        );
    }

    #[test]
    fn formats_a_step_report_line() {
        assert_eq!(
            format_step_report(&step_report()),
            "[cakwe] step build time=12.5s cpu=3.00s cpu-peak=75.0% ram-peak=1.00GiB net=0.00GiB disk-io=0.00GiB"
        );
    }

    #[test]
    fn formats_a_job_report_line() {
        assert_eq!(
            format_job_report(&job_report()),
            "[cakwe] vm job time=30.0s cpu=60.00s (50.0%) cpu-peak=90.0% ram-peak=1.00GiB net=0.00GiB disk-io=0.00GiB (r 0.00GiB / w 0.00GiB) storage=1.50GiB (+0.50GiB)"
        );
    }

    #[test]
    fn formats_tiny_cpu_seconds_next_to_percent() {
        let mut tiny = job_report();
        tiny.time_taken = Duration::from_millis(100);
        tiny.cpu_seconds_total = Duration::from_millis(60);
        tiny.cpu_percent_avg = 60.0;
        assert_eq!(
            format_job_report(&tiny),
            "[cakwe] vm job time=0.1s cpu=0.06s (60.0%) cpu-peak=90.0% ram-peak=1.00GiB net=0.00GiB disk-io=0.00GiB (r 0.00GiB / w 0.00GiB) storage=1.50GiB (+0.50GiB)"
        );
    }

    #[test]
    fn formats_a_sample_with_storage() {
        let mut wire_sample = pb_sample();
        wire_sample.mounts = vec![
            pb::MountUsage {
                path: "/".to_owned(),
                total_bytes: 2 * 1024 * 1024 * 1024,
                free_bytes: 1024 * 1024 * 1024,
                available_bytes: 1024 * 1024 * 1024,
                used_bytes: 1024 * 1024 * 1024,
                total_files: 100,
                free_files: 90,
            },
            pb::MountUsage {
                path: "/cache".to_owned(),
                total_bytes: 1024 * 1024 * 1024,
                free_bytes: 512 * 1024 * 1024,
                available_bytes: 512 * 1024 * 1024,
                used_bytes: 512 * 1024 * 1024,
                total_files: 100,
                free_files: 90,
            },
        ];
        let with_storage = monitor_sample_from_proto(wire_sample);
        assert_eq!(
            format_sample(&with_storage),
            "[cakwe] vm build 12s cpu=42.5% ram=1.00/2.00GiB net-rx=1000B net-tx=1.95KiB disk-r=513B/s disk-w=1.00KiB/s storage: / 1.00/2.00GiB, /cache 0.50/1.00GiB"
        );
    }

    #[test]
    fn formats_a_step_report_with_mount_delta() {
        let mut wire_step = pb_step_report();
        wire_step.mounts = vec![pb::MountStepReport {
            path: "/cache".to_owned(),
            used_bytes: 537_178_112,
            peak_used_bytes: 537_178_112,
            delta_used_bytes: 536_870_912,
            total_bytes: 1_073_741_824,
            available_bytes: 536_563_712,
        }];
        let with_mount = step_report_from_proto(wire_step);
        assert_eq!(
            format_step_report(&with_mount),
            "[cakwe] step build time=12.5s cpu=3.00s cpu-peak=75.0% ram-peak=1.00GiB net=0.00GiB disk-io=0.00GiB storage: /cache +0.50GiB"
        );
    }

    #[test]
    fn formats_a_job_report_without_host_storage() {
        let mut without_storage = job_report();
        without_storage.host_disks.clear();
        without_storage.host_total_bytes = 0;
        without_storage.host_delta_bytes = None;
        assert_eq!(
            format_job_report(&without_storage),
            "[cakwe] vm job time=30.0s cpu=60.00s (50.0%) cpu-peak=90.0% ram-peak=1.00GiB net=0.00GiB disk-io=0.00GiB (r 0.00GiB / w 0.00GiB)"
        );
    }

    #[test]
    fn human_bytes_picks_one_unit() {
        assert_eq!(human_bytes(0), "0B");
        assert_eq!(human_bytes(1023), "1023B");
        assert_eq!(human_bytes(1024), "1.00KiB");
        assert_eq!(human_bytes(1536), "1.50KiB");
        assert_eq!(human_bytes(1024 * 1024), "1.00MiB");
        assert_eq!(human_bytes(1024 * 1024 * 1024), "1.00GiB");
    }

    #[test]
    fn human_rate_picks_one_unit() {
        assert_eq!(human_rate(0.0), "0B/s");
        assert_eq!(human_rate(-1.0), "0B/s");
        assert_eq!(human_rate(f64::INFINITY), "0B/s");
        assert_eq!(human_rate(512.9), "513B/s");
        assert_eq!(human_rate(2048.0), "2.00KiB/s");
        assert_eq!(human_rate(3.0 * 1024.0 * 1024.0), "3.00MiB/s");
        assert_eq!(human_rate(1024.0 * 1024.0 * 1024.0), "1.00GiB/s");
    }
}
