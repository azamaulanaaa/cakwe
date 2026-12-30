//! Monitor line formatting for the main crate.
//!
//! The SDK returns measured data only.
//! This module prints the data as compact text lines.
//! The lines use ASCII only.

use std::time::Duration;

use cakwe_core::{BootOutcome, BootPhase, BootReport, JobReport, StepReport, VmMonitorSample};

/// The bytes in one GiB for display conversion.
const GIB_BYTES: f64 = 1_073_741_824.0;
/// The bytes in one MiB for display conversion.
const MIB_BYTES: f64 = 1_048_576.0;
/// The bytes in one KiB for display conversion.
const KIB_BYTES: f64 = 1_024.0;

/// The width of the step column in a sample row.
const SAMPLE_STEP_WIDTH: usize = 12;
/// The width of the RAM column in a sample row.
const SAMPLE_RAM_WIDTH: usize = 17;
/// The width of a combined read/write or receive/send column.
const SAMPLE_PAIR_WIDTH: usize = 17;

/// Return the header for the realtime sample rows.
pub(crate) fn sample_header() -> String {
    format!(
        "{:<SAMPLE_STEP_WIDTH$} {:>5} {:>6} {:<SAMPLE_RAM_WIDTH$} {:<SAMPLE_PAIR_WIDTH$} {:<SAMPLE_PAIR_WIDTH$} STORAGE",
        "STEP", "TIME", "CPU", "RAM", "NET-RX/TX", "DISK-R/W"
    )
}

/// Format one realtime sample as one row.
///
/// The elapsed time is the step elapsed time inside a step.
/// The elapsed time is the job elapsed time outside a step.
/// The RAM allocation falls back to the used bytes without an allocation.
/// The network column shows the received and sent rates.
/// The disk column shows the read and written rates.
/// The storage column shows the total used and total size of every mount.
/// The storage column is empty without mount data.
pub(crate) fn format_sample(sample: &VmMonitorSample) -> String {
    let step = sample.step_name.as_deref().unwrap_or("-");
    let elapsed = if sample.step_name.is_some() {
        sample.elapsed_in_step.as_secs()
    } else {
        sample.elapsed_in_job.as_secs()
    };
    let alloc = sample.ram_alloc_bytes.unwrap_or(sample.ram_used_bytes);
    let ram = format!("{:.2}GiB/{:.2}GiB", gib(sample.ram_used_bytes), gib(alloc));
    let net = format!(
        "{}/{}",
        human_rate(sample.net_rx_bytes_per_second),
        human_rate(sample.net_tx_bytes_per_second)
    );
    let disk = format!(
        "{}/{}",
        human_rate(sample.disk_read_bytes_per_second),
        human_rate(sample.disk_written_bytes_per_second)
    );
    let used = sample
        .mounts
        .iter()
        .fold(0_u64, |total, mount| total.saturating_add(mount.used_bytes));
    let size = sample.mounts.iter().fold(0_u64, |total, mount| {
        total.saturating_add(mount.total_bytes)
    });
    let storage = if sample.mounts.is_empty() {
        String::new()
    } else {
        format!(" {:.2}GiB/{:.2}GiB", gib(used), gib(size))
    };
    format!(
        "{step:<SAMPLE_STEP_WIDTH$} {elapsed:>4}s {:>5.1}% {ram:<SAMPLE_RAM_WIDTH$} {net:<SAMPLE_PAIR_WIDTH$} {disk:<SAMPLE_PAIR_WIDTH$}{storage}",
        sample.cpu_percent,
    )
    .trim_end()
    .to_owned()
}

/// Format the boot start status line.
pub(crate) fn format_boot_started() -> String {
    "[cakwe] boot: starting".to_owned()
}

/// Format the boot outcome line.
///
/// A failed or cancelled outcome names the failed or cancelled phase.
pub(crate) fn format_boot_outcome(report: &BootReport) -> String {
    match report.outcome {
        BootOutcome::Ok => "[cakwe] boot: ok".to_owned(),
        BootOutcome::Failed => format!(
            "[cakwe] boot: failed phase={}",
            report.phase.map_or("unknown", BootPhase::as_str)
        ),
        BootOutcome::Cancelled => format!(
            "[cakwe] boot: cancelled phase={}",
            report.phase.map_or("unknown", BootPhase::as_str)
        ),
        // `BootOutcome` is non-exhaustive. A future outcome must not print
        // as a successful boot.
        _ => "[cakwe] boot: unknown".to_owned(),
    }
}

/// Format the boot timing report line.
///
/// The line lists the total boot time and every completed phase in the
/// fixed phase order. The line omits a phase that boot did not complete.
pub(crate) fn format_boot_report(report: &BootReport) -> String {
    let mut line = format!("[cakwe] boot: time={}s", seconds(report.time_taken));
    for phase in BootPhase::ALL {
        if let Some(duration) = report.phase_time(phase) {
            line.push_str(&format!(" {}={}s", phase.as_str(), seconds(duration)));
        }
    }
    line
}

/// Format one step report as one line.
///
/// The line uses the same `step N (label)` identity as the step block.
/// The storage field lists each mount delta in GiB.
/// The storage field is absent without mount data.
pub(crate) fn format_step_report(report: &StepReport, index: u32, label: &str) -> String {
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
        "[cakwe] step {index} ({label}): time={}s cpu={}s cpu-peak={:.1}% ram-peak={:.2}GiB net={:.2}GiB disk-io={:.2}GiB{storage}",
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

/// Format a byte rate in human units.
///
/// The value is a rate per second. The text has no unit suffix. The column
/// header names the value. A negative or non-finite rate reports as zero.
fn human_rate(bytes_per_second: f64) -> String {
    if !bytes_per_second.is_finite() || bytes_per_second <= 0.0 {
        return "0B".to_owned();
    }
    if bytes_per_second >= GIB_BYTES {
        format!("{:.2}GiB", bytes_per_second / GIB_BYTES)
    } else if bytes_per_second >= MIB_BYTES {
        format!("{:.2}MiB", bytes_per_second / MIB_BYTES)
    } else if bytes_per_second >= KIB_BYTES {
        format!("{:.2}KiB", bytes_per_second / KIB_BYTES)
    } else {
        format!("{bytes_per_second:.0}B")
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

    use crate::proto::pb;
    use cakwe_core::{
        BootOutcome, BootPhase, BootPhaseReport, BootReport, JobReport, StepReport, VmMonitorSample,
    };

    use super::{
        format_boot_outcome, format_boot_report, format_boot_started, format_job_report,
        format_sample, format_step_report, human_rate, sample_header,
    };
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
            job_id: None,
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

    fn boot_phase(report: &mut BootReport, phase: BootPhase, millis: u64) {
        let mut entry = BootPhaseReport::default();
        entry.phase = phase;
        entry.time_taken = Duration::from_millis(millis);
        report.phases.push(entry);
    }

    fn boot_report(
        outcome: BootOutcome,
        phase: Option<BootPhase>,
        total_millis: u64,
        phases: &[(BootPhase, u64)],
    ) -> BootReport {
        let mut report = BootReport::default();
        report.outcome = outcome;
        report.phase = phase;
        report.time_taken = Duration::from_millis(total_millis);
        for (phase, millis) in phases {
            boot_phase(&mut report, *phase, *millis);
        }
        report
    }

    #[test]
    fn formats_the_boot_start_line() {
        assert_eq!(format_boot_started(), "[cakwe] boot: starting");
    }

    #[test]
    fn formats_a_successful_boot_outcome_and_report_in_fixed_phase_order() {
        let phases = [
            (BootPhase::Network, 700),
            (BootPhase::Mounts, 600),
            (BootPhase::Monitor, 500),
            (BootPhase::Root, 400),
            (BootPhase::Guest, 300),
            (BootPhase::Vm, 200),
            (BootPhase::Disk, 100),
        ];
        let report = boot_report(BootOutcome::Ok, None, 2800, &phases);

        assert_eq!(format_boot_outcome(&report), "[cakwe] boot: ok");
        assert_eq!(
            format_boot_report(&report),
            "[cakwe] boot: time=2.8s disk=0.1s vm=0.2s guest=0.3s root=0.4s monitor=0.5s mounts=0.6s network=0.7s"
        );
    }

    #[test]
    fn formats_a_failed_boot_outcome_and_report_with_completed_phases() {
        let report = boot_report(
            BootOutcome::Failed,
            Some(BootPhase::Root),
            700,
            &[
                (BootPhase::Disk, 100),
                (BootPhase::Vm, 200),
                (BootPhase::Guest, 300),
            ],
        );

        assert_eq!(
            format_boot_outcome(&report),
            "[cakwe] boot: failed phase=root"
        );
        assert_eq!(
            format_boot_report(&report),
            "[cakwe] boot: time=0.7s disk=0.1s vm=0.2s guest=0.3s"
        );
    }

    #[test]
    fn formats_a_cancelled_boot_outcome_and_report_with_completed_phases() {
        let report = boot_report(
            BootOutcome::Cancelled,
            Some(BootPhase::Guest),
            300,
            &[(BootPhase::Disk, 100), (BootPhase::Vm, 200)],
        );

        assert_eq!(
            format_boot_outcome(&report),
            "[cakwe] boot: cancelled phase=guest"
        );
        assert_eq!(
            format_boot_report(&report),
            "[cakwe] boot: time=0.3s disk=0.1s vm=0.2s"
        );
    }

    #[test]
    fn the_sample_header_names_every_column() {
        assert_eq!(
            sample_header().split_whitespace().collect::<Vec<_>>(),
            [
                "STEP",
                "TIME",
                "CPU",
                "RAM",
                "NET-RX/TX",
                "DISK-R/W",
                "STORAGE"
            ]
        );
    }

    #[test]
    fn formats_a_realtime_sample_row() {
        let row = format_sample(&sample());

        assert!(row.starts_with("build "), "row: {row}");
        assert!(row.contains(" 12s "), "row: {row}");
        assert!(row.contains("42.5%"), "row: {row}");
        assert!(row.contains("1.00GiB/2.00GiB"), "row: {row}");
        for value in ["100B", "200B", "513B", "1.00KiB"] {
            assert!(row.contains(value), "the row must hold {value}: {row}");
        }
    }

    #[test]
    fn formats_an_idle_sample_row() {
        let mut idle = sample();
        idle.step_name = None;
        idle.ram_alloc_bytes = None;
        let row = format_sample(&idle);

        assert!(row.starts_with("- "), "row: {row}");
        assert!(
            row.contains("1.00GiB/1.00GiB"),
            "the allocation falls back to the used bytes: {row}"
        );
    }

    #[test]
    fn formats_a_step_report_line() {
        assert_eq!(
            format_step_report(&step_report(), 1, "build"),
            "[cakwe] step 1 (build): time=12.5s cpu=3.00s cpu-peak=75.0% ram-peak=1.00GiB net=0.00GiB disk-io=0.00GiB"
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
        let row = format_sample(&with_storage);
        let storage = "1.50GiB/3.00GiB";
        assert!(row.ends_with(storage), "row: {row}");
        assert_eq!(
            sample_header().find("STORAGE"),
            row.rfind(storage),
            "the storage column starts under its header: {row}"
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
            format_step_report(&with_mount, 2, "build"),
            "[cakwe] step 2 (build): time=12.5s cpu=3.00s cpu-peak=75.0% ram-peak=1.00GiB net=0.00GiB disk-io=0.00GiB storage: /cache +0.50GiB"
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
    fn human_rate_picks_one_unit() {
        assert_eq!(human_rate(0.0), "0B");
        assert_eq!(human_rate(-1.0), "0B");
        assert_eq!(human_rate(f64::INFINITY), "0B");
        assert_eq!(human_rate(512.9), "513B");
        assert_eq!(human_rate(2048.0), "2.00KiB");
        assert_eq!(human_rate(3.0 * 1024.0 * 1024.0), "3.00MiB");
        assert_eq!(human_rate(1024.0 * 1024.0 * 1024.0), "1.00GiB");
    }
}
