//! Host CPU and memory facts for admission.
//!
//! The `HostInfo` struct is a deliberate data record and exposes public fields.
//!
//! The probe reads the host facts one time at build time.
//! The parsers accept text fixtures in tests.
//! A missing value disables one check.
//! A missing value never blocks a job alone.

use std::path::Path;

/// The bytes in one MiB.
const MIB: u64 = 1024 * 1024;

/// The smallest RAM reserve in MiB.
const MIN_RESERVE_MIB: u32 = 512;

/// The largest RAM reserve in MiB.
const MAX_RESERVE_MIB: u32 = 2048;

/// Facts about the host CPU and memory.
///
/// The budgets use the effective host limit.
/// The effective limit is the smaller value.
/// The smaller value comes from the host or the cgroup limit.
/// A `None` budget means the host sets no known limit.
/// Admission then enforces the operator limit alone.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct HostInfo {
    /// The logical CPU count from the host.
    pub logical_cpus: u32,
    /// The total memory in MiB.
    ///
    /// The value comes from the meminfo text.
    /// The value is `None` when the host gives no total.
    pub total_memory_mib: Option<u32>,
    /// The available memory in MiB at probe time.
    ///
    /// The value is `None` when the host gives no available value.
    pub available_memory_mib: Option<u32>,
    /// The one minute load average at probe time.
    ///
    /// The value is `None` when the host gives no load value.
    pub load_average_1m: Option<f64>,
    /// The cgroup memory limit in MiB.
    ///
    /// The value is `None` when the cgroup sets no limit.
    pub cgroup_memory_max_mib: Option<u32>,
    /// The cgroup memory use in MiB at probe time.
    ///
    /// The value is `None` when the cgroup gives no use value.
    pub cgroup_memory_current_mib: Option<u32>,
    /// The effective CPU count from the cgroup CPU limit.
    ///
    /// The value is `None` when the cgroup sets no CPU limit.
    pub cgroup_cpu_max: Option<f64>,
    /// The CPU budget for jobs.
    ///
    /// The budget is the effective CPU count minus one.
    /// The budget keeps one CPU at the minimum.
    /// The value is `None` when the host gives no CPU count.
    pub budget_vcpus: Option<u32>,
    /// The memory budget for jobs in MiB.
    ///
    /// The budget is the effective memory limit minus the reserve.
    /// The value is `None` when the host gives no memory limit.
    pub budget_memory_mib: Option<u32>,
}

impl HostInfo {
    /// Read the host facts from the proc and cgroup files.
    ///
    /// The function reads each file on a best effort basis.
    /// A missing file gives a `None` value for that fact.
    /// The function returns no error.
    #[must_use]
    pub fn probe() -> Self {
        let logical_cpus = std::thread::available_parallelism()
            .map(|count| u32::try_from(count.get()).unwrap_or(u32::MAX))
            .unwrap_or(1);
        let meminfo = read_text(Path::new("/proc/meminfo"));
        let (total_memory_mib, available_memory_mib) = match meminfo.as_deref() {
            Some(text) => {
                let (total, available) = parse_meminfo(text);
                (total.map(bytes_to_mib), available.map(bytes_to_mib))
            }
            None => (None, None),
        };
        let load_average_1m =
            read_text(Path::new("/proc/loadavg")).and_then(|text| parse_loadavg(&text));
        let cgroup_memory_max_mib = read_text(Path::new("/sys/fs/cgroup/memory.max"))
            .and_then(|text| parse_cgroup_memory_max(&text))
            .map(bytes_to_mib);
        let cgroup_memory_current_mib = read_text(Path::new("/sys/fs/cgroup/memory.current"))
            .and_then(|text| parse_cgroup_value(&text))
            .map(bytes_to_mib);
        let cgroup_cpu_max = read_text(Path::new("/sys/fs/cgroup/cpu.max"))
            .and_then(|text| parse_cgroup_cpu_max(&text));
        let (budget_vcpus, budget_memory_mib) = budgets(
            logical_cpus,
            total_memory_mib,
            cgroup_memory_max_mib,
            cgroup_cpu_max,
        );

        Self {
            logical_cpus,
            total_memory_mib,
            available_memory_mib,
            load_average_1m,
            cgroup_memory_max_mib,
            cgroup_memory_current_mib,
            cgroup_cpu_max,
            budget_vcpus,
            budget_memory_mib,
        }
    }

    /// Return the effective memory limit in MiB.
    ///
    /// The effective limit is the smaller known value.
    /// The limit comes from the total or the cgroup limit.
    /// The value is `None` when both values are missing.
    #[must_use]
    pub fn effective_memory_mib(&self) -> Option<u32> {
        smaller(self.total_memory_mib, self.cgroup_memory_max_mib)
    }
}

/// Read one text file. Return `None` when the read fails.
fn read_text(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// Parse the total and available memory in bytes from meminfo text.
///
/// The function reads the `MemTotal` and `MemAvailable` lines.
/// A missing line gives a `None` value for that fact.
fn parse_meminfo(text: &str) -> (Option<u64>, Option<u64>) {
    let mut total = None;
    let mut available = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = parse_kibibytes(rest);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            available = parse_kibibytes(rest);
        }
    }
    (total, available)
}

/// Parse one meminfo value in KiB. Return the value in bytes.
fn parse_kibibytes(text: &str) -> Option<u64> {
    let kibibytes: u64 = text.split_whitespace().next()?.parse().ok()?;
    Some(kibibytes.saturating_mul(1024))
}

/// Parse the one minute load average from loadavg text.
///
/// The text starts with three load values.
/// The function reads the first value.
fn parse_loadavg(text: &str) -> Option<f64> {
    text.split_whitespace().next()?.parse().ok()
}

/// Parse the cgroup memory limit in bytes.
///
/// The text `max` means the cgroup sets no limit.
/// The function returns `None` for that text.
fn parse_cgroup_memory_max(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    if trimmed == "max" {
        return None;
    }
    trimmed.parse().ok()
}

/// Parse one cgroup numeric value in bytes.
///
/// Bad text gives a `None` value.
fn parse_cgroup_value(text: &str) -> Option<u64> {
    text.trim().parse().ok()
}

/// Parse the effective CPU count from cgroup `cpu.max` text.
///
/// The text holds a quota and a period.
/// The quota `max` means the cgroup sets no limit.
/// The function returns `None` for that text.
fn parse_cgroup_cpu_max(text: &str) -> Option<f64> {
    let mut parts = text.split_whitespace();
    let quota = parts.next()?;
    if quota == "max" {
        return None;
    }
    let quota: f64 = quota.parse().ok()?;
    let period: f64 = parts.next()?.parse().ok()?;
    if period <= 0.0 || quota < 0.0 {
        return None;
    }
    Some(quota / period)
}

/// Convert bytes to MiB. The conversion rounds down.
fn bytes_to_mib(bytes: u64) -> u32 {
    let mib = bytes / MIB;
    u32::try_from(mib).unwrap_or(u32::MAX)
}

/// Return the smaller value when both values exist.
///
/// One known value wins against a missing value.
/// Two missing values give a missing value.
fn smaller(first: Option<u32>, second: Option<u32>) -> Option<u32> {
    match (first, second) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (Some(left), None) => Some(left),
        (None, Some(right)) => Some(right),
        (None, None) => None,
    }
}

/// Return the RAM reserve in MiB for one effective limit.
///
/// The reserve is ten percent of the effective limit.
/// The reserve stays between the minimum and the maximum.
fn memory_reserve_mib(effective_mib: u32) -> u32 {
    let ten_percent = effective_mib / 10;
    ten_percent.clamp(MIN_RESERVE_MIB, MAX_RESERVE_MIB)
}

/// Return the memory budget in MiB for one effective limit.
///
/// The budget is the effective limit minus the reserve.
/// A positive effective limit keeps a budget of one MiB.
/// A zero effective limit gives a zero budget.
fn budget_memory_mib(effective_mib: u32) -> u32 {
    let budget = effective_mib.saturating_sub(memory_reserve_mib(effective_mib));
    if budget == 0 && effective_mib > 0 {
        1
    } else {
        budget
    }
}

/// Return the CPU budget for one effective CPU count.
///
/// The budget is the effective count minus one.
/// The budget keeps one CPU at the minimum.
fn budget_vcpus(effective_cpus: f64) -> u32 {
    let whole = effective_cpus.floor();
    let whole = if whole < 1.0 { 1.0 } else { whole };
    let budget = whole as u32;
    budget.saturating_sub(1).max(1)
}

/// Derive the CPU and memory budgets from the host facts.
///
/// The effective memory limit is the smaller known limit.
/// The effective CPU count is the smaller known count.
/// A missing fact gives a missing budget for that fact.
fn budgets(
    logical_cpus: u32,
    total_memory_mib: Option<u32>,
    cgroup_memory_max_mib: Option<u32>,
    cgroup_cpu_max: Option<f64>,
) -> (Option<u32>, Option<u32>) {
    let memory_budget = smaller(total_memory_mib, cgroup_memory_max_mib).map(budget_memory_mib);
    let cpu_budget = if logical_cpus == 0 && cgroup_cpu_max.is_none() {
        None
    } else {
        let from_cgroup = cgroup_cpu_max.unwrap_or(f64::INFINITY);
        let effective = f64::from(logical_cpus).min(from_cgroup);
        Some(budget_vcpus(effective))
    };
    (cpu_budget, memory_budget)
}

#[cfg(test)]
mod tests {
    use super::{
        budget_memory_mib, budget_vcpus, budgets, memory_reserve_mib, parse_cgroup_cpu_max,
        parse_cgroup_memory_max, parse_cgroup_value, parse_loadavg, parse_meminfo,
    };

    #[test]
    fn parses_mem_total_and_available_from_meminfo_text() {
        let text =
            "MemTotal:       8192000 kB\nMemFree:        1024000 kB\nMemAvailable:   4096000 kB\n";

        let (total, available) = parse_meminfo(text);

        assert_eq!(total, Some(8_192_000 * 1024));
        assert_eq!(available, Some(4_096_000 * 1024));
    }

    #[test]
    fn meminfo_without_available_gives_no_available_value() {
        let (total, available) = parse_meminfo("MemTotal: 2048 kB\n");

        assert_eq!(total, Some(2048 * 1024));
        assert_eq!(available, None);
    }

    #[test]
    fn parses_the_first_load_average_value() {
        assert_eq!(parse_loadavg("1.50 0.75 0.25 2/100 1234\n"), Some(1.5));
        assert_eq!(parse_loadavg(""), None);
        assert_eq!(parse_loadavg("bad 0.75 0.25\n"), None);
    }

    #[test]
    fn parses_a_cgroup_memory_limit() {
        assert_eq!(parse_cgroup_memory_max("2147483648\n"), Some(2_147_483_648));
        assert_eq!(parse_cgroup_memory_max("max\n"), None);
        assert_eq!(parse_cgroup_memory_max("bad\n"), None);
    }

    #[test]
    fn parses_a_cgroup_memory_current_value() {
        assert_eq!(parse_cgroup_value("1048576\n"), Some(1_048_576));
        assert_eq!(parse_cgroup_value("max\n"), None);
    }

    #[test]
    fn parses_cgroup_cpu_max_quota_and_period() {
        assert_eq!(parse_cgroup_cpu_max("200000 100000\n"), Some(2.0));
        assert_eq!(parse_cgroup_cpu_max("150000 100000\n"), Some(1.5));
        assert_eq!(parse_cgroup_cpu_max("max 100000\n"), None);
        assert_eq!(parse_cgroup_cpu_max("100000 0\n"), None);
        assert_eq!(parse_cgroup_cpu_max("100000\n"), None);
    }

    #[test]
    fn reserve_clamps_to_the_minimum_and_the_maximum() {
        assert_eq!(memory_reserve_mib(2048), 512);
        assert_eq!(memory_reserve_mib(8192), 819);
        assert_eq!(memory_reserve_mib(65536), 2048);
    }

    #[test]
    fn memory_budget_subtracts_the_reserve() {
        assert_eq!(budget_memory_mib(2048), 1536);
        assert_eq!(budget_memory_mib(8192), 7373);
        assert_eq!(budget_memory_mib(65536), 63488);
    }

    #[test]
    fn small_host_keeps_one_cpu_of_budget() {
        assert_eq!(budget_vcpus(1.0), 1);
        assert_eq!(budget_vcpus(0.5), 1);
        assert_eq!(budget_vcpus(4.0), 3);
        assert_eq!(budget_vcpus(4.9), 3);
    }

    #[test]
    fn cgroup_memory_limit_wins_when_it_is_smaller() {
        let (cpus, memory) = budgets(8, Some(16384), Some(4096), None);

        assert_eq!(cpus, Some(7));
        assert_eq!(memory, Some(3584));
    }

    #[test]
    fn cgroup_cpu_limit_wins_when_it_is_smaller() {
        let (cpus, _) = budgets(8, Some(16384), None, Some(2.0));

        assert_eq!(cpus, Some(1));
    }

    #[test]
    fn missing_memory_facts_give_no_memory_budget() {
        let (_, memory) = budgets(4, None, None, None);

        assert_eq!(memory, None);
    }

    #[test]
    fn host_memory_limit_wins_when_it_is_smaller() {
        let (_, memory) = budgets(4, Some(2048), Some(16384), None);

        assert_eq!(memory, Some(1536));
    }
}
