//! Conversion from user input to a `cakwe-core` job.
//!
//! The config file path and the ad-hoc command line path both produce a
//! plain [`Job`]. The conversion keeps the environment layers separate:
//! the config job layer stays on the job, and a step layer stays on the
//! step. `cakwe-core` combines the layers when a step runs.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::config::{CakweConfig, CakweConfigStep};
use cakwe_core::{
    CACHE_TEMP_SNAPSHOT_PREFIX, Job, Platform, SnapshotMount, Step, VolumeMount, VolumeName,
};
use cakwe_progress::Progress;

use crate::cli::RunArgs;
use crate::error::{Error, Result};

/// Convert a parsed configuration to a job and spool each snapshot.
///
/// The function reports snapshot spool progress to `progress`. The
/// label of each snapshot is the guest path of the snapshot.
///
/// The run arguments override the file job environment and resources.
/// The file job environment applies first. The `--env-file` entries
/// apply next. The `--env` entries apply next. The `--env-unset`
/// entries apply last. Each resource argument replaces only its field.
/// An absent resource argument keeps the file value.
///
/// A relative snapshot `dir` resolves against `config_dir`. For a
/// configuration from standard input, the caller passes the current
/// directory as `config_dir`. The function checks each resolved
/// directory before the job starts. A missing directory, a file, and
/// an unreadable directory are errors.
///
/// The function spools each snapshot directory to one tar file in the
/// returned tempdir. The tempdir sits in `cache_dir`. The same
/// resolved directory at two guest paths shares one spool file. The
/// caller must keep the tempdir until the job run returns.
#[expect(
    irrefutable_let_patterns,
    reason = "CakweConfig has one variant today; keep the unsupported-version check for future versions"
)]
pub(crate) fn job_from_config(
    config: CakweConfig,
    config_dir: &Path,
    args: &RunArgs,
    cache_dir: &Path,
    progress: &Progress,
) -> Result<(Job, tempfile::TempDir)> {
    if args.conflicts_with_file_mode() {
        return Err(Error::ConflictingRunMode);
    }
    let override_env = env_overrides_from_run_args(args)?;
    let override_env_unset = env_unset_overrides_from_run_args(args)?;
    validate_file_resource_overrides(args)?;
    let CakweConfig::V1 {
        image,
        platform,
        env,
        env_unset,
        cwd,
        timeout,
        resources,
        data,
        volumes,
        steps,
    } = config
    else {
        return Err(Error::UnsupportedConfigVersion);
    };

    let network = resources.network;

    let mut job = Job::new(image);
    if let Some(platform) = platform {
        job = job.platform(parse_platform(&platform)?);
    }
    for (name, value) in env {
        job = job.env(name, value);
    }
    for name in env_unset {
        job = job.env_unset(name);
    }
    for (name, value) in override_env {
        job = job.env(name, value);
    }
    for name in override_env_unset {
        job = job.env_unset(name);
    }
    for volume in volumes {
        job = job.volume(volume_from_config(volume)?);
    }
    let mut spool_requests = Vec::with_capacity(data.len());
    for disk in data {
        let resolved = resolve_snapshot_dir(&disk.dir, config_dir)?;
        spool_requests.push((resolved, disk.path));
    }
    let (snapshots, spools) = spool_snapshots(spool_requests, cache_dir, progress)?;
    for mount in snapshots {
        job = job.snapshot(mount);
    }
    for step in steps {
        job = job.step(step_from_config(step, cwd.as_deref(), timeout)?);
    }

    let vcpus = args.vcpus.unwrap_or(resources.vcpus);
    let memory_mib = args.memory_mib.unwrap_or(resources.memory_mib);
    let disk_mib = args.disk_mib.unwrap_or(resources.disk_mib);
    let converted = cakwe_core::Resources::new(vcpus, memory_mib).with_disk_mib(disk_mib);
    job = job.resources(converted);
    job = job.network(network);
    Ok((job, spools))
}

/// Resolve a vCPU request against the executing host budget.
///
/// A nonzero request passes through unchanged. A zero request becomes
/// the host budget, clamped to 255. A zero request with no known
/// budget is an error.
///
/// # Errors
///
/// Returns [`Error::ZeroVcpusNoBudget`] when the request is zero and
/// `budget` is `None` or `Some(0)`.
pub(crate) fn resolve_vcpus(requested: u8, budget: Option<u32>) -> Result<u8> {
    if requested != 0 {
        return Ok(requested);
    }
    let budget = budget
        .filter(|budget| *budget > 0)
        .ok_or(Error::ZeroVcpusNoBudget)?;
    Ok(u8::try_from(budget.min(u32::from(u8::MAX))).unwrap_or(u8::MAX))
}

/// Convert one config step to a core step.
///
/// The config step sets `cmd` or `run`. The config parse rejects a step
/// that sets both fields or no field. A step without `cwd` or `timeout`
/// receives the config default for the field.
fn step_from_config(
    step: CakweConfigStep,
    default_cwd: Option<&str>,
    default_timeout: Option<Duration>,
) -> Result<Step> {
    let mut core_step = match (step.cmd, step.run) {
        (Some(cmd), None) => {
            let mut values = cmd.into_iter();
            let program = values.next().ok_or(Error::MissingRunCommand)?;
            let mut core_step = Step::new(program);
            for arg in values {
                core_step = core_step.arg(arg);
            }
            core_step
        }
        (None, Some(run)) => Step::sh(run),
        (Some(_), Some(_)) => return Err(Error::ConflictingRunMode),
        (None, None) => return Err(Error::MissingRunCommand),
    };

    for (name, value) in step.env {
        core_step = core_step.env(name, value);
    }
    core_step = core_step.name(step.name);
    for name in step.env_unset {
        core_step = core_step.env_unset(name);
    }

    if let Some(cwd) = step.cwd.as_deref().or(default_cwd) {
        core_step = core_step.cwd(cwd.to_owned());
    }
    if let Some(timeout) = step.timeout.or(default_timeout) {
        core_step = core_step.timeout(timeout);
    }
    for volume in step.volumes {
        core_step = core_step.volume(volume_from_config(volume)?);
    }
    if let Some(enabled) = step.network {
        core_step = core_step.network(enabled);
    }

    Ok(core_step)
}

/// Convert one configuration volume mount to a core volume mount.
///
/// The configuration parse already checked the name, the path, and the size.
/// A size sets the virtual size of a new volume.
fn volume_from_config(volume: crate::config::VolumeMount) -> Result<VolumeMount> {
    let name: VolumeName = volume.name.parse()?;
    let mut mount = VolumeMount::new(name, volume.path)
        .fresh(volume.fresh)
        .overlay(volume.overlay);
    if let Some(size) = volume.size {
        mount = mount.size(size);
    }
    Ok(mount)
}

/// Convert the ad-hoc run arguments to a job and spool each snapshot.
///
/// The function reports snapshot spool progress to `progress`. The
/// label of each snapshot is the guest path of the snapshot.
///
/// The ad-hoc options apply to the one step. The exceptions are
/// `--data-dir`, `--vcpus`, `--memory-mib`, `--disk-mib`, and
/// `--network`. Those options apply to the whole job. Guest network
/// access is disabled by default. Only `--network` enables it. A
/// resource flag that the caller does not pass keeps the
/// `cakwe-core` default value.
///
/// A snapshot host directory resolves against `current_dir`. The
/// function checks each resolved directory before the job starts. The
/// function spools each directory to one tar file in the returned
/// tempdir. The tempdir sits in `cache_dir`. The same resolved
/// directory at two guest paths shares one spool file. The caller
/// must keep the tempdir until the job run returns.
pub(crate) fn job_from_run_args(
    args: &RunArgs,
    current_dir: &Path,
    cache_dir: &Path,
    progress: &Progress,
) -> Result<(Job, tempfile::TempDir)> {
    if args.file.is_some() && args.conflicts_with_file_mode() {
        return Err(Error::ConflictingRunMode);
    }
    let image = args.image.as_ref().ok_or(Error::MissingImage)?;
    let resources = resources_from_run_args(args)?;

    let mut step = if let Some(script) = &args.run {
        Step::sh(script.clone())
    } else {
        let (program, rest) = args.command.split_first().ok_or(Error::MissingRunCommand)?;
        let mut step = Step::new(program.clone());
        for arg in rest {
            step = step.arg(arg.clone());
        }
        step
    };

    for path in &args.env_file {
        for (name, value) in read_env_file(path)? {
            step = step.env(name, value);
        }
    }
    for spec in &args.env {
        let (name, value) = parse_env_spec(spec)?;
        step = step.env(name, value);
    }
    for name in &args.env_unset {
        validate_env_name(name)?;
        step = step.env_unset(name.clone());
    }
    if let Some(workdir) = &args.workdir {
        validate_cwd(workdir)?;
        step = step.cwd(workdir.clone());
    }
    if let Some(timeout) = args.timeout {
        step = step.timeout(timeout);
    }
    for spec in &args.volumes {
        let (name, path) = parse_volume_spec(spec)?;
        step = step.volume(VolumeMount::new(name, path));
    }

    let network = args.network_enabled();
    let mut job = Job::new(image.clone());
    job = job.step(step);
    if let Some(platform) = &args.platform {
        job = job.platform(parse_platform(platform)?);
    }
    let mut spool_requests = Vec::with_capacity(args.data_dir.len());
    for spec in &args.data_dir {
        let (host_dir, path) = parse_data_dir_spec(spec)?;
        let resolved = resolve_snapshot_path(&host_dir, current_dir)?;
        spool_requests.push((resolved, path));
    }
    let (snapshots, spools) = spool_snapshots(spool_requests, cache_dir, progress)?;
    for mount in snapshots {
        job = job.snapshot(mount);
    }

    job = job.resources(resources);
    job = job.network(network);
    Ok((job, spools))
}

/// Convert the ad-hoc resource flags to the core resource limits.
///
/// A flag that the caller does not pass keeps the `cakwe-core`
/// default value. A `vcpus` or `memory_mib` value of zero is an
/// error. A `disk_mib` value of zero is valid. Zero uses the rootfs
/// base size for the upper disk.
fn resources_from_run_args(args: &RunArgs) -> Result<cakwe_core::Resources> {
    let defaults = cakwe_core::Resources::default();
    let vcpus = args.vcpus.unwrap_or(defaults.vcpus);
    if vcpus == 0 {
        return Err(Error::InvalidResource {
            field: "vcpus",
            value: 0,
            max: u64::from(u8::MAX),
        });
    }
    let memory_mib = args.memory_mib.unwrap_or(defaults.memory_mib);
    if memory_mib == 0 {
        return Err(Error::InvalidResource {
            field: "memory_mib",
            value: 0,
            max: u64::from(u32::MAX),
        });
    }
    let disk_mib = args.disk_mib.unwrap_or(defaults.disk_mib);
    Ok(cakwe_core::Resources::new(vcpus, memory_mib).with_disk_mib(disk_mib))
}

/// Read the environment override entries from the run arguments.
///
/// The function reads each `--env-file` in order. The function then
/// parses each `--env` entry in order. A later entry wins for a
/// repeated name.
fn env_overrides_from_run_args(args: &RunArgs) -> Result<Vec<(String, String)>> {
    let mut variables = Vec::new();
    for path in &args.env_file {
        variables.extend(read_env_file(path)?);
    }
    for spec in &args.env {
        variables.push(parse_env_spec(spec)?);
    }
    Ok(variables)
}

/// Read the environment removal entries from the run arguments.
///
/// The function validates each `--env-unset` name in order.
fn env_unset_overrides_from_run_args(args: &RunArgs) -> Result<Vec<String>> {
    let mut names = Vec::with_capacity(args.env_unset.len());
    for name in &args.env_unset {
        validate_env_name(name)?;
        names.push(name.clone());
    }
    Ok(names)
}

/// Validate the resource override arguments.
///
/// A zero `vcpus` or `memory_mib` argument is an error.
/// A zero `disk_mib` argument is valid.
fn validate_file_resource_overrides(args: &RunArgs) -> Result<()> {
    if args.vcpus == Some(0) {
        return Err(Error::InvalidResource {
            field: "vcpus",
            value: 0,
            max: u64::from(u8::MAX),
        });
    }
    if args.memory_mib == Some(0) {
        return Err(Error::InvalidResource {
            field: "memory_mib",
            value: 0,
            max: u64::from(u32::MAX),
        });
    }
    Ok(())
}

/// Parse a workload platform with the shared platform parser.
pub(crate) fn parse_platform(text: &str) -> Result<Platform> {
    Ok(Platform::parse_workload(text)?)
}

/// Split an environment assignment at the first `=`.
fn parse_env_spec(spec: &str) -> Result<(String, String)> {
    let (name, value) = spec
        .split_once('=')
        .ok_or_else(|| Error::InvalidEnvironmentAssignment(spec.to_owned()))?;
    validate_env_name(name)?;
    Ok((name.to_owned(), value.to_owned()))
}

/// Read one environment file.
///
/// The file holds one `NAME=value` line per variable. Blank lines and
/// lines that start with `#` are ignored. The function keeps the order.
fn read_env_file(path: &Path) -> Result<Vec<(String, String)>> {
    let text = std::fs::read_to_string(path)?;
    parse_env_file(&text, path)
}

/// Parse one environment file text.
///
/// A line without `=` or with an invalid name is an error. The error
/// names the file and the 1-based line number.
fn parse_env_file(text: &str, path: &Path) -> Result<Vec<(String, String)>> {
    let mut variables = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (name, value) = line
            .split_once('=')
            .ok_or_else(|| Error::InvalidEnvironmentLine {
                file: path.display().to_string(),
                line: index + 1,
                text: line.to_owned(),
            })?;
        validate_env_name(name)?;
        variables.push((name.to_owned(), value.to_owned()));
    }
    Ok(variables)
}

/// Check one environment variable name.
///
/// The name rule lives in the config module. The name must start with an
/// ASCII letter or `_`. The rest of the name must contain ASCII letters,
/// digits, or `_`.
fn validate_env_name(name: &str) -> Result<()> {
    crate::config::validate_env_name(name)
        .map_err(|_| Error::InvalidEnvironmentVariableName(name.to_owned()))
}

/// Check a working directory path.
///
/// The path rule lives in the config module.
fn validate_cwd(cwd: &str) -> Result<()> {
    crate::config::validate_cwd(cwd).map_err(|_| Error::InvalidWorkingDirectory(cwd.to_owned()))
}

/// Split a volume value into a volume name and a guest path.
///
/// The value has the form `NAME:/path`. A name can contain `:` in
/// `cakwe-core`. The split uses the first `:/` in the value, so a name
/// with `:` stays intact. A name cannot contain `/`.
fn parse_volume_spec(spec: &str) -> Result<(VolumeName, String)> {
    let (name, rest) = spec
        .split_once(":/")
        .ok_or_else(|| Error::InvalidVolumeSpec(spec.to_owned()))?;
    let name: VolumeName = name.parse()?;
    Ok((name, format!("/{rest}")))
}

/// Split a data directory value into a host directory and a guest path.
///
/// The value has the form `HOSTDIR:/path`. The snapshot mount is
/// always writable in the guest. The value takes no mode suffix. A
/// guest path with a `:` is not valid in this form. The colon in a
/// `:ro` or `:rw` suffix therefore fails the parse.
fn parse_data_dir_spec(spec: &str) -> Result<(PathBuf, String)> {
    let (host, rest) = spec
        .split_once(":/")
        .ok_or_else(|| Error::InvalidDataDirSpec(spec.to_owned()))?;
    if host.is_empty() || rest.is_empty() || rest.contains(':') {
        return Err(Error::InvalidDataDirSpec(spec.to_owned()));
    }
    let guest = format!("/{rest}");
    validate_mount_path(&guest)?;
    Ok((PathBuf::from(host), guest))
}

/// Resolve one snapshot directory text against `base` and check the
/// directory. Return the canonical directory path.
///
/// A missing directory, a file, and an unreadable directory are errors
/// with the resolved path in the message.
fn resolve_snapshot_dir(dir: &str, base: &Path) -> Result<PathBuf> {
    resolve_snapshot_path(Path::new(dir), base)
}

/// Resolve one snapshot host path against `base` and check the
/// directory. Return the canonical directory path.
fn resolve_snapshot_path(dir: &Path, base: &Path) -> Result<PathBuf> {
    let resolved = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        base.join(dir)
    };
    let metadata = match std::fs::metadata(&resolved) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::SnapshotDirNotFound(resolved));
        }
        Err(_) => return Err(Error::SnapshotDirUnreadable(resolved)),
    };
    if !metadata.is_dir() {
        return Err(Error::SnapshotDirNotDirectory(resolved));
    }
    if std::fs::read_dir(&resolved).is_err() {
        return Err(Error::SnapshotDirUnreadable(resolved));
    }
    std::fs::canonicalize(&resolved).map_err(|_| Error::SnapshotDirUnreadable(resolved.clone()))
}

/// Map one spool write failure to a cli error with path context.
///
/// An out-of-space failure reads as the disk out-of-space error with
/// the spool `path`. Each other failure keeps the io error.
fn spool_write_error(source: std::io::Error, path: &Path) -> Error {
    if source.kind() == std::io::ErrorKind::StorageFull {
        Error::Snapshot(cakwe_core::SnapshotError::OutOfSpace {
            path: path.to_path_buf(),
            operation: "writing the snapshot spool file",
            source,
        })
    } else {
        Error::Io(source)
    }
}

/// Spool each snapshot request to one tar file in one new tempdir
/// in the cache directory. The tempdir shares the cache filesystem.
///
/// The same canonical directory at two guest paths shares one spool
/// file. A guest path must not repeat in the list. Return the mounts
/// and the tempdir that owns the spool files. The caller must keep the
/// tempdir until the job run returns. The function reports spool
/// progress for each unique spool. The guest path of the first mount
/// for the spool is the label of the snapshot.
fn spool_snapshots(
    requests: Vec<(PathBuf, String)>,
    cache_dir: &Path,
    progress: &Progress,
) -> Result<(Vec<SnapshotMount>, tempfile::TempDir)> {
    std::fs::create_dir_all(cache_dir).map_err(|source| spool_write_error(source, cache_dir))?;
    let spools = tempfile::Builder::new()
        .prefix(CACHE_TEMP_SNAPSHOT_PREFIX)
        .tempdir_in(cache_dir)
        .map_err(|source| spool_write_error(source, cache_dir))?;
    let mut by_dir: HashMap<PathBuf, PathBuf> = HashMap::new();
    let mut guest_paths = BTreeSet::new();
    let mut mounts = Vec::with_capacity(requests.len());

    for (dir, path) in requests {
        if !guest_paths.insert(path.clone()) {
            return Err(Error::DuplicateMountPath(path));
        }
        let spool = match by_dir.get(&dir) {
            Some(spool) => spool.clone(),
            None => {
                let spool = spools.path().join(format!("snapshot-{}.tar", by_dir.len()));
                cakwe_core::spool_dir_with_progress(&dir, &spool, &path, progress).map_err(
                    |error| match error {
                        cakwe_core::SnapshotError::Io(source)
                            if source.kind() == std::io::ErrorKind::StorageFull =>
                        {
                            spool_write_error(source, &spool)
                        }
                        other => other.into(),
                    },
                )?;
                by_dir.insert(dir, spool.clone());
                spool
            }
        };
        mounts.push(SnapshotMount::new(spool, path));
    }

    Ok((mounts, spools))
}

/// Check a guest mount path from the command line.
///
/// The mount path rule lives in the config module.
fn validate_mount_path(path: &str) -> Result<()> {
    crate::config::validate_mount_path(path).map_err(|_| Error::InvalidMountPath(path.to_owned()))
}

/// Read a size text as a number of bytes.
///
/// The text is a plain byte count or a number with a `Ki`, `KiB`, `Mi`,
/// `MiB`, `Gi`, `GiB`, `Ti`, or `TiB` suffix. Suffix matching ignores case.
pub(crate) fn parse_size(spec: &str) -> Result<u64> {
    crate::config::parse_size(spec).map_err(|error| Error::Config(error.into()))
}

/// Read a volume size text as a number of bytes. Reject a size that is
/// not a multiple of [`cakwe_core::GROUP_ALIGN`] (128 MiB).
pub(crate) fn parse_volume_size(spec: &str) -> Result<u64> {
    let size = parse_size(spec)?;
    if size % cakwe_core::GROUP_ALIGN != 0 {
        return Err(Error::SizeNotMultiple(spec.to_owned()));
    }
    Ok(size)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::config::CakweConfig;
    use clap::Parser;

    use super::{
        parse_data_dir_spec, parse_env_spec, parse_size, parse_volume_size, parse_volume_spec,
    };
    use crate::cli::{Cli, Command, RunArgs};
    use crate::error::Error;
    use cakwe_progress::{Progress, ProgressEvent};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn run_args(values: &[&str]) -> Result<RunArgs, clap::Error> {
        let mut full = vec!["cakwe", "run"];
        full.extend(values);
        let cli = Cli::try_parse_from(full)?;
        let Command::Run(args) = cli.command else {
            return Err(clap::Error::raw(
                clap::error::ErrorKind::WrongNumberOfValues,
                "the test expects a run command",
            ));
        };
        Ok(*args)
    }

    fn file_run_args(values: &[&str]) -> Result<RunArgs, clap::Error> {
        let mut full = vec!["--file", "cakwe.yaml"];
        full.extend(values);
        run_args(&full)
    }

    fn file_args_without_overrides() -> Result<RunArgs, clap::Error> {
        file_run_args(&[])
    }

    #[test]
    fn config_env_layers_stay_separate() -> TestResult {
        let yaml = r#"
version: "1"
image: alpine:3.20
env:
  CI: "true"
env_unset:
  - IMAGE_ONLY
resources:
  network: false
steps:
  - name: test
    run: cargo test --locked
    env:
      RUSTFLAGS: "-D warnings"
    env_unset:
      - CI
  - name: lint
    cmd: ["cargo", "clippy"]
"#;
        let (job, _spools) = super::job_from_config(
            CakweConfig::from_yaml(yaml)?,
            std::path::Path::new("."),
            &file_args_without_overrides()?,
            &std::env::temp_dir(),
            &Progress::noop(),
        )?;

        assert!(!job.network);
        assert_eq!(job.env, [("CI".to_owned(), "true".to_owned())]);
        assert_eq!(job.env_unset, ["IMAGE_ONLY"]);
        assert_eq!(job.steps.len(), 2);
        assert_eq!(job.steps[0].name, "test");
        assert_eq!(job.steps[1].name, "lint");
        assert_eq!(job.steps[0].program, "/bin/sh");
        assert_eq!(job.steps[0].args, ["-c", "cargo test --locked"]);
        assert_eq!(
            job.steps[0].env,
            [("RUSTFLAGS".to_owned(), "-D warnings".to_owned())]
        );
        assert_eq!(job.steps[0].env_unset, ["CI"]);
        assert!(job.steps[1].env.is_empty());
        Ok(())
    }

    #[test]
    fn config_spool_reports_start_and_finish_with_the_guest_label() -> TestResult {
        let yaml = r#"
version: "1"
image: alpine
data:
  - dir: fixtures
    path: /data
steps:
  - name: one
    cmd: ["true"]
"#;
        let base = tempfile::tempdir()?;
        std::fs::create_dir(base.path().join("fixtures"))?;
        std::fs::write(base.path().join("fixtures/hello.txt"), "hello")?;
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = seen.clone();
        let progress = Progress::from_closure(move |event| {
            if let Ok(mut events) = recorded.lock() {
                events.push(event.clone());
            }
        });

        let (_job, _spools) = super::job_from_config(
            CakweConfig::from_yaml(yaml)?,
            base.path(),
            &file_args_without_overrides()?,
            &std::env::temp_dir(),
            &progress,
        )?;

        let events = match seen.lock() {
            Ok(events) => events.clone(),
            Err(_) => return Err("the test lock must stay valid".into()),
        };
        assert_eq!(
            events.len(),
            2,
            "a small snapshot reports two events: {events:?}"
        );
        assert!(matches!(
            events.first(),
            Some(ProgressEvent::SnapshotSpoolStarted { label, total_bytes })
                if label == "/data" && *total_bytes == 5
        ));
        assert!(matches!(
            events.last(),
            Some(ProgressEvent::SnapshotSpoolFinished { label, done_bytes, total_bytes })
                if label == "/data" && *done_bytes == 5 && *total_bytes == 5
        ));
        Ok(())
    }

    #[test]
    fn config_defaults_fill_step_cwd_and_timeout() -> TestResult {
        let yaml = r#"
version: "1"
image: alpine
cwd: /work
timeout: "600s"
volumes:
  - name: job-cache
    path: /job-cache
    size: "2GiB"
data:
  - dir: fixtures
    path: /data
steps:
  - name: one
    cmd: ["true"]
  - name: two
    cmd: ["true"]
    cwd: /other
    timeout: "5s"
    network: false
    volumes:
      - name: cargo-cache
        path: /cache
        size: "1GiB"
        fresh: true
        overlay: true
"#;
        let base = tempfile::tempdir()?;
        std::fs::create_dir(base.path().join("fixtures"))?;
        std::fs::write(base.path().join("fixtures/hello.txt"), "hello")?;
        let (job, _spools) = super::job_from_config(
            CakweConfig::from_yaml(yaml)?,
            base.path(),
            &file_args_without_overrides()?,
            &std::env::temp_dir(),
            &Progress::noop(),
        )?;

        assert_eq!(job.steps[0].cwd.as_deref(), Some("/work"));
        assert_eq!(job.steps[0].timeout, Some(Duration::from_secs(600)));
        assert_eq!(job.steps[1].cwd.as_deref(), Some("/other"));
        assert_eq!(job.steps[1].timeout, Some(Duration::from_secs(5)));
        assert_eq!(
            job.steps[0].network, None,
            "the first step inherits the job network"
        );
        assert_eq!(
            job.steps[1].network,
            Some(false),
            "the second step disables network for itself only"
        );
        assert_eq!(job.snapshots.len(), 1);
        assert_eq!(job.snapshots[0].path, "/data");
        assert!(job.snapshots[0].spool.is_file(), "the spool file exists");
        assert_eq!(job.volumes.len(), 1);
        assert_eq!(job.volumes[0].path, "/job-cache");
        assert_eq!(job.volumes[0].size, Some(2 * 1024 * 1024 * 1024));
        assert!(!job.volumes[0].fresh, "the job volume keeps its contents");
        assert!(
            !job.volumes[0].overlay,
            "the job volume mounts as a plain directory"
        );
        assert_eq!(job.steps[1].volumes.len(), 1);
        assert_eq!(job.steps[1].volumes[0].path, "/cache");
        assert_eq!(
            job.steps[1].volumes[0].size,
            Some(1024 * 1024 * 1024),
            "the step volume keeps its size"
        );
        assert!(
            job.steps[1].volumes[0].fresh,
            "the step volume wipes at mount"
        );
        assert!(
            job.steps[1].volumes[0].overlay,
            "the step volume mounts as an overlay"
        );
        Ok(())
    }

    #[test]
    fn config_resources_reach_the_job() -> TestResult {
        let yaml = r#"
version: "1"
image: alpine
resources:
  vcpus: 4
  memory: 4Gi
  disk: 8GiB
  network: false
steps:
  - name: test
    cmd: ["true"]
"#;
        let (job, _spools) = super::job_from_config(
            CakweConfig::from_yaml(yaml)?,
            std::path::Path::new("."),
            &file_args_without_overrides()?,
            &std::env::temp_dir(),
            &Progress::noop(),
        )?;

        let mut expected = cakwe_core::Resources::new(4, 4096);
        expected = expected.with_disk_mib(8192);
        assert_eq!(job.resources, expected);
        assert!(!job.network);
        Ok(())
    }

    #[test]
    fn zero_vcpus_stays_zero_in_the_converted_job() -> TestResult {
        let yaml = r#"
version: "1"
image: alpine
resources:
  vcpus: 0
steps:
  - name: test
    cmd: ["true"]
"#;
        let (job, _spools) = super::job_from_config(
            CakweConfig::from_yaml(yaml)?,
            std::path::Path::new("."),
            &file_args_without_overrides()?,
            &std::env::temp_dir(),
            &Progress::noop(),
        )?;
        assert_eq!(job.resources.vcpus, 0);
        Ok(())
    }

    #[test]
    fn resolve_vcpus_maps_zero_to_the_budget_and_passes_nonzero_through() {
        assert_eq!(super::resolve_vcpus(0, Some(11)).ok(), Some(11));
        assert_eq!(super::resolve_vcpus(4, Some(11)).ok(), Some(4));
        assert_eq!(super::resolve_vcpus(4, None).ok(), Some(4));
        assert_eq!(super::resolve_vcpus(0, Some(300)).ok(), Some(255));
        let missing = super::resolve_vcpus(0, None);
        assert!(
            matches!(missing, Err(Error::ZeroVcpusNoBudget)),
            "a zero request with no budget must fail: {missing:?}"
        );
        assert!(matches!(
            super::resolve_vcpus(0, Some(0)),
            Err(Error::ZeroVcpusNoBudget)
        ));
    }

    #[test]
    fn adhoc_run_builds_one_step_job() -> TestResult {
        let source = tempfile::tempdir()?;
        std::fs::write(source.path().join("hello.txt"), "hello")?;
        let spec = format!("{}:/data", source.path().display());
        let args = run_args(&[
            "--env",
            "GREETING=hi=there",
            "--env-unset",
            "IMAGE_ONLY",
            "--workdir",
            "/work",
            "--timeout",
            "5m",
            "--volume",
            "cargo:test:/cache",
            "--data-dir",
            &spec,
            "alpine:3.20",
            "echo",
            "-n",
            "hello",
        ])?;
        let (job, _spools) = super::job_from_run_args(
            &args,
            std::path::Path::new("."),
            &std::env::temp_dir(),
            &Progress::noop(),
        )?;

        assert!(!job.network, "network access is disabled by default");
        assert_eq!(job.resources, cakwe_core::Resources::default());
        assert_eq!(job.image, "alpine:3.20");
        assert!(job.env.is_empty());
        assert_eq!(job.steps[0].program, "echo");
        assert_eq!(job.steps[0].args, ["-n", "hello"]);
        assert_eq!(
            job.steps[0].env,
            [("GREETING".to_owned(), "hi=there".to_owned())]
        );
        assert_eq!(job.steps[0].env_unset, ["IMAGE_ONLY"]);
        assert_eq!(job.steps[0].cwd.as_deref(), Some("/work"));
        assert_eq!(job.steps[0].timeout, Some(Duration::from_secs(300)));
        assert_eq!(job.steps[0].volumes.len(), 1);
        assert_eq!(job.steps[0].volumes[0].volume.as_str(), "cargo:test");
        assert_eq!(job.snapshots.len(), 1);
        assert_eq!(job.snapshots[0].path, "/data");
        assert!(job.snapshots[0].spool.is_file(), "the spool file exists");
        Ok(())
    }

    #[test]
    fn adhoc_run_resources_and_network_reach_the_job() -> TestResult {
        let args = run_args(&[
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
        let (job, _spools) = super::job_from_run_args(
            &args,
            std::path::Path::new("."),
            &std::env::temp_dir(),
            &Progress::noop(),
        )?;

        let mut expected = cakwe_core::Resources::new(4, 4096);
        expected = expected.with_disk_mib(8192);
        assert_eq!(job.resources, expected);
        assert!(job.network, "--network enables network access");

        let args = run_args(&["--vcpus", "8", "alpine:3.20", "true"])?;
        let (job, _spools) = super::job_from_run_args(
            &args,
            std::path::Path::new("."),
            &std::env::temp_dir(),
            &Progress::noop(),
        )?;
        let defaults = cakwe_core::Resources::default();
        let expected =
            cakwe_core::Resources::new(8, defaults.memory_mib).with_disk_mib(defaults.disk_mib);
        assert_eq!(
            job.resources, expected,
            "a flag that is not passed keeps the default"
        );
        assert!(!job.network);
        Ok(())
    }

    #[test]
    fn adhoc_run_rejects_zero_resource_values() -> TestResult {
        let cases: &[(&[&str], &str)] = &[
            (&["--vcpus", "0", "alpine:3.20", "true"], "vcpus"),
            (&["--memory-mib", "0", "alpine:3.20", "true"], "memory_mib"),
        ];
        for (values, field) in cases {
            let args = run_args(values)?;
            let result = super::job_from_run_args(
                &args,
                std::path::Path::new("."),
                &std::env::temp_dir(),
                &Progress::noop(),
            );
            assert!(
                matches!(
                    &result,
                    Err(Error::InvalidResource {
                        field: resource_field,
                        value: 0,
                        ..
                    }) if resource_field == field
                ),
                "the zero {field} value must fail: {result:?}"
            );
        }

        let args = run_args(&["--disk-mib", "0", "alpine:3.20", "true"])?;
        let (job, _spools) = super::job_from_run_args(
            &args,
            std::path::Path::new("."),
            &std::env::temp_dir(),
            &Progress::noop(),
        )?;
        let defaults = cakwe_core::Resources::default();
        let expected =
            cakwe_core::Resources::new(defaults.vcpus, defaults.memory_mib).with_disk_mib(0);
        assert_eq!(
            job.resources, expected,
            "a zero disk_mib value maps to with_disk_mib(0)"
        );
        assert_eq!(job.resources.disk_mib, 0);
        Ok(())
    }

    #[test]
    fn adhoc_run_missing_image_wins_over_zero_resources() -> TestResult {
        // Clap requires the image positional for an ad-hoc run. Clear
        // the parsed value to reach the conversion check.
        let mut args = run_args(&["--vcpus", "0", "alpine:3.20", "true"])?;
        args.image = None;
        let error = super::job_from_run_args(
            &args,
            std::path::Path::new("."),
            &std::env::temp_dir(),
            &Progress::noop(),
        )
        .err()
        .ok_or("a run with no image must fail")?;

        assert!(
            matches!(error, Error::MissingImage),
            "the missing image check runs before the resource check: {error:?}"
        );
        Ok(())
    }

    #[test]
    fn env_files_layer_below_e_and_skip_comments() -> TestResult {
        let directory = tempfile::tempdir()?;
        let first = directory.path().join("first.env");
        std::fs::write(&first, "# comment\n\nA=one\nB=two\n")?;
        let second = directory.path().join("second.env");
        std::fs::write(&second, "B=three\nC=four\n")?;
        let first = first.to_str().ok_or("the first path must be UTF-8")?;
        let second = second.to_str().ok_or("the second path must be UTF-8")?;

        let args = run_args(&[
            "--env-file",
            first,
            "--env-file",
            second,
            "-e",
            "C=five",
            "alpine:3.20",
            "true",
        ])?;
        let (job, _spools) = super::job_from_run_args(
            &args,
            std::path::Path::new("."),
            &std::env::temp_dir(),
            &Progress::noop(),
        )?;
        let env: std::collections::BTreeMap<_, _> = job.steps[0].env.iter().cloned().collect();

        assert_eq!(env.get("A").map(String::as_str), Some("one"));
        assert_eq!(
            env.get("B").map(String::as_str),
            Some("three"),
            "the later file wins"
        );
        assert_eq!(
            env.get("C").map(String::as_str),
            Some("five"),
            "the flag wins"
        );
        Ok(())
    }

    #[test]
    fn an_env_file_line_without_equals_fails() {
        let error = super::parse_env_file("FOO\n", std::path::Path::new("test.env"));

        assert!(matches!(
            error,
            Err(Error::InvalidEnvironmentLine { line: 1, .. })
        ));
    }

    #[test]
    fn adhoc_run_rejects_bad_specs() {
        assert!(matches!(
            parse_env_spec("FOO"),
            Err(Error::InvalidEnvironmentAssignment(_))
        ));
        assert!(matches!(
            parse_env_spec("1FOO=x"),
            Err(Error::InvalidEnvironmentVariableName(_))
        ));
        let parsed = parse_env_spec("FOO=a=b");
        assert!(matches!(parsed, Ok((ref name, ref value)) if name == "FOO" && value == "a=b"));
        assert!(matches!(
            parse_volume_spec("cache"),
            Err(Error::InvalidVolumeSpec(_))
        ));
        assert!(matches!(
            parse_data_dir_spec("data:relative"),
            Err(Error::InvalidDataDirSpec(_))
        ));
        assert!(matches!(
            parse_data_dir_spec("data:/data:ro"),
            Err(Error::InvalidDataDirSpec(_))
        ));
        assert!(matches!(
            parse_data_dir_spec("data:/data:rw"),
            Err(Error::InvalidDataDirSpec(_))
        ));
        assert!(matches!(
            parse_data_dir_spec("data:/has space"),
            Err(Error::InvalidMountPath(_))
        ));
        let parsed = parse_data_dir_spec("fixtures:/data");
        assert!(
            matches!(parsed, Ok((ref host, ref guest)) if host == std::path::Path::new("fixtures") && guest == "/data")
        );
    }

    #[test]
    fn config_missing_snapshot_dir_fails_before_the_job_starts() -> TestResult {
        let yaml = r#"
version: "1"
image: alpine
data:
  - dir: missing-dir
    path: /data
steps:
  - name: one
    cmd: ["true"]
"#;
        let base = tempfile::tempdir()?;
        let config = CakweConfig::from_yaml(yaml)?;

        let result = super::job_from_config(
            config,
            base.path(),
            &file_args_without_overrides()?,
            &std::env::temp_dir(),
            &Progress::noop(),
        );

        assert!(
            matches!(&result, Err(Error::SnapshotDirNotFound(path)) if path.ends_with("missing-dir")),
            "the result must name the missing directory: {result:?}"
        );
        Ok(())
    }

    #[test]
    fn snapshot_dir_that_is_a_file_fails() -> TestResult {
        let yaml = r#"
version: "1"
image: alpine
data:
  - dir: not-a-dir
    path: /data
steps:
  - name: one
    cmd: ["true"]
"#;
        let base = tempfile::tempdir()?;
        std::fs::write(base.path().join("not-a-dir"), "a file")?;
        let config = CakweConfig::from_yaml(yaml)?;

        let result = super::job_from_config(
            config,
            base.path(),
            &file_args_without_overrides()?,
            &std::env::temp_dir(),
            &Progress::noop(),
        );

        assert!(
            matches!(result, Err(Error::SnapshotDirNotDirectory(_))),
            "a file must fail as a snapshot directory: {result:?}"
        );
        Ok(())
    }

    #[test]
    fn same_snapshot_dir_at_two_guest_paths_shares_one_spool() -> TestResult {
        let yaml = r#"
version: "1"
image: alpine
data:
  - dir: fixtures
    path: /data
  - dir: fixtures
    path: /input
steps:
  - name: one
    cmd: ["true"]
"#;
        let base = tempfile::tempdir()?;
        std::fs::create_dir(base.path().join("fixtures"))?;
        std::fs::write(base.path().join("fixtures/hello.txt"), "hello")?;
        let config = CakweConfig::from_yaml(yaml)?;

        let (job, spools) = super::job_from_config(
            config,
            base.path(),
            &file_args_without_overrides()?,
            &std::env::temp_dir(),
            &Progress::noop(),
        )?;

        assert_eq!(job.snapshots.len(), 2);
        assert_eq!(job.snapshots[0].spool, job.snapshots[1].spool);
        let spool_count = std::fs::read_dir(spools.path())?.count();
        assert_eq!(spool_count, 1, "one spool file serves both mounts");
        Ok(())
    }

    #[test]
    fn adhoc_duplicate_guest_paths_fail() -> TestResult {
        let source = tempfile::tempdir()?;
        std::fs::write(source.path().join("hello.txt"), "hello")?;
        let spec = format!("{}:/data", source.path().display());
        let args = run_args(&[
            "--data-dir",
            &spec,
            "--data-dir",
            &spec,
            "alpine:3.20",
            "true",
        ])?;

        let result = super::job_from_run_args(
            &args,
            std::path::Path::new("."),
            &std::env::temp_dir(),
            &Progress::noop(),
        );

        assert!(
            matches!(result, Err(Error::DuplicateMountPath(_))),
            "a repeated guest path must fail: {result:?}"
        );
        Ok(())
    }

    #[test]
    fn the_spool_tempdir_sits_in_the_cache_directory() -> TestResult {
        let source = tempfile::tempdir()?;
        std::fs::write(source.path().join("hello.txt"), "hello")?;
        let cache = tempfile::tempdir()?;
        let spec = format!("{}:/data", source.path().display());
        let args = run_args(&["--data-dir", &spec, "alpine:3.20", "true"])?;

        let (_job, spools) = super::job_from_run_args(
            &args,
            std::path::Path::new("."),
            cache.path(),
            &Progress::noop(),
        )?;

        assert_eq!(
            spools.path().parent(),
            Some(cache.path()),
            "the spool tempdir shares the cache filesystem"
        );
        let name = spools
            .path()
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("the spool tempdir name must be valid UTF-8")?;
        assert!(
            name.starts_with(cakwe_core::CACHE_TEMP_SNAPSHOT_PREFIX),
            "the spool tempdir must use the owned prefix: {name}"
        );
        Ok(())
    }

    #[test]
    fn adhoc_run_accepts_a_workload_platform() -> TestResult {
        let args = run_args(&["--platform", "linux/arm64", "alpine:3.20", "uname", "-m"])?;
        let (job, _spools) = super::job_from_run_args(
            &args,
            std::path::Path::new("."),
            &std::env::temp_dir(),
            &Progress::noop(),
        )?;
        assert_eq!(
            job.platform.as_ref().map(ToString::to_string).as_deref(),
            Some("linux/arm64")
        );
        Ok(())
    }

    #[test]
    fn adhoc_run_rejects_a_bad_workload_platform() -> TestResult {
        let args = run_args(&["--platform", "windows/amd64", "alpine:3.20", "true"])?;
        assert!(matches!(
            super::job_from_run_args(
                &args,
                std::path::Path::new("."),
                &std::env::temp_dir(),
                &Progress::noop()
            ),
            Err(Error::Platform(
                cakwe_core::WorkloadError::UnsupportedPlatform { .. }
            ))
        ));
        Ok(())
    }

    #[test]
    fn adhoc_run_rejects_conflicting_modes() -> TestResult {
        let args = run_args(&["--file", "cakwe.yaml", "alpine", "true"])?;
        assert!(matches!(
            super::job_from_run_args(
                &args,
                std::path::Path::new("."),
                &std::env::temp_dir(),
                &Progress::noop()
            ),
            Err(Error::ConflictingRunMode)
        ));
        let args = run_args(&["--file", "cakwe.yaml", "--network"])?;
        assert!(
            matches!(
                super::job_from_run_args(
                    &args,
                    std::path::Path::new("."),
                    &std::env::temp_dir(),
                    &Progress::noop()
                ),
                Err(Error::ConflictingRunMode)
            ),
            "--network with --file must fail"
        );
        Ok(())
    }

    #[test]
    fn file_env_flags_override_the_file_job_env() -> TestResult {
        let yaml = r#"
version: "1"
image: alpine
env:
  NAME: file
  KEEP: file-keep
env_unset:
  - FILE_UNSET
steps:
  - name: one
    run: "true"
    env:
      NAME: step
  - name: two
    cmd: ["true"]
"#;
        let args = file_run_args(&[
            "-e",
            "NAME=flag",
            "-e",
            "FILE_UNSET=flag-value",
            "-e",
            "NEW=flag-new",
        ])?;
        let (job, _spools) = super::job_from_config(
            CakweConfig::from_yaml(yaml)?,
            std::path::Path::new("."),
            &args,
            &std::env::temp_dir(),
            &Progress::noop(),
        )?;
        let env: std::collections::BTreeMap<_, _> = job.env.iter().cloned().collect();

        assert_eq!(
            env.get("NAME").map(String::as_str),
            Some("flag"),
            "the --env value replaces the file value"
        );
        assert_eq!(env.get("KEEP").map(String::as_str), Some("file-keep"));
        assert_eq!(env.get("NEW").map(String::as_str), Some("flag-new"));
        assert_eq!(
            env.get("FILE_UNSET").map(String::as_str),
            Some("flag-value"),
            "the --env value clears the file removal"
        );
        assert!(
            !job.env_unset.iter().any(|name| name == "FILE_UNSET"),
            "the --env value clears the file removal list"
        );
        assert_eq!(
            job.steps[0].env,
            [("NAME".to_owned(), "step".to_owned())],
            "the step value stays in the step layer"
        );
        Ok(())
    }

    #[test]
    fn file_env_file_and_env_unset_apply_after_the_file_env() -> TestResult {
        let yaml = r#"
version: "1"
image: alpine
env:
  NAME: file
  REMOVE_ME: file
  KEEP: file-keep
steps:
  - name: one
    cmd: ["true"]
"#;
        let directory = tempfile::tempdir()?;
        let first = directory.path().join("first.env");
        std::fs::write(
            &first,
            "# comment\n\nNAME=first-file\nFILE_ONLY=one\nREMOVE_ME=first-file\nSECOND_ONLY=first\n",
        )?;
        let second = directory.path().join("second.env");
        std::fs::write(
            &second,
            "NAME=second-file\nREMOVE_ME=second-file\nSECOND_ONLY=second\n",
        )?;
        let first = first.to_str().ok_or("the first path must be UTF-8")?;
        let second = second.to_str().ok_or("the second path must be UTF-8")?;
        let args = file_run_args(&[
            "--env-file",
            first,
            "--env-file",
            second,
            "-e",
            "NAME=flag",
            "--env-unset",
            "REMOVE_ME",
            "--env-unset",
            "FILE_ONLY",
        ])?;
        let (job, _spools) = super::job_from_config(
            CakweConfig::from_yaml(yaml)?,
            std::path::Path::new("."),
            &args,
            &std::env::temp_dir(),
            &Progress::noop(),
        )?;
        let env: std::collections::BTreeMap<_, _> = job.env.iter().cloned().collect();

        assert_eq!(
            env.get("NAME").map(String::as_str),
            Some("flag"),
            "the --env value wins over the env files"
        );
        assert_eq!(
            env.get("SECOND_ONLY").map(String::as_str),
            Some("second"),
            "the later env file wins"
        );
        assert_eq!(env.get("KEEP").map(String::as_str), Some("file-keep"));
        assert!(
            !env.contains_key("REMOVE_ME"),
            "--env-unset removes the file and env-file values"
        );
        assert!(
            !env.contains_key("FILE_ONLY"),
            "--env-unset removes the env-file value"
        );
        assert!(
            job.env_unset.iter().any(|name| name == "REMOVE_ME"),
            "the removal stays in the job removal list"
        );
        assert!(
            job.env_unset.iter().any(|name| name == "FILE_ONLY"),
            "the removal stays in the job removal list"
        );
        Ok(())
    }

    #[test]
    fn file_resource_flags_replace_only_the_matching_field() -> TestResult {
        let yaml = r#"
version: "1"
image: alpine
resources:
  vcpus: 4
  memory: 4GiB
  disk: 8GiB
  network: false
steps:
  - name: test
    cmd: ["true"]
"#;
        for (values, vcpus, memory_mib, disk_mib) in [
            (&["--vcpus", "8"][..], 8, 4096, 8192),
            (&["--memory-mib", "2048"][..], 4, 2048, 8192),
            (&["--disk-mib", "16384"][..], 4, 4096, 16384),
            (&["--disk-mib", "0"][..], 4, 4096, 0),
        ] {
            let args = file_run_args(values)?;
            let (job, _spools) = super::job_from_config(
                CakweConfig::from_yaml(yaml)?,
                std::path::Path::new("."),
                &args,
                &std::env::temp_dir(),
                &Progress::noop(),
            )?;
            let expected = cakwe_core::Resources::new(vcpus, memory_mib).with_disk_mib(disk_mib);
            assert_eq!(
                job.resources, expected,
                "the override must replace only its field: {values:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn file_zero_resource_flags_fail() -> TestResult {
        let yaml = r#"
version: "1"
image: alpine
resources:
  vcpus: 4
  memory: 4GiB
steps:
  - name: test
    cmd: ["true"]
"#;
        for (values, field) in [
            (&["--vcpus", "0"][..], "vcpus"),
            (&["--memory-mib", "0"][..], "memory_mib"),
        ] {
            let args = file_run_args(values)?;
            let result = super::job_from_config(
                CakweConfig::from_yaml(yaml)?,
                std::path::Path::new("."),
                &args,
                &std::env::temp_dir(),
                &Progress::noop(),
            );
            assert!(
                matches!(
                    &result,
                    Err(Error::InvalidResource {
                        field: resource_field,
                        value: 0,
                        ..
                    }) if *resource_field == field
                ),
                "a zero {field} flag must fail: {result:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn file_conflicting_options_fail() -> TestResult {
        let yaml = r#"
version: "1"
image: alpine
steps:
  - name: test
    cmd: ["true"]
"#;
        for values in [
            &["alpine", "true"][..],
            &["--run", "true"][..],
            &["--workdir", "/x"][..],
            &["--timeout", "5m"][..],
            &["--volume", "cache:/cache"][..],
            &["--data-dir", "fixtures:/data"][..],
            &["--platform", "linux/arm64"][..],
            &["--network"][..],
        ] {
            let args = file_run_args(values)?;
            let result = super::job_from_config(
                CakweConfig::from_yaml(yaml)?,
                std::path::Path::new("."),
                &args,
                &std::env::temp_dir(),
                &Progress::noop(),
            );
            assert!(
                matches!(result, Err(Error::ConflictingRunMode)),
                "the option must conflict with file mode: {values:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn file_invalid_env_overrides_fail() -> TestResult {
        let yaml = r#"
version: "1"
image: alpine
steps:
  - name: test
    cmd: ["true"]
"#;
        type ErrorPredicate = fn(&Error) -> bool;
        let cases: [(&[&str], ErrorPredicate); 3] = [
            (&["-e", "FOO"][..], |error| {
                matches!(error, Error::InvalidEnvironmentAssignment(_))
            }),
            (&["-e", "1FOO=x"][..], |error| {
                matches!(error, Error::InvalidEnvironmentVariableName(_))
            }),
            (&["--env-unset", "1FOO"][..], |error| {
                matches!(error, Error::InvalidEnvironmentVariableName(_))
            }),
        ];
        for (values, matches_variant) in cases {
            let args = file_run_args(values)?;
            let result = super::job_from_config(
                CakweConfig::from_yaml(yaml)?,
                std::path::Path::new("."),
                &args,
                &std::env::temp_dir(),
                &Progress::noop(),
            );
            let error = result.err().ok_or("an invalid env override must fail")?;
            assert!(
                matches_variant(&error),
                "the override must fail with the matching variant: {values:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn sizes_parse_and_require_a_multiple() {
        assert!(matches!(parse_size("1024"), Ok(1024)));
        assert!(matches!(parse_size("1KiB"), Ok(1024)));
        assert!(matches!(parse_size("1Ki"), Ok(1024)));
        assert!(matches!(parse_size("128MiB"), Ok(134_217_728)));
        assert!(matches!(parse_size("512Mi"), Ok(536_870_912)));
        assert!(matches!(parse_size("1gib"), Ok(1_073_741_824)));
        assert_eq!(parse_size("4Gi").ok(), Some(4 * 1024 * 1024 * 1024));
        assert_eq!(parse_size("1TiB").ok(), Some(1024 * 1024 * 1024 * 1024));
        for spec in ["", "0", "-1", "1.5GiB", "large", "1KB", "1g", "1m", "1b"] {
            assert!(parse_size(spec).is_err(), "the size must fail: {spec}");
        }
        assert!(matches!(parse_volume_size("128MiB"), Ok(134_217_728)));
        assert!(matches!(parse_volume_size("1Gi"), Ok(1_073_741_824)));
        assert!(matches!(
            parse_volume_size("1KiB"),
            Err(Error::SizeNotMultiple(_))
        ));
        assert!(matches!(
            parse_volume_size("200Mi"),
            Err(Error::SizeNotMultiple(_))
        ));
    }
}
