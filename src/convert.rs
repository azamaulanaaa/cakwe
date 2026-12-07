//! Conversion from user input to a `runner-core` job.
//!
//! The config file path and the ad-hoc command line path both produce a
//! plain [`Job`]. The conversion keeps the environment layers separate:
//! the config job layer stays on the job, and a step layer stays on the
//! step. `runner-core` combines the layers when a step runs.

use std::time::Duration;

use runner_config::{Resources, RunnerConfig, RunnerConfigStep};
use runner_core::{DataDiskName, DataMount, Job, Step, VolumeName};

use crate::cli::RunArgs;
use crate::error::{Error, Result};

/// The default volume size, in bytes.
///
/// The value is 1 GiB. The value is a multiple of
/// [`runner_core::GROUP_ALIGN`], so the disk builder accepts the size.
pub(crate) const DEFAULT_VOLUME_SIZE: u64 = 8 * runner_core::GROUP_ALIGN;

/// Convert a parsed configuration to a job.
///
/// The network setting applies to the manager and to the job. A config
/// that sets a `vcpus` or `memory_mib` value other than the default
/// returns an error. `runner-core` has no per-job setting for those
/// fields yet.
pub(crate) fn job_from_config(config: RunnerConfig) -> Result<Job> {
    let RunnerConfig::V1 {
        image,
        env,
        env_unset,
        cwd,
        timeout,
        resources,
        data_disks,
        steps,
    } = config
    else {
        return Err(Error::UnsupportedConfigVersion);
    };

    let network = network_from_resources(&resources)?;

    let mut job = Job::new(image);
    for (name, value) in env {
        job = job.env(name, value);
    }
    for name in env_unset {
        job = job.env_unset(name);
    }
    for disk in data_disks {
        let name: DataDiskName = disk.name.parse()?;
        let mount = DataMount::new(name, disk.path);
        let mount = if disk.read_only {
            mount
        } else {
            mount.writable()
        };
        job = job.data_disk(mount);
    }
    for step in steps {
        job = job.step(step_from_config(step, cwd.as_deref(), timeout)?);
    }

    Ok(job.network(network))
}

/// Convert one config step to a core step.
///
/// The config step sets `cmd` or `run`. The config parse rejects a step
/// that sets both fields or no field. A step without `cwd` or `timeout`
/// receives the config default for the field.
fn step_from_config(
    step: RunnerConfigStep,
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
        let name: VolumeName = volume.name.parse()?;
        core_step = core_step.volume(name, volume.path);
    }

    Ok(core_step)
}

/// Convert the ad-hoc run arguments to a job.
///
/// The ad-hoc options apply to the one step. The exception is `--data`
/// and `--no-network`. Those options apply to the whole job.
pub(crate) fn job_from_run_args(args: &RunArgs) -> Result<Job> {
    if args.file.is_some() && args.has_adhoc_options() {
        return Err(Error::ConflictingRunMode);
    }
    let image = args.image.as_ref().ok_or(Error::MissingImage)?;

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
        step = step.volume(name, path);
    }

    let network = args.network_enabled();
    let mut job = Job::new(image.clone()).step(step);
    for spec in &args.data {
        let (name, path, read_only) = parse_data_spec(spec)?;
        let mount = DataMount::new(name, path);
        let mount = if read_only { mount } else { mount.writable() };
        job = job.data_disk(mount);
    }

    Ok(job.network(network))
}

/// Read the network setting from config resources.
///
/// Return an error for a `vcpus` or `memory_mib` value that differs from
/// the default. `runner-core` cannot apply those values yet.
fn network_from_resources(resources: &Resources) -> Result<bool> {
    let defaults = Resources::default();
    if resources.vcpus != defaults.vcpus {
        return Err(Error::UnsupportedResource {
            field: "vcpus".to_owned(),
            value: resources.vcpus.to_string(),
        });
    }
    if resources.memory_mib != defaults.memory_mib {
        return Err(Error::UnsupportedResource {
            field: "memory_mib".to_owned(),
            value: resources.memory_mib.to_string(),
        });
    }
    Ok(resources.network)
}

/// Split an environment assignment at the first `=`.
fn parse_env_spec(spec: &str) -> Result<(String, String)> {
    let (name, value) = spec
        .split_once('=')
        .ok_or_else(|| Error::InvalidEnvironmentAssignment(spec.to_owned()))?;
    validate_env_name(name)?;
    Ok((name.to_owned(), value.to_owned()))
}

/// Check one environment variable name.
///
/// The name rule lives in `runner-config`. The name must start with an
/// ASCII letter or `_`. The rest of the name must contain ASCII letters,
/// digits, or `_`.
fn validate_env_name(name: &str) -> Result<()> {
    runner_config::validate_env_name(name)
        .map_err(|_| Error::InvalidEnvironmentVariableName(name.to_owned()))
}

/// Check a working directory path.
///
/// The path rule lives in `runner-config`.
fn validate_cwd(cwd: &str) -> Result<()> {
    runner_config::validate_cwd(cwd).map_err(|_| Error::InvalidWorkingDirectory(cwd.to_owned()))
}

/// Split a volume value into a volume name and a guest path.
///
/// The value has the form `NAME:/path`. A name can contain `:` in
/// `runner-core`. The split uses the first `:/` in the value, so a name
/// with `:` stays intact. A name cannot contain `/`.
fn parse_volume_spec(spec: &str) -> Result<(VolumeName, String)> {
    let (name, rest) = spec
        .split_once(":/")
        .ok_or_else(|| Error::InvalidVolumeSpec(spec.to_owned()))?;
    let name: VolumeName = name.parse()?;
    Ok((name, format!("/{rest}")))
}

/// Split a data disk value into a name, a guest path, and a read-only flag.
///
/// The value has one of these forms: `NAME:/path`, `NAME:/path:ro`, or
/// `NAME:/path:rw`. The default mode is read-only. A path with a `:` in
/// the last segment is not valid in this form. The `:` starts the mode.
fn parse_data_spec(spec: &str) -> Result<(DataDiskName, String, bool)> {
    let (body, read_only) = if let Some(body) = spec.strip_suffix(":ro") {
        (body, true)
    } else if let Some(body) = spec.strip_suffix(":rw") {
        (body, false)
    } else {
        (spec, true)
    };
    let (name, rest) = body
        .split_once(":/")
        .ok_or_else(|| Error::InvalidDataSpec(spec.to_owned()))?;
    if rest.is_empty() || rest.contains(':') {
        return Err(Error::InvalidDataSpec(spec.to_owned()));
    }
    let name: DataDiskName = name.parse()?;
    Ok((name, format!("/{rest}"), read_only))
}

/// Read a size text as a number of bytes.
///
/// The text is a plain number for bytes, or a number with a `KiB`, `MiB`,
/// or `GiB` suffix. The suffix match ignores case.
pub(crate) fn parse_size(spec: &str) -> Result<u64> {
    let trimmed = spec.trim();
    let lower = trimmed.to_ascii_lowercase();
    let (digits, multiplier) = if let Some(digits) = lower.strip_suffix("kib") {
        (digits, 1024)
    } else if let Some(digits) = lower.strip_suffix("mib") {
        (digits, 1024 * 1024)
    } else if let Some(digits) = lower.strip_suffix("gib") {
        (digits, 1024 * 1024 * 1024)
    } else {
        (lower.as_str(), 1)
    };

    let amount: u64 = digits
        .parse()
        .map_err(|_| Error::InvalidSize(spec.to_owned()))?;
    if amount == 0 {
        return Err(Error::InvalidSize(spec.to_owned()));
    }
    amount
        .checked_mul(multiplier)
        .ok_or_else(|| Error::InvalidSize(spec.to_owned()))
}

/// Read a volume size text as a number of bytes. Reject a size that is
/// not a multiple of [`runner_core::GROUP_ALIGN`] (128 MiB).
pub(crate) fn parse_volume_size(spec: &str) -> Result<u64> {
    let size = parse_size(spec)?;
    if size % runner_core::GROUP_ALIGN != 0 {
        return Err(Error::SizeNotMultiple(spec.to_owned()));
    }
    Ok(size)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use clap::Parser;
    use runner_config::RunnerConfig;

    use super::{
        parse_data_spec, parse_env_spec, parse_size, parse_volume_size, parse_volume_spec,
    };
    use crate::cli::{Cli, Command, RunArgs};
    use crate::error::Error;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn run_args(values: &[&str]) -> Result<RunArgs, clap::Error> {
        let mut full = vec!["runner", "run"];
        full.extend(values);
        let cli = Cli::try_parse_from(full)?;
        let Command::Run(args) = cli.command else {
            return Err(clap::Error::raw(
                clap::error::ErrorKind::WrongNumberOfValues,
                "the test expects a run command",
            ));
        };
        Ok(args)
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
        let job = super::job_from_config(RunnerConfig::from_yaml(yaml)?)?;

        assert!(!job.network);
        assert_eq!(job.env, [("CI".to_owned(), "true".to_owned())]);
        assert_eq!(job.env_unset, ["IMAGE_ONLY"]);
        assert_eq!(job.steps.len(), 2);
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
    fn config_defaults_fill_step_cwd_and_timeout() -> TestResult {
        let yaml = r#"
version: "1"
image: alpine
cwd: /work
timeout: "600s"
data_disks:
  - name: fixtures
    path: /data
    read_only: false
steps:
  - name: one
    cmd: ["true"]
  - name: two
    cmd: ["true"]
    cwd: /other
    timeout: "5s"
    volumes:
      - name: cargo-cache
        path: /cache
"#;
        let job = super::job_from_config(RunnerConfig::from_yaml(yaml)?)?;

        assert_eq!(job.steps[0].cwd.as_deref(), Some("/work"));
        assert_eq!(job.steps[0].timeout, Some(Duration::from_secs(600)));
        assert_eq!(job.steps[1].cwd.as_deref(), Some("/other"));
        assert_eq!(job.steps[1].timeout, Some(Duration::from_secs(5)));
        assert_eq!(job.data.len(), 1);
        assert!(!job.data[0].read_only);
        assert_eq!(job.steps[1].volumes.len(), 1);
        assert_eq!(job.steps[1].volumes[0].path, "/cache");
        Ok(())
    }

    #[test]
    fn config_non_default_resources_fail() -> TestResult {
        let yaml = r#"
version: "1"
image: alpine
resources:
  vcpus: 4
steps:
  - name: test
    cmd: ["true"]
"#;
        let config = RunnerConfig::from_yaml(yaml)?;
        assert!(matches!(
            super::job_from_config(config),
            Err(Error::UnsupportedResource { .. })
        ));
        Ok(())
    }

    #[test]
    fn adhoc_run_builds_one_step_job() -> TestResult {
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
            "--data",
            "fixtures:/data:rw",
            "--no-network",
            "alpine:3.20",
            "echo",
            "-n",
            "hello",
        ])?;
        let job = super::job_from_run_args(&args)?;

        assert!(!job.network);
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
        assert_eq!(job.data.len(), 1);
        assert!(!job.data[0].read_only);
        Ok(())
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
            parse_data_spec("data:relative"),
            Err(Error::InvalidDataSpec(_))
        ));
        assert!(matches!(
            parse_data_spec("data:/data:xx"),
            Err(Error::InvalidDataSpec(_))
        ));
    }

    #[test]
    fn adhoc_run_rejects_conflicting_modes() -> TestResult {
        let args = run_args(&["--file", "runner.yaml", "alpine", "true"])?;
        assert!(matches!(
            super::job_from_run_args(&args),
            Err(Error::ConflictingRunMode)
        ));
        Ok(())
    }

    #[test]
    fn sizes_parse_and_require_a_multiple() {
        assert!(matches!(parse_size("1024"), Ok(1024)));
        assert!(matches!(parse_size("1KiB"), Ok(1024)));
        assert!(matches!(parse_size("128MiB"), Ok(134_217_728)));
        assert!(matches!(parse_size("1gib"), Ok(1_073_741_824)));
        for spec in ["", "0", "-1", "1.5GiB", "large", "1KB", "1g", "1m", "1b"] {
            assert!(parse_size(spec).is_err(), "the size must fail: {spec}");
        }
        assert!(matches!(parse_volume_size("128MiB"), Ok(134_217_728)));
        assert!(matches!(
            parse_volume_size("1KiB"),
            Err(Error::SizeNotMultiple(_))
        ));
    }
}
