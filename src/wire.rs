//! Conversion between `runner-core` values and gRPC wire values.
//!
//! The conversion keeps the job and step environment layers separate.
//! The conversion also keeps the step names from a configuration file.
//! Core steps have no name. The wire step carries the name next to the
//! core step.

use std::time::Duration;

use runner_config::RunnerConfig;
use runner_core::{
    DataDisk, DataDiskName, DataMount, Image, Job, Outcome, Step, StepResult, Volume, VolumeName,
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
pub(crate) fn config_step_names(config: &RunnerConfig) -> Vec<String> {
    match config {
        RunnerConfig::V1 { steps, .. } => steps.iter().map(|step| step.name.clone()).collect(),
        _ => Vec::new(),
    }
}

/// Convert a core job to a wire job.
///
/// The `step_names` list carries the name for each step, in step order.
/// The list can be short. A missing name converts to an empty string.
pub(crate) fn job_to_proto(job: &Job, step_names: &[String]) -> runner_proto::pb::Job {
    runner_proto::pb::Job {
        image: job.image.clone(),
        steps: job
            .steps
            .iter()
            .enumerate()
            .map(|(index, step)| runner_proto::pb::NamedStep {
                name: step_names.get(index).cloned().unwrap_or_default(),
                step: Some(step_to_proto(step)),
            })
            .collect(),
        env: env_to_proto(&job.env),
        env_unset: job.env_unset.clone(),
        data: job
            .data
            .iter()
            .map(|mount| runner_proto::pb::DataMount {
                name: mount.disk.as_str().to_owned(),
                path: mount.path.clone(),
                read_only: mount.read_only,
            })
            .collect(),
        network: job.network,
    }
}

/// Convert a wire job to a core job and the step names, in step order.
pub(crate) fn job_from_proto(job: runner_proto::pb::Job) -> Result<(Job, Vec<String>)> {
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
fn step_to_proto(step: &Step) -> runner_proto::pb::Step {
    runner_proto::pb::Step {
        program: step.program.clone(),
        args: step.args.clone(),
        env: env_to_proto(&step.env),
        env_unset: step.env_unset.clone(),
        cwd: step.cwd.clone(),
        timeout_millis: step.timeout.map(millis),
        volumes: step
            .volumes
            .iter()
            .map(|mount| runner_proto::pb::VolumeMount {
                name: mount.volume.as_str().to_owned(),
                path: mount.path.clone(),
            })
            .collect(),
    }
}

/// Convert one wire step to a core step.
fn step_from_proto(step: runner_proto::pb::Step) -> Result<Step> {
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
fn env_to_proto(env: &[(String, String)]) -> Vec<runner_proto::pb::EnvEntry> {
    env.iter()
        .map(|(name, value)| runner_proto::pb::EnvEntry {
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
pub(crate) fn step_result_to_proto(result: &StepResult) -> runner_proto::pb::StepResult {
    runner_proto::pb::StepResult {
        program: result.program.clone(),
        code: result.code,
        timed_out: result.timed_out,
        stdout: result.stdout.clone(),
        stderr: result.stderr.clone(),
        stdout_truncated: result.stdout_truncated,
        stderr_truncated: result.stderr_truncated,
    }
}

/// Convert one image record to a wire image.
pub(crate) fn image_to_proto(image: &Image) -> runner_proto::pb::Image {
    runner_proto::pb::Image {
        id: image.id.as_str().to_owned(),
        reference: image.reference.clone(),
        platform: image.platform.clone(),
        layer_bytes: image.layer_bytes,
    }
}

/// Convert one volume record to a wire volume.
pub(crate) fn volume_to_proto(volume: &Volume) -> runner_proto::pb::Volume {
    runner_proto::pb::Volume {
        name: volume.name.as_str().to_owned(),
        stored_bytes: volume.stored_bytes,
    }
}

/// Convert one data disk record to a wire data disk.
pub(crate) fn data_disk_to_proto(disk: &DataDisk) -> runner_proto::pb::DataDisk {
    runner_proto::pb::DataDisk {
        name: disk.name.as_str().to_owned(),
        stored_bytes: disk.stored_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::{config_step_names, job_from_proto, job_to_proto};
    use crate::error::Result;
    use runner_config::RunnerConfig;
    use runner_core::{DataMount, Job, Step, VolumeName};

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
        let config = RunnerConfig::from_yaml(
            "version: \"1\"\nimage: alpine\nsteps:\n  - name: one\n    cmd: [\"true\"]\n  - name: two\n    cmd: [\"true\"]\n",
        )?;

        assert_eq!(config_step_names(&config), ["one", "two"]);
        Ok(())
    }
}
