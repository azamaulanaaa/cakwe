//! `runner` binary entry point.

mod cli;
mod convert;
mod error;
mod remote;
mod server;
mod wire;

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use runner_config::RunnerConfig;
use runner_core::{DataDiskName, ImageId, Job, Runner, VolumeName};

use cli::{Cli, Command, DataDiskCommand, ImageCommand, RunArgs, VolumeCommand};
use error::{Error, Result};

fn main() -> ExitCode {
    if runner_vm::is_worker() {
        if let Err(error) = runner_vm::worker_main() {
            eprintln!("runner-vm: {}: {error}", error.code());
            return exit_code(error.exit_code());
        }
        return ExitCode::SUCCESS;
    }

    let cli = Cli::parse();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let error = Error::Io(error);
            eprintln!("runner: {}: {error}", error.code());
            return ExitCode::FAILURE;
        }
    };

    match runtime.block_on(dispatch(&cli)) {
        Ok(code) => exit_code(code),
        Err(error) => {
            eprintln!("runner: {}: {error}", error.code());
            ExitCode::FAILURE
        }
    }
}

/// Convert a step result code to a process exit code.
fn exit_code(code: i32) -> ExitCode {
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

/// Write one line to standard output.
///
/// The function returns an error for a failed write, such as a closed pipe.
/// The `println!` macro panics in the same case.
fn line(text: impl std::fmt::Display) -> Result<()> {
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{text}")?;
    Ok(())
}

/// Run one CLI command. Return the process exit code for a run command.
///
/// The `serve` command starts a server. The `validate` command always
/// runs in this process. Each other command runs on the server when the
/// `--server` option has a value. Each other command runs in this
/// process when the option has no value.
async fn dispatch(cli: &Cli) -> Result<i32> {
    match &cli.command {
        Command::Serve(args) => return server::serve(cli, args).await,
        Command::Validate { .. } => {}
        _ => {
            if cli.server.is_some() {
                return remote::dispatch(cli).await;
            }
        }
    }

    match &cli.command {
        Command::Run(args) => run(cli, args).await,
        Command::Pull { image } => {
            let runner = runner(cli)?;
            let image = runner.pull(image).await?;
            line(format!(
                "pulled {} {} {} {}",
                image.id, image.reference, image.platform, image.layer_bytes
            ))?;
            Ok(0)
        }
        Command::Images => list_images(cli).await,
        Command::Image { command } => match command {
            ImageCommand::Ls => list_images(cli).await,
            ImageCommand::Inspect { id } => {
                let runner = runner(cli)?;
                let image = runner.image(&parse_image_id(id)?).await?;
                line(format!("id: {}", image.id))?;
                line(format!("reference: {}", image.reference))?;
                line(format!("platform: {}", image.platform))?;
                line(format!("layer_bytes: {}", image.layer_bytes))?;
                Ok(0)
            }
            ImageCommand::Rm { id } => {
                let runner = runner(cli)?;
                let id = parse_image_id(id)?;
                runner.remove_image(&id).await?;
                line(format!("removed image {id}"))?;
                Ok(0)
            }
        },
        Command::Prune => {
            let runner = runner(cli)?;
            let pruned = runner.prune().await?;
            line(format!(
                "removed {} base disks ({} bytes)",
                pruned.base_disks, pruned.base_bytes
            ))?;
            Ok(0)
        }
        Command::Stats => {
            let runner = runner(cli)?;
            let stats = runner.stats().await?;
            line(format!("images: {}", stats.images))?;
            line(format!("layer_bytes: {}", stats.layer_bytes))?;
            line(format!("base_disks: {}", stats.base_disks))?;
            line(format!("base_bytes: {}", stats.base_bytes))?;
            line(format!("volumes: {}", stats.volumes))?;
            line(format!("volume_bytes: {}", stats.volume_bytes))?;
            line(format!("data_disks: {}", stats.data_disks))?;
            line(format!("data_bytes: {}", stats.data_bytes))?;
            Ok(0)
        }
        Command::Volume { command } => volume(cli, command).await,
        Command::Volumes => list_volumes(cli).await,
        Command::DataDisk { command } => data_disk(cli, command).await,
        Command::Validate { file } => {
            let _config = read_config(file).await?;
            line(format!(
                "{} is a valid runner configuration.",
                file.display()
            ))?;
            Ok(0)
        }
        Command::Serve(args) => server::serve(cli, args).await,
    }
}

/// Build a manager for one command. Guest network access is enabled.
///
/// The guest network setting has no effect on commands that boot no guest.
/// The setting matters only for `run`, which uses [`job_runner`].
fn runner(cli: &Cli) -> Result<Runner> {
    build_runner(cli, true)
}

/// Build a manager for one job. The network setting in the job applies at
/// VM boot.
fn job_runner(cli: &Cli, job: &Job) -> Result<Runner> {
    build_runner(cli, job.network)
}

/// Build a manager with one guest network setting.
fn build_runner(cli: &Cli, network: bool) -> Result<Runner> {
    Ok(Runner::builder()
        .store_dir(cli.store_dir())
        .cache_dir(cli.cache_dir())
        .network(network)
        .build()?)
}

/// Read a configuration file as YAML text. Use `-` for the standard input.
async fn text_from_file(path: &Path) -> Result<String> {
    if path == Path::new("-") {
        use tokio::io::AsyncReadExt as _;
        let mut text = String::new();
        tokio::io::stdin().read_to_string(&mut text).await?;
        Ok(text)
    } else {
        Ok(tokio::fs::read_to_string(path).await?)
    }
}

/// Read and check one configuration file.
async fn read_config(path: &Path) -> Result<RunnerConfig> {
    Ok(RunnerConfig::from_yaml(&text_from_file(path).await?)?)
}

/// Parse an image id.
fn parse_image_id(text: &str) -> Result<ImageId> {
    Ok(text.parse()?)
}

/// Run one job and print the step results.
///
/// Guest standard output goes to standard output. Guest standard error
/// goes to standard error. A status line for each step goes to standard
/// error. Return the first failing step code, or 124 for a timed out step.
async fn run(cli: &Cli, args: &RunArgs) -> Result<i32> {
    let job = if let Some(file) = &args.file {
        if args.has_adhoc_options() {
            return Err(Error::ConflictingRunMode);
        }
        convert::job_from_config(read_config(file).await?)?
    } else {
        convert::job_from_run_args(args)?
    };

    let outcome = job_runner(cli, &job)?.run(&job).await?;
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();
    for (index, step) in outcome.steps.iter().enumerate() {
        if step.timed_out {
            writeln!(
                stderr,
                "step {} ({}): timed out (exit code {})",
                index + 1,
                step.program,
                step.code
            )?;
        } else {
            writeln!(
                stderr,
                "step {} ({}): exit code {}",
                index + 1,
                step.program,
                step.code
            )?;
        }
        stdout.write_all(&step.stdout)?;
        stderr.write_all(&step.stderr)?;
        if step.stdout_truncated || step.stderr_truncated {
            writeln!(
                stderr,
                "step {} ({}): output was truncated",
                index + 1,
                step.program
            )?;
        }
    }
    stdout.flush()?;
    stderr.flush()?;

    Ok(wire::job_exit_code(&outcome))
}

/// List images in the local store.
async fn list_images(cli: &Cli) -> Result<i32> {
    let images = runner(cli)?.images().await?;
    line("ID REFERENCE PLATFORM LAYER_BYTES")?;
    for image in images {
        line(format!(
            "{} {} {} {}",
            image.id, image.reference, image.platform, image.layer_bytes
        ))?;
    }
    Ok(0)
}

/// Run one volume command.
async fn volume(cli: &Cli, command: &VolumeCommand) -> Result<i32> {
    match command {
        VolumeCommand::Create { name, size } => {
            let name: VolumeName = name.parse()?;
            let size = match size {
                Some(spec) => convert::parse_volume_size(spec)?,
                None => convert::DEFAULT_VOLUME_SIZE,
            };
            let volume = runner(cli)?.create_volume(&name, size).await?;
            line(format!(
                "created volume {name} ({} bytes stored)",
                volume.stored_bytes
            ))?;
            Ok(0)
        }
        VolumeCommand::Ls => list_volumes(cli).await,
        VolumeCommand::Inspect { name } => {
            let name: VolumeName = name.parse()?;
            let volume = runner(cli)?.volume(&name).await?;
            line(format!("name: {}", volume.name))?;
            line(format!("stored_bytes: {}", volume.stored_bytes))?;
            Ok(0)
        }
        VolumeCommand::Rm { name } => {
            let name: VolumeName = name.parse()?;
            runner(cli)?.remove_volume(&name).await?;
            line(format!("removed volume {name}"))?;
            Ok(0)
        }
    }
}

/// List volumes.
async fn list_volumes(cli: &Cli) -> Result<i32> {
    let volumes = runner(cli)?.volumes().await?;
    line("NAME STORED_BYTES")?;
    for volume in volumes {
        line(format!("{} {}", volume.name, volume.stored_bytes))?;
    }
    Ok(0)
}

/// Run one data disk command.
async fn data_disk(cli: &Cli, command: &DataDiskCommand) -> Result<i32> {
    match command {
        DataDiskCommand::Create { name, tar } => {
            let name: DataDiskName = name.parse()?;
            let runner = runner(cli)?;
            let disk = if tar == Path::new("-") {
                runner.create_data_disk(&name, tokio::io::stdin()).await?
            } else {
                let file = tokio::fs::File::open(tar).await?;
                runner.create_data_disk(&name, file).await?
            };
            line(format!(
                "created data disk {name} ({} bytes stored)",
                disk.stored_bytes
            ))?;
            Ok(0)
        }
        DataDiskCommand::Ls => {
            let disks = runner(cli)?.data_disks().await?;
            line("NAME STORED_BYTES")?;
            for disk in disks {
                line(format!("{} {}", disk.name, disk.stored_bytes))?;
            }
            Ok(0)
        }
        DataDiskCommand::Inspect { name } => {
            let name: DataDiskName = name.parse()?;
            let disk = runner(cli)?.data_disk(&name).await?;
            line(format!("name: {}", disk.name))?;
            line(format!("stored_bytes: {}", disk.stored_bytes))?;
            Ok(0)
        }
        DataDiskCommand::Rm { name } => {
            let name: DataDiskName = name.parse()?;
            runner(cli)?.remove_data_disk(&name).await?;
            line(format!("removed data disk {name}"))?;
            Ok(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::process::ExitCode;

    use super::exit_code;

    #[test]
    fn exit_code_maps_step_codes_to_the_process_range() {
        assert_eq!(exit_code(0), ExitCode::SUCCESS);
        assert_eq!(exit_code(1), ExitCode::FAILURE);
        assert_eq!(exit_code(124), ExitCode::from(124));
        assert_eq!(exit_code(256), ExitCode::FAILURE);
        assert_eq!(exit_code(-5), ExitCode::FAILURE);
    }
}
