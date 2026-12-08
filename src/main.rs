//! `cakwe` binary entry point.

mod cli;
mod convert;
mod error;
mod monitor;
mod output;
mod progress;
mod remote;
mod server;
mod wire;

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use cakwe_config::CakweConfig;
use cakwe_core::{Cakwe, DataDiskName, ImageId, VolumeName};
use clap::Parser;

use cli::{Cli, Command, DataDiskCommand, ImageCommand, RunArgs, VolumeCommand};
use error::{Error, Result};

fn main() -> ExitCode {
    if cakwe_vm::is_worker() {
        if let Err(error) = cakwe_vm::worker_main() {
            eprintln!("cakwe-vm: {}: {error}", error.code());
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
            eprintln!("cakwe: {}: {error}", error.code());
            return ExitCode::FAILURE;
        }
    };

    match runtime.block_on(dispatch(&cli)) {
        Ok(code) => exit_code(code),
        Err(error) => {
            eprintln!("cakwe: {}: {error}", error.code());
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

/// Keep the first step print error in `slot`.
fn record_print_error(slot: &std::sync::Arc<std::sync::Mutex<Option<Error>>>, error: Error) {
    if let Ok(mut slot) = slot.lock()
        && slot.is_none()
    {
        *slot = Some(error);
    }
}

/// Run one CLI command. Return the process exit code for a run command.
///
/// The `serve` command starts a server. The `validate` command always
/// runs in this process. The `completions` command always runs in this
/// process. Each other command runs on the server when the `--server`
/// option has a value. Each other command runs in this process when the
/// option has no value.
async fn dispatch(cli: &Cli) -> Result<i32> {
    match &cli.command {
        Command::Serve(args) => return server::serve(cli, args).await,
        Command::Validate { .. } | Command::Completions { .. } => {}
        _ => {
            if cli.server.is_some() {
                return remote::dispatch(cli).await;
            }
        }
    }

    match &cli.command {
        Command::Run(args) => run(cli, args).await,
        Command::Pull { image } => {
            let cakwe = cakwe(cli)?;
            let image = cakwe.pull(image).await?;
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
                let cakwe = cakwe(cli)?;
                let image = cakwe.image(&parse_image_id(id)?).await?;
                line(format!("id: {}", image.id))?;
                line(format!("reference: {}", image.reference))?;
                line(format!("platform: {}", image.platform))?;
                line(format!("layer_bytes: {}", image.layer_bytes))?;
                Ok(0)
            }
            ImageCommand::Rm { id } => {
                let cakwe = cakwe(cli)?;
                let id = parse_image_id(id)?;
                cakwe.remove_image(&id).await?;
                line(format!("removed image {id}"))?;
                Ok(0)
            }
        },
        Command::Prune => {
            let cakwe = cakwe(cli)?;
            let pruned = cakwe.prune().await?;
            line(format!(
                "removed {} base disks ({} bytes)",
                pruned.base_disks, pruned.base_bytes
            ))?;
            Ok(0)
        }
        Command::Stats { live } => {
            if *live {
                return Err(Error::LiveStatsNeedsServer);
            }
            let cakwe = cakwe(cli)?;
            let stats = cakwe.stats().await?;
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
                "{} is a valid cakwe configuration.",
                file.display()
            ))?;
            Ok(0)
        }
        Command::Serve(args) => server::serve(cli, args).await,
        Command::Completions { shell } => {
            let mut command = <Cli as clap::CommandFactory>::command();
            let mut script = Vec::new();
            clap_complete::generate(*shell, &mut command, "cakwe", &mut script);
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(&script)?;
            Ok(0)
        }
    }
}

/// Build a manager for one command. Guest network access is enabled.
///
/// The guest network setting has no effect on commands that boot no guest.
/// The setting matters only for `run`. The `run` path builds its manager
/// with the renderer that also prints monitor samples.
fn cakwe(cli: &Cli) -> Result<Cakwe> {
    build_cakwe(cli, true)
}

/// Build a manager with one guest network setting.
fn build_cakwe(cli: &Cli, network: bool) -> Result<Cakwe> {
    build_cakwe_with_progress(
        cli,
        network,
        progress::TerminalProgress::from_env(cli.quiet, cli.verbose).sink(),
    )
}

/// Build a manager with one guest network setting and one progress sink.
fn build_cakwe_with_progress(
    cli: &Cli,
    network: bool,
    progress_sink: cakwe_core::Progress,
) -> Result<Cakwe> {
    Ok(Cakwe::builder()
        .store_dir(cli.store_dir())
        .cache_dir(cli.cache_dir())
        .network(network)
        .progress(progress_sink)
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
async fn read_config(path: &Path) -> Result<CakweConfig> {
    Ok(CakweConfig::from_yaml(&text_from_file(path).await?)?)
}

/// Parse an image id.
fn parse_image_id(text: &str) -> Result<ImageId> {
    Ok(text.parse()?)
}

/// Run one job. Print guest output chunks during each step.
///
/// Guest standard output and guest standard error go to standard
/// output. They are program output, not app errors. App lines go to
/// standard error with the `[cakwe]` prefix. Realtime sample lines go
/// to standard error during the run. Step reports print at the finish
/// of each step. The job report prints last.
/// Return the first failing step code, or 124 for a timed out step.
async fn run(cli: &Cli, args: &RunArgs) -> Result<i32> {
    let job = if let Some(file) = &args.file {
        if args.has_adhoc_options() {
            return Err(Error::ConflictingRunMode);
        }
        convert::job_from_config(read_config(file).await?)?
    } else {
        convert::job_from_run_args(args)?
    };

    let renderer = progress::TerminalProgress::from_env(cli.quiet, cli.verbose);
    let manager = Cakwe::builder()
        .store_dir(cli.store_dir())
        .cache_dir(cli.cache_dir())
        .network(job.network)
        .progress(renderer.sink())
        .build()?;
    let sample_renderer = renderer.clone();
    let printer = std::sync::Arc::new(std::sync::Mutex::new(output::StepPrinter::new(
        renderer.clone(),
    )));
    let chunk_printer = printer.clone();
    let print_error: std::sync::Arc<std::sync::Mutex<Option<Error>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let callback_error = print_error.clone();
    let chunk_error = print_error.clone();
    let programs: Vec<String> = job.steps.iter().map(|step| step.program.clone()).collect();
    let mut live_index = 0_u32;
    let outcome = manager
        .run_with_progress_and_output_events(
            &job,
            move |finished| {
                live_index += 1;
                let printed = match printer.lock() {
                    Ok(mut printer) => printer.finish(output::StepOutput {
                        index: live_index,
                        label: &finished.result.program,
                        timed_out: finished.result.timed_out,
                        code: finished.result.code,
                        stdout: &finished.result.stdout,
                        stderr: &finished.result.stderr,
                        truncated: finished.result.stdout_truncated
                            || finished.result.stderr_truncated,
                        report: finished.report.as_ref(),
                    }),
                    Err(_) => Err(Error::Io(std::io::Error::other(
                        "the step printer lock is poisoned",
                    ))),
                };
                if let Err(error) = printed {
                    record_print_error(&callback_error, error);
                }
            },
            move |sample| {
                sample_renderer.print_line(&monitor::format_sample(&sample));
            },
            move |chunk| {
                let label =
                    match chunk.index.checked_sub(1).and_then(|index| {
                        programs.get(usize::try_from(index).unwrap_or(usize::MAX))
                    }) {
                        Some(program) => program.as_str(),
                        None => "",
                    };
                let printed = match chunk_printer.lock() {
                    Ok(mut printer) => printer.chunk(chunk.index, label, chunk.stream, &chunk.data),
                    Err(_) => Err(Error::Io(std::io::Error::other(
                        "the step printer lock is poisoned",
                    ))),
                };
                if let Err(error) = printed {
                    record_print_error(&chunk_error, error);
                }
            },
            renderer.sink(),
        )
        .await?;
    if let Some(error) = print_error.lock().ok().and_then(|mut slot| slot.take()) {
        return Err(error);
    }
    if let Some(report) = &outcome.job_report {
        renderer.print_line(&monitor::format_job_report(report));
    }

    Ok(wire::job_exit_code(&outcome))
}

/// List images in the local store.
async fn list_images(cli: &Cli) -> Result<i32> {
    let images = cakwe(cli)?.images().await?;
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
            let volume = cakwe(cli)?.create_volume(&name, size).await?;
            line(format!(
                "created volume {name} ({} bytes stored)",
                volume.stored_bytes
            ))?;
            Ok(0)
        }
        VolumeCommand::Ls => list_volumes(cli).await,
        VolumeCommand::Inspect { name } => {
            let name: VolumeName = name.parse()?;
            let volume = cakwe(cli)?.volume(&name).await?;
            line(format!("name: {}", volume.name))?;
            line(format!("stored_bytes: {}", volume.stored_bytes))?;
            Ok(0)
        }
        VolumeCommand::Rm { name } => {
            let name: VolumeName = name.parse()?;
            cakwe(cli)?.remove_volume(&name).await?;
            line(format!("removed volume {name}"))?;
            Ok(0)
        }
        VolumeCommand::Export { name, archive } => {
            let name: VolumeName = name.parse()?;
            let renderer = progress::TerminalProgress::from_env(cli.quiet, cli.verbose);
            let manager = build_cakwe_with_progress(cli, true, renderer.sink())?;
            let exported = manager.export_volume(&name, archive).await?;
            renderer.finish();
            line(format!(
                "exported volume {name} to {} ({} entries, {} bytes)",
                archive.display(),
                exported.entries,
                exported.bytes
            ))?;
            if exported.skipped > 0 {
                let mut stderr = std::io::stderr().lock();
                writeln!(
                    stderr,
                    "warning: skipped {} special files in the volume. \
                     Tar cannot store special files.",
                    exported.skipped
                )?;
            }
            Ok(0)
        }
    }
}

/// List volumes.
async fn list_volumes(cli: &Cli) -> Result<i32> {
    let volumes = cakwe(cli)?.volumes().await?;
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
            let cakwe = cakwe(cli)?;
            let disk = if tar == Path::new("-") {
                cakwe.create_data_disk(&name, tokio::io::stdin()).await?
            } else {
                let file = tokio::fs::File::open(tar).await?;
                cakwe.create_data_disk(&name, file).await?
            };
            line(format!(
                "created data disk {name} ({} bytes stored)",
                disk.stored_bytes
            ))?;
            Ok(0)
        }
        DataDiskCommand::Ls => {
            let disks = cakwe(cli)?.data_disks().await?;
            line("NAME STORED_BYTES")?;
            for disk in disks {
                line(format!("{} {}", disk.name, disk.stored_bytes))?;
            }
            Ok(0)
        }
        DataDiskCommand::Inspect { name } => {
            let name: DataDiskName = name.parse()?;
            let disk = cakwe(cli)?.data_disk(&name).await?;
            line(format!("name: {}", disk.name))?;
            line(format!("stored_bytes: {}", disk.stored_bytes))?;
            Ok(0)
        }
        DataDiskCommand::Rm { name } => {
            let name: DataDiskName = name.parse()?;
            cakwe(cli)?.remove_data_disk(&name).await?;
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
