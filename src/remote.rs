//! The remote client for `cakwe`.
//!
//! Each command that the local mode runs in this process, the remote mode
//! sends to a server. The client parses and converts a configuration
//! file in this process. The client sends the job to the server. The
//! server runs the job and streams step events back.

use std::io::Write;
use std::path::PathBuf;

use cakwe_proto::CakweClient;
use cakwe_proto::pb;
use tokio_stream::StreamExt;
use tonic::{Code, Request, Status};

use crate::cli::{Cli, Command, DataDiskCommand, ImageCommand, RunArgs, VolumeCommand};
use crate::convert;
use crate::error::{Error, Result};
use crate::wire;

/// Run one command against the server at the `--server` address.
pub(crate) async fn dispatch(cli: &Cli) -> Result<i32> {
    let mut client = connect(cli).await?;
    match &cli.command {
        Command::Run(args) => run(&mut client, args, cli).await,
        Command::Pull { image } => {
            let renderer = crate::progress::TerminalProgress::from_env(cli.quiet, cli.verbose);
            let progress_sink = renderer.sink();
            let mut stream = client
                .pull_image(Request::new(pb::PullImageRequest {
                    image: image.clone(),
                }))
                .await
                .map_err(remote_error)?
                .into_inner();
            while let Some(item) = stream.next().await {
                let event = item.map_err(remote_error)?;
                match event.event {
                    Some(pb::pull_image_event::Event::Progress(wire_event)) => {
                        if let Some(progress_event) = wire::progress_from_proto(wire_event) {
                            progress_sink.report(&progress_event);
                        }
                    }
                    Some(pb::pull_image_event::Event::Completed(reply)) => {
                        let image = reply.image.ok_or_else(|| remote_missing("image"))?;
                        crate::line(format!(
                            "pulled {} {} {} {}",
                            image.id, image.reference, image.platform, image.layer_bytes
                        ))?;
                        return Ok(0);
                    }
                    Some(pb::pull_image_event::Event::Error(info)) => {
                        return Err(remote_info(info));
                    }
                    None => {}
                }
            }
            Err(remote_missing("pull completion"))
        }
        Command::Images => list_images(&mut client).await,
        Command::Image { command } => match command {
            ImageCommand::Ls => list_images(&mut client).await,
            ImageCommand::Inspect { id } => {
                let reply = call(
                    client
                        .get_image(Request::new(pb::GetImageRequest { id: id.clone() }))
                        .await,
                )?;
                print_image(reply.image)?;
                Ok(0)
            }
            ImageCommand::Rm { id } => {
                let reply = call(
                    client
                        .remove_image(Request::new(pb::RemoveImageRequest { id: id.clone() }))
                        .await,
                )?;
                crate::line(format!("removed image {}", reply.id))?;
                Ok(0)
            }
        },
        Command::Prune => {
            let reply = call(client.prune(Request::new(pb::PruneRequest {})).await)?;
            crate::line(format!(
                "removed {} base disks ({} bytes)",
                reply.base_disks, reply.base_bytes
            ))?;
            Ok(0)
        }
        Command::Stats { live } => {
            if *live {
                return live_stats(&mut client).await;
            }
            let reply = call(client.stats(Request::new(pb::StatsRequest {})).await)?;
            crate::line(format!("images: {}", reply.images))?;
            crate::line(format!("layer_bytes: {}", reply.layer_bytes))?;
            crate::line(format!("base_disks: {}", reply.base_disks))?;
            crate::line(format!("base_bytes: {}", reply.base_bytes))?;
            crate::line(format!("volumes: {}", reply.volumes))?;
            crate::line(format!("volume_bytes: {}", reply.volume_bytes))?;
            crate::line(format!("data_disks: {}", reply.data_disks))?;
            crate::line(format!("data_bytes: {}", reply.data_bytes))?;
            Ok(0)
        }
        Command::Volume { command } => volume(&mut client, command, cli).await,
        Command::Volumes => list_volumes(&mut client).await,
        Command::DataDisk { command } => data_disk(&mut client, command).await,
        Command::Serve(_) | Command::Validate { .. } | Command::Completions { .. } => {
            Err(Error::ConflictingServeOptions)
        }
    }
}

/// The connected client type with the token interceptor.
type Client = CakweClient<
    tonic::service::interceptor::InterceptedService<tonic::transport::Channel, AuthInterceptor>,
>;

/// The bearer token interceptor for the client.
#[derive(Clone)]
struct AuthInterceptor(Option<String>);

impl tonic::service::Interceptor for AuthInterceptor {
    fn call(
        &mut self,
        mut request: tonic::Request<()>,
    ) -> std::result::Result<tonic::Request<()>, Status> {
        if let Some(token) = &self.0 {
            let value = format!("Bearer {token}");
            let metadata = tonic::metadata::MetadataValue::try_from(value).map_err(|_| {
                Status::internal(
                    "the client could not build the request token. Check the token value.",
                )
            })?;
            request.metadata_mut().insert("authorization", metadata);
        }
        Ok(request)
    }
}

/// Connect to the server from the `--server` option.
async fn connect(cli: &Cli) -> Result<Client> {
    let endpoint = cli
        .server
        .clone()
        .ok_or_else(|| Error::RemoteUnavailable("no server address".to_owned()))?;
    let channel = tonic::transport::Endpoint::from_shared(endpoint.clone())
        .map_err(|error| Error::RemoteUnavailable(format!("{endpoint}: {error}")))?
        .connect()
        .await
        .map_err(|error| Error::RemoteUnavailable(format!("{endpoint}: {error}")))?;
    Ok(CakweClient::with_interceptor(
        channel,
        AuthInterceptor(cli.token.clone()),
    ))
}

/// Convert a response with a status error to the reply message.
fn call<T>(result: std::result::Result<tonic::Response<T>, Status>) -> Result<T> {
    Ok(result.map_err(remote_error)?.into_inner())
}

/// Convert a gRPC status to a CLI error.
///
/// The server sets the `x-cakwe-code` metadata value from the stable
/// error code. The client keeps that code and the server message.
fn remote_error(status: Status) -> Error {
    if let Some(code) = status
        .metadata()
        .get("x-cakwe-code")
        .and_then(|value| value.to_str().ok())
    {
        return Error::Remote {
            code: code.to_owned(),
            message: status.message().to_owned(),
        };
    }
    let code = match status.code() {
        Code::Unavailable => "cli.remote_unavailable",
        Code::Unauthenticated => "cli.unauthenticated",
        Code::PermissionDenied => "cli.permission_denied",
        Code::DeadlineExceeded => "cli.deadline_exceeded",
        Code::InvalidArgument => "cli.invalid_argument",
        _ => "cli.remote_error",
    };
    Error::Remote {
        code: code.to_owned(),
        message: status.message().to_owned(),
    }
}

/// Convert a wire error value to a CLI error.
fn remote_info(info: pb::ErrorInfo) -> Error {
    Error::Remote {
        code: info.code,
        message: info.message,
    }
}

/// Return an error for a missing value in a server reply.
fn remote_missing(what: &str) -> Error {
    Error::Remote {
        code: "cli.remote_error".to_owned(),
        message: format!("the server sent no {what}. Update the server or the client."),
    }
}

/// Run one job on the server. Print each step event as the event arrives.
async fn run(client: &mut Client, args: &RunArgs, cli: &Cli) -> Result<i32> {
    let (job, names) = if let Some(file) = &args.file {
        if args.has_adhoc_options() {
            return Err(Error::ConflictingRunMode);
        }
        let config = crate::read_config(file).await?;
        let names = wire::config_step_names(&config);
        (convert::job_from_config(config)?, names)
    } else {
        (convert::job_from_run_args(args)?, Vec::new())
    };

    let mut stream = client
        .run_job(Request::new(pb::RunJobRequest {
            job: Some(wire::job_to_proto(&job, &names)),
        }))
        .await
        .map_err(remote_error)?
        .into_inner();

    let renderer = crate::progress::TerminalProgress::from_env(cli.quiet, cli.verbose);
    let progress_sink = renderer.sink();
    let programs: Vec<String> = job.steps.iter().map(|step| step.program.clone()).collect();
    let mut printer = crate::output::StepPrinter::new(renderer.clone());
    let mut seen_step_report = false;
    while let Some(item) = stream.next().await {
        let event = item.map_err(remote_error)?;
        match event.event {
            Some(pb::run_job_event::Event::Progress(wire_event)) => {
                if let Some(progress_event) = wire::progress_from_proto(wire_event) {
                    progress_sink.report(&progress_event);
                }
            }
            Some(pb::run_job_event::Event::StepFinished(finished)) => {
                let report = finished.report.map(wire::step_report_from_proto);
                if report.is_some() {
                    seen_step_report = true;
                }
                let result = finished
                    .result
                    .ok_or_else(|| remote_missing("step result"))?;
                let label = step_label(&finished.name, &result.program);
                printer.finish(crate::output::StepOutput {
                    index: finished.index,
                    label: &label,
                    timed_out: result.timed_out,
                    code: result.code,
                    stdout: &result.stdout,
                    stderr: &result.stderr,
                    truncated: result.stdout_truncated || result.stderr_truncated,
                    report: report.as_ref(),
                })?;
            }
            Some(pb::run_job_event::Event::StepOutputChunk(wire_chunk)) => {
                let (chunk, name) = wire::step_output_chunk_from_proto(wire_chunk);
                let program = chunk
                    .index
                    .checked_sub(1)
                    .and_then(|index| programs.get(usize::try_from(index).unwrap_or(usize::MAX)))
                    .map(String::as_str)
                    .unwrap_or_default();
                let label = step_label(&name, program);
                printer.chunk(chunk.index, &label, chunk.stream, &chunk.data)?;
            }
            Some(pb::run_job_event::Event::MonitorSample(sample)) => {
                let sample = wire::monitor_sample_from_proto(sample);
                renderer.print_line(&crate::monitor::format_sample(&sample));
            }
            Some(pb::run_job_event::Event::JobFinished(finished)) => {
                if let Some(report) = finished.report {
                    let report = wire::job_report_from_proto(report);
                    for line in job_finished_lines(&report, seen_step_report) {
                        renderer.print_line(&line);
                    }
                }
                return Ok(finished.exit_code);
            }
            Some(pb::run_job_event::Event::Error(info)) => {
                return Err(remote_info(info));
            }
            None => {}
        }
    }
    Err(remote_missing("job completion"))
}

/// Return the lines for one finished job.
///
/// The function prints the stored step reports only when no step event
/// carried a report. The function prints the job report line last.
fn job_finished_lines(report: &cakwe_core::JobReport, seen_step_report: bool) -> Vec<String> {
    let mut lines = Vec::new();
    if !seen_step_report {
        for step in &report.steps {
            lines.push(crate::monitor::format_step_report(step));
        }
    }
    lines.push(crate::monitor::format_job_report(report));
    lines
}

/// Format the step label from the config name and the program.
fn step_label(name: &str, program: &str) -> String {
    if name.is_empty() {
        program.to_owned()
    } else if program.is_empty() {
        name.to_owned()
    } else {
        format!("{name} ({program})")
    }
}

/// Stream realtime monitor samples from the active server job.
///
/// The function prints one sample line per received sample.
/// The stream ends when no job runs or when the active job ends.
async fn live_stats(client: &mut Client) -> Result<i32> {
    let mut stream = client
        .watch_monitor(Request::new(pb::WatchMonitorRequest {}))
        .await
        .map_err(remote_error)?
        .into_inner();
    let mut stderr = std::io::stderr().lock();
    while let Some(item) = stream.next().await {
        let sample = item.map_err(remote_error)?;
        let sample = wire::monitor_sample_from_proto(sample);
        writeln!(stderr, "{}", crate::monitor::format_sample(&sample))?;
        stderr.flush()?;
    }
    Ok(0)
}

/// List images from the server.
async fn list_images(client: &mut Client) -> Result<i32> {
    let reply = call(
        client
            .list_images(Request::new(pb::ListImagesRequest {}))
            .await,
    )?;
    crate::line("ID REFERENCE PLATFORM LAYER_BYTES")?;
    for image in reply.images {
        crate::line(format!(
            "{} {} {} {}",
            image.id, image.reference, image.platform, image.layer_bytes
        ))?;
    }
    Ok(0)
}

/// Print one image record from the server.
fn print_image(image: Option<pb::Image>) -> Result<()> {
    let image = image.ok_or_else(|| remote_missing("image"))?;
    crate::line(format!("id: {}", image.id))?;
    crate::line(format!("reference: {}", image.reference))?;
    crate::line(format!("platform: {}", image.platform))?;
    crate::line(format!("layer_bytes: {}", image.layer_bytes))?;
    Ok(())
}

/// Run one volume command on the server.
async fn volume(client: &mut Client, command: &VolumeCommand, cli: &Cli) -> Result<i32> {
    match command {
        VolumeCommand::Create { name, size } => {
            let size = match size {
                Some(spec) => convert::parse_volume_size(spec)?,
                None => convert::DEFAULT_VOLUME_SIZE,
            };
            let reply = call(
                client
                    .create_volume(Request::new(pb::CreateVolumeRequest {
                        name: name.clone(),
                        size,
                    }))
                    .await,
            )?;
            let volume = reply.volume.ok_or_else(|| remote_missing("volume"))?;
            crate::line(format!(
                "created volume {name} ({} bytes stored)",
                volume.stored_bytes
            ))?;
            Ok(0)
        }
        VolumeCommand::Ls => list_volumes(client).await,
        VolumeCommand::Inspect { name } => {
            let reply = call(
                client
                    .get_volume(Request::new(pb::GetVolumeRequest { name: name.clone() }))
                    .await,
            )?;
            let volume = reply.volume.ok_or_else(|| remote_missing("volume"))?;
            crate::line(format!("name: {}", volume.name))?;
            crate::line(format!("stored_bytes: {}", volume.stored_bytes))?;
            Ok(0)
        }
        VolumeCommand::Rm { name } => {
            let reply = call(
                client
                    .remove_volume(Request::new(pb::RemoveVolumeRequest { name: name.clone() }))
                    .await,
            )?;
            crate::line(format!("removed volume {}", reply.name))?;
            Ok(0)
        }
        VolumeCommand::Export { name, archive } => {
            let parent = archive
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            let mut temporary = tempfile::Builder::new()
                .prefix(".cakwe-export-")
                .tempfile_in(parent)?;
            let renderer = crate::progress::TerminalProgress::from_env(cli.quiet, cli.verbose);
            let progress_sink = renderer.sink();
            let mut stream = client
                .export_volume(Request::new(pb::ExportVolumeRequest {
                    name: name.clone(),
                    archive: archive.to_string_lossy().into_owned(),
                }))
                .await
                .map_err(remote_error)?
                .into_inner();
            while let Some(item) = stream.next().await {
                let event = item.map_err(remote_error)?;
                match event.event {
                    Some(pb::export_volume_event::Event::Progress(wire_event)) => {
                        if let Some(progress_event) = wire::progress_from_proto(wire_event) {
                            progress_sink.report(&progress_event);
                        }
                    }
                    Some(pb::export_volume_event::Event::Chunk(chunk)) => {
                        temporary.write_all(&chunk.data)?;
                    }
                    Some(pb::export_volume_event::Event::Completed(done)) => {
                        temporary.flush()?;
                        temporary.persist(archive).map_err(|error| error.error)?;
                        renderer.finish();
                        crate::line(format!(
                            "exported volume {name} to {} ({} entries, {} bytes)",
                            archive.display(),
                            done.entries,
                            done.bytes
                        ))?;
                        if done.skipped > 0 {
                            let mut stderr = std::io::stderr().lock();
                            writeln!(
                                stderr,
                                "warning: skipped {} special files in the volume. \
                                 Tar cannot store special files.",
                                done.skipped
                            )?;
                        }
                        return Ok(0);
                    }
                    Some(pb::export_volume_event::Event::Error(info)) => {
                        renderer.finish();
                        return Err(remote_info(info));
                    }
                    None => {}
                }
            }
            Err(remote_missing("export completion"))
        }
    }
}

/// List volumes from the server.
async fn list_volumes(client: &mut Client) -> Result<i32> {
    let reply = call(
        client
            .list_volumes(Request::new(pb::ListVolumesRequest {}))
            .await,
    )?;
    crate::line("NAME STORED_BYTES")?;
    for volume in reply.volumes {
        crate::line(format!("{} {}", volume.name, volume.stored_bytes))?;
    }
    Ok(0)
}

/// Run one data disk command on the server.
async fn data_disk(client: &mut Client, command: &DataDiskCommand) -> Result<i32> {
    match command {
        DataDiskCommand::Create { name, tar } => {
            let stream = upload_stream(name.clone(), tar.clone()).await?;
            let reply = call(client.create_data_disk(Request::new(stream)).await)?;
            let disk = reply.data_disk.ok_or_else(|| remote_missing("data disk"))?;
            crate::line(format!(
                "created data disk {name} ({} bytes stored)",
                disk.stored_bytes
            ))?;
            Ok(0)
        }
        DataDiskCommand::Ls => {
            let reply = call(
                client
                    .list_data_disks(Request::new(pb::ListDataDisksRequest {}))
                    .await,
            )?;
            crate::line("NAME STORED_BYTES")?;
            for disk in reply.data_disks {
                crate::line(format!("{} {}", disk.name, disk.stored_bytes))?;
            }
            Ok(0)
        }
        DataDiskCommand::Inspect { name } => {
            let reply = call(
                client
                    .get_data_disk(Request::new(pb::GetDataDiskRequest { name: name.clone() }))
                    .await,
            )?;
            let disk = reply.data_disk.ok_or_else(|| remote_missing("data disk"))?;
            crate::line(format!("name: {}", disk.name))?;
            crate::line(format!("stored_bytes: {}", disk.stored_bytes))?;
            Ok(0)
        }
        DataDiskCommand::Rm { name } => {
            let reply = call(
                client
                    .remove_data_disk(Request::new(pb::RemoveDataDiskRequest {
                        name: name.clone(),
                    }))
                    .await,
            )?;
            crate::line(format!("removed data disk {}", reply.name))?;
            Ok(0)
        }
    }
}

/// Build the upload stream for one data disk create command.
///
/// The first message carries the disk name. Each next message carries
/// one data chunk of at most 64 KiB.
async fn upload_stream(
    name: String,
    tar: PathBuf,
) -> Result<tokio_stream::wrappers::ReceiverStream<pb::CreateDataDiskMessage>> {
    use tokio::io::AsyncReadExt;

    let mut reader: Box<dyn tokio::io::AsyncRead + Send + Unpin> =
        if tar.as_path() == std::path::Path::new("-") {
            Box::new(tokio::io::stdin())
        } else {
            Box::new(tokio::fs::File::open(&tar).await?)
        };

    let (sender, receiver) = tokio::sync::mpsc::channel(16);
    let first = pb::CreateDataDiskMessage {
        chunk: Some(pb::create_data_disk_message::Chunk::Metadata(
            pb::CreateDataDiskMetadata { name },
        )),
    };
    let sent = sender.send(first).await;
    let _ = sent;
    tokio::spawn(async move {
        let mut buffer = vec![0_u8; 64 * 1024];
        loop {
            match reader.read(&mut buffer).await {
                Ok(0) => break,
                Ok(read) => {
                    let message = pb::CreateDataDiskMessage {
                        chunk: Some(pb::create_data_disk_message::Chunk::Data(
                            buffer[..read].to_vec(),
                        )),
                    };
                    let sent = sender.send(message).await;
                    if sent.is_err() {
                        break;
                    }
                }
                // Stop the stream. The server reports the truncated tar
                // as a data disk creation error.
                Err(_) => break,
            }
        }
    });
    Ok(tokio_stream::wrappers::ReceiverStream::new(receiver))
}

#[cfg(test)]
mod tests {
    use cakwe_core::JobReport;
    use cakwe_proto::pb;

    use super::job_finished_lines;
    use crate::wire::job_report_from_proto;

    /// Build one job report with one step report.
    fn job_report() -> JobReport {
        job_report_from_proto(pb::JobReport {
            time_taken_millis: 30000,
            steps: vec![pb::StepReport {
                step_name: "build".to_owned(),
                time_taken_millis: 12500,
                cpu_seconds_millis: 3000,
                cpu_percent_avg: 24.0,
                ram_peak_bytes: 1024,
                net_rx_bytes: 0,
                net_tx_bytes: 0,
                disk_read_bytes: 0,
                disk_written_bytes: 0,
                mounts: Vec::new(),
                cpu_peak_percent: 75.0,
            }],
            cpu_seconds_millis: 6000,
            cpu_percent_avg: 20.0,
            ram_peak_bytes: 2048,
            ram_peak_step: Some("build".to_owned()),
            net_rx_bytes: 0,
            net_tx_bytes: 0,
            net_total_bytes: 0,
            disk_read_bytes: 0,
            disk_written_bytes: 0,
            disk_total_bytes: 0,
            mounts: Vec::new(),
            host_disks: Vec::new(),
            host_total_bytes: 0,
            host_delta_bytes: None,
            cpu_peak_percent: 90.0,
        })
    }

    #[test]
    fn job_finished_lines_print_steps_without_a_live_report() {
        let lines = job_finished_lines(&job_report(), false);

        assert_eq!(lines.len(), 2, "lines: {lines:?}");
        assert!(
            lines[0].starts_with("[cakwe] step build "),
            "first line: {}",
            lines[0]
        );
        assert!(
            lines[1].starts_with("[cakwe] vm job "),
            "second line: {}",
            lines[1]
        );
    }

    #[test]
    fn job_finished_lines_skip_steps_after_a_live_report() {
        let lines = job_finished_lines(&job_report(), true);

        assert_eq!(lines.len(), 1, "lines: {lines:?}");
        assert!(
            lines[0].starts_with("[cakwe] vm job "),
            "only line: {}",
            lines[0]
        );
    }
}
