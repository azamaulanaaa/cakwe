//! The remote client for `cakwe`.
//!
//! Each command that the local mode runs in this process, the remote mode
//! sends to a server. The client parses and converts a configuration
//! file in this process. The client sends the job to the server. The
//! server runs the job and streams step events back.

use std::io::Write;

use cakwe_progress::{Progress, ProgressEvent, SnapshotProgressThrottle};
use cakwe_proto::CakweClient;
use cakwe_proto::pb;
use tokio_stream::StreamExt;
use tonic::{Code, Request, Status};

use crate::cli::{CacheCommand, Cli, Command, ImageCommand, RunArgs, VolumeCommand};
use crate::convert;
use crate::error::{Error, Result};
use crate::wire;

/// Run one command against the server at the `--server` address.
pub(crate) async fn dispatch(cli: &Cli) -> Result<i32> {
    let mut client = connect(cli).await?;
    match &cli.command {
        Command::Run(args) => run(&mut client, args, cli).await,
        Command::Pull { image, platform } => {
            if let Some(platform) = platform {
                crate::convert::parse_platform(platform)?;
            }
            let renderer = crate::progress::TerminalProgress::from_env(cli.quiet, cli.verbose);
            let progress_sink = renderer.sink();
            let mut stream = client
                .pull_image(Request::new(pb::PullImageRequest {
                    image: image.clone(),
                    platform: platform.clone(),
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
            crate::line(format!(
                "removed {} store objects ({} bytes)",
                reply.objects, reply.object_bytes
            ))?;
            Ok(0)
        }
        Command::Stats => stats(&mut client).await,
        Command::Volume { command } => volume(&mut client, command, cli).await,
        Command::Cache { command } => cache(&mut client, command).await,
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

/// Connect to the server from the `--server` option or `CAKWE_ADDR`.
async fn connect(cli: &Cli) -> Result<Client> {
    let server = cli
        .server
        .as_deref()
        .ok_or_else(|| Error::RemoteUnavailable("no server address".to_owned()))?;
    let endpoint = endpoint_text(server);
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

/// Return the endpoint text for `value`.
///
/// A value with no scheme gets the `http` scheme, so `127.0.0.1:50051`
/// and `http://127.0.0.1:50051` both work.
fn endpoint_text(value: &str) -> String {
    if value.contains("://") {
        value.to_owned()
    } else {
        format!("http://{value}")
    }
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
///
/// The client spools each snapshot directory to a local tar file. The
/// client reports spool progress and upload progress for each spool.
/// The client sends the job first. The client then sends each unique
/// spool in 64 KiB chunks keyed by snapshot id. The spool tempdir
/// stays alive until the run call returns.
async fn run(client: &mut Client, args: &RunArgs, cli: &Cli) -> Result<i32> {
    let renderer = crate::progress::TerminalProgress::from_env(cli.quiet, cli.verbose);
    let progress_sink = renderer.sink();
    let (job, names, spools) = if let Some(file) = &args.file {
        if args.has_adhoc_options() {
            return Err(Error::ConflictingRunMode);
        }
        let config = crate::read_config(file).await?;
        let names = wire::config_step_names(&config);
        let base = crate::config_base_dir(file);
        let (job, spools) = convert::job_from_config(config, &base, &progress_sink)?;
        (job, names, spools)
    } else {
        let (job, spools) =
            convert::job_from_run_args(args, &crate::current_dir(), &progress_sink)?;
        (job, Vec::new(), spools)
    };
    let _spools = &spools;

    let request_stream = job_request_stream(&job, &names, &progress_sink);
    let mut stream = client
        .run_job(Request::new(request_stream))
        .await
        .map_err(remote_error)?
        .into_inner();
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
            Some(pb::run_job_event::Event::StepStarted(started)) => {
                let started = wire::step_started_from_proto(started);
                let program = program_for(started.index, &programs);
                let label = step_label(&started.name, program);
                printer.start(started.index, &label);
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
                let program = program_for(chunk.index, &programs);
                let label = step_label(&name, program);
                printer.chunk(chunk.index, &label, chunk.stream, &chunk.data)?;
            }
            Some(pb::run_job_event::Event::Queued(queued)) => {
                let reason = wire::job_queued_from_proto(queued);
                renderer.print_line(&queued_line(&reason));
            }
            Some(pb::run_job_event::Event::MonitorSample(_)) => {}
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

/// Return the line for one queued job.
///
/// An empty reason names the resources.
/// The line states one wait and one reason.
fn queued_line(reason: &str) -> String {
    if reason.is_empty() {
        "queued: waiting for resources".to_owned()
    } else {
        format!("queued: waiting for {reason}")
    }
}

/// Return the lines for one finished job.
///
/// The function prints the stored step reports only when no step event
/// carried a report. The function prints the job report line last.
fn job_finished_lines(report: &cakwe_core::JobReport, seen_step_report: bool) -> Vec<String> {
    let mut lines = Vec::new();
    if !seen_step_report {
        for (position, step) in report.steps.iter().enumerate() {
            let index = u32::try_from(position + 1).unwrap_or(u32::MAX);
            lines.push(crate::monitor::format_step_report(
                step,
                index,
                &step.step_name,
            ));
        }
    }
    lines.push(crate::monitor::format_job_report(report));
    lines
}

/// Return the step program for the one-based `index`, or an empty string.
fn program_for(index: u32, programs: &[String]) -> &str {
    index
        .checked_sub(1)
        .and_then(|index| programs.get(usize::try_from(index).unwrap_or(usize::MAX)))
        .map(String::as_str)
        .unwrap_or_default()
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

/// Return the label for one snapshot spool.
///
/// The label is the guest path of the first mount with the spool
/// path. The label is the snapshot id when no mount has a guest path.
fn snapshot_label(
    job: &cakwe_core::Job,
    snapshot_id: &str,
    spool_path: &std::path::Path,
) -> String {
    job.snapshots
        .iter()
        .find(|mount| mount.spool == spool_path && !mount.path.is_empty())
        .map(|mount| mount.path.clone())
        .unwrap_or_else(|| snapshot_id.to_owned())
}

/// Build the client stream for one remote job.
///
/// The first message carries the job. Each next message carries one
/// chunk of at most 64 KiB from one unique snapshot spool. A spawned
/// task feeds the stream. The task reads each spool file once. The
/// task reports one upload start event, periodic upload progress
/// events, and one upload finish event for each spool. The task
/// counts a chunk only after the stream accepts the chunk.
fn job_request_stream(
    job: &cakwe_core::Job,
    names: &[String],
    progress: &Progress,
) -> tokio_stream::wrappers::ReceiverStream<pb::RunJobMessage> {
    use tokio::io::AsyncReadExt as _;

    let wire_job = wire::job_to_proto(job, names);
    let spools: Vec<(String, std::path::PathBuf, String)> = wire::unique_spools(job)
        .into_iter()
        .map(|(snapshot_id, spool_path)| {
            let label = snapshot_label(job, &snapshot_id, &spool_path);
            (snapshot_id, spool_path, label)
        })
        .collect();
    let progress = progress.clone();
    let (sender, receiver) = tokio::sync::mpsc::channel(16);
    tokio::spawn(async move {
        let first = pb::RunJobMessage {
            message: Some(pb::run_job_message::Message::Job(wire_job)),
        };
        if sender.send(first).await.is_err() {
            return;
        }
        for (snapshot_id, spool_path, label) in spools {
            let mut file = match tokio::fs::File::open(&spool_path).await {
                Ok(file) => file,
                Err(_) => return,
            };
            let total_bytes = match file.metadata().await {
                Ok(metadata) => metadata.len(),
                Err(_) => 0,
            };
            progress.report(&ProgressEvent::SnapshotUploadStarted {
                label: label.clone(),
                total_bytes,
            });
            let mut done_bytes = 0_u64;
            let mut throttle = SnapshotProgressThrottle::new();
            let mut buffer = vec![0_u8; 64 * 1024];
            loop {
                match file.read(&mut buffer).await {
                    Ok(0) => break,
                    Ok(read) => {
                        let message = pb::RunJobMessage {
                            message: Some(pb::run_job_message::Message::Snapshot(
                                pb::SnapshotChunk {
                                    snapshot_id: snapshot_id.clone(),
                                    data: buffer[..read].to_vec(),
                                },
                            )),
                        };
                        if sender.send(message).await.is_err() {
                            return;
                        }
                        done_bytes =
                            done_bytes.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
                        if done_bytes < total_bytes && throttle.should_report(done_bytes) {
                            progress.report(&ProgressEvent::SnapshotUploadProgress {
                                label: label.clone(),
                                done_bytes,
                                total_bytes,
                            });
                        }
                    }
                    Err(_) => return,
                }
            }
            progress.report(&ProgressEvent::SnapshotUploadFinished {
                label,
                done_bytes,
                total_bytes,
            });
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(receiver)
}

/// Stream realtime stats from the active server job.
///
/// The function prints the table header and one row per received sample.
/// The stream ends when no job runs or when the active job ends.
async fn stats(client: &mut Client) -> Result<i32> {
    let mut stream = client
        .watch_monitor(Request::new(pb::WatchMonitorRequest {}))
        .await
        .map_err(remote_error)?
        .into_inner();
    crate::line(crate::monitor::sample_header())?;
    while let Some(item) = stream.next().await {
        let sample = item.map_err(remote_error)?;
        let sample = wire::monitor_sample_from_proto(sample);
        crate::line(crate::monitor::format_sample(&sample))?;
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
    let rows = reply
        .images
        .iter()
        .map(|image| {
            vec![
                image.id.clone(),
                image.reference.clone(),
                image.platform.clone(),
                crate::table::human_bytes(image.layer_bytes),
            ]
        })
        .collect::<Vec<_>>();
    for text in crate::table::format(&["ID", "REFERENCE", "PLATFORM", "LAYER_SIZE"], &rows) {
        crate::line(text)?;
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
                None => cakwe_core::DEFAULT_VOLUME_SIZE,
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
        VolumeCommand::Export { name, dir } => {
            // The server sends internal tar transport chunks. The
            // client spools the chunks to one temp file next to the
            // target. The client then extracts the tar file to a
            // sibling temp directory and renames it to the target.
            // The extraction uses the same safety rules as a local
            // export.
            let parent = dir
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            let mut temporary = tempfile::Builder::new()
                .prefix(".cakwe-export-")
                .suffix(".tar")
                .tempfile_in(parent)?;
            let renderer = crate::progress::TerminalProgress::from_env(cli.quiet, cli.verbose);
            let progress_sink = renderer.sink();
            let mut stream = client
                .export_volume(Request::new(pb::ExportVolumeRequest { name: name.clone() }))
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
                        let tar_path = temporary.path().to_path_buf();
                        let extracted =
                            cakwe_disk::extract_tar_to_dir(std::fs::File::open(&tar_path)?, dir)?;
                        renderer.finish();
                        crate::line(format!(
                            "exported volume {name} to {} ({} entries, {} bytes)",
                            dir.display(),
                            extracted.entries(),
                            extracted.bytes()
                        ))?;
                        if done.skipped > 0 {
                            let mut stderr = std::io::stderr().lock();
                            writeln!(
                                stderr,
                                "warning: skipped {} special files in the volume. \
                                 The directory export does not recreate special files.",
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

/// Run one cache command on the server.
async fn cache(client: &mut Client, command: &CacheCommand) -> Result<i32> {
    match command {
        CacheCommand::Ls => list_base_disks(client).await,
        CacheCommand::Rm { key } => {
            let reply = call(
                client
                    .remove_base_disk(Request::new(pb::RemoveBaseDiskRequest { key: key.clone() }))
                    .await,
            )?;
            crate::line(format!("removed base disk {}", reply.key))?;
            Ok(0)
        }
        CacheCommand::Prune => {
            let reply = call(
                client
                    .prune_base_disks(Request::new(pb::PruneBaseDisksRequest {}))
                    .await,
            )?;
            crate::line(format!(
                "removed {} base disks ({} bytes)",
                reply.base_disks, reply.base_bytes
            ))?;
            Ok(0)
        }
    }
}

/// List the prepared base disks from the server.
async fn list_base_disks(client: &mut Client) -> Result<i32> {
    let reply = call(
        client
            .list_base_disks(Request::new(pb::ListBaseDisksRequest {}))
            .await,
    )?;
    let rows = reply
        .disks
        .iter()
        .map(|disk| {
            vec![
                disk.key.clone(),
                disk.reference.clone().unwrap_or_else(|| "-".to_owned()),
                crate::table::human_bytes(disk.stored_bytes),
            ]
        })
        .collect::<Vec<_>>();
    for text in crate::table::format(&["KEY", "REFERENCE", "STORED_SIZE"], &rows) {
        crate::line(text)?;
    }
    Ok(0)
}

/// List volumes from the server.
async fn list_volumes(client: &mut Client) -> Result<i32> {
    let reply = call(
        client
            .list_volumes(Request::new(pb::ListVolumesRequest {}))
            .await,
    )?;
    let rows = reply
        .volumes
        .iter()
        .map(|volume| {
            vec![
                volume.name.clone(),
                crate::table::human_bytes(volume.stored_bytes),
            ]
        })
        .collect::<Vec<_>>();
    for text in crate::table::format(&["NAME", "STORED_SIZE"], &rows) {
        crate::line(text)?;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use cakwe_core::JobReport;
    use cakwe_proto::pb;

    use super::{
        endpoint_text, job_finished_lines, job_request_stream, queued_line, snapshot_label,
    };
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
    fn endpoint_text_adds_a_missing_scheme() {
        assert_eq!(endpoint_text("127.0.0.1:50051"), "http://127.0.0.1:50051");
        assert_eq!(
            endpoint_text("http://127.0.0.1:50051"),
            "http://127.0.0.1:50051"
        );
        assert_eq!(
            endpoint_text("https://cakwe.example"),
            "https://cakwe.example"
        );
    }

    #[test]
    fn queued_line_names_the_wait_reason() {
        assert_eq!(queued_line("resources"), "queued: waiting for resources");
        assert_eq!(
            queued_line("volume cache"),
            "queued: waiting for volume cache"
        );
        assert_eq!(queued_line(""), "queued: waiting for resources");
    }

    #[test]
    fn job_finished_lines_print_steps_without_a_live_report() {
        let lines = job_finished_lines(&job_report(), false);

        assert_eq!(lines.len(), 2, "lines: {lines:?}");
        assert!(
            lines[0].starts_with("[cakwe] step 1 (build): "),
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

    #[test]
    fn snapshot_label_uses_the_first_guest_path_for_the_spool() {
        let spool = std::path::PathBuf::from("/tmp/snapshot-0.tar");
        let job = cakwe_core::Job::new("alpine:3.20")
            .snapshot(cakwe_core::SnapshotMount::new(spool.clone(), "/data"))
            .snapshot(cakwe_core::SnapshotMount::new(spool.clone(), "/input"))
            .step(cakwe_core::Step::sh("true"));

        assert_eq!(snapshot_label(&job, "snapshot-0", &spool), "/data");
    }

    #[test]
    fn snapshot_label_falls_back_to_the_snapshot_id() {
        let spool = std::path::PathBuf::from("/tmp/snapshot-0.tar");
        let job = cakwe_core::Job::new("alpine:3.20").step(cakwe_core::Step::sh("true"));

        assert_eq!(snapshot_label(&job, "snapshot-0", &spool), "snapshot-0");
    }

    #[test]
    fn upload_reports_start_progress_and_finish_for_a_large_spool()
    -> Result<(), Box<dyn std::error::Error>> {
        use tokio_stream::StreamExt as _;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let directory = tempfile::tempdir()?;
        let spool = directory.path().join("snapshot-0.tar");
        let total = 20 * 1024 * 1024_u64;
        std::fs::write(
            &spool,
            vec![b'x'; usize::try_from(total).unwrap_or(usize::MAX)],
        )?;
        let job = cakwe_core::Job::new("alpine:3.20")
            .snapshot(cakwe_core::SnapshotMount::new(spool, "/data"))
            .step(cakwe_core::Step::sh("true"));
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = seen.clone();
        let progress = cakwe_progress::Progress::from_fn(move |event| {
            if let Ok(mut events) = recorded.lock() {
                events.push(event.clone());
            }
        });

        let (chunk_count, chunk_bytes) = runtime.block_on(async {
            let mut stream = job_request_stream(&job, &[], &progress);
            let mut chunks = 0_u64;
            let mut bytes = 0_u64;
            while let Some(message) = stream.next().await {
                if let Some(pb::run_job_message::Message::Snapshot(chunk)) = message.message {
                    chunks += 1;
                    bytes =
                        bytes.saturating_add(u64::try_from(chunk.data.len()).unwrap_or(u64::MAX));
                }
            }
            (chunks, bytes)
        });

        assert_eq!(chunk_bytes, total, "the stream must send all spool bytes");
        assert_eq!(
            chunk_count,
            total / (64 * 1024),
            "the stream must keep the 64 KiB chunk form"
        );
        let events = match seen.lock() {
            Ok(events) => events.clone(),
            Err(_) => return Err("the test lock must stay valid".into()),
        };
        assert!(
            matches!(
                events.first(),
                Some(cakwe_progress::ProgressEvent::SnapshotUploadStarted { label, total_bytes })
                    if label == "/data" && *total_bytes == total
            ),
            "the first event must start the upload: {events:?}"
        );
        assert!(
            events.iter().any(|event| matches!(
                event,
                cakwe_progress::ProgressEvent::SnapshotUploadProgress {
                    label, done_bytes, total_bytes
                } if label == "/data" && *done_bytes > 0 && *done_bytes < *total_bytes
            )),
            "one progress event must report partial bytes: {events:?}"
        );
        assert!(
            matches!(
                events.last(),
                Some(cakwe_progress::ProgressEvent::SnapshotUploadFinished {
                    label, done_bytes, total_bytes
                }) if label == "/data" && *done_bytes == total && *total_bytes == total
            ),
            "the last event must finish the upload: {events:?}"
        );
        drop(directory);
        Ok(())
    }
}
