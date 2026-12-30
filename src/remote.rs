//! The remote client for `cakwe`.
//!
//! Each command that the local mode runs in this process, the remote mode
//! sends to a server. The client parses and converts a configuration
//! file in this process. The client sends the job to the server. The
//! server runs the job and streams step events back.

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use crate::proto::pb;
use crate::proto::pb::cakwe_client::CakweClient;
use cakwe_progress::{ProgressEvent, ProgressThrottle};
use tokio_stream::StreamExt;
use tonic::{Code, Request, Status};

use tracing::{Instrument as _, Span};

use crate::cli::{CacheCommand, Cli, Command, ImageCommand, RunArgs, VolumeCommand};
use crate::convert;
use crate::error::{Error, Result};
use crate::logging;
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
            let mut stream = client
                .pull_image(Request::new(pb::PullImageRequest {
                    image: image.clone(),
                    platform: platform.clone(),
                }))
                .await
                .map_err(remote_error)?
                .into_inner();
            while let Some(item) = stream.next().await {
                let event = match item {
                    Ok(event) => event,
                    Err(error) => {
                        // Clear active bars before the error line.
                        logging::emit_progress_finish(None);
                        return Err(remote_error(error));
                    }
                };
                match event.event {
                    Some(pb::pull_image_event::Event::Progress(wire_event)) => {
                        if let Some(progress_event) = wire::progress_from_proto(wire_event) {
                            logging::emit_progress(&progress_event, None);
                        }
                    }
                    Some(pb::pull_image_event::Event::Completed(reply)) => {
                        // Clear active bars before the result line.
                        logging::emit_progress_finish(None);
                        let image = reply.image.ok_or_else(|| remote_missing("image"))?;
                        crate::line(format!(
                            "pulled image {} {} {} {}",
                            image.id,
                            image.reference,
                            image.platform,
                            crate::table::human_bytes(image.layer_bytes)
                        ))?;
                        return Ok(0);
                    }
                    Some(pb::pull_image_event::Event::Error(info)) => {
                        // Clear active bars before the error line.
                        logging::emit_progress_finish(None);
                        return Err(remote_info(info));
                    }
                    None => {}
                }
            }
            // Clear active bars before the error line.
            logging::emit_progress_finish(None);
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
            ImageCommand::Rm { id, all } => {
                if *all {
                    remove_all_images(&mut client).await
                } else {
                    let id = crate::rm_positional(id);
                    let reply = call(
                        client
                            .remove_image(Request::new(pb::RemoveImageRequest {
                                id: id.to_owned(),
                            }))
                            .await,
                    )?;
                    crate::line(format!("removed image {}", reply.id))?;
                    Ok(0)
                }
            }
        },
        Command::Stats => stats(&mut client).await,
        Command::Volume { command } => volume(&mut client, command, cli).await,
        Command::Cache { command } => cache(&mut client, command).await,
        Command::Version => version(&mut client).await,
        Command::Serve(_) | Command::Config { .. } | Command::Completions { .. } => {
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
        .ok_or_else(|| Error::RemoteUnavailable {
            endpoint: "no server address".to_owned(),
            source: None,
        })?;
    let endpoint = endpoint_text(server);
    let channel = tonic::transport::Endpoint::from_shared(endpoint.clone())
        .map_err(|error| Error::RemoteUnavailable {
            endpoint: format!("{endpoint}: {error}"),
            source: Some(error),
        })?
        .connect()
        .await
        .map_err(|error| Error::RemoteUnavailable {
            endpoint: format!("{endpoint}: {error}"),
            source: Some(error),
        })?;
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

/// Print the local version block and the server version block.
///
/// The function calls `GetServerInfo` on the server. The function prints
/// the local block first. The function prints the server block after the
/// local block.
async fn version(client: &mut Client) -> Result<i32> {
    for text in crate::version::long_version().lines() {
        crate::line(text)?;
    }
    let reply = call(
        client
            .get_server_info(Request::new(pb::GetServerInfoRequest {}))
            .await,
    )?;
    print_server_version(&reply)?;
    Ok(0)
}

/// Print the labeled server version block for one server reply.
///
/// The function prints the server platform line last. An empty bundled
/// list prints the not reported line. A present cache free-space value
/// prints one storage line before the platform line. The function invents
/// no value.
fn print_server_version(reply: &pb::ServerInfoReply) -> Result<()> {
    for text in server_version_lines(reply) {
        crate::line(text)?;
    }
    Ok(())
}

/// Return the labeled server version lines for one server reply.
///
/// The function places the server platform line last. An old server with
/// no cache free-space value produces no storage line.
fn server_version_lines(reply: &pb::ServerInfoReply) -> Vec<String> {
    let entries: Vec<crate::version::BundledVersionInfo<'_>> = reply
        .bundled
        .iter()
        .filter_map(bundled_from_proto)
        .collect();
    let mut lines = crate::version::format_server_version(
        &reply.version,
        &entries,
        reply.cache_available_bytes,
    )
    .lines()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    lines.push(server_platform_line(&reply.platform));
    lines
}

/// Return the server platform line for one platform text.
///
/// The function returns the not reported line for an empty text. The empty
/// text is the old server case. The function invents no platform value.
fn server_platform_line(platform: &str) -> String {
    if platform.is_empty() {
        "server platform: not reported (update the server)".to_owned()
    } else {
        format!("server platform: {platform}")
    }
}

/// Convert one proto payload record to a version record.
///
/// The function is the single client print boundary for the kind enum.
/// The function returns `None` for an unspecified kind. The function
/// returns `None` for an unknown kind integer. The proto accessor maps an
/// unknown integer to the unspecified kind. The caller skips an entry with
/// no record. The function prints no guessed kind, version, or license.
fn bundled_from_proto(
    info: &pb::BundledPayloadInfo,
) -> Option<crate::version::BundledVersionInfo<'_>> {
    let kind = match info.kind() {
        pb::BundledKind::Libkrunfw => crate::version::BundledKind::Libkrunfw,
        pb::BundledKind::Kernel => crate::version::BundledKind::Kernel,
        pb::BundledKind::QemuUser => crate::version::BundledKind::QemuUser,
        pb::BundledKind::Gvproxy => crate::version::BundledKind::Gvproxy,
        pb::BundledKind::Unspecified => return None,
    };
    let provenance = if info.version.is_empty() {
        crate::version::Provenance::Explicit {
            detail: &info.detail,
        }
    } else {
        crate::version::Provenance::Pinned {
            version: &info.version,
            detail: (!info.detail.is_empty()).then_some(info.detail.as_str()),
        }
    };
    Some(crate::version::BundledVersionInfo {
        kind,
        target: (!info.target.is_empty()).then_some(info.target.as_str()),
        license: &info.license,
        provenance,
    })
}

/// Convert a gRPC status to a CLI error.
fn remote_error(status: Status) -> Error {
    Error::Remote {
        message: status.message().to_owned(),
    }
}

/// Convert a wire error value to a CLI error.
fn remote_info(info: pb::ErrorInfo) -> Error {
    Error::Remote {
        message: info.message,
    }
}

/// Return an error for a missing value in a server reply.
fn remote_missing(what: &str) -> Error {
    Error::Remote {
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
    let (job, names, spools) = if let Some(file) = &args.file {
        if args.conflicts_with_file_mode() {
            return Err(Error::ConflictingRunMode);
        }
        let config = crate::read_config(file).await?;
        let names = wire::config_step_names(&config);
        let base = crate::config_base_dir(file);
        let sink = logging::progress_sink(None);
        let (job, spools) = convert::job_from_config(config, &base, args, &cli.cache_dir(), &sink)?;
        (job, names, spools)
    } else {
        let sink = logging::progress_sink(None);
        let (job, spools) =
            convert::job_from_run_args(args, &crate::current_dir(), &cli.cache_dir(), &sink)?;
        (job, Vec::new(), spools)
    };
    let _spools = &spools;
    let span = logging::run_span(
        0,
        &job.image,
        u64::try_from(job.steps.len()).unwrap_or(u64::MAX),
    );

    let request_stream = job_request_stream(&job, &names, Some(span.clone()));
    let mut stream = client
        .run_job(Request::new(request_stream))
        .await
        .map_err(remote_error)?
        .into_inner();
    let programs: Vec<String> = job.steps.iter().map(|step| step.program.clone()).collect();
    let renderer = logging::renderer_or_new(cli.verbose);
    let queued_renderer = renderer.clone();
    let printer = crate::output::StepPrinter::new(renderer).parent_span(span.clone());
    receive_run_events(&mut stream, &programs, &span, queued_renderer, printer).await
}

/// Receive run events until the job ends and print each event.
///
/// The function finishes an active queued line before it prints each boot
/// event. An old server sends no boot events, so the loop prints no boot
/// lines for an old server.
async fn receive_run_events<S>(
    stream: &mut S,
    programs: &[String],
    span: &Span,
    queued_renderer: Arc<crate::progress::TerminalProgress>,
    mut printer: crate::output::StepPrinter,
) -> Result<i32>
where
    S: tokio_stream::Stream<Item = std::result::Result<pb::RunJobEvent, tonic::Status>> + Unpin,
{
    let mut seen_step_report = false;
    loop {
        // The poll timeout lets the queued line tick each second.
        // The stream next call resumes after a timeout tick.
        let item = if queued_renderer.queued_active() {
            match tokio::time::timeout(Duration::from_secs(1), stream.next()).await {
                Ok(Some(item)) => item,
                Ok(None) => {
                    queued_renderer.finish_queued();
                    return Err(remote_missing("job completion"));
                }
                Err(_) => {
                    queued_renderer.tick_queued();
                    continue;
                }
            }
        } else {
            match stream.next().await {
                Some(item) => item,
                None => return Err(remote_missing("job completion")),
            }
        };
        let event = match item {
            Ok(event) => event,
            Err(status) => {
                queued_renderer.finish_queued();
                return Err(remote_error(status));
            }
        };
        if matches!(
            &event.event,
            Some(pb::run_job_event::Event::BootStarted(_))
                | Some(pb::run_job_event::Event::BootReport(_))
        ) {
            queued_renderer.finish_queued();
        }
        if handle_boot_event(&event.event, Some(span)) {
            continue;
        }
        match event.event {
            Some(pb::run_job_event::Event::Progress(wire_event)) => {
                if let Some(progress_event) = wire::progress_from_proto(wire_event) {
                    logging::emit_progress(&progress_event, Some(span));
                }
            }
            Some(pb::run_job_event::Event::StepStarted(started)) => {
                queued_renderer.finish_queued();
                let started = wire::step_started_from_proto(started);
                let program = program_for(started.index, programs);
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
                let program = program_for(chunk.index, programs);
                let label = step_label(&name, program);
                printer.chunk(chunk.index, &label, chunk.stream, &chunk.data)?;
            }
            Some(pb::run_job_event::Event::Queued(queued)) => {
                // The remote path calls the renderer direct. The local
                // path calls the same renderer methods. One line form
                // serves both paths. The receipt time stamps the wait.
                let notice = wire::job_queued_from_proto(queued);
                queued_renderer.note_queued(&notice.reason, notice.position);
            }
            Some(pb::run_job_event::Event::MonitorSample(_)) => {}
            Some(pb::run_job_event::Event::BootStarted(_))
            | Some(pb::run_job_event::Event::BootReport(_)) => {}
            Some(pb::run_job_event::Event::JobFinished(finished)) => {
                queued_renderer.finish_queued();
                if let Some(report) = finished.report {
                    let report = wire::job_report_from_proto(report);
                    if !seen_step_report {
                        for (position, step) in report.steps.iter().enumerate() {
                            let index = u32::try_from(position + 1).unwrap_or(u32::MAX);
                            logging::emit_step_report(
                                Some(span),
                                index,
                                &step.step_name.clone(),
                                step,
                            );
                        }
                    }
                    logging::emit_job_finished(
                        Some(span),
                        i64::from(finished.exit_code),
                        u64::try_from(report.steps.len()).unwrap_or(u64::MAX),
                        u64::try_from(report.time_taken.as_millis()).unwrap_or(u64::MAX),
                    );
                    logging::emit_job_report(Some(span), &report);
                }
                return Ok(finished.exit_code);
            }
            Some(pb::run_job_event::Event::Error(info)) => {
                queued_renderer.finish_queued();
                return Err(remote_info(info));
            }
            None => {}
        }
    }
}

/// Emit the UI events for one boot wire event.
///
/// The function returns `true` when the event is a boot event. An old
/// server sends no boot events, so the event list prints no boot lines.
fn handle_boot_event(event: &Option<pb::run_job_event::Event>, parent: Option<&Span>) -> bool {
    match event {
        Some(pb::run_job_event::Event::BootStarted(_)) => {
            logging::emit_boot_started(parent);
            true
        }
        Some(pb::run_job_event::Event::BootReport(report)) => {
            if let Some(report) = wire::boot_report_from_proto(report.clone()) {
                logging::emit_boot_report(parent, &report);
            }
            true
        }
        _ => false,
    }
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
    parent: Option<Span>,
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
    let event_parent = parent.clone();
    let instrument_span = parent.unwrap_or_else(Span::none);
    let (sender, receiver) = tokio::sync::mpsc::channel(16);
    tokio::spawn(
        async move {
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
                logging::emit_progress(
                    &ProgressEvent::SnapshotUploadStarted {
                        label: label.clone(),
                        total_bytes,
                    },
                    event_parent.as_ref(),
                );
                let mut done_bytes = 0_u64;
                let mut throttle = ProgressThrottle::new();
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
                                logging::emit_progress(
                                    &ProgressEvent::SnapshotUploadProgress {
                                        label: label.clone(),
                                        done_bytes,
                                        total_bytes,
                                    },
                                    event_parent.as_ref(),
                                );
                            }
                        }
                        Err(_) => return,
                    }
                }
                logging::emit_progress(
                    &ProgressEvent::SnapshotUploadFinished {
                        label,
                        done_bytes,
                        total_bytes,
                    },
                    event_parent.as_ref(),
                );
            }
        }
        .instrument(instrument_span),
    );
    tokio_stream::wrappers::ReceiverStream::new(receiver)
}

/// Stream realtime stats from the active server jobs.
///
/// The function prints the table header and one row per received sample.
/// Each row carries its server job id when the sample names one.
/// The stream ends when no job runs or when each active job ends.
/// A stream with no sample emits the idle notice.
async fn stats(client: &mut Client) -> Result<i32> {
    let mut stream = client
        .watch_monitor(Request::new(pb::WatchMonitorRequest {}))
        .await
        .map_err(remote_error)?
        .into_inner();
    crate::line(crate::monitor::sample_header())?;
    let mut samples = 0_u64;
    while let Some(item) = stream.next().await {
        let sample = item.map_err(remote_error)?;
        let job_id = sample.job_id;
        let sample = wire::monitor_sample_from_proto(sample);
        let row = crate::monitor::format_sample(&sample);
        let row = match job_id {
            Some(job_id) => format!("job-{job_id} {row}"),
            None => row,
        };
        crate::line(row)?;
        samples += 1;
    }
    if samples == 0 {
        logging::emit_empty_notice("stats", "no active job");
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
    if reply.images.is_empty() {
        logging::emit_empty_notice("images", "none found");
    }
    Ok(0)
}

/// Print one image record from the server.
fn print_image(image: Option<pb::Image>) -> Result<()> {
    let image = image.ok_or_else(|| remote_missing("image"))?;
    crate::line(format!("id: {}", image.id))?;
    crate::line(format!("reference: {}", image.reference))?;
    crate::line(format!("platform: {}", image.platform))?;
    crate::line(format!(
        "layer_bytes: {}",
        crate::table::human_bytes(image.layer_bytes)
    ))?;
    Ok(())
}

/// Run one volume command on the server.
async fn volume(client: &mut Client, command: &VolumeCommand, _cli: &Cli) -> Result<i32> {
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
                "created volume {name} ({})",
                crate::table::human_bytes(volume.stored_bytes)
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
            crate::line(format!(
                "stored_bytes: {}",
                crate::table::human_bytes(volume.stored_bytes)
            ))?;
            Ok(0)
        }
        VolumeCommand::Rm { name, all } => {
            if *all {
                remove_all_volumes(client).await
            } else {
                let name = crate::rm_positional(name);
                let reply = call(
                    client
                        .remove_volume(Request::new(pb::RemoveVolumeRequest {
                            name: name.to_owned(),
                        }))
                        .await,
                )?;
                crate::line(format!("removed volume {}", reply.name))?;
                Ok(0)
            }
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
            let mut stream = client
                .export_volume(Request::new(pb::ExportVolumeRequest { name: name.clone() }))
                .await
                .map_err(remote_error)?
                .into_inner();
            while let Some(item) = stream.next().await {
                let event = match item {
                    Ok(event) => event,
                    Err(error) => {
                        // Clear active bars before the error line.
                        logging::emit_progress_finish(None);
                        return Err(remote_error(error));
                    }
                };
                match event.event {
                    Some(pb::export_volume_event::Event::Progress(wire_event)) => {
                        if let Some(progress_event) = wire::progress_from_proto(wire_event) {
                            logging::emit_progress(&progress_event, None);
                        }
                    }
                    Some(pb::export_volume_event::Event::Chunk(chunk)) => {
                        if let Err(error) = temporary.write_all(&chunk.data) {
                            // Clear active bars before the error line.
                            logging::emit_progress_finish(None);
                            return Err(error.into());
                        }
                    }
                    Some(pb::export_volume_event::Event::Completed(done)) => {
                        if let Err(error) = temporary.flush() {
                            // Clear active bars before the error line.
                            logging::emit_progress_finish(None);
                            return Err(error.into());
                        }
                        let tar_path = temporary.path().to_path_buf();
                        let extracted = (|| -> Result<_> {
                            let file = std::fs::File::open(&tar_path)?;
                            Ok(cakwe_core::extract_tar_to_dir(file, dir)?)
                        })();
                        // Clear active bars before the result line or the error line.
                        logging::emit_progress_finish(None);
                        let extracted = extracted?;
                        if done.skipped > 0 {
                            logging::emit_export_skipped_warning(None, done.skipped);
                        }
                        crate::line(crate::format_exported_volume_line(
                            name,
                            dir,
                            extracted.entries(),
                            extracted.bytes(),
                        ))?;
                        return Ok(0);
                    }
                    Some(pb::export_volume_event::Event::Error(info)) => {
                        logging::emit_progress_finish(None);
                        return Err(remote_info(info));
                    }
                    None => {}
                }
            }
            // Clear active bars before the error line.
            logging::emit_progress_finish(None);
            Err(remote_missing("export completion"))
        }
    }
}

/// Run one cache command on the server.
async fn cache(client: &mut Client, command: &CacheCommand) -> Result<i32> {
    match command {
        CacheCommand::Ls => list_base_disks(client).await,
        CacheCommand::Rm { key, all } => {
            if *all {
                remove_all_base_disks(client).await
            } else {
                let key = crate::rm_positional(key);
                let reply = call(
                    client
                        .remove_base_disk(Request::new(pb::RemoveBaseDiskRequest {
                            key: key.to_owned(),
                        }))
                        .await,
                )?;
                crate::line(format!("removed base disk {}", reply.key))?;
                Ok(0)
            }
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
    if reply.disks.is_empty() {
        logging::emit_empty_notice("base disks", "none found");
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
    if reply.volumes.is_empty() {
        logging::emit_empty_notice("volumes", "none found");
    }
    Ok(0)
}

/// Remove every image on the server.
///
/// The client lists the images and removes them one by one. The server
/// sweeps the store after each removal. The reply carries no sweep
/// counts. The client reports no sweep line.
async fn remove_all_images(client: &mut Client) -> Result<i32> {
    let reply = call(
        client
            .list_images(Request::new(pb::ListImagesRequest {}))
            .await,
    )?;
    let mut removed = 0_usize;
    let mut skipped = 0_usize;
    for image in &reply.images {
        match client
            .remove_image(Request::new(pb::RemoveImageRequest {
                id: image.id.clone(),
            }))
            .await
        {
            Ok(_) => {
                removed += 1;
                crate::line(format!("removed image {}", image.id))?;
            }
            Err(status) if status.code() == Code::NotFound => {
                skipped += 1;
                crate::line(crate::skipped_image_line(&image.id))?;
            }
            Err(status) => return Err(remote_error(status)),
        }
    }
    crate::line(crate::bulk_summary(removed, skipped, "image", "images"))?;
    Ok(0)
}

/// Remove every volume on the server that no session holds.
///
/// The client lists the volumes and removes them one by one. A held
/// volume is skipped and reported by name.
async fn remove_all_volumes(client: &mut Client) -> Result<i32> {
    let reply = call(
        client
            .list_volumes(Request::new(pb::ListVolumesRequest {}))
            .await,
    )?;
    let mut removed = 0_usize;
    let mut skipped = 0_usize;
    for volume in &reply.volumes {
        match client
            .remove_volume(Request::new(pb::RemoveVolumeRequest {
                name: volume.name.clone(),
            }))
            .await
        {
            Ok(_) => {
                removed += 1;
                crate::line(format!("removed volume {}", volume.name))?;
            }
            Err(status) if status.code() == Code::FailedPrecondition => {
                skipped += 1;
                crate::line(crate::skipped_volume_held_line(&volume.name))?;
            }
            Err(status) if status.code() == Code::NotFound => {
                skipped += 1;
                crate::line(crate::skipped_volume_missing_line(&volume.name))?;
            }
            Err(status) => return Err(remote_error(status)),
        }
    }
    crate::line(crate::bulk_summary(removed, skipped, "volume", "volumes"))?;
    Ok(0)
}

/// Remove every prepared base disk on the server that no indexed image needs.
///
/// The client lists the base disks and removes them one by one. A
/// referenced disk is skipped and reported by key.
async fn remove_all_base_disks(client: &mut Client) -> Result<i32> {
    let reply = call(
        client
            .list_base_disks(Request::new(pb::ListBaseDisksRequest {}))
            .await,
    )?;
    let mut removed = 0_usize;
    let mut skipped = 0_usize;
    let mut bytes = 0_u64;
    for disk in &reply.disks {
        match client
            .remove_base_disk(Request::new(pb::RemoveBaseDiskRequest {
                key: disk.key.clone(),
            }))
            .await
        {
            Ok(_) => {
                removed += 1;
                bytes = bytes.saturating_add(disk.stored_bytes);
                crate::line(format!("removed base disk {}", disk.key))?;
            }
            Err(status) if status.code() == Code::FailedPrecondition => {
                skipped += 1;
                crate::line(crate::skipped_base_disk_in_use_line(&disk.key))?;
            }
            Err(status) if status.code() == Code::NotFound => {
                skipped += 1;
                crate::line(crate::skipped_base_disk_missing_line(&disk.key))?;
            }
            Err(status) => return Err(remote_error(status)),
        }
    }
    crate::line(format!(
        "{} ({})",
        crate::bulk_summary(removed, skipped, "base disk", "base disks"),
        crate::table::human_bytes(bytes)
    ))?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::proto::pb;
    use tracing_subscriber::prelude::*;

    use super::{
        bundled_from_proto, endpoint_text, handle_boot_event, job_request_stream,
        receive_run_events, server_platform_line, server_version_lines, snapshot_label,
    };
    use crate::logging::UiLayer;
    use crate::progress::{Mode, TerminalProgress};

    #[test]
    fn bundled_from_proto_skips_unspecified_and_unknown_kinds() {
        let unspecified = pb::BundledPayloadInfo {
            kind: pb::BundledKind::Unspecified as i32,
            target: String::new(),
            version: "1.0.0".to_owned(),
            detail: String::new(),
            license: "GPL-2.0-only".to_owned(),
        };
        assert!(bundled_from_proto(&unspecified).is_none());

        let unknown = pb::BundledPayloadInfo {
            kind: 99,
            target: String::new(),
            version: "1.0.0".to_owned(),
            detail: String::new(),
            license: "GPL-2.0-only".to_owned(),
        };
        assert!(bundled_from_proto(&unknown).is_none());
    }

    #[test]
    fn server_platform_line_reports_no_platform_for_an_empty_text() {
        assert_eq!(
            server_platform_line(""),
            "server platform: not reported (update the server)"
        );
        assert_eq!(
            server_platform_line("linux/x86_64"),
            "server platform: linux/x86_64"
        );
    }

    #[test]
    fn old_server_reply_prints_no_storage_line() {
        let reply = pb::ServerInfoReply {
            api_version: "cakwe.v1".to_owned(),
            version: "0.2.0".to_owned(),
            bundled: Vec::new(),
            platform: "linux/x86_64".to_owned(),
            cache_available_bytes: None,
        };

        assert_eq!(
            server_version_lines(&reply),
            vec![
                "server cakwe 0.2.0",
                "server bundled payloads: not reported (update the server)",
                "server platform: linux/x86_64",
            ]
        );
    }

    #[test]
    fn server_reply_with_cache_space_prints_the_storage_line() {
        let reply = pb::ServerInfoReply {
            api_version: "cakwe.v1".to_owned(),
            version: "0.2.0".to_owned(),
            bundled: Vec::new(),
            platform: "linux/x86_64".to_owned(),
            cache_available_bytes: Some(1536),
        };

        assert_eq!(
            server_version_lines(&reply),
            vec![
                "server cakwe 0.2.0",
                "server bundled payloads: not reported (update the server)",
                "server storage: 1.50KiB free",
                "server platform: linux/x86_64",
            ]
        );
    }

    #[test]
    fn old_server_events_print_no_boot_lines() {
        let renderer = Arc::new(TerminalProgress::with_mode(Mode::Plain, false));
        let captured_renderer = renderer.clone();
        let subscriber = tracing_subscriber::registry().with(UiLayer::new(renderer));
        tracing::subscriber::with_default(subscriber, || {
            let events = [
                pb::RunJobEvent {
                    event: Some(pb::run_job_event::Event::StepStarted(pb::StepStarted {
                        index: 1,
                        name: "build".to_owned(),
                    })),
                },
                pb::RunJobEvent {
                    event: Some(pb::run_job_event::Event::JobFinished(pb::JobFinished {
                        image_id: "image".to_owned(),
                        exit_code: 0,
                        report: None,
                    })),
                },
            ];
            for event in &events {
                assert!(
                    !handle_boot_event(&event.event, None),
                    "an old server event must not be a boot event"
                );
            }
        });
        assert!(
            captured_renderer.captured_lines().is_empty(),
            "an old server must print no boot lines"
        );
    }

    #[test]
    fn old_server_receive_loop_prints_no_boot_lines() -> Result<(), Box<dyn std::error::Error>> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let renderer = Arc::new(TerminalProgress::with_mode(Mode::Plain, false));
        let captured_renderer = renderer.clone();
        let queued_renderer = renderer.clone();
        let printer_renderer = renderer.clone();
        let subscriber = tracing_subscriber::registry().with(UiLayer::new(renderer));
        let code = tracing::subscriber::with_default(subscriber, || {
            runtime.block_on(async move {
                let (sender, receiver) = tokio::sync::mpsc::channel(4);
                let sent = sender
                    .send(Ok(pb::RunJobEvent {
                        event: Some(pb::run_job_event::Event::StepStarted(pb::StepStarted {
                            index: 1,
                            name: "build".to_owned(),
                        })),
                    }))
                    .await;
                assert!(sent.is_ok(), "the test stream must accept the step event");
                let sent = sender
                    .send(Ok(pb::RunJobEvent {
                        event: Some(pb::run_job_event::Event::JobFinished(pb::JobFinished {
                            image_id: "image".to_owned(),
                            exit_code: 0,
                            report: None,
                        })),
                    }))
                    .await;
                assert!(sent.is_ok(), "the test stream must accept the job event");
                drop(sender);
                let mut stream = tokio_stream::wrappers::ReceiverStream::new(receiver);
                let printer = crate::output::StepPrinter::new(printer_renderer);
                receive_run_events(
                    &mut stream,
                    &[],
                    &tracing::Span::none(),
                    queued_renderer,
                    printer,
                )
                .await
            })
        })?;

        let lines = captured_renderer.captured_lines();
        assert_eq!(code, 0);
        assert!(
            lines
                .iter()
                .any(|line| line.as_str() == "[cakwe] step 1 (build)"),
            "the receive loop must handle old server events: {lines:?}"
        );
        assert!(
            lines.iter().all(|line| !line.contains("boot:")),
            "an old server must print no boot lines: {lines:?}"
        );
        Ok(())
    }

    #[test]
    fn boot_wire_events_print_boot_lines() {
        let renderer = Arc::new(TerminalProgress::with_mode(Mode::Plain, false));
        let captured_renderer = renderer.clone();
        let subscriber = tracing_subscriber::registry().with(UiLayer::new(renderer));
        tracing::subscriber::with_default(subscriber, || {
            let started = pb::RunJobEvent {
                event: Some(pb::run_job_event::Event::BootStarted(pb::BootStarted {})),
            };
            assert!(handle_boot_event(&started.event, None));
            let report = pb::RunJobEvent {
                event: Some(pb::run_job_event::Event::BootReport(pb::BootReport {
                    outcome: "ok".to_owned(),
                    phase: None,
                    time_taken_millis: 300,
                    disk_millis: Some(100),
                    vm_millis: Some(200),
                    guest_millis: None,
                    root_millis: None,
                    monitor_millis: None,
                    mounts_millis: None,
                    network_millis: None,
                })),
            };
            assert!(handle_boot_event(&report.event, None));
        });
        assert_eq!(
            captured_renderer.captured_lines(),
            [
                "[cakwe] boot: starting",
                "[cakwe] boot: ok",
                "[cakwe] boot: time=0.3s disk=0.1s vm=0.2s",
            ]
        );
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
    fn snapshot_label_uses_the_first_guest_path_for_the_spool() {
        let spool = std::path::PathBuf::from("/tmp/snapshot-0.tar");
        let mut job = cakwe_core::Job::new("alpine:3.20");
        job = job.snapshot(cakwe_core::SnapshotMount::new(spool.clone(), "/data"));
        job = job.snapshot(cakwe_core::SnapshotMount::new(spool.clone(), "/input"));
        job = job.step(cakwe_core::Step::sh("true"));

        assert_eq!(snapshot_label(&job, "snapshot-0", &spool), "/data");
    }

    #[test]
    fn snapshot_label_falls_back_to_the_snapshot_id() {
        let spool = std::path::PathBuf::from("/tmp/snapshot-0.tar");
        let mut job = cakwe_core::Job::new("alpine:3.20");
        job = job.step(cakwe_core::Step::sh("true"));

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
        let mut job = cakwe_core::Job::new("alpine:3.20");
        job = job.snapshot(cakwe_core::SnapshotMount::new(spool, "/data"));
        job = job.step(cakwe_core::Step::sh("true"));
        let renderer = Arc::new(TerminalProgress::with_mode(Mode::Plain, false));
        let captured_renderer = renderer.clone();
        let subscriber = tracing_subscriber::registry().with(UiLayer::new(renderer));

        let (chunk_count, chunk_bytes) = tracing::subscriber::with_default(subscriber, || {
            runtime.block_on(async {
                let mut stream = job_request_stream(&job, &[], None);
                let mut chunks = 0_u64;
                let mut bytes = 0_u64;
                while let Some(message) = stream.next().await {
                    if let Some(pb::run_job_message::Message::Snapshot(chunk)) = message.message {
                        chunks += 1;
                        bytes = bytes
                            .saturating_add(u64::try_from(chunk.data.len()).unwrap_or(u64::MAX));
                    }
                }
                (chunks, bytes)
            })
        });

        assert_eq!(chunk_bytes, total, "the stream must send all spool bytes");
        assert_eq!(
            chunk_count,
            total / (64 * 1024),
            "the stream must keep the 64 KiB chunk form"
        );
        let lines = captured_renderer.captured_lines();
        assert_eq!(
            lines.first().map(String::as_str),
            Some("[cakwe] snapshot /data: uploading 20.00MiB"),
            "the first line must start the upload: {lines:?}"
        );
        assert!(
            lines.iter().any(|line| {
                line.starts_with("[cakwe] snapshot /data: uploading ")
                    && line.contains("80%")
                    && line.contains("16.00MiB/20.00MiB")
            }),
            "one line must report partial bytes: {lines:?}"
        );
        assert_eq!(
            lines.last().map(String::as_str),
            Some("[cakwe] snapshot /data: uploaded 20.00MiB"),
            "the last line must finish the upload: {lines:?}"
        );
        drop(directory);
        Ok(())
    }
}
