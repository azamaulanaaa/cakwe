//! The `cakwe serve` server.
//!
//! The server owns one [`cakwe_core::Cakwe`]. The server runs jobs and resource
//! commands for remote clients. The server sends guest output chunks
//! during a step. The server sends one event per finished step. The
//! server sends a structured error event for a setup failure after a
//! stream starts.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use cakwe_core::{Cakwe as CoreCakwe, DataDiskName, ImageId, Progress, VolumeName};
use cakwe_proto::pb;
use cakwe_proto::{Cakwe as CakweService, CakweServer};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::MetadataMap;
use tonic::{Code, Request, Response, Status};

use crate::cli::{Cli, ServeArgs};
use crate::error::{Error, Result};
use crate::wire;

/// The counter for temporary upload files.
static UPLOAD_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Return the server token from the global and serve-local options.
///
/// The two options can each set the token. The same value in both
/// places is valid. Two different values return an error.
pub(crate) fn server_token(global: Option<&str>, serve: Option<&str>) -> Result<Option<String>> {
    match (global, serve) {
        (Some(global), Some(serve)) if global != serve => Err(Error::ConflictingTokens),
        (Some(global), _) => Ok(Some(global.to_owned())),
        (None, Some(serve)) => Ok(Some(serve.to_owned())),
        (None, None) => Ok(None),
    }
}

/// Start the server and serve until a shutdown signal arrives.
///
/// Return an error for a remote listen address with no token. Return an
/// error for a listen address conflict with the client `--server` option.
/// Return an error for two different server token values.
pub(crate) async fn serve(cli: &Cli, args: &ServeArgs) -> Result<i32> {
    if cli.server.is_some() {
        return Err(Error::ConflictingServeOptions);
    }
    let token = server_token(cli.token.as_deref(), args.token.as_deref())?;
    if !args.listen.ip().is_loopback() && token.is_none() {
        return Err(Error::InsecureServerBind(args.listen.to_string()));
    }
    if token.is_none() {
        eprintln!("warning: the server has no token. Clients need no token.");
    }

    let cakwe = CoreCakwe::builder()
        .store_dir(cli.store_dir())
        .cache_dir(cli.cache_dir())
        .network(!args.no_network)
        .build()?;
    let service = Service {
        cakwe,
        live: Arc::new(Mutex::new(None)),
    };

    crate::line(format!("listening on {}", args.listen))?;
    let result = tonic::transport::Server::builder()
        .serve_with_shutdown(
            args.listen,
            CakweServer::with_interceptor(service, Auth { token }),
            shutdown_signal(),
        )
        .await;
    match result {
        Ok(()) => Ok(0),
        Err(error) => Err(Error::Transport(error.to_string())),
    }
}

/// Wait for an interrupt or a terminate signal.
#[cfg(unix)]
async fn shutdown_signal() {
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut terminate) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = terminate.recv() => {},
            }
        }
        Err(_) => {
            let _result = tokio::signal::ctrl_c().await;
        }
    }
}

/// Wait for an interrupt signal.
#[cfg(not(unix))]
async fn shutdown_signal() {
    let _result = tokio::signal::ctrl_c().await;
}

/// The server bearer token check.
#[derive(Clone)]
struct Auth {
    /// The token that clients must send. `None` accepts every request.
    token: Option<String>,
}

impl tonic::service::Interceptor for Auth {
    fn call(
        &mut self,
        mut request: tonic::Request<()>,
    ) -> std::result::Result<tonic::Request<()>, Status> {
        if let Some(token) = &self.token {
            let expected = format!("Bearer {token}");
            let provided = request
                .metadata()
                .get("authorization")
                .and_then(|value| value.to_str().ok());
            if !token_matches(provided.unwrap_or_default(), &expected) {
                return Err(Status::new(
                    Code::Unauthenticated,
                    "the request has no valid token. Send a token with `--token`.",
                ));
            }
            request.metadata_mut().remove("authorization");
        }
        Ok(request)
    }
}

/// Return `true` when the provided token value equals the expected value.
///
/// The check visits each byte of the longer value. The check does not
/// stop at the first different byte.
fn token_matches(provided: &str, expected: &str) -> bool {
    let provided = provided.as_bytes();
    let expected = expected.as_bytes();
    let mut difference = provided.len() ^ expected.len();
    for index in 0..provided.len().max(expected.len()) {
        let left = provided.get(index).copied().unwrap_or_default();
        let right = expected.get(index).copied().unwrap_or_default();
        difference |= usize::from(left ^ right);
    }
    difference == 0
}

/// Convert a CLI error to a gRPC status with a stable error code.
fn fail(error: Error) -> Status {
    let mut metadata = MetadataMap::new();
    if let Ok(value) = tonic::metadata::MetadataValue::try_from(error.code()) {
        metadata.insert("x-cakwe-code", value);
    }
    Status::with_metadata(Code::Unknown, error.to_string(), metadata)
}

/// Convert a CLI error to a wire error value.
fn error_info(error: &Error) -> pb::ErrorInfo {
    pb::ErrorInfo {
        code: error.code(),
        message: error.to_string(),
    }
}

/// Build one server request log line.
///
/// The line starts with the `[cakwe] rpc` prefix and the method name.
/// The line adds a `target=` field when the caller gives a target.
/// The helper accepts no token value or environment value.
#[must_use]
fn rpc_log_line(method: &str, target: Option<&str>) -> String {
    match target {
        Some(target) => format!("[cakwe] rpc {method} target={target}"),
        None => format!("[cakwe] rpc {method}"),
    }
}

/// Return the temporary archive suffix for one client archive name.
///
/// A name without a known suffix keeps its last suffix. The disk
/// export then reports the bad suffix as an export error.
fn archive_suffix(archive: &str) -> String {
    let name = archive.rsplit('/').next().unwrap_or(archive).to_lowercase();
    if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        return ".tar.gz".to_owned();
    }
    if name.ends_with(".tar") {
        return ".tar".to_owned();
    }
    match name.rfind('.') {
        Some(dot) => name[dot..].to_owned(),
        None => ".archive".to_owned(),
    }
}

/// The broadcast sender for realtime monitor samples.
type LiveSender = tokio::sync::broadcast::Sender<pb::MonitorSample>;

/// The server service. The service owns one manager for every request.
struct Service {
    /// The job manager that runs the jobs.
    cakwe: CoreCakwe,
    /// The active job sample sender. The value is `None` without a job.
    live: Arc<Mutex<Option<LiveSender>>>,
}

#[tonic::async_trait]
impl CakweService for Service {
    type RunJobStream = ReceiverStream<std::result::Result<pb::RunJobEvent, Status>>;
    type PullImageStream = ReceiverStream<std::result::Result<pb::PullImageEvent, Status>>;
    type ExportVolumeStream = ReceiverStream<std::result::Result<pb::ExportVolumeEvent, Status>>;
    type WatchMonitorStream = ReceiverStream<std::result::Result<pb::MonitorSample, Status>>;

    async fn get_server_info(
        &self,
        _request: Request<pb::GetServerInfoRequest>,
    ) -> std::result::Result<Response<pb::ServerInfoReply>, Status> {
        eprintln!("{}", rpc_log_line("get_server_info", None));
        Ok(Response::new(pb::ServerInfoReply {
            api_version: "cakwe.v1".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        }))
    }

    async fn run_job(
        &self,
        request: Request<pb::RunJobRequest>,
    ) -> std::result::Result<Response<Self::RunJobStream>, Status> {
        let wire_job = request
            .into_inner()
            .job
            .ok_or_else(|| fail(Error::MissingRunCommand))?;
        eprintln!("{}", rpc_log_line("run_job", Some(wire_job.image.as_str())));
        let (job, names) = wire::job_from_proto(wire_job).map_err(fail)?;

        let (events, receiver) =
            tokio::sync::mpsc::channel::<std::result::Result<pb::RunJobEvent, Status>>(64);
        let cakwe = self.cakwe.clone();
        let live = self.live.clone();
        tokio::spawn(async move {
            let (live_tx, _live_rx) = tokio::sync::broadcast::channel::<pb::MonitorSample>(256);
            if let Ok(mut slot) = live.lock() {
                *slot = Some(live_tx);
            }
            let mut index = 0_u32;
            let event_names = Arc::new(names);
            let chunk_names = event_names.clone();
            let step_events = events.clone();
            let sample_events = events.clone();
            let chunk_events = events.clone();
            let progress_events = events.clone();
            let progress = Progress::from_fn(move |event| {
                let wire_event = pb::RunJobEvent {
                    event: Some(pb::run_job_event::Event::Progress(wire::progress_to_proto(
                        event,
                    ))),
                };
                let _sent = progress_events.try_send(Ok(wire_event));
            });
            let live_sample = live.clone();
            let result = cakwe
                .run_with_progress_and_output_events(
                    &job,
                    move |finished_step| {
                        index += 1;
                        let name = event_names
                            .get(usize::try_from(index - 1).unwrap_or(usize::MAX))
                            .cloned()
                            .unwrap_or_default();
                        let event = pb::RunJobEvent {
                            event: Some(pb::run_job_event::Event::StepFinished(pb::StepFinished {
                                index,
                                name,
                                result: Some(wire::step_result_to_proto(&finished_step.result)),
                                report: finished_step
                                    .report
                                    .as_ref()
                                    .map(wire::step_report_to_proto),
                            })),
                        };
                        let sent = step_events.blocking_send(Ok(event));
                        let _ = sent;
                    },
                    move |sample| {
                        let proto_sample = wire::monitor_sample_to_proto(&sample);
                        let sender = match live_sample.lock() {
                            Ok(slot) => slot.clone(),
                            Err(_) => None,
                        };
                        if let Some(sender) = sender {
                            let _ = sender.send(proto_sample.clone());
                        }
                        let event = pb::RunJobEvent {
                            event: Some(pb::run_job_event::Event::MonitorSample(proto_sample)),
                        };
                        let sent = sample_events.blocking_send(Ok(event));
                        let _ = sent;
                    },
                    move |chunk| {
                        let name = chunk
                            .index
                            .checked_sub(1)
                            .and_then(|index| {
                                chunk_names.get(usize::try_from(index).unwrap_or(usize::MAX))
                            })
                            .cloned()
                            .unwrap_or_default();
                        let event = pb::RunJobEvent {
                            event: Some(pb::run_job_event::Event::StepOutputChunk(
                                wire::step_output_chunk_to_proto(&chunk, &name),
                            )),
                        };
                        let sent = chunk_events.blocking_send(Ok(event));
                        let _ = sent;
                    },
                    progress,
                )
                .await;
            if let Ok(mut slot) = live.lock() {
                *slot = None;
            }
            let event = match result {
                Ok(outcome) => pb::RunJobEvent {
                    event: Some(pb::run_job_event::Event::JobFinished(pb::JobFinished {
                        image_id: outcome.image_id.as_str().to_owned(),
                        exit_code: wire::job_exit_code(&outcome),
                        report: outcome.job_report.as_ref().map(wire::job_report_to_proto),
                    })),
                },
                Err(error) => pb::RunJobEvent {
                    event: Some(pb::run_job_event::Event::Error(error_info(&Error::Core(
                        error,
                    )))),
                },
            };
            let sent = events.send(Ok(event)).await;
            let _ = sent;
        });

        Ok(Response::new(ReceiverStream::new(receiver)))
    }

    async fn watch_monitor(
        &self,
        _request: Request<pb::WatchMonitorRequest>,
    ) -> std::result::Result<Response<Self::WatchMonitorStream>, Status> {
        eprintln!("{}", rpc_log_line("watch_monitor", None));
        let sender = match self.live.lock() {
            Ok(slot) => slot.clone(),
            Err(_) => None,
        };
        let (events, receiver) =
            tokio::sync::mpsc::channel::<std::result::Result<pb::MonitorSample, Status>>(64);
        if let Some(sender) = sender {
            let mut samples = sender.subscribe();
            tokio::spawn(async move {
                loop {
                    match samples.recv().await {
                        Ok(sample) => {
                            if events.send(Ok(sample)).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });
        }
        Ok(Response::new(ReceiverStream::new(receiver)))
    }

    async fn pull_image(
        &self,
        request: Request<pb::PullImageRequest>,
    ) -> std::result::Result<Response<Self::PullImageStream>, Status> {
        let reference = request.into_inner().image;
        eprintln!("{}", rpc_log_line("pull_image", Some(reference.as_str())));
        let (events, receiver) =
            tokio::sync::mpsc::channel::<std::result::Result<pb::PullImageEvent, Status>>(64);
        let cakwe = self.cakwe.clone();
        tokio::spawn(async move {
            let progress_events = events.clone();
            let progress = Progress::from_fn(move |event| {
                let wire_event = pb::PullImageEvent {
                    event: Some(pb::pull_image_event::Event::Progress(
                        wire::progress_to_proto(event),
                    )),
                };
                let _sent = progress_events.try_send(Ok(wire_event));
            });
            let event = match cakwe.pull_with_progress(&reference, progress).await {
                Ok(image) => pb::PullImageEvent {
                    event: Some(pb::pull_image_event::Event::Completed(pb::ImageReply {
                        image: Some(wire::image_to_proto(&image)),
                    })),
                },
                Err(error) => pb::PullImageEvent {
                    event: Some(pb::pull_image_event::Event::Error(error_info(
                        &Error::Core(error),
                    ))),
                },
            };
            let sent = events.send(Ok(event)).await;
            let _ = sent;
        });

        Ok(Response::new(ReceiverStream::new(receiver)))
    }

    async fn export_volume(
        &self,
        request: Request<pb::ExportVolumeRequest>,
    ) -> std::result::Result<Response<Self::ExportVolumeStream>, Status> {
        let request = request.into_inner();
        let name: VolumeName = request
            .name
            .parse()
            .map_err(|error| fail(Error::Core(error)))?;
        eprintln!("{}", rpc_log_line("export_volume", Some(name.as_str())));
        let suffix = archive_suffix(&request.archive);

        let (events, receiver) =
            tokio::sync::mpsc::channel::<std::result::Result<pb::ExportVolumeEvent, Status>>(64);
        let cakwe = self.cakwe.clone();
        tokio::spawn(async move {
            let directory = match tempfile::Builder::new()
                .prefix("export-")
                .tempdir_in(cakwe.cache_dir())
            {
                Ok(directory) => directory,
                Err(error) => {
                    let sent = events
                        .send(Ok(pb::ExportVolumeEvent {
                            event: Some(pb::export_volume_event::Event::Error(error_info(
                                &Error::Io(error),
                            ))),
                        }))
                        .await;
                    let _ = sent;
                    return;
                }
            };
            let archive = directory.path().join(format!("volume{suffix}"));
            let progress_events = events.clone();
            let progress = Progress::from_fn(move |event| {
                let wire_event = pb::ExportVolumeEvent {
                    event: Some(pb::export_volume_event::Event::Progress(
                        wire::progress_to_proto(event),
                    )),
                };
                let _sent = progress_events.try_send(Ok(wire_event));
            });
            let exported = match cakwe
                .export_volume_with_progress(&name, &archive, progress)
                .await
            {
                Ok(exported) => exported,
                Err(error) => {
                    let sent = events
                        .send(Ok(pb::ExportVolumeEvent {
                            event: Some(pb::export_volume_event::Event::Error(error_info(
                                &Error::Core(error),
                            ))),
                        }))
                        .await;
                    let _ = sent;
                    return;
                }
            };

            use tokio::io::AsyncReadExt as _;

            let mut file = match tokio::fs::File::open(&archive).await {
                Ok(file) => file,
                Err(error) => {
                    let sent = events
                        .send(Ok(pb::ExportVolumeEvent {
                            event: Some(pb::export_volume_event::Event::Error(error_info(
                                &Error::Io(error),
                            ))),
                        }))
                        .await;
                    let _ = sent;
                    return;
                }
            };
            let mut buffer = vec![0_u8; 64 * 1024];
            loop {
                match file.read(&mut buffer).await {
                    Ok(0) => break,
                    Ok(count) => {
                        let event = pb::ExportVolumeEvent {
                            event: Some(pb::export_volume_event::Event::Chunk(
                                pb::ExportVolumeChunk {
                                    data: buffer[..count].to_vec(),
                                },
                            )),
                        };
                        if events.send(Ok(event)).await.is_err() {
                            return;
                        }
                    }
                    Err(error) => {
                        let sent = events
                            .send(Ok(pb::ExportVolumeEvent {
                                event: Some(pb::export_volume_event::Event::Error(error_info(
                                    &Error::Io(error),
                                ))),
                            }))
                            .await;
                        let _ = sent;
                        return;
                    }
                }
            }
            let sent = events
                .send(Ok(pb::ExportVolumeEvent {
                    event: Some(pb::export_volume_event::Event::Completed(
                        wire::exported_volume_to_proto(&exported),
                    )),
                }))
                .await;
            let _ = sent;
        });

        Ok(Response::new(ReceiverStream::new(receiver)))
    }

    async fn list_images(
        &self,
        _request: Request<pb::ListImagesRequest>,
    ) -> std::result::Result<Response<pb::ListImagesReply>, Status> {
        eprintln!("{}", rpc_log_line("list_images", None));
        let images = self
            .cakwe
            .images()
            .await
            .map_err(|error| fail(Error::Core(error)))?;
        Ok(Response::new(pb::ListImagesReply {
            images: images.iter().map(wire::image_to_proto).collect(),
        }))
    }

    async fn get_image(
        &self,
        request: Request<pb::GetImageRequest>,
    ) -> std::result::Result<Response<pb::ImageReply>, Status> {
        let id: ImageId = request
            .into_inner()
            .id
            .parse()
            .map_err(|error| fail(Error::Core(error)))?;
        eprintln!("{}", rpc_log_line("get_image", Some(id.as_str())));
        let image = self
            .cakwe
            .image(&id)
            .await
            .map_err(|error| fail(Error::Core(error)))?;
        Ok(Response::new(pb::ImageReply {
            image: Some(wire::image_to_proto(&image)),
        }))
    }

    async fn remove_image(
        &self,
        request: Request<pb::RemoveImageRequest>,
    ) -> std::result::Result<Response<pb::RemoveImageReply>, Status> {
        let id: ImageId = request
            .into_inner()
            .id
            .parse()
            .map_err(|error| fail(Error::Core(error)))?;
        eprintln!("{}", rpc_log_line("remove_image", Some(id.as_str())));
        self.cakwe
            .remove_image(&id)
            .await
            .map_err(|error| fail(Error::Core(error)))?;
        Ok(Response::new(pb::RemoveImageReply { id: id.to_string() }))
    }

    async fn prune(
        &self,
        _request: Request<pb::PruneRequest>,
    ) -> std::result::Result<Response<pb::PruneReply>, Status> {
        eprintln!("{}", rpc_log_line("prune", None));
        let pruned = self
            .cakwe
            .prune()
            .await
            .map_err(|error| fail(Error::Core(error)))?;
        Ok(Response::new(pb::PruneReply {
            base_disks: pruned.base_disks as u64,
            base_bytes: pruned.base_bytes,
        }))
    }

    async fn stats(
        &self,
        _request: Request<pb::StatsRequest>,
    ) -> std::result::Result<Response<pb::StatsReply>, Status> {
        eprintln!("{}", rpc_log_line("stats", None));
        let stats = self
            .cakwe
            .stats()
            .await
            .map_err(|error| fail(Error::Core(error)))?;
        Ok(Response::new(pb::StatsReply {
            images: stats.images as u64,
            layer_bytes: stats.layer_bytes,
            base_disks: stats.base_disks as u64,
            base_bytes: stats.base_bytes,
            volumes: stats.volumes as u64,
            volume_bytes: stats.volume_bytes,
            data_disks: stats.data_disks as u64,
            data_bytes: stats.data_bytes,
        }))
    }

    async fn list_volumes(
        &self,
        _request: Request<pb::ListVolumesRequest>,
    ) -> std::result::Result<Response<pb::ListVolumesReply>, Status> {
        eprintln!("{}", rpc_log_line("list_volumes", None));
        let volumes = self
            .cakwe
            .volumes()
            .await
            .map_err(|error| fail(Error::Core(error)))?;
        Ok(Response::new(pb::ListVolumesReply {
            volumes: volumes.iter().map(wire::volume_to_proto).collect(),
        }))
    }

    async fn get_volume(
        &self,
        request: Request<pb::GetVolumeRequest>,
    ) -> std::result::Result<Response<pb::VolumeReply>, Status> {
        let name: VolumeName = request
            .into_inner()
            .name
            .parse()
            .map_err(|error| fail(Error::Core(error)))?;
        eprintln!("{}", rpc_log_line("get_volume", Some(name.as_str())));
        let volume = self
            .cakwe
            .volume(&name)
            .await
            .map_err(|error| fail(Error::Core(error)))?;
        Ok(Response::new(pb::VolumeReply {
            volume: Some(wire::volume_to_proto(&volume)),
        }))
    }

    async fn create_volume(
        &self,
        request: Request<pb::CreateVolumeRequest>,
    ) -> std::result::Result<Response<pb::VolumeReply>, Status> {
        let request = request.into_inner();
        let name: VolumeName = request
            .name
            .parse()
            .map_err(|error| fail(Error::Core(error)))?;
        eprintln!("{}", rpc_log_line("create_volume", Some(name.as_str())));
        let volume = self
            .cakwe
            .create_volume(&name, request.size)
            .await
            .map_err(|error| fail(Error::Core(error)))?;
        Ok(Response::new(pb::VolumeReply {
            volume: Some(wire::volume_to_proto(&volume)),
        }))
    }

    async fn remove_volume(
        &self,
        request: Request<pb::RemoveVolumeRequest>,
    ) -> std::result::Result<Response<pb::RemoveVolumeReply>, Status> {
        let name: VolumeName = request
            .into_inner()
            .name
            .parse()
            .map_err(|error| fail(Error::Core(error)))?;
        eprintln!("{}", rpc_log_line("remove_volume", Some(name.as_str())));
        self.cakwe
            .remove_volume(&name)
            .await
            .map_err(|error| fail(Error::Core(error)))?;
        Ok(Response::new(pb::RemoveVolumeReply {
            name: name.to_string(),
        }))
    }

    async fn create_data_disk(
        &self,
        request: Request<tonic::Streaming<pb::CreateDataDiskMessage>>,
    ) -> std::result::Result<Response<pb::DataDiskReply>, Status> {
        let mut stream = request.into_inner();
        let first = match stream.next().await {
            Some(Ok(message)) => message,
            Some(Err(status)) => return Err(status),
            None => {
                return Err(fail(Error::InvalidDataSpec(
                    "an empty data disk stream".to_owned(),
                )));
            }
        };
        let name_text = match first.chunk {
            Some(pb::create_data_disk_message::Chunk::Metadata(metadata)) => metadata.name,
            Some(pb::create_data_disk_message::Chunk::Data(_)) => {
                return Err(Status::invalid_argument(
                    "the first data disk message has data instead of metadata. Send the disk name first.",
                ));
            }
            None => {
                return Err(fail(Error::InvalidDataSpec(
                    "an empty first data disk message".to_owned(),
                )));
            }
        };
        let name: DataDiskName = name_text
            .parse()
            .map_err(|error| fail(Error::Core(error)))?;
        eprintln!("{}", rpc_log_line("create_data_disk", Some(name.as_str())));

        let count = UPLOAD_COUNTER.fetch_add(1, Ordering::Relaxed);
        let spool = std::env::temp_dir().join(format!(
            "cakwe-data-disk-upload-{}-{count}.tar",
            std::process::id()
        ));
        let write_result = spool_stream(&spool, &mut stream).await;
        if let Err(error) = write_result {
            let removed = tokio::fs::remove_file(&spool).await;
            let _ = removed;
            return Err(fail(error));
        }

        let file = tokio::fs::File::open(&spool)
            .await
            .map_err(|error| fail(Error::Io(error)))?;
        let result = self.cakwe.create_data_disk(&name, file).await;
        let removed = tokio::fs::remove_file(&spool).await;
        let _ = removed;
        let disk = result.map_err(|error| fail(Error::Core(error)))?;
        Ok(Response::new(pb::DataDiskReply {
            data_disk: Some(wire::data_disk_to_proto(&disk)),
        }))
    }

    async fn list_data_disks(
        &self,
        _request: Request<pb::ListDataDisksRequest>,
    ) -> std::result::Result<Response<pb::ListDataDisksReply>, Status> {
        eprintln!("{}", rpc_log_line("list_data_disks", None));
        let disks = self
            .cakwe
            .data_disks()
            .await
            .map_err(|error| fail(Error::Core(error)))?;
        Ok(Response::new(pb::ListDataDisksReply {
            data_disks: disks.iter().map(wire::data_disk_to_proto).collect(),
        }))
    }

    async fn get_data_disk(
        &self,
        request: Request<pb::GetDataDiskRequest>,
    ) -> std::result::Result<Response<pb::DataDiskReply>, Status> {
        let name: DataDiskName = request
            .into_inner()
            .name
            .parse()
            .map_err(|error| fail(Error::Core(error)))?;
        eprintln!("{}", rpc_log_line("get_data_disk", Some(name.as_str())));
        let disk = self
            .cakwe
            .data_disk(&name)
            .await
            .map_err(|error| fail(Error::Core(error)))?;
        Ok(Response::new(pb::DataDiskReply {
            data_disk: Some(wire::data_disk_to_proto(&disk)),
        }))
    }

    async fn remove_data_disk(
        &self,
        request: Request<pb::RemoveDataDiskRequest>,
    ) -> std::result::Result<Response<pb::RemoveDataDiskReply>, Status> {
        let name: DataDiskName = request
            .into_inner()
            .name
            .parse()
            .map_err(|error| fail(Error::Core(error)))?;
        eprintln!("{}", rpc_log_line("remove_data_disk", Some(name.as_str())));
        self.cakwe
            .remove_data_disk(&name)
            .await
            .map_err(|error| fail(Error::Core(error)))?;
        Ok(Response::new(pb::RemoveDataDiskReply {
            name: name.to_string(),
        }))
    }
}

/// Write the data chunks of one upload stream to one spool file.
async fn spool_stream(
    path: &std::path::Path,
    stream: &mut tonic::Streaming<pb::CreateDataDiskMessage>,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;

    let mut file = tokio::fs::File::create(path).await?;
    while let Some(item) = stream.next().await {
        let message = item.map_err(|status| {
            Error::Transport(format!(
                "the data disk upload stopped ({status}). Start the upload again."
            ))
        })?;
        match message.chunk {
            Some(pb::create_data_disk_message::Chunk::Data(bytes)) => {
                file.write_all(&bytes).await?;
            }
            Some(pb::create_data_disk_message::Chunk::Metadata(_)) => {
                return Err(Error::Transport(
                    "the data disk stream has a second metadata message. Send one metadata message first."
                        .to_owned(),
                ));
            }
            None => {}
        }
    }
    file.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{rpc_log_line, server_token, token_matches};
    use crate::error::Error;

    #[test]
    fn server_token_resolves_the_global_and_serve_values() {
        assert_eq!(server_token(None, None).ok(), Some(None));
        assert_eq!(
            server_token(Some("secret"), None).ok(),
            Some(Some("secret".to_owned()))
        );
        assert_eq!(
            server_token(None, Some("secret")).ok(),
            Some(Some("secret".to_owned()))
        );
        assert_eq!(
            server_token(Some("secret"), Some("secret")).ok(),
            Some(Some("secret".to_owned()))
        );
        assert!(matches!(
            server_token(Some("one"), Some("two")),
            Err(Error::ConflictingTokens)
        ));
    }

    #[test]
    fn rpc_log_line_has_the_method_without_a_target() {
        assert_eq!(rpc_log_line("list_images", None), "[cakwe] rpc list_images");
    }

    #[test]
    fn rpc_log_line_has_the_target_when_the_caller_gives_one() {
        assert_eq!(
            rpc_log_line("get_volume", Some("build-cache")),
            "[cakwe] rpc get_volume target=build-cache"
        );
    }

    #[test]
    fn token_matches_requires_the_exact_value() {
        assert!(token_matches("Bearer secret", "Bearer secret"));
        assert!(!token_matches("Bearer secretx", "Bearer secret"));
        assert!(!token_matches("Bearer secre", "Bearer secret"));
        assert!(!token_matches("", "Bearer secret"));
        assert!(!token_matches("Bearer secret", ""));
    }
}
