//! The `cakwe serve` server.
//!
//! The server owns one [`cakwe_core::Cakwe`]. The server runs jobs and resource
//! commands for remote clients. The server sends guest output chunks
//! during a step. The server sends one event per finished step. The
//! server sends a structured error event for a setup failure after a
//! stream starts.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use cakwe_core::{AdmissionPolicy, Cakwe as CoreCakwe, ImageId, Progress, RunOptions, VolumeName};
use cakwe_progress::SnapshotProgressThrottle;
use cakwe_proto::pb;
use cakwe_proto::{Cakwe as CakweService, CakweServer};
use tokio::task::{AbortHandle, JoinError, JoinHandle};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::MetadataMap;
use tonic::{Code, Request, Response, Status};

use crate::cli::{Cli, ServeArgs};
use crate::error::{Error, Result};
use crate::wire;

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

/// Build the admission policy from the serve arguments.
///
/// The server default allows one concurrent job.
/// The live monitor has one slot today.
/// Raise the concurrent limit when monitor samples carry a job id.
pub(crate) fn serve_admission_policy(args: &ServeArgs) -> AdmissionPolicy {
    let mut policy = AdmissionPolicy::new().max_concurrent_jobs(args.max_jobs.unwrap_or(1));
    if let Some(limit) = args.max_vcpus {
        policy = policy.max_vcpus(limit);
    }
    if let Some(limit) = args.max_memory_mib {
        policy = policy.max_memory_mib(limit);
    }
    if let Some(limit) = args.max_queued_jobs {
        policy = policy.max_queued_jobs(limit);
    }
    if let Some(mode) = args.admission_mode {
        policy = policy.mode(mode.core_mode());
    }
    policy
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

    let mut builder = CoreCakwe::builder()
        .store_dir(cli.store_dir())
        .cache_dir(cli.cache_dir())
        .network(!args.no_network)
        .admission_policy(serve_admission_policy(args));
    if let Some(directory) = cli.qemu_dir() {
        builder = builder.qemu_dir(directory);
    }
    if let Some(directory) = crate::payload::directory("cakwe-libkrunfw") {
        builder = builder.library_dir(directory);
    }
    let cakwe = builder.build()?;
    let service = Service {
        cakwe,
        live: Arc::new(Mutex::new(None)),
        quiet: cli.quiet,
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
///
/// A full job queue maps to `ResourceExhausted`.
/// Every other error maps to `Unknown`.
/// The status keeps the stable code in the `x-cakwe-code` metadata.
fn fail(error: Error) -> Status {
    let mut metadata = MetadataMap::new();
    let code_text = error.code();
    if let Ok(value) = tonic::metadata::MetadataValue::try_from(code_text.clone()) {
        metadata.insert("x-cakwe-code", value);
    }
    let code = if code_text == "core.job_queue_full" {
        Code::ResourceExhausted
    } else {
        Code::Unknown
    };
    Status::with_metadata(code, error.to_string(), metadata)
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

/// Build the log line for the start of one snapshot spool receive.
///
/// The line records the snapshot id and the guest path.
#[must_use]
fn snapshot_spool_started_log_line(snapshot_id: &str, target: &str) -> String {
    format!("[cakwe] rpc run_job spooling snapshot {snapshot_id} target={target}")
}

/// Build the log line for one snapshot spool receive progress report.
///
/// The line records the snapshot id, the guest path, and the byte
/// count that the server received for the snapshot so far.
#[must_use]
fn snapshot_spool_progress_log_line(
    snapshot_id: &str,
    target: &str,
    received_bytes: u64,
) -> String {
    format!(
        "[cakwe] rpc run_job spooling snapshot {snapshot_id} target={target} received_bytes={received_bytes}"
    )
}

/// Build the log line for the finish of one snapshot spool receive.
///
/// The line records the snapshot id, the guest path, and the final
/// byte count that the server received for the snapshot.
#[must_use]
fn snapshot_spool_finished_log_line(
    snapshot_id: &str,
    target: &str,
    received_bytes: u64,
) -> String {
    format!(
        "[cakwe] rpc run_job spooled snapshot {snapshot_id} target={target} received_bytes={received_bytes}"
    )
}

/// Build the log line for a client disconnect during a run job.
///
/// The line records the image, the step count, and the cancelled outcome.
#[must_use]
fn run_job_disconnect_log_line(image: &str, step_count: usize) -> String {
    format!(
        "[cakwe] rpc run_job client disconnected target={image} steps={step_count} outcome=cancelled"
    )
}

/// Build the log line for a panic in one run job task.
///
/// The line records the image, the step count, and the panic text.
#[must_use]
fn run_job_panic_log_line(image: &str, step_count: usize, detail: &str) -> String {
    format!(
        "[cakwe] rpc run_job job task panicked target={image} steps={step_count} outcome=panicked detail={detail}"
    )
}

/// Return the panic text from one join error.
///
/// The function replaces semicolons and new lines with safe text.
/// The function limits the text to 200 characters.
#[must_use]
fn panic_detail(error: JoinError) -> String {
    let payload = error.into_panic();
    let text = if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_owned()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "unknown panic".to_owned()
    };
    let safe: String = text
        .chars()
        .map(|character| {
            if character == ';' || character == '\n' || character == '\r' {
                ' '
            } else {
                character
            }
        })
        .take(200)
        .collect();
    let trimmed = safe.trim();
    if trimmed.is_empty() {
        "unknown panic".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Observe one job task and report a panic to the client.
///
/// The function sends one coded error event after a panic.
/// The function writes one panic log line after a panic.
/// A cancelled task returns at once. The stream drop handler
/// already wrote the disconnect log line for a cancelled task.
fn spawn_job_supervisor(
    job: JoinHandle<()>,
    events: tokio::sync::mpsc::Sender<std::result::Result<pb::RunJobEvent, Status>>,
    image: String,
    step_count: usize,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let panic = match job.await {
            Ok(()) => return,
            Err(error) if error.is_cancelled() => return,
            Err(error) => error,
        };
        let detail = panic_detail(panic);
        eprintln!("{}", run_job_panic_log_line(&image, step_count, &detail));
        let event = pb::RunJobEvent {
            event: Some(pb::run_job_event::Event::Error(error_info(
                &Error::JobTaskPanicked,
            ))),
        };
        let sent = events.send(Ok(event)).await;
        let _sent = sent;
    })
}

/// Clear the live monitor slot on drop.
///
/// The guard clears the slot only while the guard is armed.
/// A normal job clears the slot and then disarms the guard.
/// An abort or a panic drops the guard while the guard is armed.
struct LiveSlotGuard {
    /// The live monitor slot of the server service.
    live: Arc<Mutex<Option<LiveSender>>>,
    /// The guard clears the slot on drop only while this value is `true`.
    armed: bool,
}

impl LiveSlotGuard {
    /// Create one armed guard for the live monitor slot.
    fn new(live: Arc<Mutex<Option<LiveSender>>>) -> Self {
        Self { live, armed: true }
    }

    /// Disarm the guard. Drop then keeps the slot value.
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for LiveSlotGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut slot) = self.live.lock() {
            *slot = None;
        }
    }
}

/// The response stream for one run job.
///
/// Drop aborts the job task when the client disconnects before a
/// terminal event. The drop handler writes one disconnect log line.
struct RunJobEventStream {
    /// The inner event stream from the job task channel.
    inner: ReceiverStream<std::result::Result<pb::RunJobEvent, Status>>,
    /// The abort handle of the job task.
    job_abort: AbortHandle,
    /// The job image reference for the disconnect log line.
    image: String,
    /// The job step count for the disconnect log line.
    step_count: usize,
    /// The stream delivered one terminal event or ended.
    finished: bool,
}

impl tokio_stream::Stream for RunJobEventStream {
    type Item = std::result::Result<pb::RunJobEvent, Status>;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let polled = Pin::new(&mut self.inner).poll_next(context);
        if let Poll::Ready(item) = &polled {
            let terminal = matches!(
                item,
                Some(Ok(event))
                    if matches!(
                        event.event,
                        Some(pb::run_job_event::Event::JobFinished(_))
                            | Some(pb::run_job_event::Event::Error(_))
                    )
            );
            if item.is_none() || matches!(item, Some(Err(_))) || terminal {
                self.finished = true;
            }
        }
        polled
    }
}

impl Drop for RunJobEventStream {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.job_abort.abort();
        eprintln!(
            "{}",
            run_job_disconnect_log_line(&self.image, self.step_count)
        );
    }
}

/// Check that a received snapshot id set matches the job exactly.
///
/// An id in `received` without a mount in `expected` is an unknown id
/// error. An id in `expected` without received data is a missing id
/// error. Both errors name the offending id.
pub(crate) fn check_snapshot_set(
    expected: &BTreeSet<String>,
    received: &BTreeSet<String>,
) -> Result<()> {
    for id in received {
        if !expected.contains(id) {
            return Err(Error::UnknownSnapshotId(id.clone()));
        }
    }
    for id in expected {
        if !received.contains(id) {
            return Err(Error::MissingSnapshotId(id.clone()));
        }
    }
    Ok(())
}

/// The broadcast sender for realtime monitor samples.
type LiveSender = tokio::sync::broadcast::Sender<pb::MonitorSample>;

/// The server service. The service owns one manager for every request.
struct Service {
    /// The job manager that runs the jobs.
    cakwe: CoreCakwe,
    /// The active job sample sender. The value is `None` without a job.
    live: Arc<Mutex<Option<LiveSender>>>,
    /// Suppress the snapshot spool log lines.
    quiet: bool,
}

#[tonic::async_trait]
impl CakweService for Service {
    type RunJobStream = RunJobEventStream;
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
        request: Request<tonic::Streaming<pb::RunJobMessage>>,
    ) -> std::result::Result<Response<Self::RunJobStream>, Status> {
        let mut stream = request.into_inner();
        let first = match stream.next().await {
            Some(Ok(message)) => message,
            Some(Err(status)) => return Err(status),
            None => {
                return Err(fail(Error::Transport(
                    "the job stream is empty. Send the job first.".to_owned(),
                )));
            }
        };
        let wire_job = match first.message {
            Some(pb::run_job_message::Message::Job(job)) => job,
            Some(pb::run_job_message::Message::Snapshot(_)) => {
                return Err(Status::invalid_argument(
                    "the first job message carries snapshot data instead of the job. \
                     Send the job first.",
                ));
            }
            None => {
                return Err(fail(Error::Transport(
                    "the first job message is empty. Send the job first.".to_owned(),
                )));
            }
        };
        eprintln!("{}", rpc_log_line("run_job", Some(wire_job.image.as_str())));
        let job_image = wire_job.image.clone();

        let expected: BTreeSet<String> = wire_job
            .snapshots
            .iter()
            .map(|mount| mount.snapshot_id.clone())
            .collect();
        if expected.contains("") {
            return Err(fail(Error::UnknownSnapshotId(String::new())));
        }

        // Spool each snapshot tar stream to one temp file. The tempdir
        // lives in the spawned job task. Cleanup runs on completion,
        // on error, and on drop. No snapshot bytes enter the store.
        // The server never reads a host path from the wire.
        // Admission runs inside `run_with` after the spool.
        // The spool therefore happens before the host queue applies.
        // Core admission stays authoritative for the run itself.
        let spool_dir = match tempfile::Builder::new()
            .prefix("snapshot-")
            .tempdir_in(self.cakwe.cache_dir())
        {
            Ok(directory) => directory,
            Err(error) => return Err(fail(Error::Io(error))),
        };
        let snapshot_targets: HashMap<String, String> = wire_job
            .snapshots
            .iter()
            .map(|mount| (mount.snapshot_id.clone(), mount.path.clone()))
            .collect();
        let mut files: HashMap<String, tokio::fs::File> = HashMap::new();
        let mut spools: BTreeMap<String, std::path::PathBuf> = BTreeMap::new();
        let mut received_bytes: HashMap<String, u64> = HashMap::new();
        let mut spool_throttles: HashMap<String, SnapshotProgressThrottle> = HashMap::new();
        while let Some(item) = stream.next().await {
            let message = item?;
            match message.message {
                Some(pb::run_job_message::Message::Job(_)) => {
                    return Err(fail(Error::Transport(
                        "the job stream has a second job message. \
                         Send one job message first."
                            .to_owned(),
                    )));
                }
                Some(pb::run_job_message::Message::Snapshot(chunk)) => {
                    if !expected.contains(&chunk.snapshot_id) {
                        return Err(fail(Error::UnknownSnapshotId(chunk.snapshot_id)));
                    }
                    use tokio::io::AsyncWriteExt as _;
                    let target = snapshot_targets
                        .get(&chunk.snapshot_id)
                        .map(String::as_str)
                        .unwrap_or(chunk.snapshot_id.as_str());
                    if !files.contains_key(&chunk.snapshot_id) {
                        let path = spool_dir
                            .path()
                            .join(format!("snapshot-{}.tar", spools.len()));
                        let file = tokio::fs::File::create(&path)
                            .await
                            .map_err(|error| fail(Error::Io(error)))?;
                        spools.insert(chunk.snapshot_id.clone(), path);
                        files.insert(chunk.snapshot_id.clone(), file);
                        received_bytes.insert(chunk.snapshot_id.clone(), 0);
                        spool_throttles
                            .insert(chunk.snapshot_id.clone(), SnapshotProgressThrottle::new());
                        if !self.quiet {
                            eprintln!(
                                "{}",
                                snapshot_spool_started_log_line(&chunk.snapshot_id, target)
                            );
                        }
                    }
                    let file = files
                        .get_mut(&chunk.snapshot_id)
                        .ok_or_else(|| fail(Error::MissingSnapshotId(chunk.snapshot_id.clone())))?;
                    file.write_all(&chunk.data)
                        .await
                        .map_err(|error| fail(Error::Io(error)))?;
                    let chunk_bytes = u64::try_from(chunk.data.len()).unwrap_or(u64::MAX);
                    let received = {
                        let received = received_bytes.entry(chunk.snapshot_id.clone()).or_insert(0);
                        *received = received.saturating_add(chunk_bytes);
                        *received
                    };
                    let report_due = spool_throttles
                        .get_mut(&chunk.snapshot_id)
                        .is_some_and(|throttle| throttle.should_report(received));
                    if report_due && !self.quiet {
                        eprintln!(
                            "{}",
                            snapshot_spool_progress_log_line(&chunk.snapshot_id, target, received,)
                        );
                    }
                }
                None => {}
            }
        }
        drop(files);
        if !self.quiet {
            for snapshot_id in spools.keys() {
                if let Some(received) = received_bytes.get(snapshot_id) {
                    let target = snapshot_targets
                        .get(snapshot_id)
                        .map(String::as_str)
                        .unwrap_or(snapshot_id.as_str());
                    eprintln!(
                        "{}",
                        snapshot_spool_finished_log_line(snapshot_id, target, *received)
                    );
                }
            }
        }
        let received: BTreeSet<String> = spools.keys().cloned().collect();
        check_snapshot_set(&expected, &received).map_err(fail)?;
        let (job, names) = wire::job_from_proto(wire_job, &spools).map_err(fail)?;
        let step_count = names.len();

        let (events, receiver) =
            tokio::sync::mpsc::channel::<std::result::Result<pb::RunJobEvent, Status>>(64);
        let cakwe = self.cakwe.clone();
        let live = self.live.clone();
        let supervisor_events = events.clone();
        let job_task = tokio::spawn(async move {
            let _spool_dir = spool_dir;
            let (live_tx, _live_rx) = tokio::sync::broadcast::channel::<pb::MonitorSample>(256);
            if let Ok(mut slot) = live.lock() {
                *slot = Some(live_tx);
            }
            let mut live_guard = LiveSlotGuard::new(live.clone());
            let mut index = 0_u32;
            let event_names = Arc::new(names);
            let start_names = event_names.clone();
            let chunk_names = event_names.clone();
            let step_events = events.clone();
            let start_events = step_events.clone();
            let sample_events = events.clone();
            let chunk_events = events.clone();
            let queued_events = events.clone();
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
                .run_with(
                    &job,
                    RunOptions::new()
                        .on_step_start(move |started| {
                            let name = start_names
                                .get(
                                    usize::try_from(started.index.saturating_sub(1))
                                        .unwrap_or(usize::MAX),
                                )
                                .cloned()
                                .unwrap_or_default();
                            let mut wire_started = wire::step_started_to_proto(&started);
                            wire_started.name = name;
                            let event = pb::RunJobEvent {
                                event: Some(pb::run_job_event::Event::StepStarted(wire_started)),
                            };
                            // try_send never blocks the session thread.
                            // A full or closed channel drops the event.
                            let _sent = start_events.try_send(Ok(event));
                        })
                        .on_step(move |finished_step| {
                            index += 1;
                            let name = event_names
                                .get(usize::try_from(index - 1).unwrap_or(usize::MAX))
                                .cloned()
                                .unwrap_or_default();
                            let event = pb::RunJobEvent {
                                event: Some(pb::run_job_event::Event::StepFinished(
                                    pb::StepFinished {
                                        index,
                                        name,
                                        result: Some(wire::step_result_to_proto(
                                            &finished_step.result,
                                        )),
                                        report: finished_step
                                            .report
                                            .as_ref()
                                            .map(wire::step_report_to_proto),
                                    },
                                )),
                            };
                            let _sent = step_events.try_send(Ok(event));
                        })
                        .on_sample(move |sample| {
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
                            let _sent = sample_events.try_send(Ok(event));
                        })
                        .on_output(move |chunk| {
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
                            let _sent = chunk_events.try_send(Ok(event));
                        })
                        .on_queued(move |reason| {
                            let event = pb::RunJobEvent {
                                event: Some(pb::run_job_event::Event::Queued(
                                    wire::job_queued_to_proto(&reason),
                                )),
                            };
                            let _sent = queued_events.try_send(Ok(event));
                        })
                        .progress(progress),
                )
                .await;
            if let Ok(mut slot) = live.lock() {
                *slot = None;
            }
            live_guard.disarm();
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

        // The supervisor observes the job task handle. The supervisor
        // logs a panic and sends one coded error event to the client.
        // The stream drop handler aborts the job task and logs a
        // client disconnect before one terminal event.
        let job_abort = job_task.abort_handle();
        let _supervisor =
            spawn_job_supervisor(job_task, supervisor_events, job_image.clone(), step_count);

        Ok(Response::new(RunJobEventStream {
            inner: ReceiverStream::new(receiver),
            job_abort,
            image: job_image,
            step_count,
            finished: false,
        }))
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
        let request = request.into_inner();
        let reference = request.image;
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
            let manager = cakwe.with_progress(progress);
            let pulled = match request.platform {
                Some(platform) => match crate::convert::parse_platform(&platform) {
                    Ok(platform) => manager
                        .pull_with(
                            &reference,
                            cakwe_core::PullOptions::new().platform(platform),
                        )
                        .await
                        .map_err(Error::from),
                    Err(error) => Err(error),
                },
                None => manager.pull(&reference).await.map_err(Error::from),
            };
            let event = match pulled {
                Ok(image) => pb::PullImageEvent {
                    event: Some(pb::pull_image_event::Event::Completed(pb::ImageReply {
                        image: Some(wire::image_to_proto(&image)),
                    })),
                },
                Err(error) => pb::PullImageEvent {
                    event: Some(pb::pull_image_event::Event::Error(error_info(&error))),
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
            let archive = directory.path().join("volume.tar");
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
                .export_volume_tar_with_progress(&name, &archive, progress)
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
            objects: pruned.objects as u64,
            object_bytes: pruned.object_bytes,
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
            budget_vcpus: self.cakwe.budget_vcpus(),
            budget_memory_mib: self.cakwe.budget_memory_mib(),
            running_jobs: self.cakwe.running_jobs() as u64,
            queued_jobs: self.cakwe.queued_jobs() as u64,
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

    async fn list_base_disks(
        &self,
        _request: Request<pb::ListBaseDisksRequest>,
    ) -> std::result::Result<Response<pb::ListBaseDisksReply>, Status> {
        eprintln!("{}", rpc_log_line("list_base_disks", None));
        let disks = self
            .cakwe
            .base_disks()
            .await
            .map_err(|error| fail(Error::Core(error)))?;
        Ok(Response::new(pb::ListBaseDisksReply {
            disks: disks.iter().map(wire::base_disk_to_proto).collect(),
        }))
    }

    async fn remove_base_disk(
        &self,
        request: Request<pb::RemoveBaseDiskRequest>,
    ) -> std::result::Result<Response<pb::RemoveBaseDiskReply>, Status> {
        let key = request.into_inner().key;
        eprintln!("{}", rpc_log_line("remove_base_disk", Some(key.as_str())));
        self.cakwe
            .remove_base_disk(&key)
            .await
            .map_err(|error| fail(Error::Core(error)))?;
        Ok(Response::new(pb::RemoveBaseDiskReply { key }))
    }

    async fn prune_base_disks(
        &self,
        _request: Request<pb::PruneBaseDisksRequest>,
    ) -> std::result::Result<Response<pb::PruneBaseDisksReply>, Status> {
        eprintln!("{}", rpc_log_line("prune_base_disks", None));
        let pruned = self
            .cakwe
            .prune_base_disks()
            .await
            .map_err(|error| fail(Error::Core(error)))?;
        Ok(Response::new(pb::PruneBaseDisksReply {
            base_disks: pruned.base_disks as u64,
            base_bytes: pruned.base_bytes,
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use cakwe_proto::pb;
    use tokio_stream::StreamExt as _;

    use super::{
        LiveSlotGuard, RunJobEventStream, check_snapshot_set, fail, panic_detail, rpc_log_line,
        run_job_disconnect_log_line, run_job_panic_log_line, serve_admission_policy, server_token,
        snapshot_spool_finished_log_line, snapshot_spool_progress_log_line,
        snapshot_spool_started_log_line, spawn_job_supervisor, token_matches,
    };
    use crate::error::Error;

    /// Build one current thread runtime for one async test.
    fn test_runtime() -> Option<tokio::runtime::Runtime> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()
    }

    /// Wait until one task finishes or five seconds pass.
    ///
    /// The function returns `true` when the task finishes in time.
    async fn wait_until_finished(handle: &tokio::task::JoinHandle<()>) -> bool {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !handle.is_finished() {
            if std::time::Instant::now() >= deadline {
                return false;
            }
            tokio::task::yield_now().await;
        }
        true
    }

    #[test]
    fn serve_admission_policy_defaults_to_one_concurrent_job() {
        let args = crate::cli::ServeArgs {
            listen: std::net::SocketAddr::from(([127, 0, 0, 1], 50051)),
            no_network: false,
            token: None,
            max_vcpus: Some(4),
            max_memory_mib: Some(8192),
            max_jobs: None,
            max_queued_jobs: Some(8),
            admission_mode: Some(crate::cli::AdmissionModeArg::Wait),
        };

        let policy = serve_admission_policy(&args);

        assert_eq!(policy.max_concurrent_jobs, Some(1));
        assert_eq!(policy.max_vcpus, Some(4));
        assert_eq!(policy.max_memory_mib, Some(8192));
        assert_eq!(policy.max_queued_jobs, Some(8));
        assert_eq!(policy.mode, cakwe_core::AdmissionMode::Wait);
    }

    #[test]
    fn queue_full_maps_to_resource_exhausted_with_the_code() {
        let error = Error::Remote {
            code: "core.job_queue_full".to_owned(),
            message: "the job queue holds 2 waiting jobs".to_owned(),
        };

        let status = fail(error);

        assert_eq!(status.code(), tonic::Code::ResourceExhausted);
        let code = status
            .metadata()
            .get("x-cakwe-code")
            .and_then(|value| value.to_str().ok());
        assert_eq!(code, Some("core.job_queue_full"));
    }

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
    fn snapshot_spool_log_lines_name_the_snapshot_and_the_phase() {
        assert_eq!(
            snapshot_spool_started_log_line("snapshot-0", "/data"),
            "[cakwe] rpc run_job spooling snapshot snapshot-0 target=/data"
        );
        assert_eq!(
            snapshot_spool_progress_log_line("snapshot-0", "/data", 16_777_216),
            "[cakwe] rpc run_job spooling snapshot snapshot-0 target=/data received_bytes=16777216"
        );
        assert_eq!(
            snapshot_spool_finished_log_line("snapshot-0", "/data", 33_554_432),
            "[cakwe] rpc run_job spooled snapshot snapshot-0 target=/data received_bytes=33554432"
        );
    }

    #[test]
    fn rpc_log_line_has_the_target_when_the_caller_gives_one() {
        assert_eq!(
            rpc_log_line("get_volume", Some("build-cache")),
            "[cakwe] rpc get_volume target=build-cache"
        );
    }

    #[test]
    fn snapshot_set_matching_ids_pass() {
        let expected: std::collections::BTreeSet<String> =
            ["snapshot-0".to_owned(), "snapshot-1".to_owned()]
                .into_iter()
                .collect();
        let received = expected.clone();

        assert!(check_snapshot_set(&expected, &received).is_ok());
    }

    #[test]
    fn snapshot_set_rejects_an_unknown_id() {
        let expected: std::collections::BTreeSet<String> =
            ["snapshot-0".to_owned()].into_iter().collect();
        let received: std::collections::BTreeSet<String> =
            ["snapshot-0".to_owned(), "snapshot-9".to_owned()]
                .into_iter()
                .collect();

        let result = check_snapshot_set(&expected, &received);

        assert!(
            matches!(result, Err(Error::UnknownSnapshotId(ref id)) if id.as_str() == "snapshot-9"),
            "the unknown id must fail: {result:?}"
        );
    }

    #[test]
    fn snapshot_set_rejects_a_missing_id() {
        let expected: std::collections::BTreeSet<String> =
            ["snapshot-0".to_owned(), "snapshot-1".to_owned()]
                .into_iter()
                .collect();
        let received: std::collections::BTreeSet<String> =
            ["snapshot-0".to_owned()].into_iter().collect();

        let result = check_snapshot_set(&expected, &received);

        assert!(
            matches!(result, Err(Error::MissingSnapshotId(ref id)) if id.as_str() == "snapshot-1"),
            "the missing id must fail: {result:?}"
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

    #[test]
    fn run_job_disconnect_log_line_records_the_client_and_the_outcome() {
        assert_eq!(
            run_job_disconnect_log_line("alpine", 2),
            "[cakwe] rpc run_job client disconnected target=alpine steps=2 outcome=cancelled"
        );
    }

    #[test]
    fn run_job_panic_log_line_records_the_job_and_the_detail() {
        assert_eq!(
            run_job_panic_log_line("alpine", 2, "boom"),
            "[cakwe] rpc run_job job task panicked target=alpine steps=2 outcome=panicked detail=boom"
        );
    }

    #[test]
    fn panic_detail_removes_semicolons_and_new_lines() {
        let runtime = test_runtime();
        assert!(runtime.is_some(), "the test runtime must build");
        let Some(runtime) = runtime else { return };
        runtime.block_on(async {
            let ready = std::hint::black_box(false);
            let job = tokio::spawn(async move {
                assert!(ready, "one;two\nthree");
            });
            let joined = job.await;
            assert!(joined.is_err(), "the task must panic: {joined:?}");
            if let Err(error) = joined {
                assert_eq!(panic_detail(error), "one two three");
            }
        });
    }

    #[test]
    fn stream_drop_aborts_the_job_task_before_a_terminal_event() {
        let runtime = test_runtime();
        assert!(runtime.is_some(), "the test runtime must build");
        let Some(runtime) = runtime else { return };
        runtime.block_on(async {
            let (sender, receiver) = tokio::sync::mpsc::channel::<
                std::result::Result<pb::RunJobEvent, tonic::Status>,
            >(64);
            let job = tokio::spawn(async {
                std::future::pending::<()>().await;
            });
            let stream = RunJobEventStream {
                inner: tokio_stream::wrappers::ReceiverStream::new(receiver),
                job_abort: job.abort_handle(),
                image: "alpine".to_owned(),
                step_count: 1,
                finished: false,
            };
            drop(stream);
            assert!(
                wait_until_finished(&job).await,
                "the job task must finish after the stream drops"
            );
            assert!(
                matches!(job.await, Err(error) if error.is_cancelled()),
                "the job task must be cancelled"
            );
            drop(sender);
        });
    }

    #[test]
    fn stream_drop_after_a_terminal_event_keeps_the_job_task() {
        let runtime = test_runtime();
        assert!(runtime.is_some(), "the test runtime must build");
        let Some(runtime) = runtime else { return };
        runtime.block_on(async {
            let (sender, receiver) = tokio::sync::mpsc::channel::<
                std::result::Result<pb::RunJobEvent, tonic::Status>,
            >(64);
            let job = tokio::spawn(async {
                std::future::pending::<()>().await;
            });
            let mut stream = RunJobEventStream {
                inner: tokio_stream::wrappers::ReceiverStream::new(receiver),
                job_abort: job.abort_handle(),
                image: "alpine".to_owned(),
                step_count: 1,
                finished: false,
            };
            let event = pb::RunJobEvent {
                event: Some(pb::run_job_event::Event::JobFinished(pb::JobFinished {
                    image_id: "image-1".to_owned(),
                    exit_code: 0,
                    report: None,
                })),
            };
            let sent = sender.send(Ok(event)).await;
            assert!(sent.is_ok(), "the test event must send");
            let item = stream.next().await;
            assert!(item.is_some(), "the stream must deliver the event");
            drop(stream);
            for _index in 0..10 {
                tokio::task::yield_now().await;
            }
            assert!(
                !job.is_finished(),
                "the job task must keep the run after a terminal event"
            );
            job.abort();
            let _joined = job.await;
            drop(sender);
        });
    }

    #[test]
    fn supervisor_sends_a_coded_error_when_the_job_task_panics() {
        let runtime = test_runtime();
        assert!(runtime.is_some(), "the test runtime must build");
        let Some(runtime) = runtime else { return };
        runtime.block_on(async {
            let (sender, mut receiver) = tokio::sync::mpsc::channel::<
                std::result::Result<pb::RunJobEvent, tonic::Status>,
            >(64);
            let ready = std::hint::black_box(false);
            let job = tokio::spawn(async move {
                assert!(ready, "test panic detail");
            });
            let supervisor = spawn_job_supervisor(job, sender, "alpine".to_owned(), 1);
            assert!(
                wait_until_finished(&supervisor).await,
                "the supervisor must finish after the panic"
            );
            let received = receiver.recv().await;
            let coded = matches!(
                received,
                Some(Ok(pb::RunJobEvent {
                    event: Some(pb::run_job_event::Event::Error(ref info))
                })) if info.code == "cli.job_task_panicked"
            );
            assert!(
                coded,
                "the client must get the coded panic error: {received:?}"
            );
        });
    }

    #[test]
    fn live_slot_guard_clears_the_slot_on_drop() {
        let (sender, _receiver) = tokio::sync::broadcast::channel::<pb::MonitorSample>(1);
        let live = Arc::new(Mutex::new(Some(sender)));
        {
            let _guard = LiveSlotGuard::new(live.clone());
        }
        let cleared = matches!(live.lock(), Ok(slot) if slot.is_none());
        assert!(cleared, "the guard must clear the slot");
    }

    #[test]
    fn live_slot_guard_keeps_the_slot_when_disarmed() {
        let (sender, _receiver) = tokio::sync::broadcast::channel::<pb::MonitorSample>(1);
        let live = Arc::new(Mutex::new(Some(sender)));
        let mut guard = LiveSlotGuard::new(live.clone());
        guard.disarm();
        drop(guard);
        let kept = matches!(live.lock(), Ok(slot) if slot.is_some());
        assert!(kept, "a disarmed guard must keep the slot");
    }
}
