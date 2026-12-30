//! The `cakwe serve` server.
//!
//! The server owns one [`cakwe_core::Cakwe`]. The server runs jobs and resource
//! commands for remote clients. The server sends guest output chunks
//! during a step. The server sends one event per finished step. The
//! server sends a structured error event for a setup failure after a
//! stream starts. The bearer token travels in cleartext. Use a
//! loopback bind or a trusted network for token-protected serving.
//!
//! At startup the server removes stale cakwe-owned temporary entries
//! from the top level of the cache directory. It skips top-level symbolic
//! links. Removal of an owned directory removes its nested entries
//! without following symbolic link targets. The server assumes it is
//! the only owner of that cache directory. It logs the available cache
//! bytes at info level when the free-space check succeeds.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use crate::proto::pb;
use crate::proto::pb::cakwe_server::{Cakwe as CakweService, CakweServer};
use cakwe_core::{
    AdmissionPolicy, BootEvent, CACHE_TEMP_EXPORT_PREFIX, CACHE_TEMP_SNAPSHOT_PREFIX,
    Cakwe as CoreCakwe, CakweBuilder, CancelToken, INTERRUPT_CONFIRM_WINDOW, ImageId,
    InterruptAction, InterruptSignal, InterruptStage, Progress, ResourceError, RunOptions,
    StoreSource, VolumeName, available_space, is_cache_temp_name,
};
use cakwe_progress::ProgressThrottle;
use tokio::task::{AbortHandle, JoinError, JoinHandle};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Code, Request, Response, Status};
use tracing::{Instrument as _, Span};

use crate::cli::{Cli, ServeArgs};
use crate::error::{Error, Result};
use crate::logging;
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
/// Without `--max-jobs`, the host CPU and memory budgets alone limit
/// concurrent jobs. A job waits while the budgets are full or while
/// another job holds one of its volumes.
pub(crate) fn serve_admission_policy(args: &ServeArgs) -> AdmissionPolicy {
    let mut policy = AdmissionPolicy::new();
    if let Some(limit) = args.max_jobs {
        policy = policy.max_concurrent_jobs(limit);
    }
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
/// An idle server shuts down on the first interrupt with no warning.
/// An active server logs a warning and continues. Active work covers
/// accepted jobs, pull and export streams, and background volume
/// saves. A second interrupt within the confirmation window or a
/// terminate signal confirms shutdown, logs one cancellation event
/// when work exists, cancels each job token and volume save, and
/// stops the transport. The function waits for active job tasks
/// before it joins the volume saves. A confirmed shutdown keeps one
/// cancellation latch for late saves during job teardown.
/// After `server_started` is logged, the function emits one shutdown
/// event for a transport failure. The event carries the failure text.
/// The function returns exit code 1. The caller writes no second
/// error event.
pub(crate) async fn serve(cli: &Cli, args: &ServeArgs) -> Result<i32> {
    if cli.server.is_some() {
        return Err(Error::ConflictingServeOptions);
    }
    let token = server_token(cli.token.as_deref(), args.token.as_deref())?;
    if !args.listen.ip().is_loopback() && token.is_none() {
        return Err(Error::InsecureServerBind(args.listen.to_string()));
    }
    let auth_present = token.is_some();
    let started = Instant::now();

    let background_progress_state = Arc::new(Mutex::new(logging::ProgressLogState::new()));
    let background_progress = logging::server_progress_sink(background_progress_state, None);
    let mut builder = CakweBuilder::new();
    builder = builder.network(!args.no_network);
    builder = builder.progress(background_progress);
    builder = builder.admission_policy(serve_admission_policy(args));
    let (builder, agent_bin) = crate::configure_cakwe_builder(builder, cli)?;
    let cakwe = builder.prepare(
        StoreSource::Directory(cli.store_dir()),
        cli.cache_dir(),
        agent_bin,
    )?;
    cleanup_stale_cache_temps(&cli.cache_dir());
    let cache_available_bytes = available_space(&cli.cache_dir()).ok();
    let sync_manager = cakwe.clone();
    let work = Arc::new(ActiveWork::default());
    let job_cancels = Arc::new(JobCancels::new());
    let service = Service {
        cakwe: cakwe.clone(),
        live: Arc::new(LiveMonitors::default()),
        job_cancels: job_cancels.clone(),
        work: work.clone(),
        next_job_id: AtomicU64::new(1),
    };

    logging::emit_server_started(
        &args.listen,
        &cli.store_dir(),
        &cli.cache_dir(),
        !args.no_network,
        auth_present,
        cache_available_bytes,
    );
    if !auth_present {
        logging::emit_server_auth_disabled(&args.listen);
    }
    // The signal watcher owns one confirmation state for the serving
    // phase. An idle server shuts down on the first interrupt with no
    // warning. An active server warns on the first interrupt and stays
    // up. A confirming interrupt within the window or a terminate
    // signal logs one cancellation event when work exists, cancels the
    // active jobs and volume saves, and stops the transport. A
    // confirmed shutdown keeps its cancellation latch for late saves
    // during job teardown.
    let signal_job_cancels = job_cancels.clone();
    let signal_cakwe = cakwe.clone();
    let signal_work = work.clone();
    let signal_shutdown = Arc::new(AtomicBool::new(false));
    let task_signal_shutdown = signal_shutdown.clone();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let signal_task = tokio::spawn(async move {
        let mut state = ServerSignalState::new();
        loop {
            let signal = wait_for_shutdown_signal().await;
            if state.is_confirmed() {
                continue;
            }
            let counts = signal_work.counts();
            let saves = signal_cakwe.running_volume_saves();
            let active = ActiveWorkSnapshot::from_parts(counts, saves);
            match state.on_signal(signal, &active) {
                ServerSignalOutcome::Ignore => {}
                ServerSignalOutcome::Warn => emit_server_interrupt_warning(),
                ServerSignalOutcome::IdleShutdown => {
                    if signal_work.begin_shutdown_if_idle().is_ok() {
                        state.confirm_idle_shutdown();
                        task_signal_shutdown.store(true, Ordering::SeqCst);
                        let _sent = shutdown_tx.send(true);
                    } else {
                        emit_server_interrupt_warning();
                    }
                }
                ServerSignalOutcome::Confirm => {
                    let counts = signal_work
                        .begin_shutdown()
                        .unwrap_or_else(|| signal_work.counts());
                    let saves = signal_cakwe.running_volume_saves();
                    let snapshot = ActiveWorkSnapshot::from_parts(counts, saves);
                    task_signal_shutdown.store(true, Ordering::SeqCst);
                    if !snapshot.is_idle() {
                        logging::emit_server_shutdown_cancel(
                            snapshot.jobs,
                            snapshot.pulls,
                            snapshot.exports,
                            snapshot.volume_saves,
                        );
                        signal_job_cancels.cancel_all();
                        signal_cakwe.cancel_volume_saves();
                    }
                    let _sent = shutdown_tx.send(true);
                }
            }
        }
    });
    let shutdown_future = async move {
        let mut shutdown_rx = shutdown_rx;
        let _changed = shutdown_rx.wait_for(|stopped| *stopped).await;
    };
    let result = tonic::transport::Server::builder()
        .serve_with_shutdown(
            args.listen,
            CakweServer::with_interceptor(
                service,
                Auth {
                    token,
                    gate: Arc::new(AuthRejectionGate::default()),
                },
            ),
            shutdown_future,
        )
        .await;
    signal_task.abort();
    let _ = signal_task.await;
    // Wait for active job tasks to finish or unwind before joining the
    // volume saves. A job starts its volume syncs during teardown, so
    // this wait covers saves that start after the confirmation. The
    // wait keeps the existing cleanup grace bound, then aborts each
    // remaining job task. A confirmed shutdown uses the cancellation
    // latch for every late save and does not wait for another signal.
    let jobs_finished = tokio::time::timeout(CANCEL_GRACE, work.wait_for_jobs())
        .await
        .is_ok();
    if !jobs_finished {
        job_cancels.abort_all_on_timeout(CANCEL_GRACE);
    }
    let _sync_failure = if signal_shutdown.load(Ordering::SeqCst) {
        sync_manager.shutdown_confirmed().await
    } else {
        let (interrupt_tx, mut interrupt_rx) =
            tokio::sync::mpsc::unbounded_channel::<InterruptSignal>();
        let forward_task = tokio::spawn(async move {
            loop {
                let signal = wait_for_shutdown_signal().await;
                let _sent = interrupt_tx.send(signal);
            }
        });
        let shutdown = sync_manager.shutdown_with_signals(&mut interrupt_rx).await;
        forward_task.abort();
        let _ = forward_task.await;
        shutdown
    };
    match result {
        Ok(()) => {
            logging::emit_server_shutdown(&args.listen, started, "ok", "");
            Ok(0)
        }
        Err(error) => {
            let message = error.to_string();
            let error = Error::Transport {
                message,
                source: Some(error),
            };
            logging::emit_server_shutdown(&args.listen, started, "error", &error.to_string());
            Ok(1)
        }
    }
}

/// Remove stale cakwe-owned temporary entries from the cache directory.
///
/// The function inspects each top-level entry in the cache directory.
/// It removes directories and non-directory files whose names start with
/// one of the cakwe cache temporary prefixes. It skips every other entry.
/// A top-level symbolic link stays in place, even when its name has an
/// owned prefix. The directory removal removes nested entries without
/// following symbolic link targets. A missing cache directory is not an
/// error. A failed removal logs a warning and the cleanup continues with
/// the next entry. The function returns no error.
pub(crate) fn cleanup_stale_cache_temps(cache_dir: &Path) {
    let entries = match std::fs::read_dir(cache_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => {
            tracing::warn!(
                cache_dir = %cache_dir.display(),
                error = %error,
                "the cache temp cleanup could not list the cache directory"
            );
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                tracing::warn!(
                    cache_dir = %cache_dir.display(),
                    error = %error,
                    "the cache temp cleanup could not read one directory entry"
                );
                continue;
            }
        };
        let name = entry.file_name();
        if !is_cache_temp_name(&name) {
            continue;
        }
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(error) => {
                tracing::warn!(
                    cache_dir = %cache_dir.display(),
                    entry = %name.to_string_lossy(),
                    error = %error,
                    "the cache temp cleanup could not read one entry type"
                );
                continue;
            }
        };
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        let result = if file_type.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        if let Err(error) = result
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(
                path = %path.display(),
                error = %error,
                "a stale cache temp entry could not be removed"
            );
        }
    }
}

/// Wait for an interrupt or a terminate signal. Return the signal.
#[cfg(unix)]
pub(crate) async fn wait_for_shutdown_signal() -> InterruptSignal {
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut terminate) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => InterruptSignal::Interrupt,
                _ = terminate.recv() => InterruptSignal::Terminate,
            }
        }
        Err(_) => {
            let _result = tokio::signal::ctrl_c().await;
            InterruptSignal::Interrupt
        }
    }
}

/// Wait for an interrupt signal. Return the signal.
#[cfg(not(unix))]
pub(crate) async fn wait_for_shutdown_signal() -> InterruptSignal {
    let _result = tokio::signal::ctrl_c().await;
    InterruptSignal::Interrupt
}

/// The server bearer token check.
#[derive(Clone)]
struct Auth {
    /// The token that clients must send. `None` accepts every request.
    token: Option<String>,
    /// The gate for the rejection warnings. The value is shared by
    /// every clone of the interceptor.
    gate: Arc<AuthRejectionGate>,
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
                if let Some(suppressed) = self.gate.take(Instant::now()) {
                    logging::emit_auth_rejected(suppressed);
                }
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

/// The minimum time between `auth_rejected` warnings.
const AUTH_REJECTED_INTERVAL: Duration = Duration::from_secs(60);

/// The state of the auth rejection warning gate.
#[derive(Debug, Default)]
struct AuthRejectionGate {
    /// The gate state behind one lock.
    state: Mutex<AuthGateState>,
}

/// The mutable state of the auth rejection warning gate.
#[derive(Debug, Default)]
struct AuthGateState {
    /// The time of the last warning. The value is `None` before the
    /// first warning.
    last: Option<Instant>,
    /// The hidden rejection count since the last warning.
    suppressed: u64,
}

impl AuthRejectionGate {
    /// Decide whether one rejection warns at `now`.
    ///
    /// Return the hidden rejection count when the interval is over.
    /// The caller logs one warning with that count. Return `None`
    /// inside the interval. A suppressed call adds one to the next
    /// count.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal; a poisoned auth rejection gate must not suppress or flood warnings silently"
    )]
    fn take(&self, now: Instant) -> Option<u64> {
        let mut state = self
            .state
            .lock()
            .expect("auth rejection gate lock poisoned");
        let due = state
            .last
            .is_none_or(|last| now.duration_since(last) >= AUTH_REJECTED_INTERVAL);
        if !due {
            state.suppressed = state.suppressed.saturating_add(1);
            return None;
        }
        state.last = Some(now);
        Some(std::mem::take(&mut state.suppressed))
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

/// Convert a CLI error to a gRPC status.
///
/// A missing resource maps to `NotFound`.
/// A busy resource or a volume lock timeout maps to `FailedPrecondition`.
/// A full job queue maps to `ResourceExhausted`.
/// Every other error maps to `Unknown`.
fn fail(error: Error) -> Status {
    let code = match &error {
        Error::Core(cakwe_core::Error::Resource(
            ResourceError::ImageNotFound(_)
            | ResourceError::VolumeNotFound(_)
            | ResourceError::BaseDiskNotFound(_),
        )) => Code::NotFound,
        Error::Core(cakwe_core::Error::Resource(
            ResourceError::VolumeBusy(_)
            | ResourceError::VolumeLockTimeout { .. }
            | ResourceError::BaseDiskInUse { .. },
        )) => Code::FailedPrecondition,
        Error::Core(cakwe_core::Error::Resource(ResourceError::JobQueueFull { .. })) => {
            Code::ResourceExhausted
        }
        _ => Code::Unknown,
    };
    Status::new(code, error.to_string())
}

/// Start one unary RPC call. Return the start time and span.
///
/// The function emits the RPC start event. The caller emits the
/// finish event with the returned values.
fn begin_rpc(method: &str, target: Option<&str>) -> (Instant, Span) {
    let started = Instant::now();
    let span = logging::rpc_span(method, target.unwrap_or_default());
    logging::emit_rpc_started(method, target, Some(&span));
    (started, span)
}

/// Emit the finish event of one RPC call.
fn finish_rpc(method: &str, target: Option<&str>, span: &Span, started: Instant, outcome: &str) {
    logging::emit_rpc_finished(method, target, Some(span), started, outcome, "");
}

/// Convert a CLI error to a wire error value.
fn error_info(error: &Error) -> pb::ErrorInfo {
    pb::ErrorInfo {
        message: error.to_string(),
    }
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

/// Build the boot callback that sends boot events on the run stream.
///
/// The callback logs each boot event and sends the wire event with
/// `try_send`. A full or closed channel drops the event.
fn boot_event_callback(
    events: tokio::sync::mpsc::Sender<std::result::Result<pb::RunJobEvent, Status>>,
    parent: Span,
) -> impl FnMut(BootEvent) + Send + 'static {
    move |event| match event {
        BootEvent::Started => {
            logging::emit_boot_started(Some(&parent));
            let event = pb::RunJobEvent {
                event: Some(pb::run_job_event::Event::BootStarted(pb::BootStarted {})),
            };
            let _sent = events.try_send(Ok(event));
        }
        BootEvent::Report(report) => {
            logging::emit_boot_report(Some(&parent), &report);
            let event = pb::RunJobEvent {
                event: Some(pb::run_job_event::Event::BootReport(
                    wire::boot_report_to_proto(&report),
                )),
            };
            let _sent = events.try_send(Ok(event));
        }
        _ => {}
    }
}

/// Observe one job task and report a panic to the client.
///
/// The function sends one error event after a panic.
/// The function emits one panicked RPC finish event after a panic.
/// A cancelled task returns at once. The stream drop handler
/// already emitted the cancelled RPC finish event for that task.
fn spawn_job_supervisor(
    job: JoinHandle<()>,
    events: tokio::sync::mpsc::Sender<std::result::Result<pb::RunJobEvent, Status>>,
    image: String,
    parent: Span,
    started: Instant,
    done: Arc<AtomicBool>,
) -> JoinHandle<()> {
    let instrument_span = parent.clone();
    tokio::spawn(
        async move {
            let panic = match job.await {
                Ok(()) => {
                    done.store(true, Ordering::SeqCst);
                    return;
                }
                Err(error) if error.is_cancelled() => {
                    done.store(true, Ordering::SeqCst);
                    return;
                }
                Err(error) => error,
            };
            done.store(true, Ordering::SeqCst);
            let detail = panic_detail(panic);
            logging::emit_rpc_finished(
                "run_job",
                Some(&image),
                Some(&parent),
                started,
                "panicked",
                &detail,
            );
            let event = pb::RunJobEvent {
                event: Some(pb::run_job_event::Event::Error(error_info(
                    &Error::JobTaskPanicked,
                ))),
            };
            let sent = events.send(Ok(event)).await;
            let _sent = sent;
        }
        .instrument(instrument_span),
    )
}

/// The live monitor registry of the server service.
///
/// One entry exists per running job, keyed by server job id. A job
/// registers its sample sender when the job task starts. The job
/// removes its own entry when the run ends. Concurrent jobs never
/// share or clear each other's entry.
#[derive(Default)]
struct LiveMonitors {
    /// The sample senders by server job id.
    state: Mutex<BTreeMap<u64, LiveSender>>,
}

impl LiveMonitors {
    /// Lock the registry state.
    ///
    /// Lock poisoning is fatal. Resuming on poisoned state can send
    /// samples to a stale job entry.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal; a poisoned live monitor registry must not silently drop a job sender"
    )]
    fn lock(&self) -> MutexGuard<'_, BTreeMap<u64, LiveSender>> {
        self.state
            .lock()
            .expect("live monitor registry lock poisoned")
    }

    /// Register one job sender.
    fn register(&self, job_id: u64, sender: LiveSender) {
        let _previous = self.lock().insert(job_id, sender);
    }

    /// Remove one job sender. An unknown job id changes nothing.
    fn remove(&self, job_id: u64) {
        self.lock().remove(&job_id);
    }

    /// Return one clone of each registered sender, in job id order.
    fn senders(&self) -> Vec<LiveSender> {
        self.lock().values().cloned().collect()
    }
}

/// The kind of server work that keeps the server active.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WorkKind {
    /// An accepted job run.
    Job,
    /// A pull stream task.
    Pull,
    /// An export stream task.
    Export,
}

/// The active work counts without running volume saves.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct WorkCounts {
    /// Jobs from acceptance through task completion.
    jobs: usize,
    /// Active pull streams.
    pulls: usize,
    /// Active export streams.
    exports: usize,
}

impl WorkCounts {
    /// Return `true` when no tracked work exists.
    fn is_idle(self) -> bool {
        self.jobs == 0 && self.pulls == 0 && self.exports == 0
    }
}

/// One snapshot of all active server work.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ActiveWorkSnapshot {
    /// Jobs from acceptance through task completion.
    jobs: usize,
    /// Active pull streams.
    pulls: usize,
    /// Active export streams.
    exports: usize,
    /// Running background volume saves.
    volume_saves: usize,
}

impl ActiveWorkSnapshot {
    /// Build one snapshot from counts and the running save count.
    fn from_parts(counts: WorkCounts, volume_saves: usize) -> Self {
        Self {
            jobs: counts.jobs,
            pulls: counts.pulls,
            exports: counts.exports,
            volume_saves,
        }
    }

    /// Return `true` when no active work exists.
    fn is_idle(self) -> bool {
        self.jobs == 0 && self.pulls == 0 && self.exports == 0 && self.volume_saves == 0
    }
}

/// The active work tracker and shutdown guard of one server.
#[derive(Default)]
struct ActiveWork {
    /// The work counts and shutdown flag behind one lock.
    state: Mutex<WorkState>,
    /// Wakes the job wait when a job finishes.
    jobs_done: tokio::sync::Notify,
}

/// The mutable active work state.
#[derive(Debug, Default)]
struct WorkState {
    /// Accepted jobs from run_job acceptance through task completion.
    jobs: usize,
    /// Active pull streams.
    pulls: usize,
    /// Active export streams.
    exports: usize,
    /// The server started shutdown and accepts no new work.
    shutting_down: bool,
}

impl ActiveWork {
    /// Lock the work state.
    ///
    /// Lock poisoning is fatal. Resuming on poisoned state can lose
    /// the shutdown guard.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal; a poisoned active work guard must not accept work after shutdown"
    )]
    fn lock(&self) -> MutexGuard<'_, WorkState> {
        self.state.lock().expect("active work lock poisoned")
    }

    /// Return the current counts.
    fn counts(&self) -> WorkCounts {
        let state = self.lock();
        WorkCounts {
            jobs: state.jobs,
            pulls: state.pulls,
            exports: state.exports,
        }
    }

    /// Start one work guard of `kind`, unless shutdown started.
    fn try_acquire(self: &Arc<Self>, kind: WorkKind) -> Option<ActiveWorkGuard> {
        let mut state = self.lock();
        if state.shutting_down {
            return None;
        }
        match kind {
            WorkKind::Job => state.jobs = state.jobs.saturating_add(1),
            WorkKind::Pull => state.pulls = state.pulls.saturating_add(1),
            WorkKind::Export => state.exports = state.exports.saturating_add(1),
        }
        drop(state);
        Some(ActiveWorkGuard {
            work: Arc::clone(self),
            kind,
        })
    }

    /// Mark shutdown and return the counts at the mark, unless already set.
    fn begin_shutdown(&self) -> Option<WorkCounts> {
        let mut state = self.lock();
        if state.shutting_down {
            return None;
        }
        state.shutting_down = true;
        Some(WorkCounts {
            jobs: state.jobs,
            pulls: state.pulls,
            exports: state.exports,
        })
    }

    /// Mark shutdown only when no tracked work exists.
    fn begin_shutdown_if_idle(&self) -> std::result::Result<WorkCounts, WorkCounts> {
        let mut state = self.lock();
        if state.shutting_down {
            return Err(WorkCounts {
                jobs: state.jobs,
                pulls: state.pulls,
                exports: state.exports,
            });
        }
        let counts = WorkCounts {
            jobs: state.jobs,
            pulls: state.pulls,
            exports: state.exports,
        };
        if !counts.is_idle() {
            return Err(counts);
        }
        state.shutting_down = true;
        Ok(counts)
    }

    /// Wait until no accepted job task remains active.
    async fn wait_for_jobs(&self) {
        loop {
            let notified = self.jobs_done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.lock().jobs == 0 {
                return;
            }
            notified.await;
        }
    }
}

/// One active work guard. Drop releases the count.
struct ActiveWorkGuard {
    /// The tracker that owns the count.
    work: Arc<ActiveWork>,
    /// The count held by this guard.
    kind: WorkKind,
}

impl Drop for ActiveWorkGuard {
    fn drop(&mut self) {
        let mut state = self.work.lock();
        match self.kind {
            WorkKind::Job => state.jobs = state.jobs.saturating_sub(1),
            WorkKind::Pull => state.pulls = state.pulls.saturating_sub(1),
            WorkKind::Export => state.exports = state.exports.saturating_sub(1),
        }
        let job_finished = self.kind == WorkKind::Job;
        drop(state);
        if job_finished {
            self.work.jobs_done.notify_waiters();
        }
    }
}

/// The outcome of one server signal decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ServerSignalOutcome {
    /// The server already confirmed shutdown.
    Ignore,
    /// Warn and keep serving.
    Warn,
    /// No active work exists, so shut down with no warning.
    IdleShutdown,
    /// Confirm shutdown.
    Confirm,
}

/// The server signal stage across the serving phase.
#[derive(Debug, Default)]
struct ServerSignalState {
    /// The shared confirm window state.
    stage: InterruptStage,
    /// The server confirmed shutdown.
    confirmed: bool,
}

impl ServerSignalState {
    /// Create a signal state with no signal yet.
    fn new() -> Self {
        Self::default()
    }

    /// Return `true` when shutdown is confirmed.
    fn is_confirmed(&self) -> bool {
        self.confirmed
    }

    /// Record that the idle shutdown guard succeeded.
    fn confirm_idle_shutdown(&mut self) {
        self.confirmed = true;
    }

    /// Apply one signal at the current time.
    fn on_signal(
        &mut self,
        signal: InterruptSignal,
        active: &ActiveWorkSnapshot,
    ) -> ServerSignalOutcome {
        self.on_signal_at(signal, active, Instant::now())
    }

    /// Apply one signal at `now`.
    fn on_signal_at(
        &mut self,
        signal: InterruptSignal,
        active: &ActiveWorkSnapshot,
        now: Instant,
    ) -> ServerSignalOutcome {
        if self.confirmed {
            return ServerSignalOutcome::Ignore;
        }
        match self.stage.on_signal_at(signal, now) {
            InterruptAction::Warn if active.is_idle() => ServerSignalOutcome::IdleShutdown,
            InterruptAction::Warn => ServerSignalOutcome::Warn,
            InterruptAction::Confirm => {
                self.confirmed = true;
                ServerSignalOutcome::Confirm
            }
            // `InterruptAction` is non-exhaustive. A future action has
            // no handling here yet, so the server keeps running.
            _ => ServerSignalOutcome::Ignore,
        }
    }
}

/// Emit the server interrupt warning.
fn emit_server_interrupt_warning() {
    let window_seconds = INTERRUPT_CONFIRM_WINDOW.as_secs();
    tracing::warn!(
        interrupt = true,
        interrupt_window_seconds = window_seconds,
        "interrupt received, press Ctrl+C again within {window_seconds}s to stop the server"
    );
}

/// One registered running job.
struct JobEntry {
    /// The cancel token of the job.
    cancel: CancelToken,
    /// The abort handle of the job task, once spawned.
    abort: Option<AbortHandle>,
    /// The job image reference for timeout logs.
    image: String,
    /// The job span for timeout logs.
    span: Span,
}

/// The cancel tokens of the running jobs, by server job id.
///
/// A job registers its token after acceptance. The job task removes
/// its entry when the task ends, after teardown finishes. The shutdown
/// watcher cancels each registered token on the confirming interrupt.
struct JobCancels {
    /// The running job entries by server job id.
    state: Mutex<HashMap<u64, JobEntry>>,
    /// Shutdown confirmation cancels each token registered later.
    shutting_down: AtomicBool,
}

impl JobCancels {
    /// Create an empty registry.
    fn new() -> Self {
        Self {
            state: Mutex::new(HashMap::new()),
            shutting_down: AtomicBool::new(false),
        }
    }

    /// Lock the registry state.
    ///
    /// Lock poisoning is fatal. Resuming on poisoned state can
    /// lose a job cancel token.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal; a poisoned job cancel registry must not drop a job token silently"
    )]
    fn lock(&self) -> MutexGuard<'_, HashMap<u64, JobEntry>> {
        self.state
            .lock()
            .expect("job cancel registry lock poisoned")
    }

    /// Register one job cancel token and its log fields.
    ///
    /// A token registered after shutdown confirmation is cancelled at
    /// once. The registry lock keeps the latch check and the insert
    /// atomic against [`Self::cancel_all`].
    fn register(&self, job_id: u64, token: CancelToken, image: String, span: Span) {
        let mut state = self.lock();
        if self.shutting_down.load(Ordering::SeqCst) {
            token.cancel();
        }
        let _previous = state.insert(
            job_id,
            JobEntry {
                cancel: token,
                abort: None,
                image,
                span,
            },
        );
    }

    /// Store the abort handle of one registered job.
    fn set_abort(&self, job_id: u64, abort: AbortHandle) {
        let mut state = self.lock();
        if let Some(entry) = state.get_mut(&job_id) {
            if self.shutting_down.load(Ordering::SeqCst) {
                entry.cancel.cancel();
            }
            entry.abort = Some(abort);
        }
    }

    /// Remove one job entry. An unknown job id changes nothing.
    fn remove(&self, job_id: u64) {
        self.lock().remove(&job_id);
    }

    /// Cancel each registered job token and latch future registrations.
    fn cancel_all(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        for entry in self.lock().values() {
            entry.cancel.cancel();
        }
    }

    /// Log a cleanup timeout for each active job and abort its task.
    fn abort_all_on_timeout(&self, grace: Duration) {
        let targets: Vec<(Span, String, Option<AbortHandle>)> = self
            .lock()
            .values()
            .map(|entry| (entry.span.clone(), entry.image.clone(), entry.abort.clone()))
            .collect();
        for (span, image, abort) in targets {
            logging::emit_job_cleanup_timeout(Some(&span), &image, grace.as_secs());
            if let Some(abort) = abort {
                abort.abort();
            }
        }
    }
}

/// Remove one job registry entry when the job task ends.
struct JobCancelGuard {
    /// The registry that holds the entry.
    cancels: Arc<JobCancels>,
    /// The server job id of the entry.
    job_id: u64,
}

impl Drop for JobCancelGuard {
    fn drop(&mut self) {
        self.cancels.remove(self.job_id);
    }
}

/// Clear one live monitor entry on drop.
///
/// The guard clears only its own job entry. A normal job removes the
/// entry and then disarms the guard. An abort or a panic drops the
/// guard while the guard is armed.
struct LiveMonitorGuard {
    /// The live monitor registry of the server service.
    monitors: Arc<LiveMonitors>,
    /// The server job id of the guarded entry.
    job_id: u64,
    /// The guard clears the entry on drop only while this value is `true`.
    armed: bool,
}

impl LiveMonitorGuard {
    /// Create one armed guard for one live monitor entry.
    fn new(monitors: Arc<LiveMonitors>, job_id: u64) -> Self {
        Self {
            monitors,
            job_id,
            armed: true,
        }
    }

    /// Disarm the guard. Drop then keeps the entry.
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for LiveMonitorGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // Keep the early return on poison. A panic in drop during
        // unwind aborts the process. A stale entry collects no new
        // samples, and its closed sender ends each watcher.
        if let Ok(mut state) = self.monitors.state.lock() {
            state.remove(&self.job_id);
        }
    }
}

/// How long a disconnected job may take to unwind on its own.
///
/// The cancel flag stops the guest step at once. The session then
/// unmounts under the agent timeout and stops the VM under the
/// shutdown timeout. One minute covers that cleanup with margin.
/// Past the bound the grace watcher aborts the job task.
const CANCEL_GRACE: Duration = Duration::from_secs(60);

/// Abort one job task when its cleanup outlives [`CANCEL_GRACE`].
///
/// The watcher does nothing when the supervisor marked the job
/// done within the grace bound.
fn spawn_cancel_grace(abort: AbortHandle, done: Arc<AtomicBool>, span: Span, image: String) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    handle.spawn(async move {
        tokio::time::sleep(CANCEL_GRACE).await;
        if done.load(Ordering::SeqCst) {
            return;
        }
        logging::emit_job_cleanup_timeout(Some(&span), &image, CANCEL_GRACE.as_secs());
        abort.abort();
    });
}

/// The response stream for one run job.
///
/// Drop sets the job cancel flag when the client disconnects
/// before a terminal event, so the blocking session kills the
/// guest step and unwinds on its own thread. The drop handler
/// emits one cancelled RPC event. A grace watcher aborts the
/// job task when the unwind outlives [`CANCEL_GRACE`].
struct RunJobEventStream {
    /// The inner event stream from the job task channel.
    inner: ReceiverStream<std::result::Result<pb::RunJobEvent, Status>>,
    /// The abort handle of the job task, for the grace watcher.
    job_abort: AbortHandle,
    /// The cancel token of the job task, shared with the run options.
    cancel: CancelToken,
    /// The done flag the supervisor sets when the job task ends.
    job_done: Arc<AtomicBool>,
    /// The job image reference for the disconnect event.
    image: String,
    /// The stream delivered one terminal event or ended.
    finished: bool,
    /// The run span for the disconnect event parent.
    span: Span,
    /// The handler start time for the RPC duration.
    started: Instant,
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
        logging::emit_rpc_finished(
            "run_job",
            Some(&self.image),
            Some(&self.span),
            self.started,
            "cancelled",
            "",
        );
        self.cancel.cancel();
        spawn_cancel_grace(
            self.job_abort.clone(),
            self.job_done.clone(),
            self.span.clone(),
            self.image.clone(),
        );
    }
}

/// Check that a received snapshot id set matches the job exactly.
///
/// An id in `received` without a mount in `expected` is an unknown id
/// error. An id in `expected` without received data is a missing id
/// error. Both errors name the offending id.
pub(crate) fn validate_snapshot_set(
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

/// Convert one bundled payload record to the proto record.
///
/// The function is the single server boundary for the kind enum. An
/// explicit payload sends an empty version text.
fn bundled_to_proto(entry: &crate::version::BundledVersionInfo<'_>) -> pb::BundledPayloadInfo {
    let (version, detail) = match entry.provenance {
        crate::version::Provenance::Pinned { version, detail } => (
            version.to_owned(),
            detail.map(str::to_owned).unwrap_or_default(),
        ),
        crate::version::Provenance::Explicit { detail } => (String::new(), detail.to_owned()),
    };
    pb::BundledPayloadInfo {
        kind: match entry.kind {
            crate::version::BundledKind::Libkrunfw => pb::BundledKind::Libkrunfw as i32,
            crate::version::BundledKind::Kernel => pb::BundledKind::Kernel as i32,
            crate::version::BundledKind::QemuUser => pb::BundledKind::QemuUser as i32,
            crate::version::BundledKind::Gvproxy => pb::BundledKind::Gvproxy as i32,
        },
        target: entry.target.map(str::to_owned).unwrap_or_default(),
        version,
        detail,
        license: entry.license.to_owned(),
    }
}

/// The broadcast sender for realtime monitor samples.
type LiveSender = tokio::sync::broadcast::Sender<pb::MonitorSample>;

/// The server service. The service owns one manager for every request.
struct Service {
    /// The job manager that runs the jobs.
    cakwe: CoreCakwe,
    /// The live monitor registry. One entry exists per running job.
    live: Arc<LiveMonitors>,
    /// The cancel tokens of the running jobs, by server job id.
    job_cancels: Arc<JobCancels>,
    /// The active work tracker and shutdown guard.
    work: Arc<ActiveWork>,
    /// The next server job identifier for span fields.
    next_job_id: AtomicU64,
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
        let started = Instant::now();
        logging::emit_rpc_started("get_server_info", None, None);
        let reply = pb::ServerInfoReply {
            api_version: "cakwe.v1".to_owned(),
            version: crate::version::VERSION.to_owned(),
            bundled: crate::version::list()
                .iter()
                .map(bundled_to_proto)
                .collect(),
            platform: crate::version::format_platform(),
            cache_available_bytes: available_space(self.cakwe.cache_dir()).ok(),
        };
        logging::emit_rpc_finished("get_server_info", None, None, started, "ok", "");
        Ok(Response::new(reply))
    }

    async fn run_job(
        &self,
        request: Request<tonic::Streaming<pb::RunJobMessage>>,
    ) -> std::result::Result<Response<Self::RunJobStream>, Status> {
        let started = Instant::now();
        let job_guard = match self.work.try_acquire(WorkKind::Job) {
            Some(guard) => guard,
            None => {
                logging::emit_rpc_started("run_job", None, None);
                logging::emit_rpc_finished("run_job", None, None, started, "error", "");
                return Err(Status::unavailable(
                    "the server is shutting down. Retry after the server restarts.",
                ));
            }
        };
        let mut stream = request.into_inner();
        let first = match stream.next().await {
            Some(Ok(message)) => message,
            Some(Err(status)) => {
                logging::emit_rpc_started("run_job", None, None);
                logging::emit_rpc_finished("run_job", None, None, started, "error", "");
                return Err(status);
            }
            None => {
                let error = Error::Transport {
                    message: "the job stream is empty. Send the job first.".to_owned(),
                    source: None,
                };
                logging::emit_rpc_started("run_job", None, None);
                logging::emit_rpc_finished("run_job", None, None, started, "error", "");
                return Err(fail(error));
            }
        };
        let wire_job = match first.message {
            Some(pb::run_job_message::Message::Job(job)) => job,
            Some(pb::run_job_message::Message::Snapshot(_)) => {
                let status = Status::invalid_argument(
                    "the first job message carries snapshot data instead of the job. \
                     Send the job first.",
                );
                logging::emit_rpc_started("run_job", None, None);
                logging::emit_rpc_finished("run_job", None, None, started, "error", "");
                return Err(status);
            }
            None => {
                let error = Error::Transport {
                    message: "the first job message is empty. Send the job first.".to_owned(),
                    source: None,
                };
                logging::emit_rpc_started("run_job", None, None);
                logging::emit_rpc_finished("run_job", None, None, started, "error", "");
                return Err(fail(error));
            }
        };
        let job_image = wire_job.image.clone();
        let job_id = self.next_job_id.fetch_add(1, Ordering::Relaxed);
        let span = logging::run_job_span(
            job_id,
            &job_image,
            u64::try_from(wire_job.steps.len()).unwrap_or(u64::MAX),
        );
        logging::emit_rpc_started("run_job", Some(&job_image), Some(&span));

        let expected: BTreeSet<String> = wire_job
            .snapshots
            .iter()
            .map(|mount| mount.snapshot_id.clone())
            .collect();
        if expected.contains("") {
            let error = Error::UnknownSnapshotId(String::new());
            logging::emit_rpc_finished(
                "run_job",
                Some(&job_image),
                Some(&span),
                started,
                "error",
                "",
            );
            return Err(fail(error));
        }

        // Spool each snapshot tar stream to one temp file. The tempdir
        // lives in the spawned job task. Cleanup runs on completion,
        // on error, and on drop. No snapshot bytes enter the store.
        // The server never reads a host path from the wire.
        // Admission runs inside `run_with` after the spool.
        // The spool therefore happens before the host queue applies.
        // Core admission stays authoritative for the run itself.
        let spool_dir = match tempfile::Builder::new()
            .prefix(CACHE_TEMP_SNAPSHOT_PREFIX)
            .tempdir_in(self.cakwe.cache_dir())
        {
            Ok(directory) => directory,
            Err(source) => {
                let error = Error::SnapshotSpoolWrite {
                    path: self.cakwe.cache_dir().to_path_buf(),
                    source,
                };
                logging::emit_rpc_finished(
                    "run_job",
                    Some(&job_image),
                    Some(&span),
                    started,
                    "error",
                    &error.to_string(),
                );
                return Err(fail(error));
            }
        };
        let snapshot_targets: HashMap<String, String> = wire_job
            .snapshots
            .iter()
            .map(|mount| (mount.snapshot_id.clone(), mount.path.clone()))
            .collect();
        let mut files: HashMap<String, tokio::fs::File> = HashMap::new();
        let mut spools: BTreeMap<String, std::path::PathBuf> = BTreeMap::new();
        let mut received_bytes: HashMap<String, u64> = HashMap::new();
        let mut spool_throttles: HashMap<String, ProgressThrottle> = HashMap::new();
        while let Some(item) = stream.next().await {
            let message = match item {
                Ok(message) => message,
                Err(status) => {
                    logging::emit_rpc_finished(
                        "run_job",
                        Some(&job_image),
                        Some(&span),
                        started,
                        "error",
                        "",
                    );
                    return Err(status);
                }
            };
            match message.message {
                Some(pb::run_job_message::Message::Job(_)) => {
                    let error = Error::Transport {
                        message: "the job stream has a second job message. \
                                  Send one job message first."
                            .to_owned(),
                        source: None,
                    };
                    logging::emit_rpc_finished(
                        "run_job",
                        Some(&job_image),
                        Some(&span),
                        started,
                        "error",
                        "",
                    );
                    return Err(fail(error));
                }
                Some(pb::run_job_message::Message::Snapshot(chunk)) => {
                    if !expected.contains(&chunk.snapshot_id) {
                        let error = Error::UnknownSnapshotId(chunk.snapshot_id);
                        logging::emit_rpc_finished(
                            "run_job",
                            Some(&job_image),
                            Some(&span),
                            started,
                            "error",
                            "",
                        );
                        return Err(fail(error));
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
                        let file = match tokio::fs::File::create(&path).await {
                            Ok(file) => file,
                            Err(source) => {
                                let error = Error::SnapshotSpoolWrite {
                                    path: path.clone(),
                                    source,
                                };
                                logging::emit_rpc_finished(
                                    "run_job",
                                    Some(&job_image),
                                    Some(&span),
                                    started,
                                    "error",
                                    &error.to_string(),
                                );
                                return Err(fail(error));
                            }
                        };
                        spools.insert(chunk.snapshot_id.clone(), path);
                        files.insert(chunk.snapshot_id.clone(), file);
                        received_bytes.insert(chunk.snapshot_id.clone(), 0);
                        spool_throttles.insert(chunk.snapshot_id.clone(), ProgressThrottle::new());
                        logging::emit_snapshot_receive_started(
                            Some(&span),
                            &chunk.snapshot_id,
                            target,
                        );
                    }
                    let file = match files.get_mut(&chunk.snapshot_id) {
                        Some(file) => file,
                        None => {
                            let error = Error::MissingSnapshotId(chunk.snapshot_id.clone());
                            logging::emit_rpc_finished(
                                "run_job",
                                Some(&job_image),
                                Some(&span),
                                started,
                                "error",
                                "",
                            );
                            return Err(fail(error));
                        }
                    };
                    let spool_path = spools.get(&chunk.snapshot_id).cloned();
                    if let Err(source) = file.write_all(&chunk.data).await {
                        let error = match spool_path {
                            Some(path) => Error::SnapshotSpoolWrite { path, source },
                            None => Error::Io(source),
                        };
                        logging::emit_rpc_finished(
                            "run_job",
                            Some(&job_image),
                            Some(&span),
                            started,
                            "error",
                            &error.to_string(),
                        );
                        return Err(fail(error));
                    }
                    let chunk_bytes = u64::try_from(chunk.data.len()).unwrap_or(u64::MAX);
                    let received = {
                        let received = received_bytes.entry(chunk.snapshot_id.clone()).or_insert(0);
                        *received = received.saturating_add(chunk_bytes);
                        *received
                    };
                    let report_due = spool_throttles
                        .get_mut(&chunk.snapshot_id)
                        .is_some_and(|throttle| throttle.should_report(received));
                    if report_due {
                        logging::emit_snapshot_receive_progress(
                            Some(&span),
                            &chunk.snapshot_id,
                            target,
                            received,
                        );
                    }
                }
                None => {}
            }
        }
        drop(files);
        for snapshot_id in spools.keys() {
            if let Some(received) = received_bytes.get(snapshot_id) {
                let target = snapshot_targets
                    .get(snapshot_id)
                    .map(String::as_str)
                    .unwrap_or(snapshot_id.as_str());
                logging::emit_snapshot_receive_finished(
                    Some(&span),
                    snapshot_id,
                    target,
                    *received,
                );
            }
        }
        let received: BTreeSet<String> = spools.keys().cloned().collect();
        if let Err(error) = validate_snapshot_set(&expected, &received) {
            logging::emit_rpc_finished(
                "run_job",
                Some(&job_image),
                Some(&span),
                started,
                "error",
                "",
            );
            return Err(fail(error));
        }
        let (mut job, names) = match wire::job_from_proto(wire_job, &spools) {
            Ok(job) => job,
            Err(error) => {
                logging::emit_rpc_finished(
                    "run_job",
                    Some(&job_image),
                    Some(&span),
                    started,
                    "error",
                    "",
                );
                return Err(fail(error));
            }
        };
        job.resources.vcpus =
            match crate::convert::resolve_vcpus(job.resources.vcpus, self.cakwe.budget_vcpus()) {
                Ok(vcpus) => vcpus,
                Err(error) => {
                    logging::emit_rpc_finished(
                        "run_job",
                        Some(&job_image),
                        Some(&span),
                        started,
                        "error",
                        "",
                    );
                    return Err(fail(error));
                }
            };
        if let Err(error) =
            crate::ensure_job_payloads(&job, self.cakwe.cache_dir(), self.cakwe.network_enabled())
        {
            logging::emit_rpc_finished(
                "run_job",
                Some(&job_image),
                Some(&span),
                started,
                "error",
                "",
            );
            return Err(fail(error));
        }
        let (events, receiver) =
            tokio::sync::mpsc::channel::<std::result::Result<pb::RunJobEvent, Status>>(64);
        let cakwe = self.cakwe.clone();
        let live = self.live.clone();
        let supervisor_events = events.clone();
        let task_span = span.clone();
        let inner_span = span.clone();
        let task_image = job_image.clone();
        let task_started = started;
        let progress_log_state = Arc::new(Mutex::new(logging::ProgressLogState::new()));
        let cancel = CancelToken::new();
        self.job_cancels
            .register(job_id, cancel.clone(), job_image.clone(), span.clone());
        let cancel_guard = JobCancelGuard {
            cancels: self.job_cancels.clone(),
            job_id,
        };
        let job_cancel = cancel.clone();
        let job_done = Arc::new(AtomicBool::new(false));
        let job_task = tokio::spawn(
            async move {
                let _spool_dir = spool_dir;
                let _job_guard = job_guard;
                let _cancel_guard = cancel_guard;
                let (live_tx, _live_rx) = tokio::sync::broadcast::channel::<pb::MonitorSample>(256);
                live.register(job_id, live_tx.clone());
                let mut live_guard = LiveMonitorGuard::new(live.clone(), job_id);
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
                let boot_events = events.clone();
                let progress_span = inner_span.clone();
                let progress_state = progress_log_state.clone();
                let total_steps = u32::try_from(job.steps.len()).unwrap_or(u32::MAX);
                let finished_sent = Arc::new(AtomicBool::new(false));
                let finish_events = step_events.clone();
                let early_finished_sent = finished_sent.clone();
                let progress = Progress::from_closure(move |event| {
                    let wire_event = pb::RunJobEvent {
                        event: Some(pb::run_job_event::Event::Progress(wire::progress_to_proto(
                            event,
                        ))),
                    };
                    let _sent = progress_events.try_send(Ok(wire_event));
                    logging::emit_server_progress(&progress_state, event, Some(&progress_span));
                });
                let start_span = inner_span.clone();
                let step_span = inner_span.clone();
                let output_span = inner_span.clone();
                let queued_span = inner_span.clone();
                let boot_span = inner_span.clone();
                let result = cakwe
                    .run_with(&job, {
                        let mut options = RunOptions::new();
                        options = options.on_boot(boot_event_callback(boot_events, boot_span));
                        options = options.on_step_start(move |started| {
                            let name = start_names
                                .get(
                                    usize::try_from(started.index.saturating_sub(1))
                                        .unwrap_or(usize::MAX),
                                )
                                .cloned()
                                .unwrap_or_default();
                            logging::emit_step_started(Some(&start_span), started.index, &name);
                            let mut wire_started = wire::step_started_to_proto(&started);
                            wire_started.name = name;
                            let event = pb::RunJobEvent {
                                event: Some(pb::run_job_event::Event::StepStarted(wire_started)),
                            };
                            // try_send never blocks the session thread.
                            // A full or closed channel drops the event.
                            let _sent = start_events.try_send(Ok(event));
                        });
                        options = options.on_step(move |finished_step| {
                            index += 1;
                            let name = event_names
                                .get(usize::try_from(index - 1).unwrap_or(usize::MAX))
                                .cloned()
                                .unwrap_or_default();
                            logging::emit_step_finished(
                                Some(&step_span),
                                index,
                                &name,
                                finished_step.result.timed_out,
                                finished_step.result.code,
                                finished_step.result.stdout_truncated
                                    || finished_step.result.stderr_truncated,
                                u64::try_from(finished_step.result.stdout.len())
                                    .unwrap_or(u64::MAX),
                                u64::try_from(finished_step.result.stderr.len())
                                    .unwrap_or(u64::MAX),
                            );
                            if let Some(report) = finished_step.report.as_ref() {
                                logging::emit_step_report(Some(&step_span), index, &name, report);
                            }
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
                            // Send the finished event as soon as the
                            // final step reports. The core return waits
                            // for session teardown and volume saves. Large
                            // volumes make that wait long. The client
                            // exits on the finished event while teardown
                            // continues in this task. A failed step ends
                            // the step loop in core, so it also sends.
                            let step_failed = !finished_step.result.success();
                            if index == total_steps || step_failed {
                                let exit_code = if step_failed {
                                    if finished_step.result.timed_out {
                                        wire::TIMEOUT_EXIT_CODE
                                    } else {
                                        finished_step.result.code
                                    }
                                } else {
                                    0
                                };
                                let finished_event = pb::RunJobEvent {
                                    event: Some(pb::run_job_event::Event::JobFinished(
                                        pb::JobFinished {
                                            image_id: String::new(),
                                            exit_code,
                                            report: None,
                                        },
                                    )),
                                };
                                if !early_finished_sent.swap(true, Ordering::SeqCst)
                                    && finish_events.try_send(Ok(finished_event)).is_err()
                                {
                                    early_finished_sent.store(false, Ordering::SeqCst);
                                }
                            }
                        });
                        options = options.on_sample(move |sample| {
                            let proto_sample = wire::monitor_sample_to_proto(&sample, Some(job_id));
                            // A send with no watcher fails. The run
                            // stream event below still carries the sample.
                            let _live_sent = live_tx.send(proto_sample.clone());
                            let event = pb::RunJobEvent {
                                event: Some(pb::run_job_event::Event::MonitorSample(proto_sample)),
                            };
                            let _sent = sample_events.try_send(Ok(event));
                        });
                        options = options.on_output(move |chunk| {
                            let name = chunk
                                .index
                                .checked_sub(1)
                                .and_then(|index| {
                                    chunk_names.get(usize::try_from(index).unwrap_or(usize::MAX))
                                })
                                .cloned()
                                .unwrap_or_default();
                            let stream_name = match chunk.stream {
                                cakwe_core::OutputStream::Stdout => "stdout",
                                cakwe_core::OutputStream::Stderr => "stderr",
                                _ => "unknown",
                            };
                            logging::emit_step_output(
                                Some(&output_span),
                                chunk.index,
                                stream_name,
                                u64::try_from(chunk.data.len()).unwrap_or(u64::MAX),
                            );
                            let event = pb::RunJobEvent {
                                event: Some(pb::run_job_event::Event::StepOutputChunk(
                                    wire::step_output_chunk_into_proto(chunk, &name),
                                )),
                            };
                            let _sent = chunk_events.try_send(Ok(event));
                        });
                        options = options.on_queued(move |notice| {
                            let waited_millis =
                                u64::try_from(notice.waited.as_millis()).unwrap_or(u64::MAX);
                            logging::emit_job_queued(
                                Some(&queued_span),
                                &wire::queued_reason_text(&notice.reason),
                                notice.position,
                                waited_millis,
                            );
                            let event = pb::RunJobEvent {
                                event: Some(pb::run_job_event::Event::Queued(
                                    wire::job_queued_to_proto(&notice),
                                )),
                            };
                            let _sent = queued_events.try_send(Ok(event));
                        });
                        options = options.cancel_token(job_cancel);
                        options = options.progress(progress);
                        options
                    })
                    .await;
                live.remove(job_id);
                live_guard.disarm();
                let event = match result {
                    Ok(outcome) => {
                        let exit_code = wire::job_exit_code(&outcome);
                        let duration_ms = outcome.job_report.as_ref().map_or(0, |report| {
                            u64::try_from(report.time_taken.as_millis()).unwrap_or(u64::MAX)
                        });
                        logging::emit_job_finished(
                            Some(&inner_span),
                            i64::from(exit_code),
                            u64::try_from(outcome.steps.len()).unwrap_or(u64::MAX),
                            duration_ms,
                        );
                        if let Some(report) = outcome.job_report.as_ref() {
                            logging::emit_job_report(Some(&inner_span), report);
                        }
                        logging::emit_rpc_finished(
                            "run_job",
                            Some(&task_image),
                            Some(&inner_span),
                            task_started,
                            "ok",
                            "",
                        );
                        pb::RunJobEvent {
                            event: Some(pb::run_job_event::Event::JobFinished(pb::JobFinished {
                                image_id: outcome.image_id.as_str().to_owned(),
                                exit_code,
                                report: outcome.job_report.as_ref().map(wire::job_report_to_proto),
                            })),
                        }
                    }
                    Err(cakwe_core::Error::Cancelled) => {
                        // The cancellation event does not depend on a
                        // client stream drop. The cleanup line records
                        // that teardown finished.
                        logging::emit_job_cancelled(Some(&inner_span), &task_image);
                        logging::emit_job_cleanup_finished(Some(&inner_span));
                        let error = Error::Core(cakwe_core::Error::Cancelled);
                        pb::RunJobEvent {
                            event: Some(pb::run_job_event::Event::Error(error_info(&error))),
                        }
                    }
                    Err(error) => {
                        let error = Error::Core(error);
                        logging::emit_rpc_finished(
                            "run_job",
                            Some(&task_image),
                            Some(&inner_span),
                            task_started,
                            "error",
                            &error.to_string(),
                        );
                        pb::RunJobEvent {
                            event: Some(pb::run_job_event::Event::Error(error_info(&error))),
                        }
                    }
                };
                // An early finished event from the step sink already
                // closed the client side. A teardown error after that
                // event reaches only the server rpc log line. The
                // client keeps the step exit code from the early event.
                if !finished_sent.swap(true, Ordering::SeqCst) {
                    let _sent = events.send(Ok(event)).await;
                }
            }
            .instrument(task_span),
        );

        // The supervisor observes the job task handle. The supervisor
        // emits a panic event and sends one error event.
        // The stream drop handler sets the cancel flag and emits a
        // cancelled event. The grace watcher aborts the job task
        // when its cleanup outlives the grace bound.
        let job_abort = job_task.abort_handle();
        self.job_cancels.set_abort(job_id, job_abort.clone());
        let _supervisor = spawn_job_supervisor(
            job_task,
            supervisor_events,
            job_image.clone(),
            span.clone(),
            started,
            job_done.clone(),
        );

        Ok(Response::new(RunJobEventStream {
            inner: ReceiverStream::new(receiver),
            job_abort,
            cancel,
            job_done,
            image: job_image,
            finished: false,
            span,
            started,
        }))
    }

    /// Stream monitor samples from the running jobs.
    ///
    /// Samples come from jobs running when the stream opens.
    /// Reconnect to include jobs that start later.
    async fn watch_monitor(
        &self,
        _request: Request<pb::WatchMonitorRequest>,
    ) -> std::result::Result<Response<Self::WatchMonitorStream>, Status> {
        let started = Instant::now();
        let span = logging::rpc_span("watch_monitor", "");
        logging::emit_rpc_started("watch_monitor", None, Some(&span));
        let senders = self.live.senders();
        let (events, receiver) =
            tokio::sync::mpsc::channel::<std::result::Result<pb::MonitorSample, Status>>(64);
        if senders.is_empty() {
            logging::emit_rpc_finished("watch_monitor", None, Some(&span), started, "ok", "");
        } else {
            // One forwarder task per running job. Each sample carries
            // its job id. The last forwarder to end emits the finish
            // event. The channel closes when each forwarder drops its
            // sender clone.
            let remaining = Arc::new(AtomicUsize::new(senders.len()));
            let cancelled = Arc::new(AtomicBool::new(false));
            for sender in senders {
                let mut samples = sender.subscribe();
                let events = events.clone();
                let task_span = span.clone();
                let forward_span = span.clone();
                let remaining = Arc::clone(&remaining);
                let cancelled = Arc::clone(&cancelled);
                tokio::spawn(
                    async move {
                        loop {
                            match samples.recv().await {
                                Ok(sample) => {
                                    if events.send(Ok(sample)).await.is_err() {
                                        cancelled.store(true, Ordering::SeqCst);
                                        break;
                                    }
                                }
                                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                            }
                        }
                        if remaining.fetch_sub(1, Ordering::SeqCst) == 1 {
                            let outcome = if cancelled.load(Ordering::SeqCst) {
                                "cancelled"
                            } else {
                                "ok"
                            };
                            logging::emit_rpc_finished(
                                "watch_monitor",
                                None,
                                Some(&forward_span),
                                started,
                                outcome,
                                "",
                            );
                        }
                    }
                    .instrument(task_span),
                );
            }
            drop(events);
        }
        Ok(Response::new(ReceiverStream::new(receiver)))
    }

    async fn pull_image(
        &self,
        request: Request<pb::PullImageRequest>,
    ) -> std::result::Result<Response<Self::PullImageStream>, Status> {
        let request = request.into_inner();
        let reference = request.image;
        let started = Instant::now();
        let span = logging::rpc_span("pull_image", &reference);
        logging::emit_rpc_started("pull_image", Some(&reference), Some(&span));
        let pull_guard = match self.work.try_acquire(WorkKind::Pull) {
            Some(guard) => guard,
            None => {
                logging::emit_rpc_finished(
                    "pull_image",
                    Some(&reference),
                    Some(&span),
                    started,
                    "error",
                    "",
                );
                return Err(Status::unavailable(
                    "the server is shutting down. Retry after the server restarts.",
                ));
            }
        };
        let (events, receiver) =
            tokio::sync::mpsc::channel::<std::result::Result<pb::PullImageEvent, Status>>(64);
        let cakwe = self.cakwe.clone();
        let task_span = span.clone();
        let task_parent = span.clone();
        let progress_log_state = Arc::new(Mutex::new(logging::ProgressLogState::new()));
        tokio::spawn(
            async move {
                let _pull_guard = pull_guard;
                let progress_events = events.clone();
                let progress_span = task_parent.clone();
                let progress_state = progress_log_state.clone();
                let progress = Progress::from_closure(move |event| {
                    let wire_event = pb::PullImageEvent {
                        event: Some(pb::pull_image_event::Event::Progress(
                            wire::progress_to_proto(event),
                        )),
                    };
                    let _sent = progress_events.try_send(Ok(wire_event));
                    logging::emit_server_progress(&progress_state, event, Some(&progress_span));
                });
                let manager = cakwe.with_progress(progress);
                let pulled = match request.platform {
                    Some(platform) => match crate::convert::parse_platform(&platform) {
                        Ok(platform) => {
                            let mut pull_options = cakwe_core::PullOptions::new();
                            pull_options = pull_options.platform(platform);
                            manager
                                .pull_with(&reference, pull_options)
                                .await
                                .map_err(Error::from)
                        }
                        Err(error) => Err(error),
                    },
                    None => manager.pull(&reference).await.map_err(Error::from),
                };
                let event = match pulled {
                    Ok(image) => {
                        logging::emit_rpc_finished(
                            "pull_image",
                            Some(&reference),
                            Some(&task_parent),
                            started,
                            "ok",
                            "",
                        );
                        pb::PullImageEvent {
                            event: Some(pb::pull_image_event::Event::Completed(pb::ImageReply {
                                image: Some(wire::image_to_proto(&image)),
                            })),
                        }
                    }
                    Err(error) => {
                        logging::emit_rpc_finished(
                            "pull_image",
                            Some(&reference),
                            Some(&task_parent),
                            started,
                            "error",
                            "",
                        );
                        pb::PullImageEvent {
                            event: Some(pb::pull_image_event::Event::Error(error_info(&error))),
                        }
                    }
                };
                let sent = events.send(Ok(event)).await;
                let _ = sent;
            }
            .instrument(task_span),
        );

        Ok(Response::new(ReceiverStream::new(receiver)))
    }

    async fn export_volume(
        &self,
        request: Request<pb::ExportVolumeRequest>,
    ) -> std::result::Result<Response<Self::ExportVolumeStream>, Status> {
        let request = request.into_inner();
        let started = Instant::now();
        let raw_name = request.name.clone();
        let name: VolumeName = match request.name.parse() {
            Ok(name) => name,
            Err(source) => {
                let error = Error::Core(source);
                let span = logging::rpc_span("export_volume", &raw_name);
                logging::emit_rpc_started("export_volume", Some(&raw_name), Some(&span));
                logging::emit_rpc_finished(
                    "export_volume",
                    Some(&raw_name),
                    Some(&span),
                    started,
                    "error",
                    "",
                );
                return Err(fail(error));
            }
        };
        let span = logging::rpc_span("export_volume", name.as_str());
        logging::emit_rpc_started("export_volume", Some(name.as_str()), Some(&span));
        let export_guard = match self.work.try_acquire(WorkKind::Export) {
            Some(guard) => guard,
            None => {
                logging::emit_rpc_finished(
                    "export_volume",
                    Some(name.as_str()),
                    Some(&span),
                    started,
                    "error",
                    "",
                );
                return Err(Status::unavailable(
                    "the server is shutting down. Retry after the server restarts.",
                ));
            }
        };

        let (events, receiver) =
            tokio::sync::mpsc::channel::<std::result::Result<pb::ExportVolumeEvent, Status>>(64);
        let cakwe = self.cakwe.clone();
        let task_span = span.clone();
        let task_parent = span.clone();
        let progress_log_state = Arc::new(Mutex::new(logging::ProgressLogState::new()));
        tokio::spawn(
            async move {
                let _export_guard = export_guard;
                let directory = match tempfile::Builder::new()
                    .prefix(CACHE_TEMP_EXPORT_PREFIX)
                    .tempdir_in(cakwe.cache_dir())
                {
                    Ok(directory) => directory,
                    Err(source) => {
                        let error = Error::Io(source);
                        logging::emit_rpc_finished(
                            "export_volume",
                            Some(name.as_str()),
                            Some(&task_parent),
                            started,
                            "error",
                            "",
                        );
                        let sent = events
                            .send(Ok(pb::ExportVolumeEvent {
                                event: Some(pb::export_volume_event::Event::Error(error_info(
                                    &error,
                                ))),
                            }))
                            .await;
                        let _ = sent;
                        return;
                    }
                };
                let archive = directory.path().join("volume.tar");
                let progress_events = events.clone();
                let progress_span = task_parent.clone();
                let progress_state = progress_log_state.clone();
                let progress = Progress::from_closure(move |event| {
                    let wire_event = pb::ExportVolumeEvent {
                        event: Some(pb::export_volume_event::Event::Progress(
                            wire::progress_to_proto(event),
                        )),
                    };
                    let _sent = progress_events.try_send(Ok(wire_event));
                    logging::emit_server_progress(&progress_state, event, Some(&progress_span));
                });
                let exported = match cakwe
                    .export_volume_tar_with_progress(&name, &archive, progress)
                    .await
                {
                    Ok(exported) => exported,
                    Err(source) => {
                        let error = Error::Core(source);
                        logging::emit_rpc_finished(
                            "export_volume",
                            Some(name.as_str()),
                            Some(&task_parent),
                            started,
                            "error",
                            "",
                        );
                        let sent = events
                            .send(Ok(pb::ExportVolumeEvent {
                                event: Some(pb::export_volume_event::Event::Error(error_info(
                                    &error,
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
                    Err(source) => {
                        let error = Error::Io(source);
                        logging::emit_rpc_finished(
                            "export_volume",
                            Some(name.as_str()),
                            Some(&task_parent),
                            started,
                            "error",
                            "",
                        );
                        let sent = events
                            .send(Ok(pb::ExportVolumeEvent {
                                event: Some(pb::export_volume_event::Event::Error(error_info(
                                    &error,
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
                                logging::emit_rpc_finished(
                                    "export_volume",
                                    Some(name.as_str()),
                                    Some(&task_parent),
                                    started,
                                    "cancelled",
                                    "",
                                );
                                return;
                            }
                        }
                        Err(source) => {
                            let error = Error::Io(source);
                            logging::emit_rpc_finished(
                                "export_volume",
                                Some(name.as_str()),
                                Some(&task_parent),
                                started,
                                "error",
                                "",
                            );
                            let sent = events
                                .send(Ok(pb::ExportVolumeEvent {
                                    event: Some(pb::export_volume_event::Event::Error(error_info(
                                        &error,
                                    ))),
                                }))
                                .await;
                            let _ = sent;
                            return;
                        }
                    }
                }
                logging::emit_rpc_finished(
                    "export_volume",
                    Some(name.as_str()),
                    Some(&task_parent),
                    started,
                    "ok",
                    "",
                );
                let sent = events
                    .send(Ok(pb::ExportVolumeEvent {
                        event: Some(pb::export_volume_event::Event::Completed(
                            wire::exported_volume_to_proto(&exported),
                        )),
                    }))
                    .await;
                let _ = sent;
            }
            .instrument(task_span),
        );

        Ok(Response::new(ReceiverStream::new(receiver)))
    }

    async fn list_images(
        &self,
        _request: Request<pb::ListImagesRequest>,
    ) -> std::result::Result<Response<pb::ListImagesReply>, Status> {
        let (started, span) = begin_rpc("list_images", None);
        let result: std::result::Result<Response<pb::ListImagesReply>, Status> = async {
            let images = self
                .cakwe
                .images()
                .await
                .map_err(|error| fail(Error::Core(error)))?;
            Ok(Response::new(pb::ListImagesReply {
                images: images.iter().map(wire::image_to_proto).collect(),
            }))
        }
        .await;
        match &result {
            Ok(_) => finish_rpc("list_images", None, &span, started, "ok"),
            Err(_) => finish_rpc("list_images", None, &span, started, "error"),
        }
        result
    }

    async fn get_image(
        &self,
        request: Request<pb::GetImageRequest>,
    ) -> std::result::Result<Response<pb::ImageReply>, Status> {
        let raw_id = request.into_inner().id;
        let (started, span) = begin_rpc("get_image", Some(&raw_id));
        let result: std::result::Result<Response<pb::ImageReply>, Status> = async {
            let id: ImageId = raw_id.parse().map_err(|error| fail(Error::Core(error)))?;
            let image = self
                .cakwe
                .image(&id)
                .await
                .map_err(|error| fail(Error::Core(error)))?;
            Ok(Response::new(pb::ImageReply {
                image: Some(wire::image_to_proto(&image)),
            }))
        }
        .await;
        match &result {
            Ok(_) => finish_rpc("get_image", Some(&raw_id), &span, started, "ok"),
            Err(_) => finish_rpc("get_image", Some(&raw_id), &span, started, "error"),
        }
        result
    }

    async fn remove_image(
        &self,
        request: Request<pb::RemoveImageRequest>,
    ) -> std::result::Result<Response<pb::RemoveImageReply>, Status> {
        let raw_id = request.into_inner().id;
        let (started, span) = begin_rpc("remove_image", Some(&raw_id));
        let result: std::result::Result<Response<pb::RemoveImageReply>, Status> = async {
            let id: ImageId = raw_id.parse().map_err(|error| fail(Error::Core(error)))?;
            // The reply carries no sweep counts. The server keeps them.
            self.cakwe
                .remove_image(&id)
                .await
                .map_err(|error| fail(Error::Core(error)))?;
            Ok(Response::new(pb::RemoveImageReply { id: id.to_string() }))
        }
        .await;
        match &result {
            Ok(_) => finish_rpc("remove_image", Some(&raw_id), &span, started, "ok"),
            Err(_) => finish_rpc("remove_image", Some(&raw_id), &span, started, "error"),
        }
        result
    }

    async fn prune(
        &self,
        _request: Request<pb::PruneRequest>,
    ) -> std::result::Result<Response<pb::PruneReply>, Status> {
        let (started, span) = begin_rpc("prune", None);
        // The prune command is removed. The protocol keeps the method.
        // The handler reports the removal and the replacement commands.
        let result: std::result::Result<Response<pb::PruneReply>, Status> =
            Err(Status::unimplemented(
                "the prune command is removed. Use `image rm --all` and `cache rm --all`.",
            ));
        match &result {
            Ok(_) => finish_rpc("prune", None, &span, started, "ok"),
            Err(_) => finish_rpc("prune", None, &span, started, "error"),
        }
        result
    }

    async fn stats(
        &self,
        _request: Request<pb::StatsRequest>,
    ) -> std::result::Result<Response<pb::StatsReply>, Status> {
        let (started, span) = begin_rpc("stats", None);
        let result: std::result::Result<Response<pb::StatsReply>, Status> = async {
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
        .await;
        match &result {
            Ok(_) => finish_rpc("stats", None, &span, started, "ok"),
            Err(_) => finish_rpc("stats", None, &span, started, "error"),
        }
        result
    }

    async fn list_volumes(
        &self,
        _request: Request<pb::ListVolumesRequest>,
    ) -> std::result::Result<Response<pb::ListVolumesReply>, Status> {
        let (started, span) = begin_rpc("list_volumes", None);
        let result: std::result::Result<Response<pb::ListVolumesReply>, Status> = async {
            let volumes = self
                .cakwe
                .volumes()
                .await
                .map_err(|error| fail(Error::Core(error)))?;
            Ok(Response::new(pb::ListVolumesReply {
                volumes: volumes.iter().map(wire::volume_to_proto).collect(),
            }))
        }
        .await;
        match &result {
            Ok(_) => finish_rpc("list_volumes", None, &span, started, "ok"),
            Err(_) => finish_rpc("list_volumes", None, &span, started, "error"),
        }
        result
    }

    async fn get_volume(
        &self,
        request: Request<pb::GetVolumeRequest>,
    ) -> std::result::Result<Response<pb::VolumeReply>, Status> {
        let raw_name = request.into_inner().name;
        let (started, span) = begin_rpc("get_volume", Some(&raw_name));
        let result: std::result::Result<Response<pb::VolumeReply>, Status> = async {
            let name: VolumeName = raw_name.parse().map_err(|error| fail(Error::Core(error)))?;
            let volume = self
                .cakwe
                .volume(&name)
                .await
                .map_err(|error| fail(Error::Core(error)))?;
            Ok(Response::new(pb::VolumeReply {
                volume: Some(wire::volume_to_proto(&volume)),
            }))
        }
        .await;
        match &result {
            Ok(_) => finish_rpc("get_volume", Some(&raw_name), &span, started, "ok"),
            Err(_) => finish_rpc("get_volume", Some(&raw_name), &span, started, "error"),
        }
        result
    }

    async fn create_volume(
        &self,
        request: Request<pb::CreateVolumeRequest>,
    ) -> std::result::Result<Response<pb::VolumeReply>, Status> {
        let request = request.into_inner();
        let raw_name = request.name.clone();
        let size = request.size;
        let (started, span) = begin_rpc("create_volume", Some(&raw_name));
        let result: std::result::Result<Response<pb::VolumeReply>, Status> = async {
            let name: VolumeName = raw_name.parse().map_err(|error| fail(Error::Core(error)))?;
            let volume = self
                .cakwe
                .create_volume(&name, size)
                .await
                .map_err(|error| fail(Error::Core(error)))?;
            Ok(Response::new(pb::VolumeReply {
                volume: Some(wire::volume_to_proto(&volume)),
            }))
        }
        .await;
        match &result {
            Ok(_) => finish_rpc("create_volume", Some(&raw_name), &span, started, "ok"),
            Err(_) => finish_rpc("create_volume", Some(&raw_name), &span, started, "error"),
        }
        result
    }

    async fn remove_volume(
        &self,
        request: Request<pb::RemoveVolumeRequest>,
    ) -> std::result::Result<Response<pb::RemoveVolumeReply>, Status> {
        let raw_name = request.into_inner().name;
        let (started, span) = begin_rpc("remove_volume", Some(&raw_name));
        let result: std::result::Result<Response<pb::RemoveVolumeReply>, Status> = async {
            let name: VolumeName = raw_name.parse().map_err(|error| fail(Error::Core(error)))?;
            self.cakwe
                .remove_volume(&name)
                .await
                .map_err(|error| fail(Error::Core(error)))?;
            Ok(Response::new(pb::RemoveVolumeReply {
                name: name.to_string(),
            }))
        }
        .await;
        match &result {
            Ok(_) => finish_rpc("remove_volume", Some(&raw_name), &span, started, "ok"),
            Err(_) => finish_rpc("remove_volume", Some(&raw_name), &span, started, "error"),
        }
        result
    }

    async fn list_base_disks(
        &self,
        _request: Request<pb::ListBaseDisksRequest>,
    ) -> std::result::Result<Response<pb::ListBaseDisksReply>, Status> {
        let (started, span) = begin_rpc("list_base_disks", None);
        let result: std::result::Result<Response<pb::ListBaseDisksReply>, Status> = async {
            let disks = self
                .cakwe
                .base_disks()
                .await
                .map_err(|error| fail(Error::Core(error)))?;
            Ok(Response::new(pb::ListBaseDisksReply {
                disks: disks.iter().map(wire::base_disk_to_proto).collect(),
            }))
        }
        .await;
        match &result {
            Ok(_) => finish_rpc("list_base_disks", None, &span, started, "ok"),
            Err(_) => finish_rpc("list_base_disks", None, &span, started, "error"),
        }
        result
    }

    async fn remove_base_disk(
        &self,
        request: Request<pb::RemoveBaseDiskRequest>,
    ) -> std::result::Result<Response<pb::RemoveBaseDiskReply>, Status> {
        let key = request.into_inner().key;
        let (started, span) = begin_rpc("remove_base_disk", Some(&key));
        let result: std::result::Result<Response<pb::RemoveBaseDiskReply>, Status> = async {
            self.cakwe
                .remove_base_disk(&key)
                .await
                .map_err(|error| fail(Error::Core(error)))?;
            Ok(Response::new(pb::RemoveBaseDiskReply { key: key.clone() }))
        }
        .await;
        match &result {
            Ok(_) => finish_rpc("remove_base_disk", Some(&key), &span, started, "ok"),
            Err(_) => finish_rpc("remove_base_disk", Some(&key), &span, started, "error"),
        }
        result
    }

    async fn prune_base_disks(
        &self,
        _request: Request<pb::PruneBaseDisksRequest>,
    ) -> std::result::Result<Response<pb::PruneBaseDisksReply>, Status> {
        let (started, span) = begin_rpc("prune_base_disks", None);
        // The cache prune command is removed. The protocol keeps the
        // method. The handler reports the replacement command.
        let result: std::result::Result<Response<pb::PruneBaseDisksReply>, Status> = Err(
            Status::unimplemented("the cache prune command is removed. Use `cache rm --all`."),
        );
        match &result {
            Ok(_) => finish_rpc("prune_base_disks", None, &span, started, "ok"),
            Err(_) => finish_rpc("prune_base_disks", None, &span, started, "error"),
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use cakwe_core::{CakweBuilder, CancelToken, Job, RunOptions, StoreSource};

    use crate::proto::pb;
    use tokio_stream::StreamExt as _;

    use super::{
        AUTH_REJECTED_INTERVAL, ActiveWork, ActiveWorkSnapshot, AuthRejectionGate,
        INTERRUPT_CONFIRM_WINDOW, InterruptSignal, JobCancelGuard, JobCancels, LiveMonitorGuard,
        LiveMonitors, RunJobEventStream, ServerSignalOutcome, ServerSignalState, WorkKind,
        boot_event_callback, cleanup_stale_cache_temps, fail, panic_detail, serve_admission_policy,
        server_token, spawn_job_supervisor, token_matches, validate_snapshot_set,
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
    fn cache_temp_cleanup_removes_only_owned_entries()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        for prefix in cakwe_core::CACHE_TEMP_PREFIXES {
            let directory = root.path().join(format!("{prefix}stale"));
            std::fs::create_dir(&directory)?;
            std::fs::write(directory.join("data"), b"stale")?;
        }
        let owned_file = root.path().join("cakwe-snapshot-stale-file");
        std::fs::write(&owned_file, b"stale")?;
        let keep_dir = root.path().join("bases");
        std::fs::create_dir(&keep_dir)?;
        let keep_file = root.path().join("keep.txt");
        std::fs::write(&keep_file, b"keep")?;
        #[cfg(unix)]
        let link = {
            use std::os::unix::fs::symlink;
            let link = root.path().join("cakwe-session-link");
            symlink(&keep_dir, &link)?;
            link
        };

        cleanup_stale_cache_temps(root.path());

        for prefix in cakwe_core::CACHE_TEMP_PREFIXES {
            assert!(
                !root.path().join(format!("{prefix}stale")).exists(),
                "the stale `{prefix}` entry must be removed"
            );
        }
        assert!(!owned_file.exists(), "the stale owned file must be removed");
        assert!(keep_dir.is_dir(), "a non-owned directory must stay");
        assert!(keep_file.is_file(), "a non-owned file must stay");
        #[cfg(unix)]
        {
            assert!(
                std::fs::symlink_metadata(&link).is_ok(),
                "a symbolic link must stay"
            );
            assert!(keep_dir.is_dir(), "the symbolic link target must stay");
        }
        Ok(())
    }

    #[test]
    fn cache_temp_cleanup_ignores_a_missing_or_file_path()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        cleanup_stale_cache_temps(&root.path().join("missing"));
        let file = root.path().join("not-a-directory");
        std::fs::write(&file, b"keep")?;

        cleanup_stale_cache_temps(&file);

        assert!(file.is_file(), "a non-directory path must stay unchanged");
        Ok(())
    }

    #[test]
    fn serve_admission_policy_has_no_concurrent_limit_by_default() {
        let mut args = crate::cli::ServeArgs {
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

        assert_eq!(policy.max_concurrent_jobs, None);
        assert_eq!(policy.max_vcpus, Some(4));
        assert_eq!(policy.max_memory_mib, Some(8192));
        assert_eq!(policy.max_queued_jobs, Some(8));
        assert_eq!(policy.mode, cakwe_core::AdmissionMode::Wait);

        args.max_jobs = Some(3);
        let limited = serve_admission_policy(&args);
        assert_eq!(
            limited.max_concurrent_jobs,
            Some(3),
            "an explicit limit must apply"
        );
    }

    #[test]
    fn fail_maps_resource_errors_to_grpc_status()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let image_id = "a".repeat(64).parse::<cakwe_core::ImageId>()?;
        let volume = "cache".parse::<cakwe_core::VolumeName>()?;
        let key = "b".repeat(64);
        let cases = [
            (
                Error::Core(cakwe_core::Error::Resource(
                    cakwe_core::ResourceError::ImageNotFound(image_id),
                )),
                tonic::Code::NotFound,
            ),
            (
                Error::Core(cakwe_core::Error::Resource(
                    cakwe_core::ResourceError::VolumeNotFound(volume.clone()),
                )),
                tonic::Code::NotFound,
            ),
            (
                Error::Core(cakwe_core::Error::Resource(
                    cakwe_core::ResourceError::BaseDiskNotFound(key.clone()),
                )),
                tonic::Code::NotFound,
            ),
            (
                Error::Core(cakwe_core::Error::Resource(
                    cakwe_core::ResourceError::VolumeBusy(volume.clone()),
                )),
                tonic::Code::FailedPrecondition,
            ),
            (
                Error::Core(cakwe_core::Error::Resource(
                    cakwe_core::ResourceError::VolumeLockTimeout {
                        volume: volume.clone(),
                        wait_seconds: 600,
                    },
                )),
                tonic::Code::FailedPrecondition,
            ),
            (
                Error::Core(cakwe_core::Error::Resource(
                    cakwe_core::ResourceError::BaseDiskInUse {
                        key: key.clone(),
                        reference: "test:image".to_owned(),
                    },
                )),
                tonic::Code::FailedPrecondition,
            ),
            (
                Error::Core(cakwe_core::Error::Resource(
                    cakwe_core::ResourceError::JobQueueFull { max_queued_jobs: 2 },
                )),
                tonic::Code::ResourceExhausted,
            ),
        ];

        for (error, expected_code) in cases {
            let expected_message = error.to_string();
            let status = fail(error);
            assert_eq!(status.code(), expected_code);
            assert_eq!(status.message(), expected_message);
            assert!(
                status.metadata().is_empty(),
                "the status carries no metadata"
            );
        }
        Ok(())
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
    fn snapshot_set_matching_ids_pass() {
        let expected: std::collections::BTreeSet<String> =
            ["snapshot-0".to_owned(), "snapshot-1".to_owned()]
                .into_iter()
                .collect();
        let received = expected.clone();

        assert!(validate_snapshot_set(&expected, &received).is_ok());
    }

    #[test]
    fn snapshot_set_rejects_an_unknown_id() {
        let expected: std::collections::BTreeSet<String> =
            ["snapshot-0".to_owned()].into_iter().collect();
        let received: std::collections::BTreeSet<String> =
            ["snapshot-0".to_owned(), "snapshot-9".to_owned()]
                .into_iter()
                .collect();

        let result = validate_snapshot_set(&expected, &received);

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

        let result = validate_snapshot_set(&expected, &received);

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
    fn stream_drop_sets_the_cancel_flag_before_a_terminal_event() {
        let runtime = test_runtime();
        assert!(runtime.is_some(), "the test runtime must build");
        let Some(runtime) = runtime else { return };
        runtime.block_on(async {
            let (sender, receiver) = tokio::sync::mpsc::channel::<
                std::result::Result<pb::RunJobEvent, tonic::Status>,
            >(64);
            let cancel = CancelToken::new();
            let job_cancel = cancel.clone();
            let job = tokio::spawn(async move {
                while !job_cancel.is_cancelled() {
                    tokio::task::yield_now().await;
                }
            });
            let stream = RunJobEventStream {
                inner: tokio_stream::wrappers::ReceiverStream::new(receiver),
                job_abort: job.abort_handle(),
                cancel: cancel.clone(),
                job_done: Arc::new(AtomicBool::new(false)),
                image: "alpine".to_owned(),
                finished: false,
                span: tracing::Span::none(),
                started: std::time::Instant::now(),
            };
            drop(stream);
            assert!(
                cancel.is_cancelled(),
                "the stream drop must cancel the token"
            );
            assert!(
                wait_until_finished(&job).await,
                "the job task must finish after the stream drops"
            );
            assert!(
                matches!(job.await, Ok(())),
                "the job task must end by observing the flag, not by abort"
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
            let cancel = CancelToken::new();
            let mut stream = RunJobEventStream {
                inner: tokio_stream::wrappers::ReceiverStream::new(receiver),
                job_abort: job.abort_handle(),
                cancel: cancel.clone(),
                job_done: Arc::new(AtomicBool::new(false)),
                image: "alpine".to_owned(),
                finished: false,
                span: tracing::Span::none(),
                started: std::time::Instant::now(),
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
            assert!(
                !cancel.is_cancelled(),
                "a drop after a terminal event must not cancel the token"
            );
            job.abort();
            let _joined = job.await;
            drop(sender);
        });
    }

    #[test]
    fn boot_report_is_emitted_before_step_and_error_events()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let runtime = test_runtime().ok_or("the test runtime must build")?;
        runtime.block_on(async {
            let (sender, mut receiver) = tokio::sync::mpsc::channel(8);
            let mut callback = boot_event_callback(sender.clone(), tracing::Span::none());
            callback(cakwe_core::BootEvent::Started);
            let mut report = cakwe_core::BootReport::default();
            report.outcome = cakwe_core::BootOutcome::Ok;
            callback(cakwe_core::BootEvent::Report(report));
            let step = pb::RunJobEvent {
                event: Some(pb::run_job_event::Event::StepStarted(pb::StepStarted {
                    index: 1,
                    name: "build".to_owned(),
                })),
            };
            sender
                .send(Ok(step))
                .await
                .map_err(|_| "the test channel must accept the step event")?;
            let first = receiver
                .recv()
                .await
                .ok_or("the test channel must deliver the boot start event")?;
            let second = receiver
                .recv()
                .await
                .ok_or("the test channel must deliver the boot report event")?;
            let third = receiver
                .recv()
                .await
                .ok_or("the test channel must deliver the step event")?;
            assert!(
                matches!(
                    first,
                    Ok(pb::RunJobEvent {
                        event: Some(pb::run_job_event::Event::BootStarted(_))
                    })
                ),
                "the boot start must come first: {first:?}"
            );
            assert!(
                matches!(
                    second,
                    Ok(pb::RunJobEvent {
                        event: Some(pb::run_job_event::Event::BootReport(_))
                    })
                ),
                "the boot report must come before the step: {second:?}"
            );
            assert!(
                matches!(
                    third,
                    Ok(pb::RunJobEvent {
                        event: Some(pb::run_job_event::Event::StepStarted(_))
                    })
                ),
                "the step must follow the boot report: {third:?}"
            );

            for outcome in [
                cakwe_core::BootOutcome::Failed,
                cakwe_core::BootOutcome::Cancelled,
            ] {
                let (sender, mut receiver) = tokio::sync::mpsc::channel(8);
                let mut callback = boot_event_callback(sender.clone(), tracing::Span::none());
                let mut report = cakwe_core::BootReport::default();
                report.outcome = outcome;
                report.phase = Some(cakwe_core::BootPhase::Root);
                callback(cakwe_core::BootEvent::Report(report));
                let error = pb::RunJobEvent {
                    event: Some(pb::run_job_event::Event::Error(pb::ErrorInfo {
                        message: "boot failed".to_owned(),
                    })),
                };
                sender
                    .send(Ok(error))
                    .await
                    .map_err(|_| "the test channel must accept the error event")?;
                let first = receiver
                    .recv()
                    .await
                    .ok_or("the test channel must deliver the boot report event")?;
                let second = receiver
                    .recv()
                    .await
                    .ok_or("the test channel must deliver the error event")?;
                assert!(
                    matches!(
                        first,
                        Ok(pb::RunJobEvent {
                            event: Some(pb::run_job_event::Event::BootReport(_))
                        })
                    ),
                    "the boot report must come before the error: {first:?}"
                );
                assert!(
                    matches!(
                        second,
                        Ok(pb::RunJobEvent {
                            event: Some(pb::run_job_event::Event::Error(_))
                        })
                    ),
                    "the error must follow the boot report: {second:?}"
                );
            }
            Ok(())
        })
    }

    #[test]
    fn supervisor_sends_an_error_when_the_job_task_panics() {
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
            let supervisor = spawn_job_supervisor(
                job,
                sender,
                "alpine".to_owned(),
                tracing::Span::none(),
                std::time::Instant::now(),
                Arc::new(AtomicBool::new(false)),
            );
            assert!(
                wait_until_finished(&supervisor).await,
                "the supervisor must finish after the panic"
            );
            let received = receiver.recv().await;
            let errored = matches!(
                received,
                Some(Ok(pb::RunJobEvent {
                    event: Some(pb::run_job_event::Event::Error(ref info))
                })) if info.message.contains("the job task panicked")
            );
            assert!(errored, "the client must get the panic error: {received:?}");
        });
    }

    #[test]
    fn live_monitors_keep_each_job_sender_until_its_removal() {
        let monitors = LiveMonitors::default();
        let (first_sender, _first_receiver) =
            tokio::sync::broadcast::channel::<pb::MonitorSample>(1);
        let (second_sender, _second_receiver) =
            tokio::sync::broadcast::channel::<pb::MonitorSample>(1);
        monitors.register(1, first_sender);
        monitors.register(2, second_sender);
        assert_eq!(monitors.senders().len(), 2, "both jobs must register");

        monitors.remove(1);
        assert_eq!(monitors.senders().len(), 1, "only the removed job leaves");

        monitors.remove(1);
        assert_eq!(
            monitors.senders().len(),
            1,
            "a second removal must change nothing"
        );
    }

    #[test]
    fn live_monitor_guard_removes_only_its_own_job_on_drop() {
        let monitors = Arc::new(LiveMonitors::default());
        let (first_sender, _first_receiver) =
            tokio::sync::broadcast::channel::<pb::MonitorSample>(1);
        let (second_sender, _second_receiver) =
            tokio::sync::broadcast::channel::<pb::MonitorSample>(1);
        monitors.register(1, first_sender);
        monitors.register(2, second_sender);
        {
            let _guard = LiveMonitorGuard::new(Arc::clone(&monitors), 1);
        }
        assert_eq!(
            monitors.senders().len(),
            1,
            "the guard must remove only its own job"
        );
    }

    #[test]
    fn live_monitor_guard_keeps_the_entry_when_disarmed() {
        let monitors = Arc::new(LiveMonitors::default());
        let (sender, _receiver) = tokio::sync::broadcast::channel::<pb::MonitorSample>(1);
        monitors.register(1, sender);
        let mut guard = LiveMonitorGuard::new(Arc::clone(&monitors), 1);
        guard.disarm();
        drop(guard);
        assert_eq!(
            monitors.senders().len(),
            1,
            "a disarmed guard must keep the entry"
        );
    }

    #[test]
    fn idle_first_signal_selects_a_clean_shutdown() {
        let mut state = ServerSignalState::new();
        let start = std::time::Instant::now();
        let idle = ActiveWorkSnapshot::default();

        assert_eq!(
            state.on_signal_at(InterruptSignal::Interrupt, &idle, start),
            ServerSignalOutcome::IdleShutdown,
            "an idle first interrupt must shut down with no warning"
        );
        assert!(
            !state.is_confirmed(),
            "the idle shutdown confirms after the work guard closes"
        );
        state.confirm_idle_shutdown();
        assert_eq!(
            state.on_signal_at(InterruptSignal::Interrupt, &idle, start),
            ServerSignalOutcome::Ignore,
            "a later signal after confirmation must change nothing"
        );
    }

    #[test]
    fn active_first_signal_warns_and_a_second_signal_confirms() {
        let mut state = ServerSignalState::new();
        let start = std::time::Instant::now();
        let active = ActiveWorkSnapshot {
            jobs: 1,
            ..ActiveWorkSnapshot::default()
        };

        assert_eq!(
            state.on_signal_at(InterruptSignal::Interrupt, &active, start),
            ServerSignalOutcome::Warn,
            "an active first interrupt must warn only"
        );
        assert!(!state.is_confirmed(), "the server must stay active");
        assert_eq!(
            state.on_signal_at(
                InterruptSignal::Interrupt,
                &active,
                start + INTERRUPT_CONFIRM_WINDOW - std::time::Duration::from_millis(1)
            ),
            ServerSignalOutcome::Confirm,
            "a second interrupt inside the window must confirm"
        );
        assert!(state.is_confirmed(), "the confirmation must persist");
    }

    #[test]
    fn expired_server_interrupt_window_warns_again() {
        let mut state = ServerSignalState::new();
        let start = std::time::Instant::now();
        let active = ActiveWorkSnapshot {
            volume_saves: 1,
            ..ActiveWorkSnapshot::default()
        };

        assert_eq!(
            state.on_signal_at(InterruptSignal::Interrupt, &active, start),
            ServerSignalOutcome::Warn,
            "the first interrupt must warn"
        );
        let after_window = start + INTERRUPT_CONFIRM_WINDOW;
        assert_eq!(
            state.on_signal_at(InterruptSignal::Interrupt, &active, after_window),
            ServerSignalOutcome::Warn,
            "an interrupt at the window limit must warn again"
        );
        assert_eq!(
            state.on_signal_at(
                InterruptSignal::Interrupt,
                &active,
                after_window + INTERRUPT_CONFIRM_WINDOW - std::time::Duration::from_millis(1)
            ),
            ServerSignalOutcome::Confirm,
            "a second interrupt inside the new window must confirm"
        );
    }

    #[test]
    fn terminate_signal_confirms_at_once_for_active_and_idle_work() {
        let start = std::time::Instant::now();
        let active = ActiveWorkSnapshot {
            exports: 1,
            ..ActiveWorkSnapshot::default()
        };
        let mut active_state = ServerSignalState::new();
        assert_eq!(
            active_state.on_signal_at(InterruptSignal::Terminate, &active, start),
            ServerSignalOutcome::Confirm,
            "a terminate signal must confirm active work at once"
        );

        let mut idle_state = ServerSignalState::new();
        assert_eq!(
            idle_state.on_signal_at(
                InterruptSignal::Terminate,
                &ActiveWorkSnapshot::default(),
                start
            ),
            ServerSignalOutcome::Confirm,
            "a terminate signal must confirm an idle server at once"
        );
    }

    #[test]
    fn active_work_counts_and_shutdown_guard_block_new_work() {
        let work = Arc::new(ActiveWork::default());
        let job = work.try_acquire(WorkKind::Job);
        assert!(job.is_some(), "a fresh server must accept a job");
        let Some(job) = job else { return };
        let pull = work.try_acquire(WorkKind::Pull);
        assert!(pull.is_some(), "a fresh server must accept a pull");
        let Some(pull) = pull else { return };
        let export = work.try_acquire(WorkKind::Export);
        assert!(export.is_some(), "a fresh server must accept an export");
        let Some(export) = export else { return };
        assert_eq!(
            work.counts(),
            super::WorkCounts {
                jobs: 1,
                pulls: 1,
                exports: 1
            },
            "each accepted task must count"
        );
        assert!(
            work.begin_shutdown_if_idle().is_err(),
            "active work must block an idle shutdown"
        );
        drop(job);
        drop(pull);
        drop(export);
        assert!(
            work.begin_shutdown_if_idle().is_ok(),
            "an idle server must enter shutdown"
        );
        assert!(
            work.try_acquire(WorkKind::Job).is_none(),
            "shutdown must reject a new job"
        );
        assert!(work.begin_shutdown().is_none(), "shutdown is one-way");
    }

    #[test]
    fn busy_signal_confirmation_cancels_a_job_in_setup() {
        let runtime = test_runtime();
        assert!(runtime.is_some(), "the test runtime must build");
        let Some(runtime) = runtime else { return };
        runtime.block_on(async {
            let root = match tempfile::tempdir() {
                Ok(root) => root,
                Err(_) => return,
            };
            let agent = root.path().join("cakwe-agent");
            if std::fs::write(&agent, b"agent").is_err() {
                return;
            }
            let manager = match CakweBuilder::new().prepare(
                StoreSource::Directory(root.path().join("objects")),
                root.path().join("cache"),
                &agent,
            ) {
                Ok(manager) => manager,
                Err(_) => return,
            };
            let work = Arc::new(ActiveWork::default());
            let job_guard = work.try_acquire(WorkKind::Job);
            assert!(job_guard.is_some(), "the setup job must be active");
            let Some(job_guard) = job_guard else { return };
            let cancels = Arc::new(JobCancels::new());
            let token = CancelToken::new();
            let task_token = token.clone();
            let task_cancels = cancels.clone();
            let (paused_tx, paused_rx) = tokio::sync::oneshot::channel();
            let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(async move {
                let _sent = paused_tx.send(());
                let _resumed = resume_rx.await;
                let guard_cancels = task_cancels.clone();
                let _cancel_guard = JobCancelGuard {
                    cancels: guard_cancels,
                    job_id: 7,
                };
                let run_token = task_token.clone();
                task_cancels.register(
                    7,
                    task_token,
                    "alpine:3.22".to_owned(),
                    tracing::Span::none(),
                );
                let mut options = RunOptions::new();
                options = options.cancel_token(run_token);
                manager.run_with(&Job::new("alpine:3.22"), options).await
            });
            let paused = tokio::time::timeout(std::time::Duration::from_secs(5), paused_rx).await;
            assert!(
                matches!(paused, Ok(Ok(()))),
                "the job must pause before token registration"
            );
            let snapshot = ActiveWorkSnapshot::from_parts(work.counts(), 0);
            let mut state = ServerSignalState::new();
            let start = std::time::Instant::now();
            assert_eq!(
                state.on_signal_at(InterruptSignal::Interrupt, &snapshot, start),
                ServerSignalOutcome::Warn,
                "the busy first interrupt must warn"
            );
            assert!(
                !token.is_cancelled(),
                "a warning must not cancel the setup job yet"
            );
            assert_eq!(
                state.on_signal_at(
                    InterruptSignal::Interrupt,
                    &snapshot,
                    start + std::time::Duration::from_millis(1)
                ),
                ServerSignalOutcome::Confirm,
                "the second interrupt must confirm"
            );
            let counts = work.begin_shutdown().unwrap_or_else(|| work.counts());
            assert_eq!(counts.jobs, 1, "the setup job must count as active work");
            cancels.cancel_all();
            let _resumed = resume_tx.send(());
            let joined = tokio::time::timeout(std::time::Duration::from_secs(5), task).await;
            let result = match joined {
                Ok(Ok(result)) => Some(result),
                _ => None,
            };
            assert!(result.is_some(), "the setup task must finish");
            let Some(result) = result else { return };
            assert!(
                token.is_cancelled(),
                "late registration must cancel the token"
            );
            assert!(
                matches!(result, Err(cakwe_core::Error::Cancelled)),
                "cancelled setup must return Cancelled: {result:?}"
            );
            drop(job_guard);
        });
    }

    #[test]
    fn job_cancel_timeout_aborts_a_registered_task() {
        let runtime = test_runtime();
        assert!(runtime.is_some(), "the test runtime must build");
        let Some(runtime) = runtime else { return };
        runtime.block_on(async {
            let cancels = JobCancels::new();
            let token = CancelToken::new();
            cancels.register(3, token, "alpine".to_owned(), tracing::Span::none());
            let task = tokio::spawn(async { std::future::pending::<()>().await });
            cancels.set_abort(3, task.abort_handle());
            cancels.abort_all_on_timeout(std::time::Duration::from_secs(1));
            let joined = task.await;
            assert!(
                matches!(joined, Err(ref error) if error.is_cancelled()),
                "the timeout path must abort the job task: {joined:?}"
            );
        });
    }

    #[test]
    fn wait_for_jobs_returns_after_the_last_guard_drops() {
        let runtime = test_runtime();
        assert!(runtime.is_some(), "the test runtime must build");
        let Some(runtime) = runtime else { return };
        runtime.block_on(async {
            let work = Arc::new(ActiveWork::default());
            let job_guard = work.try_acquire(WorkKind::Job);
            assert!(job_guard.is_some(), "the job must acquire a guard");
            let Some(job_guard) = job_guard else { return };
            let waiter_work = work.clone();
            let waiter = tokio::spawn(async move {
                waiter_work.wait_for_jobs().await;
            });
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            assert!(
                !waiter.is_finished(),
                "the job wait must hold while the job runs"
            );
            drop(job_guard);
            let finished = tokio::time::timeout(std::time::Duration::from_secs(5), waiter).await;
            assert!(
                matches!(finished, Ok(Ok(()))),
                "the job wait must return after task completion"
            );
        });
    }

    #[test]
    fn job_cancel_entry_stays_until_the_job_guard_drops() {
        let cancels = Arc::new(JobCancels::new());
        let token = CancelToken::new();
        cancels.register(7, token.clone(), "alpine".to_owned(), tracing::Span::none());
        assert_eq!(cancels.lock().len(), 1, "the job must register");
        cancels.cancel_all();
        assert!(token.is_cancelled(), "the confirm must cancel the job");
        {
            let _guard = JobCancelGuard {
                cancels: cancels.clone(),
                job_id: 7,
            };
        }
        assert!(
            cancels.lock().is_empty(),
            "the job entry must leave when the job task ends"
        );
    }

    #[test]
    fn the_auth_gate_warns_once_per_interval() {
        let gate = AuthRejectionGate::default();
        let start = std::time::Instant::now();
        assert_eq!(gate.take(start), Some(0), "the first warning prints");
        assert_eq!(
            gate.take(start + std::time::Duration::from_secs(1)),
            None,
            "a rejection inside the interval waits"
        );
        assert_eq!(
            gate.take(start + std::time::Duration::from_secs(2)),
            None,
            "a second rejection inside the interval waits"
        );
        assert_eq!(
            gate.take(start + AUTH_REJECTED_INTERVAL),
            Some(2),
            "the next warning carries the hidden rejection count"
        );
        assert_eq!(
            gate.take(start + AUTH_REJECTED_INTERVAL + std::time::Duration::from_secs(1)),
            None,
            "the interval starts again at the warning"
        );
    }
}
