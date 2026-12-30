//! Shared tracing setup, emit helpers, and the client UI layer.
//!
//! One subscriber installation serves each process. The server mode
//! installs a format layer. The format layer writes to standard error.
//! The text format uses the full format. The text format writes one
//! line per event. Key and value parsers can read each field from
//! that line. The env value `CAKWE_LOG_FORMAT=json` selects one JSON
//! object per event instead. Each other value keeps the text format.
//! The format value affects the server mode only.
//! The client mode installs the UI layer. The UI layer renders the
//! current client lines from tracing events. No format layer exists
//! on the client. Result lines stay direct standard output writes.
//!
//! Non-UI events render as one `[cakwe]` fallback line. The line
//! names the level, the target, the message, and each event field.
//! Interrupt warnings hold `interrupt = true` and
//! `interrupt_window_seconds`. The client fallback skips a warning
//! with the `interrupt` field while the animated countdown bar is
//! visible. The bar is the single interrupt message then. Plain mode,
//! server mode, and structured logs keep the warning. The client
//! fallback omits the `interrupt` marker field from the rendered line.
//!
//! The filter source is `RUST_LOG` first. The verbose flag sets
//! the preset filter second. The mode sets the default filter
//! last. The server default is `info`. The client default is `warn`
//! for diagnostics. The client always accepts UI target events.
//! A client `RUST_LOG` value with no `cakwe::ui` directive gains
//! the directive `cakwe::ui=trace`. An explicit UI directive stands.
//! An invalid `RUST_LOG` value falls back to the preset filter.
//!
//! Event names and fields follow. A field holds a raw typed value.
//! No event holds guest output content. No event holds a token value.
//! No event writes to standard output.
//!
//! - `server_started`: `listen`, `store_dir`, `cache_dir`, `network`, `auth`,
//!   `cache_available_bytes`. The last field is absent when the free-space
//!   check fails.
//! - `server_shutdown`: `listen`, `duration_ms`, `outcome`, `detail`.
//! - `server_shutdown_cancel`: `jobs`, `pulls`, `exports`, `volume_saves`.
//!   The event is a warning. It records active work before a confirmed
//!   shutdown cancels jobs and volume saves and stops the transport
//!   for active pull and export streams.
//! - `server_auth_disabled`: `listen`. The event is a warning.
//! - `auth_rejected`: `reason`, `suppressed`. The event is a warning.
//!   The `suppressed` value counts the hidden rejections since the
//!   previous warning. The warning prints at most once per minute.
//! - `rpc_started`: `rpc`, `subject`.
//! - `rpc_finished`: `rpc`, `subject`, `duration_ms`, `outcome`,
//!   `detail`.
//! - `snapshot_receive_started`: `snapshot_id`, `path`.
//! - `snapshot_receive_progress`: `snapshot_id`, `path`,
//!   `received_bytes`. The level is debug.
//! - `snapshot_receive_finished`: `snapshot_id`, `path`,
//!   `received_bytes`. The `path` value falls back to the snapshot
//!   id when no mount path is known.
//! - `run` span and `run_job` span: `job_id`, `image`, `steps`.
//!   The client `run` span uses job identifier `0`. The client
//!   mints no job identifiers. The server `run_job` span uses a
//!   counter value. The server counter starts at `1`.
//! - `progress`: `progress_kind` plus the fields of one core event.
//!   Field names are `reference`, `digest`, `index`, `total`,
//!   `done_bytes`, `total_bytes`, `elapsed_ms`,
//!   `layers`, `total_layer_bytes`, `manifest_digest`, `platform`,
//!   `downloaded_layers`, `cached_layers`, `image_existed`, `label`,
//!   `virtual_bytes`, `stored_bytes`, `volumes`, `snapshots`, and
//!   `completed`. Volume compact, save, and prepare events use
//!   `label`, `done_bytes`, and `total_bytes`. A compact or prepare
//!   finished event also uses `completed`. A cancelled volume save
//!   uses `label`, `done_bytes`, and `total_bytes`. A prepare start uses
//!   `volumes` and `snapshots`. Their `progress_kind` values name the
//!   stage and step.
//! - `progress_finish`: no fields. The event clears active bars.
//! - `boot_started`: no fields. The UI layer renders one boot start line.
//! - `boot_report`: `outcome`, optional `phase`, `time_taken_ms`,
//!   `disk_ms`, `vm_ms`, `guest_ms`, `root_ms`, `monitor_ms`,
//!   `mounts_ms`, and `network_ms`. The `phase` field is absent on
//!   success. Each phase field is absent when boot did not complete the
//!   phase. The UI layer renders one boot outcome line and one boot
//!   report line. The event holds timing and outcome only.
//! - `step_started`: `index`, `label`.
//! - `step_stderr_header`: `index`, `label`.
//! - `step_finished`: `index`, `label`, `timed_out`, `exit_code`,
//!   `truncated`, `stdout_bytes`, and `stderr_bytes`.
//! - `step_output`: `index`, `stream`, and `bytes`. The level is debug.
//! - `step_truncated`: `index`, `label`.
//! - `step_report`: `index`, `label`, `step_name`, `time_taken_ms`,
//!   `cpu_seconds_ms`, `cpu_percent_avg`, `cpu_peak_percent`,
//!   `ram_peak_bytes`, `net_rx_bytes`, `net_tx_bytes`,
//!   `disk_read_bytes`, `disk_written_bytes`, `mount_count`, and
//!   `mount_deltas`. The `mount_deltas` text holds `path=delta`
//!   entries. A comma joins the entries.
//! - `job_finished`: `exit_code`, `steps`, and `duration_ms`.
//! - `job_queued`: `reason`, `position`, and `waited_ms`.
//!   An empty reason names the resources. A position of zero names
//!   an unknown position.
//! - `job_cleanup_finished`: no fields.
//! - `job_cancelled`: `image`. The event is a warning. It records that a
//!   cancelled job stopped its run before cleanup.
//! - `job_cleanup_timeout`: `image` and `grace_secs`.
//! - `job_report`: `time_taken_ms`, `cpu_seconds_ms`,
//!   `cpu_percent_avg`, `cpu_peak_percent`, `ram_peak_bytes`,
//!   `ram_peak_step`, `net_rx_bytes`, `net_tx_bytes`,
//!   `net_total_bytes`, `disk_read_bytes`, `disk_written_bytes`,
//!   `disk_total_bytes`, `host_disk_count`, `host_total_bytes`,
//!   `host_delta_present`, and `host_delta_bytes`.
//! - `export_skipped_warning`: `skipped`.
//! - `payload_hash_warning`: `payload`, `expected`, `actual`, and
//!   `file_name`. The client renders the warning line to standard
//!   error. The caller replaces the bad file with the bundled copy.
//! - `empty_notice`: `subject` and `text`. The client renders the
//!   text `[cakwe] subject: text` to standard error. A list command
//!   emits the event for an empty list. The stats command emits
//!   the event with no active job.
//! - `error`: `message` and `component`. The client renders the text
//!   `[cakwe] error: message` to standard error. The component stays
//!   in the event fields.
//!
//! UI events use the target `cakwe::ui`. Server events use the target
//! `cakwe::server`. Progress boundaries log at info level. Periodic
//! byte progress logs at debug level. The server span does not cross
//! a task spawn or a callback thread. Emitters pass the span parent
//! to each event in those places. Spawned work uses span
//! instrumentation on the future.

use std::collections::HashMap;
use std::io::IsTerminal;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use cakwe_core::{
    BootOutcome, BootPhase, BootPhaseReport, BootReport, HostDiskUsage, JobReport, MountStepReport,
    StepReport,
};
use cakwe_progress::{Progress, ProgressEvent, ProgressThrottle};
use tracing::Span;
use tracing_subscriber::filter::Filtered;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::prelude::*;
use tracing_subscriber::{EnvFilter, Registry};

use crate::progress::{TerminalProgress, UiProgress, format_queued_line};

/// The tracing target for events that the client renders as UI lines.
pub(crate) const UI_TARGET: &str = "cakwe::ui";
/// The tracing target for server diagnostic events.
pub(crate) const SERVER_TARGET: &str = "cakwe::server";

/// The process mode for logging setup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LogMode {
    /// Install the server format layer.
    Server,
    /// Install the client UI layer.
    Client,
}

/// The detail level for client progress lines.
///
/// The flag form stays at the caller edge.
/// Builders take the enum.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Verbose {
    /// Show warnings and errors only.
    #[default]
    Quiet,
    /// Show progress detail lines.
    Verbose,
}

impl From<bool> for Verbose {
    /// Convert one flag to the enum.
    fn from(flag: bool) -> Self {
        if flag { Self::Verbose } else { Self::Quiet }
    }
}

impl Verbose {
    /// Return `true` when the value shows progress detail.
    const fn is_verbose(self) -> bool {
        matches!(self, Self::Verbose)
    }
}

/// The output format of the server log layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ServerFormat {
    /// One text line per event in the full format.
    Text,
    /// One JSON object per event.
    Json,
}

/// Resolve the server log format from the env value.
///
/// The value `json` selects the JSON format. Each other value
/// selects the text format. The comparison ignores case and
/// surrounding whitespace.
fn resolve_server_format(value: Option<&str>) -> ServerFormat {
    match value.map(str::trim) {
        Some(text) if text.eq_ignore_ascii_case("json") => ServerFormat::Json,
        _ => ServerFormat::Text,
    }
}

/// The resolved logging configuration.
#[derive(Debug)]
pub(crate) struct Logging {
    /// The process mode.
    mode: LogMode,
    /// The verbose flag from the command line.
    verbose: bool,
    /// The `RUST_LOG` value. The value is `None` without an env value.
    rust_log: Option<String>,
    /// The server log format from the `CAKWE_LOG_FORMAT` value.
    server_format: ServerFormat,
}

impl Logging {
    /// Return the filter directive for this configuration.
    fn directive(&self) -> String {
        resolve_directive(self.mode, self.verbose, self.rust_log.as_deref())
    }
}

/// A builder for the logging configuration.
///
/// Set each field with one call. Call [`Self::resolve`] for the config.
/// The `resolve` call reads the `RUST_LOG` variable and the
/// `CAKWE_LOG_FORMAT` variable.
/// The `new` value starts with the default values.
/// A builder cannot resolve twice.
#[derive(Debug)]
pub(crate) struct LoggingBuilder {
    /// The process mode.
    mode: LogMode,
    /// The detail level for client progress lines.
    verbose: Verbose,
}

impl LoggingBuilder {
    /// Create a builder with the default values.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            mode: LogMode::Client,
            verbose: Verbose::default(),
        }
    }

    /// Set the process mode.
    ///
    /// The default is [`LogMode::Client`]. The last call wins.
    pub(crate) fn mode(mut self, mode: LogMode) -> Self {
        self.mode = mode;
        self
    }

    /// Set the detail level.
    ///
    /// The default is [`Verbose::Quiet`]. The last call wins.
    pub(crate) fn verbose(mut self, verbose: Verbose) -> Self {
        self.verbose = verbose;
        self
    }

    /// Resolve the environment value and return the configuration.
    ///
    /// The call reads the `RUST_LOG` variable and the `CAKWE_LOG_FORMAT` variable.
    pub(crate) fn resolve(self) -> Logging {
        let rust_log = std::env::var("RUST_LOG")
            .ok()
            .filter(|value| !value.trim().is_empty());
        let server_format =
            resolve_server_format(std::env::var("CAKWE_LOG_FORMAT").ok().as_deref());
        Logging {
            mode: self.mode,
            verbose: self.verbose.is_verbose(),
            rust_log,
            server_format,
        }
    }
}

impl Default for LoggingBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Resolve the filter directive from the mode, the verbose flag,
/// and the env value.
///
/// A non-empty env value wins over the verbose flag.
/// A blank env value counts as no env value.
/// In client mode, an env value with no `cakwe::ui` directive gains
/// one. The client lines are UI events. A filter with no UI
/// directive would drop them without a warning.
fn resolve_directive(mode: LogMode, verbose: bool, rust_log: Option<&str>) -> String {
    if let Some(value) = rust_log.map(str::trim).filter(|value| !value.is_empty()) {
        if mode == LogMode::Client && !value.contains("cakwe::ui") {
            if let Some(prefix) = value.strip_suffix(',') {
                return format!("{prefix},cakwe::ui=trace");
            }
            return format!("{value},cakwe::ui=trace");
        }
        return value.to_owned();
    }
    match mode {
        LogMode::Server => {
            if verbose {
                "debug".to_owned()
            } else {
                "info".to_owned()
            }
        }
        LogMode::Client => {
            if verbose {
                "info,cakwe::ui=trace".to_owned()
            } else {
                "warn,cakwe::ui=trace".to_owned()
            }
        }
    }
}

/// Return the fallback directive for one mode.
fn fallback_directive(mode: LogMode) -> &'static str {
    match mode {
        LogMode::Server => "info",
        LogMode::Client => "warn,cakwe::ui=trace",
    }
}

/// The client renderer from the global install. The value is `None`
/// in server mode and before the install call.
static UI_RENDERER: OnceLock<Arc<TerminalProgress>> = OnceLock::new();

/// Return the installed client renderer, if one exists.
pub(crate) fn ui_renderer() -> Option<Arc<TerminalProgress>> {
    UI_RENDERER.get().cloned()
}

/// Return the installed client renderer or a new renderer.
///
/// Call sites that run without the install call use the new value.
/// The production `main` path installs the renderer at start.
pub(crate) fn renderer_or_new(verbose: bool) -> Arc<TerminalProgress> {
    ui_renderer().unwrap_or_else(|| TerminalProgress::from_env(verbose))
}

/// The server format layer type for one writer type.
type ServerLayer<W> = Filtered<
    tracing_subscriber::fmt::Layer<
        Registry,
        tracing_subscriber::fmt::format::DefaultFields,
        tracing_subscriber::fmt::format::Format<
            tracing_subscriber::fmt::format::Full,
            tracing_subscriber::fmt::time::SystemTime,
        >,
        W,
    >,
    EnvFilter,
    Registry,
>;

/// Build the server format layer for one writer and one ANSI setting.
///
/// The writer is standard error in production. Tests pass a captured
/// writer. The format is the full format. Span close events stay off.
fn server_fmt_layer<W>(writer: W, ansi: bool, filter: EnvFilter) -> ServerLayer<W>
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    tracing_subscriber::fmt::layer()
        .with_writer(writer)
        .with_ansi(ansi)
        .with_span_events(tracing_subscriber::fmt::format::FmtSpan::NONE)
        .with_filter(filter)
}

/// Build the server JSON layer for one writer and one filter.
///
/// The writer is standard error in production. Tests pass a captured
/// writer. The layer writes one JSON object per event. ANSI stays
/// off. Span close events stay off.
fn server_json_layer<W>(writer: W, filter: EnvFilter) -> impl tracing_subscriber::Layer<Registry>
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    tracing_subscriber::fmt::layer()
        .json()
        .with_writer(writer)
        .with_ansi(false)
        .with_span_events(tracing_subscriber::fmt::format::FmtSpan::NONE)
        .with_filter(filter)
}

/// Install the global subscriber from one builder. The call is once-only.
///
/// A second call keeps the first subscriber. The call never panics.
/// The client mode records the renderer for later call sites.
/// The call reads the `RUST_LOG` and `CAKWE_LOG_FORMAT` environment values.
pub(crate) fn init(builder: LoggingBuilder) {
    let logging = builder.resolve();
    let filter = EnvFilter::try_new(logging.directive())
        .unwrap_or_else(|_| EnvFilter::new(fallback_directive(logging.mode)));
    match logging.mode {
        LogMode::Server => match logging.server_format {
            ServerFormat::Json => {
                let layer = server_json_layer(std::io::stderr, filter);
                let subscriber = tracing_subscriber::registry().with(layer);
                let _installed = tracing::subscriber::set_global_default(subscriber);
            }
            ServerFormat::Text => {
                let ansi = std::io::stderr().is_terminal();
                let layer = server_fmt_layer(std::io::stderr, ansi, filter);
                let subscriber = tracing_subscriber::registry().with(layer);
                let _installed = tracing::subscriber::set_global_default(subscriber);
            }
        },
        LogMode::Client => {
            let renderer = TerminalProgress::from_env(logging.verbose);
            let _recorded = UI_RENDERER.set(renderer.clone());
            let layer = UiLayer::new(renderer).with_filter(filter);
            let subscriber = tracing_subscriber::registry().with(layer);
            let _installed = tracing::subscriber::set_global_default(subscriber);
        }
    }
}

/// Return a copy of `text` with line breaks as spaces.
///
/// A line break in a field must not forge a second log line. The
/// server format layer writes one line per event. Text fields that
/// come from the wire pass this filter first.
fn sanitize(text: &str) -> String {
    text.chars()
        .map(|character| {
            if character == '\n' || character == '\r' {
                ' '
            } else {
                character
            }
        })
        .collect()
}

/// Return a duration in milliseconds. Cap the value at `u64` range.
fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Return the elapsed milliseconds since `started`.
fn duration_ms_since(started: Instant) -> u64 {
    duration_ms(started.elapsed())
}

/// Create the span for one local or remote client run.
pub(crate) fn run_span(job_id: u64, image: &str, steps: u64) -> Span {
    tracing::info_span!(
        "run",
        job_id = job_id,
        image = %sanitize(image),
        steps = steps
    )
}

/// Create the span for one server `run_job` call.
pub(crate) fn run_job_span(job_id: u64, image: &str, steps: u64) -> Span {
    tracing::info_span!(
        "run_job",
        job_id = job_id,
        image = %sanitize(image),
        steps = steps
    )
}

/// Create the span for one RPC call.
pub(crate) fn rpc_span(method: &str, subject: &str) -> Span {
    tracing::info_span!(
        "rpc",
        rpc = %sanitize(method),
        subject = %sanitize(subject)
    )
}

/// Emit one server start event.
///
/// `cache_available_bytes` is the bytes available on the cache filesystem.
/// A `None` value omits the field.
pub(crate) fn emit_server_started(
    listen: &std::net::SocketAddr,
    store_dir: &Path,
    cache_dir: &Path,
    network: bool,
    auth: bool,
    cache_available_bytes: Option<u64>,
) {
    tracing::info!(
        name: "server_started",
        target: SERVER_TARGET,
        listen = %listen,
        store_dir = %sanitize(&store_dir.display().to_string()),
        cache_dir = %sanitize(&cache_dir.display().to_string()),
        network = network,
        auth = auth,
        cache_available_bytes = cache_available_bytes,
        "server_started"
    );
}

/// Emit one server start warning for a missing token.
pub(crate) fn emit_server_auth_disabled(listen: &std::net::SocketAddr) {
    tracing::warn!(
        name: "server_auth_disabled",
        target: SERVER_TARGET,
        listen = %listen,
        "server_auth_disabled"
    );
}

/// Emit one server shutdown cancellation event.
///
/// The server emits the event before a confirmed shutdown cancels jobs
/// and volume saves and stops the transport for active pull and export
/// streams. The counts cover accepted jobs, active pull streams,
/// active export streams, and running volume saves.
pub(crate) fn emit_server_shutdown_cancel(
    jobs: usize,
    pulls: usize,
    exports: usize,
    volume_saves: usize,
) {
    tracing::warn!(
        name: "server_shutdown_cancel",
        target: SERVER_TARGET,
        jobs = u64::try_from(jobs).unwrap_or(u64::MAX),
        pulls = u64::try_from(pulls).unwrap_or(u64::MAX),
        exports = u64::try_from(exports).unwrap_or(u64::MAX),
        volume_saves = u64::try_from(volume_saves).unwrap_or(u64::MAX),
        "server_shutdown_cancel"
    );
}

/// Emit one server shutdown event.
///
/// The outcome `ok` logs at info level. Each other outcome logs
/// at error level. The `detail` text holds the failure text.
/// The text is empty for a clean shutdown.
pub(crate) fn emit_server_shutdown(
    listen: &std::net::SocketAddr,
    started: Instant,
    outcome: &str,
    detail: &str,
) {
    let duration_ms = duration_ms_since(started);
    let outcome_text = sanitize(outcome);
    let detail = sanitize(detail);
    match outcome {
        "ok" => tracing::info!(
            name: "server_shutdown",
            target: SERVER_TARGET,
            listen = %listen,
            duration_ms = duration_ms,
            outcome = %outcome_text,
            detail = %detail,
            "server_shutdown"
        ),
        _ => tracing::error!(
            name: "server_shutdown",
            target: SERVER_TARGET,
            listen = %listen,
            duration_ms = duration_ms,
            outcome = %outcome_text,
            detail = %detail,
            "server_shutdown"
        ),
    }
}

/// Emit one auth rejection warning. The event holds no token value.
///
/// The `suppressed` value counts the hidden rejections since the
/// previous warning. The gate in the server calls this function at
/// most once per minute. A hidden rejection stays in the next count.
pub(crate) fn emit_auth_rejected(suppressed: u64) {
    tracing::warn!(
        name: "auth_rejected",
        target: SERVER_TARGET,
        reason = "invalid_token",
        suppressed = suppressed,
        "auth_rejected"
    );
}

/// Emit the start of one RPC call at debug level.
pub(crate) fn emit_rpc_started(method: &str, subject: Option<&str>, parent: Option<&Span>) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    tracing::debug!(
        name: "rpc_started",
        target: SERVER_TARGET,
        parent: parent,
        rpc = %sanitize(method),
        subject = %sanitize(subject.unwrap_or_default()),
        "rpc_started"
    );
}

/// Emit the finish of one RPC call.
///
/// The outcome `ok` logs at info level. A successful
/// `get_server_info` call logs at debug level. Health polls stay
/// quiet at the default level. The outcome `panicked` logs at
/// error level. Each other outcome logs at warning level. The `detail`
/// text holds a sanitized panic detail, a spool write error text,
/// or empty text.
pub(crate) fn emit_rpc_finished(
    method: &str,
    subject: Option<&str>,
    parent: Option<&Span>,
    started: Instant,
    outcome: &str,
    detail: &str,
) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    let duration_ms = duration_ms_since(started);
    let subject = sanitize(subject.unwrap_or_default());
    let method = sanitize(method);
    let outcome_text = sanitize(outcome);
    let detail = sanitize(detail);
    match outcome {
        "ok" if method == "get_server_info" => tracing::debug!(
            name: "rpc_finished",
            target: SERVER_TARGET,
            parent: parent,
            rpc = %method,
            subject = %subject,
            duration_ms = duration_ms,
            outcome = %outcome_text,
            detail = %detail,
            "rpc_finished"
        ),
        "ok" => tracing::info!(
            name: "rpc_finished",
            target: SERVER_TARGET,
            parent: parent,
            rpc = %method,
            subject = %subject,
            duration_ms = duration_ms,
            outcome = %outcome_text,
            detail = %detail,
            "rpc_finished"
        ),
        "panicked" => tracing::error!(
            name: "rpc_finished",
            target: SERVER_TARGET,
            parent: parent,
            rpc = %method,
            subject = %subject,
            duration_ms = duration_ms,
            outcome = %outcome_text,
            detail = %detail,
            "rpc_finished"
        ),
        _ => tracing::warn!(
            name: "rpc_finished",
            target: SERVER_TARGET,
            parent: parent,
            rpc = %method,
            subject = %subject,
            duration_ms = duration_ms,
            outcome = %outcome_text,
            detail = %detail,
            "rpc_finished"
        ),
    }
}

/// Emit one error boundary event for the client.
///
/// The UI layer renders `[cakwe] error: message` to standard error.
/// The server format layer logs the fields on one line.
pub(crate) fn emit_error(component: &str, message: &str) {
    tracing::error!(
        name: "error",
        target: UI_TARGET,
        message = %sanitize(message),
        component = %sanitize(component)
    );
}

/// Emit the export warning for skipped special files.
pub(crate) fn emit_export_skipped_warning(parent: Option<&Span>, skipped: u64) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    tracing::warn!(
        name: "export_skipped_warning",
        target: UI_TARGET,
        parent: parent,
        skipped = skipped,
        "export_skipped_warning"
    );
}

/// Emit the warning for a payload file with the wrong hash.
///
/// The caller replaces the file with the bundled copy. The bad file
/// stays as a `.bk` copy beside it.
pub(crate) fn emit_payload_hash_warning(
    payload: &str,
    expected: &str,
    actual: &str,
    file_name: &str,
) {
    tracing::warn!(
        name: "payload_hash_warning",
        target: UI_TARGET,
        payload = %sanitize(payload),
        expected = %sanitize(expected),
        actual = %sanitize(actual),
        file_name = %sanitize(file_name),
        "payload_hash_warning"
    );
}

/// Emit one empty-list or idle notice.
///
/// The UI layer renders `[cakwe] subject: text` to standard error.
/// A list command emits the event for an empty list. The stats
/// command emits the event with no active job.
pub(crate) fn emit_empty_notice(subject: &str, text: &str) {
    tracing::info!(
        name: "empty_notice",
        target: UI_TARGET,
        subject = %sanitize(subject),
        text = %sanitize(text),
        "empty_notice"
    );
}

/// Emit a request to clear each active client bar.
pub(crate) fn emit_progress_finish(parent: Option<&Span>) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    tracing::info!(
        name: "progress_finish",
        target: UI_TARGET,
        parent: parent,
        "progress_finish"
    );
}

/// Emit the boot start event.
///
/// The UI layer renders `[cakwe] boot: starting`.
pub(crate) fn emit_boot_started(parent: Option<&Span>) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    tracing::info!(
        name: "boot_started",
        target: UI_TARGET,
        parent: parent,
        "boot_started"
    );
}

/// Emit one boot report event.
///
/// The `phase` field is absent on success. A phase millisecond field is
/// absent when boot did not complete that phase.
pub(crate) fn emit_boot_report(parent: Option<&Span>, report: &BootReport) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    let phase = report.phase.map(|phase| sanitize(phase.as_str()));
    tracing::info!(
        name: "boot_report",
        target: UI_TARGET,
        parent: parent,
        outcome = %sanitize(report.outcome.as_str()),
        phase = phase.as_deref(),
        time_taken_ms = duration_ms(report.time_taken),
        disk_ms = report.phase_time(BootPhase::Disk).map(duration_ms),
        vm_ms = report.phase_time(BootPhase::Vm).map(duration_ms),
        guest_ms = report.phase_time(BootPhase::Guest).map(duration_ms),
        root_ms = report.phase_time(BootPhase::Root).map(duration_ms),
        monitor_ms = report.phase_time(BootPhase::Monitor).map(duration_ms),
        mounts_ms = report.phase_time(BootPhase::Mounts).map(duration_ms),
        network_ms = report.phase_time(BootPhase::Network).map(duration_ms),
        "boot_report"
    );
}

/// Emit the start of one step.
pub(crate) fn emit_step_started(parent: Option<&Span>, index: u32, label: &str) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    tracing::info!(
        name: "step_started",
        target: UI_TARGET,
        parent: parent,
        index = index,
        label = %sanitize(label),
        "step_started"
    );
}

/// Emit the stderr marker line of one step.
pub(crate) fn emit_step_stderr_header(parent: Option<&Span>, index: u32, label: &str) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    tracing::info!(
        name: "step_stderr_header",
        target: UI_TARGET,
        parent: parent,
        index = index,
        label = %sanitize(label),
        "step_stderr_header"
    );
}

/// Emit the finish of one step.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_step_finished(
    parent: Option<&Span>,
    index: u32,
    label: &str,
    timed_out: bool,
    exit_code: i32,
    truncated: bool,
    stdout_bytes: u64,
    stderr_bytes: u64,
) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    tracing::info!(
        name: "step_finished",
        target: UI_TARGET,
        parent: parent,
        index = index,
        label = %sanitize(label),
        timed_out = timed_out,
        exit_code = exit_code,
        truncated = truncated,
        stdout_bytes = stdout_bytes,
        stderr_bytes = stderr_bytes,
        "step_finished"
    );
}

/// Emit one guest output chunk report. The event holds byte counts only.
///
/// The server emits this event from the output callback. The level
/// is debug. The event holds no guest bytes.
pub(crate) fn emit_step_output(parent: Option<&Span>, index: u32, stream: &str, bytes: u64) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    tracing::debug!(
        name: "step_output",
        target: SERVER_TARGET,
        parent: parent,
        index = index,
        stream = %sanitize(stream),
        bytes = bytes,
        "step_output"
    );
}

/// Emit the truncation line of one step.
pub(crate) fn emit_step_truncated(parent: Option<&Span>, index: u32, label: &str) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    tracing::info!(
        name: "step_truncated",
        target: UI_TARGET,
        parent: parent,
        index = index,
        label = %sanitize(label),
        "step_truncated"
    );
}

/// Encode the mount deltas of one step report as one text field.
///
/// Each entry is `path=delta`. A comma joins the entries. Guest
/// mount paths hold no comma or equals sign. The UI layer parses
/// the text back to mount values.
fn encode_mount_deltas(report: &StepReport) -> String {
    report
        .mounts
        .iter()
        .map(|mount| format!("{}={}", sanitize(&mount.path), mount.delta_used_bytes))
        .collect::<Vec<_>>()
        .join(",")
}

/// Emit the measured report of one step.
pub(crate) fn emit_step_report(
    parent: Option<&Span>,
    index: u32,
    label: &str,
    report: &StepReport,
) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    tracing::info!(
        name: "step_report",
        target: UI_TARGET,
        parent: parent,
        index = index,
        label = %sanitize(label),
        step_name = %sanitize(&report.step_name),
        time_taken_ms = duration_ms(report.time_taken),
        cpu_seconds_ms = duration_ms(report.cpu_seconds),
        cpu_percent_avg = report.cpu_percent_avg,
        cpu_peak_percent = report.cpu_peak_percent,
        ram_peak_bytes = report.ram_peak_bytes,
        net_rx_bytes = report.net_rx_bytes,
        net_tx_bytes = report.net_tx_bytes,
        disk_read_bytes = report.disk_read_bytes,
        disk_written_bytes = report.disk_written_bytes,
        mount_count = u64::try_from(report.mounts.len()).unwrap_or(u64::MAX),
        mount_deltas = %encode_mount_deltas(report),
        "step_report"
    );
}

/// Emit the measured report of one job.
pub(crate) fn emit_job_report(parent: Option<&Span>, report: &JobReport) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    tracing::info!(
        name: "job_report",
        target: UI_TARGET,
        parent: parent,
        time_taken_ms = duration_ms(report.time_taken),
        cpu_seconds_ms = duration_ms(report.cpu_seconds_total),
        cpu_percent_avg = report.cpu_percent_avg,
        cpu_peak_percent = report.cpu_peak_percent,
        ram_peak_bytes = report.ram_peak_bytes,
        ram_peak_step = %sanitize(report.ram_peak_step.as_deref().unwrap_or_default()),
        net_rx_bytes = report.net_rx_bytes,
        net_tx_bytes = report.net_tx_bytes,
        net_total_bytes = report.net_total_bytes,
        disk_read_bytes = report.disk_read_bytes,
        disk_written_bytes = report.disk_written_bytes,
        disk_total_bytes = report.disk_total_bytes,
        host_disk_count = u64::try_from(report.host_disks.len()).unwrap_or(u64::MAX),
        host_total_bytes = report.host_total_bytes,
        host_delta_present = report.host_delta_bytes.is_some(),
        host_delta_bytes = report.host_delta_bytes.unwrap_or(0),
        "job_report"
    );
}

/// Emit the finish of one job.
pub(crate) fn emit_job_finished(
    parent: Option<&Span>,
    exit_code: i64,
    steps: u64,
    duration_ms: u64,
) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    tracing::info!(
        name: "job_finished",
        target: UI_TARGET,
        parent: parent,
        exit_code = exit_code,
        steps = steps,
        duration_ms = duration_ms,
        "job_finished"
    );
}

/// Emit one queued job notice for admission waiting.
///
/// The server emits the event from the queued callback. The UI layer
/// renders one wait line. An empty reason names the resources.
/// A position of zero names an unknown position.
pub(crate) fn emit_job_queued(parent: Option<&Span>, reason: &str, position: u32, waited_ms: u64) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    tracing::info!(
        name: "job_queued",
        target: UI_TARGET,
        parent: parent,
        reason = %sanitize(reason),
        position = u64::from(position),
        waited_ms = waited_ms,
        "job_queued"
    );
}

/// Emit one job cleanup finish notice.
///
/// The server emits the event when a job task ends after the
/// client cancel flag stopped the run. The cancelled RPC finish
/// line comes first; this event records that the session cleanup
/// completed and its volume locks are released.
pub(crate) fn emit_job_cleanup_finished(parent: Option<&Span>) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    tracing::info!(
        name: "job_cleanup_finished",
        target: SERVER_TARGET,
        parent: parent,
        "job_cleanup_finished"
    );
}

/// Emit one job cancellation notice.
///
/// The server emits the event when a cancelled run returns after
/// teardown. The event records the cancellation before the cleanup
/// finished notice and does not depend on a response stream drop.
pub(crate) fn emit_job_cancelled(parent: Option<&Span>, image: &str) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    tracing::warn!(
        name: "job_cancelled",
        target: SERVER_TARGET,
        parent: parent,
        image = %sanitize(image),
        "job_cancelled"
    );
}

/// Emit one job cleanup timeout warning.
///
/// The server emits the event when the grace watcher aborts a
/// job task that did not finish after the client disconnected.
/// The blocking session may still unwind on its own thread; the
/// event records that the server stopped waiting for it.
pub(crate) fn emit_job_cleanup_timeout(parent: Option<&Span>, image: &str, grace_secs: u64) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    tracing::warn!(
        name: "job_cleanup_timeout",
        target: SERVER_TARGET,
        parent: parent,
        image = %sanitize(image),
        grace_secs = grace_secs,
        "job_cleanup_timeout"
    );
}

/// Emit the start of one snapshot receive on the server.
pub(crate) fn emit_snapshot_receive_started(parent: Option<&Span>, snapshot_id: &str, path: &str) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    tracing::info!(
        name: "snapshot_receive_started",
        target: SERVER_TARGET,
        parent: parent,
        snapshot_id = %sanitize(snapshot_id),
        path = %sanitize(path),
        "snapshot_receive_started"
    );
}

/// Emit one snapshot receive progress report at debug level.
pub(crate) fn emit_snapshot_receive_progress(
    parent: Option<&Span>,
    snapshot_id: &str,
    path: &str,
    received_bytes: u64,
) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    tracing::debug!(
        name: "snapshot_receive_progress",
        target: SERVER_TARGET,
        parent: parent,
        snapshot_id = %sanitize(snapshot_id),
        path = %sanitize(path),
        received_bytes = received_bytes,
        "snapshot_receive_progress"
    );
}

/// Emit the finish of one snapshot receive on the server.
pub(crate) fn emit_snapshot_receive_finished(
    parent: Option<&Span>,
    snapshot_id: &str,
    path: &str,
    received_bytes: u64,
) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    tracing::info!(
        name: "snapshot_receive_finished",
        target: SERVER_TARGET,
        parent: parent,
        snapshot_id = %sanitize(snapshot_id),
        path = %sanitize(path),
        received_bytes = received_bytes,
        "snapshot_receive_finished"
    );
}

/// Emit one core progress event as a `progress` tracing event.
///
/// Stage boundaries log at info level. Byte progress logs at debug
/// level. The client UI layer accepts each level. The server format
/// layer drops debug events at the default level.
pub(crate) fn emit_progress(event: &ProgressEvent, parent: Option<&Span>) {
    let none = Span::none();
    let parent = parent.unwrap_or(&none);
    match event {
        ProgressEvent::PullStarted { reference } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "pull_started",
            reference = %sanitize(reference),
            "progress"
        ),
        ProgressEvent::ManifestResolved {
            manifest_digest,
            platform,
            layers,
            total_layer_bytes,
        } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "manifest_resolved",
            manifest_digest = %sanitize(manifest_digest),
            platform = %sanitize(platform),
            layers = u64::try_from(*layers).unwrap_or(u64::MAX),
            total_layer_bytes = total_layer_bytes,
            "progress"
        ),
        ProgressEvent::LayerDownloadStarted {
            index,
            total,
            digest,
            total_bytes,
        } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "layer_download_started",
            index = u64::try_from(*index).unwrap_or(u64::MAX),
            total = u64::try_from(*total).unwrap_or(u64::MAX),
            digest = %sanitize(digest),
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::LayerDownloadProgress {
            index,
            total,
            digest,
            done_bytes,
            total_bytes,
        } => tracing::debug!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "layer_download_progress",
            index = u64::try_from(*index).unwrap_or(u64::MAX),
            total = u64::try_from(*total).unwrap_or(u64::MAX),
            digest = %sanitize(digest),
            done_bytes = done_bytes,
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::LayerDownloaded {
            index,
            total,
            digest,
            total_bytes,
            elapsed,
        } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "layer_downloaded",
            index = u64::try_from(*index).unwrap_or(u64::MAX),
            total = u64::try_from(*total).unwrap_or(u64::MAX),
            digest = %sanitize(digest),
            total_bytes = total_bytes,
            elapsed_ms = duration_ms(*elapsed),
            "progress"
        ),
        ProgressEvent::LayerCached {
            index,
            total,
            digest,
            total_bytes,
        } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "layer_cached",
            index = u64::try_from(*index).unwrap_or(u64::MAX),
            total = u64::try_from(*total).unwrap_or(u64::MAX),
            digest = %sanitize(digest),
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::PullFinished {
            reference,
            manifest_digest,
            downloaded_layers,
            cached_layers,
            image_existed,
        } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "pull_finished",
            reference = %sanitize(reference),
            manifest_digest = %sanitize(manifest_digest),
            downloaded_layers = u64::try_from(*downloaded_layers).unwrap_or(u64::MAX),
            cached_layers = u64::try_from(*cached_layers).unwrap_or(u64::MAX),
            image_existed = image_existed,
            "progress"
        ),
        ProgressEvent::BaseDiskBuildStarted {
            reference,
            manifest_digest,
            layers,
        } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "base_disk_build_started",
            reference = %sanitize(reference),
            manifest_digest = %sanitize(manifest_digest),
            layers = u64::try_from(*layers).unwrap_or(u64::MAX),
            "progress"
        ),
        ProgressEvent::LayerExtractStarted {
            index,
            total,
            digest,
        } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "layer_extract_started",
            index = u64::try_from(*index).unwrap_or(u64::MAX),
            total = u64::try_from(*total).unwrap_or(u64::MAX),
            digest = %sanitize(digest),
            "progress"
        ),
        ProgressEvent::LayerExtractProgress {
            index,
            total,
            digest,
            done_bytes,
            total_bytes,
        } => tracing::debug!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "layer_extract_progress",
            index = u64::try_from(*index).unwrap_or(u64::MAX),
            total = u64::try_from(*total).unwrap_or(u64::MAX),
            digest = %sanitize(digest),
            done_bytes = done_bytes,
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::LayerExtracted {
            index,
            total,
            digest,
            elapsed,
        } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "layer_extracted",
            index = u64::try_from(*index).unwrap_or(u64::MAX),
            total = u64::try_from(*total).unwrap_or(u64::MAX),
            digest = %sanitize(digest),
            elapsed_ms = duration_ms(*elapsed),
            "progress"
        ),
        ProgressEvent::DiskConvertProgress {
            done_bytes,
            total_bytes,
        } => tracing::debug!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "disk_convert_progress",
            done_bytes = done_bytes,
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::ExportStarted { total_bytes } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "export_started",
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::ExportProgress {
            done_bytes,
            total_bytes,
        } => tracing::debug!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "export_progress",
            done_bytes = done_bytes,
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::ExportFinished {
            done_bytes,
            total_bytes,
        } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "export_finished",
            done_bytes = done_bytes,
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::SnapshotSpoolStarted { label, total_bytes } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "snapshot_spool_started",
            label = %sanitize(label),
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::SnapshotSpoolProgress {
            label,
            done_bytes,
            total_bytes,
        } => tracing::debug!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "snapshot_spool_progress",
            label = %sanitize(label),
            done_bytes = done_bytes,
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::SnapshotSpoolFinished {
            label,
            done_bytes,
            total_bytes,
        } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "snapshot_spool_finished",
            label = %sanitize(label),
            done_bytes = done_bytes,
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::SnapshotUploadStarted { label, total_bytes } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "snapshot_upload_started",
            label = %sanitize(label),
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::SnapshotUploadProgress {
            label,
            done_bytes,
            total_bytes,
        } => tracing::debug!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "snapshot_upload_progress",
            label = %sanitize(label),
            done_bytes = done_bytes,
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::SnapshotUploadFinished {
            label,
            done_bytes,
            total_bytes,
        } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "snapshot_upload_finished",
            label = %sanitize(label),
            done_bytes = done_bytes,
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::VolumeCompactStarted { label, total_bytes } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "volume_compact_started",
            label = %sanitize(label),
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::VolumeCompactProgress {
            label,
            done_bytes,
            total_bytes,
        } => tracing::debug!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "volume_compact_progress",
            label = %sanitize(label),
            done_bytes = done_bytes,
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::VolumeCompactFinished {
            label,
            done_bytes,
            total_bytes,
            completed,
        } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "volume_compact_finished",
            label = %sanitize(label),
            done_bytes = done_bytes,
            total_bytes = total_bytes,
            completed = completed,
            "progress"
        ),
        ProgressEvent::VolumeSaveStarted { label, total_bytes } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "volume_save_started",
            label = %sanitize(label),
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::VolumeSaveProgress {
            label,
            done_bytes,
            total_bytes,
        } => tracing::debug!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "volume_save_progress",
            label = %sanitize(label),
            done_bytes = done_bytes,
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::VolumeSaveFinished {
            label,
            done_bytes,
            total_bytes,
            stored_bytes,
        } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "volume_save_finished",
            label = %sanitize(label),
            done_bytes = done_bytes,
            total_bytes = total_bytes,
            stored_bytes = stored_bytes,
            "progress"
        ),
        ProgressEvent::VolumeSaveCancelled {
            label,
            done_bytes,
            total_bytes,
        } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "volume_save_cancelled",
            label = %sanitize(label),
            done_bytes = done_bytes,
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::DiskStored {
            virtual_bytes,
            stored_bytes,
        } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "disk_stored",
            virtual_bytes = virtual_bytes,
            stored_bytes = stored_bytes,
            "progress"
        ),
        ProgressEvent::BaseDiskReady {
            manifest_digest,
            virtual_bytes,
            stored_bytes,
        } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "base_disk_ready",
            manifest_digest = %sanitize(manifest_digest),
            virtual_bytes = virtual_bytes,
            stored_bytes = stored_bytes,
            "progress"
        ),
        ProgressEvent::BaseDiskCached { manifest_digest } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "base_disk_cached",
            manifest_digest = %sanitize(manifest_digest),
            "progress"
        ),
        ProgressEvent::PrepareStarted { volumes, snapshots } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "prepare_started",
            volumes = u64::try_from(*volumes).unwrap_or(u64::MAX),
            snapshots = u64::try_from(*snapshots).unwrap_or(u64::MAX),
            "progress"
        ),
        ProgressEvent::PrepareFinished { elapsed, completed } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "prepare_finished",
            elapsed_ms = duration_ms(*elapsed),
            completed = completed,
            "progress"
        ),
        ProgressEvent::VolumePrepareStarted { label, total_bytes } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "volume_prepare_started",
            label = %sanitize(label),
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::VolumePrepareProgress {
            label,
            done_bytes,
            total_bytes,
        } => tracing::debug!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "volume_prepare_progress",
            label = %sanitize(label),
            done_bytes = done_bytes,
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::VolumePrepareFinished {
            label,
            done_bytes,
            total_bytes,
            elapsed,
            completed,
        } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "volume_prepare_finished",
            label = %sanitize(label),
            done_bytes = done_bytes,
            total_bytes = total_bytes,
            elapsed_ms = duration_ms(*elapsed),
            completed = completed,
            "progress"
        ),
        ProgressEvent::SnapshotPrepareStarted { label } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "snapshot_prepare_started",
            label = %sanitize(label),
            "progress"
        ),
        ProgressEvent::SnapshotPrepareProgress {
            label,
            done_bytes,
            total_bytes,
        } => tracing::debug!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "snapshot_prepare_progress",
            label = %sanitize(label),
            done_bytes = done_bytes,
            total_bytes = total_bytes,
            "progress"
        ),
        ProgressEvent::SnapshotPrepareFinished {
            label,
            done_bytes,
            total_bytes,
            elapsed,
            completed,
        } => tracing::info!(
            name: "progress", target: UI_TARGET, parent: parent,
            progress_kind = "snapshot_prepare_finished",
            label = %sanitize(label),
            done_bytes = done_bytes,
            total_bytes = total_bytes,
            elapsed_ms = duration_ms(*elapsed),
            completed = completed,
            "progress"
        ),
        _ => {}
    }
}

/// Return a progress sink that emits each event as a tracing event.
///
/// The caller passes the run span for events in callback closures.
/// The sink passes the span as the parent of each event.
pub(crate) fn progress_sink(parent: Option<Span>) -> Progress {
    Progress::from_closure(move |event| emit_progress(event, parent.as_ref()))
}

/// The throttle state for one active byte progress stage.
#[derive(Debug)]
struct ProgressStage {
    /// The total bytes of the active progress sequence.
    total_bytes: u64,
    /// The last done byte count reported to this stage.
    last_done_bytes: u64,
    /// The byte and time gate for periodic reports.
    throttle: ProgressThrottle,
}

impl ProgressStage {
    /// Create a fresh stage for one total size.
    fn new(total_bytes: u64) -> Self {
        Self {
            total_bytes,
            last_done_bytes: 0,
            throttle: ProgressThrottle::new(),
        }
    }
}

/// The gate state for periodic server progress logs.
#[derive(Debug, Default)]
pub(crate) struct ProgressLogState {
    /// The byte and time gate for each active byte progress stage.
    stages: HashMap<String, ProgressStage>,
}

impl ProgressLogState {
    /// Create a gate state with no active stage.
    pub(crate) fn new() -> Self {
        Self::default()
    }
}

/// Return `true` when the event marks a stage boundary.
fn progress_is_boundary(event: &ProgressEvent) -> bool {
    !matches!(
        event,
        ProgressEvent::LayerDownloadProgress { .. }
            | ProgressEvent::LayerExtractProgress { .. }
            | ProgressEvent::DiskConvertProgress { .. }
            | ProgressEvent::ExportProgress { .. }
            | ProgressEvent::SnapshotSpoolProgress { .. }
            | ProgressEvent::SnapshotUploadProgress { .. }
            | ProgressEvent::VolumeCompactProgress { .. }
            | ProgressEvent::VolumeSaveProgress { .. }
            | ProgressEvent::VolumePrepareProgress { .. }
            | ProgressEvent::SnapshotPrepareProgress { .. }
    )
}

/// Return the stage key of one byte progress event.
fn progress_stage_key(event: &ProgressEvent) -> String {
    match event {
        ProgressEvent::LayerDownloadProgress { digest, .. } => format!("download:{digest}"),
        ProgressEvent::LayerExtractProgress { digest, .. } => format!("extract:{digest}"),
        ProgressEvent::DiskConvertProgress { .. } => "disk-convert".to_owned(),
        ProgressEvent::ExportProgress { .. } => "export".to_owned(),
        ProgressEvent::SnapshotSpoolProgress { label, .. } => format!("spool:{label}"),
        ProgressEvent::SnapshotUploadProgress { label, .. } => format!("upload:{label}"),
        ProgressEvent::VolumeCompactProgress { label, .. } => format!("volume-compact:{label}"),
        ProgressEvent::VolumeSaveProgress { label, .. } => format!("volume-save:{label}"),
        ProgressEvent::VolumePrepareProgress { label, .. } => format!("volume-prepare:{label}"),
        ProgressEvent::SnapshotPrepareProgress { label, .. } => format!("snapshot-prepare:{label}"),
        _ => String::new(),
    }
}

/// Return the throttle key that one boundary event clears.
///
/// Each concurrent stage keeps its own throttle. A start or finish
/// event clears only its own stage key.
fn progress_boundary_stage_key(event: &ProgressEvent) -> Option<String> {
    match event {
        ProgressEvent::LayerDownloadStarted { digest, .. }
        | ProgressEvent::LayerDownloaded { digest, .. }
        | ProgressEvent::LayerCached { digest, .. } => Some(format!("download:{digest}")),
        ProgressEvent::LayerExtractStarted { digest, .. }
        | ProgressEvent::LayerExtracted { digest, .. } => Some(format!("extract:{digest}")),
        ProgressEvent::ExportStarted { .. } | ProgressEvent::ExportFinished { .. } => {
            Some("export".to_owned())
        }
        ProgressEvent::SnapshotSpoolStarted { label, .. }
        | ProgressEvent::SnapshotSpoolFinished { label, .. } => Some(format!("spool:{label}")),
        ProgressEvent::SnapshotUploadStarted { label, .. }
        | ProgressEvent::SnapshotUploadFinished { label, .. } => Some(format!("upload:{label}")),
        ProgressEvent::VolumeCompactStarted { label, .. }
        | ProgressEvent::VolumeCompactFinished { label, .. } => {
            Some(format!("volume-compact:{label}"))
        }
        ProgressEvent::BaseDiskBuildStarted { .. }
        | ProgressEvent::BaseDiskReady { .. }
        | ProgressEvent::BaseDiskCached { .. }
        | ProgressEvent::DiskStored { .. } => Some("disk-convert".to_owned()),
        ProgressEvent::VolumeSaveStarted { label, .. }
        | ProgressEvent::VolumeSaveFinished { label, .. }
        | ProgressEvent::VolumeSaveCancelled { label, .. } => Some(format!("volume-save:{label}")),
        ProgressEvent::VolumePrepareStarted { label, .. }
        | ProgressEvent::VolumePrepareFinished { label, .. } => {
            Some(format!("volume-prepare:{label}"))
        }
        ProgressEvent::SnapshotPrepareStarted { label }
        | ProgressEvent::SnapshotPrepareFinished { label, .. } => {
            Some(format!("snapshot-prepare:{label}"))
        }
        _ => None,
    }
}

/// Emit one server progress event with stage boundary and periodic rules.
///
/// Boundary events emit at once. Byte events emit when the shared
/// throttle reports the event. A new stage starts a fresh throttle.
#[expect(
    clippy::expect_used,
    reason = "lock poisoning is fatal; a poisoned server progress state must not drop stage events silently"
)]
pub(crate) fn emit_server_progress(
    state: &Arc<Mutex<ProgressLogState>>,
    event: &ProgressEvent,
    parent: Option<&Span>,
) {
    let mut state = state.lock().expect("server progress state lock poisoned");
    if progress_is_boundary(event) {
        if let Some(key) = progress_boundary_stage_key(event) {
            state.stages.remove(&key);
        }
        drop(state);
        emit_progress(event, parent);
        return;
    }
    let Some(ui) = UiProgress::from_event(event) else {
        return;
    };
    let Some((done, total)) = ui.byte_counts() else {
        return;
    };
    let key = progress_stage_key(event);
    let due = match state.stages.remove(&key) {
        Some(mut stage) => {
            if stage.total_bytes != total || done < stage.last_done_bytes {
                stage = ProgressStage::new(total);
            }
            let due = stage.throttle.should_report(done);
            stage.last_done_bytes = done;
            if done < total {
                state.stages.insert(key, stage);
            }
            due
        }
        None => {
            let mut stage = ProgressStage::new(total);
            let due = stage.throttle.should_report(done);
            stage.last_done_bytes = done;
            if done < total {
                state.stages.insert(key, stage);
            }
            due
        }
    };
    drop(state);
    if due {
        emit_progress(event, parent);
    }
}

/// Return a server progress sink with stage boundary and periodic rules.
///
/// The sink shares `state` across concurrent background work. Each byte
/// progress stage keeps its own throttle. Boundary events emit at once.
pub(crate) fn server_progress_sink(
    state: Arc<Mutex<ProgressLogState>>,
    parent: Option<Span>,
) -> Progress {
    Progress::from_closure(move |event| emit_server_progress(&state, event, parent.as_ref()))
}

/// One field value from a tracing event.
#[derive(Clone, Debug, PartialEq)]
enum FieldValue {
    /// A text value.
    Text(String),
    /// An unsigned integer value.
    Unsigned(u64),
    /// A signed integer value.
    Signed(i64),
    /// A decimal value.
    Decimal(f64),
    /// A boolean value.
    Truth(bool),
}

impl FieldValue {
    /// Return the value as text.
    fn as_text(&self) -> String {
        match self {
            Self::Text(text) => text.clone(),
            Self::Unsigned(value) => value.to_string(),
            Self::Signed(value) => value.to_string(),
            Self::Decimal(value) => value.to_string(),
            Self::Truth(value) => value.to_string(),
        }
    }
}

/// The collected fields of one tracing event.
#[derive(Default, Debug)]
struct Fields {
    /// The field values by field name.
    values: HashMap<String, FieldValue>,
}

impl Fields {
    /// Return one text field. Return empty text for a missing field.
    fn text(&self, name: &str) -> String {
        match self.values.get(name) {
            Some(value) => value.as_text(),
            None => String::new(),
        }
    }

    /// Return `true` when the event holds the field.
    fn has(&self, name: &str) -> bool {
        self.values.contains_key(name)
    }

    /// Return one unsigned field. Return zero for a missing field.
    fn unsigned(&self, name: &str) -> u64 {
        match self.values.get(name) {
            Some(FieldValue::Unsigned(value)) => *value,
            Some(FieldValue::Signed(value)) => u64::try_from(*value).unwrap_or(0),
            Some(FieldValue::Text(text)) => text.parse().unwrap_or(0),
            Some(FieldValue::Decimal(value)) => {
                if value.is_finite() && *value >= 0.0 {
                    *value as u64
                } else {
                    0
                }
            }
            Some(FieldValue::Truth(value)) => u64::from(*value),
            None => 0,
        }
    }

    /// Return one signed field. Return zero for a missing field.
    fn signed(&self, name: &str) -> i64 {
        match self.values.get(name) {
            Some(FieldValue::Signed(value)) => *value,
            Some(FieldValue::Unsigned(value)) => i64::try_from(*value).unwrap_or(i64::MAX),
            Some(FieldValue::Text(text)) => text.parse().unwrap_or(0),
            Some(FieldValue::Decimal(value)) => {
                if value.is_finite() {
                    *value as i64
                } else {
                    0
                }
            }
            Some(FieldValue::Truth(value)) => i64::from(*value),
            None => 0,
        }
    }

    /// Return one decimal field. Return zero for a missing field.
    fn decimal(&self, name: &str) -> f64 {
        match self.values.get(name) {
            Some(FieldValue::Decimal(value)) => *value,
            Some(FieldValue::Unsigned(value)) => *value as f64,
            Some(FieldValue::Signed(value)) => *value as f64,
            Some(FieldValue::Text(text)) => text.parse().unwrap_or(0.0),
            Some(FieldValue::Truth(value)) => f64::from(u8::from(*value)),
            None => 0.0,
        }
    }

    /// Return one boolean field. Return `false` for a missing field.
    fn truth(&self, name: &str) -> bool {
        match self.values.get(name) {
            Some(FieldValue::Truth(value)) => *value,
            Some(FieldValue::Text(text)) => text == "true",
            Some(FieldValue::Unsigned(value)) => *value != 0,
            Some(FieldValue::Signed(value)) => *value != 0,
            Some(FieldValue::Decimal(value)) => *value != 0.0,
            None => false,
        }
    }
}

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.values.insert(
            field.name().to_owned(),
            FieldValue::Text(format!("{value:?}")),
        );
    }

    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.values
            .insert(field.name().to_owned(), FieldValue::Signed(value));
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.values
            .insert(field.name().to_owned(), FieldValue::Unsigned(value));
    }

    fn record_f64(&mut self, field: &tracing::field::Field, value: f64) {
        self.values
            .insert(field.name().to_owned(), FieldValue::Decimal(value));
    }

    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.values
            .insert(field.name().to_owned(), FieldValue::Truth(value));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.values
            .insert(field.name().to_owned(), FieldValue::Text(value.to_owned()));
    }

    fn record_error(
        &mut self,
        field: &tracing::field::Field,
        value: &(dyn std::error::Error + 'static),
    ) {
        self.values
            .insert(field.name().to_owned(), FieldValue::Text(value.to_string()));
    }
}

/// Return one unsigned field as `usize`. Cap the value at `usize` range.
fn field_usize(fields: &Fields, name: &str) -> usize {
    usize::try_from(fields.unsigned(name)).unwrap_or(usize::MAX)
}

/// Build one client progress value from collected fields.
fn progress_from_fields(fields: &Fields) -> Option<UiProgress> {
    let kind = fields.text("progress_kind");
    let digest = || fields.text("digest");
    let label = || fields.text("label");
    let index = || field_usize(fields, "index");
    let total = || field_usize(fields, "total");
    let done = || fields.unsigned("done_bytes");
    let total_bytes = || fields.unsigned("total_bytes");
    Some(match kind.as_str() {
        "pull_started" => UiProgress::PullStarted {
            reference: fields.text("reference"),
        },
        "manifest_resolved" => UiProgress::ManifestResolved {
            manifest_digest: fields.text("manifest_digest"),
            platform: fields.text("platform"),
            layers: field_usize(fields, "layers"),
            total_layer_bytes: fields.unsigned("total_layer_bytes"),
        },
        "layer_download_started" => UiProgress::LayerDownloadStarted {
            index: index(),
            total: total(),
            digest: digest(),
            size_bytes: fields.unsigned("total_bytes"),
        },
        "layer_download_progress" => UiProgress::LayerDownloadProgress {
            index: index(),
            total: total(),
            digest: digest(),
            done_bytes: done(),
            total_bytes: total_bytes(),
        },
        "layer_downloaded" => UiProgress::LayerDownloaded {
            index: index(),
            total: total(),
            digest: digest(),
            size_bytes: fields.unsigned("total_bytes"),
            elapsed_ms: fields.unsigned("elapsed_ms"),
        },
        "layer_cached" => UiProgress::LayerCached {
            index: index(),
            total: total(),
            digest: digest(),
            size_bytes: fields.unsigned("total_bytes"),
        },
        "pull_finished" => UiProgress::PullFinished {
            reference: fields.text("reference"),
            manifest_digest: fields.text("manifest_digest"),
            downloaded: field_usize(fields, "downloaded_layers"),
            cached: field_usize(fields, "cached_layers"),
            image_existed: fields.truth("image_existed"),
        },
        "base_disk_build_started" => UiProgress::BaseDiskBuildStarted {
            reference: fields.text("reference"),
            manifest_digest: fields.text("manifest_digest"),
            layers: field_usize(fields, "layers"),
        },
        "layer_extract_started" => UiProgress::LayerExtractStarted {
            index: index(),
            total: total(),
            digest: digest(),
        },
        "layer_extract_progress" => UiProgress::LayerExtractProgress {
            index: index(),
            total: total(),
            digest: digest(),
            done_bytes: done(),
            total_bytes: total_bytes(),
        },
        "layer_extracted" => UiProgress::LayerExtracted {
            index: index(),
            total: total(),
            digest: digest(),
            elapsed_ms: fields.unsigned("elapsed_ms"),
        },
        "disk_convert_progress" => UiProgress::DiskConvertProgress {
            done_bytes: done(),
            total_bytes: total_bytes(),
        },
        "export_started" => UiProgress::ExportStarted {
            total_bytes: total_bytes(),
        },
        "export_progress" => UiProgress::ExportProgress {
            done_bytes: done(),
            total_bytes: total_bytes(),
        },
        "export_finished" => UiProgress::ExportFinished {
            done_bytes: done(),
            total_bytes: total_bytes(),
        },
        "snapshot_spool_started" => UiProgress::SnapshotSpoolStarted {
            label: label(),
            total_bytes: total_bytes(),
        },
        "snapshot_spool_progress" => UiProgress::SnapshotSpoolProgress {
            label: label(),
            done_bytes: done(),
            total_bytes: total_bytes(),
        },
        "snapshot_spool_finished" => UiProgress::SnapshotSpoolFinished {
            label: label(),
            done_bytes: done(),
            total_bytes: total_bytes(),
        },
        "snapshot_upload_started" => UiProgress::SnapshotUploadStarted {
            label: label(),
            total_bytes: total_bytes(),
        },
        "snapshot_upload_progress" => UiProgress::SnapshotUploadProgress {
            label: label(),
            done_bytes: done(),
            total_bytes: total_bytes(),
        },
        "snapshot_upload_finished" => UiProgress::SnapshotUploadFinished {
            label: label(),
            done_bytes: done(),
            total_bytes: total_bytes(),
        },
        "volume_compact_started" => UiProgress::VolumeCompactStarted {
            label: label(),
            total_bytes: total_bytes(),
        },
        "volume_compact_progress" => UiProgress::VolumeCompactProgress {
            label: label(),
            done_bytes: done(),
            total_bytes: total_bytes(),
        },
        "volume_compact_finished" => UiProgress::VolumeCompactFinished {
            label: label(),
            done_bytes: done(),
            total_bytes: total_bytes(),
            completed: fields.truth("completed"),
        },
        "volume_save_started" => UiProgress::VolumeSaveStarted {
            label: label(),
            total_bytes: total_bytes(),
        },
        "volume_save_progress" => UiProgress::VolumeSaveProgress {
            label: label(),
            done_bytes: done(),
            total_bytes: total_bytes(),
        },
        "volume_save_finished" => UiProgress::VolumeSaveFinished {
            label: label(),
            done_bytes: done(),
            total_bytes: total_bytes(),
            stored_bytes: fields.unsigned("stored_bytes"),
        },
        "volume_save_cancelled" => UiProgress::VolumeSaveCancelled {
            label: label(),
            done_bytes: done(),
            total_bytes: total_bytes(),
        },
        "disk_stored" => UiProgress::DiskStored {
            virtual_bytes: fields.unsigned("virtual_bytes"),
            stored_bytes: fields.unsigned("stored_bytes"),
        },
        "base_disk_ready" => UiProgress::BaseDiskReady {
            manifest_digest: fields.text("manifest_digest"),
            virtual_bytes: fields.unsigned("virtual_bytes"),
            stored_bytes: fields.unsigned("stored_bytes"),
        },
        "base_disk_cached" => UiProgress::BaseDiskCached {
            manifest_digest: fields.text("manifest_digest"),
        },
        "prepare_started" => UiProgress::PrepareStarted {
            volumes: field_usize(fields, "volumes"),
            snapshots: field_usize(fields, "snapshots"),
        },
        "prepare_finished" => UiProgress::PrepareFinished {
            elapsed_ms: fields.unsigned("elapsed_ms"),
            completed: fields.truth("completed"),
        },
        "volume_prepare_started" => UiProgress::VolumePrepareStarted {
            label: label(),
            total_bytes: total_bytes(),
        },
        "volume_prepare_progress" => UiProgress::VolumePrepareProgress {
            label: label(),
            done_bytes: done(),
            total_bytes: total_bytes(),
        },
        "volume_prepare_finished" => UiProgress::VolumePrepareFinished {
            label: label(),
            done_bytes: done(),
            total_bytes: total_bytes(),
            elapsed_ms: fields.unsigned("elapsed_ms"),
            completed: fields.truth("completed"),
        },
        "snapshot_prepare_started" => UiProgress::SnapshotPrepareStarted { label: label() },
        "snapshot_prepare_progress" => UiProgress::SnapshotPrepareProgress {
            label: label(),
            done_bytes: done(),
            total_bytes: total_bytes(),
        },
        "snapshot_prepare_finished" => UiProgress::SnapshotPrepareFinished {
            label: label(),
            done_bytes: done(),
            total_bytes: total_bytes(),
            elapsed_ms: fields.unsigned("elapsed_ms"),
            completed: fields.truth("completed"),
        },
        _ => return None,
    })
}

/// Build one step report from collected fields.
fn step_report_from_fields(fields: &Fields) -> StepReport {
    let mut report = StepReport::default();
    report.step_name = fields.text("step_name");
    report.time_taken = Duration::from_millis(fields.unsigned("time_taken_ms"));
    report.cpu_seconds = Duration::from_millis(fields.unsigned("cpu_seconds_ms"));
    report.cpu_percent_avg = fields.decimal("cpu_percent_avg");
    report.cpu_peak_percent = fields.decimal("cpu_peak_percent");
    report.ram_peak_bytes = fields.unsigned("ram_peak_bytes");
    report.net_rx_bytes = fields.unsigned("net_rx_bytes");
    report.net_tx_bytes = fields.unsigned("net_tx_bytes");
    report.disk_read_bytes = fields.unsigned("disk_read_bytes");
    report.disk_written_bytes = fields.unsigned("disk_written_bytes");
    let encoded = fields.text("mount_deltas");
    if !encoded.is_empty() {
        for entry in encoded.split(',') {
            let Some((path, delta)) = entry.split_once('=') else {
                continue;
            };
            let Ok(delta) = delta.parse() else {
                continue;
            };
            let mut mount = MountStepReport::default();
            mount.path = path.to_owned();
            mount.delta_used_bytes = delta;
            report.mounts.push(mount);
        }
    }
    report
}

/// Build one job report from collected fields.
fn job_report_from_fields(fields: &Fields) -> JobReport {
    let mut report = JobReport::default();
    report.time_taken = Duration::from_millis(fields.unsigned("time_taken_ms"));
    report.cpu_seconds_total = Duration::from_millis(fields.unsigned("cpu_seconds_ms"));
    report.cpu_percent_avg = fields.decimal("cpu_percent_avg");
    report.cpu_peak_percent = fields.decimal("cpu_peak_percent");
    report.ram_peak_bytes = fields.unsigned("ram_peak_bytes");
    let peak_step = fields.text("ram_peak_step");
    report.ram_peak_step = if peak_step.is_empty() {
        None
    } else {
        Some(peak_step)
    };
    report.net_rx_bytes = fields.unsigned("net_rx_bytes");
    report.net_tx_bytes = fields.unsigned("net_tx_bytes");
    report.net_total_bytes = fields.unsigned("net_total_bytes");
    report.disk_read_bytes = fields.unsigned("disk_read_bytes");
    report.disk_written_bytes = fields.unsigned("disk_written_bytes");
    report.disk_total_bytes = fields.unsigned("disk_total_bytes");
    report.host_total_bytes = fields.unsigned("host_total_bytes");
    report.host_delta_bytes = if fields.truth("host_delta_present") {
        Some(fields.signed("host_delta_bytes"))
    } else {
        None
    };
    if fields.unsigned("host_disk_count") > 0 {
        report.host_disks.push(HostDiskUsage::default());
    }
    report
}

/// Build one boot report from collected fields.
///
/// A missing outcome or phase name returns `None`. Each present phase
/// millisecond field becomes a completed phase report in fixed order.
fn boot_report_from_fields(fields: &Fields) -> Option<BootReport> {
    let outcome = fields.text("outcome").parse::<BootOutcome>().ok()?;
    let phase_text = fields.text("phase");
    let phase = if phase_text.is_empty() {
        None
    } else {
        Some(phase_text.parse::<BootPhase>().ok()?)
    };
    let mut report = BootReport::default();
    report.outcome = outcome;
    report.phase = phase;
    report.time_taken = Duration::from_millis(fields.unsigned("time_taken_ms"));
    let phase_fields = [
        (BootPhase::Disk, "disk_ms"),
        (BootPhase::Vm, "vm_ms"),
        (BootPhase::Guest, "guest_ms"),
        (BootPhase::Root, "root_ms"),
        (BootPhase::Monitor, "monitor_ms"),
        (BootPhase::Mounts, "mounts_ms"),
        (BootPhase::Network, "network_ms"),
    ];
    for (boot_phase, field) in phase_fields {
        if !fields.has(field) {
            continue;
        }
        let mut entry = BootPhaseReport::default();
        entry.phase = boot_phase;
        entry.time_taken = Duration::from_millis(fields.unsigned(field));
        report.phases.push(entry);
    }
    Some(report)
}

/// Format the app header line for one step.
fn header_line(index: u32, label: &str) -> String {
    format!("[cakwe] step {index} ({label})")
}

/// Format the app stderr marker line for one step.
fn stderr_line(index: u32, label: &str) -> String {
    format!("[cakwe] step {index} ({label}) stderr:")
}

/// Format the app status line for a finished step.
fn status_line(index: u32, label: &str, timed_out: bool, code: i32) -> String {
    if timed_out {
        format!("[cakwe] step {index} ({label}): timed out (exit code {code})")
    } else {
        format!("[cakwe] step {index} ({label}): exit code {code}")
    }
}

/// The client layer. The layer renders each UI event as a client line.
///
/// The layer rebuilds the rendering inputs from event fields. The
/// layer writes each line through the shared renderer. The write
/// takes the shared terminal lock. Guest bytes keep the same lock.
pub(crate) struct UiLayer {
    /// The renderer for client lines on standard error.
    renderer: Arc<TerminalProgress>,
}

impl UiLayer {
    /// Create a layer for one renderer.
    pub(crate) fn new(renderer: Arc<TerminalProgress>) -> Self {
        Self { renderer }
    }

    /// Return `true` when a warning duplicates the visible countdown bar.
    ///
    /// Only a warning with the `interrupt` field matches. An unrelated
    /// warning keeps its line while the countdown is visible. Plain
    /// mode keeps every warning line because it shows no bar.
    fn interrupt_warning_is_duplicate(
        &self,
        metadata: &tracing::Metadata<'_>,
        fields: &Fields,
    ) -> bool {
        metadata.level() == &tracing::Level::WARN
            && fields.truth("interrupt")
            && self.renderer.interrupt_countdown_visible()
    }

    /// Render one event with no known UI form as one fallback line.
    ///
    /// The line starts with the `[cakwe]` prefix. The line holds
    /// the level, the target, and the fields. The `interrupt` marker
    /// field stays out of the line. The client filter gates each
    /// non-UI event.
    fn render_fallback(&self, metadata: &tracing::Metadata<'_>, fields: &Fields) {
        let message = fields.text("message");
        let message = if message.is_empty() {
            metadata.name().to_owned()
        } else {
            message
        };
        let hide_interrupt_marker = fields.truth("interrupt");
        let mut keys: Vec<&String> = fields.values.keys().collect();
        keys.sort();
        let mut line = format!(
            "[cakwe] {} {}: {}",
            metadata.level(),
            sanitize(metadata.target()),
            sanitize(&message)
        );
        for key in keys {
            if key == "message" || (hide_interrupt_marker && key == "interrupt") {
                continue;
            }
            if let Some(value) = fields.values.get(key) {
                line.push_str(&format!(
                    " {}={}",
                    sanitize(key),
                    sanitize(&value.as_text())
                ));
            }
        }
        self.renderer.print_line(&line);
    }
}

impl<S> tracing_subscriber::Layer<S> for UiLayer
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let metadata = event.metadata();
        let mut fields = Fields::default();
        event.record(&mut fields);
        if metadata.target() != UI_TARGET {
            if !self.interrupt_warning_is_duplicate(metadata, &fields) {
                self.render_fallback(metadata, &fields);
            }
            return;
        }
        if fields.has("component") && fields.has("message") {
            self.renderer
                .print_line(&format!("[cakwe] error: {}", fields.text("message")));
            return;
        }
        match metadata.name() {
            "progress" => {
                if let Some(progress) = progress_from_fields(&fields) {
                    self.renderer.report_progress(&progress);
                }
            }
            "progress_finish" => self.renderer.finish(),
            "boot_started" => {
                self.renderer
                    .print_line(&crate::monitor::format_boot_started());
            }
            "boot_report" => {
                if let Some(report) = boot_report_from_fields(&fields) {
                    let lines = [
                        crate::monitor::format_boot_outcome(&report),
                        crate::monitor::format_boot_report(&report),
                    ];
                    self.renderer.print_lines(&lines);
                }
            }
            "step_started" => {
                let index = u32::try_from(fields.unsigned("index")).unwrap_or(u32::MAX);
                self.renderer
                    .print_line(&header_line(index, &fields.text("label")));
            }
            "step_stderr_header" => {
                let index = u32::try_from(fields.unsigned("index")).unwrap_or(u32::MAX);
                self.renderer
                    .print_line(&stderr_line(index, &fields.text("label")));
            }
            "step_finished" => {
                let index = u32::try_from(fields.unsigned("index")).unwrap_or(u32::MAX);
                let code = i32::try_from(fields.signed("exit_code")).unwrap_or(-1);
                self.renderer.print_line(&status_line(
                    index,
                    &fields.text("label"),
                    fields.truth("timed_out"),
                    code,
                ));
            }
            "step_truncated" => {
                let index = u32::try_from(fields.unsigned("index")).unwrap_or(u32::MAX);
                self.renderer.print_line(&format!(
                    "[cakwe] step {} ({}): output was truncated",
                    index,
                    fields.text("label")
                ));
            }
            "step_report" => {
                let index = u32::try_from(fields.unsigned("index")).unwrap_or(u32::MAX);
                let report = step_report_from_fields(&fields);
                self.renderer
                    .print_line(&crate::monitor::format_step_report(
                        &report,
                        index,
                        &fields.text("label"),
                    ));
            }
            "job_report" => {
                let report = job_report_from_fields(&fields);
                self.renderer
                    .print_line(&crate::monitor::format_job_report(&report));
            }
            "job_queued" => {
                let position_raw = fields.unsigned("position");
                let position = if fields.has("position") && position_raw > 0 {
                    u32::try_from(position_raw).ok()
                } else {
                    None
                };
                let waited = Duration::from_millis(fields.unsigned("waited_ms"));
                let line = format_queued_line(&fields.text("reason"), waited, position);
                self.renderer.print_line(&line);
            }
            "job_finished" | "step_output" => {}
            "empty_notice" => {
                self.renderer.print_line(&format!(
                    "[cakwe] {}: {}",
                    fields.text("subject"),
                    fields.text("text")
                ));
            }
            "export_skipped_warning" => {
                let skipped = fields.unsigned("skipped");
                let noun = crate::progress::count_noun(skipped, "file", "files");
                self.renderer.print_line(&format!(
                    "[cakwe] warning: skipped {skipped} special {noun} in the volume. \
                     The directory export does not recreate special files."
                ));
            }
            "payload_hash_warning" => {
                self.renderer.print_line(&format!(
                    "[cakwe] warning: the {} payload file failed its hash check (expected {}, found {}). The bundled copy replaces it. The bad file stays as {}.bk.",
                    fields.text("payload"),
                    fields.text("expected"),
                    fields.text("actual"),
                    fields.text("file_name")
                ));
            }
            _ => self.render_fallback(metadata, &fields),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use cakwe_progress::ProgressEvent;
    use tracing_subscriber::prelude::*;

    use super::{
        LogMode, LoggingBuilder, ProgressLogState, ServerFormat, UiLayer, Verbose,
        emit_boot_report, emit_boot_started, emit_empty_notice, emit_error,
        emit_export_skipped_warning, emit_job_cancelled, emit_job_queued, emit_job_report,
        emit_payload_hash_warning, emit_progress, emit_rpc_finished, emit_server_shutdown,
        emit_server_shutdown_cancel, emit_server_started, emit_step_finished, emit_step_report,
        emit_step_started, emit_step_stderr_header, emit_step_truncated, progress_is_boundary,
        progress_stage_key, resolve_directive, resolve_server_format, server_fmt_layer,
        server_json_layer, server_progress_sink,
    };
    use crate::progress::{InterruptTarget, Mode, TerminalProgress};

    /// Emit one tagged job interrupt warning for the layer tests.
    fn emit_interrupt_warning() {
        let window_seconds = cakwe_core::INTERRUPT_CONFIRM_WINDOW.as_secs();
        tracing::warn!(
            target: "cakwe",
            interrupt = true,
            interrupt_window_seconds = window_seconds,
            "interrupt received, press Ctrl+C again within {window_seconds}s to stop the job"
        );
    }

    /// A writer that collects bytes for the format layer test.
    #[derive(Clone)]
    struct SharedWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            match self.0.lock() {
                Ok(mut bytes) => {
                    bytes.extend_from_slice(buf);
                    Ok(buf.len())
                }
                Err(_) => Err(std::io::Error::other("the test writer lock is poisoned")),
            }
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Run `action` with one UI layer for a plain test renderer.
    fn with_ui<F>(renderer: Arc<TerminalProgress>, action: F)
    where
        F: FnOnce(),
    {
        let subscriber = tracing_subscriber::registry().with(UiLayer::new(renderer));
        tracing::subscriber::with_default(subscriber, action);
    }

    /// Build one boot report for the layer tests.
    fn boot_report(
        outcome: cakwe_core::BootOutcome,
        phase: Option<cakwe_core::BootPhase>,
        total_millis: u64,
        phases: &[(cakwe_core::BootPhase, u64)],
    ) -> cakwe_core::BootReport {
        let mut report = cakwe_core::BootReport::default();
        report.outcome = outcome;
        report.phase = phase;
        report.time_taken = Duration::from_millis(total_millis);
        for (boot_phase, millis) in phases {
            let mut entry = cakwe_core::BootPhaseReport::default();
            entry.phase = *boot_phase;
            entry.time_taken = Duration::from_millis(*millis);
            report.phases.push(entry);
        }
        report
    }

    /// Build one step report for the layer tests.
    fn step_report() -> cakwe_core::StepReport {
        let mut report = cakwe_core::StepReport::default();
        report.step_name = "build".to_owned();
        report.time_taken = Duration::from_millis(12500);
        report.cpu_seconds = Duration::from_millis(3000);
        report.cpu_percent_avg = 25.0;
        report.cpu_peak_percent = 75.0;
        report.ram_peak_bytes = 1024 * 1024 * 1024;
        report.net_rx_bytes = 1000;
        report.net_tx_bytes = 2000;
        report.disk_read_bytes = 512;
        report.disk_written_bytes = 1024;
        report
    }

    #[test]
    fn verbose_defaults_to_quiet_and_converts_both_ways() {
        assert_eq!(Verbose::default(), Verbose::Quiet);
        assert_eq!(Verbose::from(true), Verbose::Verbose);
        assert_eq!(Verbose::from(false), Verbose::Quiet);
        assert!(
            Verbose::Verbose.is_verbose(),
            "the verbose variant shows detail"
        );
        assert!(
            !Verbose::Quiet.is_verbose(),
            "the quiet variant drops detail"
        );
    }

    #[test]
    fn logging_builder_defaults_and_the_last_call_wins() {
        let builder = LoggingBuilder::new();
        assert_eq!(builder.mode, LogMode::Client);
        assert_eq!(builder.verbose, Verbose::Quiet);

        let builder = builder
            .mode(LogMode::Server)
            .mode(LogMode::Client)
            .verbose(Verbose::Verbose)
            .verbose(Verbose::Quiet);
        assert_eq!(builder.mode, LogMode::Client);
        assert_eq!(builder.verbose, Verbose::Quiet);
    }

    #[test]
    fn directive_prefers_rust_log_then_verbose_then_mode() {
        assert_eq!(
            resolve_directive(LogMode::Server, true, Some("debug")),
            "debug"
        );
        assert_eq!(
            resolve_directive(LogMode::Client, true, Some("info")),
            "info,cakwe::ui=trace"
        );
        assert_eq!(
            resolve_directive(LogMode::Client, false, Some("warn")),
            "warn,cakwe::ui=trace"
        );
        assert_eq!(
            resolve_directive(LogMode::Client, false, Some("warn,")),
            "warn,cakwe::ui=trace"
        );
        assert_eq!(
            resolve_directive(LogMode::Client, false, Some("cakwe::ui=off")),
            "cakwe::ui=off"
        );
        assert_eq!(
            resolve_directive(LogMode::Server, false, Some("warn")),
            "warn"
        );
        assert_eq!(resolve_directive(LogMode::Server, true, None), "debug");
        assert_eq!(resolve_directive(LogMode::Server, false, None), "info");
        assert_eq!(
            resolve_directive(LogMode::Client, true, None),
            "info,cakwe::ui=trace"
        );
        assert_eq!(
            resolve_directive(LogMode::Client, false, None),
            "warn,cakwe::ui=trace"
        );
        assert_eq!(
            resolve_directive(LogMode::Client, false, Some("  ")),
            "warn,cakwe::ui=trace"
        );
    }

    #[test]
    fn server_format_selects_json_only_for_the_json_value() {
        assert_eq!(resolve_server_format(Some("json")), ServerFormat::Json);
        assert_eq!(resolve_server_format(Some(" JSON ")), ServerFormat::Json);
        assert_eq!(resolve_server_format(Some("text")), ServerFormat::Text);
        assert_eq!(resolve_server_format(Some("")), ServerFormat::Text);
        assert_eq!(resolve_server_format(None), ServerFormat::Text);
    }

    #[test]
    fn server_json_layer_writes_one_json_object_per_event() -> Result<(), Box<dyn std::error::Error>>
    {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let writer_buffer = buffer.clone();
        let writer = move || SharedWriter(writer_buffer.clone());
        let layer = server_json_layer(writer, tracing_subscriber::EnvFilter::new("info"));
        let subscriber = tracing_subscriber::registry().with(layer);
        let listen: std::net::SocketAddr = "127.0.0.1:50051".parse()?;
        tracing::subscriber::with_default(subscriber, || {
            emit_server_started(
                &listen,
                std::path::Path::new("/tmp/store"),
                std::path::Path::new("/tmp/cache"),
                true,
                false,
                Some(1024),
            );
        });
        let bytes = match buffer.lock() {
            Ok(bytes) => bytes.clone(),
            Err(_) => return Err("the test buffer lock must stay valid".into()),
        };
        let text = String::from_utf8(bytes)?;
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1, "one event must write one line: {text:?}");
        assert!(
            text.starts_with('{'),
            "the line must be a JSON object: {text:?}"
        );
        assert!(
            text.contains("\"target\":\"cakwe::server\""),
            "the object must hold the target: {text:?}"
        );
        assert!(
            text.contains("\"message\":\"server_started\""),
            "the object must hold the event name: {text:?}"
        );
        assert!(
            text.contains("\"auth\":false"),
            "the object must hold the auth field: {text:?}"
        );
        assert!(
            text.contains("\"cache_available_bytes\":1024"),
            "the object must hold the cache free-space field: {text:?}"
        );
        assert!(
            !text.contains('\u{1b}'),
            "the JSON line must hold no ANSI: {text:?}"
        );
        Ok(())
    }

    #[test]
    fn server_shutdown_text_keeps_the_event_name_and_a_detail_field()
    -> Result<(), Box<dyn std::error::Error>> {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let writer_buffer = buffer.clone();
        let writer = move || SharedWriter(writer_buffer.clone());
        let layer = server_fmt_layer(writer, false, tracing_subscriber::EnvFilter::new("info"));
        let subscriber = tracing_subscriber::registry().with(layer);
        let listen: std::net::SocketAddr = "127.0.0.1:50051".parse()?;
        tracing::subscriber::with_default(subscriber, || {
            emit_server_shutdown(
                &listen,
                Instant::now(),
                "error",
                "the server transport stopped\nwith an error",
            );
        });
        let bytes = match buffer.lock() {
            Ok(bytes) => bytes.clone(),
            Err(_) => return Err("the test buffer lock must stay valid".into()),
        };
        let text = String::from_utf8(bytes)?;
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1, "one event must write one line: {text:?}");
        assert!(
            text.contains("ERROR"),
            "the failure must log at error level: {text:?}"
        );
        assert!(
            text.contains("server_shutdown"),
            "the line must name the event: {text:?}"
        );
        assert!(
            text.contains("detail=the server transport stopped with an error"),
            "the line must hold the detail field: {text:?}"
        );
        assert!(
            !text.contains("\nwith"),
            "a newline must not forge a line: {text:?}"
        );
        Ok(())
    }

    #[test]
    fn server_shutdown_json_keeps_one_message_key_and_a_detail_key()
    -> Result<(), Box<dyn std::error::Error>> {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let writer_buffer = buffer.clone();
        let writer = move || SharedWriter(writer_buffer.clone());
        let layer = server_json_layer(writer, tracing_subscriber::EnvFilter::new("info"));
        let subscriber = tracing_subscriber::registry().with(layer);
        let listen: std::net::SocketAddr = "127.0.0.1:50051".parse()?;
        tracing::subscriber::with_default(subscriber, || {
            emit_server_shutdown(&listen, Instant::now(), "error", "the transport stopped");
        });
        let bytes = match buffer.lock() {
            Ok(bytes) => bytes.clone(),
            Err(_) => return Err("the test buffer lock must stay valid".into()),
        };
        let text = String::from_utf8(bytes)?;
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1, "one event must write one line: {text:?}");
        assert_eq!(
            text.matches("\"message\"").count(),
            1,
            "the object must hold one message key: {text:?}"
        );
        assert!(
            text.contains("\"message\":\"server_shutdown\""),
            "the message key must hold the event name: {text:?}"
        );
        assert!(
            text.contains("\"detail\":\"the transport stopped\""),
            "the object must hold the detail field: {text:?}"
        );
        Ok(())
    }

    #[test]
    fn server_shutdown_cancel_warns_with_active_work_counts()
    -> Result<(), Box<dyn std::error::Error>> {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let writer_buffer = buffer.clone();
        let writer = move || SharedWriter(writer_buffer.clone());
        let layer = server_json_layer(writer, tracing_subscriber::EnvFilter::new("info"));
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            emit_server_shutdown_cancel(2, 1, 3, 4);
        });
        let bytes = match buffer.lock() {
            Ok(bytes) => bytes.clone(),
            Err(_) => return Err("the test buffer lock must stay valid".into()),
        };
        let text = String::from_utf8(bytes)?;
        let line = text.lines().next().ok_or("the event must write one line")?;
        assert_eq!(
            text.lines().count(),
            1,
            "one event must write one line: {text:?}"
        );
        assert!(
            line.contains("\"level\":\"WARN\""),
            "the cancellation must warn: {line:?}"
        );
        assert!(
            line.contains("\"message\":\"server_shutdown_cancel\""),
            "the event must name the cancellation: {line:?}"
        );
        assert!(
            line.contains("\"jobs\":2")
                && line.contains("\"pulls\":1")
                && line.contains("\"exports\":3")
                && line.contains("\"volume_saves\":4"),
            "the event must carry each count: {line:?}"
        );
        Ok(())
    }

    #[test]
    fn job_cancelled_warns_with_the_image() -> Result<(), Box<dyn std::error::Error>> {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let writer_buffer = buffer.clone();
        let writer = move || SharedWriter(writer_buffer.clone());
        let layer = server_fmt_layer(writer, false, tracing_subscriber::EnvFilter::new("info"));
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            emit_job_cancelled(None, "alpine:3.20");
        });
        let bytes = match buffer.lock() {
            Ok(bytes) => bytes.clone(),
            Err(_) => return Err("the test buffer lock must stay valid".into()),
        };
        let text = String::from_utf8(bytes)?;
        let line = text.lines().next().ok_or("the event must write one line")?;
        assert!(
            line.contains("WARN") && line.contains("job_cancelled"),
            "the cancellation must warn and name the event: {line:?}"
        );
        assert!(
            line.contains("image=alpine:3.20"),
            "the event must name the image: {line:?}"
        );
        Ok(())
    }

    #[test]
    fn server_progress_sink_logs_volume_lifecycle_and_throttles_bytes()
    -> Result<(), Box<dyn std::error::Error>> {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let writer_buffer = buffer.clone();
        let writer = move || SharedWriter(writer_buffer.clone());
        let layer = server_json_layer(writer, tracing_subscriber::EnvFilter::new("debug"));
        let subscriber = tracing_subscriber::registry().with(layer);
        let progress = server_progress_sink(Arc::new(Mutex::new(ProgressLogState::new())), None);
        let total = 128 * 1024 * 1024;
        tracing::subscriber::with_default(subscriber, || {
            progress.report(&ProgressEvent::VolumeCompactStarted {
                label: "build-cache".to_owned(),
                total_bytes: total,
            });
            progress.report(&ProgressEvent::VolumeCompactProgress {
                label: "build-cache".to_owned(),
                done_bytes: 1024,
                total_bytes: total,
            });
            progress.report(&ProgressEvent::VolumeCompactFinished {
                label: "build-cache".to_owned(),
                done_bytes: total,
                total_bytes: total,
                completed: false,
            });
            progress.report(&ProgressEvent::VolumeSaveStarted {
                label: "build-cache".to_owned(),
                total_bytes: total,
            });
            for step in 1..=8_u64 {
                progress.report(&ProgressEvent::VolumeSaveProgress {
                    label: "build-cache".to_owned(),
                    done_bytes: step * 1024 * 1024,
                    total_bytes: total,
                });
            }
            progress.report(&ProgressEvent::VolumeSaveProgress {
                label: "build-cache".to_owned(),
                done_bytes: 18 * 1024 * 1024,
                total_bytes: total,
            });
            progress.report(&ProgressEvent::VolumeSaveProgress {
                label: "build-cache".to_owned(),
                done_bytes: 18 * 1024 * 1024 + 1,
                total_bytes: total,
            });
            progress.report(&ProgressEvent::VolumeSaveFinished {
                label: "build-cache".to_owned(),
                done_bytes: total,
                total_bytes: total,
                stored_bytes: 1024,
            });
            progress.report(&ProgressEvent::VolumeSaveCancelled {
                label: "build-cache".to_owned(),
                done_bytes: 1024,
                total_bytes: total,
            });
        });
        let bytes = match buffer.lock() {
            Ok(bytes) => bytes.clone(),
            Err(_) => return Err("the test buffer lock must stay valid".into()),
        };
        let text = String::from_utf8(bytes)?;
        for kind in [
            "volume_compact_started",
            "volume_compact_finished",
            "volume_save_started",
            "volume_save_finished",
            "volume_save_cancelled",
        ] {
            assert!(
                text.contains(&format!("\"progress_kind\":\"{kind}\"")),
                "the log must hold the {kind} line: {text:?}"
            );
        }
        assert_eq!(
            text.matches("\"progress_kind\":\"volume_compact_progress\"")
                .count(),
            0,
            "a small compact progress below the throttle must not log: {text:?}"
        );
        assert_eq!(
            text.matches("\"progress_kind\":\"volume_save_progress\"")
                .count(),
            1,
            "save progress must log once after the 16 MiB step and stay bounded: {text:?}"
        );
        Ok(())
    }

    #[test]
    fn server_progress_boundary_keeps_other_label_throttle()
    -> Result<(), Box<dyn std::error::Error>> {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let writer_buffer = buffer.clone();
        let writer = move || SharedWriter(writer_buffer.clone());
        let layer = server_json_layer(writer, tracing_subscriber::EnvFilter::new("debug"));
        let subscriber = tracing_subscriber::registry().with(layer);
        let state = Arc::new(Mutex::new(ProgressLogState::new()));
        let progress = server_progress_sink(state.clone(), None);
        let total = 128 * 1024 * 1024;
        tracing::subscriber::with_default(subscriber, || {
            progress.report(&ProgressEvent::VolumeSaveStarted {
                label: "label-b".to_owned(),
                total_bytes: total,
            });
            progress.report(&ProgressEvent::VolumeSaveProgress {
                label: "label-b".to_owned(),
                done_bytes: 18 * 1024 * 1024,
                total_bytes: total,
            });
            progress.report(&ProgressEvent::VolumeSaveStarted {
                label: "label-a".to_owned(),
                total_bytes: total,
            });
            progress.report(&ProgressEvent::VolumeSaveProgress {
                label: "label-b".to_owned(),
                done_bytes: 18 * 1024 * 1024 + 1,
                total_bytes: total,
            });
            progress.report(&ProgressEvent::VolumeSaveFinished {
                label: "label-a".to_owned(),
                done_bytes: total,
                total_bytes: total,
                stored_bytes: 1024,
            });
            progress.report(&ProgressEvent::VolumeSaveFinished {
                label: "label-b".to_owned(),
                done_bytes: total,
                total_bytes: total,
                stored_bytes: 1024,
            });
        });
        let bytes = match buffer.lock() {
            Ok(bytes) => bytes.clone(),
            Err(_) => return Err("the test buffer lock must stay valid".into()),
        };
        let text = String::from_utf8(bytes)?;
        assert_eq!(
            text.matches("\"progress_kind\":\"volume_save_progress\"")
                .count(),
            1,
            "another label boundary must not reset the label-b throttle: {text:?}"
        );
        assert!(
            text.contains("\"label\":\"label-b\"") && text.contains("\"done_bytes\":18874368"),
            "the one logged label-b progress must keep its byte count: {text:?}"
        );
        let remaining = match state.lock() {
            Ok(state) => state.stages.len(),
            Err(_) => return Err("the test state lock must stay valid".into()),
        };
        assert_eq!(remaining, 0, "finished label throttles must be evicted");
        Ok(())
    }

    #[test]
    fn disk_convert_progress_sequences_keep_independent_stage_state()
    -> Result<(), Box<dyn std::error::Error>> {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let writer_buffer = buffer.clone();
        let writer = move || SharedWriter(writer_buffer.clone());
        let layer = server_json_layer(writer, tracing_subscriber::EnvFilter::new("debug"));
        let subscriber = tracing_subscriber::registry().with(layer);
        let state = Arc::new(Mutex::new(ProgressLogState::new()));
        let progress = server_progress_sink(state.clone(), None);
        let mib = 1024 * 1024;
        tracing::subscriber::with_default(subscriber, || {
            for total in [64 * mib, 64 * mib, 128 * mib] {
                progress.report(&ProgressEvent::DiskConvertProgress {
                    done_bytes: 16 * mib,
                    total_bytes: total,
                });
                progress.report(&ProgressEvent::DiskConvertProgress {
                    done_bytes: 32 * mib,
                    total_bytes: total,
                });
                progress.report(&ProgressEvent::DiskConvertProgress {
                    done_bytes: total,
                    total_bytes: total,
                });
            }
        });
        let bytes = match buffer.lock() {
            Ok(bytes) => bytes.clone(),
            Err(_) => return Err("the test buffer lock must stay valid".into()),
        };
        let text = String::from_utf8(bytes)?;
        assert_eq!(
            text.matches("\"progress_kind\":\"disk_convert_progress\"")
                .count(),
            9,
            "each sequential disk convert sequence must log its progress: {text:?}"
        );
        let remaining = match state.lock() {
            Ok(state) => state.stages.len(),
            Err(_) => return Err("the test state lock must stay valid".into()),
        };
        assert_eq!(
            remaining, 0,
            "a completed disk convert stage must evict its state"
        );
        Ok(())
    }

    #[test]
    fn disk_convert_regression_resets_the_throttle() -> Result<(), Box<dyn std::error::Error>> {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let writer_buffer = buffer.clone();
        let writer = move || SharedWriter(writer_buffer.clone());
        let layer = server_json_layer(writer, tracing_subscriber::EnvFilter::new("debug"));
        let subscriber = tracing_subscriber::registry().with(layer);
        let state = Arc::new(Mutex::new(ProgressLogState::new()));
        let progress = server_progress_sink(state, None);
        let mib = 1024 * 1024;
        tracing::subscriber::with_default(subscriber, || {
            progress.report(&ProgressEvent::DiskConvertProgress {
                done_bytes: 32 * mib,
                total_bytes: 128 * mib,
            });
            progress.report(&ProgressEvent::DiskConvertProgress {
                done_bytes: 16 * mib,
                total_bytes: 128 * mib,
            });
        });
        let bytes = match buffer.lock() {
            Ok(bytes) => bytes.clone(),
            Err(_) => return Err("the test buffer lock must stay valid".into()),
        };
        let text = String::from_utf8(bytes)?;
        assert_eq!(
            text.matches("\"progress_kind\":\"disk_convert_progress\"")
                .count(),
            2,
            "a done byte regression must start a fresh throttle: {text:?}"
        );
        Ok(())
    }

    #[test]
    fn disk_progress_boundaries_evict_the_convert_throttle()
    -> Result<(), Box<dyn std::error::Error>> {
        let mib = 1024 * 1024;
        let boundaries = [
            ProgressEvent::BaseDiskBuildStarted {
                reference: "alpine:3.20".to_owned(),
                manifest_digest: "sha256:abc".to_owned(),
                layers: 1,
            },
            ProgressEvent::BaseDiskReady {
                manifest_digest: "sha256:abc".to_owned(),
                virtual_bytes: 64 * mib,
                stored_bytes: 32 * mib,
            },
            ProgressEvent::BaseDiskCached {
                manifest_digest: "sha256:abc".to_owned(),
            },
            ProgressEvent::DiskStored {
                virtual_bytes: 64 * mib,
                stored_bytes: 32 * mib,
            },
        ];
        for boundary in boundaries {
            let state = Arc::new(Mutex::new(ProgressLogState::new()));
            let progress = server_progress_sink(state.clone(), None);
            progress.report(&ProgressEvent::DiskConvertProgress {
                done_bytes: 16 * mib,
                total_bytes: 64 * mib,
            });
            let present = match state.lock() {
                Ok(state) => state.stages.contains_key("disk-convert"),
                Err(_) => return Err("the test state lock must stay valid".into()),
            };
            assert!(present, "the convert stage must keep throttle state");
            progress.report(&boundary);
            let present = match state.lock() {
                Ok(state) => state.stages.contains_key("disk-convert"),
                Err(_) => return Err("the test state lock must stay valid".into()),
            };
            assert!(
                !present,
                "the boundary `{boundary:?}` must evict the convert throttle"
            );
        }
        Ok(())
    }

    #[test]
    fn server_format_writes_one_line_with_no_ansi() -> Result<(), Box<dyn std::error::Error>> {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let writer_buffer = buffer.clone();
        let writer = move || SharedWriter(writer_buffer.clone());
        let layer = server_fmt_layer(writer, false, tracing_subscriber::EnvFilter::new("info"));
        let subscriber = tracing_subscriber::registry().with(layer);
        let listen: std::net::SocketAddr = "127.0.0.1:50051".parse()?;
        let forged = "alpine\nforged=1";
        tracing::subscriber::with_default(subscriber, || {
            emit_rpc_finished("run_job", Some(forged), None, Instant::now(), "ok", "");
            emit_server_started(
                &listen,
                std::path::Path::new("/tmp/store"),
                std::path::Path::new("/tmp/cache"),
                true,
                false,
                None,
            );
        });
        let bytes = match buffer.lock() {
            Ok(bytes) => bytes.clone(),
            Err(_) => return Err("the test buffer lock must stay valid".into()),
        };
        let text = String::from_utf8(bytes)?;
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "one event must write one line: {text:?}");
        assert!(
            !text.contains('\u{1b}'),
            "a non-tty writer gets no ANSI: {text:?}"
        );
        assert!(
            !text.contains("\nforged"),
            "a newline must not forge a line: {text:?}"
        );
        assert!(
            text.contains("store_dir="),
            "the event must hold key and value fields: {text:?}"
        );
        assert!(
            text.contains("auth=false"),
            "the event must not hold a token value: {text:?}"
        );
        assert!(
            !text.contains("cache_available_bytes"),
            "an absent cache free-space value must omit the field: {text:?}"
        );
        assert!(
            text.contains("rpc_finished"),
            "the line must name the event: {text:?}"
        );
        Ok(())
    }

    #[test]
    fn server_json_layer_omits_absent_cache_space() -> Result<(), Box<dyn std::error::Error>> {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let writer_buffer = buffer.clone();
        let writer = move || SharedWriter(writer_buffer.clone());
        let layer = server_json_layer(writer, tracing_subscriber::EnvFilter::new("info"));
        let subscriber = tracing_subscriber::registry().with(layer);
        let listen: std::net::SocketAddr = "127.0.0.1:50051".parse()?;
        tracing::subscriber::with_default(subscriber, || {
            emit_server_started(
                &listen,
                std::path::Path::new("/tmp/store"),
                std::path::Path::new("/tmp/cache"),
                true,
                false,
                None,
            );
        });
        let bytes = match buffer.lock() {
            Ok(bytes) => bytes.clone(),
            Err(_) => return Err("the test buffer lock must stay valid".into()),
        };
        let text = String::from_utf8(bytes)?;
        assert!(
            !text.contains("cache_available_bytes"),
            "an absent cache free-space value must omit the JSON field: {text:?}"
        );
        Ok(())
    }

    #[test]
    fn ui_layer_renders_step_block_lines() {
        let renderer = Arc::new(TerminalProgress::with_mode(Mode::Plain, false));
        let captured_renderer = renderer.clone();
        with_ui(renderer, || {
            emit_step_started(None, 1, "build");
            emit_step_stderr_header(None, 1, "build");
            emit_step_finished(None, 1, "build", true, 124, true, 4, 4);
            emit_step_truncated(None, 1, "build");
        });
        assert_eq!(
            captured_renderer.captured_lines(),
            [
                "[cakwe] step 1 (build)",
                "[cakwe] step 1 (build) stderr:",
                "[cakwe] step 1 (build): timed out (exit code 124)",
                "[cakwe] step 1 (build): output was truncated",
            ]
        );
    }

    #[test]
    fn ui_layer_renders_a_step_report_line() {
        let renderer = Arc::new(TerminalProgress::with_mode(Mode::Plain, false));
        let captured_renderer = renderer.clone();
        let mut report = step_report();
        let mut mount = cakwe_core::MountStepReport::default();
        mount.path = "/cache".to_owned();
        mount.delta_used_bytes = 536_870_912;
        report.mounts.push(mount);
        with_ui(renderer, || {
            emit_step_report(None, 2, "build", &report);
        });
        assert_eq!(
            captured_renderer.captured_lines(),
            [
                "[cakwe] step 2 (build): time=12.5s cpu=3.00s cpu-peak=75.0% ram-peak=1.00GiB net=0.00GiB disk-io=0.00GiB storage: /cache +0.50GiB"
            ]
        );
    }

    #[test]
    fn ui_layer_renders_a_job_report_line() {
        let renderer = Arc::new(TerminalProgress::with_mode(Mode::Plain, false));
        let captured_renderer = renderer.clone();
        let mut report = cakwe_core::JobReport::default();
        report.time_taken = Duration::from_millis(30000);
        report.cpu_seconds_total = Duration::from_millis(60000);
        report.cpu_percent_avg = 50.0;
        report.cpu_peak_percent = 90.0;
        report.ram_peak_bytes = 1024 * 1024 * 1024;
        report.net_rx_bytes = 1000;
        report.net_tx_bytes = 2000;
        report.net_total_bytes = 3000;
        report.disk_read_bytes = 512;
        report.disk_written_bytes = 1024;
        report.disk_total_bytes = 1536;
        report.host_disks.push(cakwe_core::HostDiskUsage::default());
        report.host_total_bytes = 1_610_612_736;
        report.host_delta_bytes = Some(536_870_912);
        with_ui(renderer, || {
            emit_job_report(None, &report);
        });
        assert_eq!(
            captured_renderer.captured_lines(),
            [
                "[cakwe] vm job time=30.0s cpu=60.00s (50.0%) cpu-peak=90.0% ram-peak=1.00GiB net=0.00GiB disk-io=0.00GiB (r 0.00GiB / w 0.00GiB) storage=1.50GiB (+0.50GiB)"
            ]
        );
    }

    #[test]
    fn ui_layer_renders_boot_lines() {
        let renderer = Arc::new(TerminalProgress::with_mode(Mode::Plain, false));
        let captured_renderer = renderer.clone();
        let success = boot_report(
            cakwe_core::BootOutcome::Ok,
            None,
            2800,
            &[
                (cakwe_core::BootPhase::Disk, 100),
                (cakwe_core::BootPhase::Vm, 200),
                (cakwe_core::BootPhase::Guest, 300),
                (cakwe_core::BootPhase::Root, 400),
                (cakwe_core::BootPhase::Monitor, 500),
                (cakwe_core::BootPhase::Mounts, 600),
                (cakwe_core::BootPhase::Network, 700),
            ],
        );
        let failed = boot_report(
            cakwe_core::BootOutcome::Failed,
            Some(cakwe_core::BootPhase::Root),
            700,
            &[
                (cakwe_core::BootPhase::Disk, 100),
                (cakwe_core::BootPhase::Vm, 200),
                (cakwe_core::BootPhase::Guest, 300),
            ],
        );
        let cancelled = boot_report(
            cakwe_core::BootOutcome::Cancelled,
            Some(cakwe_core::BootPhase::Guest),
            300,
            &[
                (cakwe_core::BootPhase::Disk, 100),
                (cakwe_core::BootPhase::Vm, 200),
            ],
        );
        with_ui(renderer, || {
            emit_boot_started(None);
            emit_boot_report(None, &success);
            emit_boot_report(None, &failed);
            emit_boot_report(None, &cancelled);
        });
        assert_eq!(
            captured_renderer.captured_lines(),
            [
                "[cakwe] boot: starting",
                "[cakwe] boot: ok",
                "[cakwe] boot: time=2.8s disk=0.1s vm=0.2s guest=0.3s root=0.4s monitor=0.5s mounts=0.6s network=0.7s",
                "[cakwe] boot: failed phase=root",
                "[cakwe] boot: time=0.7s disk=0.1s vm=0.2s guest=0.3s",
                "[cakwe] boot: cancelled phase=guest",
                "[cakwe] boot: time=0.3s disk=0.1s vm=0.2s",
            ]
        );
    }

    #[test]
    fn ui_layer_prints_the_boot_outcome_and_report_adjacent() {
        let renderer = Arc::new(TerminalProgress::with_mode(Mode::Plain, false));
        let captured_renderer = renderer.clone();
        let report = boot_report(
            cakwe_core::BootOutcome::Ok,
            None,
            100,
            &[(cakwe_core::BootPhase::Disk, 100)],
        );
        with_ui(renderer, || {
            emit_boot_report(None, &report);
        });
        assert_eq!(
            captured_renderer.captured_lines(),
            ["[cakwe] boot: ok", "[cakwe] boot: time=0.1s disk=0.1s",]
        );
    }

    #[test]
    fn server_json_boot_report_keeps_documented_fields() -> Result<(), Box<dyn std::error::Error>> {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let writer_buffer = buffer.clone();
        let writer = move || SharedWriter(writer_buffer.clone());
        let layer = server_json_layer(writer, tracing_subscriber::EnvFilter::new("info"));
        let subscriber = tracing_subscriber::registry().with(layer);
        let success = boot_report(
            cakwe_core::BootOutcome::Ok,
            None,
            100,
            &[(cakwe_core::BootPhase::Disk, 100)],
        );
        let failed = boot_report(
            cakwe_core::BootOutcome::Failed,
            Some(cakwe_core::BootPhase::Root),
            700,
            &[
                (cakwe_core::BootPhase::Disk, 100),
                (cakwe_core::BootPhase::Vm, 200),
                (cakwe_core::BootPhase::Guest, 300),
            ],
        );
        tracing::subscriber::with_default(subscriber, || {
            emit_boot_report(None, &success);
            emit_boot_report(None, &failed);
        });
        let bytes = buffer
            .lock()
            .map_err(|_| "the test buffer lock is poisoned")?
            .clone();
        let text = String::from_utf8(bytes)?;
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "one event must write one line: {text:?}");
        let success_line = lines[0];
        assert!(
            success_line.contains("\"message\":\"boot_report\""),
            "the success line must name the event: {success_line:?}"
        );
        assert!(
            success_line.contains("\"outcome\":\"ok\""),
            "the success line must hold the outcome: {success_line:?}"
        );
        assert!(
            !success_line.contains("\"phase\""),
            "the success line must omit the phase: {success_line:?}"
        );
        assert!(
            success_line.contains("\"disk_ms\":100"),
            "the success line must hold the reached phase: {success_line:?}"
        );
        assert!(
            !success_line.contains("\"vm_ms\""),
            "the success line must omit an unreached phase: {success_line:?}"
        );
        let failed_line = lines[1];
        for field in [
            "\"outcome\":\"failed\"",
            "\"phase\":\"root\"",
            "\"time_taken_ms\":700",
            "\"disk_ms\":100",
            "\"vm_ms\":200",
            "\"guest_ms\":300",
        ] {
            assert!(
                failed_line.contains(field),
                "the failed line must hold {field}: {failed_line:?}"
            );
        }
        assert!(
            !failed_line.contains("\"root_ms\""),
            "the failed line must omit the incomplete phase: {failed_line:?}"
        );
        Ok(())
    }

    #[test]
    fn ui_layer_renders_error_and_warning_lines() {
        let renderer = Arc::new(TerminalProgress::with_mode(Mode::Plain, false));
        let captured_renderer = renderer.clone();
        with_ui(renderer, || {
            emit_error("cakwe", "the run command has no image");
            emit_error("cakwe-vm", "the worker stopped");
            emit_export_skipped_warning(None, 3);
            emit_payload_hash_warning(
                "cakwe-libkrunfw",
                "aaaa00000000",
                "bbbb11111111",
                "payload.bin",
            );
        });
        assert_eq!(
            captured_renderer.captured_lines(),
            [
                "[cakwe] error: the run command has no image",
                "[cakwe] error: the worker stopped",
                "[cakwe] warning: skipped 3 special files in the volume. The directory export does not recreate special files.",
                "[cakwe] warning: the cakwe-libkrunfw payload file failed its hash check (expected aaaa00000000, found bbbb11111111). The bundled copy replaces it. The bad file stays as payload.bin.bk.",
            ]
        );
    }

    #[test]
    fn ui_layer_suppresses_the_interrupt_warning_while_the_animated_countdown_shows() {
        let renderer = Arc::new(TerminalProgress::with_mode(Mode::Animated, false));
        let captured_renderer = renderer.clone();
        renderer.start_interrupt_countdown(
            InterruptTarget::StopJob,
            cakwe_core::INTERRUPT_CONFIRM_WINDOW,
        );
        with_ui(renderer.clone(), emit_interrupt_warning);
        assert!(
            captured_renderer.captured_lines().is_empty(),
            "the animated countdown bar must replace the duplicate warning line"
        );

        with_ui(renderer.clone(), || {
            tracing::warn!(
                target: "cakwe",
                interrupt_window_seconds = 5,
                "a warning without the interrupt marker keeps its line"
            );
            tracing::warn!(target: "cakwe", "an unrelated warning keeps its line");
        });
        assert_eq!(
            captured_renderer.captured_lines(),
            [
                "[cakwe] WARN cakwe: a warning without the interrupt marker keeps its line interrupt_window_seconds=5",
                "[cakwe] WARN cakwe: an unrelated warning keeps its line",
            ],
            "unmarked and unrelated warnings must show while the countdown is active"
        );

        renderer.clear_interrupt_countdown();
        with_ui(renderer.clone(), emit_interrupt_warning);
        assert_eq!(
            captured_renderer.captured_lines(),
            [
                "[cakwe] WARN cakwe: a warning without the interrupt marker keeps its line interrupt_window_seconds=5",
                "[cakwe] WARN cakwe: an unrelated warning keeps its line",
                "[cakwe] WARN cakwe: interrupt received, press Ctrl+C again within 5s to stop the job interrupt_window_seconds=5",
            ],
            "the warning must return after the countdown clears"
        );
    }

    #[test]
    fn ui_layer_keeps_one_interrupt_warning_line_in_plain_mode() {
        let renderer = Arc::new(TerminalProgress::with_mode(Mode::Plain, false));
        let captured_renderer = renderer.clone();
        renderer.start_interrupt_countdown(
            InterruptTarget::StopJob,
            cakwe_core::INTERRUPT_CONFIRM_WINDOW,
        );
        with_ui(renderer, emit_interrupt_warning);
        assert_eq!(
            captured_renderer.captured_lines(),
            [
                "[cakwe] WARN cakwe: interrupt received, press Ctrl+C again within 5s to stop the job interrupt_window_seconds=5"
            ],
            "plain mode must keep the single warning line with no marker field"
        );
    }

    #[test]
    fn server_format_keeps_the_interrupt_warning_and_marker_field()
    -> Result<(), Box<dyn std::error::Error>> {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let writer_buffer = buffer.clone();
        let writer = move || SharedWriter(writer_buffer.clone());
        let layer = server_fmt_layer(writer, false, tracing_subscriber::EnvFilter::new("warn"));
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, emit_interrupt_warning);
        let bytes = match buffer.lock() {
            Ok(bytes) => bytes.clone(),
            Err(_) => return Err("the test buffer lock must stay valid".into()),
        };
        let text = String::from_utf8(bytes)?;
        assert!(
            text.contains("WARN"),
            "the server log must keep the warning level: {text:?}"
        );
        assert!(
            text.contains("interrupt received, press Ctrl+C again within 5s to stop the job"),
            "the server log must keep the warning message: {text:?}"
        );
        assert!(
            text.contains("interrupt=true"),
            "the server log must keep the interrupt marker field: {text:?}"
        );
        assert!(
            text.contains("interrupt_window_seconds=5"),
            "the server log must keep the window field: {text:?}"
        );
        Ok(())
    }

    #[test]
    fn ui_layer_renders_a_singular_skipped_file_warning() {
        let renderer = Arc::new(TerminalProgress::with_mode(Mode::Plain, false));
        let captured_renderer = renderer.clone();
        with_ui(renderer, || {
            emit_export_skipped_warning(None, 1);
        });
        assert_eq!(
            captured_renderer.captured_lines(),
            [
                "[cakwe] warning: skipped 1 special file in the volume. The directory export does not recreate special files."
            ]
        );
    }

    #[test]
    fn ui_layer_renders_an_empty_notice_line() {
        let renderer = Arc::new(TerminalProgress::with_mode(Mode::Plain, false));
        let captured_renderer = renderer.clone();
        with_ui(renderer, || {
            emit_empty_notice("images", "none found");
            emit_empty_notice("stats", "no active job");
        });
        assert_eq!(
            captured_renderer.captured_lines(),
            ["[cakwe] images: none found", "[cakwe] stats: no active job",]
        );
    }

    #[test]
    fn ui_layer_renders_the_queued_wait_lines() {
        let renderer = Arc::new(TerminalProgress::with_mode(Mode::Plain, false));
        let captured_renderer = renderer.clone();
        with_ui(renderer, || {
            emit_job_queued(None, "resources", 1, 0);
            emit_job_queued(None, "volume cache", 2, 65_000);
            emit_job_queued(None, "", 0, 0);
        });
        assert_eq!(
            captured_renderer.captured_lines(),
            [
                "[cakwe] queued: waiting for resources (0s, position 1)",
                "[cakwe] queued: waiting for volume cache (1m05s, position 2)",
                "[cakwe] queued: waiting for resources (0s)",
            ]
        );
    }

    #[test]
    fn ui_layer_renders_progress_lines() {
        let renderer = Arc::new(TerminalProgress::with_mode(Mode::Plain, false));
        let captured_renderer = renderer.clone();
        with_ui(renderer, || {
            emit_progress(
                &ProgressEvent::PullStarted {
                    reference: "docker.io/library/alpine:3.20".to_owned(),
                },
                None,
            );
            emit_progress(
                &ProgressEvent::LayerDownloaded {
                    index: 0,
                    total: 1,
                    digest:
                        "sha256:59e85b249bc5aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                            .to_owned(),
                    total_bytes: 10,
                    elapsed: Duration::ZERO,
                },
                None,
            );
            emit_progress(
                &ProgressEvent::SnapshotSpoolProgress {
                    label: "/data".to_owned(),
                    done_bytes: 1024,
                    total_bytes: 2048,
                },
                None,
            );
        });
        assert_eq!(
            captured_renderer.captured_lines(),
            [
                "[cakwe] pull alpine:3.20: pulling from library/alpine",
                "[cakwe] pull 59e85b249bc5: download complete (10B)",
                "[cakwe] snapshot /data: copying 50% 1.00KiB/2.00KiB",
            ]
        );
    }

    #[test]
    fn volume_compact_progress_has_a_stage_key_and_boundaries() {
        let progress = ProgressEvent::VolumeCompactProgress {
            label: "build-cache".to_owned(),
            done_bytes: 2048,
            total_bytes: 4096,
        };
        assert!(
            !progress_is_boundary(&progress),
            "byte progress must not clear the stage gate"
        );
        assert_eq!(
            progress_stage_key(&progress),
            "volume-compact:build-cache",
            "the compact stage key must name the volume"
        );
        let started = ProgressEvent::VolumeCompactStarted {
            label: "build-cache".to_owned(),
            total_bytes: 4096,
        };
        assert!(
            progress_is_boundary(&started),
            "the compact start must clear the stage gate"
        );
        let finished = ProgressEvent::VolumeCompactFinished {
            label: "build-cache".to_owned(),
            done_bytes: 4096,
            total_bytes: 4096,
            completed: true,
        };
        assert!(
            progress_is_boundary(&finished),
            "the compact finish must clear the stage gate"
        );
    }

    #[test]
    fn ui_layer_renders_volume_compact_progress_lines() {
        let renderer = Arc::new(TerminalProgress::with_mode(Mode::Plain, false));
        let captured_renderer = renderer.clone();
        with_ui(renderer, || {
            emit_progress(
                &ProgressEvent::VolumeCompactStarted {
                    label: "build-cache".to_owned(),
                    total_bytes: 32 * 1024 * 1024,
                },
                None,
            );
            emit_progress(
                &ProgressEvent::VolumeCompactProgress {
                    label: "build-cache".to_owned(),
                    done_bytes: 16 * 1024 * 1024,
                    total_bytes: 32 * 1024 * 1024,
                },
                None,
            );
            emit_progress(
                &ProgressEvent::VolumeCompactFinished {
                    label: "build-cache".to_owned(),
                    done_bytes: 32 * 1024 * 1024,
                    total_bytes: 32 * 1024 * 1024,
                    completed: true,
                },
                None,
            );
            emit_progress(
                &ProgressEvent::VolumeCompactStarted {
                    label: "cancel-cache".to_owned(),
                    total_bytes: 32 * 1024 * 1024,
                },
                None,
            );
            emit_progress(
                &ProgressEvent::VolumeCompactProgress {
                    label: "cancel-cache".to_owned(),
                    done_bytes: 8 * 1024 * 1024,
                    total_bytes: 32 * 1024 * 1024,
                },
                None,
            );
            emit_progress(
                &ProgressEvent::VolumeCompactFinished {
                    label: "cancel-cache".to_owned(),
                    done_bytes: 8 * 1024 * 1024,
                    total_bytes: 32 * 1024 * 1024,
                    completed: false,
                },
                None,
            );
        });
        assert_eq!(
            captured_renderer.captured_lines(),
            [
                "[cakwe] volume (build-cache): compacting 32.00MiB",
                "[cakwe] volume (build-cache): compacting 50% 16.00MiB/32.00MiB",
                "[cakwe] volume (build-cache): compacted 32.00MiB",
                "[cakwe] volume (cancel-cache): compacting 32.00MiB",
                "[cakwe] volume (cancel-cache): compaction stopped at 8.00MiB",
            ]
        );
    }

    #[test]
    fn prepare_progress_has_stage_keys_and_boundaries() {
        let started = ProgressEvent::PrepareStarted {
            volumes: 1,
            snapshots: 1,
        };
        assert!(
            progress_is_boundary(&started),
            "the preparation start must clear the stage gate"
        );
        let volume = ProgressEvent::VolumePrepareProgress {
            label: "build-cache".to_owned(),
            done_bytes: 2048,
            total_bytes: 4096,
        };
        assert!(
            !progress_is_boundary(&volume),
            "volume prepare byte progress must not clear the stage gate"
        );
        assert_eq!(
            progress_stage_key(&volume),
            "volume-prepare:build-cache",
            "the volume prepare stage key must name the volume"
        );
        let snapshot = ProgressEvent::SnapshotPrepareProgress {
            label: "/data".to_owned(),
            done_bytes: 2048,
            total_bytes: 4096,
        };
        assert!(
            !progress_is_boundary(&snapshot),
            "snapshot prepare byte progress must not clear the stage gate"
        );
        assert_eq!(
            progress_stage_key(&snapshot),
            "snapshot-prepare:/data",
            "the snapshot prepare stage key must name the snapshot"
        );
        let finished = ProgressEvent::PrepareFinished {
            elapsed: Duration::from_secs(1),
            completed: false,
        };
        assert!(
            progress_is_boundary(&finished),
            "the preparation finish must clear the stage gate"
        );
    }

    #[test]
    fn ui_layer_renders_prepare_progress_lines() {
        let renderer = Arc::new(TerminalProgress::with_mode(Mode::Plain, false));
        let captured_renderer = renderer.clone();
        with_ui(renderer, || {
            emit_progress(
                &ProgressEvent::PrepareStarted {
                    volumes: 1,
                    snapshots: 1,
                },
                None,
            );
            emit_progress(
                &ProgressEvent::VolumePrepareStarted {
                    label: "build-cache".to_owned(),
                    total_bytes: 32 * 1024 * 1024,
                },
                None,
            );
            emit_progress(
                &ProgressEvent::VolumePrepareProgress {
                    label: "build-cache".to_owned(),
                    done_bytes: 16 * 1024 * 1024,
                    total_bytes: 32 * 1024 * 1024,
                },
                None,
            );
            emit_progress(
                &ProgressEvent::VolumePrepareFinished {
                    label: "build-cache".to_owned(),
                    done_bytes: 32 * 1024 * 1024,
                    total_bytes: 32 * 1024 * 1024,
                    elapsed: Duration::from_millis(1300),
                    completed: true,
                },
                None,
            );
            emit_progress(
                &ProgressEvent::SnapshotPrepareStarted {
                    label: "/data".to_owned(),
                },
                None,
            );
            emit_progress(
                &ProgressEvent::SnapshotPrepareFinished {
                    label: "/data".to_owned(),
                    done_bytes: 16 * 1024 * 1024,
                    total_bytes: 32 * 1024 * 1024,
                    elapsed: Duration::from_millis(2500),
                    completed: false,
                },
                None,
            );
            emit_progress(
                &ProgressEvent::PrepareFinished {
                    elapsed: Duration::from_millis(2500),
                    completed: false,
                },
                None,
            );
        });
        assert_eq!(
            captured_renderer.captured_lines(),
            [
                "[cakwe] prepare: 1 volume, 1 snapshot",
                "[cakwe] volume (build-cache): preparing 32.00MiB",
                "[cakwe] volume (build-cache): preparing 50% 16.00MiB/32.00MiB",
                "[cakwe] volume (build-cache): prepared 32.00MiB",
                "[cakwe] volume (build-cache): time=1.3s",
                "[cakwe] snapshot /data: preparing",
                "[cakwe] snapshot /data: preparing stopped at 16.00MiB",
                "[cakwe] snapshot /data: time=2.5s",
                "[cakwe] prepare: stopped",
                "[cakwe] prepare: time=2.5s",
            ]
        );
    }

    #[test]
    fn server_json_layer_maps_volume_compact_progress() -> Result<(), Box<dyn std::error::Error>> {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let writer_buffer = buffer.clone();
        let writer = move || SharedWriter(writer_buffer.clone());
        let layer = server_json_layer(writer, tracing_subscriber::EnvFilter::new("debug"));
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            emit_progress(
                &ProgressEvent::VolumeCompactStarted {
                    label: "build-cache".to_owned(),
                    total_bytes: 4096,
                },
                None,
            );
            emit_progress(
                &ProgressEvent::VolumeCompactProgress {
                    label: "build-cache".to_owned(),
                    done_bytes: 2048,
                    total_bytes: 4096,
                },
                None,
            );
            emit_progress(
                &ProgressEvent::VolumeCompactFinished {
                    label: "build-cache".to_owned(),
                    done_bytes: 4096,
                    total_bytes: 4096,
                    completed: true,
                },
                None,
            );
            emit_progress(
                &ProgressEvent::VolumeCompactFinished {
                    label: "cancel-cache".to_owned(),
                    done_bytes: 2048,
                    total_bytes: 4096,
                    completed: false,
                },
                None,
            );
        });
        let bytes = match buffer.lock() {
            Ok(bytes) => bytes.clone(),
            Err(_) => return Err("the test buffer lock must stay valid".into()),
        };
        let text = String::from_utf8(bytes)?;
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines.len(),
            4,
            "each compact event must write one JSON line: {text:?}"
        );
        let Some(started) = lines
            .iter()
            .find(|line| line.contains("\"progress_kind\":\"volume_compact_started\""))
        else {
            return Err(std::io::Error::other(format!(
                "the JSON log must hold a compact started event: {text:?}"
            ))
            .into());
        };
        assert!(
            started.contains("\"label\":\"build-cache\""),
            "the started event must hold the label: {started:?}"
        );
        assert!(
            started.contains("\"total_bytes\":4096"),
            "the started event must hold the total: {started:?}"
        );
        let Some(progress) = lines
            .iter()
            .find(|line| line.contains("\"progress_kind\":\"volume_compact_progress\""))
        else {
            return Err(std::io::Error::other(format!(
                "the JSON log must hold a compact progress event: {text:?}"
            ))
            .into());
        };
        assert!(
            progress.contains("\"done_bytes\":2048"),
            "the progress event must hold the done bytes: {progress:?}"
        );
        assert!(
            progress.contains("\"total_bytes\":4096"),
            "the progress event must hold the total bytes: {progress:?}"
        );
        let Some(finished) = lines.iter().find(|line| {
            line.contains("\"progress_kind\":\"volume_compact_finished\"")
                && line.contains("\"label\":\"build-cache\"")
        }) else {
            return Err(std::io::Error::other(format!(
                "the JSON log must hold a compact finished event: {text:?}"
            ))
            .into());
        };
        assert!(
            finished.contains("\"done_bytes\":4096"),
            "the finished event must hold the done bytes: {finished:?}"
        );
        assert!(
            finished.contains("\"total_bytes\":4096"),
            "the finished event must hold the total bytes: {finished:?}"
        );
        assert!(
            finished.contains("\"completed\":true"),
            "the completed event must hold completed true: {finished:?}"
        );
        let Some(stopped) = lines.iter().find(|line| {
            line.contains("\"progress_kind\":\"volume_compact_finished\"")
                && line.contains("\"label\":\"cancel-cache\"")
        }) else {
            return Err(std::io::Error::other(format!(
                "the JSON log must hold a stopped compact event: {text:?}"
            ))
            .into());
        };
        assert!(
            stopped.contains("\"done_bytes\":2048"),
            "the stopped event must hold the done bytes: {stopped:?}"
        );
        assert!(
            stopped.contains("\"completed\":false"),
            "the stopped event must hold completed false: {stopped:?}"
        );
        Ok(())
    }
}
