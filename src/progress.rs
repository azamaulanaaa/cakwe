//! Progress lines for the main crate.
//!
//! The renderer writes to standard error only. Standard output stays
//! free for result lines and guest output. A terminal shows one active
//! line that updates in place. Each finished layer keeps one line.
//! A pipe or CI log shows the same finished lines without updates.
//! Pull lines keep the Docker pull facts. Layer states, sizes, digest,
//! and status all stay. The form is the cakwe form. Each app line
//! starts with `[cakwe]`. Active lines show a bar with percent and
//! sizes. Layer lines form one table. The colon after each layer
//! label sits in the same column on each layer line. The width
//! query runs on each draw. A resize takes effect on the next draw.
//!
//! The lines use ASCII only. The sink must not panic.
//! A write error drops the line and does not stop the work.

use std::io::{IsTerminal, Write};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use cakwe_progress::{Progress, ProgressEvent};

/// The byte count in one GiB for display conversion.
const GIB_BYTES: f64 = 1_073_741_824.0;
/// The byte count in one MiB for display conversion.
const MIB_BYTES: f64 = 1_048_576.0;
/// The byte count in one KiB for display conversion.
const KIB_BYTES: f64 = 1_024.0;
/// The width of one progress bar when the terminal width is unknown.
const BAR_WIDTH: usize = 24;
/// The layer label column width. Each layer colon sits after this
/// many cells. The layer lines form one table. Other lines do not
/// take part in the table and keep their natural form.
const LAYER_LABEL_WIDTH: usize = 12;
/// The gap between two animated line updates.
const DRAW_GAP: std::time::Duration = std::time::Duration::from_millis(100);

/// How the renderer writes progress lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// Write no progress lines. Result lines and errors still show.
    Quiet,
    /// Write one plain line per finished stage or layer. Use for pipes and CI.
    Plain,
    /// Update one active line in place. Use for a terminal.
    Animated,
}

/// The mutable state for one renderer.
#[derive(Debug, Default)]
struct State {
    /// The active animated line, if one is on the terminal now.
    active: Option<String>,
    /// The time of the last animated update.
    last_drawn: Option<Instant>,
    /// The image layer count from the base disk start event.
    base_layers: Option<usize>,
}

/// A progress renderer for standard error.
///
/// Every terminal write takes the terminal lock first. Code that
/// also needs the state lock takes it second. Guest output writes
/// through the step printer take the same terminal lock. One app
/// line or one guest block therefore never lands inside another.
pub(crate) struct TerminalProgress {
    /// The output mode for this renderer.
    mode: Mode,
    /// Show cached layers and disk details.
    verbose: bool,
    /// The renderer state behind one lock.
    state: Mutex<State>,
    /// The lock for every write to the terminal. Take it before the state lock.
    terminal_lock: Arc<Mutex<()>>,
    /// The app lines captured in tests.
    #[cfg(test)]
    capture: Mutex<Vec<String>>,
}

impl TerminalProgress {
    /// Create a renderer from quiet and verbose flags and the terminal.
    ///
    /// A pipe, a CI run, or `TERM=dumb` selects plain lines.
    /// A terminal selects animated lines. Quiet selects no lines.
    pub(crate) fn from_env(quiet: bool, verbose: bool) -> Arc<Self> {
        let is_tty = std::io::stderr().is_terminal();
        let in_ci = env_present("CI") || env_present("GITHUB_ACTIONS");
        let dumb = std::env::var("TERM").is_ok_and(|term| term == "dumb");
        Arc::new(Self::with_mode(
            select_mode(quiet, is_tty, in_ci, dumb),
            verbose,
        ))
    }

    /// Create a renderer with one mode. Tests use this constructor.
    fn with_mode(mode: Mode, verbose: bool) -> Self {
        Self {
            mode,
            verbose,
            state: Mutex::new(State::default()),
            terminal_lock: Arc::new(Mutex::new(())),
            #[cfg(test)]
            capture: Mutex::new(Vec::new()),
        }
    }

    /// Return the shared terminal lock.
    ///
    /// The step printer takes this lock around guest writes. The
    /// lock order is terminal first and state second, everywhere.
    pub(crate) fn terminal_lock(&self) -> Arc<Mutex<()>> {
        self.terminal_lock.clone()
    }

    /// Return a sink that sends each event to this renderer.
    pub(crate) fn sink(self: &Arc<Self>) -> Progress {
        let renderer = self.clone();
        Progress::from_fn(move |event| renderer.report_event(event))
    }

    /// Write one finished line to standard error.
    ///
    /// An active animated line clears first. It draws again after.
    /// Quiet mode still writes the line. The line is not progress.
    pub(crate) fn print_line(&self, line: &str) {
        let _terminal = self.terminal_lock.lock().ok();
        let Ok(state) = self.state.lock() else {
            return;
        };
        self.print_line_locked(&state, line);
    }

    /// Print one finished line. The caller holds the terminal lock.
    ///
    /// The caller must hold the lock from [`Self::terminal_lock`].
    /// The guest printer uses this call to keep a header line and
    /// its guest block together as one write unit.
    pub(crate) fn print_line_held(&self, line: &str) {
        let Ok(state) = self.state.lock() else {
            return;
        };
        self.print_line_locked(&state, line);
    }

    /// Return the app lines that the renderer captured in tests.
    #[cfg(test)]
    pub(crate) fn captured_lines(&self) -> Vec<String> {
        match self.capture.lock() {
            Ok(lines) => lines.clone(),
            Err(_) => Vec::new(),
        }
    }

    /// Print one finished line with the state lock held.
    fn print_line_locked(&self, state: &State, line: &str) {
        #[cfg(test)]
        if let Ok(mut capture) = self.capture.lock() {
            capture.push(line.to_owned());
        }
        let width = terminal_width();
        let mut stderr = std::io::stderr().lock();
        if self.mode == Mode::Animated
            && let Some(active) = &state.active
        {
            clear_active(&mut stderr, active, width);
        }
        let _ = writeln!(stderr, "{line}");
        if self.mode == Mode::Animated
            && let Some(active) = &state.active
        {
            let redrawn = fit_line(active, width);
            let _ = write!(stderr, "\r\u{1b}[K{redrawn}");
        }
        let _ = stderr.flush();
    }

    /// Clear the active line. Call this before a result line prints.
    ///
    /// A flow that ends on a progress event has no pinned line to
    /// clear the active line. The caller finishes explicitly so the
    /// result line starts on a clean line.
    pub(crate) fn finish(&self) {
        let _terminal = self.terminal_lock.lock().ok();
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let Some(active) = state.active.take() else {
            return;
        };
        let width = terminal_width();
        let mut stderr = std::io::stderr().lock();
        clear_active(&mut stderr, &active, width);
        let _ = stderr.flush();
    }

    /// Render one progress event.
    fn report_event(&self, event: &ProgressEvent) {
        let _terminal = self.terminal_lock.lock().ok();
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if self.mode == Mode::Animated {
            let width = terminal_width();
            if progress_complete(event) {
                if let Some(active) = state.active.take() {
                    let mut stderr = std::io::stderr().lock();
                    clear_active(&mut stderr, &active, width);
                    let _ = stderr.flush();
                }
                return;
            }
            if let Some(raw_line) = transient_line(event, &state, self.verbose, width) {
                let due = state
                    .last_drawn
                    .is_none_or(|drawn| drawn.elapsed() >= DRAW_GAP);
                if !due {
                    return;
                }
                let line = fit_line(&raw_line, width);
                state.last_drawn = Some(Instant::now());
                state.active = Some(line.clone());
                let mut stderr = std::io::stderr().lock();
                let _ = write!(stderr, "\r\u{1b}[K{line}");
                let _ = stderr.flush();
                return;
            }
        }
        let lines = event_lines(self.mode, event, &mut state, self.verbose);
        if lines.is_empty() {
            return;
        }
        let mut stderr = std::io::stderr().lock();
        if self.mode == Mode::Animated && state.active.is_some() {
            let width = terminal_width();
            if let Some(active) = &state.active {
                clear_active(&mut stderr, active, width);
            }
            state.active = None;
        }
        for line in &lines {
            let _ = writeln!(stderr, "{line}");
        }
        let _ = stderr.flush();
    }
}

impl Drop for TerminalProgress {
    /// Clear the active line when the last renderer reference drops.
    ///
    /// A failed pull or build can stop with an active line on screen.
    /// The drop clears that line before the caller prints the error.
    fn drop(&mut self) {
        if self.mode != Mode::Animated {
            return;
        }
        let _terminal = self.terminal_lock.lock().ok();
        let Ok(state) = self.state.get_mut() else {
            return;
        };
        if let Some(active) = &state.active {
            let width = terminal_width();
            let mut stderr = std::io::stderr().lock();
            clear_active(&mut stderr, active, width);
            let _ = stderr.flush();
        }
    }
}

/// Pick the output mode from the flag and terminal facts.
fn select_mode(quiet: bool, is_tty: bool, in_ci: bool, dumb_term: bool) -> Mode {
    if quiet {
        return Mode::Quiet;
    }
    if in_ci || dumb_term || !is_tty {
        return Mode::Plain;
    }
    Mode::Animated
}

/// Return `true` when the variable has a value. An empty value is absent.
fn env_present(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|value| !value.is_empty())
}

/// Return the current terminal width in columns.
///
/// The query runs on each draw. A resize takes effect on the
/// next draw. The function returns `None` when no width is known.
fn terminal_width() -> Option<usize> {
    #[cfg(any(unix, windows))]
    let size = terminal_size::terminal_size_of(std::io::stderr());
    #[cfg(not(any(unix, windows)))]
    let size = terminal_size::terminal_size();
    let (width, _height) = size?;
    if width.0 == 0 {
        return None;
    }
    Some(usize::from(width.0))
}

/// Cut a line so the terminal does not wrap it.
///
/// The function keeps one column free at the right edge.
/// Many terminals wrap at the last column and spoil the clear.
fn fit_line(line: &str, width: Option<usize>) -> String {
    match width {
        Some(width) => line.chars().take(width.saturating_sub(1)).collect(),
        None => line.to_owned(),
    }
}

/// Count the rows that a line takes at the current width.
fn rows_for(line: &str, width: Option<usize>) -> usize {
    let usable = width.unwrap_or(80).saturating_sub(1).max(1);
    line.chars().count().div_ceil(usable)
}

/// Clear each row of the active line. Leave the cursor at the top row.
///
/// A resize can split one drawn line across rows. The function counts
/// the rows at the current width and clears each row.
fn clear_active(stderr: &mut impl Write, active: &str, width: Option<usize>) {
    let rows = rows_for(active, width);
    if rows == 0 {
        return;
    }
    if rows > 1 {
        let _ = write!(stderr, "\u{1b}[{}A", rows - 1);
    }
    for row in 0..rows {
        let _ = write!(stderr, "\r\u{1b}[K");
        if row + 1 < rows {
            let _ = write!(stderr, "\u{1b}[B");
        }
    }
    if rows > 1 {
        let _ = write!(stderr, "\u{1b}[{}A", rows - 1);
    }
}

/// Format one layer line with the colon in the layer column.
///
/// Each layer line takes part in the layer table. The label gets
/// padded to [`LAYER_LABEL_WIDTH`] cells. Each colon then sits in
/// the same column on each layer line.
fn layer_line(digest: &str, message: &str) -> String {
    format!(
        "[cakwe] pull {:<width$}: {message}",
        short_digest(digest),
        width = LAYER_LABEL_WIDTH
    )
}

/// Return the first 12 hex characters of a digest.
fn short_digest(digest: &str) -> String {
    let hex = digest.rsplit(':').next().unwrap_or(digest);
    hex.chars().take(12).collect()
}

/// Remove the `docker.io/` prefix from a normalized reference.
///
/// An official image also loses the `library/` prefix. Docker shows
/// `alpine:3.20` for `docker.io/library/alpine:3.20`.
fn display_reference(reference: &str) -> String {
    let after_registry = reference.strip_prefix("docker.io/").unwrap_or(reference);
    if let Some(rest) = after_registry.strip_prefix("library/")
        && !rest.contains('/')
    {
        return rest.to_owned();
    }
    after_registry.to_owned()
}

/// Return the repository part of a normalized reference, without a tag.
fn repository(reference: &str) -> String {
    let display = reference.strip_prefix("docker.io/").unwrap_or(reference);
    let without_digest = display.split('@').next().unwrap_or(display);
    let search_from = without_digest.rfind('/').map_or(0, |slash| slash + 1);
    match without_digest[search_from..].find(':') {
        Some(offset) => without_digest[..search_from + offset].to_owned(),
        None => without_digest.to_owned(),
    }
}

/// Format a byte count with two decimal places.
fn human(bytes: u64) -> String {
    let value = bytes as f64;
    if bytes >= 1_073_741_824 {
        format!("{:.2}GiB", value / GIB_BYTES)
    } else if bytes >= 1_048_576 {
        format!("{:.2}MiB", value / MIB_BYTES)
    } else if bytes >= 1_024 {
        format!("{:.2}KiB", value / KIB_BYTES)
    } else {
        format!("{bytes}B")
    }
}

/// Format one progress bar with `width` inner cells.
fn bar_with_width(done: u64, total: u64, width: usize) -> String {
    if width == 0 {
        return "[]".to_owned();
    }
    if total == 0 || done == 0 {
        return format!("[{}]", " ".repeat(width));
    }
    let filled = ((u128::from(done.min(total)) * u128::try_from(width).unwrap_or(u128::MAX))
        / u128::from(total)) as usize;
    if filled >= width {
        return format!("[{}]", "=".repeat(width));
    }
    format!(
        "[{}>{}]",
        "=".repeat(filled),
        " ".repeat(width - filled - 1)
    )
}

/// Pick the bar cell count that fills the terminal width.
///
/// `without_bar` counts each cell of the line except the bar cells.
/// Brackets and spaces count. One column stays free at the right
/// edge. The result is zero on a narrow terminal.
fn fit_bar_width(width: Option<usize>, without_bar: usize) -> usize {
    let Some(width) = width else {
        return BAR_WIDTH;
    };
    width.saturating_sub(1).saturating_sub(without_bar)
}

/// Format the bar text for one active line. The text ends with a space.
///
/// The function returns an empty string when no bar fits.
/// `without_bar` counts the line with an empty `[] ` bar in place.
fn bar_text(done: u64, total: u64, width: Option<usize>, without_bar: usize) -> String {
    let cells = fit_bar_width(width, without_bar);
    if cells == 0 {
        return String::new();
    }
    format!("{} ", bar_with_width(done, total, cells))
}

/// Count the cells of one line. The lines here use ASCII only.
fn line_cells(line: &str) -> usize {
    line.chars().count()
}

/// Return the percent done. The result caps at 100.
fn percent(done: u64, total: u64) -> u64 {
    if total == 0 {
        return 0;
    }
    let value = (u128::from(done) * 100) / u128::from(total);
    u64::try_from(value.min(100)).unwrap_or(100)
}

/// Format one active progress value as percent and done over total.
fn progress_value(done: u64, total: u64) -> String {
    format!("{}% {}/{}", percent(done, total), human(done), human(total))
}

/// Return `true` when the event index is past the image layers.
fn is_internal_layer(state: &State, index: usize) -> bool {
    state.base_layers.is_some_and(|layers| index >= layers)
}

/// Return `true` when a progress event reaches its total.
///
/// A completion event clears the active line at once. The draw
/// throttle must never swallow the final event. A swallowed final
/// event leaves the last drawn bar on screen for good.
fn progress_complete(event: &ProgressEvent) -> bool {
    let (done, total) = match event {
        ProgressEvent::LayerDownloadProgress {
            done_bytes,
            total_bytes,
            ..
        }
        | ProgressEvent::LayerExtractProgress {
            done_bytes,
            total_bytes,
            ..
        }
        | ProgressEvent::DiskConvertProgress {
            done_bytes,
            total_bytes,
        }
        | ProgressEvent::ExportProgress {
            done_bytes,
            total_bytes,
        }
        | ProgressEvent::SnapshotSpoolProgress {
            done_bytes,
            total_bytes,
            ..
        }
        | ProgressEvent::SnapshotUploadProgress {
            done_bytes,
            total_bytes,
            ..
        } => (*done_bytes, *total_bytes),
        _ => return false,
    };
    total > 0 && done >= total
}

/// Format the active line for one progress event, if the event has one.
///
/// The function returns `None` for events that pin a finished line.
fn transient_line(
    event: &ProgressEvent,
    state: &State,
    verbose: bool,
    width: Option<usize>,
) -> Option<String> {
    match event {
        ProgressEvent::LayerDownloadProgress {
            digest,
            done_bytes,
            total_bytes,
            ..
        } => Some(layer_progress_line(
            digest,
            "downloading",
            *done_bytes,
            *total_bytes,
            width,
        )),
        ProgressEvent::LayerExtractStarted { index, digest, .. } => {
            if is_internal_layer(state, *index) && !verbose {
                return None;
            }
            Some(layer_progress_line(digest, "extracting", 0, 0, width))
        }
        ProgressEvent::LayerExtractProgress {
            index,
            digest,
            done_bytes,
            total_bytes,
            ..
        } => {
            if is_internal_layer(state, *index) && !verbose {
                return None;
            }
            Some(layer_progress_line(
                digest,
                "extracting",
                *done_bytes,
                *total_bytes,
                width,
            ))
        }
        ProgressEvent::ExportProgress {
            done_bytes,
            total_bytes,
        } => {
            let suffix = progress_value(*done_bytes, *total_bytes);
            let placeholder = format!("[cakwe] exporting [] {suffix}");
            let without_bar = line_cells(&placeholder);
            let bar_text = bar_text(*done_bytes, *total_bytes, width, without_bar);
            Some(format!("[cakwe] exporting {bar_text}{suffix}"))
        }
        ProgressEvent::DiskConvertProgress {
            done_bytes,
            total_bytes,
        } => {
            let suffix = progress_value(*done_bytes, *total_bytes);
            let placeholder = format!("[cakwe] converting [] {suffix}");
            let without_bar = line_cells(&placeholder);
            let bar_text = bar_text(*done_bytes, *total_bytes, width, without_bar);
            Some(format!("[cakwe] converting {bar_text}{suffix}"))
        }
        ProgressEvent::SnapshotSpoolProgress {
            label,
            done_bytes,
            total_bytes,
        } => Some(snapshot_transient_line(
            "spooling",
            label,
            *done_bytes,
            *total_bytes,
            width,
        )),
        ProgressEvent::SnapshotUploadProgress {
            label,
            done_bytes,
            total_bytes,
        } => Some(snapshot_transient_line(
            "uploading",
            label,
            *done_bytes,
            *total_bytes,
            width,
        )),
        _ => None,
    }
}

/// Format one active snapshot line with a bar that fits the width.
///
/// `verb` is `spooling` or `uploading`. The line shows the snapshot
/// label, the bar, the percent, and the byte counts.
fn snapshot_transient_line(
    verb: &str,
    label: &str,
    done_bytes: u64,
    total_bytes: u64,
    width: Option<usize>,
) -> String {
    let suffix = progress_value(done_bytes, total_bytes);
    let placeholder = format!("[cakwe] {verb} snapshot {label} [] {suffix}");
    let without_bar = line_cells(&placeholder);
    let bar_text = bar_text(done_bytes, total_bytes, width, without_bar);
    format!("[cakwe] {verb} snapshot {label} {bar_text}{suffix}")
}

/// Format one finished snapshot progress line for a plain log.
///
/// `verb` is `spooling` or `uploading`. The line shows the snapshot
/// label, the percent, and the byte counts.
fn snapshot_progress_line(verb: &str, label: &str, done_bytes: u64, total_bytes: u64) -> String {
    format!(
        "[cakwe] {verb} snapshot {label}: {}",
        progress_value(done_bytes, total_bytes)
    )
}

/// Format one active layer line with a bar that fits the width.
///
/// The placeholder line holds `[] ` in place of the bar text. The
/// bar text holds the bar and one space in that place. The final
/// line is the placeholder length plus the bar cell count.
fn layer_progress_line(
    digest: &str,
    verb: &str,
    done_bytes: u64,
    total_bytes: u64,
    width: Option<usize>,
) -> String {
    let suffix = progress_value(done_bytes, total_bytes);
    let placeholder = layer_line(digest, &format!("{verb} [] {suffix}"));
    let without_bar = line_cells(&placeholder);
    let bar_text = bar_text(done_bytes, total_bytes, width, without_bar);
    layer_line(digest, &format!("{verb} {bar_text}{suffix}"))
}

/// Return the lines to pin for one event in the given mode.
///
/// Quiet mode returns no lines. The function calls [`pinned_lines`]
/// for the other modes.
fn event_lines(mode: Mode, event: &ProgressEvent, state: &mut State, verbose: bool) -> Vec<String> {
    if mode == Mode::Quiet {
        return Vec::new();
    }
    pinned_lines(event, state, verbose)
}

/// Format the finished lines for one event.
///
/// The function updates the base layer count for agent detection.
/// It returns no lines for byte progress events.
fn pinned_lines(event: &ProgressEvent, state: &mut State, verbose: bool) -> Vec<String> {
    match event {
        ProgressEvent::PullStarted { reference } => vec![format!(
            "[cakwe] pull {}: pulling from {}",
            display_reference(reference),
            repository(reference)
        )],
        ProgressEvent::ManifestResolved {
            layers,
            total_layer_bytes,
            ..
        } => {
            if verbose {
                let noun = if *layers == 1 { "layer" } else { "layers" };
                vec![format!(
                    "[cakwe] pull resolved {layers} {noun} ({})",
                    human(*total_layer_bytes)
                )]
            } else {
                Vec::new()
            }
        }
        ProgressEvent::LayerDownloadStarted { digest, .. } => {
            vec![layer_line(digest, "pulling fs layer")]
        }
        ProgressEvent::LayerDownloadProgress { .. } => Vec::new(),
        ProgressEvent::LayerDownloaded { digest, .. } => {
            vec![layer_line(digest, "download complete")]
        }
        ProgressEvent::LayerCached { digest, .. } => {
            vec![layer_line(digest, "already exists")]
        }
        ProgressEvent::PullFinished {
            reference,
            manifest_digest,
            image_existed,
            ..
        } => {
            let status = if *image_existed {
                format!(
                    "[cakwe] pull status: image is up to date for {}",
                    display_reference(reference)
                )
            } else {
                format!(
                    "[cakwe] pull status: downloaded newer image for {}",
                    display_reference(reference)
                )
            };
            vec![format!("[cakwe] pull digest: {manifest_digest}"), status]
        }
        ProgressEvent::BaseDiskBuildStarted {
            reference, layers, ..
        } => {
            state.base_layers = Some(*layers);
            vec![format!(
                "[cakwe] building rootfs for {}",
                display_reference(reference)
            )]
        }
        ProgressEvent::LayerExtractStarted { .. } => Vec::new(),
        ProgressEvent::LayerExtractProgress { .. } => Vec::new(),
        ProgressEvent::LayerExtracted { index, digest, .. } => {
            if is_internal_layer(state, *index) {
                if verbose {
                    vec!["[cakwe] added agent layer".to_owned()]
                } else {
                    Vec::new()
                }
            } else {
                vec![layer_line(digest, "pull complete")]
            }
        }
        ProgressEvent::DiskConvertProgress { .. } => Vec::new(),
        ProgressEvent::DiskStored {
            virtual_bytes,
            stored_bytes,
        } => {
            if verbose {
                vec![format!(
                    "[cakwe] stored {} ({} virtual)",
                    human(*stored_bytes),
                    human(*virtual_bytes)
                )]
            } else {
                Vec::new()
            }
        }
        ProgressEvent::BaseDiskReady { .. } => vec!["[cakwe] base disk ready".to_owned()],
        ProgressEvent::BaseDiskCached { .. } => vec!["[cakwe] base disk cached".to_owned()],
        ProgressEvent::SnapshotSpoolStarted { label, total_bytes } => vec![format!(
            "[cakwe] spooling snapshot {label}: {}",
            human(*total_bytes)
        )],
        ProgressEvent::SnapshotSpoolProgress {
            label,
            done_bytes,
            total_bytes,
        } => {
            if *total_bytes > 0 && *done_bytes >= *total_bytes {
                Vec::new()
            } else {
                vec![snapshot_progress_line(
                    "spooling",
                    label,
                    *done_bytes,
                    *total_bytes,
                )]
            }
        }
        ProgressEvent::SnapshotSpoolFinished {
            label, done_bytes, ..
        } => vec![format!(
            "[cakwe] spooled snapshot {label}: {}",
            human(*done_bytes)
        )],
        ProgressEvent::SnapshotUploadStarted { label, total_bytes } => vec![format!(
            "[cakwe] uploading snapshot {label}: {}",
            human(*total_bytes)
        )],
        ProgressEvent::SnapshotUploadProgress {
            label,
            done_bytes,
            total_bytes,
        } => {
            if *total_bytes > 0 && *done_bytes >= *total_bytes {
                Vec::new()
            } else {
                vec![snapshot_progress_line(
                    "uploading",
                    label,
                    *done_bytes,
                    *total_bytes,
                )]
            }
        }
        ProgressEvent::SnapshotUploadFinished {
            label, done_bytes, ..
        } => vec![format!(
            "[cakwe] uploaded snapshot {label}: {}",
            human(*done_bytes)
        )],
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use cakwe_progress::ProgressEvent;

    use super::{
        Mode, State, bar_with_width, display_reference, event_lines, fit_bar_width, fit_line,
        percent, pinned_lines, progress_value, repository, select_mode, short_digest,
        snapshot_progress_line, snapshot_transient_line, transient_line,
    };

    const LAYER: &str = "sha256:59e85b249bc5aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const AGENT: &str = "sha256:deadbeefcafe0000000000000000000000000000000000000000000000000";

    #[test]
    fn mode_uses_quiet_then_plain_then_animated() {
        assert_eq!(select_mode(true, true, false, false), Mode::Quiet);
        assert_eq!(select_mode(false, false, false, false), Mode::Plain);
        assert_eq!(select_mode(false, true, true, false), Mode::Plain);
        assert_eq!(select_mode(false, true, false, true), Mode::Plain);
        assert_eq!(select_mode(false, true, false, false), Mode::Animated);
    }

    #[test]
    fn short_digest_keeps_twelve_hex_characters() {
        assert_eq!(short_digest(LAYER), "59e85b249bc5");
        assert_eq!(short_digest("abc"), "abc");
    }

    #[test]
    fn reference_helpers_strip_docker_io_and_the_tag() {
        let reference = "docker.io/library/alpine:3.20";
        assert_eq!(display_reference(reference), "alpine:3.20");
        assert_eq!(repository(reference), "library/alpine");
        assert_eq!(repository("ghcr.io/foo/bar:v1"), "ghcr.io/foo/bar");
        assert_eq!(repository("localhost:5000/foo:1"), "localhost:5000/foo");
        assert_eq!(repository("alpine@sha256:abc"), "alpine");
    }

    #[test]
    fn bar_shows_empty_partial_and_full() {
        assert_eq!(bar_with_width(0, 10, 24), format!("[{}]", " ".repeat(24)));
        assert_eq!(
            bar_with_width(5, 10, 24),
            format!("[{}>{}]", "=".repeat(12), " ".repeat(11))
        );
        assert_eq!(bar_with_width(10, 10, 24), format!("[{}]", "=".repeat(24)));
        assert_eq!(bar_with_width(99, 10, 24), format!("[{}]", "=".repeat(24)));
    }

    #[test]
    fn percent_caps_at_100() {
        assert_eq!(percent(0, 0), 0);
        assert_eq!(percent(5, 10), 50);
        assert_eq!(percent(10, 10), 100);
        assert_eq!(percent(99, 10), 100);
        assert_eq!(progress_value(5, 10), "50% 5B/10B");
        assert_eq!(progress_value(1024, 2048), "50% 1.00KiB/2.00KiB");
    }

    #[test]
    fn pull_lines_use_docker_words() {
        let mut state = State::default();
        let started = pinned_lines(
            &ProgressEvent::PullStarted {
                reference: "docker.io/library/alpine:3.20".to_owned(),
            },
            &mut state,
            false,
        );
        assert_eq!(
            started,
            ["[cakwe] pull alpine:3.20: pulling from library/alpine"]
        );

        let downloading = pinned_lines(
            &ProgressEvent::LayerDownloadStarted {
                index: 0,
                total: 1,
                digest: LAYER.to_owned(),
                size: 10,
            },
            &mut state,
            false,
        );
        assert_eq!(downloading, ["[cakwe] pull 59e85b249bc5: pulling fs layer"]);

        let finished = pinned_lines(
            &ProgressEvent::PullFinished {
                reference: "docker.io/library/alpine:3.20".to_owned(),
                manifest_digest: "sha256:abc".to_owned(),
                downloaded: 1,
                cached: 0,
                image_existed: false,
            },
            &mut state,
            false,
        );
        assert_eq!(
            finished,
            [
                "[cakwe] pull digest: sha256:abc",
                "[cakwe] pull status: downloaded newer image for alpine:3.20"
            ]
        );
    }

    #[test]
    fn pull_finished_says_up_to_date_for_a_known_manifest() {
        let mut state = State::default();
        let lines = pinned_lines(
            &ProgressEvent::PullFinished {
                reference: "alpine:3.20".to_owned(),
                manifest_digest: "sha256:abc".to_owned(),
                downloaded: 0,
                cached: 1,
                image_existed: true,
            },
            &mut state,
            false,
        );
        assert_eq!(
            lines[1],
            "[cakwe] pull status: image is up to date for alpine:3.20"
        );
    }

    #[test]
    fn transient_lines_name_the_active_layer() {
        let state = State::default();
        let line = transient_line(
            &ProgressEvent::LayerDownloadProgress {
                index: 0,
                total: 1,
                digest: LAYER.to_owned(),
                done_bytes: 5,
                total_bytes: 10,
            },
            &state,
            false,
            None,
        );
        assert_eq!(
            line.as_deref(),
            Some("[cakwe] pull 59e85b249bc5: downloading [============>           ] 50% 5B/10B")
        );
    }

    #[test]
    fn the_agent_layer_stays_out_of_docker_lines() {
        let mut state = State::default();
        let _lines = pinned_lines(
            &ProgressEvent::BaseDiskBuildStarted {
                reference: "alpine:3.20".to_owned(),
                manifest_digest: "sha256:abc".to_owned(),
                layers: 1,
            },
            &mut state,
            false,
        );
        let agent = ProgressEvent::LayerExtracted {
            index: 1,
            total: 2,
            digest: AGENT.to_owned(),
            elapsed: std::time::Duration::ZERO,
        };
        assert_eq!(
            pinned_lines(&agent, &mut state, false),
            Vec::<String>::new()
        );
        assert_eq!(
            pinned_lines(&agent, &mut state, true),
            ["[cakwe] added agent layer"]
        );
        assert_eq!(
            transient_line(
                &ProgressEvent::LayerExtractProgress {
                    index: 1,
                    total: 2,
                    digest: AGENT.to_owned(),
                    done_bytes: 1,
                    total_bytes: 2,
                },
                &state,
                false,
                None,
            ),
            None
        );
    }

    #[test]
    fn fresh_base_disk_reports_ready_and_not_cached() {
        let mut state = State::default();
        let ready = ProgressEvent::BaseDiskReady {
            manifest_digest: "sha256:abc".to_owned(),
            virtual_bytes: 10,
            stored_bytes: 5,
        };
        let lines = event_lines(Mode::Plain, &ready, &mut state, false);
        assert_eq!(lines, ["[cakwe] base disk ready"]);
        assert!(
            !lines.iter().any(|line| line.contains("cached")),
            "a fresh build must not claim a cache hit: {lines:?}"
        );
    }

    #[test]
    fn cached_base_disk_reports_cached_without_verbose() {
        let mut state = State::default();
        let cached = ProgressEvent::BaseDiskCached {
            manifest_digest: "sha256:abc".to_owned(),
        };
        let lines = event_lines(Mode::Plain, &cached, &mut state, false);
        assert_eq!(lines, ["[cakwe] base disk cached"]);
    }

    #[test]
    fn quiet_mode_reports_no_base_disk_lines() {
        let mut state = State::default();
        let events = [
            ProgressEvent::BaseDiskReady {
                manifest_digest: "sha256:abc".to_owned(),
                virtual_bytes: 10,
                stored_bytes: 5,
            },
            ProgressEvent::BaseDiskCached {
                manifest_digest: "sha256:abc".to_owned(),
            },
        ];
        for event in &events {
            let lines = event_lines(Mode::Quiet, event, &mut state, false);
            assert!(lines.is_empty(), "quiet mode must stay silent: {event:?}");
        }
    }

    #[test]
    fn verbose_mode_keeps_the_base_disk_lines() {
        let mut state = State::default();
        let ready = ProgressEvent::BaseDiskReady {
            manifest_digest: "sha256:abc".to_owned(),
            virtual_bytes: 10,
            stored_bytes: 5,
        };
        let cached = ProgressEvent::BaseDiskCached {
            manifest_digest: "sha256:abc".to_owned(),
        };
        assert_eq!(
            event_lines(Mode::Plain, &ready, &mut state, true),
            ["[cakwe] base disk ready"]
        );
        assert_eq!(
            event_lines(Mode::Plain, &cached, &mut state, true),
            ["[cakwe] base disk cached"]
        );
    }

    #[test]
    fn snapshot_spool_lines_show_start_progress_and_finish() {
        let mut state = State::default();
        let started = ProgressEvent::SnapshotSpoolStarted {
            label: "/data".to_owned(),
            total_bytes: 2048,
        };
        assert_eq!(
            event_lines(Mode::Plain, &started, &mut state, false),
            ["[cakwe] spooling snapshot /data: 2.00KiB"]
        );

        let progress = ProgressEvent::SnapshotSpoolProgress {
            label: "/data".to_owned(),
            done_bytes: 1024,
            total_bytes: 2048,
        };
        assert_eq!(
            event_lines(Mode::Plain, &progress, &mut state, false),
            ["[cakwe] spooling snapshot /data: 50% 1.00KiB/2.00KiB"]
        );
        assert_eq!(
            snapshot_progress_line("spooling", "/data", 1024, 2048),
            "[cakwe] spooling snapshot /data: 50% 1.00KiB/2.00KiB"
        );

        let finished = ProgressEvent::SnapshotSpoolFinished {
            label: "/data".to_owned(),
            done_bytes: 2048,
            total_bytes: 2048,
        };
        assert_eq!(
            event_lines(Mode::Plain, &finished, &mut state, false),
            ["[cakwe] spooled snapshot /data: 2.00KiB"]
        );
    }

    #[test]
    fn snapshot_upload_lines_show_start_progress_and_finish() {
        let mut state = State::default();
        let started = ProgressEvent::SnapshotUploadStarted {
            label: "/data".to_owned(),
            total_bytes: 2048,
        };
        assert_eq!(
            event_lines(Mode::Plain, &started, &mut state, false),
            ["[cakwe] uploading snapshot /data: 2.00KiB"]
        );

        let progress = ProgressEvent::SnapshotUploadProgress {
            label: "/data".to_owned(),
            done_bytes: 1024,
            total_bytes: 2048,
        };
        assert_eq!(
            event_lines(Mode::Plain, &progress, &mut state, false),
            ["[cakwe] uploading snapshot /data: 50% 1.00KiB/2.00KiB"]
        );

        let finished = ProgressEvent::SnapshotUploadFinished {
            label: "/data".to_owned(),
            done_bytes: 2048,
            total_bytes: 2048,
        };
        assert_eq!(
            event_lines(Mode::Plain, &finished, &mut state, false),
            ["[cakwe] uploaded snapshot /data: 2.00KiB"]
        );
    }

    #[test]
    fn snapshot_progress_at_the_total_pins_no_extra_line() {
        let mut state = State::default();
        let events = [
            ProgressEvent::SnapshotSpoolProgress {
                label: "/data".to_owned(),
                done_bytes: 2048,
                total_bytes: 2048,
            },
            ProgressEvent::SnapshotUploadProgress {
                label: "/data".to_owned(),
                done_bytes: 2048,
                total_bytes: 2048,
            },
        ];
        for event in &events {
            let lines = event_lines(Mode::Plain, event, &mut state, false);
            assert!(lines.is_empty(), "the finish line must follow: {event:?}");
        }
    }

    #[test]
    fn snapshot_transient_lines_name_the_phase_and_the_label() {
        let spool = snapshot_transient_line("spooling", "/data", 1024, 2048, None);
        assert!(
            spool.starts_with("[cakwe] spooling snapshot /data "),
            "spool line: {spool}"
        );
        assert!(
            spool.ends_with("50% 1.00KiB/2.00KiB"),
            "spool line: {spool}"
        );

        let upload = snapshot_transient_line("uploading", "/data", 1024, 2048, None);
        assert!(
            upload.starts_with("[cakwe] uploading snapshot /data "),
            "upload line: {upload}"
        );
        assert!(
            upload.ends_with("50% 1.00KiB/2.00KiB"),
            "upload line: {upload}"
        );
    }

    #[test]
    fn quiet_mode_reports_no_snapshot_lines() {
        let mut state = State::default();
        let events = [
            ProgressEvent::SnapshotSpoolStarted {
                label: "/data".to_owned(),
                total_bytes: 2048,
            },
            ProgressEvent::SnapshotSpoolProgress {
                label: "/data".to_owned(),
                done_bytes: 1024,
                total_bytes: 2048,
            },
            ProgressEvent::SnapshotSpoolFinished {
                label: "/data".to_owned(),
                done_bytes: 2048,
                total_bytes: 2048,
            },
            ProgressEvent::SnapshotUploadStarted {
                label: "/data".to_owned(),
                total_bytes: 2048,
            },
            ProgressEvent::SnapshotUploadProgress {
                label: "/data".to_owned(),
                done_bytes: 1024,
                total_bytes: 2048,
            },
            ProgressEvent::SnapshotUploadFinished {
                label: "/data".to_owned(),
                done_bytes: 2048,
                total_bytes: 2048,
            },
        ];
        for event in &events {
            let lines = event_lines(Mode::Quiet, event, &mut state, false);
            assert!(lines.is_empty(), "quiet mode must stay silent: {event:?}");
            let verbose_lines = event_lines(Mode::Quiet, event, &mut state, true);
            assert!(
                verbose_lines.is_empty(),
                "quiet mode must stay silent with verbose: {event:?}"
            );
        }
    }

    #[test]
    fn verbose_mode_keeps_the_snapshot_lines() {
        let mut state = State::default();
        let started = ProgressEvent::SnapshotUploadStarted {
            label: "/data".to_owned(),
            total_bytes: 2048,
        };
        assert_eq!(
            event_lines(Mode::Plain, &started, &mut state, true),
            ["[cakwe] uploading snapshot /data: 2.00KiB"]
        );
    }

    #[test]
    fn layer_colons_stay_in_one_column() -> Result<(), Box<dyn std::error::Error>> {
        let mut state = State::default();
        let events = [
            ProgressEvent::LayerDownloadStarted {
                index: 0,
                total: 1,
                digest: "sha256:abc".to_owned(),
                size: 10,
            },
            ProgressEvent::LayerDownloaded {
                index: 0,
                total: 1,
                digest: LAYER.to_owned(),
                size: 10,
                elapsed: std::time::Duration::ZERO,
            },
            ProgressEvent::LayerCached {
                index: 0,
                total: 1,
                digest: "sha256:def".to_owned(),
                size: 10,
            },
            ProgressEvent::LayerExtracted {
                index: 0,
                total: 1,
                digest: LAYER.to_owned(),
                elapsed: std::time::Duration::ZERO,
            },
        ];

        for event in &events {
            let lines = pinned_lines(event, &mut state, false);
            assert_eq!(lines.len(), 1, "one line must pin: {event:?}");
            let colon = lines[0].find(": ").ok_or("layer line must have a colon")?;
            assert_eq!(colon, 25, "colon column must not move: {}", lines[0]);
        }

        let digest_lines = pinned_lines(
            &ProgressEvent::PullFinished {
                reference: "alpine:3.20".to_owned(),
                manifest_digest: "sha256:abc".to_owned(),
                downloaded: 0,
                cached: 1,
                image_existed: true,
            },
            &mut state,
            false,
        );
        let digest_colon = digest_lines[0]
            .find(": ")
            .ok_or("digest line must have a colon")?;
        assert_eq!(digest_colon, 19, "summary lines keep the natural column");
        Ok(())
    }

    #[test]
    fn bar_width_fits_the_terminal_width() {
        assert_eq!(fit_bar_width(None, 30), 24);
        assert_eq!(fit_bar_width(Some(80), 30), 49);
        assert_eq!(fit_bar_width(Some(200), 30), 169);
        assert_eq!(fit_bar_width(Some(41), 30), 10);
        assert_eq!(fit_bar_width(Some(20), 30), 0);
    }

    #[test]
    fn fit_line_keeps_one_column_free() {
        assert_eq!(fit_line("abcdefgh", Some(5)), "abcd");
        assert_eq!(fit_line("abc", Some(5)), "abc");
        assert_eq!(fit_line("abc", None), "abc");
        assert_eq!(fit_line("abc", Some(0)), "");
    }

    #[test]
    fn transient_bar_shrinks_and_then_vanishes() -> Result<(), Box<dyn std::error::Error>> {
        let state = State::default();
        let event = ProgressEvent::LayerDownloadProgress {
            index: 0,
            total: 1,
            digest: LAYER.to_owned(),
            done_bytes: 5,
            total_bytes: 10,
        };

        let wide = transient_line(&event, &state, false, Some(80)).ok_or("wide line must exist")?;
        assert_eq!(wide.chars().count(), 79, "wide line must fit: {wide}");

        let narrow =
            transient_line(&event, &state, false, Some(30)).ok_or("narrow line must exist")?;
        assert!(
            !narrow.contains('='),
            "narrow line must drop the bar: {narrow}"
        );
        assert_eq!(
            fit_line(&narrow, Some(30)).chars().count(),
            29,
            "fitted narrow line must fit: {narrow}"
        );
        Ok(())
    }

    #[test]
    fn finish_clears_the_active_line() -> Result<(), Box<dyn std::error::Error>> {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Animated, false);
        renderer.report_event(&ProgressEvent::ExportProgress {
            done_bytes: 1024,
            total_bytes: 2048,
        });
        let has_active = match renderer.state.lock() {
            Ok(state) => state.active.is_some(),
            Err(_) => return Err("the test lock must stay valid".into()),
        };
        assert!(has_active, "progress event must draw an active line");

        renderer.finish();
        let has_active = match renderer.state.lock() {
            Ok(state) => state.active.is_some(),
            Err(_) => return Err("the test lock must stay valid".into()),
        };
        assert!(!has_active, "finish must clear the active line");

        renderer.finish();
        Ok(())
    }

    #[test]
    fn completion_event_clears_the_active_line() -> Result<(), Box<dyn std::error::Error>> {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Animated, false);
        renderer.report_event(&ProgressEvent::DiskConvertProgress {
            done_bytes: 94,
            total_bytes: 100,
        });
        let has_active = match renderer.state.lock() {
            Ok(state) => state.active.is_some(),
            Err(_) => return Err("the test lock must stay valid".into()),
        };
        assert!(has_active, "partial progress must draw an active line");

        renderer.report_event(&ProgressEvent::DiskConvertProgress {
            done_bytes: 100,
            total_bytes: 100,
        });
        let has_active = match renderer.state.lock() {
            Ok(state) => state.active.is_some(),
            Err(_) => return Err("the test lock must stay valid".into()),
        };
        assert!(!has_active, "completion must clear the active line at once");
        Ok(())
    }
}
