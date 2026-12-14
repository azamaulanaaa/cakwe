//! Guest step output for the main crate.
//!
//! Guest stdout and guest stderr both go to standard output.
//! They are program output. They are not app errors.
//! App lines go to standard error as tracing events. The client
//! UI layer renders each app line. Each app line starts with the
//! `[cakwe]` prefix. Guest lines have no prefix.
//!
//! Guest bytes pass through the stripper before display.
//! The stripper strips ANSI escape sequences from guest bytes.
//! The stripper keeps parser state between chunks.
//! One escape sequence can split across two chunks.
//!
//! The stripper drops control bytes other than line feeds.
//! The display can change invalid UTF-8 guest bytes.
//! Captured guest bytes stay exact in the result values.
//! Only the display path strips bytes.
//!
//! Each step prints as one block, in this order:
//!
//! 1. The header line `[cakwe] step N (label)`.
//! 2. The guest standard output bytes.
//! 3. The stderr marker and the guest standard error bytes. The marker
//!    prints only when stderr bytes exist.
//! 4. The exit-code line.
//! 5. The truncation line, when the output cap dropped bytes.
//! 6. The stats line, when a report exists.
//!
//! One shared terminal lock serializes guest writes and app lines.
//! The lock is reentrant. The UI layer takes it again while it
//! renders a line for this printer. A header and the guest bytes
//! after it stay together.
//!
//! The start call emits the header event when the step starts.
//! An old server sends no start event. The first chunk or the finish
//! call emits the header event instead. The finish call writes no
//! guest bytes again for a streamed stream. The finish call writes
//! the full block for a stream with no chunks.

use std::io::{IsTerminal, Write};
use std::sync::Arc;

use cakwe_core::{OutputStream, StepReport};
use indicatif::MultiProgress;
use tracing::Span;

use crate::error::Result;
use crate::logging;
use crate::progress::{TerminalLock, TerminalProgress};

/// The fields for one step output print.
pub(crate) struct StepOutput<'a> {
    /// The one-based step position.
    pub index: u32,
    /// The step program. A remote step may prefix the config name.
    pub label: &'a str,
    /// The step timed out.
    pub timed_out: bool,
    /// The step exit code.
    pub code: i32,
    /// The guest standard output bytes. The printer uses the bytes only
    /// for a step with no streamed standard output chunks.
    pub stdout: &'a [u8],
    /// The guest standard error bytes. The printer uses the bytes only
    /// for a step with no streamed standard error chunks.
    pub stderr: &'a [u8],
    /// One guest stream lost bytes to the output cap.
    pub truncated: bool,
    /// The measured report for the step. The value is `None` without a report.
    pub report: Option<&'a StepReport>,
}

/// A stateful printer for guest step output.
///
/// The printer writes guest bytes to standard output as chunks arrive.
/// The stripper strips escape sequences from guest bytes before display.
/// The printer emits the block header when the step starts.
/// The printer emits the end events at the finish of a step.
/// The client UI layer renders each event as an app line.
pub(crate) struct StepPrinter<W: Write = std::io::Stdout> {
    /// The shared terminal lock from the renderer.
    ///
    /// Guest writes take this lock. App lines take it too. One
    /// write unit never lands inside another write unit.
    terminal_lock: Arc<TerminalLock>,
    /// The bar collection to suspend around guest writes.
    ///
    /// The value is `Some` only in animated mode.
    bars: Option<MultiProgress>,
    /// The span parent for each emitted event.
    parent: Option<Span>,
    /// The stripper for guest bytes on standard output.
    ///
    /// The stripper strips ANSI escape sequences before display.
    /// Captured guest bytes stay exact in the result values.
    writer: strip_ansi_escapes::Writer<W>,
    /// The writer is a terminal. A terminal gets a completed line.
    terminal: bool,
    /// The one-based step position of the active step.
    current_index: Option<u32>,
    /// The step header event sent for the active step.
    header_printed: bool,
    /// The stderr marker event sent for the active step.
    stderr_header_printed: bool,
    /// A standard output chunk arrived for the active step.
    streamed_stdout: bool,
    /// A standard error chunk arrived for the active step.
    streamed_stderr: bool,
    /// The last guest byte the printer wrote.
    last_byte: Option<u8>,
}

impl StepPrinter<std::io::Stdout> {
    /// Create a printer for the process standard output.
    pub(crate) fn new(renderer: Arc<TerminalProgress>) -> Self {
        let terminal_lock = renderer.terminal_lock();
        let bars = renderer.multi_progress();
        Self {
            terminal_lock,
            bars,
            parent: None,
            terminal: std::io::stdout().is_terminal(),
            writer: strip_ansi_escapes::Writer::new(std::io::stdout()),
            current_index: None,
            header_printed: false,
            stderr_header_printed: false,
            streamed_stdout: false,
            streamed_stderr: false,
            last_byte: None,
        }
    }
}

impl<W: Write> StepPrinter<W> {
    /// Set the span parent for each emitted event. Return the printer.
    ///
    /// The run call sets the parent at printer creation. Each event
    /// in a callback closure carries the parent span.
    pub(crate) fn parent_span(mut self, span: Span) -> Self {
        self.parent = Some(span);
        self
    }

    /// Emit the header line for the step at `index`.
    ///
    /// The call emits the header once for one step.
    /// The call resets the step state when the index changes.
    pub(crate) fn start(&mut self, index: u32, label: &str) {
        let lock = self.terminal_lock.clone();
        let _terminal = lock.lock();
        self.start_held(index, label);
    }

    /// Write one guest output chunk to standard output.
    ///
    /// The call emits the header line first when no header exists.
    /// The first stderr chunk of a step emits the stderr marker first.
    /// An empty chunk writes no bytes and marks no stream as streamed.
    pub(crate) fn chunk(
        &mut self,
        index: u32,
        label: &str,
        stream: OutputStream,
        bytes: &[u8],
    ) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let lock = self.terminal_lock.clone();
        let _terminal = lock.lock();
        self.start_held(index, label);
        if stream == OutputStream::Stderr {
            if !self.stderr_header_printed {
                logging::emit_step_stderr_header(self.parent.as_ref(), index, label);
                self.stderr_header_printed = true;
            }
            self.streamed_stderr = true;
        } else {
            self.streamed_stdout = true;
        }
        self.write_guest(bytes)?;
        self.last_byte = bytes.last().copied();
        Ok(())
    }

    /// Emit the end lines for a finished step.
    ///
    /// The call emits the header line first when no header exists.
    /// The call writes no guest bytes for a stream with streamed chunks.
    /// The call writes the full block for a stream with no chunks.
    /// The call emits the truncation event after the guest blocks.
    /// The call emits the step report event last.
    /// The call emits no report event without a report.
    pub(crate) fn finish(&mut self, output: StepOutput<'_>) -> Result<()> {
        let streamed = self.current_index == Some(output.index);
        let streamed_stdout = streamed && self.streamed_stdout;
        let streamed_stderr = streamed && self.streamed_stderr;

        // End the guest line before the non-streamed block and app lines.
        if streamed_stdout || streamed_stderr {
            self.complete_line(self.last_byte)?;
        }

        // The header and the non-streamed standard output form one block.
        {
            let lock = self.terminal_lock.clone();
            let _terminal = lock.lock();
            self.start_held(output.index, output.label);
            if !streamed_stdout && !output.stdout.is_empty() {
                self.write_block_held(output.stdout)?;
            }
        }

        // The stderr marker and the non-streamed standard error form one block.
        if !streamed_stderr && !output.stderr.is_empty() {
            let lock = self.terminal_lock.clone();
            let _terminal = lock.lock();
            if !self.stderr_header_printed {
                logging::emit_step_stderr_header(self.parent.as_ref(), output.index, output.label);
                self.stderr_header_printed = true;
            }
            self.write_block_held(output.stderr)?;
        }

        logging::emit_step_finished(
            self.parent.as_ref(),
            output.index,
            output.label,
            output.timed_out,
            output.code,
            output.truncated,
            u64::try_from(output.stdout.len()).unwrap_or(u64::MAX),
            u64::try_from(output.stderr.len()).unwrap_or(u64::MAX),
        );
        if output.truncated {
            logging::emit_step_truncated(self.parent.as_ref(), output.index, output.label);
        }
        if let Some(report) = output.report {
            logging::emit_step_report(self.parent.as_ref(), output.index, output.label, report);
        }
        self.clear_step();
        Ok(())
    }

    /// Emit the header event with the terminal lock held.
    fn start_held(&mut self, index: u32, label: &str) {
        if self.current_index != Some(index) {
            self.reset_step(index);
        }
        if self.header_printed {
            return;
        }
        logging::emit_step_started(self.parent.as_ref(), index, label);
        self.header_printed = true;
    }

    /// Write one guest byte block to standard output.
    ///
    /// Animated bars suspend around the write. The caller holds the
    /// terminal lock. The stripper strips escape sequences from the bytes.
    fn write_guest(&mut self, bytes: &[u8]) -> Result<()> {
        let bars = self.bars.clone();
        let writer = &mut self.writer;
        match bars {
            Some(multi) => {
                let result: std::io::Result<()> = multi.suspend(|| {
                    writer.write_all(bytes)?;
                    writer.flush()
                });
                Ok(result?)
            }
            None => {
                writer.write_all(bytes)?;
                writer.flush()?;
                Ok(())
            }
        }
    }

    /// Write one guest block. Complete the line on a terminal.
    ///
    /// The caller holds the terminal lock.
    fn write_block_held(&mut self, bytes: &[u8]) -> Result<()> {
        self.write_guest(bytes)?;
        self.last_byte = bytes.last().copied();
        self.complete_line_held(self.last_byte)
    }

    /// End the line when the guest bytes lack a trailing newline.
    ///
    /// Only a terminal gets the added newline.
    fn complete_line(&mut self, last: Option<u8>) -> Result<()> {
        let lock = self.terminal_lock.clone();
        let _terminal = lock.lock();
        self.complete_line_held(last)
    }

    /// End the line with the terminal lock held.
    fn complete_line_held(&mut self, last: Option<u8>) -> Result<()> {
        if self.terminal && last.is_some_and(|byte| byte != b'\n') {
            self.write_guest(b"\n")?;
            self.last_byte = Some(b'\n');
        }
        Ok(())
    }

    /// Start state for the step at `index`.
    fn reset_step(&mut self, index: u32) {
        self.current_index = Some(index);
        self.header_printed = false;
        self.stderr_header_printed = false;
        self.streamed_stdout = false;
        self.streamed_stderr = false;
        self.last_byte = None;
    }

    /// Clear the active step state.
    fn clear_step(&mut self) {
        self.current_index = None;
        self.header_printed = false;
        self.stderr_header_printed = false;
        self.streamed_stdout = false;
        self.streamed_stderr = false;
        self.last_byte = None;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tracing_subscriber::prelude::*;

    use super::{StepOutput, StepPrinter};
    use crate::error::Result;
    use crate::logging::UiLayer;
    use crate::progress::{Mode, TerminalProgress};
    use cakwe_core::OutputStream;

    /// Run one printer action with one plain UI layer installed.
    ///
    /// The function returns the guest bytes and the app lines.
    fn run_with_printer<F>(action: F) -> Result<(Vec<u8>, Vec<String>)>
    where
        F: FnOnce(&mut StepPrinter<Vec<u8>>) -> Result<()>,
    {
        let renderer = Arc::new(TerminalProgress::with_mode(Mode::Plain, false));
        let terminal_lock = renderer.terminal_lock();
        let mut printer = StepPrinter {
            terminal_lock,
            bars: None,
            parent: None,
            writer: strip_ansi_escapes::Writer::new(Vec::new()),
            terminal: false,
            current_index: None,
            header_printed: false,
            stderr_header_printed: false,
            streamed_stdout: false,
            streamed_stderr: false,
            last_byte: None,
        };
        let subscriber = tracing_subscriber::registry().with(UiLayer::new(renderer.clone()));
        let result = tracing::subscriber::with_default(subscriber, || action(&mut printer));
        result?;
        let writer = match printer.writer.into_inner() {
            Ok(writer) => writer,
            Err(error) => error
                .into_inner()
                .into_inner()
                .map_err(std::io::Error::from)?,
        };
        Ok((writer, renderer.captured_lines()))
    }

    /// Build a finished step value for `index`.
    fn finished<'a>(
        index: u32,
        label: &'a str,
        stdout: &'a [u8],
        stderr: &'a [u8],
    ) -> StepOutput<'a> {
        StepOutput {
            index,
            label,
            timed_out: false,
            code: 0,
            stdout,
            stderr,
            truncated: false,
            report: None,
        }
    }

    /// Build one step report for the printer tests.
    fn report() -> cakwe_core::StepReport {
        let mut report = cakwe_core::StepReport::default();
        report.step_name = "build".to_owned();
        report.time_taken = std::time::Duration::from_millis(12500);
        report.cpu_seconds = std::time::Duration::from_millis(3000);
        report.cpu_percent_avg = 24.0;
        report.cpu_peak_percent = 75.0;
        report.ram_peak_bytes = 1024 * 1024 * 1024;
        report.net_rx_bytes = 1000;
        report.net_tx_bytes = 2000;
        report.disk_read_bytes = 512;
        report.disk_written_bytes = 1024;
        report
    }

    #[test]
    fn a_streamed_step_prints_one_ordered_block() -> Result<()> {
        let (writer, lines) = run_with_printer(|printer| {
            printer.start(1, "build");
            printer.chunk(1, "build", OutputStream::Stdout, b"out\n")?;
            printer.chunk(1, "build", OutputStream::Stderr, b"err\n")?;
            printer.finish(finished(1, "build", b"out\n", b"err\n"))
        })?;

        assert_eq!(writer, b"out\nerr\n");
        assert_eq!(
            lines,
            [
                "[cakwe] step 1 (build)",
                "[cakwe] step 1 (build) stderr:",
                "[cakwe] step 1 (build): exit code 0",
            ]
        );
        Ok(())
    }

    #[test]
    fn a_silent_step_prints_the_header_and_the_exit_code() -> Result<()> {
        let (writer, lines) = run_with_printer(|printer| {
            printer.start(3, "lint");
            printer.finish(finished(3, "lint", b"", b""))
        })?;

        assert!(writer.is_empty(), "a silent step writes no bytes");
        assert_eq!(
            lines,
            [
                "[cakwe] step 3 (lint)",
                "[cakwe] step 3 (lint): exit code 0"
            ]
        );
        Ok(())
    }

    #[test]
    fn finish_prints_the_blocks_when_no_chunk_arrived() -> Result<()> {
        let (writer, lines) =
            run_with_printer(|printer| printer.finish(finished(1, "build", b"out\n", b"err\n")))?;

        assert_eq!(writer, b"out\nerr\n");
        assert_eq!(
            lines,
            [
                "[cakwe] step 1 (build)",
                "[cakwe] step 1 (build) stderr:",
                "[cakwe] step 1 (build): exit code 0",
            ]
        );
        Ok(())
    }

    #[test]
    fn a_first_chunk_prints_the_header_for_an_old_server() -> Result<()> {
        let (writer, lines) = run_with_printer(|printer| {
            printer.chunk(1, "build", OutputStream::Stdout, b"out\n")?;
            printer.finish(finished(1, "build", b"out\n", b""))
        })?;

        assert_eq!(writer, b"out\n");
        assert_eq!(
            lines,
            [
                "[cakwe] step 1 (build)",
                "[cakwe] step 1 (build): exit code 0"
            ]
        );
        Ok(())
    }

    #[test]
    fn the_header_prints_once_for_one_step() -> Result<()> {
        let (_writer, lines) = run_with_printer(|printer| {
            printer.start(1, "build");
            printer.start(1, "build");
            printer.chunk(1, "build", OutputStream::Stdout, b"out\n")?;
            printer.finish(finished(1, "build", b"out\n", b""))
        })?;

        let headers = lines
            .iter()
            .filter(|line| line.as_str() == "[cakwe] step 1 (build)")
            .count();
        assert_eq!(headers, 1, "the step header must print once");
        Ok(())
    }

    #[test]
    fn finish_prints_the_truncation_line_before_the_stats_line() -> Result<()> {
        let report = report();
        let (_writer, lines) = run_with_printer(|printer| {
            let mut output = finished(1, "build", b"out\n", b"");
            output.truncated = true;
            output.report = Some(&report);
            printer.finish(output)
        })?;

        assert_eq!(
            lines,
            [
                "[cakwe] step 1 (build)",
                "[cakwe] step 1 (build): exit code 0",
                "[cakwe] step 1 (build): output was truncated",
                "[cakwe] step 1 (build): time=12.5s cpu=3.00s cpu-peak=75.0% ram-peak=1.00GiB net=0.00GiB disk-io=0.00GiB",
            ]
        );
        Ok(())
    }

    #[test]
    fn an_empty_chunk_keeps_the_fallback_block() -> Result<()> {
        let (writer, lines) = run_with_printer(|printer| {
            printer.chunk(1, "build", OutputStream::Stdout, b"")?;
            printer.finish(finished(1, "build", b"fallback\n", b""))
        })?;

        assert_eq!(writer, b"fallback\n");
        assert_eq!(
            lines,
            [
                "[cakwe] step 1 (build)",
                "[cakwe] step 1 (build): exit code 0"
            ]
        );
        Ok(())
    }

    #[test]
    fn chunk_state_resets_for_the_next_step() -> Result<()> {
        let (writer, lines) = run_with_printer(|printer| {
            printer.chunk(1, "one", OutputStream::Stderr, b"first\n")?;
            printer.finish(finished(1, "one", b"", b"first\n"))?;
            printer.chunk(2, "two", OutputStream::Stderr, b"second\n")?;
            printer.finish(finished(2, "two", b"", b"second\n"))
        })?;

        assert_eq!(writer, b"first\nsecond\n");
        assert_eq!(
            lines,
            [
                "[cakwe] step 1 (one)",
                "[cakwe] step 1 (one) stderr:",
                "[cakwe] step 1 (one): exit code 0",
                "[cakwe] step 2 (two)",
                "[cakwe] step 2 (two) stderr:",
                "[cakwe] step 2 (two): exit code 0",
            ]
        );
        Ok(())
    }

    #[test]
    fn escapes_in_a_chunk_never_reach_the_display() -> Result<()> {
        let escaped: &[u8] =
            b"\x1b[1;31mred\x1b[0m \x1b]8;;https://example.invalid\x1b\\link\x1b]8;;\x1b\\ plain\n";
        let (writer, _lines) = run_with_printer(|printer| {
            printer.chunk(1, "build", OutputStream::Stdout, escaped)?;
            printer.finish(finished(1, "build", escaped, b""))
        })?;

        assert_eq!(writer, b"red link plain\n");
        Ok(())
    }

    #[test]
    fn a_split_escape_sequence_does_not_reach_the_display() -> Result<()> {
        let (writer, _lines) = run_with_printer(|printer| {
            printer.chunk(1, "build", OutputStream::Stdout, b"start \x1b[1;3")?;
            printer.chunk(1, "build", OutputStream::Stdout, b"1mhot\x1b[0m end\n")?;
            printer.finish(finished(1, "build", b"", b""))
        })?;

        assert_eq!(writer, b"start hot end\n");
        Ok(())
    }

    #[test]
    fn finish_block_escapes_do_not_reach_the_display() -> Result<()> {
        let escaped: &[u8] = b"\x1b[2Kclean\r\n\x1b[31merr\x1b[m\n";
        let (writer, _lines) =
            run_with_printer(|printer| printer.finish(finished(1, "build", escaped, b"")))?;

        assert_eq!(writer, b"clean\nerr\n");
        Ok(())
    }
}
