//! Guest step output for the main crate.
//!
//! Guest stdout and guest stderr both go to standard output.
//! They are program output. They are not app errors.
//! App lines go to standard error through the progress renderer.
//! Each app line starts with the `[cakwe]` prefix.
//! Guest lines have no prefix. The streams stay apart that way.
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
//! A header and the guest bytes after it stay together.
//!
//! The start call prints the header when the step starts.
//! An old server sends no start event. The first chunk or the finish
//! call prints the header instead.
//! The finish call prints no guest bytes again for a streamed stream.
//! The finish call prints the full block for a stream with no chunks.

use std::io::{IsTerminal, Write};
use std::sync::{Arc, Mutex};

use cakwe_core::{OutputStream, StepReport};

use crate::error::Result;
use crate::progress::TerminalProgress;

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
/// The printer prints the block header when the step starts.
/// The printer prints the end lines at the finish of a step.
/// The printer sends app lines through the renderer.
pub(crate) struct StepPrinter<W: Write = std::io::Stdout> {
    /// The renderer for app lines on standard error.
    renderer: Arc<TerminalProgress>,
    /// The shared terminal lock from the renderer.
    ///
    /// Guest writes take this lock. App lines take it too. One
    /// write unit never lands inside another write unit.
    terminal_lock: Arc<Mutex<()>>,
    /// The writer for guest bytes on standard output.
    writer: W,
    /// The writer is a terminal. A terminal gets a completed line.
    terminal: bool,
    /// The one-based step position of the active step.
    current_index: Option<u32>,
    /// The step header line printed for the active step.
    header_printed: bool,
    /// The stderr marker line printed for the active step.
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
        Self {
            renderer,
            terminal_lock,
            terminal: std::io::stdout().is_terminal(),
            writer: std::io::stdout(),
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
    /// Print the header line for the step at `index`.
    ///
    /// The call prints the header once for one step.
    /// The call resets the step state when the index changes.
    pub(crate) fn start(&mut self, index: u32, label: &str) {
        let lock = self.terminal_lock.clone();
        let _terminal = lock.lock().ok();
        self.start_held(index, label);
    }

    /// Write one guest output chunk to standard output.
    ///
    /// The call prints the header line first when no header exists.
    /// The first stderr chunk of a step prints the stderr marker first.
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
        let _terminal = lock.lock().ok();
        self.start_held(index, label);
        if stream == OutputStream::Stderr {
            if !self.stderr_header_printed {
                self.renderer.print_line_held(&stderr_line(index, label));
                self.stderr_header_printed = true;
            }
            self.streamed_stderr = true;
        } else {
            self.streamed_stdout = true;
        }
        self.writer.write_all(bytes)?;
        self.writer.flush()?;
        self.last_byte = bytes.last().copied();
        Ok(())
    }

    /// Print the end lines for a finished step.
    ///
    /// The call prints the header line first when no header exists.
    /// The call writes no guest bytes for a stream with streamed chunks.
    /// The call writes the full block for a stream with no chunks.
    /// The call prints the truncation line after the guest blocks.
    /// The call prints the step report line last.
    /// The call prints no report line without a report.
    pub(crate) fn finish(&mut self, output: StepOutput<'_>) -> Result<()> {
        let streamed = self.current_index == Some(output.index);
        let streamed_stdout = streamed && self.streamed_stdout;
        let streamed_stderr = streamed && self.streamed_stderr;
        let status = status_line(output.index, output.label, output.timed_out, output.code);

        // End the guest line before the non-streamed block and app lines.
        if streamed_stdout || streamed_stderr {
            self.complete_line(self.last_byte)?;
        }

        // The header and the non-streamed standard output form one block.
        {
            let lock = self.terminal_lock.clone();
            let _terminal = lock.lock().ok();
            self.start_held(output.index, output.label);
            if !streamed_stdout && !output.stdout.is_empty() {
                self.write_block_held(output.stdout)?;
            }
        }

        // The stderr marker and the non-streamed standard error form one block.
        if !streamed_stderr && !output.stderr.is_empty() {
            let lock = self.terminal_lock.clone();
            let _terminal = lock.lock().ok();
            if !self.stderr_header_printed {
                self.renderer
                    .print_line_held(&stderr_line(output.index, output.label));
                self.stderr_header_printed = true;
            }
            self.write_block_held(output.stderr)?;
        }

        self.renderer.print_line(&status);
        if output.truncated {
            self.renderer.print_line(&format!(
                "[cakwe] step {} ({}): output was truncated",
                output.index, output.label
            ));
        }
        if let Some(report) = output.report {
            self.renderer
                .print_line(&crate::monitor::format_step_report(
                    report,
                    output.index,
                    output.label,
                ));
        }
        self.clear_step();
        Ok(())
    }

    /// Print the header line with the terminal lock held.
    fn start_held(&mut self, index: u32, label: &str) {
        if self.current_index != Some(index) {
            self.reset_step(index);
        }
        if self.header_printed {
            return;
        }
        self.renderer.print_line_held(&header_line(index, label));
        self.header_printed = true;
    }

    /// Write one guest block to standard output. Complete the line
    /// on a terminal when the block lacks a trailing newline.
    ///
    /// The caller holds the terminal lock.
    fn write_block_held(&mut self, bytes: &[u8]) -> Result<()> {
        self.writer.write_all(bytes)?;
        self.writer.flush()?;
        self.last_byte = bytes.last().copied();
        self.complete_line_held(self.last_byte)
    }

    /// End the line when the guest bytes lack a trailing newline.
    ///
    /// A pipe keeps guest bytes exact. Only a terminal gets the newline.
    fn complete_line(&mut self, last: Option<u8>) -> Result<()> {
        let lock = self.terminal_lock.clone();
        let _terminal = lock.lock().ok();
        self.complete_line_held(last)
    }

    /// End the line with the terminal lock held.
    fn complete_line_held(&mut self, last: Option<u8>) -> Result<()> {
        if self.terminal && last.is_some_and(|byte| byte != b'\n') {
            self.writer.write_all(b"\n")?;
            self.writer.flush()?;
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

#[cfg(test)]
mod tests {
    use super::{StepOutput, StepPrinter};
    use crate::error::Result;
    use crate::progress::TerminalProgress;
    use cakwe_core::OutputStream;

    /// Create a printer with an in-memory writer.
    fn printer() -> StepPrinter<Vec<u8>> {
        let renderer = TerminalProgress::from_env(false, false);
        let terminal_lock = renderer.terminal_lock();
        StepPrinter {
            renderer,
            terminal_lock,
            writer: Vec::new(),
            terminal: false,
            current_index: None,
            header_printed: false,
            stderr_header_printed: false,
            streamed_stdout: false,
            streamed_stderr: false,
            last_byte: None,
        }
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

    /// Return the app lines that the printer sent to the renderer.
    fn app_lines(printer: &StepPrinter<Vec<u8>>) -> Vec<String> {
        printer.renderer.captured_lines()
    }

    #[test]
    fn a_streamed_step_prints_one_ordered_block() -> Result<()> {
        let mut printer = printer();

        printer.start(1, "build");
        printer.chunk(1, "build", OutputStream::Stdout, b"out\n")?;
        printer.chunk(1, "build", OutputStream::Stderr, b"err\n")?;
        printer.finish(finished(1, "build", b"out\n", b"err\n"))?;

        assert_eq!(printer.writer, b"out\nerr\n");
        assert_eq!(
            app_lines(&printer),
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
        let mut printer = printer();

        printer.start(3, "lint");
        printer.finish(finished(3, "lint", b"", b""))?;

        assert!(printer.writer.is_empty(), "a silent step writes no bytes");
        assert_eq!(
            app_lines(&printer),
            [
                "[cakwe] step 3 (lint)",
                "[cakwe] step 3 (lint): exit code 0",
            ]
        );
        Ok(())
    }

    #[test]
    fn finish_prints_the_blocks_when_no_chunk_arrived() -> Result<()> {
        let mut printer = printer();

        printer.finish(finished(1, "build", b"out\n", b"err\n"))?;

        assert_eq!(printer.writer, b"out\nerr\n");
        assert_eq!(
            app_lines(&printer),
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
        let mut printer = printer();

        printer.chunk(1, "build", OutputStream::Stdout, b"out\n")?;

        assert_eq!(printer.writer, b"out\n");
        assert_eq!(app_lines(&printer), ["[cakwe] step 1 (build)"]);
        printer.finish(finished(1, "build", b"out\n", b""))?;
        assert_eq!(
            app_lines(&printer),
            [
                "[cakwe] step 1 (build)",
                "[cakwe] step 1 (build): exit code 0",
            ]
        );
        Ok(())
    }

    #[test]
    fn the_header_prints_once_for_one_step() -> Result<()> {
        let mut printer = printer();

        printer.start(1, "build");
        printer.start(1, "build");
        printer.chunk(1, "build", OutputStream::Stdout, b"out\n")?;
        printer.finish(finished(1, "build", b"out\n", b""))?;

        let headers = app_lines(&printer)
            .into_iter()
            .filter(|line| line == "[cakwe] step 1 (build)")
            .count();
        assert_eq!(headers, 1, "the step header must print once");
        Ok(())
    }

    #[test]
    fn finish_prints_the_truncation_line_before_the_stats_line() -> Result<()> {
        let mut printer = printer();
        let report = report();
        let mut output = finished(1, "build", b"out\n", b"");
        output.truncated = true;
        output.report = Some(&report);

        printer.finish(output)?;

        assert_eq!(
            app_lines(&printer),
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
        let mut printer = printer();

        printer.chunk(1, "build", OutputStream::Stdout, b"")?;
        printer.finish(finished(1, "build", b"fallback\n", b""))?;

        assert_eq!(printer.writer, b"fallback\n");
        assert_eq!(
            app_lines(&printer),
            [
                "[cakwe] step 1 (build)",
                "[cakwe] step 1 (build): exit code 0",
            ]
        );
        Ok(())
    }

    #[test]
    fn chunk_state_resets_for_the_next_step() -> Result<()> {
        let mut printer = printer();

        printer.chunk(1, "one", OutputStream::Stderr, b"first\n")?;
        printer.finish(finished(1, "one", b"", b"first\n"))?;
        printer.chunk(2, "two", OutputStream::Stderr, b"second\n")?;
        printer.finish(finished(2, "two", b"", b"second\n"))?;

        assert_eq!(printer.writer, b"first\nsecond\n");
        assert_eq!(
            app_lines(&printer),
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
}
