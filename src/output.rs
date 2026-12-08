//! Guest step output for the main crate.
//!
//! Guest stdout and guest stderr both go to standard output.
//! They are program output. They are not app errors.
//! App lines go to standard error through the progress renderer.
//! Each app line starts with the `[cakwe]` prefix.
//! Guest lines have no prefix. The streams stay apart that way.
//! A header line on standard error comes before guest stderr.
//! The header marks the start of the guest stderr block.
//! One shared terminal lock serializes guest writes and app
//! lines. A header and the guest bytes after it stay together.
//! The printer receives chunks during a step.
//! A first stderr chunk triggers the header line once.
//! The finish call prints no guest bytes again for a streamed step.
//! The finish call prints the full blocks for a step with no chunks.
//! The finish call prints the step report line last.
//! The finish call prints no report line without a report.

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
/// The printer prints the app status line at the finish of a step.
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
    /// The stderr header line printed for the active step.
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
            stderr_header_printed: false,
            streamed_stdout: false,
            streamed_stderr: false,
            last_byte: None,
        }
    }
}

impl<W: Write> StepPrinter<W> {
    /// Write one guest output chunk to standard output.
    ///
    /// The first stderr chunk of a step prints the header line first.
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
        if self.current_index != Some(index) {
            self.reset_step(index);
        }
        let lock = self.terminal_lock.clone();
        let _terminal = lock.lock().ok();
        if stream == OutputStream::Stderr {
            if !self.stderr_header_printed {
                self.renderer
                    .print_line_held(&format!("[cakwe] step {index} ({label}) stderr:"));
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

    /// Print the app status line for a finished step.
    ///
    /// The call writes no guest bytes for a stream with streamed chunks.
    /// The call writes the full block for a stream with no chunks.
    /// The call prints the truncation line after the guest blocks.
    /// The call prints the step report line last.
    /// The call prints no report line without a report.
    pub(crate) fn finish(&mut self, output: StepOutput<'_>) -> Result<()> {
        let streamed = self.current_index == Some(output.index);
        let streamed_stdout = streamed && self.streamed_stdout;
        let streamed_stderr = streamed && self.streamed_stderr;
        let header_printed = streamed && self.stderr_header_printed;
        let status = status_line(output.index, output.label, output.timed_out, output.code);

        if streamed_stdout || streamed_stderr {
            self.complete_line(if streamed { self.last_byte } else { None })?;
            self.renderer.print_line(&status);
            if !streamed_stdout && !output.stdout.is_empty() {
                self.write_block(output.stdout)?;
            }
            if !streamed_stderr && !output.stderr.is_empty() {
                if !header_printed {
                    self.renderer.print_line(&format!(
                        "[cakwe] step {} ({}) stderr:",
                        output.index, output.label
                    ));
                }
                self.write_block(output.stderr)?;
            }
        } else {
            self.renderer.print_line(&status);
            if !output.stdout.is_empty() {
                self.write_block(output.stdout)?;
            }
            if !output.stderr.is_empty() {
                self.renderer.print_line(&format!(
                    "[cakwe] step {} ({}) stderr:",
                    output.index, output.label
                ));
                self.write_block(output.stderr)?;
            }
        }

        if output.truncated {
            self.renderer.print_line(&format!(
                "[cakwe] step {} ({}): output was truncated",
                output.index, output.label
            ));
        }
        if let Some(report) = output.report {
            self.renderer
                .print_line(&crate::monitor::format_step_report(report));
        }
        self.clear_step();
        Ok(())
    }

    /// Write one guest block to standard output. Complete the line
    /// on a terminal when the block lacks a trailing newline.
    fn write_block(&mut self, bytes: &[u8]) -> Result<()> {
        let lock = self.terminal_lock.clone();
        let _terminal = lock.lock().ok();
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
        self.stderr_header_printed = false;
        self.streamed_stdout = false;
        self.streamed_stderr = false;
        self.last_byte = None;
    }

    /// Clear the active step state.
    fn clear_step(&mut self) {
        self.current_index = None;
        self.stderr_header_printed = false;
        self.streamed_stdout = false;
        self.streamed_stderr = false;
        self.last_byte = None;
    }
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

    #[test]
    fn chunk_bytes_stay_written_at_the_finish() -> Result<()> {
        let mut printer = printer();

        printer.chunk(1, "build", OutputStream::Stdout, b"hello\n")?;
        printer.chunk(1, "build", OutputStream::Stderr, b"bad\n")?;
        printer.chunk(1, "build", OutputStream::Stderr, b"more\n")?;
        printer.finish(finished(1, "build", b"hello\n", b"bad\nmore\n"))?;

        assert_eq!(printer.writer, b"hello\nbad\nmore\n");
        Ok(())
    }

    #[test]
    fn finish_prints_the_blocks_when_no_chunk_arrived() -> Result<()> {
        let mut printer = printer();

        printer.finish(finished(1, "build", b"out\n", b"err\n"))?;

        assert_eq!(printer.writer, b"out\nerr\n");
        Ok(())
    }

    #[test]
    fn an_empty_chunk_keeps_the_fallback_block() -> Result<()> {
        let mut printer = printer();

        printer.chunk(1, "build", OutputStream::Stdout, b"")?;
        printer.finish(finished(1, "build", b"fallback\n", b""))?;

        assert_eq!(printer.writer, b"fallback\n");
        Ok(())
    }

    #[test]
    fn finish_with_a_report_keeps_the_guest_bytes_once() -> Result<()> {
        let mut printer = printer();
        let report = report();
        let mut output = finished(1, "build", b"hello\n", b"");
        output.report = Some(&report);

        printer.chunk(1, "build", OutputStream::Stdout, b"hello\n")?;
        printer.finish(output)?;

        assert_eq!(printer.writer, b"hello\n");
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
        Ok(())
    }
}
