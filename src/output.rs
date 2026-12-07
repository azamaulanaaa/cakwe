//! Guest step output for the main crate.
//!
//! Guest stdout and guest stderr both go to standard output.
//! They are program output. They are not app errors.
//! App lines go to standard error through the progress renderer.
//! Each app line starts with the `[cakwe]` prefix.
//! Guest lines have no prefix. The streams stay apart that way.
//! A header line on standard error comes before guest stderr.
//! The header marks the start of the guest stderr block.

use std::io::{IsTerminal, Write};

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
    /// The guest standard output bytes.
    pub stdout: &'a [u8],
    /// The guest standard error bytes.
    pub stderr: &'a [u8],
    /// One guest stream lost bytes to the output cap.
    pub truncated: bool,
}

/// Print one finished step. Start with the app status line.
///
/// Guest stdout and guest stderr follow on standard output.
/// The guest stderr block gets one app header line first.
pub(crate) fn print_step_output(renderer: &TerminalProgress, output: StepOutput<'_>) -> Result<()> {
    let index = output.index;
    let label = output.label;
    let status = if output.timed_out {
        format!(
            "[cakwe] step {index} ({label}): timed out (exit code {})",
            output.code
        )
    } else {
        format!("[cakwe] step {index} ({label}): exit code {}", output.code)
    };
    renderer.print_line(&status);

    let mut out = std::io::stdout().lock();
    out.write_all(output.stdout)?;
    if !output.stdout.is_empty() && out.is_terminal() {
        complete_line(&mut out, output.stdout);
    }

    if !output.stderr.is_empty() {
        renderer.print_line(&format!("[cakwe] step {index} ({label}) stderr:"));
        out.write_all(output.stderr)?;
        if out.is_terminal() {
            complete_line(&mut out, output.stderr);
        }
    }
    out.flush()?;

    if output.truncated {
        renderer.print_line(&format!(
            "[cakwe] step {index} ({label}): output was truncated"
        ));
    }
    Ok(())
}

/// End the line when the guest bytes lack a trailing newline.
///
/// The caller checks the terminal case. A pipe keeps guest bytes exact.
fn complete_line(stream: &mut impl Write, bytes: &[u8]) {
    if bytes.last() != Some(&b'\n') {
        let _ = stream.write_all(b"\n");
    }
}
