//! `cakwe` binary entry point.

#[cfg(test)]
mod agent_build;
mod bundle;
mod cli;
mod config;
mod convert;
mod error;
mod logging;
mod monitor;
mod output;
mod payload;
mod payload_paths;
mod progress;
mod proto;
mod remote;
mod server;
#[cfg(test)]
mod source_version;
mod table;
mod version;
mod wire;

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use cakwe_core::{
    BootEvent, Cakwe, CakweBuilder, CancelToken, ImageId, InterruptAction, InterruptSignal,
    InterruptStage, ObjectSweep, PullOptions, ResourceError, RunOptions, StoreSource, VolumeName,
};
use config::{CakweConfig, FormatOptions, format_yaml};

use cli::{CacheCommand, Cli, Command, ConfigCommand, ImageCommand, RunArgs, VolumeCommand};
use error::{Error, Result};
use tracing::Instrument as _;

/// The tick interval for the interrupt confirmation countdown.
///
/// Each tick reads the remaining time from the countdown deadline.
/// A short interval clears the bar near the end of the window.
const INTERRUPT_TICK_INTERVAL: Duration = Duration::from_millis(100);

fn main() -> ExitCode {
    if cakwe_vm::is_worker() {
        logging::init(logging::LoggingBuilder::new().mode(logging::LogMode::Client));
        // The worker must not load a libkrunfw file with the wrong
        // content. The parent checked the same file before the spawn.
        if let Err(error) = payload::check_bundled_libkrunfw() {
            logging::emit_error("cakwe-vm", &error.to_string());
            return ExitCode::FAILURE;
        }
        if let Err(error) = cakwe_vm::worker_main() {
            logging::emit_error("cakwe-vm", &error.to_string());
            return exit_code(error.exit_code());
        }
        return ExitCode::SUCCESS;
    }

    // Clap handles `-V` and `--version` here and exits before
    // logging or dispatch. Those flags print
    // the plain clap version. The `version` subcommand prints the
    // source-aware version and the detailed payload block in `dispatch`.
    let cli = <Cli as clap::Parser>::parse();
    let mode = if matches!(cli.command, Command::Serve(_)) {
        logging::LogMode::Server
    } else {
        logging::LogMode::Client
    };
    logging::init(
        logging::LoggingBuilder::new()
            .mode(mode)
            .verbose(cli.verbose.into()),
    );
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let error = Error::Io(error);
            logging::emit_error("cakwe", &error.to_string());
            return ExitCode::FAILURE;
        }
    };

    match runtime.block_on(dispatch(&cli)) {
        Ok(code) => exit_code(code),
        Err(error) => {
            logging::emit_error("cakwe", &error.to_string());
            ExitCode::FAILURE
        }
    }
}

/// Convert a step result code to a process exit code.
fn exit_code(code: i32) -> ExitCode {
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

/// Format the result line for one exported volume.
///
/// The noun is `entry` for a count of one.
/// The noun is `entries` for each other count.
pub(crate) fn format_exported_volume_line(
    name: &str,
    dir: &Path,
    entries: u64,
    bytes: u64,
) -> String {
    let noun = crate::progress::count_noun(entries, "entry", "entries");
    format!(
        "exported volume {name} to {} ({entries} {noun}, {})",
        dir.display(),
        table::human_bytes(bytes)
    )
}

/// The sweep line for a sweep with no reported result.
const SWEEP_SKIPPED_LINE: &str = "store object sweep skipped: a pull holds the store lock";

/// Format the sweep line for one image removal.
///
/// The line reports the removed object count. A skipped sweep replaces
/// the count with the skip notice.
pub(crate) fn sweep_line(sweep: &ObjectSweep) -> String {
    match sweep {
        ObjectSweep::Completed {
            objects,
            object_bytes,
        } => {
            let noun = crate::progress::count_noun(
                u64::try_from(*objects).unwrap_or(u64::MAX),
                "store object",
                "store objects",
            );
            format!(
                "removed {objects} {noun} ({})",
                table::human_bytes(*object_bytes)
            )
        }
        ObjectSweep::Skipped => SWEEP_SKIPPED_LINE.to_owned(),
        _ => SWEEP_SKIPPED_LINE.to_owned(),
    }
}

/// Format the removed and skipped counts for one bulk removal.
pub(crate) fn bulk_summary(removed: usize, skipped: usize, singular: &str, plural: &str) -> String {
    let removed_noun =
        crate::progress::count_noun(u64::try_from(removed).unwrap_or(u64::MAX), singular, plural);
    let skipped_noun =
        crate::progress::count_noun(u64::try_from(skipped).unwrap_or(u64::MAX), singular, plural);
    format!("removed {removed} {removed_noun}, skipped {skipped} {skipped_noun}")
}

/// Format the skipped line for one image in a bulk removal.
pub(crate) fn skipped_image_line(id: &str) -> String {
    format!("skipped image {id}: not in the index")
}

/// Format the skipped line for a held volume in a bulk removal.
pub(crate) fn skipped_volume_held_line(name: &str) -> String {
    format!("skipped volume {name}: a session holds the volume")
}

/// Format the skipped line for a missing volume in a bulk removal.
pub(crate) fn skipped_volume_missing_line(name: &str) -> String {
    format!("skipped volume {name}: not stored")
}

/// Format the skipped line for a referenced base disk in a bulk removal.
pub(crate) fn skipped_base_disk_in_use_line(key: &str) -> String {
    format!("skipped base disk {key}: used by an indexed image")
}

/// Format the skipped line for a missing base disk in a bulk removal.
pub(crate) fn skipped_base_disk_missing_line(key: &str) -> String {
    format!("skipped base disk {key}: not in the cache")
}

/// Return the positional value of one single-remove command.
///
/// Clap requires the value unless `--all` is set. The caller reaches
/// the function only for the single-remove form.
#[expect(
    clippy::expect_used,
    reason = "clap requires the positional value unless --all is set"
)]
pub(crate) fn rm_positional(value: &Option<String>) -> &str {
    value
        .as_deref()
        .expect("clap requires the value unless --all is set")
}

/// Write one line to standard output.
///
/// The function returns an error for a failed write, such as a closed pipe.
/// The `println!` macro panics in the same case.
fn line(text: impl std::fmt::Display) -> Result<()> {
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{text}")?;
    Ok(())
}

/// Keep the first step print error in `slot`.
///
/// Lock poisoning is fatal here. The recording runs on a print
/// callback thread. A panic loses the run loudly instead of
/// dropping the first print error silently.
#[expect(
    clippy::expect_used,
    reason = "lock poisoning is fatal; a poisoned print-error slot must not drop the first print error silently"
)]
fn record_print_error(slot: &std::sync::Arc<std::sync::Mutex<Option<Error>>>, error: Error) {
    let mut slot = slot.lock().expect("step print error lock poisoned");
    if slot.is_none() {
        *slot = Some(error);
    }
}

/// Run one CLI command. Return the process exit code for a run command.
///
/// The `serve` command starts a server. The `config` command always
/// runs in this process. The `completions` command always runs in this
/// process. The `version` command runs in this process without a server.
/// With a server, the `version` command prints the local block and the
/// server block. Each other command runs on the server when the `--server`
/// option has a value. Each other command runs in this process when the
/// option has no value.
async fn dispatch(cli: &Cli) -> Result<i32> {
    match &cli.command {
        Command::Serve(args) => return server::serve(cli, args).await,
        Command::Config { .. } | Command::Completions { .. } => {}
        _ => {
            if cli.server.is_some() {
                return remote::dispatch(cli).await;
            }
        }
    }

    match &cli.command {
        Command::Run(args) => run(cli, args).await,
        Command::Pull { image, platform } => {
            let cakwe = cakwe(cli)?;
            let parsed_platform = match platform {
                Some(platform) => Some(convert::parse_platform(platform)?),
                None => None,
            };
            let pulled = match parsed_platform {
                Some(platform) => {
                    let mut options = PullOptions::new();
                    options = options.platform(platform);
                    cakwe.pull_with(image, options).await
                }
                None => cakwe.pull(image).await,
            };
            // Clear active bars before the result line or the error line.
            logging::emit_progress_finish(None);
            let image = pulled?;
            line(format!(
                "pulled image {} {} {} {}",
                image.id,
                image.reference,
                image.platform,
                table::human_bytes(image.layer_bytes)
            ))?;
            Ok(0)
        }
        Command::Image { command } => match command {
            ImageCommand::Ls => list_images(cli).await,
            ImageCommand::Inspect { id } => {
                let cakwe = cakwe(cli)?;
                let image = cakwe.image(&parse_image_id(id)?).await?;
                line(format!("id: {}", image.id))?;
                line(format!("reference: {}", image.reference))?;
                line(format!("platform: {}", image.platform))?;
                line(format!(
                    "layer_bytes: {}",
                    table::human_bytes(image.layer_bytes)
                ))?;
                Ok(0)
            }
            ImageCommand::Rm { id, all } => {
                let manager = cakwe(cli)?;
                if *all {
                    let removed = manager.remove_all_images().await?;
                    for image in &removed.removed {
                        line(format!("removed image {image}"))?;
                    }
                    for image in &removed.skipped {
                        line(skipped_image_line(image.as_str()))?;
                    }
                    line(bulk_summary(
                        removed.removed.len(),
                        removed.skipped.len(),
                        "image",
                        "images",
                    ))?;
                    line(sweep_line(&removed.sweep))?;
                } else {
                    let id = parse_image_id(rm_positional(id))?;
                    let sweep = manager.remove_image(&id).await?;
                    line(format!("removed image {id}"))?;
                    line(sweep_line(&sweep))?;
                }
                Ok(0)
            }
        },
        Command::Stats => Err(Error::StatsNeedsServer),
        Command::Volume { command } => volume(cli, command).await,
        Command::Cache { command } => cache(cli, command).await,
        Command::Config { command } => match command {
            ConfigCommand::Check { file } => {
                let _config = read_config(file).await?;
                line(format!("{}: valid cakwe configuration", file.display()))?;
                Ok(0)
            }
            ConfigCommand::Fmt { check, files } => config_fmt(*check, files).await,
        },
        Command::Serve(args) => server::serve(cli, args).await,
        Command::Version => {
            for text in version::long_version().lines() {
                line(text)?;
            }
            Ok(0)
        }
        Command::Completions { shell } => {
            let mut command = <Cli as clap::CommandFactory>::command();
            let mut script = Vec::new();
            clap_complete::generate(*shell, &mut command, "cakwe", &mut script);
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(&script)?;
            Ok(0)
        }
    }
}

/// Build a manager for one command. Guest network access is enabled.
///
/// The guest network setting has no effect on commands that boot no guest.
/// The setting matters only for `run`. The `run` path builds its
/// manager with a renderer for progress and step output.
fn cakwe(cli: &Cli) -> Result<Cakwe> {
    build_cakwe(cli, true)
}

/// Build a manager with one guest network setting.
fn build_cakwe(cli: &Cli, network: bool) -> Result<Cakwe> {
    build_cakwe_with_progress(cli, network, logging::progress_sink(None))
}

/// Build a manager with one guest network setting and one progress sink.
fn build_cakwe_with_progress(
    cli: &Cli,
    network: bool,
    progress_sink: cakwe_core::Progress,
) -> Result<Cakwe> {
    let mut builder = CakweBuilder::new();
    builder = builder.network(network);
    builder = builder.progress(progress_sink);
    let (builder, agent_bin) = configure_cakwe_builder(builder, cli)?;
    Ok(builder.prepare(
        StoreSource::Directory(cli.store_dir()),
        cli.cache_dir(),
        agent_bin,
    )?)
}

/// Configure a manager builder and resolve the static guest agent file.
///
/// The function returns the builder and the static guest agent file. The
/// function extracts the bundled guest agent when this build has one.
/// The libkrunfw path needs no extraction until a job runs. A payload with no
/// bundled record resolves an external runtime file when its command needs
/// one.
///
/// # Errors
///
/// Returns [`Error::Payload`] when the bundled agent cannot be extracted.
/// Returns [`Error::InvalidAgentPayload`] or [`Error::MissingAgentPayload`]
/// when no usable guest agent file exists.
/// Returns [`Error::InvalidLibkrunfwPayload`] when `CAKWE_LIBKRUNFW_BIN`
/// names a missing or empty file.
pub(crate) fn configure_cakwe_builder(
    mut builder: CakweBuilder,
    cli: &Cli,
) -> Result<(CakweBuilder, std::path::PathBuf)> {
    let cache_dir = cli.cache_dir();
    if let Some(binary) = cli.gvproxy_bin() {
        builder = builder.gvproxy_bin(binary);
    }
    if let Some(directory) = cli.qemu_dir() {
        builder = builder.qemu_dir(directory);
    }
    let executable_directory = std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(std::path::Path::to_path_buf));
    let libkrunfw_environment = std::env::var_os("CAKWE_LIBKRUNFW_BIN");
    let libkrunfw_bundled = payload::directory("cakwe-libkrunfw", &cache_dir);
    if let Some(directory) = payload_paths::resolve_libkrunfw_library_dir(
        libkrunfw_bundled.as_deref(),
        libkrunfw_environment.as_deref(),
        executable_directory.as_deref(),
    )? {
        builder = builder.library_dir(directory);
    }
    let agent = if payload::directory("cakwe-agent", &cache_dir).is_some() {
        let directory = payload::ensure("cakwe-agent", &cache_dir)?;
        directory.join("cakwe-agent")
    } else {
        let agent_environment = std::env::var_os("CAKWE_AGENT_BIN");
        payload_paths::resolve_agent_binary(
            None,
            agent_environment.as_deref(),
            executable_directory.as_deref(),
        )?
    };
    Ok((builder, agent))
}

/// Read a configuration file as YAML text. Use `-` for the standard input.
async fn text_from_file(path: &Path) -> Result<String> {
    if path == Path::new("-") {
        use tokio::io::AsyncReadExt as _;
        let mut text = String::new();
        tokio::io::stdin().read_to_string(&mut text).await?;
        Ok(text)
    } else {
        Ok(tokio::fs::read_to_string(path).await?)
    }
}

/// Read and check one configuration file.
async fn read_config(path: &Path) -> Result<CakweConfig> {
    Ok(CakweConfig::from_yaml(&text_from_file(path).await?)?)
}

/// Return the base directory for relative snapshot `dir` values.
///
/// A relative `dir` resolves against the directory that contains the
/// configuration file. For standard input (`-`), a relative `dir`
/// resolves against the current directory.
pub(crate) fn config_base_dir(file: &Path) -> std::path::PathBuf {
    let current = || std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    if file == Path::new("-") {
        return current();
    }
    match file.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => current(),
    }
}

/// Return the current directory for relative ad-hoc snapshot dirs.
pub(crate) fn current_dir() -> std::path::PathBuf {
    std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."))
}

/// Parse an image id.
fn parse_image_id(text: &str) -> Result<ImageId> {
    Ok(text.parse()?)
}

/// Format configuration files.
///
/// The operand `-` reads the standard input one time. The operand must
/// be the only operand. The command writes the formatted text to standard
/// output for `-`. The command rewrites each real file in place. The
/// command writes a real file only when the content differs. With
/// `check`, the command writes nothing. The command prints each differing
/// file path. The command returns 1 when a file differs in check mode.
async fn config_fmt(check: bool, files: &[std::path::PathBuf]) -> Result<i32> {
    let stdin_operand = std::path::Path::new("-");
    let has_stdin = files.iter().any(|file| file.as_path() == stdin_operand);
    if has_stdin && files.len() > 1 {
        return Err(Error::ConflictingConfigFiles);
    }
    let options = FormatOptions::default();

    if has_stdin {
        let text = text_from_file(stdin_operand).await?;
        let formatted = format_yaml(&text, &options)?;
        if check {
            return Ok(if formatted == text { 0 } else { 1 });
        }
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(formatted.as_bytes())?;
        return Ok(0);
    }

    let mut differing: Vec<&std::path::Path> = Vec::new();
    for file in files {
        let text = text_from_file(file).await?;
        let formatted = format_yaml(&text, &options)?;
        if check {
            if formatted != text {
                differing.push(file.as_path());
            }
        } else if formatted != text {
            write_config_file(file, &formatted)?;
        }
    }
    if check {
        for path in &differing {
            line(path.display())?;
        }
        return Ok(if differing.is_empty() { 0 } else { 1 });
    }
    Ok(0)
}

/// Write `text` to a config file in one rename.
///
/// The function writes a temp file in the same directory. The function
/// then renames the temp file over the target file. On Unix, the function
/// sets the temp file permissions from the target file.
fn write_config_file(path: &Path, text: &str) -> Result<()> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temporary = tempfile::Builder::new()
        .prefix(".cakwe-config-")
        .tempfile_in(directory)?;
    temporary.write_all(text.as_bytes())?;
    temporary.flush()?;
    #[cfg(unix)]
    {
        let permissions = std::fs::metadata(path)?.permissions();
        temporary.as_file().set_permissions(permissions)?;
    }
    temporary
        .persist(path)
        .map_err(|error| Error::Io(error.error))?;
    Ok(())
}

/// Return `true` when `job` runs a foreign workload.
///
/// A foreign workload needs the bundled qemu-user binary.
fn job_needs_qemu(job: &cakwe_core::Job) -> bool {
    job.platform
        .as_ref()
        .is_some_and(|platform| platform.execution() != cakwe_core::Execution::Native)
}

/// Return `true` when `job` can enable guest network access.
///
/// The manager gate must allow network access. The job enables network
/// access, or one step enables it. The job needs the bundled network
/// proxy then.
fn job_needs_network(job: &cakwe_core::Job, manager_network: bool) -> bool {
    manager_network && (job.network || job.steps.iter().any(|step| step.network == Some(true)))
}

/// Extract and verify the bundled payloads one job needs.
///
/// The function loops over the payload records in this build. A payload with
/// no record is a no-op. The qemu payload is needed only for a foreign
/// workload. The network proxy is needed only for a network job.
/// # Errors
///
/// Returns [`Error::Payload`] when an extraction or a hash check fails.
pub(crate) fn ensure_job_payloads(
    job: &cakwe_core::Job,
    cache_dir: &Path,
    manager_network: bool,
) -> Result<()> {
    for record in crate::bundle::list() {
        let needed = match record.cache() {
            "cakwe-qemu" => job_needs_qemu(job),
            "cakwe-gvproxy" => job_needs_network(job, manager_network),
            _ => true,
        };
        if needed {
            payload::ensure(record.cache(), cache_dir)?;
        }
    }
    Ok(())
}

/// Apply one shutdown signal to the volume-save countdown.
///
/// A warning interrupt starts or restarts the countdown before the
/// core logs its warning. The animated bar then replaces the
/// duplicate client warning line. A confirming signal clears the
/// countdown at once. The core still decides the volume-save
/// cancellation from the forwarded signal.
fn apply_shutdown_countdown(renderer: &progress::TerminalProgress, action: InterruptAction) {
    match action {
        InterruptAction::Warn => renderer.start_interrupt_countdown(
            progress::InterruptTarget::CancelVolumeSaves,
            cakwe_core::INTERRUPT_CONFIRM_WINDOW,
        ),
        InterruptAction::Confirm => renderer.clear_interrupt_countdown(),
        // `InterruptAction` is non-exhaustive. A future action needs no
        // countdown change until a caller handles it.
        _ => {}
    }
}

/// Start one job interrupt countdown and log its warning.
///
/// The countdown starts before the warning emits. The client UI layer
/// sees the visible animated bar and skips the duplicate warning
/// line. Plain mode prints the warning and writes no bar.
fn warn_job_interrupt(renderer: &progress::TerminalProgress) {
    let window_seconds = cakwe_core::INTERRUPT_CONFIRM_WINDOW.as_secs();
    renderer.start_interrupt_countdown(
        progress::InterruptTarget::StopJob,
        cakwe_core::INTERRUPT_CONFIRM_WINDOW,
    );
    tracing::warn!(
        interrupt = true,
        interrupt_window_seconds = window_seconds,
        "interrupt received, press Ctrl+C again within {window_seconds}s to stop the job"
    );
}

/// Run one job. Print guest output chunks during each step.
///
/// Guest standard output and guest standard error go to standard
/// output. They are program output, not app errors. App lines go to
/// standard error with the `[cakwe]` prefix. Realtime samples stay
/// internal. They feed the step and job reports. The boot start line
/// prints before boot work. The boot outcome line and the boot report
/// line print after boot and before the first step line or error line.
/// Step reports print at the finish of each
/// step. The job report prints last. The `root`, `monitor`, `mounts`,
/// and `network` boot phases also count in the job report time. The
/// `disk`, `vm`, and `guest` boot phases do not count in the job report
/// time.
/// Return the first failing step code, or 124 for a timed out step.
#[expect(
    clippy::expect_used,
    reason = "lock poisoning is fatal; a poisoned print-error slot must not hide the first print failure"
)]
async fn run(cli: &Cli, args: &RunArgs) -> Result<i32> {
    let renderer = logging::renderer_or_new(cli.verbose);
    // The spool tempdir owns the snapshot tar files. Keep the guard
    // until the run call returns. The manager builds each snapshot
    // disk from its spool file during the run call.
    let (mut job, _spools) = if let Some(file) = &args.file {
        if args.conflicts_with_file_mode() {
            return Err(Error::ConflictingRunMode);
        }
        let base = config_base_dir(file);
        let sink = logging::progress_sink(None);
        convert::job_from_config(
            read_config(file).await?,
            &base,
            args,
            &cli.cache_dir(),
            &sink,
        )?
    } else {
        let sink = logging::progress_sink(None);
        convert::job_from_run_args(args, &current_dir(), &cli.cache_dir(), &sink)?
    };
    let span = logging::run_span(
        0,
        &job.image,
        u64::try_from(job.steps.len()).unwrap_or(u64::MAX),
    );
    // The job network state stays on the job. The manager gate keeps
    // its default here so a step can enable network in a default-off
    // job. The core combines the manager gate with the job state.
    let mut builder = CakweBuilder::new();
    builder = builder.progress(logging::progress_sink(Some(span.clone())));
    let (builder, agent_bin) = configure_cakwe_builder(builder, cli)?;
    let manager = builder.prepare(
        StoreSource::Directory(cli.store_dir()),
        cli.cache_dir(),
        agent_bin,
    )?;
    job.resources.vcpus = convert::resolve_vcpus(job.resources.vcpus, manager.budget_vcpus())?;
    ensure_job_payloads(&job, &cli.cache_dir(), manager.network_enabled())?;
    let queued_renderer = renderer.clone();
    let interrupt_renderer = renderer.clone();
    let boot_renderer = renderer.clone();
    let printer = std::sync::Arc::new(std::sync::Mutex::new(
        output::StepPrinter::new(renderer).parent_span(span.clone()),
    ));
    let start_printer = printer.clone();
    let chunk_printer = printer.clone();
    let queued_notice_renderer = queued_renderer.clone();
    let queued_start_renderer = queued_renderer.clone();
    let queued_ticker_renderer = queued_renderer.clone();
    // The ticker redraws the queued line each second. The local run
    // has no event loop to poll. The finish call stops the ticker
    // loop. The abort and await after the run join the ticker task.
    let queued_ticker = tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            if !queued_ticker_renderer.tick_queued() {
                break;
            }
        }
    });
    // The interrupt ticker updates the countdown bar from its deadline.
    // It runs through the save wait and stops after shutdown.
    let interrupt_ticker_renderer = interrupt_renderer.clone();
    let interrupt_ticker = tokio::spawn(async move {
        loop {
            tokio::time::sleep(INTERRUPT_TICK_INTERVAL).await;
            interrupt_ticker_renderer.tick_interrupt_countdown();
        }
    });
    // The run phase handles interrupts in the select loop below.
    // The first interrupt starts the countdown, then warns. The
    // warning starts after the countdown so the animated bar replaces
    // the duplicate client line. Plain mode logs the warning line.
    // The confirming signal clears the countdown and cancels the
    // run through this token. The save wait after the run gets a
    // fresh interrupt channel and a fresh countdown stage.
    let cancel = CancelToken::new();
    let print_error: std::sync::Arc<std::sync::Mutex<Option<Error>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let start_error = print_error.clone();
    let callback_error = print_error.clone();
    let chunk_error = print_error.clone();
    let labels: Vec<String> = job
        .steps
        .iter()
        .map(|step| step.label().to_owned())
        .collect();
    let chunk_labels = labels.clone();
    let mut live_index = 0_u32;
    let run_options = {
        let mut options = RunOptions::new();
        let boot_span = span.clone();
        options = options.cancel_token(cancel.clone());
        options = options.on_boot(move |event| match event {
            BootEvent::Started => {
                boot_renderer.finish_queued();
                logging::emit_boot_started(Some(&boot_span));
            }
            BootEvent::Report(report) => {
                logging::emit_boot_report(Some(&boot_span), &report);
            }
            _ => {}
        });
        options = options.on_step_start(move |started| {
            queued_start_renderer.finish_queued();
            let printed: Result<()> = match start_printer.lock() {
                Ok(mut printer) => {
                    printer.start(started.index, &started.name);
                    Ok(())
                }
                Err(_) => Err(Error::Io(std::io::Error::other(
                    "the step printer lock is poisoned",
                ))),
            };
            if let Err(error) = printed {
                record_print_error(&start_error, error);
            }
        });
        options = options.on_step(move |finished| {
            live_index += 1;
            let label = live_index
                .checked_sub(1)
                .and_then(|index| labels.get(usize::try_from(index).unwrap_or(usize::MAX)))
                .map(String::as_str)
                .unwrap_or(&finished.result.program);
            let printed = match printer.lock() {
                Ok(mut printer) => printer.finish(output::StepOutput {
                    index: live_index,
                    label,
                    timed_out: finished.result.timed_out,
                    code: finished.result.code,
                    stdout: &finished.result.stdout,
                    stderr: &finished.result.stderr,
                    truncated: finished.result.stdout_truncated || finished.result.stderr_truncated,
                    report: finished.report.as_ref(),
                }),
                Err(_) => Err(Error::Io(std::io::Error::other(
                    "the step printer lock is poisoned",
                ))),
            };
            if let Err(error) = printed {
                record_print_error(&callback_error, error);
            }
        });
        options = options.on_output(move |chunk| {
            let label =
                match chunk.index.checked_sub(1).and_then(|index| {
                    chunk_labels.get(usize::try_from(index).unwrap_or(usize::MAX))
                }) {
                    Some(label) => label.as_str(),
                    None => "",
                };
            let printed = match chunk_printer.lock() {
                Ok(mut printer) => printer.chunk(chunk.index, label, chunk.stream, &chunk.data),
                Err(_) => Err(Error::Io(std::io::Error::other(
                    "the step printer lock is poisoned",
                ))),
            };
            if let Err(error) = printed {
                record_print_error(&chunk_error, error);
            }
        });
        // The local path calls the renderer direct. The remote
        // path calls the same renderer methods. One line form
        // serves both paths.
        options = options.on_queued(move |notice| {
            queued_notice_renderer.note_queued(
                &wire::queued_reason_text(&notice.reason),
                Some(notice.position),
            );
        });
        options = options.progress(logging::progress_sink(Some(span.clone())));
        options
    };
    let run_manager = manager.clone();
    let task_span = span.clone();
    let mut run_task = tokio::spawn(async move {
        run_manager
            .run_with(&job, run_options)
            .instrument(task_span)
            .await
    });
    let mut stage = InterruptStage::new();
    let outcome_result = loop {
        tokio::select! {
            joined = &mut run_task => {
                break match joined {
                    Ok(result) => result,
                    Err(source) => Err(cakwe_core::Error::Host(cakwe_core::HostError::Io(
                        std::io::Error::other(format!(
                            "the job run task stopped before it finished: {source}"
                        )),
                    ))),
                };
            }
            signal = server::wait_for_shutdown_signal() => {
                match stage.on_signal(signal) {
                    InterruptAction::Warn => {
                        warn_job_interrupt(&interrupt_renderer);
                    }
                    InterruptAction::Confirm => {
                        interrupt_renderer.clear_interrupt_countdown();
                        cancel.cancel();
                    }
                    // `InterruptAction` is non-exhaustive. A future action
                    // has no handling here yet, so the run stays active.
                    _ => {}
                }
            }
        }
    };
    queued_ticker.abort();
    let _ = queued_ticker.await;
    queued_renderer.finish_queued();
    interrupt_renderer.clear_interrupt_countdown();
    // Join the background volume syncs before the process exits. A
    // failed job keeps its syncs. The run error keeps priority over
    // a sync error. The wait has no deadline. The first interrupt
    // starts the countdown and warns. In animated mode the bar
    // replaces the duplicate warning line. Plain mode keeps the
    // warning line. A second interrupt within the confirmation
    // window clears the countdown and cancels the saves. A terminate
    // signal clears the countdown and confirms at once with no
    // warning.
    let (interrupt_tx, mut interrupt_rx) =
        tokio::sync::mpsc::unbounded_channel::<InterruptSignal>();
    let shutdown_renderer = interrupt_renderer.clone();
    let signal_task = tokio::spawn(async move {
        let mut stage = InterruptStage::new();
        loop {
            let signal = server::wait_for_shutdown_signal().await;
            apply_shutdown_countdown(&shutdown_renderer, stage.on_signal(signal));
            let _sent = interrupt_tx.send(signal);
        }
    });
    let shutdown_result = manager.shutdown_with_signals(&mut interrupt_rx).await;
    signal_task.abort();
    let _ = signal_task.await;
    interrupt_ticker.abort();
    let _ = interrupt_ticker.await;
    interrupt_renderer.clear_interrupt_countdown();
    let outcome = match (outcome_result, shutdown_result) {
        (Ok(outcome), Ok(())) => outcome,
        (Err(error), _) => return Err(error.into()),
        (Ok(_), Err(error)) => return Err(error.into()),
    };
    if let Some(error) = print_error
        .lock()
        .expect("step print error lock poisoned")
        .take()
    {
        return Err(error);
    }
    let exit_code = wire::job_exit_code(&outcome);
    let duration_ms = outcome.job_report.as_ref().map_or(0, |report| {
        u64::try_from(report.time_taken.as_millis()).unwrap_or(u64::MAX)
    });
    logging::emit_job_finished(
        Some(&span),
        i64::from(exit_code),
        u64::try_from(outcome.steps.len()).unwrap_or(u64::MAX),
        duration_ms,
    );
    if let Some(report) = &outcome.job_report {
        logging::emit_job_report(Some(&span), report);
    }

    Ok(exit_code)
}

/// List images in the local store.
async fn list_images(cli: &Cli) -> Result<i32> {
    let images = cakwe(cli)?.images().await?;
    let rows = images
        .iter()
        .map(|image| {
            vec![
                image.id.to_string(),
                image.reference.clone(),
                image.platform.clone(),
                table::human_bytes(image.layer_bytes),
            ]
        })
        .collect::<Vec<_>>();
    for text in table::format(&["ID", "REFERENCE", "PLATFORM", "LAYER_SIZE"], &rows) {
        line(text)?;
    }
    if images.is_empty() {
        logging::emit_empty_notice("images", "none found");
    }
    Ok(0)
}

/// Run one volume command.
async fn volume(cli: &Cli, command: &VolumeCommand) -> Result<i32> {
    match command {
        VolumeCommand::Create { name, size } => {
            let name: VolumeName = name.parse()?;
            let size = match size {
                Some(spec) => convert::parse_volume_size(spec)?,
                None => cakwe_core::DEFAULT_VOLUME_SIZE,
            };
            let volume = cakwe(cli)?.create_volume(&name, size).await?;
            line(format!(
                "created volume {name} ({})",
                table::human_bytes(volume.stored_bytes)
            ))?;
            Ok(0)
        }
        VolumeCommand::Ls => list_volumes(cli).await,
        VolumeCommand::Inspect { name } => {
            let name: VolumeName = name.parse()?;
            let volume = cakwe(cli)?.volume(&name).await?;
            line(format!("name: {}", volume.name))?;
            line(format!(
                "stored_bytes: {}",
                table::human_bytes(volume.stored_bytes)
            ))?;
            Ok(0)
        }
        VolumeCommand::Rm { name, all } => {
            let manager = cakwe(cli)?;
            if *all {
                remove_all_volumes(&manager).await
            } else {
                let name: VolumeName = rm_positional(name).parse()?;
                manager.remove_volume(&name).await?;
                line(format!("removed volume {name}"))?;
                Ok(0)
            }
        }
        VolumeCommand::Export { name, dir } => {
            let name: VolumeName = name.parse()?;
            let manager = build_cakwe_with_progress(cli, true, logging::progress_sink(None))?;
            let exported = manager.export_volume(&name, dir).await;
            logging::emit_progress_finish(None);
            let exported = exported?;
            if exported.skipped > 0 {
                logging::emit_export_skipped_warning(None, exported.skipped);
            }
            line(format_exported_volume_line(
                name.as_str(),
                dir,
                exported.entries,
                exported.bytes,
            ))?;
            Ok(0)
        }
    }
}

/// Run one cache command.
async fn cache(cli: &Cli, command: &CacheCommand) -> Result<i32> {
    let cakwe = cakwe(cli)?;
    match command {
        CacheCommand::Ls => {
            let disks = cakwe.base_disks().await?;
            let rows = disks
                .iter()
                .map(|disk| {
                    vec![
                        disk.key.clone(),
                        disk.reference.clone().unwrap_or_else(|| "-".to_owned()),
                        table::human_bytes(disk.stored_bytes),
                    ]
                })
                .collect::<Vec<_>>();
            for text in table::format(&["KEY", "REFERENCE", "STORED_SIZE"], &rows) {
                line(text)?;
            }
            if disks.is_empty() {
                logging::emit_empty_notice("base disks", "none found");
            }
        }
        CacheCommand::Rm { key, all } => {
            if *all {
                remove_all_base_disks(&cakwe).await?;
            } else {
                let key = rm_positional(key);
                cakwe.remove_base_disk(key).await?;
                line(format!("removed base disk {key}"))?;
            }
        }
    }
    Ok(0)
}

/// Remove every volume that no session holds.
///
/// A held volume is skipped and reported by name. The function
/// continues after a skip.
async fn remove_all_volumes(manager: &Cakwe) -> Result<i32> {
    let volumes = manager.volumes().await?;
    let mut removed = 0_usize;
    let mut skipped = 0_usize;
    for volume in &volumes {
        match manager.remove_volume(&volume.name).await {
            Ok(()) => {
                removed += 1;
                line(format!("removed volume {}", volume.name))?;
            }
            Err(cakwe_core::Error::Resource(ResourceError::VolumeBusy(_))) => {
                skipped += 1;
                line(skipped_volume_held_line(volume.name.as_str()))?;
            }
            Err(cakwe_core::Error::Resource(ResourceError::VolumeNotFound(_))) => {
                skipped += 1;
                line(skipped_volume_missing_line(volume.name.as_str()))?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    line(bulk_summary(removed, skipped, "volume", "volumes"))?;
    Ok(0)
}

/// Remove every prepared base disk that no indexed image needs.
///
/// A referenced disk is skipped and reported by key. The function
/// continues after a skip.
async fn remove_all_base_disks(manager: &Cakwe) -> Result<()> {
    let disks = manager.base_disks().await?;
    let mut removed = 0_usize;
    let mut skipped = 0_usize;
    let mut bytes = 0_u64;
    for disk in &disks {
        match manager.remove_base_disk(&disk.key).await {
            Ok(()) => {
                removed += 1;
                bytes = bytes.saturating_add(disk.stored_bytes);
                line(format!("removed base disk {}", disk.key))?;
            }
            Err(cakwe_core::Error::Resource(ResourceError::BaseDiskInUse { .. })) => {
                skipped += 1;
                line(skipped_base_disk_in_use_line(&disk.key))?;
            }
            Err(cakwe_core::Error::Resource(ResourceError::BaseDiskNotFound(_))) => {
                skipped += 1;
                line(skipped_base_disk_missing_line(&disk.key))?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    line(format!(
        "{} ({})",
        bulk_summary(removed, skipped, "base disk", "base disks"),
        table::human_bytes(bytes)
    ))?;
    Ok(())
}

/// List volumes.
async fn list_volumes(cli: &Cli) -> Result<i32> {
    let volumes = cakwe(cli)?.volumes().await?;
    let rows = volumes
        .iter()
        .map(|volume| {
            vec![
                volume.name.to_string(),
                table::human_bytes(volume.stored_bytes),
            ]
        })
        .collect::<Vec<_>>();
    for text in table::format(&["NAME", "STORED_SIZE"], &rows) {
        line(text)?;
    }
    if volumes.is_empty() {
        logging::emit_empty_notice("volumes", "none found");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::ExitCode;

    use super::{
        ObjectSweep, apply_shutdown_countdown, bulk_summary, ensure_job_payloads, exit_code,
        format_exported_volume_line, job_needs_network, job_needs_qemu,
        skipped_base_disk_in_use_line, skipped_base_disk_missing_line, skipped_image_line,
        skipped_volume_held_line, skipped_volume_missing_line, sweep_line, warn_job_interrupt,
    };

    #[test]
    fn exported_volume_line_uses_the_entry_noun_for_one_entry() {
        let dir = Path::new("/tmp/out");
        assert_eq!(
            format_exported_volume_line("data", dir, 1, 6),
            "exported volume data to /tmp/out (1 entry, 6B)"
        );
        assert_eq!(
            format_exported_volume_line("data", dir, 0, 0),
            "exported volume data to /tmp/out (0 entries, 0B)"
        );
        assert_eq!(
            format_exported_volume_line("data", dir, 2, 2048),
            "exported volume data to /tmp/out (2 entries, 2.00KiB)"
        );
    }

    #[test]
    fn sweep_line_reports_the_count_or_the_skip() {
        assert_eq!(
            sweep_line(&ObjectSweep::Completed {
                objects: 1,
                object_bytes: 6
            }),
            "removed 1 store object (6B)"
        );
        assert_eq!(
            sweep_line(&ObjectSweep::Completed {
                objects: 0,
                object_bytes: 0
            }),
            "removed 0 store objects (0B)"
        );
        assert_eq!(
            sweep_line(&ObjectSweep::Skipped),
            "store object sweep skipped: a pull holds the store lock"
        );
    }

    #[test]
    fn bulk_summary_uses_the_count_noun() {
        assert_eq!(
            bulk_summary(1, 0, "volume", "volumes"),
            "removed 1 volume, skipped 0 volumes"
        );
        assert_eq!(
            bulk_summary(0, 2, "base disk", "base disks"),
            "removed 0 base disks, skipped 2 base disks"
        );
    }

    #[test]
    fn skipped_lines_name_the_item_and_the_reason() {
        assert_eq!(
            skipped_image_line("abc"),
            "skipped image abc: not in the index"
        );
        assert_eq!(
            skipped_volume_held_line("cache"),
            "skipped volume cache: a session holds the volume"
        );
        assert_eq!(
            skipped_volume_missing_line("cache"),
            "skipped volume cache: not stored"
        );
        assert_eq!(
            skipped_base_disk_in_use_line("key"),
            "skipped base disk key: used by an indexed image"
        );
        assert_eq!(
            skipped_base_disk_missing_line("key"),
            "skipped base disk key: not in the cache"
        );
    }

    #[test]
    fn job_payload_needs_follow_the_workload_and_network() {
        let mut job = cakwe_core::Job::new("alpine:3.20");
        assert!(
            !job_needs_qemu(&job),
            "no platform means the guest platform"
        );
        assert!(
            job_needs_network(&job, true),
            "the job default enables network"
        );
        assert!(
            !job_needs_network(&job, false),
            "the manager gate wins over the job"
        );

        let foreign = if cakwe_core::Platform::guest() == cakwe_core::Platform::linux_amd64() {
            cakwe_core::Platform::linux_arm64()
        } else {
            cakwe_core::Platform::linux_amd64()
        };
        job.platform = Some(foreign);
        assert!(job_needs_qemu(&job), "a foreign workload needs qemu");

        job.network = false;
        assert!(
            !job_needs_network(&job, true),
            "no network source stays offline"
        );

        let mut step = cakwe_core::Step::sh("true");
        step.network = Some(true);
        job = job.step(step);
        assert!(job_needs_network(&job, true), "one step can enable network");
        assert!(
            !job_needs_network(&job, false),
            "the manager gate wins over the step"
        );
    }

    #[test]
    fn bundled_payload_helpers_write_nothing_without_records()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        if !crate::bundle::list().is_empty() {
            return Ok(());
        }
        let root = tempfile::tempdir()?;
        let job = cakwe_core::Job::new("alpine:3.20");
        let _directory = crate::payload::ensure("cakwe-agent", root.path())?;
        ensure_job_payloads(&job, root.path(), true)?;
        assert!(
            !root.path().join("cakwe").exists(),
            "an absent bundled record must write no cache files"
        );
        Ok(())
    }

    #[test]
    fn the_bundled_agent_payload_extracts_with_the_expected_name()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        if !crate::bundle::list()
            .iter()
            .any(|payload| payload.cache() == "cakwe-agent")
        {
            return Ok(());
        }
        let root = tempfile::tempdir()?;
        let directory = crate::payload::ensure("cakwe-agent", root.path())?;
        let file = directory.join("cakwe-agent");
        let metadata = std::fs::metadata(&file)?;
        assert!(
            metadata.len() > 0,
            "the extracted agent payload must not be empty"
        );
        Ok(())
    }

    #[test]
    fn the_bundled_kernel_payload_extracts_with_the_expected_name()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let Some(record) = crate::bundle::list()
            .iter()
            .find(|payload| payload.cache() == "cakwe-kernel")
        else {
            return Ok(());
        };
        assert_eq!(record.file_name(), "kernel-image");
        let root = tempfile::tempdir()?;
        let directory = crate::payload::ensure("cakwe-kernel", root.path())?;
        let file = directory.join("kernel-image");
        let metadata = std::fs::metadata(&file)?;
        assert!(
            metadata.len() > 0,
            "the extracted kernel payload must not be empty"
        );
        Ok(())
    }

    #[test]
    fn bundled_payload_records_carry_complete_metadata()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        for record in crate::bundle::list() {
            assert!(
                !record.cache().is_empty(),
                "the payload cache name must not be empty"
            );
            assert!(
                !record.file_name().is_empty(),
                "the {} payload file name must not be empty",
                record.cache()
            );
            let metadata = record.payload().metadata();
            assert!(
                !metadata.version().is_empty(),
                "the {} payload version must not be empty",
                record.cache()
            );
            assert!(
                !metadata.sha256().is_empty(),
                "the {} payload SHA-256 must not be empty",
                record.cache()
            );
            assert_eq!(
                metadata.sha256(),
                record.sha256(),
                "the {} payload getter must return the metadata SHA-256",
                record.cache()
            );
            assert!(
                !metadata.licenses().raw().trim().is_empty(),
                "the {} payload license must not be empty",
                record.cache()
            );
            if let cakwe_versions::LicenseExpression::Other(text) = metadata.licenses().expression()
            {
                assert!(
                    !text.trim().is_empty(),
                    "the {} payload license expression must not be empty",
                    record.cache()
                );
            }
        }
        let Some(record) = crate::bundle::list()
            .iter()
            .find(|record| record.cache() == "cakwe-agent")
            .or_else(|| {
                crate::bundle::list()
                    .iter()
                    .find(|record| record.cache() == "cakwe-kernel")
            })
            .or_else(|| crate::bundle::list().first())
        else {
            return Ok(());
        };
        let root = tempfile::tempdir()?;
        let directory = crate::payload::ensure(record.cache(), root.path())?;
        let file = directory.join(record.file_name());
        let metadata = std::fs::metadata(&file)?;
        assert!(
            metadata.len() > 0,
            "the extracted {} payload must not be empty",
            record.cache()
        );
        Ok(())
    }

    #[test]
    fn exit_code_maps_step_codes_to_the_process_range() {
        assert_eq!(exit_code(0), ExitCode::SUCCESS);
        assert_eq!(exit_code(1), ExitCode::FAILURE);
        assert_eq!(exit_code(124), ExitCode::from(124));
        assert_eq!(exit_code(256), ExitCode::FAILURE);
        assert_eq!(exit_code(-5), ExitCode::FAILURE);
    }

    #[test]
    fn job_interrupt_starts_the_countdown_before_the_warning() {
        use std::sync::Arc;

        use crate::progress::{InterruptTarget, Mode, TerminalProgress};
        use tracing_subscriber::prelude::*;

        let animated = Arc::new(TerminalProgress::with_mode(Mode::Animated, false));
        let captured_animated = animated.clone();
        let subscriber =
            tracing_subscriber::registry().with(crate::logging::UiLayer::new(animated.clone()));
        tracing::subscriber::with_default(subscriber, || {
            warn_job_interrupt(&animated);
        });
        assert_eq!(
            animated.interrupt_countdown_target(),
            Some(InterruptTarget::StopJob),
            "the job warning path must start the stop-job countdown"
        );
        assert!(
            animated.interrupt_countdown_visible(),
            "the animated job countdown bar must be visible"
        );
        assert!(
            captured_animated.captured_lines().is_empty(),
            "the visible bar must replace the duplicate job warning line"
        );

        let plain = Arc::new(TerminalProgress::with_mode(Mode::Plain, false));
        let captured_plain = plain.clone();
        let subscriber =
            tracing_subscriber::registry().with(crate::logging::UiLayer::new(plain.clone()));
        tracing::subscriber::with_default(subscriber, || {
            warn_job_interrupt(&plain);
        });
        assert_eq!(
            captured_plain.captured_lines(),
            [
                "[cakwe] WARN cakwe: interrupt received, press Ctrl+C again within 5s to stop the job interrupt_window_seconds=5"
            ],
            "plain mode must keep the single job warning line"
        );
    }

    #[test]
    fn shutdown_interrupt_starts_the_countdown_before_the_core_warning() {
        use std::sync::Arc;

        use crate::progress::{InterruptTarget, Mode, TerminalProgress};
        use cakwe_core::{InterruptSignal, InterruptStage};
        use tracing_subscriber::prelude::*;

        fn emit_core_warning() {
            let window_seconds = cakwe_core::INTERRUPT_CONFIRM_WINDOW.as_secs();
            tracing::warn!(
                target: "cakwe_core::manager::volume_sync",
                interrupt = true,
                interrupt_window_seconds = window_seconds,
                "interrupt received, press Ctrl+C again within {window_seconds}s to cancel volume saves"
            );
        }

        let renderer = Arc::new(TerminalProgress::with_mode(Mode::Animated, false));
        let captured = renderer.clone();
        let mut stage = InterruptStage::new();
        apply_shutdown_countdown(&renderer, stage.on_signal(InterruptSignal::Interrupt));
        assert_eq!(
            renderer.interrupt_countdown_target(),
            Some(InterruptTarget::CancelVolumeSaves),
            "the shutdown warning must start the volume-save countdown"
        );
        assert!(
            renderer.interrupt_countdown_visible(),
            "the animated volume-save countdown bar must be visible"
        );

        let subscriber =
            tracing_subscriber::registry().with(crate::logging::UiLayer::new(renderer.clone()));
        tracing::subscriber::with_default(subscriber, emit_core_warning);
        assert!(
            captured.captured_lines().is_empty(),
            "the visible bar must replace the duplicate core warning line"
        );

        renderer.clear_interrupt_countdown();
        let subscriber =
            tracing_subscriber::registry().with(crate::logging::UiLayer::new(renderer.clone()));
        tracing::subscriber::with_default(subscriber, emit_core_warning);
        assert_eq!(
            captured.captured_lines(),
            [
                "[cakwe] WARN cakwe_core::manager::volume_sync: interrupt received, press Ctrl+C again within 5s to cancel volume saves interrupt_window_seconds=5"
            ],
            "the core warning must return after the countdown clears"
        );
    }

    #[test]
    fn shutdown_countdown_follows_the_interrupt_window() {
        use std::time::{Duration, Instant};

        use crate::progress::{InterruptTarget, Mode, TerminalProgress};
        use cakwe_core::{InterruptSignal, InterruptStage};

        let renderer = TerminalProgress::with_mode(Mode::Animated, false);
        let start = Instant::now();

        let mut stage = InterruptStage::new();
        apply_shutdown_countdown(
            &renderer,
            stage.on_signal_at(InterruptSignal::Interrupt, start),
        );
        assert!(
            renderer.has_active_bars(),
            "the first interrupt must start the countdown"
        );
        assert_eq!(
            renderer.interrupt_countdown_target(),
            Some(InterruptTarget::CancelVolumeSaves),
            "the first interrupt must target the volume-save cancel"
        );
        assert_eq!(
            renderer.interrupt_countdown_line().as_deref(),
            Some("[cakwe] interrupt: press Ctrl+C again within 5s to cancel volume saves"),
            "the first interrupt must show the volume-save countdown"
        );

        apply_shutdown_countdown(
            &renderer,
            stage.on_signal_at(InterruptSignal::Interrupt, start + Duration::from_millis(1)),
        );
        assert!(
            !renderer.has_active_bars(),
            "the second interrupt must clear the countdown"
        );
        assert_eq!(
            renderer.interrupt_countdown_target(),
            None,
            "the second interrupt must clear the countdown target"
        );
        assert_eq!(
            renderer.interrupt_countdown_line(),
            None,
            "the second interrupt must clear the countdown bar"
        );

        let mut stage = InterruptStage::new();
        apply_shutdown_countdown(
            &renderer,
            stage.on_signal_at(InterruptSignal::Interrupt, start),
        );
        assert!(
            renderer.has_active_bars(),
            "a warning interrupt must start the countdown"
        );
        renderer.clear_interrupt_countdown();
        apply_shutdown_countdown(
            &renderer,
            stage.on_signal_at(
                InterruptSignal::Interrupt,
                start + cakwe_core::INTERRUPT_CONFIRM_WINDOW,
            ),
        );
        assert!(
            renderer.has_active_bars(),
            "an interrupt at the window limit must start a new countdown"
        );
        assert_eq!(
            renderer.interrupt_countdown_target(),
            Some(InterruptTarget::CancelVolumeSaves),
            "the restarted countdown must keep the volume-save target"
        );
        assert_eq!(
            renderer.interrupt_countdown_line().as_deref(),
            Some("[cakwe] interrupt: press Ctrl+C again within 5s to cancel volume saves"),
            "the restarted countdown must show the volume-save countdown"
        );

        let mut stage = InterruptStage::new();
        apply_shutdown_countdown(
            &renderer,
            stage.on_signal_at(InterruptSignal::Terminate, start),
        );
        assert!(
            !renderer.has_active_bars(),
            "a terminate signal must clear the countdown"
        );
        assert_eq!(
            renderer.interrupt_countdown_target(),
            None,
            "a terminate signal must clear the countdown target"
        );
        assert_eq!(
            renderer.interrupt_countdown_line(),
            None,
            "a terminate signal must clear the countdown bar"
        );
    }
}
