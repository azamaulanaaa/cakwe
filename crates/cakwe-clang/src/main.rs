//! The clang toolkit binary.
//!
//! Clap parses the command line in `main`.
//! The binary prints one diagnostic line per known error.
//! The line holds the error name and the message.
//! A build failure exits with code 1.

use cakwe_clang::{BuildSpec, SpecError};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Build C and C++ code with clang from a TOML specification.
#[derive(Debug, Parser)]
#[command(version)]
struct Args {
    /// The toolkit command.
    #[command(subcommand)]
    command: Command,
}

/// One toolkit command.
#[derive(Debug, Subcommand)]
enum Command {
    /// Build one TOML specification file.
    Build {
        /// The specification file to build.
        #[arg(long, value_name = "FILE", required = true)]
        spec: PathBuf,
        /// The output directory.
        ///
        /// The default is `out` next to the specification file.
        #[arg(long = "out-dir", value_name = "DIR")]
        out_dir: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    let args = Args::parse();
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}: {error}", error.name());
            ExitCode::FAILURE
        }
    }
}

/// Run one toolkit command.
///
/// # Errors
///
/// The function returns the specification error of the first failed step.
fn run(args: Args) -> Result<(), SpecError> {
    let Command::Build { spec, out_dir } = args.command;
    let spec_file = spec.clone();
    let loaded = BuildSpec::read(&spec_file)?;
    let spec_dir = spec_file
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let out = out_dir.unwrap_or_else(|| spec_dir.join("out"));
    let output = loaded.build(&spec_dir, &out)?;
    println!("{}", output.display());
    Ok(())
}
