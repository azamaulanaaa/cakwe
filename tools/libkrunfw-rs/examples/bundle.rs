//! Bundle one kernel image from the command line.
//!
//! The tool exists for golden byte checks.
//!
//! Usage: bundle <input> <blob-out> <meta-out> [page-size] [elf|raw]

use cakwe_libkrunfw_driver::{
    BundleError, BundleFormat, DriverError, FsError, MAX_BUNDLE_INPUT_BYTES, bundle, parse_format,
    read_file_limited,
};
use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// The default page size in bytes.
const DEFAULT_PAGE_SIZE: u64 = 65536;
/// One error of this example tool.
#[derive(Debug)]
enum ExampleError {
    /// The argument count is wrong.
    Usage,
    /// The page size text is not a number.
    BadPageSizeText(String),
    /// A driver error.
    Driver(DriverError),
}

impl fmt::Display for ExampleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage => formatter.write_str(
                "pass an input path, a blob output path, and a meta output path. \
                 Add an optional page size and format.",
            ),
            Self::BadPageSizeText(text) => write!(
                formatter,
                "the page size `{text}` is not a number. Pass a numeric page size."
            ),
            Self::Driver(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for ExampleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Driver(error) => Some(error),
            Self::Usage | Self::BadPageSizeText(_) => None,
        }
    }
}

impl From<DriverError> for ExampleError {
    fn from(error: DriverError) -> Self {
        Self::Driver(error)
    }
}

impl From<BundleError> for ExampleError {
    fn from(error: BundleError) -> Self {
        Self::Driver(error.into())
    }
}

impl From<FsError> for ExampleError {
    fn from(error: FsError) -> Self {
        Self::Driver(error.into())
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(ExampleError::Driver(error)) => {
            eprintln!("{}: {error}", error.name());
            ExitCode::FAILURE
        }
        Err(error @ (ExampleError::Usage | ExampleError::BadPageSizeText(_))) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), ExampleError> {
    let args: Vec<OsString> = std::env::args_os().collect();
    if !(4..=6).contains(&args.len()) {
        let program: String = args.first().map_or_else(
            || "bundle".to_owned(),
            |arg| arg.to_string_lossy().into_owned(),
        );
        eprintln!("usage: {program} <input> <blob-out> <meta-out> [page-size] [elf|raw]");
        return Err(ExampleError::Usage);
    }
    let page_size = if args.len() >= 5 {
        let text = args[4].to_string_lossy().into_owned();
        text.parse::<u64>()
            .map_err(|_| ExampleError::BadPageSizeText(text))?
    } else {
        DEFAULT_PAGE_SIZE
    };
    let format = if args.len() == 6 {
        parse_format(&args[5].to_string_lossy())?
    } else {
        BundleFormat::Elf
    };

    let input = PathBuf::from(&args[1]);
    if std::fs::metadata(&input)
        .map_err(|source| FsError::ReadFile {
            path: input.clone(),
            source,
        })?
        .len()
        > MAX_BUNDLE_INPUT_BYTES
    {
        return Err(BundleError::BundleInputTooLarge { path: input }.into());
    }
    let data = read_file_limited(&input, MAX_BUNDLE_INPUT_BYTES)?;

    let output = bundle(&data, page_size, format)?;
    let blob_path = PathBuf::from(&args[2]);
    let meta_path = PathBuf::from(&args[3]);
    write_file(&blob_path, &output.blob)?;
    write_file(&meta_path, output.meta_text().as_bytes())?;
    println!("{}", output.report_line());
    Ok(())
}

/// Write `bytes` to `path`.
///
/// # Errors
///
/// The function returns `WriteFile` for a write failure.
fn write_file(path: &Path, bytes: &[u8]) -> Result<(), FsError> {
    std::fs::write(path, bytes).map_err(|source| FsError::WriteFile {
        path: path.to_path_buf(),
        source,
    })
}
