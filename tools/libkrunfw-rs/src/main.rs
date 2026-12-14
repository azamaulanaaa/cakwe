//! The libkrunfw driver binary.
//!
//! Clap parses the command line in `main`.
//! The binary prints one diagnostic line per known error.
//! The line holds the error name and the message.
//! A parse failure exits with code 2.
//! A config failure exits with code 2.
//! A driver failure exits with code 1.

use cakwe_libkrunfw_driver::{Args, RunError};
use clap::Parser;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args = Args::parse();
    match cakwe_libkrunfw_driver::run_with_args(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(RunError::Parse(error)) => {
            eprintln!("{}: {error}", error.name());
            ExitCode::from(2)
        }
        Err(RunError::Config(error)) => {
            eprintln!("{}: {error}", error.name());
            ExitCode::from(2)
        }
        Err(RunError::Driver(error)) => {
            eprintln!("{}: {error}", error.name());
            ExitCode::FAILURE
        }
    }
}
