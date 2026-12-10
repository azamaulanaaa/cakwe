//! End-to-end tests for the `cakwe` binary entry point.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Run the `cakwe` binary with the given arguments and standard input.
fn run_cakwe(
    args: &[&str],
    stdin_text: Option<&str>,
) -> Result<Output, Box<dyn std::error::Error>> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cakwe"));
    command
        .args(args)
        .env_remove("CAKWE_VM_WORKER")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn()?;
    if let Some(text) = stdin_text {
        child
            .stdin
            .as_mut()
            .ok_or("the child stdin must exist")?
            .write_all(text.as_bytes())?;
    }
    Ok(child.wait_with_output()?)
}

/// Return a fresh directory for one test.
fn test_dir(name: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("cakwe-cli-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn image_ls_lists_an_empty_store() -> TestResult {
    let dir = test_dir("image-ls")?;
    let store = dir.join("store");
    let cache = dir.join("cache");
    let output = run_cakwe(
        &[
            "--store-dir",
            store.to_str().ok_or("the store path must be valid UTF-8")?,
            "--cache-dir",
            cache.to_str().ok_or("the cache path must be valid UTF-8")?,
            "image",
            "ls",
        ],
        None,
    )?;
    let _ = std::fs::remove_dir_all(&dir);

    assert!(output.status.success(), "stderr: {output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(stdout.trim(), "ID  REFERENCE  PLATFORM  LAYER_SIZE");
    Ok(())
}

#[test]
fn config_check_reads_a_configuration_from_stdin() -> TestResult {
    let yaml = "version: \"1\"\nimage: alpine:3.20\nsteps:\n  - name: test\n    run: \"true\"\n";
    let output = run_cakwe(&["config", "check", "-"], Some(yaml))?;

    assert!(output.status.success(), "stderr: {output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("is a valid cakwe configuration."),
        "stdout: {stdout}"
    );
    Ok(())
}

#[test]
fn config_check_rejects_an_invalid_configuration() -> TestResult {
    let yaml = "version: \"1\"\nimage: alpine:3.20\nsteps:\n  - name: test\n    run: \"true\"\n    timeout: \"0s\"\n";
    let output = run_cakwe(&["config", "check", "-"], Some(yaml))?;

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("config.zero_timeout"), "stderr: {stderr}");
    Ok(())
}

#[test]
fn validate_fails_as_an_unknown_command() -> TestResult {
    let yaml = "version: \"1\"\nimage: alpine:3.20\nsteps:\n  - name: test\n    run: \"true\"\n";
    let output = run_cakwe(&["validate", "-"], Some(yaml))?;

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unrecognized subcommand"),
        "stderr: {stderr}"
    );
    Ok(())
}

#[test]
fn run_rejects_a_file_mode_with_adhoc_options() -> TestResult {
    let output = run_cakwe(
        &[
            "run",
            "--file",
            "cakwe.yaml",
            "--env",
            "FOO=bar",
            "alpine",
            "true",
        ],
        None,
    )?;

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cli.conflicting_run_mode"),
        "stderr: {stderr}"
    );
    Ok(())
}
