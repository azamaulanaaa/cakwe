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
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() && stderr.contains("the `cakwe-agent` payload is missing") {
        let _ = std::fs::remove_dir_all(&dir);
        return Ok(());
    }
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
        stdout.contains(": valid cakwe configuration"),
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
    assert!(
        stderr.contains("the timeout for step `test` is zero"),
        "stderr: {stderr}"
    );
    Ok(())
}

#[test]
fn config_check_accepts_human_resource_sizes() -> TestResult {
    let yaml = "version: \"1\"\nimage: alpine:3.20\nresources:\n  memory: 2GiB\n  disk: 4GiB\nsteps:\n  - name: test\n    run: \"true\"\n";
    let output = run_cakwe(&["config", "check", "-"], Some(yaml))?;

    assert!(output.status.success(), "stderr: {output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(": valid cakwe configuration"),
        "stdout: {stdout}"
    );
    Ok(())
}

#[test]
fn config_check_rejects_an_invalid_resource_size() -> TestResult {
    let yaml = "version: \"1\"\nimage: alpine:3.20\nresources:\n  memory: 512KiB\nsteps:\n  - name: test\n    run: \"true\"\n";
    let output = run_cakwe(&["config", "check", "-"], Some(yaml))?;

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("is not a valid memory size"),
        "stderr: {stderr}"
    );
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
fn config_fmt_writes_formatted_text_to_stdout() -> TestResult {
    let mangled =
        "version:    \"1\"\nimage:  alpine:3.20\nsteps:\n    - name: test\n      run: \"true\"\n";
    let output = run_cakwe(&["config", "fmt", "-"], Some(mangled))?;

    assert_eq!(output.status.code(), Some(0), "stderr: {output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout,
        "version: \"1\"\nimage: alpine:3.20\nsteps:\n  - name: test\n    run: \"true\"\n"
    );
    Ok(())
}

#[test]
fn config_fmt_check_fails_on_unformatted_stdin() -> TestResult {
    let mangled =
        "version:    \"1\"\nimage:  alpine:3.20\nsteps:\n    - name: test\n      run: \"true\"\n";
    let output = run_cakwe(&["config", "fmt", "--check", "-"], Some(mangled))?;

    assert_eq!(output.status.code(), Some(1), "stderr: {output:?}");
    assert!(
        output.stdout.is_empty(),
        "stdout must stay empty: {output:?}"
    );
    Ok(())
}

#[test]
fn config_fmt_check_passes_on_formatted_stdin() -> TestResult {
    let formatted =
        "version: \"1\"\nimage: alpine:3.20\nsteps:\n  - name: test\n    run: \"true\"\n";
    let output = run_cakwe(&["config", "fmt", "--check", "-"], Some(formatted))?;

    assert_eq!(output.status.code(), Some(0), "stderr: {output:?}");
    assert!(
        output.stdout.is_empty(),
        "stdout must stay empty: {output:?}"
    );
    Ok(())
}

#[test]
fn config_fmt_rewrites_a_file_in_place() -> TestResult {
    let dir = test_dir("config-fmt-file")?;
    let file = dir.join("cakwe.yaml");
    let mangled =
        "version:    \"1\"\nimage:  alpine:3.20\nsteps:\n    - name: test\n      run: \"true\"\n";
    std::fs::write(&file, mangled)?;
    let file_text = file
        .to_str()
        .ok_or("the file path must be valid UTF-8")?
        .to_owned();

    let output = run_cakwe(&["config", "fmt", &file_text], None)?;
    let content = std::fs::read_to_string(&file)?;
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(output.status.code(), Some(0), "stderr: {output:?}");
    assert!(
        output.stdout.is_empty(),
        "stdout must stay empty: {output:?}"
    );
    assert_eq!(
        content,
        "version: \"1\"\nimage: alpine:3.20\nsteps:\n  - name: test\n    run: \"true\"\n"
    );
    Ok(())
}

#[test]
fn config_fmt_keeps_a_formatted_file_unchanged() -> TestResult {
    let dir = test_dir("config-fmt-unchanged")?;
    let file = dir.join("cakwe.yaml");
    let formatted =
        "version: \"1\"\nimage: alpine:3.20\nsteps:\n  - name: test\n    run: \"true\"\n";
    std::fs::write(&file, formatted)?;
    let file_text = file
        .to_str()
        .ok_or("the file path must be valid UTF-8")?
        .to_owned();

    let output = run_cakwe(&["config", "fmt", &file_text], None)?;
    let content = std::fs::read_to_string(&file)?;
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(output.status.code(), Some(0), "stderr: {output:?}");
    assert_eq!(content, formatted);
    Ok(())
}

#[test]
fn config_fmt_check_lists_each_differing_file() -> TestResult {
    let dir = test_dir("config-fmt-check-files")?;
    let mangled =
        "version:    \"1\"\nimage:  alpine:3.20\nsteps:\n    - name: test\n      run: \"true\"\n";
    let formatted =
        "version: \"1\"\nimage: alpine:3.20\nsteps:\n  - name: test\n    run: \"true\"\n";
    let first = dir.join("first.yaml");
    let second = dir.join("second.yaml");
    let clean = dir.join("clean.yaml");
    std::fs::write(&first, mangled)?;
    std::fs::write(&second, mangled)?;
    std::fs::write(&clean, formatted)?;
    let first_text = first
        .to_str()
        .ok_or("the file path must be valid UTF-8")?
        .to_owned();
    let second_text = second
        .to_str()
        .ok_or("the file path must be valid UTF-8")?
        .to_owned();
    let clean_text = clean
        .to_str()
        .ok_or("the file path must be valid UTF-8")?
        .to_owned();

    let output = run_cakwe(
        &[
            "config",
            "fmt",
            "--check",
            &first_text,
            &clean_text,
            &second_text,
        ],
        None,
    )?;
    let first_content = std::fs::read_to_string(&first)?;
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(output.status.code(), Some(1), "stderr: {output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines, [first_text.as_str(), second_text.as_str()]);
    assert_eq!(first_content, mangled);
    Ok(())
}

#[test]
fn config_fmt_rejects_a_dash_mixed_with_a_file() -> TestResult {
    let output = run_cakwe(
        &["config", "fmt", "-", "cakwe.yaml"],
        Some("version: \"1\"\n"),
    )?;

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("`-` is mixed with file paths"),
        "stderr: {stderr}"
    );
    Ok(())
}

#[test]
fn version_flags_print_the_clap_default_version() -> TestResult {
    let expected = format!("cakwe {}\n", env!("CARGO_PKG_VERSION"));
    for args in [&["-V"][..], &["--version"][..]] {
        let output = run_cakwe(args, None)?;
        assert!(output.status.success(), "stderr: {output:?}");
        assert_eq!(
            output.stdout,
            expected.as_bytes(),
            "the flag must print only the clap default version: {args:?}"
        );
        assert!(
            output.stderr.is_empty(),
            "the flag must print no diagnostics: {output:?}"
        );
    }
    Ok(())
}

#[test]
fn version_subcommand_prints_the_long_block() -> TestResult {
    let output = run_cakwe(&["version"], None)?;

    assert!(output.status.success(), "stderr: {output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    let expected_first = format!("cakwe {}", env!("CAKWE_VERSION"));
    assert_eq!(lines.first(), Some(&expected_first.as_str()));
    let expected_last = format!(
        "host platform: {}/{}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    assert_eq!(lines.last(), Some(&expected_last.as_str()));
    assert!(
        lines.iter().any(|line| line.starts_with("libkrunfw:")),
        "stdout: {stdout}"
    );
    assert!(
        lines.iter().any(|line| line.starts_with("gvproxy:")),
        "stdout: {stdout}"
    );
    Ok(())
}

#[test]
fn version_flags_create_no_store_cache_or_extraction_directory() -> TestResult {
    let dir = test_dir("version-no-side-effects")?;
    let mut failures = Vec::new();
    for (index, form) in ["--version", "-V"].iter().enumerate() {
        let tmp = dir.join(format!("tmp-{index}"));
        std::fs::create_dir_all(&tmp)?;
        let store = dir.join(format!("store-{index}"));
        let cache = dir.join(format!("cache-{index}"));
        let output = Command::new(env!("CARGO_BIN_EXE_cakwe"))
            .arg("--store-dir")
            .arg(&store)
            .arg("--cache-dir")
            .arg(&cache)
            .arg(form)
            .env("TMPDIR", &tmp)
            .env_remove("CAKWE_VM_WORKER")
            .env_remove("CAKWE_ADDR")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()?;
        if !output.status.success() {
            failures.push(format!("{form} failed: {output:?}"));
        }
        if store.exists() {
            failures.push(format!("{form} created the store directory"));
        }
        if cache.exists() {
            failures.push(format!("{form} created the cache directory"));
        }
        if tmp.join("cakwe-libkrunfw").exists() {
            failures.push(format!("{form} created the extraction directory"));
        }
    }
    let _removed = std::fs::remove_dir_all(&dir);
    assert!(failures.is_empty(), "{}", failures.join("; "));
    Ok(())
}

#[test]
fn run_rejects_a_file_mode_with_a_conflicting_option() -> TestResult {
    let output = run_cakwe(&["run", "--file", "cakwe.yaml", "--workdir", "/x"], None)?;

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("both a configuration file and ad-hoc options"),
        "stderr: {stderr}"
    );
    Ok(())
}

#[test]
fn run_without_an_agent_payload_fails_clearly() -> TestResult {
    if cfg!(feature = "bundle-agent") || std::env::var_os("CAKWE_AGENT_BIN").is_some() {
        return Ok(());
    }
    let dir = test_dir("run-missing-agent")?;
    let store = dir.join("store");
    let cache = dir.join("cache");
    let output = Command::new(env!("CARGO_BIN_EXE_cakwe"))
        .arg("--store-dir")
        .arg(&store)
        .arg("--cache-dir")
        .arg(&cache)
        .args(["run", "alpine:3.20", "true"])
        .env_remove("CAKWE_VM_WORKER")
        .env_remove("CAKWE_ADDR")
        .env_remove("CAKWE_AGENT_BIN")
        .env_remove("CAKWE_LIBKRUNFW_BIN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?;
    let _removed = std::fs::remove_dir_all(&dir);

    assert!(!output.status.success(), "the run must fail: {output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("the `cakwe-agent` payload is missing"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("CAKWE_AGENT_BIN"), "stderr: {stderr}");
    assert!(stderr.contains("bundle-agent"), "stderr: {stderr}");
    Ok(())
}
