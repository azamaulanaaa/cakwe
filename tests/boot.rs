//! End-to-end tests for the composed guest root filesystem.
//!
//! Each test boots a real VM from the `alpine:3.22` image. The guest
//! root is an overlayfs merge of a blank upper disk over the read-only
//! rootfs disk. The tests need KVM and network access to a registry.
//! They are ignored by default:
//!
//! ```text
//! cargo test --test boot -- --ignored
//! ```
//!
//! A test also passes without running when `/dev/kvm` is missing.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

/// Return `true` when a KVM device exists on this host.
fn kvm_available() -> bool {
    #[cfg(unix)]
    {
        Path::new("/dev/kvm").exists()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Return a fresh store and cache directory pair for one test.
fn test_dirs(name: &str) -> TestResult<(PathBuf, PathBuf)> {
    let root = std::env::temp_dir().join(format!("cakwe-boot-test-{}-{name}", std::process::id()));
    let _removed = std::fs::remove_dir_all(&root);
    let store = root.join("store");
    let cache = root.join("cache");
    std::fs::create_dir_all(&store)?;
    std::fs::create_dir_all(&cache)?;
    Ok((store, cache))
}

/// Run the `cakwe` binary. Kill the child after the deadline.
fn run_cakwe(args: &[String], store: &Path, cache: &Path) -> TestResult<Output> {
    let mut full_args: Vec<String> = vec![
        "--store-dir".to_owned(),
        store.to_string_lossy().into_owned(),
        "--cache-dir".to_owned(),
        cache.to_string_lossy().into_owned(),
        "run".to_owned(),
    ];
    full_args.extend(args.iter().cloned());

    let mut command = Command::new(env!("CARGO_BIN_EXE_cakwe"));
    command
        .args(&full_args)
        .env_remove("CAKWE_VM_WORKER")
        .env_remove("CAKWE_ADDR")
        .env_remove("CAKWE_TOKEN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child: Child = command.spawn()?;
    if let Some(stdin) = child.stdin.as_mut() {
        let _ = stdin.write_all(b"");
    }

    let deadline = Instant::now() + Duration::from_secs(900);
    loop {
        match child.try_wait()? {
            Some(_) => break,
            None => {
                if Instant::now() >= deadline {
                    child.kill()?;
                    return Err("the cakwe child timed out after 900 seconds".into());
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
    Ok(child.wait_with_output()?)
}

/// Assert that the child succeeded and printed every marker.
fn assert_markers(output: &Output, markers: &[&str]) -> TestResult<()> {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "cakwe failed with {}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    for marker in markers {
        assert!(
            stdout.contains(marker),
            "stdout misses {marker:?}:\n{stdout}"
        );
    }
    Ok(())
}

const MERGE_SCRIPT: &str = "\
echo hello-from-guest\n\
head -1 /etc/os-release\n\
test -x /.cakwe/agent && echo agent-ok\n\
grep -q '^overlay ' /proc/mounts && echo overlay-ok\n\
touch marker.txt\n\
test -f /marker.txt && echo marker-ok\n\
rm /etc/alpine-release\n\
test ! -e /etc/alpine-release && echo whiteout-ok\n\
echo extra-host >> /etc/hosts\n\
grep -q extra-host /etc/hosts && echo copyup-ok\n";

#[test]
#[ignore = "requires KVM and network access to a registry"]
fn composed_root_boots_and_merges() -> TestResult<()> {
    if !kvm_available() {
        eprintln!("skip: /dev/kvm is missing");
        return Ok(());
    }
    let (store, cache) = test_dirs("merge")?;
    let args = vec![
        "--run".to_owned(),
        MERGE_SCRIPT.to_owned(),
        "alpine:3.22".to_owned(),
    ];

    let output = run_cakwe(&args, &store, &cache)?;
    assert_markers(
        &output,
        &[
            "hello-from-guest",
            "agent-ok",
            "overlay-ok",
            "marker-ok",
            "whiteout-ok",
            "copyup-ok",
        ],
    )
}

#[test]
#[ignore = "requires KVM and network access to a registry"]
fn step_monitor_reports_guest_network() -> TestResult<()> {
    if !kvm_available() {
        eprintln!("skip: /dev/kvm is missing");
        return Ok(());
    }
    let (store, cache) = test_dirs("monitor-network")?;
    let root = store.parent().ok_or("the store path has no parent")?;
    let job = root.join("monitor-network.yaml");
    std::fs::write(
        &job,
        r#"version: "1"
image: alpine:3.22
steps:
  - name: install-curl
    run: apk add --no-cache curl
  - name: download
    run: |
      set -eu
      cat /proc/net/dev
      total=0
      i=0
      while [ "$i" -lt 25 ]; do
        n=$(curl -fsS -o /dev/null -w '%{size_download}' \
          https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/x86_64/alpine-minirootfs-3.22.1-x86_64.tar.gz)
        total=$((total + n))
        i=$((i + 1))
      done
      echo "DOWNLOADED_BYTES=$total"
    timeout: "300s"
"#,
    )?;
    let args = vec!["--file".to_owned(), job.to_string_lossy().into_owned()];
    let output = run_cakwe(&args, &store, &cache)?;
    assert_markers(&output, &["DOWNLOADED_BYTES=", "eth0"])?;

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("net=0.00GiB"),
        "the step reports must show the curl traffic, not zero:\n{stderr}"
    );
    Ok(())
}

#[test]
#[ignore = "requires KVM and network access to a registry"]
fn upper_size_gives_capacity_without_a_rootfs_rebuild() -> TestResult<()> {
    if !kvm_available() {
        eprintln!("skip: /dev/kvm is missing");
        return Ok(());
    }
    let (store, cache) = test_dirs("capacity")?;

    let root = store.parent().ok_or("the store path has no parent")?;
    let job_4gib = root.join("job-4gib.yaml");
    std::fs::write(
        &job_4gib,
        r#"version: "1"
image: alpine:3.22
resources:
  disk_mib: 4096
steps:
  - name: big-write
    run: |
      dd if=/dev/zero of=/tmp/big bs=1M count=800
      test -f /tmp/big && echo BIG_OK
"#,
    )?;
    let args = vec!["--file".to_owned(), job_4gib.to_string_lossy().into_owned()];
    let output = run_cakwe(&args, &store, &cache)?;
    assert_markers(&output, &["BIG_OK"])?;

    let job_8gib = root.join("job-8gib.yaml");
    std::fs::write(
        &job_8gib,
        r#"version: "1"
image: alpine:3.22
resources:
  disk_mib: 8192
steps:
  - name: small
    run: echo SECOND_OK
"#,
    )?;
    let args = vec!["--file".to_owned(), job_8gib.to_string_lossy().into_owned()];
    let output = run_cakwe(&args, &store, &cache)?;
    assert_markers(&output, &["SECOND_OK"])?;

    // One cached rootfs disk serves both upper sizes.
    let mut command = Command::new(env!("CARGO_BIN_EXE_cakwe"));
    let output = command
        .args([
            "--store-dir",
            &store.to_string_lossy(),
            "--cache-dir",
            &cache.to_string_lossy(),
            "cache",
            "ls",
        ])
        .env_remove("CAKWE_VM_WORKER")
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let references = stdout
        .lines()
        .filter(|line| line.contains("docker.io/library/alpine:3.22"))
        .count();
    assert_eq!(
        references, 1,
        "one cached rootfs disk must serve both jobs:\n{stdout}"
    );
    Ok(())
}
