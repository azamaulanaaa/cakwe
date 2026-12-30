//! End-to-end tests for the remote client and server modes.
//!
//! Each test starts a real `cakwe serve` process on a loopback port.
//! The commands in the tests use only the local store. The tests boot
//! no virtual machine.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A server child process. Drop the guard stops the server.
struct Server {
    /// The server child process.
    child: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _killed = self.child.kill();
        let _waited = self.child.wait();
    }
}

/// Run the `cakwe` binary with the given arguments.
fn run_cakwe(
    args: &[&str],
    stdin_text: Option<&str>,
) -> Result<Output, Box<dyn std::error::Error>> {
    run_cakwe_with_env(args, stdin_text, &[])
}

/// Run the `cakwe` binary with the given arguments and extra environment.
fn run_cakwe_with_env(
    args: &[&str],
    stdin_text: Option<&str>,
    envs: &[(&str, &str)],
) -> Result<Output, Box<dyn std::error::Error>> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cakwe"));
    command
        .args(args)
        .env_remove("CAKWE_VM_WORKER")
        .env_remove("CAKWE_ADDR")
        .env_remove("CAKWE_TOKEN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (name, value) in envs {
        command.env(name, value);
    }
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
    let dir = std::env::temp_dir().join(format!("cakwe-remote-test-{}-{name}", std::process::id()));
    let _removed = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Return a free loopback port.
fn free_port() -> Result<u16, Box<dyn std::error::Error>> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

/// Return the count of one text in `haystack`.
fn count_occurrences(haystack: &str, needle: &str) -> usize {
    haystack.matches(needle).count()
}

/// Return true when the binary can resolve its required guest agent.
fn bundled_payloads_available() -> bool {
    static AVAILABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *AVAILABLE.get_or_init(probe_bundled_payloads_available)
}

/// Run one local `image ls` command to probe the guest agent resolution.
fn probe_bundled_payloads_available() -> bool {
    let Ok(dir) = test_dir("probe") else {
        return false;
    };
    let store = dir.join("store");
    let cache = dir.join("cache");
    let store_text = store.to_string_lossy();
    let cache_text = cache.to_string_lossy();
    let available = run_cakwe(
        &[
            "--store-dir",
            store_text.as_ref(),
            "--cache-dir",
            cache_text.as_ref(),
            "image",
            "ls",
        ],
        None,
    )
    .map(|output| output.status.success())
    .unwrap_or(false);
    let _removed = std::fs::remove_dir_all(&dir);
    available
}

/// Return true when the binary reports at least one bundled payload version.
fn version_payloads_available() -> bool {
    let Ok(output) = run_cakwe(&["version"], None) else {
        return false;
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout.lines().any(|line| {
        (line.starts_with("libkrunfw:")
            || line.starts_with("qemu-user:")
            || line.starts_with("gvproxy:")
            || line.starts_with("kernel:"))
            && !line.ends_with("not embedded")
    })
}

/// Start a server for one test. Wait until the server answers a client
/// `images` command, or fail after five seconds.
///
/// The server writes standard error to `server.log` in the test
/// directory. The caller reads the log after the caller drops the
/// server guard.
fn start_server(
    name: &str,
    token: Option<&str>,
) -> Result<(Server, PathBuf, String, PathBuf), Box<dyn std::error::Error>> {
    let dir = test_dir(name)?;
    let store = dir.join("store");
    let cache = dir.join("cache");
    let server_log = dir.join("server.log");
    let port = free_port()?;
    let url = format!("http://127.0.0.1:{port}");

    let mut command = Command::new(env!("CARGO_BIN_EXE_cakwe"));
    command
        .arg("--store-dir")
        .arg(&store)
        .arg("--cache-dir")
        .arg(&cache);
    if let Some(token) = token {
        command.arg("serve").arg("--token").arg(token);
    } else {
        command.arg("serve");
    }
    let child = command
        .arg("--listen")
        .arg(format!("127.0.0.1:{port}"))
        .env_remove("CAKWE_VM_WORKER")
        .env_remove("CAKWE_ADDR")
        .env_remove("CAKWE_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(std::fs::File::create(&server_log)?))
        .spawn()?;
    let server = Server { child };

    for _attempt in 0..50 {
        let mut args = vec!["--server", url.as_str()];
        if let Some(token) = token {
            args.push("--token");
            args.push(token);
        }
        args.push("image");
        args.push("ls");
        let output = run_cakwe(&args, None)?;
        if output.status.success() {
            return Ok((server, dir, url, server_log));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("the server did not answer in five seconds".into())
}

#[test]
fn remote_images_volume_and_stats() -> TestResult {
    if !bundled_payloads_available() {
        return Ok(());
    }
    let (_server, dir, url, _server_log) = start_server("ops", None)?;

    let images = run_cakwe(&["--server", &url, "image", "ls"], None)?;
    assert!(images.status.success(), "stderr: {images:?}");
    assert_eq!(
        String::from_utf8_lossy(&images.stdout).trim(),
        "ID  REFERENCE  PLATFORM  LAYER_SIZE"
    );

    let created = run_cakwe(
        &[
            "--server",
            &url,
            "volume",
            "create",
            "build-cache",
            "--size",
            "128MiB",
        ],
        None,
    )?;
    assert!(created.status.success(), "stderr: {created:?}");
    assert!(
        String::from_utf8_lossy(&created.stdout).contains("created volume build-cache"),
        "stdout: {created:?}"
    );

    let volumes = run_cakwe(&["--server", &url, "volume", "ls"], None)?;
    assert!(volumes.status.success(), "stderr: {volumes:?}");
    assert!(
        String::from_utf8_lossy(&volumes.stdout).contains("build-cache"),
        "stdout: {volumes:?}"
    );

    let stats = run_cakwe(&["--server", &url, "stats"], None)?;
    assert!(stats.status.success(), "stderr: {stats:?}");
    let stdout = String::from_utf8_lossy(&stats.stdout);
    assert!(stdout.contains("STEP"), "stdout: {stdout}");

    let cache = run_cakwe(&["--server", &url, "cache", "ls"], None)?;
    assert!(cache.status.success(), "stderr: {cache:?}");
    assert!(
        String::from_utf8_lossy(&cache.stdout).contains("KEY"),
        "stdout: {cache:?}"
    );

    let bases = dir.join("cache").join("bases");
    std::fs::create_dir_all(&bases)?;
    let key = "d".repeat(64);
    std::fs::write(bases.join(format!("{key}.qcow2")), b"disk")?;
    let removed = run_cakwe(&["--server", &url, "cache", "rm", &key], None)?;
    assert!(removed.status.success(), "stderr: {removed:?}");
    assert!(!bases.join(format!("{key}.qcow2")).exists());

    let swept = run_cakwe(&["--server", &url, "cache", "rm", "--all"], None)?;
    assert!(swept.status.success(), "stderr: {swept:?}");
    assert!(
        String::from_utf8_lossy(&swept.stdout).contains("removed 0 base disks"),
        "stdout: {swept:?}"
    );

    let removed_images = run_cakwe(&["--server", &url, "image", "rm", "--all"], None)?;
    assert!(
        removed_images.status.success(),
        "stderr: {removed_images:?}"
    );
    assert!(
        String::from_utf8_lossy(&removed_images.stdout).contains("removed 0 images"),
        "stdout: {removed_images:?}"
    );

    let removed_volumes = run_cakwe(&["--server", &url, "volume", "rm", "--all"], None)?;
    assert!(
        removed_volumes.status.success(),
        "stderr: {removed_volumes:?}"
    );
    assert!(
        String::from_utf8_lossy(&removed_volumes.stdout).contains("removed volume build-cache"),
        "stdout: {removed_volumes:?}"
    );

    let _removed = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn remote_bulk_remove_skips_missing_and_held_items() -> TestResult {
    if !bundled_payloads_available() {
        return Ok(());
    }
    let (_server, dir, url, _server_log) = start_server("rm-skip", None)?;
    let manifest_hex = "a".repeat(64);
    let manifest = format!("sha256:{manifest_hex}");
    let base_key = "b".repeat(64);
    let named = dir.join("store").join("named");
    std::fs::create_dir_all(&named)?;
    for (name, reference) in [
        ("images.skip-one", "test:one"),
        ("images.skip-two", "test:two"),
    ] {
        let record = format!(
            "{{\"reference\":\"{reference}\",\"platform\":\"linux/amd64\",\
             \"base_key\":\"{base_key}\",\"manifest\":\"{manifest}\",\
             \"layers\":[],\"size\":0,\"env\":[]}}"
        );
        std::fs::write(named.join(name), record)?;
    }
    let bases = dir.join("cache").join("bases");
    std::fs::create_dir_all(&bases)?;
    let base_file = bases.join(format!("{base_key}.qcow2"));
    std::fs::write(&base_file, b"disk")?;

    let cache_rm = run_cakwe(&["--server", &url, "cache", "rm", "--all"], None)?;
    assert!(cache_rm.status.success(), "stderr: {cache_rm:?}");
    let stdout = String::from_utf8_lossy(&cache_rm.stdout);
    assert!(
        stdout.contains(&format!(
            "skipped base disk {base_key}: used by an indexed image"
        )),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("removed 0 base disks, skipped 1 base disk"),
        "stdout: {stdout}"
    );
    assert!(base_file.exists(), "the in-use base disk must stay");

    let image_rm = run_cakwe(&["--server", &url, "image", "rm", "--all"], None)?;
    assert!(image_rm.status.success(), "stderr: {image_rm:?}");
    let stdout = String::from_utf8_lossy(&image_rm.stdout);
    assert!(
        stdout.contains(&format!("skipped image {manifest_hex}: not in the index")),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("removed 1 image, skipped 1 image"),
        "stdout: {stdout}"
    );

    let created = run_cakwe(
        &[
            "--server",
            &url,
            "volume",
            "create",
            "held-volume",
            "--size",
            "128MiB",
        ],
        None,
    )?;
    assert!(created.status.success(), "stderr: {created:?}");
    let locks = dir.join("cache").join("locks");
    std::fs::create_dir_all(&locks)?;
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(locks.join("held-volume.lock"))?;
    let lock_result = lock_file.try_lock();
    assert!(
        lock_result.is_ok(),
        "the test must hold the volume lock: {lock_result:?}"
    );

    let volume_rm = run_cakwe(&["--server", &url, "volume", "rm", "--all"], None)?;
    assert!(volume_rm.status.success(), "stderr: {volume_rm:?}");
    let stdout = String::from_utf8_lossy(&volume_rm.stdout);
    assert!(
        stdout.contains("skipped volume held-volume: a session holds the volume"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("removed 0 volumes, skipped 1 volume"),
        "stdout: {stdout}"
    );

    drop(lock_file);
    let removed = run_cakwe(&["--server", &url, "volume", "rm", "held-volume"], None)?;
    assert!(removed.status.success(), "stderr: {removed:?}");
    let _removed = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn remote_version_prints_local_and_server_blocks() -> TestResult {
    if !bundled_payloads_available() || !version_payloads_available() {
        return Ok(());
    }
    let (_server, dir, url, _server_log) = start_server("version", None)?;

    let output = run_cakwe(&["--server", &url, "version"], None)?;
    let _removed = std::fs::remove_dir_all(&dir);

    assert!(output.status.success(), "stderr: {output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    let platform = format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH);
    let host_line = format!("host platform: {platform}");
    let server_line = format!("server platform: {platform}");
    assert!(
        lines.iter().any(|line| *line == host_line),
        "stdout: {stdout}"
    );
    assert!(
        lines.iter().any(|line| *line == server_line),
        "stdout: {stdout}"
    );
    assert_eq!(lines.last(), Some(&server_line.as_str()));
    let libkrunfw = lines
        .iter()
        .find(|line| line.starts_with("libkrunfw:"))
        .ok_or("the local libkrunfw line must exist")?;
    let expected_server_libkrunfw = format!("server {libkrunfw}");
    assert!(
        lines.iter().any(|line| *line == expected_server_libkrunfw),
        "stdout: {stdout}"
    );
    let gvproxy = lines
        .iter()
        .find(|line| line.starts_with("gvproxy:"))
        .ok_or("the local gvproxy line must exist")?;
    let expected_server_gvproxy = format!("server {gvproxy}");
    assert!(
        lines.iter().any(|line| *line == expected_server_gvproxy),
        "stdout: {stdout}"
    );
    let storage = lines
        .iter()
        .find(|line| line.starts_with("server storage: "))
        .ok_or("the server storage line must exist")?;
    assert!(
        storage.ends_with(" free"),
        "the server storage line must state free bytes: {storage}"
    );
    Ok(())
}

#[test]
fn remote_volume_export_writes_a_directory() -> TestResult {
    if !bundled_payloads_available() {
        return Ok(());
    }
    let (_server, dir, url, _server_log) = start_server("export", None)?;
    let target = dir.join("cache-out");
    let target_text = target.to_string_lossy().into_owned();

    let missing = run_cakwe(
        &[
            "--server",
            &url,
            "volume",
            "export",
            "build-cache",
            &target_text,
        ],
        None,
    )?;
    assert!(!missing.status.success(), "missing export must fail");
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(
        stderr.contains("the volume `build-cache` does not exist"),
        "stderr: {stderr}"
    );
    assert!(!target.exists(), "no target stays after a failure");

    let created = run_cakwe(
        &[
            "--server",
            &url,
            "volume",
            "create",
            "build-cache",
            "--size",
            "128MiB",
        ],
        None,
    )?;
    assert!(created.status.success(), "stderr: {created:?}");

    let exported = run_cakwe(
        &[
            "--server",
            &url,
            "volume",
            "export",
            "build-cache",
            &target_text,
        ],
        None,
    )?;
    assert!(exported.status.success(), "stderr: {exported:?}");
    let stdout = String::from_utf8_lossy(&exported.stdout);
    assert!(
        stdout.contains("exported volume build-cache"),
        "stdout: {stdout}"
    );

    assert!(target.is_dir(), "the export target is a directory");
    assert!(
        std::fs::read_dir(&target)?.next().is_none(),
        "an empty volume exports an empty directory"
    );

    let _removed = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn addr_and_token_env_select_the_server() -> TestResult {
    if !bundled_payloads_available() {
        return Ok(());
    }
    let (_server, dir, url, _server_log) = start_server("env", Some("secret"))?;
    let addr = url.strip_prefix("http://").unwrap_or(&url);

    let output = run_cakwe_with_env(
        &["image", "ls"],
        None,
        &[("CAKWE_ADDR", addr), ("CAKWE_TOKEN", "secret")],
    )?;

    assert!(output.status.success(), "stderr: {output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "ID  REFERENCE  PLATFORM  LAYER_SIZE"
    );
    let _removed = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn remote_requires_the_token() -> TestResult {
    if !bundled_payloads_available() {
        return Ok(());
    }
    let (_server, dir, url, _server_log) = start_server("token", Some("secret"))?;

    let denied = run_cakwe(&["--server", &url, "image", "ls"], None)?;
    assert!(!denied.status.success());
    let stderr = String::from_utf8_lossy(&denied.stderr);
    assert!(stderr.contains("no valid token"), "stderr: {stderr}");

    let allowed = run_cakwe(
        &["--server", &url, "--token", "secret", "image", "ls"],
        None,
    )?;
    assert!(allowed.status.success(), "stderr: {allowed:?}");

    let _removed = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn remote_run_reports_snapshot_progress_before_the_image_error() -> TestResult {
    if !bundled_payloads_available() {
        return Ok(());
    }
    let (server, dir, url, server_log) = start_server("snapshot-progress", None)?;
    std::fs::create_dir(dir.join("data"))?;
    std::fs::write(dir.join("data/data.bin"), vec![b'x'; 20 * 1024 * 1024])?;
    let config_path = dir.join("cakwe.yaml");
    let config_path_text = config_path.to_string_lossy().into_owned();
    std::fs::write(
        &config_path,
        "version: \"1\"\nimage: \"alpine@sha256:zz\"\ndata:\n  - dir: data\n    path: /data\nsteps:\n  - name: one\n    cmd: [\"echo\", \"hello\"]\n",
    )?;

    let run = run_cakwe(&["--server", &url, "run", "-f", &config_path_text], None)?;
    assert!(
        !run.status.success(),
        "an invalid image must fail the run: {run:?}"
    );
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        count_occurrences(&stderr, "[cakwe] snapshot /data: copying") >= 2,
        "stderr must show spool start and progress: {stderr}"
    );
    assert!(
        stderr.contains("[cakwe] snapshot /data: copied"),
        "stderr must show the spool finish: {stderr}"
    );
    assert!(
        count_occurrences(&stderr, "[cakwe] snapshot /data: uploading") >= 2,
        "stderr must show upload start and progress: {stderr}"
    );
    assert!(
        stderr.contains("[cakwe] snapshot /data: uploaded"),
        "stderr must show the upload finish: {stderr}"
    );

    drop(server);
    let log = std::fs::read_to_string(&server_log)?;
    assert_eq!(
        count_occurrences(
            &log,
            "snapshot_receive_started snapshot_id=snapshot-0 path=/data"
        ),
        1,
        "the server log must show the snapshot receive start: {log}"
    );
    assert!(
        !log.contains("snapshot_receive_progress"),
        "the server log must hide snapshot receive progress at the default level: {log}"
    );
    assert!(
        log.contains("snapshot_receive_finished snapshot_id=snapshot-0 path=/data received_bytes="),
        "the server log must show the snapshot receive finish: {log}"
    );
    assert!(
        log.contains("rpc_finished rpc=run_job") && log.contains("outcome=error"),
        "the server log must show the RPC finish: {log}"
    );

    let _removed = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(unix)]
#[test]
fn server_idle_first_interrupt_exits_cleanly() -> TestResult {
    if !bundled_payloads_available() {
        return Ok(());
    }
    let (mut server, dir, _url, server_log) = start_server("idle-signal", None)?;
    let status = Command::new("sh")
        .arg("-c")
        .arg(format!("kill -INT {}", server.child.id()))
        .status()?;
    assert!(status.success(), "the test must send SIGINT to the server");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let exit = loop {
        if let Some(status) = server.child.try_wait()? {
            break Some(status);
        }
        if std::time::Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let exit = exit.ok_or("the idle server must exit after the first SIGINT")?;
    assert_eq!(
        exit.code(),
        Some(0),
        "an idle signal shutdown must exit with code 0: {exit:?}"
    );
    let log = std::fs::read_to_string(&server_log)?;
    assert!(
        !log.contains("interrupt received"),
        "an idle first interrupt must not warn: {log}"
    );
    assert!(
        !log.contains("server_shutdown_cancel"),
        "an idle shutdown must not log a cancellation event: {log}"
    );
    assert!(
        log.contains("server_shutdown") && log.contains("outcome=ok"),
        "the idle shutdown must end with a clean server_shutdown line: {log}"
    );
    let _removed = std::fs::remove_dir_all(&dir);
    Ok(())
}
