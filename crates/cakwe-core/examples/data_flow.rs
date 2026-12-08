//! Mount a directory snapshot read-only and writable, and prove that each
//! job starts from the same spooled content.
//!
//! Run it on a host with KVM, with a store directory and a cache directory:
//!
//! ```text
//! cargo run -p cakwe-core --example data_flow -- ./store ./cache
//! ```

use cakwe_core::{Cakwe, Job, SnapshotMount, Step};

fn main() -> anyhow::Result<()> {
    // The VM runs in a supervised worker that re-execs this binary. Dispatch
    // before creating the runtime; the worker is synchronous and blocking.
    if cakwe_vm::is_worker() {
        cakwe_vm::worker_main()?;
        return Ok(());
    }

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run())
}

async fn run() -> anyhow::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let store = args.next().ok_or_else(|| {
        anyhow::anyhow!("the data_flow example needs a store directory and a cache directory")
    })?;
    let cache = args.next().ok_or_else(|| {
        anyhow::anyhow!("the data_flow example needs a store directory and a cache directory")
    })?;

    let manager = Cakwe::builder().store_dir(store).cache_dir(cache).build()?;

    let image = manager.pull("alpine:3.20").await?;

    // Spool one host directory to one tar file. The tempdir owns the
    // spool file. Keep the tempdir until every run call returns.
    let source = tempfile::tempdir()?;
    std::fs::write(source.path().join("hello.txt"), b"hello from data\n")?;
    let spools = tempfile::tempdir()?;
    let spool = spools.path().join("snapshot.tar");
    cakwe_disk::spool_dir(source.path(), &spool)?;
    println!("spooled {} to {}", source.path().display(), spool.display());

    // The default mount is read-only. The read succeeds and the write fails.
    let job = Job::new("alpine:3.20")
        .snapshot(SnapshotMount::new(spool.clone(), "/data"))
        .step(Step::sh("cat /data/hello.txt"))
        .step(Step::sh("echo nope > /data/new.txt"));
    let outcome = manager.run(&job).await?;
    for step in &outcome.steps {
        print_result("read-only", step);
    }
    if outcome.success() {
        anyhow::bail!("the write to the read-only snapshot succeeded");
    }

    // A writable mount gives one job a private copy. The write and the read
    // back succeed. The host directory never changes.
    let writable = SnapshotMount::new(spool.clone(), "/data").writable();
    let written = manager
        .run_image(
            &image.id,
            &[Step::sh(
                "echo temp > /data/scratch.txt && cat /data/scratch.txt",
            )],
            &[writable],
        )
        .await?;
    for step in &written.steps {
        print_result("writable", step);
    }
    let text = written
        .steps
        .first()
        .map(|step| String::from_utf8_lossy(&step.stdout).trim().to_owned())
        .unwrap_or_default();
    if text != "temp" {
        anyhow::bail!("the writable mount did not return the written text");
    }
    if source.path().join("scratch.txt").exists() {
        anyhow::bail!("the guest write reached the host directory");
    }

    // The next job gets a fresh copy, so the file from the writable job is
    // gone.
    let mount = SnapshotMount::new(spool.clone(), "/data");
    let listed = manager
        .run_image(&image.id, &[Step::sh("ls /data")], &[mount])
        .await?;
    for step in &listed.steps {
        print_result("reset", step);
    }
    let entries = listed
        .steps
        .first()
        .map(|step| String::from_utf8_lossy(&step.stdout).into_owned())
        .unwrap_or_default();
    if entries.contains("scratch.txt") {
        anyhow::bail!("the writable copy persisted to the next job");
    }

    // The block device is read-only too. A raw write must fail, so a host path
    // that skips the mount cannot change the snapshot. With no volumes, the
    // snapshot is `vdb`.
    let device = manager
        .run_image(
            &image.id,
            &[Step::sh("dd if=/dev/zero of=/dev/vdb bs=512 count=1")],
            &[SnapshotMount::new(spool, "/data")],
        )
        .await?;
    for step in &device.steps {
        print_result("device", step);
    }
    if device.success() {
        anyhow::bail!("the raw write to the read-only snapshot succeeded");
    }

    manager.remove_image(&image.id).await?;
    manager.prune().await?;
    println!("done");
    Ok(())
}

fn print_result(label: &str, result: &cakwe_core::StepResult) {
    println!(
        "{label}: code={} timed_out={} stdout={:?} stderr={:?}",
        result.code,
        result.timed_out,
        String::from_utf8_lossy(&result.stdout).trim(),
        String::from_utf8_lossy(&result.stderr).trim()
    );
}
