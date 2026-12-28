//! Mount a directory snapshot, write to the writable guest copy, and prove
//! that each job starts from the same spooled content and that the host
//! directory never changes.
//!
//! Run it on a host with KVM, with a store directory and a cache directory:
//!
//! ```text
//! cargo run -p cakwe-core --example data_flow -- ./store ./cache
//! ```

use cakwe_core::{
    CakweBuilder, Job, RunOptions, SnapshotMount, Step, StoreSource, is_worker, spool_dir,
    worker_main,
};

fn main() -> anyhow::Result<()> {
    // The VM runs in a supervised worker that re-execs this binary. Dispatch
    // before creating the runtime; the worker is synchronous and blocking.
    if is_worker() {
        worker_main()?;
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

    let manager = CakweBuilder::new().prepare(
        StoreSource::Directory(store.into()),
        cache,
        "/path/to/cakwe-agent",
    )?;

    let image = manager.pull("alpine:3.20").await?;

    // Spool one host directory to one tar file. The tempdir owns the
    // spool file. Keep the tempdir until every run call returns.
    let source = tempfile::tempdir()?;
    std::fs::write(source.path().join("hello.txt"), b"hello from data\n")?;
    let spools = tempfile::tempdir()?;
    let spool = spools.path().join("snapshot.tar");
    spool_dir(source.path(), &spool)?;
    println!("spooled {} to {}", source.path().display(), spool.display());

    // The snapshot mount is always writable in the guest. A tool can
    // write a formatter change, a cache file, or a generated file in the
    // working copy. The write and the read back succeed in this job. The
    // host directory never changes.
    let mut job = Job::new("alpine:3.20");
    job = job.snapshot(SnapshotMount::new(spool.clone(), "/data"));
    job = job.step(Step::sh("cat /data/hello.txt"));
    job = job.step(Step::sh(
        "echo temp > /data/scratch.txt && cat /data/scratch.txt",
    ));
    let outcome = manager.run(&job).await?;
    for step in &outcome.steps {
        print_result("writable", &step.result);
    }
    if !outcome.success() {
        anyhow::bail!("the writable snapshot mount did not complete");
    }
    let text = outcome
        .steps
        .get(1)
        .map(|step| {
            String::from_utf8_lossy(&step.result.stdout)
                .trim()
                .to_owned()
        })
        .unwrap_or_default();
    if text != "temp" {
        anyhow::bail!("the writable mount did not return the written text");
    }
    if source.path().join("scratch.txt").exists() {
        anyhow::bail!("the guest write reached the host directory");
    }
    if source.path().join("new.txt").exists() {
        anyhow::bail!("a guest write reached the host directory");
    }

    // The next job gets a fresh copy, so the file from the first job is
    // gone.
    let mount = SnapshotMount::new(spool.clone(), "/data");
    let mut listed_job = Job::new("");
    listed_job = listed_job.snapshot(mount);
    listed_job = listed_job.step(Step::sh("ls /data"));
    let mut options = RunOptions::new();
    options = options.image_id(image.id.clone());
    let listed = manager.run_with(&listed_job, options).await?;
    for step in &listed.steps {
        print_result("reset", &step.result);
    }
    let entries = listed
        .steps
        .first()
        .map(|step| String::from_utf8_lossy(&step.result.stdout).into_owned())
        .unwrap_or_default();
    if entries.contains("scratch.txt") {
        anyhow::bail!("the job copy persisted to the next job");
    }

    manager.remove_image(&image.id).await?;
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
