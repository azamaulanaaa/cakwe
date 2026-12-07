//! Mount a data disk read-only and writable, and prove that each job resets it.
//!
//! Run it on a host with KVM, with a store directory and a cache directory:
//!
//! ```text
//! cargo run -p runner-core --example data_flow -- ./store ./cache
//! ```

use runner_core::{DataDiskName, DataMount, Job, RunnerManager, Step};

fn main() -> anyhow::Result<()> {
    // The VM runs in a supervised worker that re-execs this binary. Dispatch
    // before creating the runtime; the worker is synchronous and blocking.
    if runner_vm::is_worker() {
        runner_vm::worker_main()?;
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

    let manager = RunnerManager::builder()
        .store_dir(store)
        .cache_dir(cache)
        .build()?;

    let image = manager.pull("alpine:3.20").await?;
    let name: DataDiskName = "data-flow".parse()?;
    if manager.data_disk(&name).await.is_ok() {
        manager.remove_data_disk(&name).await?;
    }

    let tar = tar_with_one_file()?;
    let created = manager.create_data_disk(&name, tar.as_slice()).await?;
    println!(
        "create_data_disk: name={} stored={} bytes",
        created.name, created.stored_bytes
    );
    let before = created.stored_bytes;

    // The default mount is read-only. The read succeeds and the write fails.
    let job = Job::new("alpine:3.20")
        .data_disk(DataMount::new(name.clone(), "/data"))
        .step(Step::sh("cat /data/hello.txt"))
        .step(Step::sh("echo nope > /data/new.txt"));
    let outcome = manager.run(&job).await?;
    for step in &outcome.steps {
        print_result("read-only", step);
    }
    if outcome.success() {
        anyhow::bail!("the write to the read-only data disk succeeded");
    }

    // A writable mount gives one job a private copy. The write and the read
    // back succeed.
    let writable = DataMount::new(name.clone(), "/data").writable();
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

    // The next job gets a fresh copy, so the file from the writable job is
    // gone.
    let mount = DataMount::new(name.clone(), "/data");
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

    let after = manager.data_disk(&name).await?.stored_bytes;
    println!("data bytes unchanged: {} == {}", before, after);
    if before != after {
        anyhow::bail!("the data disk changed");
    }

    // The block device is read-only too. A raw write must fail, so a host path
    // that skips the mount cannot change the disk. With no volumes, the data
    // disk is `vdb`.
    let device = manager
        .run_image(
            &image.id,
            &[Step::sh("dd if=/dev/zero of=/dev/vdb bs=512 count=1")],
            &[DataMount::new(name.clone(), "/data")],
        )
        .await?;
    for step in &device.steps {
        print_result("device", step);
    }
    if device.success() {
        anyhow::bail!("the raw write to the read-only data disk succeeded");
    }

    manager.remove_data_disk(&name).await?;
    manager.remove_image(&image.id).await?;
    manager.prune().await?;
    println!("done");
    Ok(())
}

/// Build a tar with one file.
fn tar_with_one_file() -> anyhow::Result<Vec<u8>> {
    let content = b"hello from data\n";
    let mut bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut bytes);
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, "hello.txt", content.as_slice())?;
        builder.finish()?;
    }
    Ok(bytes)
}

fn print_result(label: &str, result: &runner_core::StepResult) {
    println!(
        "{label}: code={} timed_out={} stdout={:?} stderr={:?}",
        result.code,
        result.timed_out,
        String::from_utf8_lossy(&result.stdout).trim(),
        String::from_utf8_lossy(&result.stderr).trim()
    );
}
