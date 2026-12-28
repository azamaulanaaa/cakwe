//! Pull an image, inspect the resources, boot a VM, and drive it.
//!
//! Run it on a host with KVM, with a store directory and a cache directory:
//!
//! ```text
//! cargo run -p cakwe-core --example resource_flow -- ./store ./cache
//! ```

use cakwe_core::{
    CakweBuilder, Job, MIN_IMAGE_SIZE, RunOptions, Step, StoreSource, VolumeMount, VolumeName,
    is_worker, worker_main,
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
        anyhow::anyhow!(
            "the resource_flow example needs a store directory and a cache directory as its two arguments"
        )
    })?;
    let cache = args.next().ok_or_else(|| {
        anyhow::anyhow!(
            "the resource_flow example needs a store directory and a cache directory as its two arguments"
        )
    })?;

    let manager = CakweBuilder::new().prepare(
        StoreSource::Directory(store.into()),
        cache,
        "/path/to/cakwe-agent",
    )?;

    let info = manager.pull("alpine:3.20").await?;
    println!(
        "pull: id={} reference={} platform={} size={}",
        info.id, info.reference, info.platform, info.layer_bytes
    );

    let one = manager.image(&info.id).await?;
    println!("image: {} {}", one.id, one.reference);

    let images = manager.images().await?;
    println!("images: {}", images.len());
    for image in &images {
        println!("  {} {}", image.id, image.reference);
    }

    let stats = manager.stats().await?;
    println!(
        "stats: images={} layer_bytes={} base_disks={} base_bytes={}",
        stats.images, stats.layer_bytes, stats.base_disks, stats.base_bytes,
    );

    let volume_name: VolumeName = "build-cache".parse()?;
    let volume = manager.create_volume(&volume_name, MIN_IMAGE_SIZE).await?;
    println!(
        "create_volume: name={} stored={} bytes",
        volume.name, volume.stored_bytes
    );

    let one_volume = manager.volume(&volume_name).await?;
    println!(
        "volume: name={} stored={} bytes",
        one_volume.name, one_volume.stored_bytes
    );

    let volumes = manager.volumes().await?;
    println!("volumes: {}", volumes.len());

    let stats = manager.stats().await?;
    println!(
        "stats: images={} layer_bytes={} base_disks={} base_bytes={} volumes={} volume_bytes={}",
        stats.images,
        stats.layer_bytes,
        stats.base_disks,
        stats.base_bytes,
        stats.volumes,
        stats.volume_bytes
    );

    // A recipe that writes to the volume. run() saves the volume after the
    // VM stops, whatever the outcome.
    let mut writer_step = Step::sh("echo PERSISTED > /cache/file");
    writer_step = writer_step.volume(VolumeMount::new(volume_name.clone(), "/cache"));
    let mut writer = Job::new("alpine:3.20");
    writer = writer.step(writer_step);
    let written = manager.run(&writer).await?;
    println!(
        "run write: image={} success={}",
        written.image_id,
        written.success()
    );
    if let Some(step) = written.failed() {
        print_result("writer step", step);
        anyhow::bail!(
            "the writer job failed at step `{}` with exit code {}",
            step.program,
            step.code
        );
    }

    // The async boot materializes the base on the runtime and starts the VM on
    // a blocking thread. The session methods stay blocking, so run them off the
    // runtime. Volume mounts use the injected guest agent, so the image needs
    // no shell and no mount tools.
    let mut session = manager
        .boot(&info.id, std::slice::from_ref(&volume_name), &[])
        .await?;
    println!(
        "boot: vm={} status={:?} image={}",
        session.id(),
        session.status(),
        session.image_id()
    );

    let session_volume = volume_name.clone();
    tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        let mut step = Step::sh("echo SESSION-OK; cat /cache/file");
        step = step.volume(VolumeMount::new(session_volume, "/cache"));
        let result = session.exec(&step)?;
        print_result("session exec", &result);

        session.pause()?;
        println!("pause: status={:?}", session.status());
        session.resume()?;
        println!("resume: status={:?}", session.status());

        let mut slow = Step::sh("echo BEFORE-TIMEOUT; sleep 30; echo AFTER-TIMEOUT");
        slow = slow.timeout(std::time::Duration::from_secs(2));
        let result = session.exec(&slow)?;
        print_result("timeout exec", &result);

        session.stop()?;
        println!("stop: status={:?}", session.status());
        session.delete()?;
        println!("delete: ok");
        Ok(())
    })
    .await??;

    // Offline path: the image is already indexed, so no registry request. The
    // reader proves that the writer's volume was saved.
    let mut reader = Step::sh("cat /cache/file");
    reader = reader.volume(VolumeMount::new(volume_name.clone(), "/cache"));
    let mut job = Job::new("");
    job = job.step(reader);
    let mut options = RunOptions::new();
    options = options.image_id(info.id.clone());
    let read = manager.run_with(&job, options).await?;
    println!(
        "run_with read: image={} success={}",
        read.image_id,
        read.success()
    );
    for step in &read.steps {
        print_result("reader step", &step.result);
    }
    if let Some(step) = read.failed() {
        anyhow::bail!(
            "the reader job failed at step `{}` with exit code {}",
            step.program,
            step.code
        );
    }

    let sweep = manager.remove_image(&info.id).await?;
    let swept_objects = match sweep {
        cakwe_core::ObjectSweep::Completed { objects, .. } => objects,
        _ => 0,
    };
    let after = manager.stats().await?;
    println!(
        "remove_image: images={} swept_objects={} remaining_base_disks={}",
        after.images, swept_objects, after.base_disks
    );

    manager.remove_volume(&volume_name).await?;
    println!("remove_volume: volumes={}", manager.volumes().await?.len());
    Ok(())
}

fn print_result(label: &str, result: &cakwe_core::StepResult) {
    println!(
        "{label}: code={} timed_out={} stdout={:?}",
        result.code,
        result.timed_out,
        String::from_utf8_lossy(&result.stdout).trim()
    );
}
