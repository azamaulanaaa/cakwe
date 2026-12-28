//! Boot a distroless image and mount a volume with the injected agent.
//!
//! The image has no shell, no `mkdir`, and no `mount`. The default entrypoint
//! is the injected agent, and the volume step runs the agent itself, so the
//! mount proves that the image needs no guest tools.
//!
//! Run it on a host with KVM, with a store directory and a cache directory:
//!
//! ```text
//! cargo run -p cakwe-core --example distroless -- ./store ./cache
//! ```
//!
//! The reference defaults to `gcr.io/distroless/static-debian12:latest`.

use std::time::Duration;

use cakwe_core::{
    CakweBuilder, Job, MIN_IMAGE_SIZE, Step, StoreSource, VolumeMount, VolumeName, is_worker,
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
        anyhow::anyhow!("the distroless example needs a store directory and a cache directory")
    })?;
    let cache = args.next().ok_or_else(|| {
        anyhow::anyhow!("the distroless example needs a store directory and a cache directory")
    })?;
    let reference = args
        .next()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| "gcr.io/distroless/static-debian12:latest".to_owned());

    let manager = CakweBuilder::new().prepare(
        StoreSource::Directory(store.into()),
        cache,
        "/path/to/cakwe-agent",
    )?;

    let image = manager.pull(&reference).await?;
    println!(
        "pull: id={} reference={} platform={}",
        image.id, image.reference, image.platform
    );

    // The job has no steps. The boot proves that the guest init pivoted to the
    // block root and started the agent as the entrypoint.
    let booted = manager.run(&Job::new(reference.as_str())).await?;
    println!(
        "boot: image={} success={}",
        booted.image_id,
        booted.success()
    );
    if !booted.success() {
        anyhow::bail!("the distroless image did not boot");
    }

    let name: VolumeName = "distroless-cache".parse()?;
    if manager.volume(&name).await.is_ok() {
        manager.remove_volume(&name).await?;
    }
    manager.create_volume(&name, MIN_IMAGE_SIZE).await?;

    let mut session = manager
        .boot(&image.id, std::slice::from_ref(&name), &[])
        .await?;
    println!("session: vm={} status={:?}", session.id(), session.status());

    let volume = name.clone();
    tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        // The agent is the only program in the image. The step never returns,
        // so the timeout proves that the mount happened before the step ran.
        // The session unmounts the volume after the step is killed.
        let mut step = Step::new("/.cakwe/agent");
        step = step.arg("idle");
        step = step.timeout(Duration::from_secs(2));
        step = step.volume(VolumeMount::new(volume, "/cache"));
        let result = session.exec(&step)?;
        println!(
            "mount probe: code={} timed_out={}",
            result.code, result.timed_out
        );
        if !result.timed_out {
            anyhow::bail!(
                "the agent step exited before the timeout with code {}",
                result.code
            );
        }

        session.stop()?;
        println!("stop: status={:?}", session.status());
        session.delete()?;
        Ok(())
    })
    .await??;

    manager.remove_volume(&name).await?;
    manager.remove_image(&image.id).await?;
    println!("done");
    Ok(())
}
