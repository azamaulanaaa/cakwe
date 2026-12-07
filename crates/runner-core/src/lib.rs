//! Job orchestration for `runner`.
//!
//! This crate is the orchestration layer between a job description and a booted
//! VM. Parent crates, such as the CLI and a future daemon, depend on this crate;
//! the CLI does not reimplement any of the image, disk, or VM sequencing.
//!
//! The crate turns a [`Job`] into a booted VM and a list of step results:
//!
//! 1. pull the OCI image into the [`runner_store::Store`] and index it
//! 2. build the base qcow2 once per image manifest and agent version
//! 3. create a per-job qcow2 overlay over that base
//! 4. boot one VM with [`runner_vm`] and probe the guest control channel
//! 5. run the steps in order, capturing stdout, stderr, and the exit code
//! 6. stop the VM and remove the per-job directory
//!
//! A [`Runner`] runs that flow. It is a façade: the image, cache, and VM
//! stages are private to the crate, so the cache layout and the VM wiring are
//! not part of the API.
//!
//! # Resources
//!
//! [`Runner`] also exposes the resource lifecycle, and
//! [`Runner::run`] is only a recipe over it:
//!
//! * images: [`Runner::pull`], [`Runner::image`],
//!   [`Runner::images`], [`Runner::remove_image`],
//!   [`Runner::prune`], [`Runner::stats`]
//! * volumes: [`Runner::volumes`], [`Runner::volume`],
//!   [`Runner::create_volume`], [`Runner::remove_volume`]
//! * data disks: [`Runner::data_disks`], [`Runner::data_disk`],
//!   [`Runner::create_data_disk`], [`Runner::remove_data_disk`]
//! * VMs: [`Runner::boot`], the only way to create a [`VmSession`];
//!   the session has `exec`, `pause`, `resume`, `stop`, and `delete`
//! * recipes: [`Runner::run`] for a reference and
//!   [`Runner::run_image`] for an indexed image without a registry
//!   request
//!
//! The image id is the manifest digest ([`ImageId`]), not a tag, so a moved tag
//! never reuses a base disk built from different content.
//!
//! # Volumes
//!
//! A step opts into a volume with [`Step::volume`]. The manager attaches every
//! volume that any step names before it boots the VM, and the guest mounts it
//! only for that step. Create the volume first with
//! [`Runner::create_volume`].
//!
//! Mounting runs the injected agent at `/.runner/agent` in the guest. The
//! agent creates the mount point and calls `mount(2)` and `umount2(2)`
//! directly, so the image needs no shell and no mount tools. A distroless
//! image works because every base image contains the agent. A mount that
//! cannot start the agent fails with [`Error::AgentNotStarted`].
//!
//! A successful job saves the volume after the VM stops. A failed or timed-out
//! job discards the changes, so a broken build cannot overwrite a good cache.
//! A manual [`VmSession`] discards volume changes on `stop` or `delete`.
//!
//! # Data disks
//!
//! A data disk holds user data. It has a name and a mount path. Create it
//! once from a tar with [`Runner::create_data_disk`]. Then mount it for
//! a job with [`Job::data_disk`] or [`Runner::boot`].
//!
//! The block device and the mount are read-only by default.
//! [`DataMount::writable`] gives one job a private writable copy instead. The
//! manager never saves a data disk. Both modes discard the job's changes, so
//! the next job starts from the stored image.
//!
//! # Environment variables
//!
//! The OCI image variables apply first. The image layer is the same for
//! every run of the image, as with a container. A job sets shared variables
//! with [`Job::env`]. A step sets its own variables with [`Step::env`]. A
//! value in a higher layer replaces the value with the same name below it.
//! A name in [`Step::env_unset`] removes the value below it for that step
//! only. A name in [`Job::env_unset`] removes the variable from every step.
//! Step variables never carry to the next step. The guest process receives
//! no other variables, apart from a default `PATH` that no layer sets or
//! unsets.
//!
//! # Network
//!
//! Guest network access is set at VM boot. The setting applies to every
//! step in the VM. Code cannot change the setting for a running VM.
//! [`RunnerBuilder::network`] with `false` disables network access for
//! every VM on one manager. [`Job::network`] with `false` disables network
//! access for one job.
//! A VM has network access only if the manager and the job both enable it.
//!
//! # Terms
//!
//! - A *volume* is a named, durable cache disk that jobs can attach.
//! - A *data disk* is a named disk that jobs mount, read-only by default.
//! - A *base disk* is the immutable disk that the manager builds from an image.
//! - An *overlay* is the writable disk on top of a base disk.
//! - A *distroless* image has no shell and no package manager.
//! - The *runner agent* is the static in-guest helper that mounts disks and
//!   keeps the VM alive.
//!
//! The probe sends signal 0 to the guest entrypoint. It proves that the guest
//! init mounted the standard filesystems, pivoted to the block root, and
//! started the entrypoint, without running a shell or any other guest binary.
//!
//! A step that sets [`Step::timeout`] is killed with `SIGKILL` when the
//! deadline expires; the result records `timed_out`. The default entrypoint is
//! the injected agent, so an image does not need a shell. Use
//! [`RunnerBuilder::idle`] to run a different entrypoint.
//!
//! # Client/server
//!
//! The orchestration API is shaped to work across a process boundary, even
//! though the current release runs in process.
//!
//! * [`Job`], [`Step`], [`StepResult`], and [`Outcome`] are plain owned data:
//!   no borrows, callbacks, or handles. They are the types a protocol would
//!   carry. The [`job`] module has no dependency on the image, disk, or VM
//!   crates, so it can move to a shared protocol crate and be re-exported from
//!   here without changing a caller's path.
//! * [`Runner`] is the server side. It owns the store, the cache, and the VM.
//!   A remote client would send a [`Job`] to a server that holds the
//!   [`Runner`]; it would not construct one.
//! * [`Error`] is local to the orchestrator and is not a wire type. A remote
//!   client maps the server's failure to its own error.
//!
//! Streaming step output and cancellation are additive: they arrive as new
//! methods and new `#[non_exhaustive]` fields, not as changes to the types
//! above.
//!
//! # Example
//!
//! ```no_run
//! use runner_core::{Job, Runner, Step};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let manager = Runner::local("/var/lib/runner/objects", "/var/lib/runner/cache")?;
//! let job = Job::new("alpine:3.20").step(
//!     Step::new("/bin/sh")
//!         .arg("-c")
//!         .arg("echo hello from the guest"),
//! );
//!
//! let outcome = manager.run(&job).await?;
//! for step in &outcome.steps {
//!     println!("{} -> {}", step.program, step.code);
//! }
//! # Ok(())
//! # }
//! ```
//!
//! Step failures are part of the [`Outcome`]. Only setup failures (image,
//! disk, VM) are returned as [`Error`].

pub mod error;
pub mod job;
pub mod manager;
pub mod resource;

pub use error::{Error, Result};
pub use job::{DataMount, Job, Outcome, Step, StepResult};
pub use manager::{Runner, RunnerBuilder, VmSession};
pub use resource::{
    DataDisk, DataDiskName, Image, ImageId, Pruned, Stats, VmId, VmStatus, Volume, VolumeName,
};
pub use runner_disk::GROUP_ALIGN;
