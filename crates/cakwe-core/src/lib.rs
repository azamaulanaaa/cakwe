//! Job orchestration for `cakwe`.
//!
//! This crate is the orchestration layer between a job description and a booted
//! VM. Parent crates, such as the CLI and a future daemon, depend on this crate;
//! the CLI does not reimplement any of the image, disk, or VM sequencing.
//!
//! The crate turns a [`Job`] into a booted VM and a list of step results:
//!
//! 1. pull the OCI image into the [`Store`] and index it
//! 2. build the base qcow2 once per image manifest and agent version
//! 3. create a fresh blank upper disk for the job, with the agent inside
//! 4. boot one VM with [`is_worker`] and [`worker_main`], compose the root
//!    in the guest, and
//!    probe the guest control channel
//! 5. run the steps in order, capturing stdout, stderr, and the exit code
//! 6. stop the VM and remove the per-job directory
//!
//! A [`Cakwe`] runs that flow. It is a façade: the image, cache, and VM
//! stages are private to the crate, so the cache layout and the VM wiring are
//! not part of the API.
//!
//! # Guest agent
//!
//! This crate does not build or bundle the guest agent. The application passes
//! a static guest agent file to [`CakweBuilder::prepare`]. The manager reads
//! that file to build the agent layer at `/.cakwe/agent`. The manager passes
//! the same path to [`cakwe_vm::VmBuilder::start`] for every VM. The `cakwe`
//! CLI owns the bundled agent payload and passes the extracted file path.
//!
//! # Resources
//!
//! [`Cakwe`] also exposes the resource lifecycle, and
//! [`Cakwe::run`] is only a recipe over it:
//!
//! * images: [`Cakwe::pull`], [`Cakwe::pull_with`], [`Cakwe::image`],
//!   [`Cakwe::images`], [`Cakwe::remove_image`],
//!   [`Cakwe::remove_all_images`], [`Cakwe::stats`]
//! * volumes: [`Cakwe::volumes`], [`Cakwe::volume`],
//!   [`Cakwe::create_volume`], [`Cakwe::remove_volume`]
//! * VMs: [`Cakwe::boot`], the only way to create a [`VmSession`];
//!   the session has `exec`, `pause`, `resume`, `stop`, and `delete`
//! * recipes: [`Cakwe::run`] and [`Cakwe::run_with`], with
//!   [`RunOptions::image_id`] for an indexed image
//!
//! The image id is the manifest digest ([`ImageId`]), not a tag, so a moved tag
//! never reuses a base disk built from different content.
//!
//! # Volumes
//!
//! A step opts into a volume with [`Step::volume`]. A job can mount a
//! volume for every step with [`Job::volume`]. The manager attaches every
//! volume that the job or any step names before it boots the VM. A step
//! volume mounts only for that step. A job volume stays mounted for the
//! whole job. A missing volume is created in the store with the default
//! size, or with the size that the mount requests. An existing volume with
//! a different size is an error.
//!
//! Mounting runs the injected agent at `/.cakwe/agent` in the guest. The
//! agent creates the mount point and calls `mount(2)` and `umount2(2)`
//! directly, so the image needs no shell and no mount tools. A distroless
//! image works because every base image contains the agent. A mount that
//! cannot start the agent fails with [`crate::Error`].
//!
//! The job saves the volume after the VM stops, whatever the outcome. A
//! failed or timed-out job saves its changes too. A broken build can
//! therefore leave partial writes in the cache for the next job. A mount
//! with `fresh: true` clears the volume at mount time. Use it when a job
//! needs a clean cache. A manual [`VmSession`] still discards volume
//! changes on `stop` or `delete`.
//!
//! # Snapshots
//!
//! A snapshot holds the content of one host directory at the spool
//! moment. Spool the directory to one tar file with [`spool_dir`]. Then
//! mount the snapshot for a job with [`Job::snapshot`] or [`Cakwe::boot`].
//! The snapshot has no name. The snapshot is job-scoped and ephemeral.
//!
//! The snapshot is not a live mount. Host changes after the spool step
//! are not visible in the guest. The block device and the mount are
//! always writable in the guest. The writable disk is a private
//! per-job copy. The manager discards guest writes at the end of the
//! job. Guest writes never return to the host directory. Host
//! immutability comes from the spool snapshot, not from a mount flag.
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
//! Guest network access is set at VM boot. A step can override the
//! job value for that step only. The session freezes or resumes the
//! guest network proxy on the host to apply the override. Code cannot
//! change the manager setting for a running VM.
//! [`CakweBuilder::network`] with `false` disables network
//! access for every VM on one manager. That manager value also wins
//! against a step value. [`Job::network`] with `false`
//! disables network access for one job by default.
//!
//! # Admission
//!
//! Admission checks the host CPU and memory budget first.
//! A job that exceeds the budget fails at once.
//! Wait mode is the default mode.
//! Wait mode waits with no timeout for a later fit.
//! A job also waits while another job holds a named volume.
//! Before a job attaches volumes or starts its VM, the manager checks
//! the cache filesystem free space against the upper disk size. A job
//! fails with [`HostError::InsufficientDiskSpace`] when the cache
//! filesystem has too little space. A failed free-space call logs a
//! warning and skips the check.
//! See [`AdmissionPolicy`] and [`Cakwe::host_info`].
//!
//! # Cache temporary entries
//!
//! The manager and the CLI create temporary directories in the cache
//! directory with the prefixes in [`CACHE_TEMP_PREFIXES`]. A crash can
//! leave an entry behind. The server removes stale entries with those
//! prefixes at startup. The server assumes it is the only owner of its
//! cache directory. [`available_space`] reports free bytes on a host
//! filesystem.
//!
//! # Workload platforms
//!
//! [`Job::platform`] selects the image platform. The guest kernel always uses
//! the host architecture. A job with `linux/<host architecture>` runs natively.
//! A job with another platform, such as `linux/arm64` on an x86_64 host, pulls
//! that manifest and runs its programs under qemu-user. The manager injects a
//! qemu binary supplied by the application into the base disk and registers it
//! in `binfmt_misc` before the first step. Set [`CakweBuilder::qemu_dir`],
//! `CAKWE_QEMU_<TARGET>_BIN`, or `CAKWE_QEMU_BIN` to choose the binary.
//! `cakwe-core` does not build or bundle qemu.
//!
//! Use [`Cakwe::pull_with`] with [`PullOptions`] to index a foreign manifest
//! without running it. A foreign image can be listed and removed without the
//! qemu binary. The binary is needed only when a job boots the image.
//!
//! # Terms
//!
//! - A *volume* is a named, durable cache disk that jobs can attach.
//! - A *snapshot* is a job-scoped disk built from one spooled host directory.
//! - A *base disk* is the immutable disk that the manager builds from an image.
//! - An *overlay* is the writable disk on top of a base disk.
//! - A *distroless* image has no shell and no package manager.
//! - The *cakwe agent* is the static in-guest helper that mounts disks and
//!   keeps the VM alive.
//!
//! The probe sends signal 0 to the guest entrypoint. It proves that the guest
//! init mounted the standard filesystems, pivoted to the block root, and
//! started the entrypoint, without running a shell or any other guest binary.
//!
//! A step that sets [`Step::timeout`] is killed with `SIGKILL` when the
//! deadline expires; the result records `timed_out`. The default entrypoint is
//! the injected agent, so an image does not need a shell. Use
//! [`CakweBuilder::idle`] to run a different entrypoint.
//!
//! # Client/server
//!
//! The orchestration API is shaped to work across a process boundary, even
//! though the current release runs in process.
//!
//! * [`Job`], [`Step`], [`StepResult`], and [`Outcome`] are plain owned data:
//!   no borrows, callbacks, or handles. They are the types a protocol would
//!   carry. The job module has no dependency on the image or disk modules,
//!   or on the VM crate, so it can move to a shared protocol crate and be
//!   re-exported from here without changing a caller's path.
//! * [`Cakwe`] is the server side. It owns the store, the cache, and the VM.
//!   A remote client would send a [`Job`] to a server that holds the
//!   [`Cakwe`]; it would not construct one.
//! * [`Error`] is local to the orchestrator and is not a wire type. A remote
//!   client maps the server's failure to its own error.
//!
//! [`Cakwe::run_with`] receives guest output chunks during a step. The
//! [`RunOptions`] value selects the callbacks and the progress sink. The
//! captured [`StepResult`] stays unchanged.
//! The step callback receives one [`FinishedStep`] value per step.
//! The value carries the measured [`StepReport`] for that step.
//! Before [`BootEvent::Started`], the progress sink receives volume and
//! snapshot preparation events. Each finished volume or snapshot event
//! carries the elapsed time and completion state.
//! The boot callback receives [`BootEvent::Started`] before boot work and
//! [`BootEvent::Report`] with the final [`BootReport`] on success, failure,
//! and cancel.
//! A completed run carries the boot report in [`Outcome::boot_report`].
//! The [`JobReport::time_taken`] value keeps its meaning: the `root`,
//! `monitor`, `mounts`, and `network` boot phases also count in job time,
//! and the `disk`, `vm`, and `guest` phases do not.
//! Cancellation can still arrive as a new method later.
//!
//! # Example
//!
//! ```no_run
//! use cakwe_core::{CakweBuilder, Job, Step, StoreSource};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let manager = CakweBuilder::new().prepare(
//!     StoreSource::Directory("/var/lib/cakwe/objects".into()),
//!     "/var/lib/cakwe/cache",
//!     "/path/to/cakwe-agent",
//! )?;
//! let mut step = Step::new("/bin/sh");
//! step = step.arg("-c");
//! step = step.arg("echo hello from the guest");
//! let mut job = Job::new("alpine:3.20");
//! job = job.step(step);
//!
//! let outcome = manager.run(&job).await?;
//! for step in &outcome.steps {
//!     println!("{} -> {}", step.result.program, step.result.code);
//! }
//! # Ok(())
//! # }
//! ```
//!
//! Step failures are part of the [`Outcome`]. Only setup failures (image,
//! disk, VM) are returned as [`Error`].

mod admission;
mod cache_temp;
mod disk;
mod disk_space;
mod error;
mod host;
mod image;
mod job;
mod manager;
mod monitoring;
mod resource;
mod store;

pub use admission::{AdmissionMode, AdmissionPolicy, CancelToken, QueuedNotice, QueuedReason};
pub use cache_temp::{
    CACHE_TEMP_EXPORT_PREFIX, CACHE_TEMP_PREFIXES, CACHE_TEMP_SESSION_PREFIX,
    CACHE_TEMP_SNAPSHOT_PREFIX, CACHE_TEMP_VOLUME_PREFIX, is_cache_temp_name,
};
pub use cakwe_platform::{
    Architecture, Binfmt, Error as WorkloadError, Execution, Os, Platform, PlatformError,
};
pub use cakwe_progress::{Progress, ProgressEvent, ProgressSink};
pub use cakwe_vm::{VmError, VmState, WorkerError, is_worker, worker_main};
pub use disk::cakwe_ext4;
pub use disk::{
    CachedDisk, DiskBuilder, DiskCache, DiskError, ExportError, Exported, Ext4Disk, Ext4Error,
    Ext4Image, GROUP_ALIGN, JobDisk, LayerPlan, MIN_IMAGE_SIZE, OciError, OciLayers,
    PLAN_SLACK_MIN, PreparedLayers, Qcow2Error, QcowImage, RootError, SizeError, SnapshotError,
    StoredDisk, convert, create_job, extract_tar_to_dir, file_layer, plan_size, qcow2_size,
    spool_dir, spool_dir_with_progress,
};
pub use disk_space::available_space;
pub use error::{Error, GuestError, HostError, InputError, ResourceError, Result};
pub use host::HostInfo;
pub use image::PullError as ImageError;
pub use image::{
    DEFAULT_LAYER_DOWNLOADS_IN_FLIGHT, DEFAULT_PARTS_PER_LAYER, ImageBuilder, ImageConfig,
    ImageMetadata, ImageSource, LayerDedup, LayerMetadata, MediaType, OciDistributionError,
    PulledImage, Reference, RegistryAuth, ResolveError, ResolvedImage, Resolver,
};
pub use job::{
    FinishedStep, Job, Outcome, OutputStream, Resources, SnapshotMount, StartedStep, Step,
    StepOutputChunk, StepResult, VolumeMount,
};
pub use manager::{
    AsyncVmSession, Cakwe, CakweBuilder, INTERRUPT_CONFIRM_WINDOW, InterruptAction,
    InterruptSignal, InterruptStage, PullOptions, RunOptions, StoreSource, VmSession,
};
pub use monitoring::{
    BootEvent, BootNameError, BootOutcome, BootPhase, BootPhaseReport, BootReport, CgroupSnapshot,
    CpuSnapshot, DiskSnapshot, GuestSnapshot, HostDiskUsage, JobReport, MountSnapshot,
    MountStepReport, MountUsage, NetInterfaceSnapshot, StepReport, VmAllocation, VmMonitorSample,
};
pub use object_store::Error as ObjectStoreError;
pub use resource::{
    BaseDisk, DEFAULT_VOLUME_SIZE, ExportedVolume, Image, ImageId, ObjectSweep, RemovedImages,
    Stats, VmId, VmStatus, Volume, VolumeName,
};
pub use serde_json::Error as JsonError;
pub use store::object_store;
pub use store::{Digest, DigestError, Reader, Store, StoreError, StreamOperation, Writer};
pub use tokio::task::JoinError;
