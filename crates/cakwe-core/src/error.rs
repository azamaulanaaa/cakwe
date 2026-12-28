//! Errors from job orchestration.
//!
//! [`Error`] groups a failure by cause. Match the group first. Then match
//! the detail enum when the caller needs the exact failure. The group
//! enums are `#[non_exhaustive]`, so a new failure in one area adds no
//! variant to the other areas. The stage errors are [`crate::DiskError`],
//! [`crate::ImageError`], [`crate::StoreError`], and [`crate::VmError`].
//! Callers read a stage error detail through `Display`.
//! Callers reach the source error through `source`. A guest message
//! states a fix when the reader can act on a specific remedy. The
//! message then ends with a period.
//!
//! This is the orchestrator's error and stays in the process that runs the
//! VM. It is not a wire type. A remote client maps the server's failure to
//! its own error rather than transmitting these variants.
//!
//! Shared validation text stays identical across layers.
//! A dependency direction can forbid one layer from reusing another.
//! Each layer then keeps the identical text.
//! Each layer pins the text with an exact-string test.
//! Change the shared text in all layers at the same time.

use std::path::PathBuf;

use crate::resource::{ImageId, VmId, VolumeName};

/// An error while preparing or running a job.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The caller input is not valid.
    #[error(transparent)]
    Input(#[from] InputError),
    /// A resource is missing, busy, or has a different shape.
    #[error(transparent)]
    Resource(#[from] ResourceError),
    /// A host stage failed.
    #[error(transparent)]
    Host(#[from] HostError),
    /// The guest command failed.
    #[error(transparent)]
    Guest(#[from] GuestError),
    /// The VM session stopped.
    #[error("the VM session stopped")]
    SessionStopped,
    /// The caller cancelled the job before it finished.
    ///
    /// The job stops at the next cancellation check. The job kills the
    /// running guest step. The job stops the session. The job saves the
    /// volume changes.
    #[error("the caller cancelled the job")]
    Cancelled,
}

/// Invalid caller input.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum InputError {
    /// The job has no image reference.
    #[error(
        "the job image reference is empty or contains only whitespace. Set `image` to an image reference."
    )]
    MissingImage,
    /// The text is not a 64-character hex image id.
    #[error("`{0}` is not a 64-character hex image id. Pass the 64-character hex image id.")]
    InvalidImageId(String),
    /// The text is not a valid volume name.
    #[error(
        "`{0}` is not a valid volume name. Use 1 to 180 letters, digits, `-`, `_`, `.`, or `:`."
    )]
    InvalidVolumeName(String),
    /// The mount path is not valid.
    #[error(
        "`{0}` is not a valid mount path. Use an absolute path of letters, digits, `/`, `.`, `-`, `_`, or `:`."
    )]
    InvalidMountPath(String),
    /// The environment variable name is not valid.
    #[error(
        "`{0}` is not a valid environment variable name. Use ASCII letters, digits, or `_`, and start the name with a letter or `_`."
    )]
    InvalidEnvironmentVariableName(String),
    /// The environment variable value contains a NUL byte.
    #[error(
        "the environment variable `{name}` has a value with a NUL byte. Remove the NUL byte from the value."
    )]
    InvalidEnvironmentVariableValue {
        /// The environment variable name.
        name: String,
    },
    /// A step mounts a volume that the VM did not attach.
    #[error(
        "the volume `{volume}` is not attached to VM `{vm}`. Attach the volume to the VM before the job mounts it."
    )]
    VolumeNotAttached {
        /// The volume name.
        volume: VolumeName,
        /// The VM that does not have the volume.
        vm: VmId,
    },
    /// A VM has more volumes than the virtio device names allow.
    #[error(
        "the job requests {0} volumes, but the virtio block device names allow at most 25. Reduce the number of volumes to at most 25."
    )]
    TooManyVolumes(usize),
    /// A volume index does not map to a virtio device name.
    #[error(
        "the volume index {0} is outside the virtio block device name range. Reduce the number of volumes in the job."
    )]
    DeviceIdOverflow(usize),
    /// The job stream holds data for an unknown snapshot id.
    #[error(
        "the job stream holds data for the unknown snapshot id `{0}`. Send data only for snapshot ids in the job."
    )]
    UnknownSnapshotId(String),
    /// The job stream has no data for one snapshot id.
    #[error(
        "the job stream has no data for the snapshot id `{0}`. Send the snapshot data for each snapshot in the job."
    )]
    MissingSnapshotId(String),
    /// The text is not a base disk key.
    #[error("`{0}` is not a base disk key. Use the 64 hex characters from `cakwe cache ls`.")]
    InvalidBaseDiskKey(String),
    /// The workload platform is not valid or is not supported.
    #[error(transparent)]
    Platform(#[from] cakwe_platform::Error),
    /// The host has no static qemu-user binary for the workload architecture.
    #[error(
        "the platform `{platform}` needs a static qemu-user binary for `{target}`. Set `CAKWE_QEMU_<TARGET>_BIN` or `CAKWE_QEMU_BIN`, or install `qemu-{target}-static`."
    )]
    MissingEmulator {
        /// The requested platform.
        platform: String,
        /// The qemu target name.
        target: String,
    },
    /// The admission policy has an invalid value.
    #[error("the admission policy is not valid. {0}")]
    InvalidAdmissionPolicy(String),
    /// The qemu-user binary is not usable.
    #[error(
        "the qemu-user binary `{path}` is not valid: {reason}. Install a valid qemu-user binary."
    )]
    InvalidEmulator {
        /// The host path.
        path: String,
        /// Why the file cannot be used.
        reason: String,
    },
    /// The guest agent file is not usable.
    #[error(
        "the agent binary `{path}` is not valid: {reason}. Pass a non-empty static guest agent file to `CakweBuilder::prepare`."
    )]
    InvalidAgent {
        /// The host path.
        path: String,
        /// Why the file cannot be used.
        reason: String,
    },
}

/// A missing, busy, or mismatched resource.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ResourceError {
    /// The image is not in the local index.
    #[error("the image `{0}` is not in the local index. Pull the image first.")]
    ImageNotFound(ImageId),
    /// The volume does not exist.
    #[error("the volume `{0}` does not exist. Create the volume first.")]
    VolumeNotFound(VolumeName),
    /// The volume already exists.
    #[error("the volume `{0}` already exists. Remove the volume first, or use a different name.")]
    VolumeExists(VolumeName),
    /// The volume is locked.
    #[error(
        "a session holds a lock on the volume `{0}`. Stop the session, or wait for the session to finish."
    )]
    VolumeBusy(VolumeName),
    /// The volume lock stayed held for the full wait bound.
    #[error(
        "the volume `{volume}` stayed locked for {wait_seconds} seconds. Check for a stuck session or task."
    )]
    VolumeLockTimeout {
        /// The volume name.
        volume: VolumeName,
        /// The wait bound in seconds.
        wait_seconds: u64,
    },
    /// Two mounts request different sizes for one volume.
    #[error(
        "the volume `{volume}` is requested with size {first} bytes and size {second} bytes. Use one size for each volume."
    )]
    VolumeSizeConflict {
        /// The volume name.
        volume: VolumeName,
        /// The first requested size.
        first: u64,
        /// The other requested size.
        second: u64,
    },
    /// The stored volume has a different size than the job requests.
    #[error(
        "the volume `{volume}` has size {actual} bytes, but the job requests {wanted} bytes. Remove the volume, or set the job size to {actual} bytes."
    )]
    VolumeSizeMismatch {
        /// The volume name.
        volume: VolumeName,
        /// The size that the job requests.
        wanted: u64,
        /// The size of the stored volume.
        actual: u64,
    },
    /// The base disk is not in the cache.
    #[error("the base disk `{0}` is not in the cache. Pull the image to build the base disk.")]
    BaseDiskNotFound(String),
    /// An indexed image uses the base disk.
    #[error("the base disk `{key}` belongs to the image `{reference}`. Remove the image first.")]
    BaseDiskInUse {
        /// The base disk key.
        key: String,
        /// The image reference.
        reference: String,
    },
    /// The job resources exceed the host budget.
    #[error(
        "the job requests {vcpus} vcpus and {memory_mib} MiB. The host budget is {budget_vcpus} vcpus and {budget_memory_mib} MiB. Reduce the job resources."
    )]
    ResourcesExceedHost {
        /// The requested vCPU count.
        vcpus: u32,
        /// The requested memory in MiB.
        memory_mib: u32,
        /// The host vCPU budget.
        budget_vcpus: u32,
        /// The host memory budget in MiB.
        budget_memory_mib: u32,
    },
    /// The available resources do not fit the job now.
    #[error(
        "the job requests {vcpus} vcpus and {memory_mib} MiB. The available budget is {available_vcpus} vcpus and {available_memory_mib} MiB. Wait for a running job to finish."
    )]
    InsufficientResources {
        /// The requested vCPU count.
        vcpus: u32,
        /// The requested memory in MiB.
        memory_mib: u32,
        /// The available vCPU count.
        available_vcpus: u32,
        /// The available memory in MiB.
        available_memory_mib: u32,
    },
    /// The concurrent job limit stops the job now.
    #[error(
        "the host runs {max_concurrent_jobs} jobs. The concurrent job limit is {max_concurrent_jobs}. Wait for a running job to finish."
    )]
    TooManyRunningJobs {
        /// The concurrent job limit.
        max_concurrent_jobs: usize,
    },
    /// The job queue is full.
    #[error(
        "the job queue holds {max_queued_jobs} waiting jobs. The queue limit is {max_queued_jobs}. Wait for a running job to finish."
    )]
    JobQueueFull {
        /// The queue limit.
        max_queued_jobs: usize,
    },
}

/// A failure in a host stage.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HostError {
    /// The image could not be resolved or pulled.
    #[error("the image stage returned an error: {0}")]
    Image(#[from] crate::image::PullError),
    /// A disk could not be built.
    #[error("the disk stage returned an error: {0}")]
    Disk(#[from] crate::disk::DiskError),
    /// The VM could not be controlled.
    #[error("the VM stage returned an error: {0}")]
    Vm(#[from] cakwe_vm::VmError),
    /// The VM did not start. The error carries the guest console tail.
    #[error("the VM did not start: {source}. The guest console tail follows. {console_tail}")]
    VmStart {
        /// The underlying VM failure.
        #[source]
        source: cakwe_vm::VmError,
        /// The tail of the guest console log.
        console_tail: String,
    },
    /// The object store failed.
    #[error("the object store returned an error: {0}")]
    StoreObject(#[from] crate::store::StoreError),
    /// A digest operation failed.
    #[error("the object store returned an error: {0}")]
    StoreDigest(#[from] crate::store::DigestError),
    /// The local object store could not be created.
    #[error("the object store returned an error: {0}")]
    ObjectStore(#[from] object_store::Error),
    /// An image record could not be read or written.
    #[error("the image record is not valid JSON: {0}")]
    RecordJson(#[source] serde_json::Error),
    /// A stored image manifest is not valid JSON.
    #[error("the stored image manifest is not valid JSON: {0}")]
    ManifestJson(#[source] serde_json::Error),
    /// A local file operation failed.
    #[error("the manager could not read or write a local file: {0}")]
    Io(#[from] std::io::Error),
    /// The cache filesystem has less free space than the job upper disk needs.
    #[error(
        "the cache filesystem `{path}` has {available_bytes} bytes available, but the upper disk needs {required_bytes} bytes"
    )]
    InsufficientDiskSpace {
        /// The cache directory path.
        path: PathBuf,
        /// The upper disk size in bytes.
        required_bytes: u64,
        /// The bytes available on the cache filesystem.
        available_bytes: u64,
    },
    /// A worker task failed.
    #[error("a worker task stopped with an error: {0}")]
    Join(#[source] tokio::task::JoinError),
    /// The runtime could not be created.
    #[error("the manager could not create the Tokio runtime: {0}")]
    Runtime(#[source] std::io::Error),
    /// A step output reader thread panicked.
    #[error("the step output reader thread stopped before it finished")]
    ReaderPanicked,
}

/// A failure in the guest.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum GuestError {
    /// The guest did not start the injected agent.
    #[error(
        "the guest did not start the cakwe agent `{program}` for the disk `{disk}`: {source}. Build the base image again with this cakwe version."
    )]
    AgentNotStarted {
        /// The volume name or the snapshot mount path.
        disk: String,
        /// The agent path that the guest did not start.
        program: String,
        /// The underlying VM failure.
        #[source]
        source: cakwe_vm::VmError,
    },
    /// The guest could not mount a volume.
    #[error(
        "the guest could not mount the volume `{volume}` at `{path}` (exit code {code}): {detail}"
    )]
    VolumeMount {
        /// The volume name.
        volume: VolumeName,
        /// The path inside the guest.
        path: String,
        /// The guest exit code.
        code: i32,
        /// The captured standard error, trimmed.
        detail: String,
    },
    /// The guest could not unmount a volume.
    #[error(
        "the guest could not unmount the volume `{volume}` from `{path}` (exit code {code}): {detail}"
    )]
    VolumeUnmount {
        /// The volume name.
        volume: VolumeName,
        /// The path inside the guest.
        path: String,
        /// The guest exit code.
        code: i32,
        /// The captured standard error, trimmed.
        detail: String,
    },
    /// A volume could not be saved.
    #[error("the manager could not save the volume `{volume}`: {source}")]
    VolumeSave {
        /// The volume name.
        volume: VolumeName,
        /// The disk error.
        #[source]
        source: crate::disk::DiskError,
    },
    /// A volume could not be exported to a directory.
    #[error("the manager could not export the volume `{volume}`: {source}")]
    VolumeExport {
        /// The volume name.
        volume: VolumeName,
        /// The disk error.
        #[source]
        source: crate::disk::DiskError,
    },
    /// The snapshot spool file does not exist.
    #[error("the snapshot spool file `{0}` does not exist")]
    SnapshotSpoolNotFound(PathBuf),
    /// The guest could not mount a snapshot.
    #[error("the guest could not mount the snapshot at `{path}` (exit code {code}): {detail}")]
    SnapshotMount {
        /// The path inside the guest.
        path: String,
        /// The guest exit code.
        code: i32,
        /// The captured standard error, trimmed.
        detail: String,
    },
    /// The guest could not unmount a snapshot.
    #[error("the guest could not unmount the snapshot from `{path}` (exit code {code}): {detail}")]
    SnapshotUnmount {
        /// The path inside the guest.
        path: String,
        /// The guest exit code.
        code: i32,
        /// The captured standard error, trimmed.
        detail: String,
    },
    /// The guest could not register the qemu-user interpreter.
    #[error(
        "the guest could not register the qemu-{target} binfmt interpreter (exit code {code}): {detail}"
    )]
    BinfmtRegister {
        /// The qemu target name.
        target: String,
        /// The guest exit code.
        code: i32,
        /// The captured standard error, trimmed.
        detail: String,
    },
    /// The guest could not compose the root filesystem.
    #[error("the guest could not compose the root filesystem (exit code {code}): {detail}")]
    RootCompose {
        /// The guest exit code.
        code: i32,
        /// The captured standard error, trimmed.
        detail: String,
    },
    /// The guest agent returned output that is not valid JSON.
    #[error("the guest monitor snapshot is not valid: {0}")]
    MonitorSnapshot(#[source] serde_json::Error),
    /// The guest agent exited with an error code.
    #[error("the guest monitor snapshot failed. The agent exited with code {code}: {detail}")]
    MonitorSnapshotExit {
        /// The agent exit code.
        code: i32,
        /// The captured standard error, trimmed.
        detail: String,
    },
}

impl From<crate::image::PullError> for Error {
    fn from(error: crate::image::PullError) -> Self {
        Self::Host(HostError::Image(error))
    }
}

impl From<cakwe_platform::Error> for Error {
    fn from(error: cakwe_platform::Error) -> Self {
        Self::Input(InputError::Platform(error))
    }
}

impl From<crate::disk::DiskError> for Error {
    fn from(error: crate::disk::DiskError) -> Self {
        Self::Host(HostError::Disk(error))
    }
}

impl From<crate::disk::SnapshotError> for Error {
    fn from(error: crate::disk::SnapshotError) -> Self {
        Self::Host(HostError::Disk(crate::disk::DiskError::Snapshot(error)))
    }
}

impl From<crate::disk::ExportError> for Error {
    fn from(error: crate::disk::ExportError) -> Self {
        Self::Host(HostError::Disk(crate::disk::DiskError::Export(error)))
    }
}

impl From<crate::disk::OciError> for Error {
    fn from(error: crate::disk::OciError) -> Self {
        Self::Host(HostError::Disk(crate::disk::DiskError::Oci(error)))
    }
}

impl From<crate::disk::RootError> for Error {
    fn from(error: crate::disk::RootError) -> Self {
        Self::Host(HostError::Disk(crate::disk::DiskError::Root(error)))
    }
}

impl From<crate::disk::Qcow2Error> for Error {
    fn from(error: crate::disk::Qcow2Error) -> Self {
        Self::Host(HostError::Disk(error.into()))
    }
}

impl From<cakwe_vm::VmError> for Error {
    fn from(error: cakwe_vm::VmError) -> Self {
        Self::Host(HostError::Vm(error))
    }
}

impl From<crate::store::StoreError> for Error {
    fn from(error: crate::store::StoreError) -> Self {
        Self::Host(HostError::StoreObject(error))
    }
}

impl From<crate::store::DigestError> for Error {
    fn from(error: crate::store::DigestError) -> Self {
        Self::Host(HostError::StoreDigest(error))
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Host(HostError::Io(error))
    }
}

impl From<tokio::task::JoinError> for Error {
    fn from(error: tokio::task::JoinError) -> Self {
        Self::Host(HostError::Join(error))
    }
}

/// The result type for this crate.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{Error, GuestError, HostError, InputError, ResourceError};
    use crate::resource::{ImageId, VmId, VolumeName};

    /// Build one JSON error.
    fn json_error() -> std::result::Result<serde_json::Error, Box<dyn std::error::Error>> {
        serde_json::from_str::<serde_json::Value>("{")
            .err()
            .ok_or("the json parse must fail".into())
    }

    /// Build one join error.
    fn join_error() -> std::result::Result<tokio::task::JoinError, Box<dyn std::error::Error>> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime
            .block_on(async {
                let task = tokio::spawn(async {
                    std::future::pending::<()>().await;
                });
                task.abort();
                task.await
            })
            .err()
            .ok_or("the task join must fail".into())
    }

    /// Build one disk error.
    fn disk_error() -> std::result::Result<crate::disk::DiskError, Box<dyn std::error::Error>> {
        match crate::disk::file_layer("relative", 0o644, b"") {
            Err(error) => Ok(error.into()),
            Ok(_) => Err("the layer path must fail".into()),
        }
    }

    /// Build one VM error.
    fn vm_error() -> std::result::Result<cakwe_vm::VmError, Box<dyn std::error::Error>> {
        let builder = cakwe_vm::VmBuilder::new().vcpus(0);
        builder
            .build(
                "/missing/job.qcow2",
                cakwe_vm::Control::unix_socket("/tmp/cakwe.sock"),
                "/missing/cakwe-agent",
            )
            .map_err(cakwe_vm::VmError::from)
            .err()
            .ok_or_else(|| "the vm config must fail".into())
    }

    /// Build one image error.
    fn image_error() -> std::result::Result<crate::image::PullError, Box<dyn std::error::Error>> {
        let error = crate::image::ImageSource::parse(" ", crate::Platform::guest())
            .err()
            .ok_or_else(|| -> Box<dyn std::error::Error> {
                "the reference parse must fail".into()
            })?;
        Ok(error.into())
    }

    /// Build one store error.
    fn store_error() -> crate::store::StoreError {
        crate::store::StoreError::NotFound {
            key: "key".to_owned(),
        }
    }

    /// Build one digest error.
    /// Build one object store error.
    fn object_store_error() -> std::result::Result<object_store::Error, Box<dyn std::error::Error>>
    {
        let directory = tempfile::tempdir()?;
        let file = directory.path().join("plain-file");
        std::fs::write(&file, b"x")?;
        let prefix = file.join("objects");
        object_store::local::LocalFileSystem::new_with_prefix(&prefix)
            .err()
            .ok_or_else(|| "the local store creation must fail".into())
    }

    fn digest_error() -> std::result::Result<crate::store::DigestError, Box<dyn std::error::Error>>
    {
        crate::store::Digest::parse("bad")
            .err()
            .ok_or("the digest must fail".into())
    }

    /// Return one instance of every error variant.
    fn all_errors() -> std::result::Result<Vec<Error>, Box<dyn std::error::Error>> {
        let volume: VolumeName = "cache".parse()?;
        let json = json_error()?;

        Ok(vec![
            InputError::MissingImage.into(),
            InputError::InvalidImageId("bad".to_owned()).into(),
            InputError::InvalidVolumeName("bad name".to_owned()).into(),
            InputError::InvalidMountPath("relative".to_owned()).into(),
            InputError::InvalidEnvironmentVariableName("1FOO".to_owned()).into(),
            InputError::InvalidEnvironmentVariableValue {
                name: "FOO".to_owned(),
            }
            .into(),
            InputError::VolumeNotAttached {
                volume: volume.clone(),
                vm: VmId::next(),
            }
            .into(),
            InputError::TooManyVolumes(26).into(),
            InputError::DeviceIdOverflow(26).into(),
            InputError::UnknownSnapshotId("snapshot-9".to_owned()).into(),
            InputError::MissingSnapshotId("snapshot-0".to_owned()).into(),
            InputError::InvalidBaseDiskKey("bad".to_owned()).into(),
            cakwe_platform::Error::UnsupportedPlatform {
                text: "windows/amd64".to_owned(),
            }
            .into(),
            InputError::MissingEmulator {
                platform: "linux/arm64".to_owned(),
                target: "aarch64".to_owned(),
            }
            .into(),
            InputError::InvalidEmulator {
                path: "/usr/bin/qemu-aarch64-static".to_owned(),
                reason: "the file is not an ELF binary".to_owned(),
            }
            .into(),
            InputError::InvalidAdmissionPolicy(
                "Set `max_vcpus` to a value greater than zero.".to_owned(),
            )
            .into(),
            InputError::InvalidAgent {
                path: "/missing/cakwe-agent".to_owned(),
                reason: "the file is empty".to_owned(),
            }
            .into(),
            ResourceError::ImageNotFound(ImageId::new("0".repeat(64))).into(),
            ResourceError::VolumeNotFound(volume.clone()).into(),
            ResourceError::VolumeExists(volume.clone()).into(),
            ResourceError::VolumeBusy(volume.clone()).into(),
            ResourceError::VolumeLockTimeout {
                volume: volume.clone(),
                wait_seconds: 600,
            }
            .into(),
            ResourceError::VolumeSizeConflict {
                volume: volume.clone(),
                first: crate::disk::MIN_IMAGE_SIZE,
                second: 2 * crate::disk::MIN_IMAGE_SIZE,
            }
            .into(),
            ResourceError::VolumeSizeMismatch {
                volume: volume.clone(),
                wanted: crate::disk::MIN_IMAGE_SIZE,
                actual: 2 * crate::disk::MIN_IMAGE_SIZE,
            }
            .into(),
            ResourceError::BaseDiskNotFound("a".repeat(64)).into(),
            ResourceError::BaseDiskInUse {
                key: "a".repeat(64),
                reference: "docker.io/library/alpine:3.22".to_owned(),
            }
            .into(),
            ResourceError::ResourcesExceedHost {
                vcpus: 12,
                memory_mib: 8192,
                budget_vcpus: 4,
                budget_memory_mib: 6144,
            }
            .into(),
            ResourceError::InsufficientResources {
                vcpus: 4,
                memory_mib: 4096,
                available_vcpus: 2,
                available_memory_mib: 2048,
            }
            .into(),
            ResourceError::TooManyRunningJobs {
                max_concurrent_jobs: 1,
            }
            .into(),
            ResourceError::JobQueueFull { max_queued_jobs: 2 }.into(),
            HostError::Image(image_error()?).into(),
            HostError::Disk(disk_error()?).into(),
            HostError::Vm(vm_error()?).into(),
            HostError::VmStart {
                source: vm_error()?,
                console_tail: "guest line".to_owned(),
            }
            .into(),
            HostError::StoreObject(store_error()).into(),
            HostError::StoreDigest(digest_error()?).into(),
            HostError::ObjectStore(object_store_error()?).into(),
            HostError::RecordJson(json).into(),
            HostError::ManifestJson(json_error()?).into(),
            HostError::Io(std::io::Error::other("test failure")).into(),
            HostError::InsufficientDiskSpace {
                path: PathBuf::from("/cache"),
                required_bytes: 4096,
                available_bytes: 1024,
            }
            .into(),
            HostError::Join(join_error()?).into(),
            HostError::Runtime(std::io::Error::other("test failure")).into(),
            HostError::ReaderPanicked.into(),
            GuestError::AgentNotStarted {
                disk: "cache".to_owned(),
                program: "/.cakwe/agent".to_owned(),
                source: vm_error()?,
            }
            .into(),
            GuestError::VolumeMount {
                volume: volume.clone(),
                path: "/cache".to_owned(),
                code: 1,
                detail: "test failure".to_owned(),
            }
            .into(),
            GuestError::VolumeUnmount {
                volume: volume.clone(),
                path: "/cache".to_owned(),
                code: 1,
                detail: "test failure".to_owned(),
            }
            .into(),
            GuestError::VolumeSave {
                volume: volume.clone(),
                source: disk_error()?,
            }
            .into(),
            GuestError::VolumeExport {
                volume: volume.clone(),
                source: disk_error()?,
            }
            .into(),
            GuestError::SnapshotSpoolNotFound(std::path::PathBuf::from("/tmp/snapshot.tar")).into(),
            GuestError::SnapshotMount {
                path: "/data".to_owned(),
                code: 1,
                detail: "test failure".to_owned(),
            }
            .into(),
            GuestError::SnapshotUnmount {
                path: "/data".to_owned(),
                code: 1,
                detail: "test failure".to_owned(),
            }
            .into(),
            GuestError::BinfmtRegister {
                target: "aarch64".to_owned(),
                code: 1,
                detail: "test failure".to_owned(),
            }
            .into(),
            GuestError::RootCompose {
                code: 1,
                detail: "test failure".to_owned(),
            }
            .into(),
            GuestError::MonitorSnapshot(json_error()?).into(),
            GuestError::MonitorSnapshotExit {
                code: 2,
                detail: "test failure".to_owned(),
            }
            .into(),
            Error::SessionStopped,
            Error::Cancelled,
        ])
    }

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<Error>();
    }

    #[test]
    fn per_group_variant_counts() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let errors = all_errors()?;
        let inputs = errors
            .iter()
            .filter(|error| matches!(error, Error::Input(_)))
            .count();
        let resources = errors
            .iter()
            .filter(|error| matches!(error, Error::Resource(_)))
            .count();
        let hosts = errors
            .iter()
            .filter(|error| matches!(error, Error::Host(_)))
            .count();
        let guests = errors
            .iter()
            .filter(|error| matches!(error, Error::Guest(_)))
            .count();
        assert_eq!(inputs, 17);
        assert_eq!(resources, 13);
        assert_eq!(hosts, 14);
        assert_eq!(guests, 12);
        assert_eq!(errors.len(), 58);
        Ok(())
    }

    #[test]
    fn group_messages_end_with_the_group_period_form()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        for error in all_errors()? {
            let message = error.to_string();
            match &error {
                Error::Input(_) | Error::Resource(_) => {
                    assert!(
                        message.ends_with('.'),
                        "the input and resource messages end with a period: {message}"
                    );
                }
                Error::Guest(GuestError::AgentNotStarted { .. }) => {
                    // The module doc documents this exception. A guest
                    // fix for a specific remedy ends with a period.
                    assert!(
                        message.ends_with('.'),
                        "the agent message ends with its fix sentence: {message}"
                    );
                }
                Error::Host(_) | Error::Guest(_) | Error::SessionStopped | Error::Cancelled => {
                    assert!(
                        !message.ends_with('.'),
                        "the host and guest messages carry no trailing period: {message}"
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn reworded_messages_state_one_fix() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let volume: VolumeName = "cache".parse()?;
        assert_eq!(
            ResourceError::VolumeNotFound(volume.clone()).to_string(),
            "the volume `cache` does not exist. Create the volume first."
        );
        assert_eq!(
            ResourceError::VolumeExists(volume.clone()).to_string(),
            "the volume `cache` already exists. Remove the volume first, or use a different name."
        );
        assert_eq!(
            ResourceError::VolumeBusy(volume.clone()).to_string(),
            "a session holds a lock on the volume `cache`. Stop the session, or wait for the session to finish."
        );
        assert_eq!(
            ResourceError::VolumeLockTimeout {
                volume: volume.clone(),
                wait_seconds: 600,
            }
            .to_string(),
            "the volume `cache` stayed locked for 600 seconds. Check for a stuck session or task."
        );
        assert_eq!(
            ResourceError::BaseDiskNotFound("a".repeat(64)).to_string(),
            format!(
                "the base disk `{}` is not in the cache. Pull the image to build the base disk.",
                "a".repeat(64)
            )
        );
        assert_eq!(
            GuestError::SnapshotSpoolNotFound(std::path::PathBuf::from("/tmp/snapshot.tar"))
                .to_string(),
            "the snapshot spool file `/tmp/snapshot.tar` does not exist"
        );
        assert_eq!(
            GuestError::RootCompose {
                code: 1,
                detail: "test failure".to_owned(),
            }
            .to_string(),
            "the guest could not compose the root filesystem (exit code 1): test failure"
        );
        assert_eq!(
            ResourceError::InsufficientResources {
                vcpus: 4,
                memory_mib: 4096,
                available_vcpus: 2,
                available_memory_mib: 2048,
            }
            .to_string(),
            "the job requests 4 vcpus and 4096 MiB. The available budget is 2 vcpus and 2048 MiB. \
             Wait for a running job to finish."
        );
        assert_eq!(
            ResourceError::JobQueueFull { max_queued_jobs: 2 }.to_string(),
            "the job queue holds 2 waiting jobs. The queue limit is 2. \
             Wait for a running job to finish."
        );
        assert_eq!(
            HostError::InsufficientDiskSpace {
                path: PathBuf::from("/cache"),
                required_bytes: 4096,
                available_bytes: 1024,
            }
            .to_string(),
            "the cache filesystem `/cache` has 1024 bytes available, \
             but the upper disk needs 4096 bytes"
        );
        let agent = GuestError::AgentNotStarted {
            disk: "cache".to_owned(),
            program: "/.cakwe/agent".to_owned(),
            source: vm_error()?,
        }
        .to_string();
        assert!(
            agent.ends_with("Build the base image again with this cakwe version."),
            "the agent message ends with its fix sentence: {agent}"
        );
        let monitor = GuestError::MonitorSnapshot(json_error()?).to_string();
        assert!(
            monitor.starts_with("the guest monitor snapshot is not valid: "),
            "the monitor message keeps the source as colon detail: {monitor}"
        );
        Ok(())
    }

    #[test]
    fn object_store_error_keeps_its_source() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let source = object_store_error()?;
        let error = Error::from(HostError::ObjectStore(source));
        assert!(matches!(&error, Error::Host(HostError::ObjectStore(_))));
        assert!(
            std::error::Error::source(&error).is_some(),
            "the error must keep the object store error as the source"
        );
        Ok(())
    }

    #[test]
    fn messages_have_no_semicolon() -> std::result::Result<(), Box<dyn std::error::Error>> {
        for error in all_errors()? {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
        }
        Ok(())
    }

    #[test]
    fn messages_state_the_fix() {
        assert_eq!(
            InputError::InvalidMountPath("relative".to_owned()).to_string(),
            "`relative` is not a valid mount path. \
             Use an absolute path of letters, digits, `/`, `.`, `-`, `_`, or `:`."
        );
        assert_eq!(
            InputError::InvalidVolumeName("bad name".to_owned()).to_string(),
            "`bad name` is not a valid volume name. \
             Use 1 to 180 letters, digits, `-`, `_`, `.`, or `:`."
        );
        assert_eq!(
            InputError::InvalidEnvironmentVariableValue {
                name: "FOO".to_owned(),
            }
            .to_string(),
            "the environment variable `FOO` has a value with a NUL byte. \
             Remove the NUL byte from the value."
        );
        assert_eq!(
            InputError::InvalidEnvironmentVariableName("1FOO".to_owned()).to_string(),
            "`1FOO` is not a valid environment variable name. \
             Use ASCII letters, digits, or `_`, and start the name with a letter or `_`."
        );
        assert_eq!(
            InputError::UnknownSnapshotId("snapshot-9".to_owned()).to_string(),
            "the job stream holds data for the unknown snapshot id `snapshot-9`. \
             Send data only for snapshot ids in the job."
        );
        assert_eq!(
            InputError::MissingSnapshotId("snapshot-0".to_owned()).to_string(),
            "the job stream has no data for the snapshot id `snapshot-0`. \
             Send the snapshot data for each snapshot in the job."
        );
        assert_eq!(
            InputError::InvalidImageId("bad".to_owned()).to_string(),
            "`bad` is not a 64-character hex image id. Pass the 64-character hex image id."
        );
        assert_eq!(
            InputError::TooManyVolumes(26).to_string(),
            "the job requests 26 volumes, but the virtio block device names allow at most 25. \
             Reduce the number of volumes to at most 25."
        );
        assert_eq!(
            InputError::DeviceIdOverflow(26).to_string(),
            "the volume index 26 is outside the virtio block device name range. \
             Reduce the number of volumes in the job."
        );
        assert_eq!(
            InputError::InvalidAgent {
                path: "/missing/cakwe-agent".to_owned(),
                reason: "the file is empty".to_owned(),
            }
            .to_string(),
            "the agent binary `/missing/cakwe-agent` is not valid: the file is empty. \
             Pass a non-empty static guest agent file to `CakweBuilder::prepare`."
        );
    }

    #[test]
    fn remaining_messages_state_the_fix() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let volume: VolumeName = "cache".parse()?;
        let vm = VmId::next();
        let cases = [
            (
                ResourceError::ResourcesExceedHost {
                    vcpus: 12,
                    memory_mib: 8192,
                    budget_vcpus: 4,
                    budget_memory_mib: 6144,
                }
                .to_string(),
                "the job requests 12 vcpus and 8192 MiB. The host budget is 4 vcpus and 6144 MiB. Reduce the job resources.".to_owned(),
            ),
            (
                ResourceError::TooManyRunningJobs {
                    max_concurrent_jobs: 1,
                }
                .to_string(),
                "the host runs 1 jobs. The concurrent job limit is 1. Wait for a running job to finish.".to_owned(),
            ),
            (
                ResourceError::ImageNotFound(ImageId::new("a1b2")).to_string(),
                "the image `a1b2` is not in the local index. Pull the image first.".to_owned(),
            ),
            (
                InputError::VolumeNotAttached {
                    volume: volume.clone(),
                    vm,
                }
                .to_string(),
                format!(
                    "the volume `cache` is not attached to VM `{vm}`. Attach the volume to the VM before the job mounts it."
                ),
            ),
            (
                ResourceError::BaseDiskInUse {
                    key: "abc".to_owned(),
                    reference: "docker.io/library/alpine:3.22".to_owned(),
                }
                .to_string(),
                "the base disk `abc` belongs to the image `docker.io/library/alpine:3.22`. Remove the image first.".to_owned(),
            ),
            (
                ResourceError::VolumeSizeConflict {
                    volume: volume.clone(),
                    first: crate::disk::MIN_IMAGE_SIZE,
                    second: 2 * crate::disk::MIN_IMAGE_SIZE,
                }
                .to_string(),
                "the volume `cache` is requested with size 134217728 bytes and size 268435456 bytes. Use one size for each volume.".to_owned(),
            ),
            (
                ResourceError::VolumeSizeMismatch {
                    volume,
                    wanted: crate::disk::MIN_IMAGE_SIZE,
                    actual: 2 * crate::disk::MIN_IMAGE_SIZE,
                }
                .to_string(),
                "the volume `cache` has size 268435456 bytes, but the job requests 134217728 bytes. Remove the volume, or set the job size to 268435456 bytes.".to_owned(),
            ),
            (
                InputError::InvalidVolumeName("bad name".to_owned()).to_string(),
                "`bad name` is not a valid volume name. Use 1 to 180 letters, digits, `-`, `_`, `.`, or `:`.".to_owned(),
            ),
            (
                InputError::InvalidEnvironmentVariableValue {
                    name: "FOO".to_owned(),
                }
                .to_string(),
                "the environment variable `FOO` has a value with a NUL byte. Remove the NUL byte from the value.".to_owned(),
            ),
            (
                InputError::InvalidBaseDiskKey("bad".to_owned()).to_string(),
                "`bad` is not a base disk key. Use the 64 hex characters from `cakwe cache ls`.".to_owned(),
            ),
            (
                InputError::MissingEmulator {
                    platform: "linux/arm64".to_owned(),
                    target: "aarch64".to_owned(),
                }
                .to_string(),
                "the platform `linux/arm64` needs a static qemu-user binary for `aarch64`. Set `CAKWE_QEMU_<TARGET>_BIN` or `CAKWE_QEMU_BIN`, or install `qemu-aarch64-static`.".to_owned(),
            ),
            (
                InputError::InvalidAdmissionPolicy(
                    "Set `max_vcpus` to a value greater than zero.".to_owned(),
                )
                .to_string(),
                "the admission policy is not valid. Set `max_vcpus` to a value greater than zero.".to_owned(),
            ),
            (
                InputError::InvalidEmulator {
                    path: "/usr/bin/qemu-aarch64-static".to_owned(),
                    reason: "the file is not an ELF binary".to_owned(),
                }
                .to_string(),
                "the qemu-user binary `/usr/bin/qemu-aarch64-static` is not valid: the file is not an ELF binary. Install a valid qemu-user binary.".to_owned(),
            ),
        ];
        for (actual, expected) in cases {
            assert_eq!(actual, expected);
        }
        Ok(())
    }

    #[test]
    fn a_group_keeps_the_message() {
        let error = Error::from(InputError::MissingImage);

        assert_eq!(
            error.to_string(),
            "the job image reference is empty or contains only whitespace. \
             Set `image` to an image reference."
        );
        assert!(matches!(error, Error::Input(InputError::MissingImage)));
    }

    #[test]
    fn vm_start_error_carries_the_console_tail()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let error = Error::from(HostError::VmStart {
            source: vm_error()?,
            console_tail: "guest line one\nguest line two".to_owned(),
        });
        let message = error.to_string();

        assert!(
            message.contains("guest line one"),
            "the message must carry the first tail line: {message}"
        );
        assert!(
            message.contains("guest line two"),
            "the message must carry the last tail line: {message}"
        );
        assert!(
            !message.contains(';'),
            "the message must contain no semicolon: {message}"
        );
        assert!(matches!(&error, Error::Host(HostError::VmStart { .. })));
        assert!(
            std::error::Error::source(&error).is_some(),
            "the error must keep the VM error as the source"
        );
        Ok(())
    }
}
