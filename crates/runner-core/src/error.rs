//! Errors from job orchestration.

use crate::resource::{DataDiskName, ImageId, VmId, VolumeName};

/// An error while preparing or running a job.
///
/// This is the orchestrator's error and stays in the process that runs the VM;
/// it is not a wire type. A remote client maps the server's failure to its own
/// error rather than transmitting these variants.
///
/// The variant set is `#[non_exhaustive]`, so a caller must include a wildcard
/// arm. The wrapped errors belong to the crate that failed; the caller can
/// usually treat every variant as a setup failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The image could not be resolved or pulled.
    #[error("the image stage returned an error: {0}")]
    Image(#[from] runner_image::Error),
    /// A disk could not be built.
    #[error("the disk stage returned an error: {0}")]
    Disk(#[from] runner_disk::Error),
    /// The VM could not be controlled.
    #[error("the VM stage returned an error: {0}")]
    Vm(#[from] runner_vm::Error),
    /// The object store failed.
    #[error("the object store returned an error: {0}")]
    Store(#[from] runner_store::Error),
    /// An image record could not be read or written.
    #[error("the image record is not valid JSON: {0}")]
    RecordJson(#[source] serde_json::Error),
    /// A local file operation failed.
    #[error("the manager could not read or write a local file: {0}")]
    Io(#[from] std::io::Error),
    /// The job has no image reference.
    #[error("the job image reference is empty or contains only whitespace")]
    MissingImage,
    /// The text is not a 64-character hex image id.
    #[error("`{0}` is not a 64-character hex image id")]
    InvalidImageId(String),
    /// The image is not in the local index.
    #[error("the image `{0}` is not in the local index. Pull the image first.")]
    ImageNotFound(ImageId),
    /// The volume does not exist.
    #[error("the volume `{0}` does not exist")]
    VolumeNotFound(VolumeName),
    /// The volume already exists.
    #[error("the volume `{0}` already exists")]
    VolumeExists(VolumeName),
    /// The text is not a valid volume name.
    #[error(
        "`{0}` is not a valid volume name. Use 1 to 180 letters, digits, `-`, `_`, `.`, or `:`."
    )]
    InvalidVolumeName(String),
    /// The volume is locked.
    #[error("a session holds a lock on the volume `{0}`, or a previous session left a lock file")]
    VolumeBusy(VolumeName),
    /// A step mounts a volume that the VM did not attach.
    #[error("the volume `{volume}` is not attached to VM `{vm}`")]
    VolumeNotAttached {
        /// The volume name.
        volume: VolumeName,
        /// The VM that does not have the volume.
        vm: VmId,
    },
    /// The guest did not start the injected agent.
    #[error(
        "the guest did not start the runner agent `{program}` for the disk `{disk}`: {source}. Build the base image again with this runner version"
    )]
    AgentNotStarted {
        /// The volume or data disk name.
        disk: String,
        /// The agent path that the guest did not start.
        program: String,
        /// The underlying VM failure.
        #[source]
        source: runner_vm::Error,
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
        source: runner_disk::Error,
    },
    /// A data disk could not be created.
    #[error("the manager could not create the data disk `{disk}`: {source}")]
    DataDiskCreate {
        /// The data disk name.
        disk: DataDiskName,
        /// The disk error.
        #[source]
        source: runner_disk::Error,
    },
    /// The data disk does not exist.
    #[error("the data disk `{0}` does not exist")]
    DataDiskNotFound(DataDiskName),
    /// The data disk already exists.
    #[error("the data disk `{0}` already exists")]
    DataDiskExists(DataDiskName),
    /// The text is not a valid data disk name.
    #[error(
        "`{0}` is not a valid data disk name. Use 1 to 180 letters, digits, `-`, `_`, `.`, or `:`."
    )]
    InvalidDataDiskName(String),
    /// The guest could not mount a data disk.
    #[error(
        "the guest could not mount the data disk `{disk}` at `{path}` (exit code {code}): {detail}"
    )]
    DataMount {
        /// The data disk name.
        disk: DataDiskName,
        /// The path inside the guest.
        path: String,
        /// The guest exit code.
        code: i32,
        /// The captured standard error, trimmed.
        detail: String,
    },
    /// The guest could not unmount a data disk.
    #[error(
        "the guest could not unmount the data disk `{disk}` from `{path}` (exit code {code}): {detail}"
    )]
    DataUnmount {
        /// The data disk name.
        disk: DataDiskName,
        /// The path inside the guest.
        path: String,
        /// The guest exit code.
        code: i32,
        /// The captured standard error, trimmed.
        detail: String,
    },
    /// The mount path is not valid.
    #[error(
        "`{0}` is not a valid mount path. Use an absolute path of letters, digits, `/`, `.`, `-`, `_`, or `:`."
    )]
    InvalidMountPath(String),
    /// A VM has more volumes than the virtio device names allow.
    #[error("the job requests {0} volumes, but the virtio block device names allow at most 25")]
    TooManyVolumes(usize),
    /// A volume index does not map to a virtio device name.
    #[error("the volume index {0} is outside the virtio block device name range")]
    DeviceIdOverflow(usize),
    /// The VM session has stopped.
    #[error("the VM session stopped")]
    SessionStopped,
    /// The builder has no object store.
    #[error("the builder has no object store. Call `RunnerManagerBuilder::store` or `store_dir`.")]
    MissingStore,
    /// The builder has no cache directory.
    #[error("the builder has no cache directory. Call `RunnerManagerBuilder::cache_dir`.")]
    MissingCacheDir,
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

impl Error {
    /// Return a stable code for this error.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Image(_) => "core.image",
            Self::Disk(_) => "core.disk",
            Self::Vm(_) => "core.vm",
            Self::Store(_) => "core.store",
            Self::RecordJson(_) => "core.image_record_json",
            Self::Io(_) => "core.io",
            Self::MissingImage => "core.missing_image",
            Self::InvalidImageId(_) => "core.invalid_image_id",
            Self::ImageNotFound(_) => "core.image_not_found",
            Self::VolumeNotFound(_) => "core.volume_not_found",
            Self::VolumeExists(_) => "core.volume_exists",
            Self::InvalidVolumeName(_) => "core.invalid_volume_name",
            Self::VolumeBusy(_) => "core.volume_busy",
            Self::VolumeNotAttached { .. } => "core.volume_not_attached",
            Self::AgentNotStarted { .. } => "core.agent_not_started",
            Self::VolumeMount { .. } => "core.volume_mount",
            Self::VolumeUnmount { .. } => "core.volume_unmount",
            Self::VolumeSave { .. } => "core.volume_save",
            Self::DataDiskCreate { .. } => "core.data_disk_create",
            Self::DataDiskNotFound(_) => "core.data_disk_not_found",
            Self::DataDiskExists(_) => "core.data_disk_exists",
            Self::InvalidDataDiskName(_) => "core.invalid_data_disk_name",
            Self::DataMount { .. } => "core.data_mount",
            Self::DataUnmount { .. } => "core.data_unmount",
            Self::InvalidMountPath(_) => "core.invalid_mount_path",
            Self::TooManyVolumes(_) => "core.too_many_volumes",
            Self::DeviceIdOverflow(_) => "core.device_id_overflow",
            Self::SessionStopped => "core.session_stopped",
            Self::MissingStore => "core.missing_store",
            Self::MissingCacheDir => "core.missing_cache_dir",
            Self::Join(_) => "core.task_join",
            Self::Runtime(_) => "core.runtime",
            Self::ReaderPanicked => "core.reader_panicked",
        }
    }
}

/// The result type for this crate.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::Error;
    use crate::resource::VolumeName;

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<Error>();
    }

    #[test]
    fn codes_are_unique() {
        let codes = [
            "core.image",
            "core.disk",
            "core.vm",
            "core.store",
            "core.image_record_json",
            "core.io",
            "core.missing_image",
            "core.invalid_image_id",
            "core.image_not_found",
            "core.volume_not_found",
            "core.volume_exists",
            "core.invalid_volume_name",
            "core.volume_busy",
            "core.volume_not_attached",
            "core.agent_not_started",
            "core.volume_mount",
            "core.volume_unmount",
            "core.volume_save",
            "core.data_disk_create",
            "core.data_disk_not_found",
            "core.data_disk_exists",
            "core.invalid_data_disk_name",
            "core.data_mount",
            "core.data_unmount",
            "core.invalid_mount_path",
            "core.too_many_volumes",
            "core.device_id_overflow",
            "core.session_stopped",
            "core.missing_store",
            "core.missing_cache_dir",
            "core.task_join",
            "core.runtime",
            "core.reader_panicked",
        ];
        let unique: BTreeSet<_> = codes.iter().collect();
        assert_eq!(unique.len(), codes.len());
    }

    #[test]
    fn missing_image_states_the_whitespace_case() {
        assert_eq!(
            Error::MissingImage.to_string(),
            "the job image reference is empty or contains only whitespace"
        );
    }

    #[test]
    fn agent_message_has_no_semicolon() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let volume: VolumeName = "cache".parse()?;
        // The VM error type is non-exhaustive. Get one instance from a
        // start that validation rejects.
        let config = runner_vm::VmConfig::new("/missing/job.qcow2", "/tmp/runner.sock").vcpus(0);
        let Err(source) = runner_vm::Vm::start(config) else {
            return Err("the start must fail".into());
        };
        let error = Error::AgentNotStarted {
            disk: volume.to_string(),
            program: "/.runner/agent".to_owned(),
            source,
        };
        let message = error.to_string();
        assert!(!message.contains(';'));
        assert!(message.contains("`/.runner/agent`"));
        assert_eq!(error.code(), "core.agent_not_started");
        Ok(())
    }
}
