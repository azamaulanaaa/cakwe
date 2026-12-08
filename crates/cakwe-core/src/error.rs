//! Errors from job orchestration.

use crate::resource::{ImageId, VmId, VolumeName};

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
    Image(#[from] cakwe_image::Error),
    /// A disk could not be built.
    #[error("the disk stage returned an error: {0}")]
    Disk(#[from] cakwe_disk::Error),
    /// The VM could not be controlled.
    #[error("the VM stage returned an error: {0}")]
    Vm(#[from] cakwe_vm::Error),
    /// The VM did not start. The error carries the guest console tail.
    #[error("the VM did not start: {source}. The guest console tail follows. {console_tail}")]
    VmStart {
        /// The underlying VM failure.
        #[source]
        source: cakwe_vm::Error,
        /// The tail of the guest console log.
        console_tail: String,
    },
    /// The object store failed.
    #[error("the object store returned an error: {0}")]
    Store(#[from] cakwe_store::Error),
    /// An image record could not be read or written.
    #[error("the image record is not valid JSON: {0}")]
    RecordJson(#[source] serde_json::Error),
    /// A stored image manifest is not valid JSON.
    #[error("the stored image manifest is not valid JSON: {0}")]
    ManifestJson(#[source] serde_json::Error),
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
    /// The text is not a base disk key.
    #[error("`{0}` is not a base disk key. Use the 64 hex characters from `cakwe cache ls`.")]
    InvalidBaseDiskKey(String),
    /// The base disk is not in the cache.
    #[error("the base disk `{0}` is not in the cache")]
    BaseDiskNotFound(String),
    /// An indexed image uses the base disk.
    #[error("the base disk `{key}` belongs to the image `{reference}`. Remove the image first.")]
    BaseDiskInUse {
        /// The base disk key.
        key: String,
        /// The image reference.
        reference: String,
    },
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
        "the guest did not start the cakwe agent `{program}` for the disk `{disk}`: {source}. Build the base image again with this cakwe version"
    )]
    AgentNotStarted {
        /// The volume name or the snapshot mount path.
        disk: String,
        /// The agent path that the guest did not start.
        program: String,
        /// The underlying VM failure.
        #[source]
        source: cakwe_vm::Error,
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
        source: cakwe_disk::Error,
    },
    /// A volume could not be exported to a directory.
    #[error("the manager could not export the volume `{volume}`: {source}")]
    VolumeExport {
        /// The volume name.
        volume: VolumeName,
        /// The disk error.
        #[source]
        source: cakwe_disk::Error,
    },
    /// The snapshot spool file does not exist.
    #[error(
        "the snapshot spool file `{0}` does not exist. \
         Spool the snapshot directory again and start the job again."
    )]
    SnapshotSpoolNotFound(std::path::PathBuf),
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
    /// The mount path is not valid.
    #[error(
        "`{0}` is not a valid mount path. Use an absolute path of letters, digits, `/`, `.`, `-`, `_`, or `:`."
    )]
    InvalidMountPath(String),
    /// The environment variable name is not valid.
    #[error(
        "`{0}` is not a valid environment variable name. Use ASCII letters, digits, or `_`. Start the name with a letter or `_`."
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
    #[error("the builder has no object store. Call `CakweBuilder::store` or `store_dir`.")]
    MissingStore,
    /// The builder has no cache directory.
    #[error("the builder has no cache directory. Call `CakweBuilder::cache_dir`.")]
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
    /// The guest agent returned output that is not valid JSON.
    #[error(
        "the guest monitor snapshot is not valid. The agent must print one JSON object to standard output: {0}"
    )]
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

impl Error {
    /// Return a stable code for this error.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Image(_) => "core.image",
            Self::Disk(_) => "core.disk",
            Self::Vm(_) => "core.vm",
            Self::VmStart { .. } => "core.vm_start",
            Self::Store(_) => "core.store",
            Self::RecordJson(_) => "core.image_record_json",
            Self::ManifestJson(_) => "core.manifest_json",
            Self::Io(_) => "core.io",
            Self::MissingImage => "core.missing_image",
            Self::InvalidImageId(_) => "core.invalid_image_id",
            Self::ImageNotFound(_) => "core.image_not_found",
            Self::VolumeNotFound(_) => "core.volume_not_found",
            Self::VolumeExists(_) => "core.volume_exists",
            Self::InvalidVolumeName(_) => "core.invalid_volume_name",
            Self::VolumeBusy(_) => "core.volume_busy",
            Self::VolumeSizeConflict { .. } => "core.volume_size_conflict",
            Self::VolumeSizeMismatch { .. } => "core.volume_size_mismatch",
            Self::InvalidBaseDiskKey(_) => "core.invalid_base_disk_key",
            Self::BaseDiskNotFound(_) => "core.base_disk_not_found",
            Self::BaseDiskInUse { .. } => "core.base_disk_in_use",
            Self::VolumeNotAttached { .. } => "core.volume_not_attached",
            Self::AgentNotStarted { .. } => "core.agent_not_started",
            Self::VolumeMount { .. } => "core.volume_mount",
            Self::VolumeUnmount { .. } => "core.volume_unmount",
            Self::VolumeSave { .. } => "core.volume_save",
            Self::VolumeExport { .. } => "core.volume_export",
            Self::SnapshotSpoolNotFound(_) => "core.snapshot_spool_not_found",
            Self::SnapshotMount { .. } => "core.snapshot_mount",
            Self::SnapshotUnmount { .. } => "core.snapshot_unmount",
            Self::InvalidMountPath(_) => "core.invalid_mount_path",
            Self::InvalidEnvironmentVariableName(_) => "core.invalid_environment_variable_name",
            Self::InvalidEnvironmentVariableValue { .. } => {
                "core.invalid_environment_variable_value"
            }
            Self::TooManyVolumes(_) => "core.too_many_volumes",
            Self::DeviceIdOverflow(_) => "core.device_id_overflow",
            Self::SessionStopped => "core.session_stopped",
            Self::MissingStore => "core.missing_store",
            Self::MissingCacheDir => "core.missing_cache_dir",
            Self::Join(_) => "core.task_join",
            Self::Runtime(_) => "core.runtime",
            Self::ReaderPanicked => "core.reader_panicked",
            Self::MonitorSnapshot(_) => "core.monitor_snapshot",
            Self::MonitorSnapshotExit { .. } => "core.monitor_snapshot_exit",
        }
    }
}

/// The result type for this crate.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::Error;
    use crate::resource::{ImageId, VmId, VolumeName};

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<Error>();
    }

    fn vm_error() -> Result<cakwe_vm::Error, Box<dyn std::error::Error>> {
        let config = cakwe_vm::VmConfig::new("/missing/job.qcow2", "/tmp/cakwe.sock").vcpus(0);
        match cakwe_vm::Vm::start(&config) {
            Err(error) => Ok(error),
            Ok(_) => Err("the vm start must fail".into()),
        }
    }

    fn json_error() -> Result<serde_json::Error, Box<dyn std::error::Error>> {
        serde_json::from_str::<serde_json::Value>("{")
            .err()
            .ok_or("the json parse must fail".into())
    }

    fn join_error() -> Result<tokio::task::JoinError, Box<dyn std::error::Error>> {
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

    fn disk_error() -> Result<cakwe_disk::Error, Box<dyn std::error::Error>> {
        cakwe_disk::file_layer("relative", 0o644, b"")
            .err()
            .ok_or("the layer path must fail".into())
    }

    #[test]
    fn codes_are_unique() -> Result<(), Box<dyn std::error::Error>> {
        let image = cakwe_image::ImageSource::parse(" ", cakwe_image::Platform::guest())
            .err()
            .ok_or("the reference parse must fail")?;
        let store = cakwe_store::Digest::parse("bad")
            .err()
            .ok_or("the digest parse must fail")?;
        let volume: VolumeName = "cache".parse()?;
        let errors = [
            Error::Image(image),
            Error::Disk(disk_error()?),
            Error::Vm(vm_error()?),
            Error::VmStart {
                source: vm_error()?,
                console_tail: "guest line".to_owned(),
            },
            Error::Store(store),
            Error::RecordJson(json_error()?),
            Error::ManifestJson(json_error()?),
            Error::Io(std::io::Error::other("test failure")),
            Error::MissingImage,
            Error::InvalidImageId("bad".to_owned()),
            Error::ImageNotFound(ImageId::new("0".repeat(64))),
            Error::VolumeNotFound(volume.clone()),
            Error::VolumeExists(volume.clone()),
            Error::InvalidVolumeName("bad name".to_owned()),
            Error::VolumeBusy(volume.clone()),
            Error::VolumeSizeConflict {
                volume: volume.clone(),
                first: cakwe_disk::MIN_IMAGE_SIZE,
                second: 2 * cakwe_disk::MIN_IMAGE_SIZE,
            },
            Error::VolumeSizeMismatch {
                volume: volume.clone(),
                wanted: cakwe_disk::MIN_IMAGE_SIZE,
                actual: 2 * cakwe_disk::MIN_IMAGE_SIZE,
            },
            Error::InvalidBaseDiskKey("bad".to_owned()),
            Error::BaseDiskNotFound("a".repeat(64)),
            Error::BaseDiskInUse {
                key: "a".repeat(64),
                reference: "docker.io/library/alpine:3.22".to_owned(),
            },
            Error::VolumeNotAttached {
                volume: volume.clone(),
                vm: VmId::next(),
            },
            Error::AgentNotStarted {
                disk: "cache".to_owned(),
                program: "/.cakwe/agent".to_owned(),
                source: vm_error()?,
            },
            Error::VolumeMount {
                volume: volume.clone(),
                path: "/cache".to_owned(),
                code: 1,
                detail: "test failure".to_owned(),
            },
            Error::VolumeUnmount {
                volume: volume.clone(),
                path: "/cache".to_owned(),
                code: 1,
                detail: "test failure".to_owned(),
            },
            Error::VolumeSave {
                volume: volume.clone(),
                source: disk_error()?,
            },
            Error::VolumeExport {
                volume: volume.clone(),
                source: disk_error()?,
            },
            Error::SnapshotSpoolNotFound(std::path::PathBuf::from("/tmp/snapshot.tar")),
            Error::SnapshotMount {
                path: "/data".to_owned(),
                code: 1,
                detail: "test failure".to_owned(),
            },
            Error::SnapshotUnmount {
                path: "/data".to_owned(),
                code: 1,
                detail: "test failure".to_owned(),
            },
            Error::InvalidMountPath("relative".to_owned()),
            Error::InvalidEnvironmentVariableName("1FOO".to_owned()),
            Error::InvalidEnvironmentVariableValue {
                name: "FOO".to_owned(),
            },
            Error::TooManyVolumes(26),
            Error::DeviceIdOverflow(26),
            Error::SessionStopped,
            Error::MissingStore,
            Error::MissingCacheDir,
            Error::Join(join_error()?),
            Error::Runtime(std::io::Error::other("test failure")),
            Error::ReaderPanicked,
            Error::MonitorSnapshot(json_error()?),
            Error::MonitorSnapshotExit {
                code: 2,
                detail: "test failure".to_owned(),
            },
        ];
        let codes: BTreeSet<_> = errors.iter().map(Error::code).collect();
        assert_eq!(codes.len(), errors.len());
        Ok(())
    }

    #[test]
    fn environment_variable_errors_state_the_fix_without_a_semicolon() {
        let name = Error::InvalidEnvironmentVariableName("1FOO".to_owned());
        let value = Error::InvalidEnvironmentVariableValue {
            name: "FOO".to_owned(),
        };

        assert_eq!(
            name.to_string(),
            "`1FOO` is not a valid environment variable name. \
             Use ASCII letters, digits, or `_`. \
             Start the name with a letter or `_`."
        );
        assert_eq!(name.code(), "core.invalid_environment_variable_name");
        assert_eq!(
            value.to_string(),
            "the environment variable `FOO` has a value with a NUL byte. \
             Remove the NUL byte from the value."
        );
        assert_eq!(value.code(), "core.invalid_environment_variable_value");
        assert!(!name.to_string().contains(';'));
        assert!(!value.to_string().contains(';'));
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
        let config = cakwe_vm::VmConfig::new("/missing/job.qcow2", "/tmp/cakwe.sock").vcpus(0);
        let Err(source) = cakwe_vm::Vm::start(&config) else {
            return Err("the start must fail".into());
        };
        let error = Error::AgentNotStarted {
            disk: volume.to_string(),
            program: "/.cakwe/agent".to_owned(),
            source,
        };
        let message = error.to_string();
        assert!(!message.contains(';'));
        assert!(message.contains("`/.cakwe/agent`"));
        assert_eq!(error.code(), "core.agent_not_started");
        Ok(())
    }

    #[test]
    fn vm_start_error_carries_the_console_tail()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let error = Error::VmStart {
            source: vm_error()?,
            console_tail: "guest line one\nguest line two".to_owned(),
        };
        let message = error.to_string();
        assert!(
            message.contains("the VM did not start"),
            "the message must state the failure: {message}"
        );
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
        assert_eq!(error.code(), "core.vm_start");
        assert!(
            <Error as std::error::Error>::source(&error).is_some(),
            "the error must keep the VM error as the source"
        );
        Ok(())
    }
}
