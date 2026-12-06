//! Errors from job orchestration.

use crate::resource::{ImageId, VolumeName};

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
    #[error("image: {0}")]
    Image(#[from] runner_image::Error),
    /// A disk could not be built.
    #[error("disk: {0}")]
    Disk(#[from] runner_disk::Error),
    /// The VM could not be controlled.
    #[error("vm: {0}")]
    Vm(#[from] runner_vm::Error),
    /// The object store failed.
    #[error("store: {0}")]
    Store(#[from] runner_store::Error),
    /// An image record could not be read or written.
    #[error("image record: {0}")]
    Record(String),
    /// A local file operation failed.
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    /// The job has no image reference.
    #[error("the job image reference is empty")]
    MissingImage,
    /// The text is not a 64-character hex image id.
    #[error("`{0}` is not a 64-character hex image id")]
    InvalidImageId(String),
    /// The image is not in the local index.
    #[error("the image {0} is not in the local index")]
    ImageNotFound(ImageId),
    /// The volume does not exist.
    #[error("the volume `{0}` does not exist")]
    VolumeNotFound(VolumeName),
    /// The volume already exists.
    #[error("the volume `{0}` already exists")]
    VolumeExists(VolumeName),
    /// The text is not a valid volume name.
    #[error("`{0}` is not a valid volume name: use 1-180 letters, digits, `-`, `_`, `.`, or `:`")]
    InvalidVolumeName(String),
    /// The volume is in use by another session.
    #[error("the volume `{0}` is in use by another session")]
    VolumeBusy(VolumeName),
    /// A step mounts a volume that the VM did not attach.
    #[error("the volume `{0}` is not attached to this VM")]
    VolumeNotAttached(VolumeName),
    /// The image cannot mount a volume.
    #[error(
        "the volume `{volume}` cannot start a mount command: the image must contain `mkdir`, \
         `mount`, and `umount` in `/bin` or `/usr/bin`; distroless images need the injected \
         runner agent ({detail})"
    )]
    VolumeToolMissing {
        /// The volume name.
        volume: VolumeName,
        /// The underlying failure.
        detail: String,
    },
    /// The guest could not mount a volume.
    #[error("the volume `{volume}` could not be mounted at `{path}` (exit {code}): {detail}")]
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
    #[error("the volume `{volume}` could not be unmounted from `{path}` (exit {code}): {detail}")]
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
    #[error("the volume `{volume}` could not be saved: {source}")]
    VolumeSave {
        /// The volume name.
        volume: VolumeName,
        /// The disk error.
        #[source]
        source: runner_disk::Error,
    },
    /// The mount path is not valid.
    #[error(
        "`{0}` is not a valid volume mount path: use an absolute path of letters, digits, `/`, `.`, `-`, `_`, or `:`"
    )]
    InvalidVolumePath(String),
    /// A VM has more volumes than the virtio device names allow.
    #[error("{0} volumes exceed the 25 available virtio block devices")]
    TooManyVolumes(usize),
    /// The VM session is not running.
    #[error("the VM session is not running")]
    NotRunning,
    /// The builder has no object store.
    #[error("the manager has no object store")]
    MissingStore,
    /// The builder has no cache directory.
    #[error("the manager has no cache directory")]
    MissingCacheDir,
    /// A background task failed.
    #[error("task: {0}")]
    Task(String),
}

/// The result type for this crate.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::Error;

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<Error>();
    }
}
