//! Block devices attached to a VM.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// A qcow2 block device attached to the VM.
///
/// The root disk is always `vda`. Attachments should use `vdb`, `vdc`, and so
/// on. The file must exist for the lifetime of the VM.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiskAttachment {
    id: String,
    path: PathBuf,
    read_only: bool,
}

impl DiskAttachment {
    /// Create a read-write attachment.
    pub fn new(id: impl Into<String>, path: impl Into<PathBuf>) -> Self {
        Self {
            id: id.into(),
            path: path.into(),
            read_only: false,
        }
    }

    /// Mark the guest view of the disk as read-only.
    pub fn read_only(&mut self) -> &mut Self {
        self.read_only = true;
        self
    }

    /// Mark the guest view of the disk as read-write.
    pub fn read_write(&mut self) -> &mut Self {
        self.read_only = false;
        self
    }

    /// Return the device id.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Return the qcow2 path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return `true` when the device is read-only.
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    assert_send_sync::<DiskAttachment>();
};
