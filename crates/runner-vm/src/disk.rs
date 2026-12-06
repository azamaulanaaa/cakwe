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

    /// Set whether the guest sees the disk as read-only.
    pub fn read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Return the device id.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Return the qcow2 path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return `true` when the device is read-only.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }
}
