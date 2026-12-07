//! Progress events for `cakwe` work.
//!
//! The crates that do slow work emit events. The sink receives each event.
//! The sink must not panic. The sink must not block for long. A sink may
//! drop an event. The work always uses a no-op sink by default.
//!
//! # Example
//!
//! ```rust
//! use std::sync::{Arc, Mutex};
//!
//! use cakwe_progress::{Progress, ProgressEvent};
//!
//! let seen = Arc::new(Mutex::new(Vec::new()));
//! let sink_seen = seen.clone();
//! let progress = Progress::from_fn(move |event| {
//!     if let Ok(mut events) = sink_seen.lock() {
//!         events.push(event.clone());
//!     }
//! });
//! progress.report(&ProgressEvent::PullStarted {
//!     reference: "alpine:3.20".to_owned(),
//! });
//!
//! if let Ok(events) = seen.lock() {
//!     assert_eq!(events.len(), 1);
//! }
//! ```

use std::sync::Arc;
use std::time::Duration;

/// A receiver for progress events.
///
/// # Contract
///
/// [`Progress::report`] calls the receiver on the work thread.
/// The receiver must not panic. The receiver must not block for long.
/// The receiver may ignore an event.
pub trait ProgressSink: Send + Sync + 'static {
    /// Receive one progress event.
    fn progress(&self, event: &ProgressEvent);
}

/// A cloneable handle to one progress sink.
///
/// Clone the handle to share one sink across threads and stages.
/// The default handle drops every event.
#[derive(Clone)]
pub struct Progress {
    sink: Arc<dyn ProgressSink>,
}

impl std::fmt::Debug for Progress {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Progress").finish_non_exhaustive()
    }
}

impl Default for Progress {
    fn default() -> Self {
        Self::new(NoopSink)
    }
}

impl Progress {
    /// Create a handle for `sink`.
    pub fn new<S>(sink: S) -> Self
    where
        S: ProgressSink,
    {
        Self {
            sink: Arc::new(sink),
        }
    }

    /// Create a handle for a closure.
    pub fn from_fn<F>(function: F) -> Self
    where
        F: Fn(&ProgressEvent) + Send + Sync + 'static,
    {
        Self::new(ClosureSink(function))
    }

    /// Create a handle that drops every event.
    pub fn noop() -> Self {
        Self::default()
    }

    /// Send `event` to the sink.
    pub fn report(&self, event: &ProgressEvent) {
        self.sink.progress(event);
    }
}

/// A sink that drops every event.
#[derive(Debug)]
struct NoopSink;

impl ProgressSink for NoopSink {
    fn progress(&self, _event: &ProgressEvent) {}
}

/// A sink that calls one closure.
struct ClosureSink<F>(F);

impl<F> ProgressSink for ClosureSink<F>
where
    F: Fn(&ProgressEvent) + Send + Sync + 'static,
{
    fn progress(&self, event: &ProgressEvent) {
        (self.0)(event);
    }
}

/// One progress step in a pull, a rootfs build, or a cache step.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProgressEvent {
    /// The pull starts. `reference` is the normalized image reference.
    PullStarted {
        /// The normalized image reference.
        reference: String,
    },

    /// The manifest and config are known. No layer data moved yet.
    ManifestResolved {
        /// The platform manifest digest in OCI text form.
        manifest_digest: String,
        /// The selected platform, for example `linux/amd64`.
        platform: String,
        /// The number of layers in the image.
        layers: usize,
        /// The sum of the compressed layer sizes in bytes.
        total_layer_bytes: u64,
    },

    /// The download of one layer starts.
    LayerDownloadStarted {
        /// The zero-based layer index.
        index: usize,
        /// The total number of layers.
        total: usize,
        /// The compressed layer digest in OCI text form.
        digest: String,
        /// The compressed layer size in bytes.
        size: u64,
    },

    /// The download of one layer made progress.
    LayerDownloadProgress {
        /// The zero-based layer index.
        index: usize,
        /// The total number of layers.
        total: usize,
        /// The compressed layer digest in OCI text form.
        digest: String,
        /// The bytes received for this layer.
        done_bytes: u64,
        /// The compressed layer size in bytes.
        total_bytes: u64,
    },

    /// One layer is in the store. The digest check passed.
    LayerDownloaded {
        /// The zero-based layer index.
        index: usize,
        /// The total number of layers.
        total: usize,
        /// The compressed layer digest in OCI text form.
        digest: String,
        /// The compressed layer size in bytes.
        size: u64,
        /// The time the download took.
        elapsed: Duration,
    },

    /// One layer was already in the store. No download ran.
    LayerCached {
        /// The zero-based layer index.
        index: usize,
        /// The total number of layers.
        total: usize,
        /// The compressed layer digest in OCI text form.
        digest: String,
        /// The compressed layer size in bytes.
        size: u64,
    },

    /// The pull ends. The manifest and all layers are in the store.
    PullFinished {
        /// The normalized image reference.
        reference: String,
        /// The platform manifest digest in OCI text form.
        manifest_digest: String,
        /// The number of layers that this pull downloaded.
        downloaded: usize,
        /// The number of layers that were already in the store.
        cached: usize,
        /// The manifest was in the store before this pull started.
        image_existed: bool,
    },

    /// The base disk build starts. The cache had no base disk.
    BaseDiskBuildStarted {
        /// The normalized image reference.
        reference: String,
        /// The platform manifest digest in OCI text form.
        manifest_digest: String,
        /// The number of image layers in the base disk.
        layers: usize,
    },

    /// The rootfs merge starts for one layer.
    LayerExtractStarted {
        /// The zero-based layer index.
        index: usize,
        /// The total number of inputs, image layers plus internal layers.
        total: usize,
        /// The layer digest in OCI text form.
        digest: String,
    },

    /// The rootfs merge made progress for one layer.
    LayerExtractProgress {
        /// The zero-based layer index.
        index: usize,
        /// The total number of inputs, image layers plus internal layers.
        total: usize,
        /// The layer digest in OCI text form.
        digest: String,
        /// The bytes read from the stored layer file.
        done_bytes: u64,
        /// The stored layer file size in bytes.
        total_bytes: u64,
    },

    /// One layer is merged into the rootfs disk.
    LayerExtracted {
        /// The zero-based layer index.
        index: usize,
        /// The total number of inputs, image layers plus internal layers.
        total: usize,
        /// The layer digest in OCI text form.
        digest: String,
        /// The time the merge took.
        elapsed: Duration,
    },

    /// The raw disk conversion to qcow2 made progress.
    DiskConvertProgress {
        /// The bytes converted so far.
        done_bytes: u64,
        /// The raw disk size in bytes.
        total_bytes: u64,
    },

    /// The archive export wrote more file data.
    ExportProgress {
        /// The file bytes written so far.
        done_bytes: u64,
        /// The total regular file bytes in the archive.
        total_bytes: u64,
    },

    /// The compressed disk artifact is in the store.
    DiskStored {
        /// The virtual disk size in bytes.
        virtual_bytes: u64,
        /// The stored artifact size in bytes.
        stored_bytes: u64,
    },

    /// The base disk is in the cache directory.
    BaseDiskReady {
        /// The platform manifest digest in OCI text form.
        manifest_digest: String,
        /// The virtual disk size in bytes.
        virtual_bytes: u64,
        /// The stored artifact size in bytes.
        stored_bytes: u64,
    },

    /// The base disk was already in the cache directory.
    BaseDiskCached {
        /// The platform manifest digest in OCI text form.
        manifest_digest: String,
    },
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::{Progress, ProgressEvent};

    #[test]
    fn a_closure_receives_each_event() -> Result<(), Box<dyn std::error::Error>> {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = seen.clone();
        let progress = Progress::from_fn(move |event| {
            if let Ok(mut events) = recorded.lock() {
                events.push(event.clone());
            }
        });

        progress.report(&ProgressEvent::PullStarted {
            reference: "alpine:3.20".to_owned(),
        });
        progress.report(&ProgressEvent::BaseDiskCached {
            manifest_digest: "sha256:abc".to_owned(),
        });

        let count = match seen.lock() {
            Ok(events) => events.len(),
            Err(_) => return Err("the test lock must stay valid".into()),
        };
        assert_eq!(count, 2, "both events must reach the sink");
        Ok(())
    }

    #[test]
    fn the_default_progress_drops_each_event() {
        let progress = Progress::default();
        progress.report(&ProgressEvent::PullStarted {
            reference: "alpine:3.20".to_owned(),
        });
    }

    #[test]
    fn clones_share_one_sink() -> Result<(), Box<dyn std::error::Error>> {
        let seen = Arc::new(Mutex::new(0_u32));
        let counted = seen.clone();
        let progress = Progress::from_fn(move |_event| {
            if let Ok(mut count) = counted.lock() {
                *count += 1;
            }
        });
        let shared = progress.clone();

        shared.report(&ProgressEvent::PullStarted {
            reference: "alpine:3.20".to_owned(),
        });

        let count = match seen.lock() {
            Ok(count) => *count,
            Err(_) => return Err("the test lock must stay valid".into()),
        };
        assert_eq!(count, 1, "the clone must use the same sink");
        Ok(())
    }
}
