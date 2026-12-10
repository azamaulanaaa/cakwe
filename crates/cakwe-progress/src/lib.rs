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
use std::time::{Duration, Instant};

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

/// The byte step for periodic snapshot progress reports.
///
/// A report is due after this many new bytes. The value is 16 MiB.
pub const SNAPSHOT_PROGRESS_STEP_BYTES: u64 = 16 * 1024 * 1024;

/// The time step for periodic snapshot progress reports.
///
/// A report is due after this time interval. The value is one second.
pub const SNAPSHOT_PROGRESS_STEP_INTERVAL: Duration = Duration::from_secs(1);

/// The gate for periodic snapshot progress reports.
///
/// The gate reports progress after a byte step or a time step.
/// The byte step bounds the line count for a fast transfer.
/// The time step bounds the silence for a slow transfer.
/// A small snapshot reports no periodic progress. The start report
/// and the finish report still show.
/// The gate does not detect the finish. The caller suppresses a
/// progress report at the total. The finish report follows.
#[derive(Debug)]
pub struct SnapshotProgressThrottle {
    /// The byte step for one report.
    step_bytes: u64,
    /// The time step for one report.
    step_interval: Duration,
    /// The byte count at the last report.
    last_done_bytes: u64,
    /// The time of the last report.
    last_reported_at: Instant,
}

impl SnapshotProgressThrottle {
    /// Create a gate with the default steps.
    pub fn new() -> Self {
        Self::with_steps(
            SNAPSHOT_PROGRESS_STEP_BYTES,
            SNAPSHOT_PROGRESS_STEP_INTERVAL,
        )
    }

    /// Create a gate with one byte step and one time step.
    pub(crate) fn with_steps(step_bytes: u64, step_interval: Duration) -> Self {
        Self {
            step_bytes,
            step_interval,
            last_done_bytes: 0,
            last_reported_at: Instant::now(),
        }
    }

    /// Return `true` when a report is due for `done_bytes`.
    ///
    /// The gate records a report when the gate returns `true`.
    /// The gate returns `false` when `done_bytes` does not grow.
    pub fn should_report(&mut self, done_bytes: u64) -> bool {
        if done_bytes <= self.last_done_bytes {
            return false;
        }
        let bytes_due = done_bytes - self.last_done_bytes >= self.step_bytes;
        let time_due = self.last_reported_at.elapsed() >= self.step_interval;
        if bytes_due || time_due {
            self.last_done_bytes = done_bytes;
            self.last_reported_at = Instant::now();
            true
        } else {
            false
        }
    }
}

impl Default for SnapshotProgressThrottle {
    /// Create a gate with the default steps.
    fn default() -> Self {
        Self::new()
    }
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

    /// The spool of one snapshot to a local tar file starts.
    ///
    /// `label` names the snapshot. `total_bytes` is the sum of the
    /// regular file sizes in the snapshot directory.
    SnapshotSpoolStarted {
        /// The name of the snapshot.
        label: String,
        /// The total regular file bytes in the snapshot directory.
        total_bytes: u64,
    },

    /// The spool of one snapshot made progress.
    SnapshotSpoolProgress {
        /// The name of the snapshot.
        label: String,
        /// The regular file bytes spooled so far.
        done_bytes: u64,
        /// The total regular file bytes in the snapshot directory.
        total_bytes: u64,
    },

    /// The spool of one snapshot finished.
    SnapshotSpoolFinished {
        /// The name of the snapshot.
        label: String,
        /// The regular file bytes spooled.
        done_bytes: u64,
        /// The total regular file bytes in the snapshot directory.
        total_bytes: u64,
    },

    /// The upload of one snapshot spool starts.
    ///
    /// `label` names the snapshot. `total_bytes` is the spool size.
    SnapshotUploadStarted {
        /// The name of the snapshot.
        label: String,
        /// The spool size in bytes.
        total_bytes: u64,
    },

    /// The upload of one snapshot spool made progress.
    SnapshotUploadProgress {
        /// The name of the snapshot.
        label: String,
        /// The spool bytes sent so far.
        done_bytes: u64,
        /// The spool size in bytes.
        total_bytes: u64,
    },

    /// The upload of one snapshot spool finished.
    SnapshotUploadFinished {
        /// The name of the snapshot.
        label: String,
        /// The spool bytes sent.
        done_bytes: u64,
        /// The spool size in bytes.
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
    use std::time::Duration;

    use super::{Progress, ProgressEvent, SnapshotProgressThrottle};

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
    fn throttle_reports_after_the_byte_step() {
        let mut throttle = SnapshotProgressThrottle::with_steps(1024, Duration::from_secs(3600));

        assert!(!throttle.should_report(512), "512 bytes must not report");
        assert!(throttle.should_report(1024), "1024 bytes must report");
        assert!(!throttle.should_report(1025), "one byte must not report");
        assert!(throttle.should_report(2048), "2048 bytes must report");
    }

    #[test]
    fn throttle_reports_after_the_time_step() {
        let mut throttle = SnapshotProgressThrottle::with_steps(u64::MAX, Duration::ZERO);

        assert!(throttle.should_report(1), "one byte must report");
        assert!(!throttle.should_report(1), "no growth must not report");
        assert!(throttle.should_report(2), "new growth must report");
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
