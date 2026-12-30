//! Progress events for `cakwe` work.
//!
//! The crates that do slow work emit events. The sink receives each event.
//! Events cover pulls, disk builds, exports, snapshot transfers, volume
//! compaction and saves, and pre-boot preparation. A sink may drop an event. Text payload fields are
//! plain `String` values by design. The crate stays dependency-free and
//! opaque to sinks.
//!
//! # Examples
//!
//! ```rust
//! use std::sync::{Arc, Mutex};
//!
//! use cakwe_progress::{Progress, ProgressEvent};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let seen = Arc::new(Mutex::new(Vec::new()));
//! let sink_seen = seen.clone();
//! let progress = Progress::from_closure(move |event| {
//!     sink_seen
//!         .lock()
//!         .expect("progress sink lock poisoned")
//!         .push(event.clone());
//! });
//! progress.report(&ProgressEvent::PullStarted {
//!     reference: "alpine:3.20".to_owned(),
//! });
//!
//! let count = match seen.lock() {
//!     Ok(events) => events.len(),
//!     Err(_) => return Err("progress sink lock poisoned".into()),
//! };
//! assert_eq!(count, 1);
//! # Ok(())
//! # }
//! ```

use std::sync::Arc;
use std::time::{Duration, Instant};

/// A receiver for progress events.
///
/// # Contract
///
/// [`Progress::report`] may call the receiver concurrently from
/// multiple threads. The receiver must synchronize its own state.
/// The receiver must not block for long. The receiver may ignore
/// an event. No ordering guarantee exists across concurrent calls.
/// Reporting is infallible by design. This crate does no I/O on
/// the reporting path. The sink owns the failure policy for its
/// own writes.
///
/// # Panics
///
/// A panic in the receiver propagates to the [`Progress::report`]
/// caller. This crate does not catch it.
pub trait ProgressSink: Send + Sync + 'static {
    /// Receive one progress event.
    ///
    /// # Panics
    ///
    /// The receiver may panic. A panic propagates to the
    /// [`Progress::report`] caller.
    fn report(&self, event: &ProgressEvent);
}

/// A cloneable handle to one progress sink.
///
/// Clone the handle to share one sink across threads and stages.
/// Use [`Progress::noop`] for a handle that drops every event.
#[derive(Clone)]
pub struct Progress {
    sink: Arc<dyn ProgressSink>,
    noop: bool,
}

impl std::fmt::Debug for Progress {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Progress").finish_non_exhaustive()
    }
}

impl Progress {
    /// Create a handle for `sink`.
    #[must_use]
    pub fn new<S>(sink: S) -> Self
    where
        S: ProgressSink,
    {
        Self {
            sink: Arc::new(sink),
            noop: false,
        }
    }

    /// Create a handle for a closure.
    ///
    /// The closure receives each event.
    #[must_use]
    pub fn from_closure<F>(closure: F) -> Self
    where
        F: Fn(&ProgressEvent) + Send + Sync + 'static,
    {
        Self::new(ClosureSink(closure))
    }

    /// Create a handle that drops every event.
    #[must_use]
    pub fn noop() -> Self {
        Self {
            sink: Arc::new(NoopSink),
            noop: true,
        }
    }

    /// Return `true` when the handle uses the no-op sink.
    ///
    /// A handle from [`Progress::noop`] returns `true`.
    /// A handle from [`Progress::new`] or [`Progress::from_closure`] returns `false`.
    #[must_use]
    pub fn is_noop(&self) -> bool {
        self.noop
    }

    /// Send `event` to the sink.
    ///
    /// Reporting is infallible by design. This crate does no I/O.
    /// The sink owns the failure policy for its own writes.
    ///
    /// # Panics
    ///
    /// A panic in the sink propagates to the caller. This crate
    /// does not catch it.
    pub fn report(&self, event: &ProgressEvent) {
        self.sink.report(event);
    }
}

/// A sink that drops every event.
#[derive(Debug)]
struct NoopSink;

impl ProgressSink for NoopSink {
    fn report(&self, _event: &ProgressEvent) {}
}

/// The byte step for periodic progress reports.
///
/// A report is due after this many new bytes. The value is 16 MiB.
pub const PROGRESS_STEP_BYTES: u64 = 16 * 1024 * 1024;

/// The time step for periodic progress reports.
///
/// A report is due after this time interval. The value is one second.
pub const PROGRESS_STEP_INTERVAL: Duration = Duration::from_secs(1);

/// The gate for periodic progress reports.
///
/// The gate reports progress after a byte step or a time step.
/// The byte step bounds the line count for a fast transfer.
/// The time step bounds the silence for a slow transfer.
/// A small transfer reports no periodic progress. The start report
/// and the finish report still show.
/// The gate does not detect the finish. The caller emits one final
/// progress report at the total. The finish report follows.
/// The time step counts from construction or the last report.
#[derive(Clone, Debug)]
pub struct ProgressThrottle {
    /// The byte step for one report.
    step_bytes: u64,
    /// The time step for one report.
    step_interval: Duration,
    /// The byte count at the last report.
    last_done_bytes: u64,
    /// The time of the last report.
    last_reported_at: Instant,
}

impl ProgressThrottle {
    /// Create a gate with the default steps.
    #[must_use]
    pub fn new() -> Self {
        Self::new_with_steps_at(PROGRESS_STEP_BYTES, PROGRESS_STEP_INTERVAL, Instant::now())
    }

    /// Create a gate with custom byte and time steps.
    ///
    /// The time step counts from the current time.
    #[must_use]
    pub fn with_steps(step_bytes: u64, step_interval: Duration) -> Self {
        Self::new_with_steps_at(step_bytes, step_interval, Instant::now())
    }

    /// Create a gate with one byte step and one time step.
    pub(crate) fn new_with_steps_at(
        step_bytes: u64,
        step_interval: Duration,
        now: Instant,
    ) -> Self {
        Self {
            step_bytes,
            step_interval,
            last_done_bytes: 0,
            last_reported_at: now,
        }
    }

    /// Return `true` when a report is due for `done_bytes`.
    ///
    /// The gate records a report when the gate returns `true`.
    /// The gate returns `false` when `done_bytes` does not grow.
    /// The time step counts from construction or the last report.
    #[must_use]
    pub fn should_report(&mut self, done_bytes: u64) -> bool {
        self.should_report_at(done_bytes, Instant::now())
    }

    /// Return `true` when a report is due for `done_bytes` at `now`.
    fn should_report_at(&mut self, done_bytes: u64, now: Instant) -> bool {
        if done_bytes <= self.last_done_bytes {
            return false;
        }
        let bytes_due = done_bytes - self.last_done_bytes >= self.step_bytes;
        let time_due = now
            .checked_duration_since(self.last_reported_at)
            .is_some_and(|elapsed| elapsed >= self.step_interval);
        if bytes_due || time_due {
            self.last_done_bytes = done_bytes;
            self.last_reported_at = now;
            true
        } else {
            false
        }
    }
}

impl Default for ProgressThrottle {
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
    fn report(&self, event: &ProgressEvent) {
        (self.0)(event);
    }
}

/// One progress step in a pull, disk build, export, snapshot, or volume operation.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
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
        total_bytes: u64,
    },

    /// The download of one layer made progress.
    ///
    /// Intermediate reports use a 16 MiB byte step and a one second
    /// time step. One final report at the layer size still fires
    /// before [`Self::LayerDownloaded`]. This includes a zero-byte layer.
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
        total_bytes: u64,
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
        total_bytes: u64,
    },

    /// The pull ends. The manifest and all layers are in the store.
    PullFinished {
        /// The normalized image reference.
        reference: String,
        /// The platform manifest digest in OCI text form.
        manifest_digest: String,
        /// The number of layers that this pull downloaded.
        downloaded_layers: usize,
        /// The number of layers that were already in the store.
        cached_layers: usize,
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
    ///
    /// Intermediate reports use a 16 MiB byte step and a one second
    /// time step. One final report at the stored layer size still
    /// fires before [`Self::LayerExtracted`]. This includes a zero-byte
    /// layer.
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

    /// The archive export starts.
    ///
    /// `total_bytes` is the sum of the regular file sizes in the archive.
    ExportStarted {
        /// The total regular file bytes in the archive.
        total_bytes: u64,
    },

    /// The archive export wrote more file data.
    ///
    /// Intermediate reports use a 16 MiB byte step and a one second
    /// time step. One final report at the total regular file bytes
    /// still fires before [`Self::ExportFinished`]. This includes a
    /// zero-byte total.
    ExportProgress {
        /// The file bytes written so far.
        done_bytes: u64,
        /// The total regular file bytes in the archive.
        total_bytes: u64,
    },

    /// The archive export finished.
    ///
    /// The finish reports the tar archive. A directory export extracts
    /// the archive after the tar write.
    ExportFinished {
        /// The regular file bytes written to the archive.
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

    /// The qcow2 compaction of one volume starts.
    ///
    /// `label` is the plain volume name. `total_bytes` is the source virtual
    /// disk size in bytes. Compaction skips holes, so progress can advance
    /// quickly over unallocated ranges.
    VolumeCompactStarted {
        /// The plain volume name.
        label: String,
        /// The source qcow2 virtual disk size in bytes.
        total_bytes: u64,
    },

    /// The qcow2 compaction of one volume made progress.
    ///
    /// `done_bytes` is the virtual offset covered by compaction so far. It
    /// includes skipped zero and unallocated ranges. The value is monotonic
    /// and stays at most `total_bytes`. Intermediate reports are throttled.
    /// A completed compaction reports a final progress event at
    /// `total_bytes` when no earlier report covered it.
    VolumeCompactProgress {
        /// The plain volume name.
        label: String,
        /// The covered virtual offset in bytes, including skipped ranges.
        done_bytes: u64,
        /// The source qcow2 virtual disk size in bytes.
        total_bytes: u64,
    },

    /// The qcow2 compaction of one volume finished.
    ///
    /// The event fires after the start on normal completion, cancellation,
    /// error, or an unsupported result during the mapping walk. On normal
    /// completion, `done_bytes` equals `total_bytes` and `completed` is
    /// `true`. On cancellation, error, or an unsupported result during the
    /// walk, `done_bytes` is the covered virtual offset at that point and
    /// `completed` is `false`.
    VolumeCompactFinished {
        /// The plain volume name.
        label: String,
        /// The covered virtual offset in bytes, including skipped ranges.
        done_bytes: u64,
        /// The source qcow2 virtual disk size in bytes.
        total_bytes: u64,
        /// True when compaction covered the whole source.
        completed: bool,
    },

    /// The zstd compression of one volume starts.
    ///
    /// The caller reports this event after any qcow2 compaction. `label`
    /// is the plain volume name. `total_bytes` is the size in bytes of the
    /// qcow2 input passed to zstd.
    VolumeSaveStarted {
        /// The plain volume name.
        label: String,
        /// The qcow2 input size in bytes passed to zstd after compaction.
        total_bytes: u64,
    },

    /// The zstd compression of one volume made progress.
    VolumeSaveProgress {
        /// The plain volume name.
        label: String,
        /// The zstd input bytes consumed so far.
        done_bytes: u64,
        /// The qcow2 input size in bytes passed to zstd after compaction.
        total_bytes: u64,
    },

    /// The save of one volume finished.
    VolumeSaveFinished {
        /// The plain volume name.
        label: String,
        /// The zstd input bytes consumed.
        done_bytes: u64,
        /// The qcow2 input size in bytes passed to zstd after compaction.
        total_bytes: u64,
        /// The stored artifact size in bytes.
        stored_bytes: u64,
    },

    /// The save of one volume stopped before it published a stored copy.
    ///
    /// A cancellation before the save starts reports no save events. A
    /// cancellation after the save starts reports this event with the
    /// last reported zstd input bytes.
    VolumeSaveCancelled {
        /// The plain volume name.
        label: String,
        /// The last reported zstd input bytes consumed.
        done_bytes: u64,
        /// The qcow2 input size in bytes passed to zstd after compaction.
        total_bytes: u64,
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

    /// Pre-boot volume and snapshot preparation starts.
    ///
    /// `volumes` and `snapshots` count the inputs to prepare.
    PrepareStarted {
        /// The number of volumes to prepare.
        volumes: usize,
        /// The number of snapshots to prepare.
        snapshots: usize,
    },

    /// Pre-boot volume and snapshot preparation ends.
    ///
    /// `completed` is `true` when all inputs prepared. It is `false`
    /// after a failure, timeout, or cancel.
    PrepareFinished {
        /// The time the preparation took.
        elapsed: Duration,
        /// True when all preparation work completed.
        completed: bool,
    },

    /// The local copy of one volume starts to prepare.
    ///
    /// `label` is the plain volume name. `total_bytes` is the bytes to
    /// load from the store, or the new virtual disk size for a new
    /// volume.
    VolumePrepareStarted {
        /// The plain volume name.
        label: String,
        /// The total bytes of the preparation.
        total_bytes: u64,
    },

    /// The local copy of one volume prepared more data.
    ///
    /// `done_bytes` and `total_bytes` count the bytes moved or converted.
    VolumePrepareProgress {
        /// The plain volume name.
        label: String,
        /// The bytes prepared so far.
        done_bytes: u64,
        /// The total bytes of the preparation.
        total_bytes: u64,
    },

    /// The local copy of one volume finished preparation.
    ///
    /// `completed` is `true` on success. It is `false` after a failure.
    VolumePrepareFinished {
        /// The plain volume name.
        label: String,
        /// The bytes prepared.
        done_bytes: u64,
        /// The total bytes of the preparation.
        total_bytes: u64,
        /// The time the preparation took.
        elapsed: Duration,
        /// True when the volume copy is ready.
        completed: bool,
    },

    /// The disk of one snapshot starts to prepare.
    ///
    /// `label` is the guest mount path of the snapshot.
    SnapshotPrepareStarted {
        /// The guest mount path of the snapshot.
        label: String,
    },

    /// The disk of one snapshot prepared more data.
    ///
    /// `done_bytes` and `total_bytes` count the bytes converted into
    /// the snapshot qcow2.
    SnapshotPrepareProgress {
        /// The guest mount path of the snapshot.
        label: String,
        /// The bytes prepared so far.
        done_bytes: u64,
        /// The total bytes of the snapshot disk.
        total_bytes: u64,
    },

    /// The disk of one snapshot finished preparation.
    ///
    /// `completed` is `true` on success. It is `false` after a failure.
    SnapshotPrepareFinished {
        /// The guest mount path of the snapshot.
        label: String,
        /// The bytes prepared.
        done_bytes: u64,
        /// The total bytes of the snapshot disk.
        total_bytes: u64,
        /// The time the preparation took.
        elapsed: Duration,
        /// True when the snapshot disk is ready.
        completed: bool,
    },
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    assert_send_sync::<Progress>();
    assert_send_sync::<ProgressEvent>();
    assert_send_sync::<ProgressThrottle>();
    assert_send_sync::<dyn ProgressSink>();
};

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use super::{Progress, ProgressEvent, ProgressThrottle};

    #[test]
    fn a_closure_receives_each_event() -> Result<(), Box<dyn std::error::Error>> {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = seen.clone();
        let progress = Progress::from_closure(move |event| {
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
    fn throttle_reports_after_the_byte_step() {
        let baseline = Instant::now();
        let mut throttle =
            ProgressThrottle::new_with_steps_at(1024, Duration::from_secs(3600), baseline);

        assert!(
            !throttle.should_report_at(512, baseline),
            "512 bytes must not report"
        );
        assert!(
            throttle.should_report_at(1024, baseline),
            "1024 bytes must report"
        );
        assert!(
            !throttle.should_report_at(1025, baseline),
            "one byte must not report"
        );
        assert!(
            throttle.should_report_at(2048, baseline),
            "2048 bytes must report"
        );
    }

    #[test]
    fn throttle_reports_after_the_time_step() {
        let baseline = Instant::now();
        let mut throttle = ProgressThrottle::new_with_steps_at(u64::MAX, Duration::ZERO, baseline);

        assert!(
            throttle.should_report_at(1, baseline),
            "one byte must report"
        );
        assert!(
            !throttle.should_report_at(1, baseline),
            "no growth must not report"
        );
        assert!(
            throttle.should_report_at(2, baseline),
            "new growth must report"
        );
    }

    #[test]
    fn throttle_reports_at_the_fabricated_time_step() {
        let baseline = Instant::now();
        let step = Duration::from_secs(10);
        let mut throttle = ProgressThrottle::new_with_steps_at(u64::MAX, step, baseline);

        assert!(
            !throttle.should_report_at(1, baseline + step - Duration::from_nanos(1)),
            "below the time step must not report"
        );
        assert!(
            throttle.should_report_at(1, baseline + step),
            "at the time step must report"
        );
    }

    #[test]
    fn throttle_never_reports_a_regression() {
        let baseline = Instant::now();
        let later = baseline + Duration::from_secs(3600);
        let mut throttle = ProgressThrottle::new_with_steps_at(1024, Duration::ZERO, baseline);

        assert!(
            throttle.should_report_at(2048, baseline),
            "growth past the byte step must report"
        );
        assert!(
            !throttle.should_report_at(1024, later),
            "a regression must not report even when time is due"
        );
        assert!(
            !throttle.should_report_at(2048, later),
            "no growth must not report"
        );
    }

    #[test]
    fn throttle_first_zero_call_never_reports() {
        let baseline = Instant::now();
        let mut throttle = ProgressThrottle::new_with_steps_at(1024, Duration::ZERO, baseline);

        assert!(
            !throttle.should_report_at(0, baseline + Duration::from_secs(3600)),
            "a first call at zero bytes must not report"
        );
    }

    #[test]
    fn throttle_accepts_the_maximum_byte_count() {
        let baseline = Instant::now();
        let mut throttle =
            ProgressThrottle::new_with_steps_at(1024, Duration::from_secs(3600), baseline);

        assert!(
            throttle.should_report_at(u64::MAX, baseline),
            "the maximum byte count must report"
        );
        assert!(
            !throttle.should_report_at(u64::MAX, baseline),
            "no growth at the maximum must not report"
        );
    }

    #[test]
    fn clones_share_one_sink() -> Result<(), Box<dyn std::error::Error>> {
        let seen = Arc::new(Mutex::new(0_u32));
        let counted = seen.clone();
        let progress = Progress::from_closure(move |_event| {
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
