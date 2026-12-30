//! Progress lines for the main crate.
//!
//! The renderer writes to standard error only. Standard output stays
//! free for result lines and guest output. A terminal shows active
//! bars. Each finished layer keeps one line. A pipe or CI log shows
//! the same finished lines without updates. Step lines, report
//! lines, warnings, and errors are force lines. A force line shows
//! in each mode.
//! Pull lines keep the Docker pull facts. The digest line stays in
//! each mode. Downloaded layer states and sizes stay in each mode.
//! Cached layers and the pull status show only in verbose mode.
//! Each stage with a start and a finish pins progress lines.
//! Volume compact and save stages pin lines with the plain volume name
//! and byte counts. A cancelled save pins its cancellation line and
//! clears its bar. Pre-boot preparation pins a start line, an outcome
//! line, and a report line for the phase and for each volume or
//! snapshot. It shows elapsed time and byte progress. The form is the
//! cakwe form. Each app line starts with `[cakwe]`. Layer lines form
//! one table.
//! The colon after each layer label sits in the same column on each
//! layer line.
//! The animated bars use the `indicatif` crate. The library computes
//! the bar width. Plain lines keep the cakwe form.
//! With an active bar, a force line suspends the bars around the write.
//! A force line writes straight to standard error with no active bar.
//! An interrupt confirmation countdown shows one transient bar in
//! animated mode and writes no countdown line in plain mode. The
//! animated bar is the single interrupt message. The client UI layer
//! skips the duplicate warning line through
//! `interrupt_countdown_visible` while the bar shows. Plain mode
//! keeps the warning line.
//!
//! The lines use ASCII only. The sink must not panic.
//! A write error drops the line and does not stop the work.

use std::collections::HashMap;
use std::io::{IsTerminal, Write};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use cakwe_progress::{ProgressEvent, ProgressThrottle};
use indicatif::{MultiProgress, ProgressBar, ProgressDrawTarget, ProgressStyle};

/// The layer label column width. Each layer colon sits after this
/// many cells. The layer lines form one table. Other lines do not
/// take part in the table and keep their natural form.
const LAYER_LABEL_WIDTH: usize = 12;
/// The redraw rate for animated bars in updates per second.
const BAR_REDRAW_HZ: u8 = 10;
/// The plain-mode interval for queued line updates.
///
/// The first plain line prints at once.
/// A later plain tick line waits for this interval.
const QUEUED_PLAIN_INTERVAL: Duration = Duration::from_secs(30);

/// How the renderer writes progress lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Write one plain line per finished stage or layer. Use for pipes and CI.
    Plain,
    /// Update active bars in place. Use for a terminal.
    Animated,
}

/// The key of one animated bar.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum BarKey {
    /// The bar for one layer download. The value is the layer digest.
    LayerDownload(String),
    /// The bar for one layer extraction. The value is the layer digest.
    LayerExtract(String),
    /// The bar for the disk conversion stage.
    DiskConvert,
    /// The bar for the archive export stage.
    Export,
    /// The bar for one snapshot spool. The value is the snapshot label.
    SnapshotSpool(String),
    /// The bar for one snapshot upload. The value is the snapshot label.
    SnapshotUpload(String),
    /// The bar for one volume compaction. The value is the plain volume name.
    VolumeCompact(String),
    /// The bar for one volume save. The value is the plain volume name.
    VolumeSave(String),
    /// The bar for one volume preparation. The value is the plain volume name.
    VolumePrepare(String),
    /// The bar for one snapshot preparation. The value is the snapshot label.
    SnapshotPrepare(String),
    /// The bar for one queued admission wait.
    Queued,
    /// The bar for one interrupt confirmation countdown.
    Interrupt,
}

/// The mutable state for one renderer.
#[derive(Debug, Default)]
struct State {
    /// The image layer count from the base disk start event.
    base_layers: Option<usize>,
    /// The active animated bars by stage key.
    bars: HashMap<BarKey, ProgressBar>,
    /// The plain-mode progress line gates by stage key.
    plain_gates: HashMap<BarKey, PlainProgressGate>,
    /// The active queued wait. The value is `None` before the first notice.
    queued: Option<QueuedState>,
    /// The queued display finished flag for this run.
    queued_done: bool,
    /// The active interrupt confirmation countdown.
    interrupt: Option<InterruptCountdown>,
}

/// The percent step of one plain progress decile.
///
/// A due line pins only at a new decile of the percent done.
const DECILE_STEP: u64 = 10;

/// The gate for plain progress lines of one stage.
///
/// The byte and time throttle decides when a line is due.
/// The decile decides whether a due line pins.
/// The decile is the percent done in steps of ten.
#[derive(Debug, Default)]
struct PlainProgressGate {
    /// The byte and time throttle of the stage.
    throttle: ProgressThrottle,
    /// The decile of the last pinned line.
    last_decile: u64,
}

/// The state of one queued admission wait.
#[derive(Debug)]
struct QueuedState {
    /// The receipt time of the first notice.
    started: Instant,
    /// The wait reason text.
    reason: String,
    /// The latest queue position. The value is `None` when unknown.
    position: Option<u32>,
    /// The time of the last plain line. The value is `None` before the first line.
    last_plain: Option<Instant>,
}

/// The action that a confirming interrupt cancels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InterruptTarget {
    /// Stop the running job.
    StopJob,
    /// Cancel the volume saves that still run.
    CancelVolumeSaves,
}

impl InterruptTarget {
    /// Return the action phrase for one countdown line.
    fn phrase(self) -> &'static str {
        match self {
            Self::StopJob => "stop job",
            Self::CancelVolumeSaves => "cancel volume saves",
        }
    }
}

/// The state of one interrupt confirmation countdown.
#[derive(Debug)]
struct InterruptCountdown {
    /// The deadline of the confirmation window.
    deadline: Instant,
    /// The action that a confirming interrupt cancels.
    target: InterruptTarget,
}

impl InterruptCountdown {
    /// Create one countdown from a window length and a start time.
    fn new(target: InterruptTarget, window: Duration, now: Instant) -> Self {
        Self {
            deadline: now + window,
            target,
        }
    }

    /// Return the time left before the deadline at `now`.
    fn remaining(&self, now: Instant) -> Duration {
        self.deadline.saturating_duration_since(now)
    }

    /// Return the whole seconds left for display at `now`.
    ///
    /// The value rounds up so the first second keeps the full window
    /// count. The value is zero at the deadline.
    fn remaining_seconds(&self, now: Instant) -> u64 {
        let remaining = self.remaining(now);
        let seconds = remaining.as_secs();
        if remaining.subsec_nanos() == 0 {
            seconds
        } else {
            seconds.saturating_add(1)
        }
    }
}

/// The state of the reentrant terminal lock.
#[derive(Debug, Default)]
struct TerminalLockState {
    /// The thread that holds the lock. The value is `None` when free.
    owner: Option<ThreadId>,
    /// The hold count of the owner thread.
    depth: usize,
}

/// A lock for terminal writes. One thread may take the lock again.
///
/// The step printer holds the lock and emits an app line. The layer
/// renders the line on the same thread. The layer takes the lock
/// again. A plain mutex would block the thread at that point.
/// Other threads wait until the hold count drops to zero.
///
/// Poison recovery resets the owner and the depth. A poisoned
/// inner mutex means the holder panicked. The previous owner
/// thread is gone. No other thread can hold a reentrant depth.
/// The guard drop never panics. A panic in drop during unwind
/// aborts the process. The recovery path only decrements and
/// notifies.
#[derive(Debug, Default)]
pub(crate) struct TerminalLock {
    /// The lock state.
    state: Mutex<TerminalLockState>,
    /// The signal for threads that wait for the lock.
    released: Condvar,
}

/// The guard for one take of a [`TerminalLock`].
#[derive(Debug)]
pub(crate) struct TerminalGuard<'a> {
    /// The lock that the guard holds.
    lock: &'a TerminalLock,
}

impl TerminalLock {
    /// Recover a poisoned state guard with no owner and no depth.
    fn reset_poisoned(
        poisoned: std::sync::PoisonError<std::sync::MutexGuard<'_, TerminalLockState>>,
    ) -> std::sync::MutexGuard<'_, TerminalLockState> {
        let mut guard = poisoned.into_inner();
        guard.owner = None;
        guard.depth = 0;
        guard
    }

    /// Take the lock for the current thread. Take it again if held.
    pub(crate) fn lock(&self) -> TerminalGuard<'_> {
        let current = std::thread::current().id();
        let mut state = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => Self::reset_poisoned(poisoned),
        };
        loop {
            match state.owner {
                None => {
                    state.owner = Some(current);
                    state.depth = 1;
                    break;
                }
                Some(owner) if owner == current => {
                    state.depth = state.depth.saturating_add(1);
                    break;
                }
                Some(_) => {
                    state = match self.released.wait(state) {
                        Ok(guard) => guard,
                        Err(poisoned) => Self::reset_poisoned(poisoned),
                    };
                }
            }
        }
        TerminalGuard { lock: self }
    }
}

impl Drop for TerminalGuard<'_> {
    fn drop(&mut self) {
        // Never panic here. A panic in drop during unwind aborts.
        let mut state = match self.lock.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        state.depth = state.depth.saturating_sub(1);
        if state.depth == 0 {
            state.owner = None;
            self.lock.released.notify_all();
        }
    }
}

/// One progress step in the form that the client renders.
///
/// The client layer builds this value from tracing fields. The value
/// mirrors the core progress event. The core event type is not
/// constructible outside its crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UiProgress {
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
        size_bytes: u64,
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
        size_bytes: u64,
        /// The time the download took in milliseconds.
        elapsed_ms: u64,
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
        size_bytes: u64,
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
        /// The time the merge took in milliseconds.
        elapsed_ms: u64,
    },
    /// The raw disk conversion to qcow2 made progress.
    DiskConvertProgress {
        /// The bytes converted so far.
        done_bytes: u64,
        /// The raw disk size in bytes.
        total_bytes: u64,
    },
    /// The archive export starts.
    ExportStarted {
        /// The total regular file bytes in the archive.
        total_bytes: u64,
    },
    /// The archive export wrote more file data.
    ExportProgress {
        /// The file bytes written so far.
        done_bytes: u64,
        /// The total regular file bytes in the archive.
        total_bytes: u64,
    },
    /// The archive export finished.
    ExportFinished {
        /// The regular file bytes written to the archive.
        done_bytes: u64,
        /// The total regular file bytes in the archive.
        total_bytes: u64,
    },
    /// The spool of one snapshot to a local tar file starts.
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
        /// The regular file bytes copied so far.
        done_bytes: u64,
        /// The total regular file bytes in the snapshot directory.
        total_bytes: u64,
    },
    /// The spool of one snapshot finished.
    SnapshotSpoolFinished {
        /// The name of the snapshot.
        label: String,
        /// The regular file bytes copied.
        done_bytes: u64,
        /// The total regular file bytes in the snapshot directory.
        total_bytes: u64,
    },
    /// The upload of one snapshot spool starts.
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
    /// The compaction of one volume starts.
    ///
    /// The byte counts cover the source qcow2 virtual disk size. Compaction
    /// skips holes, so progress can advance quickly over unallocated ranges.
    VolumeCompactStarted {
        /// The plain volume name.
        label: String,
        /// The source qcow2 virtual disk size in bytes.
        total_bytes: u64,
    },
    /// The compaction of one volume made progress.
    ///
    /// Plain mode throttles progress lines through the shared plain gate.
    VolumeCompactProgress {
        /// The plain volume name.
        label: String,
        /// The covered virtual offset in bytes, including skipped ranges.
        done_bytes: u64,
        /// The source qcow2 virtual disk size in bytes.
        total_bytes: u64,
    },
    /// The compaction of one volume finished.
    ///
    /// A normal completion reports `done_bytes` equal to `total_bytes` and
    /// `completed` true. A cancellation, error, or unsupported result after
    /// the start reports the current offset and `completed` false.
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
    /// The save of one volume to the store starts.
    ///
    /// The event fires after optional compaction and before zstd. The
    /// byte counts cover the qcow2 input passed to zstd.
    VolumeSaveStarted {
        /// The plain volume name.
        label: String,
        /// The qcow2 input size in bytes passed to zstd after compaction.
        total_bytes: u64,
    },
    /// The save of one volume made progress.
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
    VolumeSaveCancelled {
        /// The plain volume name.
        label: String,
        /// The last reported zstd input bytes consumed.
        done_bytes: u64,
        /// The qcow2 input size in bytes passed to zstd after compaction.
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
    /// Pre-boot volume and snapshot preparation starts.
    PrepareStarted {
        /// The number of volumes to prepare.
        volumes: usize,
        /// The number of snapshots to prepare.
        snapshots: usize,
    },
    /// Pre-boot preparation ends.
    PrepareFinished {
        /// The time the preparation took in milliseconds.
        elapsed_ms: u64,
        /// True when all preparation work completed.
        completed: bool,
    },
    /// One volume copy starts to prepare.
    VolumePrepareStarted {
        /// The plain volume name.
        label: String,
        /// The total bytes of the preparation.
        total_bytes: u64,
    },
    /// One volume copy made preparation progress.
    VolumePrepareProgress {
        /// The plain volume name.
        label: String,
        /// The bytes prepared so far.
        done_bytes: u64,
        /// The total bytes of the preparation.
        total_bytes: u64,
    },
    /// One volume copy finished preparation.
    VolumePrepareFinished {
        /// The plain volume name.
        label: String,
        /// The bytes prepared.
        done_bytes: u64,
        /// The total bytes of the preparation.
        total_bytes: u64,
        /// The time the preparation took in milliseconds.
        elapsed_ms: u64,
        /// True when the copy is ready.
        completed: bool,
    },
    /// One snapshot disk starts to prepare.
    SnapshotPrepareStarted {
        /// The guest mount path of the snapshot.
        label: String,
    },
    /// One snapshot disk made preparation progress.
    SnapshotPrepareProgress {
        /// The guest mount path of the snapshot.
        label: String,
        /// The bytes prepared so far.
        done_bytes: u64,
        /// The total bytes of the snapshot disk.
        total_bytes: u64,
    },
    /// One snapshot disk finished preparation.
    SnapshotPrepareFinished {
        /// The guest mount path of the snapshot.
        label: String,
        /// The bytes prepared.
        done_bytes: u64,
        /// The total bytes of the snapshot disk.
        total_bytes: u64,
        /// The time the preparation took in milliseconds.
        elapsed_ms: u64,
        /// True when the snapshot disk is ready.
        completed: bool,
    },
}

impl UiProgress {
    /// Return the done and total bytes of one byte progress event.
    ///
    /// The function returns `None` for an event with no byte count.
    pub(crate) fn byte_counts(&self) -> Option<(u64, u64)> {
        match self {
            Self::LayerDownloadProgress {
                done_bytes,
                total_bytes,
                ..
            }
            | Self::LayerExtractProgress {
                done_bytes,
                total_bytes,
                ..
            }
            | Self::DiskConvertProgress {
                done_bytes,
                total_bytes,
            }
            | Self::ExportProgress {
                done_bytes,
                total_bytes,
            }
            | Self::SnapshotSpoolProgress {
                done_bytes,
                total_bytes,
                ..
            }
            | Self::SnapshotUploadProgress {
                done_bytes,
                total_bytes,
                ..
            }
            | Self::VolumeCompactProgress {
                done_bytes,
                total_bytes,
                ..
            }
            | Self::VolumeSaveProgress {
                done_bytes,
                total_bytes,
                ..
            }
            | Self::VolumePrepareProgress {
                done_bytes,
                total_bytes,
                ..
            }
            | Self::SnapshotPrepareProgress {
                done_bytes,
                total_bytes,
                ..
            } => Some((*done_bytes, *total_bytes)),
            _ => None,
        }
    }
}

/// The conversion from one core progress event to the client form.
impl UiProgress {
    /// Convert one core progress event to the client form.
    ///
    /// The logging bridge calls this function to build each event. The
    /// function drops nothing. Each field keeps its source value.
    /// A future core variant converts to `None` until a form exists.
    pub(crate) fn from_event(event: &ProgressEvent) -> Option<Self> {
        Some(match event {
            ProgressEvent::PullStarted { reference } => Self::PullStarted {
                reference: reference.clone(),
            },
            ProgressEvent::ManifestResolved {
                manifest_digest,
                platform,
                layers,
                total_layer_bytes,
            } => Self::ManifestResolved {
                manifest_digest: manifest_digest.clone(),
                platform: platform.clone(),
                layers: *layers,
                total_layer_bytes: *total_layer_bytes,
            },
            ProgressEvent::LayerDownloadStarted {
                index,
                total,
                digest,
                total_bytes,
            } => Self::LayerDownloadStarted {
                index: *index,
                total: *total,
                digest: digest.clone(),
                size_bytes: *total_bytes,
            },
            ProgressEvent::LayerDownloadProgress {
                index,
                total,
                digest,
                done_bytes,
                total_bytes,
            } => Self::LayerDownloadProgress {
                index: *index,
                total: *total,
                digest: digest.clone(),
                done_bytes: *done_bytes,
                total_bytes: *total_bytes,
            },
            ProgressEvent::LayerDownloaded {
                index,
                total,
                digest,
                total_bytes,
                elapsed,
            } => Self::LayerDownloaded {
                index: *index,
                total: *total,
                digest: digest.clone(),
                size_bytes: *total_bytes,
                elapsed_ms: duration_ms(*elapsed),
            },
            ProgressEvent::LayerCached {
                index,
                total,
                digest,
                total_bytes,
            } => Self::LayerCached {
                index: *index,
                total: *total,
                digest: digest.clone(),
                size_bytes: *total_bytes,
            },
            ProgressEvent::PullFinished {
                reference,
                manifest_digest,
                downloaded_layers,
                cached_layers,
                image_existed,
            } => Self::PullFinished {
                reference: reference.clone(),
                manifest_digest: manifest_digest.clone(),
                downloaded: *downloaded_layers,
                cached: *cached_layers,
                image_existed: *image_existed,
            },
            ProgressEvent::BaseDiskBuildStarted {
                reference,
                manifest_digest,
                layers,
            } => Self::BaseDiskBuildStarted {
                reference: reference.clone(),
                manifest_digest: manifest_digest.clone(),
                layers: *layers,
            },
            ProgressEvent::LayerExtractStarted {
                index,
                total,
                digest,
            } => Self::LayerExtractStarted {
                index: *index,
                total: *total,
                digest: digest.clone(),
            },
            ProgressEvent::LayerExtractProgress {
                index,
                total,
                digest,
                done_bytes,
                total_bytes,
            } => Self::LayerExtractProgress {
                index: *index,
                total: *total,
                digest: digest.clone(),
                done_bytes: *done_bytes,
                total_bytes: *total_bytes,
            },
            ProgressEvent::LayerExtracted {
                index,
                total,
                digest,
                elapsed,
            } => Self::LayerExtracted {
                index: *index,
                total: *total,
                digest: digest.clone(),
                elapsed_ms: duration_ms(*elapsed),
            },
            ProgressEvent::DiskConvertProgress {
                done_bytes,
                total_bytes,
            } => Self::DiskConvertProgress {
                done_bytes: *done_bytes,
                total_bytes: *total_bytes,
            },
            ProgressEvent::ExportStarted { total_bytes } => Self::ExportStarted {
                total_bytes: *total_bytes,
            },
            ProgressEvent::ExportProgress {
                done_bytes,
                total_bytes,
            } => Self::ExportProgress {
                done_bytes: *done_bytes,
                total_bytes: *total_bytes,
            },
            ProgressEvent::ExportFinished {
                done_bytes,
                total_bytes,
            } => Self::ExportFinished {
                done_bytes: *done_bytes,
                total_bytes: *total_bytes,
            },
            ProgressEvent::SnapshotSpoolStarted { label, total_bytes } => {
                Self::SnapshotSpoolStarted {
                    label: label.clone(),
                    total_bytes: *total_bytes,
                }
            }
            ProgressEvent::SnapshotSpoolProgress {
                label,
                done_bytes,
                total_bytes,
            } => Self::SnapshotSpoolProgress {
                label: label.clone(),
                done_bytes: *done_bytes,
                total_bytes: *total_bytes,
            },
            ProgressEvent::SnapshotSpoolFinished {
                label,
                done_bytes,
                total_bytes,
            } => Self::SnapshotSpoolFinished {
                label: label.clone(),
                done_bytes: *done_bytes,
                total_bytes: *total_bytes,
            },
            ProgressEvent::SnapshotUploadStarted { label, total_bytes } => {
                Self::SnapshotUploadStarted {
                    label: label.clone(),
                    total_bytes: *total_bytes,
                }
            }
            ProgressEvent::SnapshotUploadProgress {
                label,
                done_bytes,
                total_bytes,
            } => Self::SnapshotUploadProgress {
                label: label.clone(),
                done_bytes: *done_bytes,
                total_bytes: *total_bytes,
            },
            ProgressEvent::SnapshotUploadFinished {
                label,
                done_bytes,
                total_bytes,
            } => Self::SnapshotUploadFinished {
                label: label.clone(),
                done_bytes: *done_bytes,
                total_bytes: *total_bytes,
            },
            ProgressEvent::VolumeCompactStarted { label, total_bytes } => {
                Self::VolumeCompactStarted {
                    label: label.clone(),
                    total_bytes: *total_bytes,
                }
            }
            ProgressEvent::VolumeCompactProgress {
                label,
                done_bytes,
                total_bytes,
            } => Self::VolumeCompactProgress {
                label: label.clone(),
                done_bytes: *done_bytes,
                total_bytes: *total_bytes,
            },
            ProgressEvent::VolumeCompactFinished {
                label,
                done_bytes,
                total_bytes,
                completed,
            } => Self::VolumeCompactFinished {
                label: label.clone(),
                done_bytes: *done_bytes,
                total_bytes: *total_bytes,
                completed: *completed,
            },
            ProgressEvent::VolumeSaveStarted { label, total_bytes } => Self::VolumeSaveStarted {
                label: label.clone(),
                total_bytes: *total_bytes,
            },
            ProgressEvent::VolumeSaveProgress {
                label,
                done_bytes,
                total_bytes,
            } => Self::VolumeSaveProgress {
                label: label.clone(),
                done_bytes: *done_bytes,
                total_bytes: *total_bytes,
            },
            ProgressEvent::VolumeSaveFinished {
                label,
                done_bytes,
                total_bytes,
                stored_bytes,
            } => Self::VolumeSaveFinished {
                label: label.clone(),
                done_bytes: *done_bytes,
                total_bytes: *total_bytes,
                stored_bytes: *stored_bytes,
            },
            ProgressEvent::VolumeSaveCancelled {
                label,
                done_bytes,
                total_bytes,
            } => Self::VolumeSaveCancelled {
                label: label.clone(),
                done_bytes: *done_bytes,
                total_bytes: *total_bytes,
            },
            ProgressEvent::DiskStored {
                virtual_bytes,
                stored_bytes,
            } => Self::DiskStored {
                virtual_bytes: *virtual_bytes,
                stored_bytes: *stored_bytes,
            },
            ProgressEvent::BaseDiskReady {
                manifest_digest,
                virtual_bytes,
                stored_bytes,
            } => Self::BaseDiskReady {
                manifest_digest: manifest_digest.clone(),
                virtual_bytes: *virtual_bytes,
                stored_bytes: *stored_bytes,
            },
            ProgressEvent::BaseDiskCached { manifest_digest } => Self::BaseDiskCached {
                manifest_digest: manifest_digest.clone(),
            },
            ProgressEvent::PrepareStarted { volumes, snapshots } => Self::PrepareStarted {
                volumes: *volumes,
                snapshots: *snapshots,
            },
            ProgressEvent::PrepareFinished { elapsed, completed } => Self::PrepareFinished {
                elapsed_ms: duration_ms(*elapsed),
                completed: *completed,
            },
            ProgressEvent::VolumePrepareStarted { label, total_bytes } => {
                Self::VolumePrepareStarted {
                    label: label.clone(),
                    total_bytes: *total_bytes,
                }
            }
            ProgressEvent::VolumePrepareProgress {
                label,
                done_bytes,
                total_bytes,
            } => Self::VolumePrepareProgress {
                label: label.clone(),
                done_bytes: *done_bytes,
                total_bytes: *total_bytes,
            },
            ProgressEvent::VolumePrepareFinished {
                label,
                done_bytes,
                total_bytes,
                elapsed,
                completed,
            } => Self::VolumePrepareFinished {
                label: label.clone(),
                done_bytes: *done_bytes,
                total_bytes: *total_bytes,
                elapsed_ms: duration_ms(*elapsed),
                completed: *completed,
            },
            ProgressEvent::SnapshotPrepareStarted { label } => Self::SnapshotPrepareStarted {
                label: label.clone(),
            },
            ProgressEvent::SnapshotPrepareProgress {
                label,
                done_bytes,
                total_bytes,
            } => Self::SnapshotPrepareProgress {
                label: label.clone(),
                done_bytes: *done_bytes,
                total_bytes: *total_bytes,
            },
            ProgressEvent::SnapshotPrepareFinished {
                label,
                done_bytes,
                total_bytes,
                elapsed,
                completed,
            } => Self::SnapshotPrepareFinished {
                label: label.clone(),
                done_bytes: *done_bytes,
                total_bytes: *total_bytes,
                elapsed_ms: duration_ms(*elapsed),
                completed: *completed,
            },
            _ => return None,
        })
    }
}

/// Return a duration in milliseconds. Cap the value at `u64` range.
fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Format one queued elapsed time.
///
/// A time below one minute uses plain seconds.
/// A later time uses minutes and two digit seconds.
pub(crate) fn format_queued_elapsed(elapsed: Duration) -> String {
    let total_seconds = elapsed.as_secs();
    if total_seconds < 60 {
        format!("{total_seconds}s")
    } else {
        format!("{}m{:02}s", total_seconds / 60, total_seconds % 60)
    }
}

/// Format one queued wait line.
///
/// The line starts with the `[cakwe]` prefix.
/// An empty reason names the resources.
/// An unknown position omits the position part.
pub(crate) fn format_queued_line(reason: &str, elapsed: Duration, position: Option<u32>) -> String {
    let reason = if reason.is_empty() {
        "resources"
    } else {
        reason
    };
    let elapsed = format_queued_elapsed(elapsed);
    match position {
        Some(position) => {
            format!("[cakwe] queued: waiting for {reason} ({elapsed}, position {position})")
        }
        None => format!("[cakwe] queued: waiting for {reason} ({elapsed})"),
    }
}

/// Format the final queued line for one finished wait.
///
/// The line starts with the `[cakwe]` prefix.
/// An empty reason names the resources.
pub(crate) fn format_queued_final_line(reason: &str, elapsed: Duration) -> String {
    let reason = if reason.is_empty() {
        "resources"
    } else {
        reason
    };
    format!(
        "[cakwe] queued for {}: waiting for {reason}",
        format_queued_elapsed(elapsed)
    )
}

/// Format one interrupt confirmation countdown line.
///
/// The line starts with the `[cakwe]` prefix.
/// `remaining_seconds` is the whole seconds left before the deadline.
pub(crate) fn format_interrupt_line(target: InterruptTarget, remaining_seconds: u64) -> String {
    format!(
        "[cakwe] interrupt: press Ctrl+C again within {remaining_seconds}s to {}",
        target.phrase()
    )
}

/// A progress renderer for standard error.
///
/// Every terminal write takes the terminal lock first. Code that
/// also needs the state lock takes it second. Guest output writes
/// through the step printer take the same terminal lock. One app
/// line or one guest block therefore never lands inside another.
/// The lock is reentrant. The layer takes it again on the thread
/// that holds it. The hold count drops at each guard drop.
pub(crate) struct TerminalProgress {
    /// The output mode for this renderer.
    mode: Mode,
    /// Show cached layers and disk details.
    verbose: bool,
    /// The renderer state behind one lock.
    state: Mutex<State>,
    /// The lock for every write to the terminal.
    terminal_lock: Arc<TerminalLock>,
    /// The bar collection for animated mode. The value is `None`
    /// in plain mode. Bars exist only on a terminal.
    multi: Option<MultiProgress>,
    /// The app lines captured in tests.
    #[cfg(test)]
    capture: Mutex<Vec<String>>,
}

impl TerminalProgress {
    /// Create a renderer from the verbose flag and the terminal.
    ///
    /// A pipe, a CI run, or `TERM=dumb` selects plain lines.
    /// A terminal selects animated bars.
    pub(crate) fn from_env(verbose: bool) -> Arc<Self> {
        let is_tty = std::io::stderr().is_terminal();
        let in_ci = env_present("CI") || env_present("GITHUB_ACTIONS");
        let dumb = std::env::var("TERM").is_ok_and(|term| term == "dumb");
        let mode = select_mode(is_tty, in_ci, dumb);
        let target = if mode == Mode::Animated {
            ProgressDrawTarget::stderr_with_hz(BAR_REDRAW_HZ)
        } else {
            ProgressDrawTarget::hidden()
        };
        Arc::new(Self::with_draw_target(mode, verbose, target))
    }

    /// Create a renderer with one mode and one bar draw target.
    ///
    /// Tests use a hidden draw target. Production uses standard error.
    fn with_draw_target(mode: Mode, verbose: bool, target: ProgressDrawTarget) -> Self {
        let multi = if mode == Mode::Animated {
            Some(MultiProgress::with_draw_target(target))
        } else {
            None
        };
        Self {
            mode,
            verbose,
            state: Mutex::new(State::default()),
            terminal_lock: Arc::new(TerminalLock::default()),
            multi,
            #[cfg(test)]
            capture: Mutex::new(Vec::new()),
        }
    }

    /// Create a renderer with one mode. Tests use this constructor.
    ///
    /// Animated mode uses a hidden draw target. Tests assert bar
    /// state and captured lines. Tests do not assert terminal bytes.
    #[cfg(test)]
    pub(crate) fn with_mode(mode: Mode, verbose: bool) -> Self {
        Self::with_draw_target(mode, verbose, ProgressDrawTarget::hidden())
    }

    /// Return the shared terminal lock.
    ///
    /// The step printer takes this lock around guest writes. The
    /// lock order is terminal first and state second, everywhere.
    pub(crate) fn terminal_lock(&self) -> Arc<TerminalLock> {
        self.terminal_lock.clone()
    }

    /// Return the bar collection for guest writes. The step printer
    /// suspends the bars around each guest write in animated mode.
    pub(crate) fn multi_progress(&self) -> Option<MultiProgress> {
        self.multi.clone()
    }

    /// Return `true` when one bar is active.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal. Resuming on poisoned progress state can corrupt the render"
    )]
    pub(crate) fn has_active_bars(&self) -> bool {
        let state = self.state.lock().expect("progress state lock poisoned");
        !state.bars.is_empty()
    }

    /// Return `true` when a queued wait is active.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal. Resuming on poisoned progress state can corrupt the render"
    )]
    pub(crate) fn queued_active(&self) -> bool {
        let state = self.state.lock().expect("progress state lock poisoned");
        state.queued.is_some() && !state.queued_done
    }

    /// Record one queued notice and render the queued line.
    ///
    /// The first notice stamps the receipt time.
    /// A later notice updates the reason and the position.
    /// A notice after the finish call does nothing.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal. Resuming on poisoned progress state can corrupt the render"
    )]
    pub(crate) fn note_queued(&self, reason: &str, position: Option<u32>) {
        let _terminal = self.terminal_lock.lock();
        let mut state = self.state.lock().expect("progress state lock poisoned");
        if state.queued_done {
            return;
        }
        match &mut state.queued {
            Some(queued) => {
                queued.reason = reason.to_owned();
                queued.position = position;
            }
            None => {
                state.queued = Some(QueuedState {
                    started: Instant::now(),
                    reason: reason.to_owned(),
                    position,
                    last_plain: None,
                });
            }
        }
        self.render_queued(&mut state);
    }

    /// Render the queued line again for one tick.
    ///
    /// Return `true` while a ticker must keep the tick loop.
    /// Return `false` after the finish call.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal. Resuming on poisoned progress state can corrupt the render"
    )]
    pub(crate) fn tick_queued(&self) -> bool {
        let _terminal = self.terminal_lock.lock();
        let mut state = self.state.lock().expect("progress state lock poisoned");
        if state.queued_done {
            return false;
        }
        self.render_queued(&mut state);
        true
    }

    /// Finish the queued display for this run. Print one final line.
    ///
    /// The call clears the transient queued bar. The call prints the
    /// final line only when a wait was active. Later calls do nothing.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal. Resuming on poisoned progress state can corrupt the render"
    )]
    pub(crate) fn finish_queued(&self) {
        let _terminal = self.terminal_lock.lock();
        let mut state = self.state.lock().expect("progress state lock poisoned");
        if state.queued_done {
            return;
        }
        state.queued_done = true;
        let Some(queued) = state.queued.take() else {
            return;
        };
        if let Some(bar) = state.bars.remove(&BarKey::Queued) {
            bar.finish_and_clear();
        }
        let line = format_queued_final_line(&queued.reason, queued.started.elapsed());
        self.write_line_held(&line, &state);
    }

    /// Start or restart one interrupt confirmation countdown.
    ///
    /// Animated mode shows one transient status bar. The bar replaces
    /// the duplicate client warning line while it is visible. Plain
    /// mode keeps the warning line only and writes no countdown line.
    pub(crate) fn start_interrupt_countdown(&self, target: InterruptTarget, window: Duration) {
        self.start_interrupt_countdown_at(target, window, Instant::now());
    }

    /// Start or restart one interrupt countdown at an explicit time.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal. Resuming on poisoned progress state can corrupt the render"
    )]
    fn start_interrupt_countdown_at(
        &self,
        target: InterruptTarget,
        window: Duration,
        now: Instant,
    ) {
        let _terminal = self.terminal_lock.lock();
        let mut state = self.state.lock().expect("progress state lock poisoned");
        state.interrupt = Some(InterruptCountdown::new(target, window, now));
        self.render_interrupt(&mut state, now);
    }

    /// Render the interrupt countdown for one tick.
    ///
    /// The remaining time comes from the countdown deadline. An expired
    /// countdown clears its bar and state. Plain mode writes no line.
    pub(crate) fn tick_interrupt_countdown(&self) {
        self.tick_interrupt_countdown_at(Instant::now());
    }

    /// Render or clear the interrupt countdown at an explicit time.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal. Resuming on poisoned progress state can corrupt the render"
    )]
    fn tick_interrupt_countdown_at(&self, now: Instant) {
        let _terminal = self.terminal_lock.lock();
        let mut state = self.state.lock().expect("progress state lock poisoned");
        self.render_interrupt(&mut state, now);
    }

    /// Clear the active interrupt countdown at once.
    ///
    /// The call clears the transient interrupt bar when one exists.
    /// Plain mode writes no line and clears no terminal cells.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal. Resuming on poisoned progress state can corrupt the render"
    )]
    pub(crate) fn clear_interrupt_countdown(&self) {
        let _terminal = self.terminal_lock.lock();
        let mut state = self.state.lock().expect("progress state lock poisoned");
        state.interrupt = None;
        if self.mode == Mode::Animated
            && let Some(bar) = state.bars.remove(&BarKey::Interrupt)
        {
            bar.finish_and_clear();
        }
    }

    /// Return `true` when the interrupt countdown bar is visible.
    ///
    /// The predicate holds only in animated mode with an active
    /// countdown. Plain mode keeps the countdown state and writes no
    /// bar. The client UI layer uses this predicate to skip the
    /// duplicate interrupt warning line.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal. Resuming on poisoned progress state can corrupt the render"
    )]
    pub(crate) fn interrupt_countdown_visible(&self) -> bool {
        if self.mode != Mode::Animated {
            return false;
        }
        let state = self.state.lock().expect("progress state lock poisoned");
        state.interrupt.is_some()
    }

    /// Render the active interrupt countdown. The caller holds both locks.
    ///
    /// Animated mode updates the transient bar in place. Plain mode
    /// writes no line. An expired countdown clears the bar and state.
    fn render_interrupt(&self, state: &mut State, now: Instant) {
        let Some(countdown) = state.interrupt.as_ref() else {
            return;
        };
        let target = countdown.target;
        let remaining_seconds = countdown.remaining_seconds(now);
        if remaining_seconds == 0 {
            state.interrupt = None;
            if self.mode == Mode::Animated
                && let Some(bar) = state.bars.remove(&BarKey::Interrupt)
            {
                bar.finish_and_clear();
            }
            return;
        }
        if self.mode == Mode::Animated {
            let line = format_interrupt_line(target, remaining_seconds);
            self.upsert_interrupt_bar(state, &line);
        }
    }

    /// Create the interrupt bar or update the interrupt bar in place.
    fn upsert_interrupt_bar(&self, state: &mut State, line: &str) {
        if let Some(bar) = state.bars.get(&BarKey::Interrupt) {
            bar.set_style(message_bar_style());
            bar.set_length(0);
            bar.set_position(0);
            bar.set_message(line.to_owned());
            return;
        }
        let Some(multi) = &self.multi else {
            return;
        };
        let bar = multi.add(ProgressBar::new(0));
        bar.set_style(message_bar_style());
        bar.set_message(line.to_owned());
        state.bars.insert(BarKey::Interrupt, bar);
    }

    /// Render the active queued line. The caller holds both locks.
    ///
    /// Animated mode updates the queued bar in place.
    /// Plain mode prints the first line at once.
    /// Plain mode prints a tick line at most once per plain interval.
    fn render_queued(&self, state: &mut State) {
        let Some(queued) = &state.queued else {
            return;
        };
        let line = format_queued_line(&queued.reason, queued.started.elapsed(), queued.position);
        if self.mode == Mode::Animated {
            self.upsert_queued_bar(state, &line);
            return;
        }
        let now = Instant::now();
        let due = queued
            .last_plain
            .is_none_or(|last| now.duration_since(last) >= QUEUED_PLAIN_INTERVAL);
        if due {
            self.write_line_held(&line, state);
            if let Some(queued) = &mut state.queued {
                queued.last_plain = Some(now);
            }
        }
    }

    /// Create the queued bar or update the queued bar in place.
    fn upsert_queued_bar(&self, state: &mut State, line: &str) {
        if let Some(bar) = state.bars.get(&BarKey::Queued) {
            bar.set_style(message_bar_style());
            bar.set_length(0);
            bar.set_position(0);
            bar.set_message(line.to_owned());
            return;
        }
        let Some(multi) = &self.multi else {
            return;
        };
        let bar = multi.add(ProgressBar::new(0));
        bar.set_style(message_bar_style());
        bar.set_message(line.to_owned());
        state.bars.insert(BarKey::Queued, bar);
    }

    /// Write one force line to standard error.
    ///
    /// The line shows in each mode. The line is not progress. Step
    /// lines, report lines, warnings, and errors use this call.
    /// An active bar suspends for the line. The bars draw again after.
    /// With no active bar the line writes straight to standard error.
    pub(crate) fn print_line(&self, line: &str) {
        let _terminal = self.terminal_lock.lock();
        self.write_line(line);
    }

    /// Write a block of force lines to standard error.
    ///
    /// The call takes the terminal lock once for the whole block.
    /// The lines show in each mode. Active bars suspend for the whole
    /// block. The bars draw again after. With no active bar the lines
    /// write straight to standard error.
    pub(crate) fn print_lines(&self, lines: &[String]) {
        let _terminal = self.terminal_lock.lock();
        let bars_active = self.has_active_bars();
        #[cfg(test)]
        for line in lines {
            self.capture_push(line.clone());
        }
        self.route_block(bars_active, || {
            for line in lines {
                Self::write_line_to_stderr(line);
            }
        });
    }

    /// Return the app lines that the renderer captured in tests.
    #[cfg(test)]
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal in tests too; a lost capture hides the failure under test"
    )]
    pub(crate) fn captured_lines(&self) -> Vec<String> {
        self.capture
            .lock()
            .expect("captured lines lock poisoned")
            .clone()
    }

    /// Return the active interrupt countdown target in tests.
    #[cfg(test)]
    pub(crate) fn interrupt_countdown_target(&self) -> Option<InterruptTarget> {
        let state = self.state.lock().ok()?;
        state.interrupt.as_ref().map(|countdown| countdown.target)
    }

    /// Return the active interrupt countdown bar message in tests.
    #[cfg(test)]
    pub(crate) fn interrupt_countdown_line(&self) -> Option<String> {
        let state = self.state.lock().ok()?;
        state
            .bars
            .get(&BarKey::Interrupt)
            .map(|bar| bar.message().to_string())
    }

    /// Record one captured line in tests.
    #[cfg(test)]
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal in tests too; a lost capture hides the failure under test"
    )]
    fn capture_push(&self, line: String) {
        self.capture
            .lock()
            .expect("captured lines lock poisoned")
            .push(line);
    }

    /// Write one line. The caller holds the terminal lock.
    ///
    /// The caller does not hold the state lock.
    /// The call takes the state lock to test for active bars.
    fn write_line(&self, line: &str) {
        self.route_line(line, self.has_active_bars());
    }

    /// Write one line with the state lock held.
    ///
    /// The caller holds the terminal lock and the state lock.
    fn write_line_held(&self, line: &str, state: &State) {
        self.route_line(line, !state.bars.is_empty());
    }

    /// Route one line by the active bar state. The caller holds the terminal lock.
    ///
    /// An active bar suspends for the line. The bars draw again after.
    /// With no active bar the line writes straight to standard error.
    /// The suspended write does not pass through indicatif line counting.
    /// A long line in a suspended write wraps with no miscounted erasure.
    fn route_line(&self, line: &str, bars_active: bool) {
        #[cfg(test)]
        self.capture_push(line.to_owned());
        self.route_block(bars_active, || Self::write_line_to_stderr(line));
    }

    /// Route one block of writes by the active bar state.
    ///
    /// The caller holds the terminal lock.
    /// An active bar suspends for the whole block. The bars draw again after.
    /// With no active bar the block writes straight to standard error.
    fn route_block<F>(&self, bars_active: bool, write: F)
    where
        F: FnOnce(),
    {
        match (&self.multi, line_route(self.multi.is_some(), bars_active)) {
            (Some(multi), LineRoute::Suspend) => {
                multi.suspend(write);
            }
            _ => write(),
        }
    }

    /// Write one line straight to standard error.
    fn write_line_to_stderr(line: &str) {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "{line}");
        let _ = stderr.flush();
    }

    /// Clear each active bar. Call this before a result line prints.
    ///
    /// A flow that ends on a progress event has no pinned line to
    /// finish a bar. The caller finishes explicitly so the result
    /// line starts on a clean line. Transient bars clear at once.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal. Resuming on poisoned progress state can corrupt the render"
    )]
    pub(crate) fn finish(&self) {
        let _terminal = self.terminal_lock.lock();
        let mut state = self.state.lock().expect("progress state lock poisoned");
        state.interrupt = None;
        for (_key, bar) in state.bars.drain() {
            bar.finish_and_clear();
        }
        state.plain_gates.clear();
    }

    /// Render one client progress event.
    fn report_progress_inner(&self, progress: &UiProgress, state: &mut State) {
        if self.mode == Mode::Animated {
            if progress.byte_counts().is_some() {
                self.report_transient(progress, state);
                return;
            }
            if let UiProgress::LayerDownloadStarted {
                digest, size_bytes, ..
            } = progress
            {
                let key = BarKey::LayerDownload(digest.clone());
                self.upsert_bar(
                    state,
                    key,
                    layer_line(digest, "downloading"),
                    0,
                    *size_bytes,
                );
                return;
            }
            if let UiProgress::LayerExtractStarted { index, digest, .. } = progress {
                if is_internal_layer(state, *index) && !self.verbose {
                    return;
                }
                let key = BarKey::LayerExtract(digest.clone());
                self.upsert_bar(state, key, layer_line(digest, "extracting"), 0, 0);
                return;
            }
            if let UiProgress::ExportStarted { total_bytes } = progress {
                let key = BarKey::Export;
                self.upsert_bar(
                    state,
                    key,
                    "[cakwe] export: exporting".to_owned(),
                    0,
                    *total_bytes,
                );
                return;
            }
            if let UiProgress::SnapshotSpoolStarted { label, total_bytes } = progress {
                let key = BarKey::SnapshotSpool(label.clone());
                self.upsert_bar(
                    state,
                    key,
                    snapshot_prefix(label, "copying"),
                    0,
                    *total_bytes,
                );
                return;
            }
            if let UiProgress::SnapshotUploadStarted { label, total_bytes } = progress {
                let key = BarKey::SnapshotUpload(label.clone());
                self.upsert_bar(
                    state,
                    key,
                    snapshot_prefix(label, "uploading"),
                    0,
                    *total_bytes,
                );
                return;
            }
            if let UiProgress::VolumeCompactStarted { label, total_bytes } = progress {
                let key = BarKey::VolumeCompact(label.clone());
                self.upsert_bar(
                    state,
                    key,
                    volume_prefix(label, "compacting"),
                    0,
                    *total_bytes,
                );
                return;
            }
            if let UiProgress::VolumeSaveStarted { label, total_bytes } = progress {
                let key = BarKey::VolumeSave(label.clone());
                self.upsert_bar(state, key, volume_prefix(label, "saving"), 0, *total_bytes);
                return;
            }
            if let UiProgress::VolumePrepareStarted { label, total_bytes } = progress {
                let key = BarKey::VolumePrepare(label.clone());
                self.upsert_bar(
                    state,
                    key,
                    volume_prefix(label, "preparing"),
                    0,
                    *total_bytes,
                );
                return;
            }
            if let UiProgress::SnapshotPrepareStarted { label } = progress {
                let key = BarKey::SnapshotPrepare(label.clone());
                self.upsert_bar(state, key, snapshot_prefix(label, "preparing"), 0, 0);
                return;
            }
        }
        let lines = pinned_lines(progress, state, self.verbose);
        if lines.is_empty() {
            if self.mode == Mode::Animated
                && let Some(key) = finished_bar_key(progress)
                && let Some(bar) = state.bars.remove(&key)
            {
                bar.finish_and_clear();
            }
            return;
        }
        if self.mode == Mode::Animated
            && let Some(key) = finished_bar_key(progress)
            && let Some(bar) = state.bars.remove(&key)
        {
            bar.finish_and_clear();
        }
        for line in &lines {
            self.write_line_held(line, state);
        }
    }

    /// Render one byte progress event as one animated bar.
    ///
    /// A complete event clears the bar at once. The throttle must
    /// never hide the final event. A hidden final event leaves the
    /// bar on screen for good. Internal agent layers show no bar
    /// without the verbose flag.
    fn report_transient(&self, progress: &UiProgress, state: &mut State) {
        if let UiProgress::LayerExtractProgress { index, .. } = progress
            && is_internal_layer(state, *index)
            && !self.verbose
        {
            return;
        }
        let Some((key, prefix, done, total)) = transient_spec(progress) else {
            return;
        };
        if total > 0 && done >= total {
            if let Some(bar) = state.bars.remove(&key) {
                bar.finish_and_clear();
            }
            return;
        }
        self.upsert_bar(state, key, prefix, done, total);
    }

    /// Create one bar or update one bar in place.
    ///
    /// The message after the bar shows the done byte count over the
    /// total byte count. The bar shows no percent.
    fn upsert_bar(&self, state: &mut State, key: BarKey, prefix: String, done: u64, total: u64) {
        let message = format_byte_values(done, total);
        if let Some(bar) = state.bars.get(&key) {
            bar.set_style(bar_style());
            bar.set_length(total);
            bar.set_position(done);
            bar.set_prefix(prefix);
            bar.set_message(message);
            return;
        }
        let Some(multi) = &self.multi else {
            return;
        };
        let bar = multi.add(ProgressBar::new(total));
        bar.set_style(bar_style());
        bar.set_position(done);
        bar.set_prefix(prefix);
        bar.set_message(message);
        state.bars.insert(key, bar);
    }

    /// Render one progress value. The call takes the terminal lock.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal. Resuming on poisoned progress state can corrupt the render"
    )]
    pub(crate) fn report_progress(&self, progress: &UiProgress) {
        let _terminal = self.terminal_lock.lock();
        let mut state = self.state.lock().expect("progress state lock poisoned");
        self.report_progress_inner(progress, &mut state);
    }
}

impl Drop for TerminalProgress {
    /// Clear each active bar when the last renderer reference drops.
    ///
    /// A failed pull or build can stop with a bar on screen. The drop
    /// clears each bar before the caller prints the error.
    fn drop(&mut self) {
        if self.mode != Mode::Animated {
            return;
        }
        let _terminal = self.terminal_lock.lock();
        // Keep the early return on poison. A panic in drop during
        // unwind aborts the process. Bar clearing here is teardown
        // best effort. The poisoned state means a render already
        // panicked on this thread.
        let Ok(state) = self.state.get_mut() else {
            return;
        };
        for bar in state.bars.values() {
            bar.finish_and_clear();
        }
        state.plain_gates.clear();
    }
}

/// Return the style for one message-only bar.
///
/// The template shows the message only. The queued wait and interrupt
/// countdown lines have no bar fill. The style uses ASCII characters only.
fn message_bar_style() -> ProgressStyle {
    match ProgressStyle::with_template("{msg}") {
        Ok(style) => style,
        Err(_) => ProgressStyle::default_bar(),
    }
}

/// Return the style for one animated bar.
///
/// The template shows the prefix, the bar, and the message. The
/// message after the bar shows the done byte count over the total
/// byte count.
/// The style uses ASCII characters only. The library computes the
/// bar width from the terminal width and the template text.
fn bar_style() -> ProgressStyle {
    match ProgressStyle::with_template("{prefix} [{bar}] {msg}") {
        Ok(style) => style.progress_chars("=>-"),
        Err(_) => ProgressStyle::default_bar().progress_chars("=>-"),
    }
}

/// Return the bar key for one finished event, if the event has a bar.
fn finished_bar_key(progress: &UiProgress) -> Option<BarKey> {
    match progress {
        UiProgress::LayerDownloaded { digest, .. } | UiProgress::LayerCached { digest, .. } => {
            Some(BarKey::LayerDownload(digest.clone()))
        }
        UiProgress::LayerExtracted { digest, .. } => Some(BarKey::LayerExtract(digest.clone())),
        UiProgress::ExportFinished { .. } => Some(BarKey::Export),
        UiProgress::SnapshotSpoolFinished { label, .. } => {
            Some(BarKey::SnapshotSpool(label.clone()))
        }
        UiProgress::SnapshotUploadFinished { label, .. } => {
            Some(BarKey::SnapshotUpload(label.clone()))
        }
        UiProgress::VolumeCompactFinished { label, .. } => {
            Some(BarKey::VolumeCompact(label.clone()))
        }
        UiProgress::VolumeSaveFinished { label, .. }
        | UiProgress::VolumeSaveCancelled { label, .. } => Some(BarKey::VolumeSave(label.clone())),
        UiProgress::VolumePrepareFinished { label, .. } => {
            Some(BarKey::VolumePrepare(label.clone()))
        }
        UiProgress::SnapshotPrepareFinished { label, .. } => {
            Some(BarKey::SnapshotPrepare(label.clone()))
        }
        _ => None,
    }
}

/// Return the bar key and the prefix text for one byte progress event.
fn transient_spec(progress: &UiProgress) -> Option<(BarKey, String, u64, u64)> {
    match progress {
        UiProgress::LayerDownloadProgress {
            digest,
            done_bytes,
            total_bytes,
            ..
        } => Some((
            BarKey::LayerDownload(digest.clone()),
            layer_line(digest, "downloading"),
            *done_bytes,
            *total_bytes,
        )),
        UiProgress::LayerExtractProgress {
            digest,
            done_bytes,
            total_bytes,
            ..
        } => Some((
            BarKey::LayerExtract(digest.clone()),
            layer_line(digest, "extracting"),
            *done_bytes,
            *total_bytes,
        )),
        UiProgress::DiskConvertProgress {
            done_bytes,
            total_bytes,
        } => Some((
            BarKey::DiskConvert,
            "[cakwe] disk: converting".to_owned(),
            *done_bytes,
            *total_bytes,
        )),
        UiProgress::ExportProgress {
            done_bytes,
            total_bytes,
        } => Some((
            BarKey::Export,
            "[cakwe] export: exporting".to_owned(),
            *done_bytes,
            *total_bytes,
        )),
        UiProgress::SnapshotSpoolProgress {
            label,
            done_bytes,
            total_bytes,
        } => Some((
            BarKey::SnapshotSpool(label.clone()),
            snapshot_prefix(label, "copying"),
            *done_bytes,
            *total_bytes,
        )),
        UiProgress::SnapshotUploadProgress {
            label,
            done_bytes,
            total_bytes,
        } => Some((
            BarKey::SnapshotUpload(label.clone()),
            snapshot_prefix(label, "uploading"),
            *done_bytes,
            *total_bytes,
        )),
        UiProgress::VolumeCompactProgress {
            label,
            done_bytes,
            total_bytes,
        } => Some((
            BarKey::VolumeCompact(label.clone()),
            volume_prefix(label, "compacting"),
            *done_bytes,
            *total_bytes,
        )),
        UiProgress::VolumeSaveProgress {
            label,
            done_bytes,
            total_bytes,
        } => Some((
            BarKey::VolumeSave(label.clone()),
            volume_prefix(label, "saving"),
            *done_bytes,
            *total_bytes,
        )),
        UiProgress::VolumePrepareProgress {
            label,
            done_bytes,
            total_bytes,
        } => Some((
            BarKey::VolumePrepare(label.clone()),
            volume_prefix(label, "preparing"),
            *done_bytes,
            *total_bytes,
        )),
        UiProgress::SnapshotPrepareProgress {
            label,
            done_bytes,
            total_bytes,
        } => Some((
            BarKey::SnapshotPrepare(label.clone()),
            snapshot_prefix(label, "preparing"),
            *done_bytes,
            *total_bytes,
        )),
        _ => None,
    }
}

/// The route for one line write.
///
/// A suspended write erases the bars first.
/// A direct write goes straight to standard error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LineRoute {
    /// Suspend the active bars around the write.
    Suspend,
    /// Write straight to standard error.
    Direct,
}

/// Return the route for one line write.
///
/// A route suspends only with a bar collection and an active bar.
/// Each other case writes direct.
fn line_route(multi_present: bool, bars_active: bool) -> LineRoute {
    if multi_present && bars_active {
        LineRoute::Suspend
    } else {
        LineRoute::Direct
    }
}

/// Pick the output mode from the terminal facts.
fn select_mode(is_tty: bool, in_ci: bool, dumb_term: bool) -> Mode {
    if in_ci || dumb_term || !is_tty {
        return Mode::Plain;
    }
    Mode::Animated
}

/// Return `true` when the variable has a value. An empty value is absent.
fn env_present(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|value| !value.is_empty())
}

/// Format one layer line with the colon in the layer column.
///
/// Each layer line takes part in the layer table. The label gets
/// padded to [`LAYER_LABEL_WIDTH`] cells. Each colon then sits in
/// the same column on each layer line.
pub(crate) fn layer_line(digest: &str, message: &str) -> String {
    format!(
        "[cakwe] pull {:<width$}: {message}",
        short_digest(digest),
        width = LAYER_LABEL_WIDTH
    )
}

/// Return the first 12 hex characters of a digest.
fn short_digest(digest: &str) -> String {
    let hex = digest.rsplit(':').next().unwrap_or(digest);
    hex.chars().take(12).collect()
}

/// Return the singular noun for a count of one.
///
/// The function returns the plural noun for each other count.
/// The count prints separately at the call site.
pub(crate) fn count_noun<'a>(count: u64, singular: &'a str, plural: &'a str) -> &'a str {
    if count == 1 { singular } else { plural }
}

/// Return the noun for one layer count.
///
/// The noun is `layer` for a count of one.
/// The noun is `layers` for each other count.
fn layer_count_noun(count: usize) -> &'static str {
    count_noun(u64::try_from(count).unwrap_or(u64::MAX), "layer", "layers")
}

/// Format the pull status from the layer counts of one pull.
///
/// The layer counts decide the status.
/// The image flag decides only the status of a pull with no layers.
/// A pull with cached layers but no downloaded layers reads `cached`.
/// A pull with no cached layers and no known image reads
/// `downloaded newer image`.
/// A pull with downloaded layers and a known image reads
/// `downloaded` with the count.
/// A pull with both counts nonzero reads both counts.
fn pull_finished_status(downloaded: usize, cached: usize, image_existed: bool) -> String {
    match (downloaded, cached) {
        (0, 0) if image_existed => "cached".to_owned(),
        (0, 0) => "downloaded newer image".to_owned(),
        (0, _) => "cached".to_owned(),
        (_, 0) if !image_existed => "downloaded newer image".to_owned(),
        (_, 0) => format!("downloaded {downloaded} {}", layer_count_noun(downloaded)),
        _ => format!(
            "downloaded {downloaded} {}, cached {cached} {}",
            layer_count_noun(downloaded),
            layer_count_noun(cached)
        ),
    }
}

/// Remove the `docker.io/` prefix from a normalized reference.
///
/// An official image also loses the `library/` prefix. Docker shows
/// `alpine:3.20` for `docker.io/library/alpine:3.20`.
fn display_reference(reference: &str) -> String {
    let after_registry = reference.strip_prefix("docker.io/").unwrap_or(reference);
    if let Some(rest) = after_registry.strip_prefix("library/")
        && !rest.contains('/')
    {
        return rest.to_owned();
    }
    after_registry.to_owned()
}

/// Return the repository part of a normalized reference, without a tag.
fn repository(reference: &str) -> String {
    let display = reference.strip_prefix("docker.io/").unwrap_or(reference);
    let without_digest = display.split('@').next().unwrap_or(display);
    let search_from = without_digest.rfind('/').map_or(0, |slash| slash + 1);
    match without_digest[search_from..].find(':') {
        Some(offset) => without_digest[..search_from + offset].to_owned(),
        None => without_digest.to_owned(),
    }
}

/// Return the percent done. The result caps at 100.
fn percent(done: u64, total: u64) -> u64 {
    if total == 0 {
        return 0;
    }
    let value = (u128::from(done) * 100) / u128::from(total);
    u64::try_from(value.min(100)).unwrap_or(100)
}

/// Format the done byte count over the total byte count.
fn format_byte_values(done: u64, total: u64) -> String {
    format!(
        "{}/{}",
        crate::table::human_bytes(done),
        crate::table::human_bytes(total)
    )
}

/// Format one progress value as percent and done over total.
fn progress_value(done: u64, total: u64) -> String {
    format!(
        "{}% {}",
        percent(done, total),
        format_byte_values(done, total)
    )
}

/// Return `true` when the event index is past the image layers.
fn is_internal_layer(state: &State, index: usize) -> bool {
    state.base_layers.is_some_and(|layers| index >= layers)
}

/// Format the bar prefix of one snapshot stage.
///
/// `verb` is `copying`, `uploading`, or `preparing`.
fn snapshot_prefix(label: &str, verb: &str) -> String {
    format!("[cakwe] snapshot {label}: {verb}")
}

/// Format the bar prefix of one volume stage.
///
/// `verb` is `compacting`, `saving`, or `preparing`.
fn volume_prefix(label: &str, verb: &str) -> String {
    format!("[cakwe] volume ({label}): {verb}")
}

/// Format one elapsed millisecond value in seconds.
fn format_elapsed_ms(elapsed_ms: u64) -> String {
    format!("{:.1}s", elapsed_ms as f64 / 1000.0)
}

/// Format the pre-boot preparation start line.
fn format_prepare_started(volumes: usize, snapshots: usize) -> String {
    let volume_noun = count_noun(
        u64::try_from(volumes).unwrap_or(u64::MAX),
        "volume",
        "volumes",
    );
    let snapshot_noun = count_noun(
        u64::try_from(snapshots).unwrap_or(u64::MAX),
        "snapshot",
        "snapshots",
    );
    format!("[cakwe] prepare: {volumes} {volume_noun}, {snapshots} {snapshot_noun}")
}

/// Format the pre-boot preparation outcome line.
fn format_prepare_outcome(completed: bool) -> String {
    let verb = if completed { "ready" } else { "stopped" };
    format!("[cakwe] prepare: {verb}")
}

/// Format the pre-boot preparation timing report line.
fn format_prepare_report(elapsed_ms: u64) -> String {
    format!("[cakwe] prepare: time={}", format_elapsed_ms(elapsed_ms))
}

/// Return the display label for one preparation item.
///
/// A volume label sits in parentheses to match the step label style.
/// A snapshot label stays raw.
fn prepare_item_label(kind: &str, label: &str) -> String {
    if kind == "volume" {
        format!("({label})")
    } else {
        label.to_owned()
    }
}

/// Format one volume or snapshot preparation start line.
fn format_prepare_item_started(kind: &str, label: &str, total_bytes: u64) -> String {
    let label = prepare_item_label(kind, label);
    if total_bytes > 0 {
        format!(
            "[cakwe] {kind} {label}: preparing {}",
            crate::table::human_bytes(total_bytes)
        )
    } else {
        format!("[cakwe] {kind} {label}: preparing")
    }
}

/// Format one volume or snapshot preparation outcome line.
fn format_prepare_item_outcome(
    kind: &str,
    label: &str,
    done_bytes: u64,
    completed: bool,
) -> String {
    let label = prepare_item_label(kind, label);
    if completed {
        if done_bytes > 0 {
            format!(
                "[cakwe] {kind} {label}: prepared {}",
                crate::table::human_bytes(done_bytes)
            )
        } else {
            format!("[cakwe] {kind} {label}: prepared")
        }
    } else if done_bytes > 0 {
        format!(
            "[cakwe] {kind} {label}: preparing stopped at {}",
            crate::table::human_bytes(done_bytes)
        )
    } else {
        format!("[cakwe] {kind} {label}: preparing stopped")
    }
}

/// Format one volume or snapshot preparation timing report line.
fn format_prepare_item_report(kind: &str, label: &str, elapsed_ms: u64) -> String {
    let label = prepare_item_label(kind, label);
    format!(
        "[cakwe] {kind} {label}: time={}",
        format_elapsed_ms(elapsed_ms)
    )
}

/// Return `true` when a plain progress line is due at a new decile.
///
/// The gate drops the stage key at the total. The finish event of the
/// stage pins the last line. The source throttle bounds the event rate.
fn decile_progress_due(state: &mut State, key: &BarKey, done_bytes: u64, total_bytes: u64) -> bool {
    if total_bytes > 0 && done_bytes >= total_bytes {
        state.plain_gates.remove(key);
        return false;
    }
    let gate = state.plain_gates.entry(key.clone()).or_default();
    let decile = percent(done_bytes, total_bytes) / DECILE_STEP;
    if decile <= gate.last_decile {
        return false;
    }
    gate.last_decile = decile;
    true
}

/// Return `true` when a plain progress line is due for one stage.
///
/// The gate uses the byte step and the time step of
/// [`ProgressThrottle`]. The gate pins a due line only at a new
/// decile of the percent done. A progress event at the total
/// returns `false`. The gate drops the stage key at the total.
/// The finish event of the stage pins the last line.
fn plain_progress_due(state: &mut State, key: &BarKey, done_bytes: u64, total_bytes: u64) -> bool {
    if total_bytes > 0 && done_bytes >= total_bytes {
        state.plain_gates.remove(key);
        return false;
    }
    let gate = state.plain_gates.entry(key.clone()).or_default();
    if !gate.throttle.should_report(done_bytes) {
        return false;
    }
    let decile = percent(done_bytes, total_bytes) / DECILE_STEP;
    if decile == gate.last_decile {
        return false;
    }
    gate.last_decile = decile;
    true
}

/// Format one plain progress line for one export or disk stage.
///
/// The line shows the stage prefix, the percent, and the byte counts.
fn stage_progress_line(prefix: &str, done_bytes: u64, total_bytes: u64) -> String {
    format!("{prefix} {}", progress_value(done_bytes, total_bytes))
}

/// Format one finished snapshot progress line for a plain log.
///
/// `verb` is `copying` or `uploading`. The line shows the snapshot
/// label, the percent, and the byte counts.
fn snapshot_progress_line(verb: &str, label: &str, done_bytes: u64, total_bytes: u64) -> String {
    format!(
        "[cakwe] snapshot {label}: {verb} {}",
        progress_value(done_bytes, total_bytes)
    )
}

/// Return the lines to pin for one event.
///
/// Tests use this function. Production calls `pinned_lines`
/// through the report path.
#[cfg(test)]
fn event_lines(event: &UiProgress, state: &mut State, verbose: bool) -> Vec<String> {
    pinned_lines(event, state, verbose)
}

/// Format the finished lines for one event.
///
/// The function updates the base layer count for agent detection.
/// The function shows a cached layer only in verbose mode.
/// The function shows the pull status only in verbose mode.
/// The function always shows the pull digest line.
/// Each stage with a start and a finish pins a start line and a finish line.
/// Byte progress pins a throttled line in plain mode.
/// The animated bars show byte progress in a terminal.
fn pinned_lines(event: &UiProgress, state: &mut State, verbose: bool) -> Vec<String> {
    match event {
        UiProgress::PullStarted { reference } => vec![format!(
            "[cakwe] pull {}: pulling from {}",
            display_reference(reference),
            repository(reference)
        )],
        UiProgress::ManifestResolved {
            manifest_digest,
            layers,
            total_layer_bytes,
            ..
        } => {
            if verbose {
                let noun = layer_count_noun(*layers);
                vec![format!(
                    "[cakwe] pull {}: resolved {layers} {noun} ({})",
                    short_digest(manifest_digest),
                    crate::table::human_bytes(*total_layer_bytes)
                )]
            } else {
                Vec::new()
            }
        }
        UiProgress::LayerDownloadStarted {
            digest, size_bytes, ..
        } => {
            vec![layer_line(
                digest,
                &format!(
                    "pulling fs layer ({})",
                    crate::table::human_bytes(*size_bytes)
                ),
            )]
        }
        UiProgress::LayerDownloadProgress {
            digest,
            done_bytes,
            total_bytes,
            ..
        } => {
            let key = BarKey::LayerDownload(digest.clone());
            if plain_progress_due(state, &key, *done_bytes, *total_bytes) {
                vec![layer_line(
                    digest,
                    &format!("downloading {}", progress_value(*done_bytes, *total_bytes)),
                )]
            } else {
                Vec::new()
            }
        }
        UiProgress::LayerDownloaded {
            digest, size_bytes, ..
        } => {
            state
                .plain_gates
                .remove(&BarKey::LayerDownload(digest.clone()));
            vec![layer_line(
                digest,
                &format!(
                    "download complete ({})",
                    crate::table::human_bytes(*size_bytes)
                ),
            )]
        }
        UiProgress::LayerCached {
            digest, size_bytes, ..
        } => {
            state
                .plain_gates
                .remove(&BarKey::LayerDownload(digest.clone()));
            if verbose {
                vec![layer_line(
                    digest,
                    &format!("cached ({})", crate::table::human_bytes(*size_bytes)),
                )]
            } else {
                Vec::new()
            }
        }
        UiProgress::PullFinished {
            reference,
            manifest_digest,
            downloaded,
            cached,
            image_existed,
        } => {
            let digest_line = format!(
                "[cakwe] pull {}: digest {manifest_digest}",
                display_reference(reference)
            );
            if verbose {
                vec![
                    digest_line,
                    format!(
                        "[cakwe] pull {}: {}",
                        display_reference(reference),
                        pull_finished_status(*downloaded, *cached, *image_existed)
                    ),
                ]
            } else {
                vec![digest_line]
            }
        }
        UiProgress::BaseDiskBuildStarted {
            reference, layers, ..
        } => {
            state.base_layers = Some(*layers);
            vec![format!(
                "[cakwe] rootfs {}: building",
                display_reference(reference)
            )]
        }
        UiProgress::LayerExtractStarted { index, digest, .. } => {
            if is_internal_layer(state, *index) && !verbose {
                Vec::new()
            } else {
                vec![layer_line(digest, "extracting")]
            }
        }
        UiProgress::LayerExtractProgress {
            index,
            digest,
            done_bytes,
            total_bytes,
            ..
        } => {
            if is_internal_layer(state, *index) && !verbose {
                Vec::new()
            } else {
                let key = BarKey::LayerExtract(digest.clone());
                if plain_progress_due(state, &key, *done_bytes, *total_bytes) {
                    vec![layer_line(
                        digest,
                        &format!("extracting {}", progress_value(*done_bytes, *total_bytes)),
                    )]
                } else {
                    Vec::new()
                }
            }
        }
        UiProgress::LayerExtracted { index, digest, .. } => {
            state
                .plain_gates
                .remove(&BarKey::LayerExtract(digest.clone()));
            if is_internal_layer(state, *index) {
                if verbose {
                    vec![layer_line(digest, "extract complete")]
                } else {
                    Vec::new()
                }
            } else {
                vec![layer_line(digest, "extract complete")]
            }
        }
        UiProgress::DiskConvertProgress {
            done_bytes,
            total_bytes,
        } => {
            let key = BarKey::DiskConvert;
            if plain_progress_due(state, &key, *done_bytes, *total_bytes) {
                vec![stage_progress_line(
                    "[cakwe] disk: converting",
                    *done_bytes,
                    *total_bytes,
                )]
            } else {
                Vec::new()
            }
        }
        UiProgress::ExportStarted { total_bytes } => vec![format!(
            "[cakwe] export: exporting {}",
            crate::table::human_bytes(*total_bytes)
        )],
        UiProgress::ExportProgress {
            done_bytes,
            total_bytes,
        } => {
            let key = BarKey::Export;
            if plain_progress_due(state, &key, *done_bytes, *total_bytes) {
                vec![stage_progress_line(
                    "[cakwe] export: exporting",
                    *done_bytes,
                    *total_bytes,
                )]
            } else {
                Vec::new()
            }
        }
        UiProgress::ExportFinished { done_bytes, .. } => {
            state.plain_gates.remove(&BarKey::Export);
            vec![format!(
                "[cakwe] export: exported {}",
                crate::table::human_bytes(*done_bytes)
            )]
        }
        UiProgress::DiskStored {
            virtual_bytes,
            stored_bytes,
        } => {
            state.plain_gates.remove(&BarKey::DiskConvert);
            if verbose {
                vec![format!(
                    "[cakwe] disk: stored {} ({} virtual)",
                    crate::table::human_bytes(*stored_bytes),
                    crate::table::human_bytes(*virtual_bytes)
                )]
            } else {
                Vec::new()
            }
        }
        UiProgress::BaseDiskReady {
            manifest_digest, ..
        } => vec![format!(
            "[cakwe] base disk {}: ready",
            short_digest(manifest_digest)
        )],
        UiProgress::BaseDiskCached { manifest_digest } => vec![format!(
            "[cakwe] base disk {}: ready (cached)",
            short_digest(manifest_digest)
        )],
        UiProgress::PrepareStarted { volumes, snapshots } => {
            vec![format_prepare_started(*volumes, *snapshots)]
        }
        UiProgress::PrepareFinished {
            elapsed_ms,
            completed,
        } => vec![
            format_prepare_outcome(*completed),
            format_prepare_report(*elapsed_ms),
        ],
        UiProgress::VolumePrepareStarted { label, total_bytes } => {
            state
                .plain_gates
                .remove(&BarKey::VolumePrepare(label.clone()));
            vec![format_prepare_item_started("volume", label, *total_bytes)]
        }
        UiProgress::VolumePrepareProgress {
            label,
            done_bytes,
            total_bytes,
        } => {
            let key = BarKey::VolumePrepare(label.clone());
            if decile_progress_due(state, &key, *done_bytes, *total_bytes) {
                vec![format!(
                    "[cakwe] volume ({label}): preparing {}",
                    progress_value(*done_bytes, *total_bytes)
                )]
            } else {
                Vec::new()
            }
        }
        UiProgress::VolumePrepareFinished {
            label,
            done_bytes,
            elapsed_ms,
            completed,
            ..
        } => {
            state
                .plain_gates
                .remove(&BarKey::VolumePrepare(label.clone()));
            vec![
                format_prepare_item_outcome("volume", label, *done_bytes, *completed),
                format_prepare_item_report("volume", label, *elapsed_ms),
            ]
        }
        UiProgress::SnapshotPrepareStarted { label } => {
            vec![format_prepare_item_started("snapshot", label, 0)]
        }
        UiProgress::SnapshotPrepareProgress {
            label,
            done_bytes,
            total_bytes,
        } => {
            let key = BarKey::SnapshotPrepare(label.clone());
            if decile_progress_due(state, &key, *done_bytes, *total_bytes) {
                vec![format!(
                    "[cakwe] snapshot {label}: preparing {}",
                    progress_value(*done_bytes, *total_bytes)
                )]
            } else {
                Vec::new()
            }
        }
        UiProgress::SnapshotPrepareFinished {
            label,
            done_bytes,
            elapsed_ms,
            completed,
            ..
        } => {
            state
                .plain_gates
                .remove(&BarKey::SnapshotPrepare(label.clone()));
            vec![
                format_prepare_item_outcome("snapshot", label, *done_bytes, *completed),
                format_prepare_item_report("snapshot", label, *elapsed_ms),
            ]
        }
        UiProgress::SnapshotSpoolStarted { label, total_bytes } => vec![format!(
            "[cakwe] snapshot {label}: copying {}",
            crate::table::human_bytes(*total_bytes)
        )],
        UiProgress::SnapshotSpoolProgress {
            label,
            done_bytes,
            total_bytes,
        } => {
            if *total_bytes > 0 && *done_bytes >= *total_bytes {
                Vec::new()
            } else {
                vec![snapshot_progress_line(
                    "copying",
                    label,
                    *done_bytes,
                    *total_bytes,
                )]
            }
        }
        UiProgress::SnapshotSpoolFinished {
            label, done_bytes, ..
        } => vec![format!(
            "[cakwe] snapshot {label}: copied {}",
            crate::table::human_bytes(*done_bytes)
        )],
        UiProgress::SnapshotUploadStarted { label, total_bytes } => vec![format!(
            "[cakwe] snapshot {label}: uploading {}",
            crate::table::human_bytes(*total_bytes)
        )],
        UiProgress::SnapshotUploadProgress {
            label,
            done_bytes,
            total_bytes,
        } => {
            if *total_bytes > 0 && *done_bytes >= *total_bytes {
                Vec::new()
            } else {
                vec![snapshot_progress_line(
                    "uploading",
                    label,
                    *done_bytes,
                    *total_bytes,
                )]
            }
        }
        UiProgress::SnapshotUploadFinished {
            label, done_bytes, ..
        } => vec![format!(
            "[cakwe] snapshot {label}: uploaded {}",
            crate::table::human_bytes(*done_bytes)
        )],
        UiProgress::VolumeCompactStarted { label, total_bytes } => vec![format!(
            "[cakwe] volume ({label}): compacting {}",
            crate::table::human_bytes(*total_bytes)
        )],
        UiProgress::VolumeCompactProgress {
            label,
            done_bytes,
            total_bytes,
        } => {
            let key = BarKey::VolumeCompact(label.clone());
            if plain_progress_due(state, &key, *done_bytes, *total_bytes) {
                vec![format!(
                    "[cakwe] volume ({label}): compacting {}",
                    progress_value(*done_bytes, *total_bytes)
                )]
            } else {
                Vec::new()
            }
        }
        UiProgress::VolumeCompactFinished {
            label,
            done_bytes,
            completed,
            ..
        } => {
            state
                .plain_gates
                .remove(&BarKey::VolumeCompact(label.clone()));
            if *completed {
                vec![format!(
                    "[cakwe] volume ({label}): compacted {}",
                    crate::table::human_bytes(*done_bytes)
                )]
            } else {
                vec![format!(
                    "[cakwe] volume ({label}): compaction stopped at {}",
                    crate::table::human_bytes(*done_bytes)
                )]
            }
        }
        UiProgress::VolumeSaveStarted { label, total_bytes } => {
            state.plain_gates.remove(&BarKey::VolumeSave(label.clone()));
            vec![format!(
                "[cakwe] volume ({label}): saving {}",
                crate::table::human_bytes(*total_bytes)
            )]
        }
        UiProgress::VolumeSaveProgress {
            label,
            done_bytes,
            total_bytes,
        } => {
            let key = BarKey::VolumeSave(label.clone());
            if plain_progress_due(state, &key, *done_bytes, *total_bytes) {
                vec![format!(
                    "[cakwe] volume ({label}): saving {}",
                    progress_value(*done_bytes, *total_bytes)
                )]
            } else {
                Vec::new()
            }
        }
        UiProgress::VolumeSaveFinished {
            label, done_bytes, ..
        } => {
            state.plain_gates.remove(&BarKey::VolumeSave(label.clone()));
            vec![format!(
                "[cakwe] volume ({label}): saved {}",
                crate::table::human_bytes(*done_bytes)
            )]
        }
        UiProgress::VolumeSaveCancelled {
            label, done_bytes, ..
        } => {
            state.plain_gates.remove(&BarKey::VolumeSave(label.clone()));
            vec![format!(
                "[cakwe] volume ({label}): save cancelled at {}",
                crate::table::human_bytes(*done_bytes)
            )]
        }
    }
}

#[cfg(test)]
mod tests {
    use indicatif::ProgressBar;

    use std::sync::{Arc, Barrier};
    use std::time::{Duration, Instant};

    use super::{
        BarKey, InterruptTarget, LineRoute, Mode, State, UiProgress, display_reference,
        event_lines, format_byte_values, format_interrupt_line, format_queued_elapsed,
        format_queued_final_line, format_queued_line, layer_count_noun, layer_line, line_route,
        percent, pinned_lines, progress_value, pull_finished_status, repository, select_mode,
        short_digest, snapshot_progress_line,
    };

    const LAYER: &str = "sha256:59e85b249bc5aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const AGENT: &str = "sha256:deadbeefcafe0000000000000000000000000000000000000000000000000";

    /// Return one animated bar from the renderer state.
    fn bar(renderer: &super::TerminalProgress, key: &BarKey) -> Option<ProgressBar> {
        match renderer.state.lock() {
            Ok(state) => state.bars.get(key).cloned(),
            Err(_) => None,
        }
    }

    /// Return the number of animated bars in the renderer state.
    fn bar_count(renderer: &super::TerminalProgress) -> usize {
        match renderer.state.lock() {
            Ok(state) => state.bars.len(),
            Err(_) => 0,
        }
    }

    /// Return the current interrupt countdown bar message.
    fn interrupt_line(renderer: &super::TerminalProgress) -> Option<String> {
        bar(renderer, &BarKey::Interrupt).map(|bar| bar.message().to_string())
    }

    /// Return `true` when an interrupt countdown is active.
    fn interrupt_active(renderer: &super::TerminalProgress) -> bool {
        match renderer.state.lock() {
            Ok(state) => state.interrupt.is_some(),
            Err(_) => false,
        }
    }

    #[test]
    fn line_route_suspends_only_with_active_bars_on_a_bar_collection() {
        assert_eq!(
            line_route(true, true),
            LineRoute::Suspend,
            "multi present and bars active"
        );
        assert_eq!(
            line_route(true, false),
            LineRoute::Direct,
            "multi present and no active bar"
        );
        assert_eq!(
            line_route(false, true),
            LineRoute::Direct,
            "no multi and bars active"
        );
        assert_eq!(
            line_route(false, false),
            LineRoute::Direct,
            "no multi and no active bar"
        );
    }

    #[test]
    fn mode_uses_plain_then_animated() {
        assert_eq!(select_mode(false, false, false), Mode::Plain);
        assert_eq!(select_mode(true, true, false), Mode::Plain);
        assert_eq!(select_mode(true, false, true), Mode::Plain);
        assert_eq!(select_mode(true, false, false), Mode::Animated);
    }

    #[test]
    fn queued_elapsed_format_covers_zero_and_minute_edges() {
        assert_eq!(format_queued_elapsed(Duration::ZERO), "0s");
        assert_eq!(format_queued_elapsed(Duration::from_secs(59)), "59s");
        assert_eq!(format_queued_elapsed(Duration::from_secs(60)), "1m00s");
        assert_eq!(format_queued_elapsed(Duration::from_secs(61)), "1m01s");
        assert_eq!(format_queued_elapsed(Duration::from_secs(65)), "1m05s");
        assert_eq!(format_queued_elapsed(Duration::from_secs(3600)), "60m00s");
    }

    #[test]
    fn queued_line_format_includes_elapsed_and_position() {
        assert_eq!(
            format_queued_line("volume cache", Duration::from_secs(65), Some(2)),
            "[cakwe] queued: waiting for volume cache (1m05s, position 2)"
        );
        assert_eq!(
            format_queued_line("resources", Duration::from_secs(12), Some(1)),
            "[cakwe] queued: waiting for resources (12s, position 1)"
        );
    }

    #[test]
    fn queued_line_format_omits_an_unknown_position() {
        assert_eq!(
            format_queued_line("resources", Duration::from_secs(12), None),
            "[cakwe] queued: waiting for resources (12s)"
        );
        assert_eq!(
            format_queued_line("", Duration::ZERO, None),
            "[cakwe] queued: waiting for resources (0s)"
        );
    }

    #[test]
    fn queued_final_line_format_names_elapsed_and_reason() {
        assert_eq!(
            format_queued_final_line("volume cache", Duration::from_secs(61)),
            "[cakwe] queued for 1m01s: waiting for volume cache"
        );
        assert_eq!(
            format_queued_final_line("", Duration::ZERO),
            "[cakwe] queued for 0s: waiting for resources"
        );
    }

    #[test]
    fn plain_queued_note_prints_the_line_with_position() {
        let renderer = super::TerminalProgress::with_mode(Mode::Plain, false);

        renderer.note_queued("volume cache", Some(2));

        assert_eq!(
            renderer.captured_lines(),
            ["[cakwe] queued: waiting for volume cache (0s, position 2)"]
        );
        assert!(renderer.queued_active(), "the wait must stay active");
    }

    #[test]
    fn plain_queued_note_omits_an_unknown_position() {
        let renderer = super::TerminalProgress::with_mode(Mode::Plain, false);

        renderer.note_queued("resources", None);

        assert_eq!(
            renderer.captured_lines(),
            ["[cakwe] queued: waiting for resources (0s)"]
        );
    }

    #[test]
    fn plain_queued_tick_waits_for_the_plain_interval() {
        let renderer = super::TerminalProgress::with_mode(Mode::Plain, false);
        renderer.note_queued("resources", Some(1));

        assert!(renderer.tick_queued(), "the ticker must keep the loop");
        assert_eq!(renderer.captured_lines().len(), 1);

        if let Ok(mut state) = renderer.state.lock()
            && let Some(queued) = &mut state.queued
        {
            queued.last_plain = Some(Instant::now() - Duration::from_secs(31));
        }
        assert!(renderer.tick_queued(), "the ticker must keep the loop");
        assert_eq!(
            renderer.captured_lines(),
            [
                "[cakwe] queued: waiting for resources (0s, position 1)",
                "[cakwe] queued: waiting for resources (0s, position 1)",
            ]
        );
    }

    #[test]
    fn queued_finish_prints_one_final_line() {
        let renderer = super::TerminalProgress::with_mode(Mode::Plain, false);
        renderer.note_queued("volume cache", Some(3));

        renderer.finish_queued();
        renderer.finish_queued();

        assert_eq!(
            renderer.captured_lines(),
            [
                "[cakwe] queued: waiting for volume cache (0s, position 3)",
                "[cakwe] queued for 0s: waiting for volume cache",
            ]
        );
        assert!(!renderer.queued_active(), "the wait must end");
        assert!(!renderer.tick_queued(), "the ticker must stop");
    }

    #[test]
    fn animated_queued_bar_shows_and_clears_on_finish() {
        let renderer = super::TerminalProgress::with_mode(Mode::Animated, false);

        renderer.note_queued("resources", Some(1));
        assert_eq!(bar_count(&renderer), 1, "the queued bar must show");
        assert!(
            bar(&renderer, &BarKey::Queued).is_some(),
            "the queued bar must exist"
        );

        renderer.finish_queued();

        assert_eq!(bar_count(&renderer), 0, "the queued bar must clear");
        assert_eq!(
            renderer.captured_lines().last().map(String::as_str),
            Some("[cakwe] queued for 0s: waiting for resources")
        );
    }

    #[test]
    fn interrupt_line_format_names_action_and_seconds() {
        assert_eq!(
            format_interrupt_line(InterruptTarget::StopJob, 5),
            "[cakwe] interrupt: press Ctrl+C again within 5s to stop job"
        );
        assert_eq!(
            format_interrupt_line(InterruptTarget::CancelVolumeSaves, 5),
            "[cakwe] interrupt: press Ctrl+C again within 5s to cancel volume saves"
        );
        assert_eq!(
            format_interrupt_line(InterruptTarget::CancelVolumeSaves, 1),
            "[cakwe] interrupt: press Ctrl+C again within 1s to cancel volume saves"
        );
    }

    #[test]
    fn interrupt_countdown_ticks_from_the_full_window_and_clears_at_expiry() {
        let renderer = super::TerminalProgress::with_mode(Mode::Animated, false);
        let start = Instant::now();
        let window = cakwe_core::INTERRUPT_CONFIRM_WINDOW;

        renderer.start_interrupt_countdown_at(InterruptTarget::StopJob, window, start);

        assert_eq!(
            interrupt_line(&renderer).as_deref(),
            Some("[cakwe] interrupt: press Ctrl+C again within 5s to stop job"),
            "the countdown must start at the full window"
        );
        assert!(interrupt_active(&renderer), "the countdown must be active");
        assert_eq!(bar_count(&renderer), 1, "one interrupt bar must show");

        renderer.tick_interrupt_countdown_at(start + Duration::from_millis(100));
        assert_eq!(
            interrupt_line(&renderer).as_deref(),
            Some("[cakwe] interrupt: press Ctrl+C again within 5s to stop job"),
            "the remaining seconds must round up inside the first second"
        );

        for (second, label) in [(1_u64, "4s"), (2, "3s"), (3, "2s"), (4, "1s")] {
            let expected =
                format!("[cakwe] interrupt: press Ctrl+C again within {label} to stop job");
            renderer.tick_interrupt_countdown_at(start + Duration::from_secs(second));
            assert_eq!(
                interrupt_line(&renderer).as_deref(),
                Some(expected.as_str()),
                "the countdown must show {label} at second {second}"
            );
        }

        renderer.tick_interrupt_countdown_at(start + window);
        assert_eq!(bar_count(&renderer), 0, "expiry must clear the bar");
        assert!(!interrupt_active(&renderer), "expiry must clear the state");
        assert!(
            !renderer.has_active_bars(),
            "expiry must leave no active bar"
        );
    }

    #[test]
    fn interrupt_countdown_clears_early() {
        let renderer = super::TerminalProgress::with_mode(Mode::Animated, false);
        let start = Instant::now();
        let window = cakwe_core::INTERRUPT_CONFIRM_WINDOW;
        renderer.start_interrupt_countdown_at(InterruptTarget::StopJob, window, start);

        renderer.clear_interrupt_countdown();

        assert_eq!(bar_count(&renderer), 0, "clear must drop the bar");
        assert!(!interrupt_active(&renderer), "clear must drop the state");
        assert!(!renderer.has_active_bars(), "clear must leave no bar");
        assert!(
            renderer.captured_lines().is_empty(),
            "an animated clear must print no line"
        );
    }

    #[test]
    fn interrupt_countdown_replaces_an_active_window() {
        let renderer = super::TerminalProgress::with_mode(Mode::Animated, false);
        let start = Instant::now();
        let window = cakwe_core::INTERRUPT_CONFIRM_WINDOW;
        renderer.start_interrupt_countdown_at(InterruptTarget::StopJob, window, start);
        assert_eq!(bar_count(&renderer), 1, "the first bar must show");
        assert_eq!(
            interrupt_line(&renderer).as_deref(),
            Some("[cakwe] interrupt: press Ctrl+C again within 5s to stop job")
        );

        let restart = start + Duration::from_secs(2);
        renderer.start_interrupt_countdown_at(InterruptTarget::CancelVolumeSaves, window, restart);

        assert_eq!(bar_count(&renderer), 1, "the restart must keep one bar");
        assert_eq!(
            renderer.interrupt_countdown_target(),
            Some(InterruptTarget::CancelVolumeSaves),
            "the restart must replace the target"
        );
        assert_eq!(
            interrupt_line(&renderer).as_deref(),
            Some("[cakwe] interrupt: press Ctrl+C again within 5s to cancel volume saves"),
            "the restart must replace the message and deadline"
        );

        renderer.tick_interrupt_countdown_at(start + window);
        assert!(
            interrupt_active(&renderer),
            "the new deadline must replace the old deadline"
        );
        assert_eq!(
            interrupt_line(&renderer).as_deref(),
            Some("[cakwe] interrupt: press Ctrl+C again within 2s to cancel volume saves")
        );
        assert_eq!(bar_count(&renderer), 1, "the restart must not add a bar");
    }

    #[test]
    fn interrupt_countdown_starts_a_new_window_after_expiry() {
        let renderer = super::TerminalProgress::with_mode(Mode::Animated, false);
        let start = Instant::now();
        let window = cakwe_core::INTERRUPT_CONFIRM_WINDOW;
        renderer.start_interrupt_countdown_at(InterruptTarget::StopJob, window, start);
        renderer.tick_interrupt_countdown_at(start + window);
        assert_eq!(bar_count(&renderer), 0, "the first window must expire");

        let restart = start + window + Duration::from_secs(10);
        renderer.start_interrupt_countdown_at(InterruptTarget::CancelVolumeSaves, window, restart);

        assert!(interrupt_active(&renderer), "the new window must be active");
        assert_eq!(bar_count(&renderer), 1, "the new bar must show");
        assert_eq!(
            interrupt_line(&renderer).as_deref(),
            Some("[cakwe] interrupt: press Ctrl+C again within 5s to cancel volume saves"),
            "the new window must start at the full window with its action"
        );
    }

    #[test]
    fn plain_interrupt_countdown_prints_no_lines() {
        let renderer = super::TerminalProgress::with_mode(Mode::Plain, false);
        let start = Instant::now();
        let window = cakwe_core::INTERRUPT_CONFIRM_WINDOW;

        renderer.start_interrupt_countdown_at(InterruptTarget::CancelVolumeSaves, window, start);
        renderer.tick_interrupt_countdown_at(start + Duration::from_secs(1));
        renderer.tick_interrupt_countdown_at(start + Duration::from_secs(4));
        renderer.clear_interrupt_countdown();
        assert!(
            renderer.captured_lines().is_empty(),
            "plain mode must not print countdown lines"
        );
        assert!(
            !interrupt_active(&renderer),
            "plain clear must drop the state"
        );
        assert_eq!(bar_count(&renderer), 0, "plain mode must have no bar");

        renderer.start_interrupt_countdown_at(InterruptTarget::StopJob, window, start);
        renderer.tick_interrupt_countdown_at(start + window);
        assert!(
            renderer.captured_lines().is_empty(),
            "plain expiry must not print countdown lines"
        );
        assert!(
            !interrupt_active(&renderer),
            "plain expiry must drop the state"
        );
    }

    #[test]
    fn interrupt_countdown_visibility_follows_the_mode_and_bar_state() {
        let window = cakwe_core::INTERRUPT_CONFIRM_WINDOW;
        let start = Instant::now();

        let plain = super::TerminalProgress::with_mode(Mode::Plain, false);
        assert!(
            !plain.interrupt_countdown_visible(),
            "plain mode must start with no visible countdown"
        );
        plain.start_interrupt_countdown_at(InterruptTarget::StopJob, window, start);
        assert!(
            !plain.interrupt_countdown_visible(),
            "plain mode must keep the state without a visible bar"
        );

        let animated = super::TerminalProgress::with_mode(Mode::Animated, false);
        assert!(
            !animated.interrupt_countdown_visible(),
            "animated mode must start with no visible countdown"
        );
        animated.start_interrupt_countdown_at(InterruptTarget::StopJob, window, start);
        assert!(
            animated.interrupt_countdown_visible(),
            "animated mode must show the active countdown bar"
        );

        animated.clear_interrupt_countdown();
        assert!(
            !animated.interrupt_countdown_visible(),
            "clear must hide the countdown bar"
        );

        animated.start_interrupt_countdown_at(InterruptTarget::StopJob, window, start);
        assert!(
            animated.interrupt_countdown_visible(),
            "the restarted countdown must show its bar"
        );
        animated.tick_interrupt_countdown_at(start + window);
        assert!(
            !animated.interrupt_countdown_visible(),
            "expiry must hide the countdown bar"
        );
    }

    #[test]
    fn finish_clears_the_interrupt_countdown() {
        let renderer = super::TerminalProgress::with_mode(Mode::Animated, false);
        let start = Instant::now();
        let window = cakwe_core::INTERRUPT_CONFIRM_WINDOW;
        renderer.start_interrupt_countdown_at(InterruptTarget::StopJob, window, start);

        renderer.finish();

        assert_eq!(
            bar_count(&renderer),
            0,
            "finish must clear the interrupt bar"
        );
        assert!(!interrupt_active(&renderer), "finish must clear the state");
        assert!(
            !renderer.has_active_bars(),
            "finish must leave no active bar"
        );
    }

    #[test]
    fn short_digest_keeps_twelve_hex_characters() {
        assert_eq!(short_digest(LAYER), "59e85b249bc5");
        assert_eq!(short_digest("abc"), "abc");
    }

    #[test]
    fn reference_helpers_strip_docker_io_and_the_tag() {
        let reference = "docker.io/library/alpine:3.20";
        assert_eq!(display_reference(reference), "alpine:3.20");
        assert_eq!(repository(reference), "library/alpine");
        assert_eq!(repository("ghcr.io/foo/bar:v1"), "ghcr.io/foo/bar");
        assert_eq!(repository("localhost:5000/foo:1"), "localhost:5000/foo");
        assert_eq!(repository("alpine@sha256:abc"), "alpine");
    }

    #[test]
    fn percent_caps_at_100() {
        assert_eq!(percent(0, 0), 0);
        assert_eq!(percent(5, 10), 50);
        assert_eq!(percent(10, 10), 100);
        assert_eq!(percent(99, 10), 100);
        assert_eq!(progress_value(5, 10), "50% 5B/10B");
        assert_eq!(progress_value(1024, 2048), "50% 1.00KiB/2.00KiB");
    }

    #[test]
    fn format_byte_values_show_done_over_total() {
        assert_eq!(format_byte_values(5, 10), "5B/10B");
        assert_eq!(format_byte_values(1024, 2048), "1.00KiB/2.00KiB");
        assert_eq!(format_byte_values(0, 0), "0B/0B");
    }

    #[test]
    fn pull_lines_use_docker_words() {
        let mut state = State::default();
        let started = pinned_lines(
            &UiProgress::PullStarted {
                reference: "docker.io/library/alpine:3.20".to_owned(),
            },
            &mut state,
            false,
        );
        assert_eq!(
            started,
            ["[cakwe] pull alpine:3.20: pulling from library/alpine"]
        );

        let downloading = pinned_lines(
            &UiProgress::LayerDownloadStarted {
                index: 0,
                total: 1,
                digest: LAYER.to_owned(),
                size_bytes: 10,
            },
            &mut state,
            false,
        );
        assert_eq!(
            downloading,
            ["[cakwe] pull 59e85b249bc5: pulling fs layer (10B)"]
        );

        let cached = pinned_lines(
            &UiProgress::LayerCached {
                index: 0,
                total: 1,
                digest: LAYER.to_owned(),
                size_bytes: 10,
            },
            &mut state,
            true,
        );
        assert_eq!(cached, ["[cakwe] pull 59e85b249bc5: cached (10B)"]);

        let finished = pinned_lines(
            &UiProgress::PullFinished {
                reference: "docker.io/library/alpine:3.20".to_owned(),
                manifest_digest: "sha256:abc".to_owned(),
                downloaded: 1,
                cached: 0,
                image_existed: false,
            },
            &mut state,
            true,
        );
        assert_eq!(
            finished,
            [
                "[cakwe] pull alpine:3.20: digest sha256:abc",
                "[cakwe] pull alpine:3.20: downloaded newer image"
            ]
        );
    }

    #[test]
    fn pull_finished_says_cached_when_each_layer_was_cached() {
        let mut state = State::default();
        let lines = pinned_lines(
            &UiProgress::PullFinished {
                reference: "alpine:3.20".to_owned(),
                manifest_digest: "sha256:abc".to_owned(),
                downloaded: 0,
                cached: 1,
                image_existed: true,
            },
            &mut state,
            true,
        );
        assert_eq!(
            lines,
            [
                "[cakwe] pull alpine:3.20: digest sha256:abc",
                "[cakwe] pull alpine:3.20: cached"
            ]
        );
    }

    #[test]
    fn pull_finished_status_uses_the_layer_counts() {
        assert_eq!(pull_finished_status(0, 1, false), "cached");
        assert_eq!(pull_finished_status(0, 1, true), "cached");
        assert_eq!(pull_finished_status(1, 0, false), "downloaded newer image");
        assert_eq!(pull_finished_status(1, 0, true), "downloaded 1 layer");
        assert_eq!(pull_finished_status(2, 0, true), "downloaded 2 layers");
        assert_eq!(
            pull_finished_status(1, 2, false),
            "downloaded 1 layer, cached 2 layers"
        );
        assert_eq!(
            pull_finished_status(2, 1, true),
            "downloaded 2 layers, cached 1 layer"
        );
        assert_eq!(pull_finished_status(0, 0, true), "cached");
        assert_eq!(pull_finished_status(0, 0, false), "downloaded newer image");
        assert_eq!(layer_count_noun(1), "layer");
        assert_eq!(layer_count_noun(0), "layers");
        assert_eq!(layer_count_noun(2), "layers");
    }

    #[test]
    fn pull_finished_shows_only_the_digest_without_verbose() {
        let mut state = State::default();
        let lines = pinned_lines(
            &UiProgress::PullFinished {
                reference: "alpine:3.20".to_owned(),
                manifest_digest: "sha256:abc".to_owned(),
                downloaded: 0,
                cached: 1,
                image_existed: true,
            },
            &mut state,
            false,
        );
        assert_eq!(lines, ["[cakwe] pull alpine:3.20: digest sha256:abc"]);
    }

    #[test]
    fn a_cached_layer_stays_hidden_without_verbose() {
        let mut state = State::default();
        let cached = UiProgress::LayerCached {
            index: 0,
            total: 1,
            digest: LAYER.to_owned(),
            size_bytes: 10,
        };
        assert_eq!(
            pinned_lines(&cached, &mut state, false),
            Vec::<String>::new()
        );
        assert_eq!(
            pinned_lines(&cached, &mut state, true),
            ["[cakwe] pull 59e85b249bc5: cached (10B)"]
        );
    }

    #[test]
    fn the_agent_layer_stays_hidden_without_verbose() {
        let mut state = State::default();
        let _lines = pinned_lines(
            &UiProgress::BaseDiskBuildStarted {
                reference: "alpine:3.20".to_owned(),
                manifest_digest: "sha256:abc".to_owned(),
                layers: 1,
            },
            &mut state,
            false,
        );
        let agent = UiProgress::LayerExtracted {
            index: 1,
            total: 2,
            digest: AGENT.to_owned(),
            elapsed_ms: 0,
        };
        assert_eq!(
            pinned_lines(&agent, &mut state, false),
            Vec::<String>::new()
        );
        assert_eq!(
            pinned_lines(&agent, &mut state, true),
            [layer_line(AGENT, "extract complete")]
        );
        let renderer = super::TerminalProgress::with_mode(super::Mode::Animated, false);
        renderer.report_progress(&UiProgress::BaseDiskBuildStarted {
            reference: "alpine:3.20".to_owned(),
            manifest_digest: "sha256:abc".to_owned(),
            layers: 1,
        });
        renderer.report_progress(&UiProgress::LayerExtractProgress {
            index: 1,
            total: 2,
            digest: AGENT.to_owned(),
            done_bytes: 1,
            total_bytes: 2,
        });
        assert_eq!(bar_count(&renderer), 0, "the agent layer must show no bar");
    }

    #[test]
    fn fresh_base_disk_reports_ready_and_not_cached() {
        let mut state = State::default();
        let ready = UiProgress::BaseDiskReady {
            manifest_digest: "sha256:abc".to_owned(),
            virtual_bytes: 10,
            stored_bytes: 5,
        };
        let lines = event_lines(&ready, &mut state, false);
        assert_eq!(lines, ["[cakwe] base disk abc: ready"]);
        assert!(
            !lines.iter().any(|line| line.contains("cached")),
            "a fresh build must not claim a cache hit: {lines:?}"
        );
    }

    #[test]
    fn volume_compact_events_pin_plain_lines() {
        let mut state = State::default();
        let started = UiProgress::VolumeCompactStarted {
            label: "build-cache".to_owned(),
            total_bytes: 32 * 1024 * 1024,
        };
        assert_eq!(
            event_lines(&started, &mut state, false),
            ["[cakwe] volume (build-cache): compacting 32.00MiB"]
        );
        let progress = UiProgress::VolumeCompactProgress {
            label: "build-cache".to_owned(),
            done_bytes: 16 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
        };
        assert_eq!(
            progress.byte_counts(),
            Some((16 * 1024 * 1024, 32 * 1024 * 1024)),
            "the byte counts must carry done and total"
        );
        assert_eq!(
            event_lines(&progress, &mut state, false),
            ["[cakwe] volume (build-cache): compacting 50% 16.00MiB/32.00MiB"]
        );
        let total = UiProgress::VolumeCompactProgress {
            label: "build-cache".to_owned(),
            done_bytes: 32 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
        };
        assert_eq!(event_lines(&total, &mut state, false), Vec::<String>::new());
        let finished = UiProgress::VolumeCompactFinished {
            label: "build-cache".to_owned(),
            done_bytes: 32 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
            completed: true,
        };
        assert_eq!(
            event_lines(&finished, &mut state, false),
            ["[cakwe] volume (build-cache): compacted 32.00MiB"]
        );
        let cancelled = UiProgress::VolumeCompactFinished {
            label: "build-cache".to_owned(),
            done_bytes: 16 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
            completed: false,
        };
        assert_eq!(
            event_lines(&cancelled, &mut state, false),
            ["[cakwe] volume (build-cache): compaction stopped at 16.00MiB"]
        );
        assert!(
            state.plain_gates.is_empty(),
            "a stopped compaction must drop its plain progress gate"
        );
    }

    #[test]
    fn plain_volume_compact_progress_burst_stays_bounded() {
        let renderer = super::TerminalProgress::with_mode(Mode::Plain, false);
        let total_bytes = 32 * 1024 * 1024;
        renderer.report_progress(&UiProgress::VolumeCompactStarted {
            label: "build-cache".to_owned(),
            total_bytes,
        });
        for chunk in 1..=32_u64 {
            renderer.report_progress(&UiProgress::VolumeCompactProgress {
                label: "build-cache".to_owned(),
                done_bytes: chunk * 1024 * 1024,
                total_bytes,
            });
        }
        renderer.report_progress(&UiProgress::VolumeCompactFinished {
            label: "build-cache".to_owned(),
            done_bytes: total_bytes,
            total_bytes,
            completed: true,
        });
        assert_eq!(
            renderer.captured_lines(),
            [
                "[cakwe] volume (build-cache): compacting 32.00MiB",
                "[cakwe] volume (build-cache): compacting 50% 16.00MiB/32.00MiB",
                "[cakwe] volume (build-cache): compacted 32.00MiB",
            ],
            "a plain progress burst must stay bounded by the plain gate"
        );
    }

    #[test]
    fn plain_volume_save_progress_suppresses_small_deltas() {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Plain, false);
        let total_bytes = 100 * 1024 * 1024;
        renderer.report_progress(&UiProgress::VolumeSaveStarted {
            label: "build-cache".to_owned(),
            total_bytes,
        });
        for delta_mib in 1..=4_u64 {
            renderer.report_progress(&UiProgress::VolumeSaveProgress {
                label: "build-cache".to_owned(),
                done_bytes: delta_mib * 1024 * 1024,
                total_bytes,
            });
        }
        assert_eq!(
            renderer.captured_lines(),
            ["[cakwe] volume (build-cache): saving 100.00MiB"],
            "small consecutive save progress deltas must stay suppressed"
        );
    }

    #[test]
    fn a_second_save_of_the_same_label_emits_progress_normally() {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Plain, false);
        let total_bytes = 32 * 1024 * 1024;
        for _save in 0..2 {
            renderer.report_progress(&UiProgress::VolumeSaveStarted {
                label: "build-cache".to_owned(),
                total_bytes,
            });
            renderer.report_progress(&UiProgress::VolumeSaveProgress {
                label: "build-cache".to_owned(),
                done_bytes: 16 * 1024 * 1024,
                total_bytes,
            });
            renderer.report_progress(&UiProgress::VolumeSaveFinished {
                label: "build-cache".to_owned(),
                done_bytes: total_bytes,
                total_bytes,
                stored_bytes: 1024,
            });
        }
        assert_eq!(
            renderer.captured_lines(),
            [
                "[cakwe] volume (build-cache): saving 32.00MiB",
                "[cakwe] volume (build-cache): saving 50% 16.00MiB/32.00MiB",
                "[cakwe] volume (build-cache): saved 32.00MiB",
                "[cakwe] volume (build-cache): saving 32.00MiB",
                "[cakwe] volume (build-cache): saving 50% 16.00MiB/32.00MiB",
                "[cakwe] volume (build-cache): saved 32.00MiB",
            ],
            "each save of one label must start with a fresh plain progress gate"
        );
    }

    #[test]
    fn volume_save_events_pin_plain_lines() {
        let mut state = State::default();
        let started = UiProgress::VolumeSaveStarted {
            label: "build-cache".to_owned(),
            total_bytes: 32 * 1024 * 1024,
        };
        assert_eq!(
            event_lines(&started, &mut state, false),
            ["[cakwe] volume (build-cache): saving 32.00MiB"]
        );
        let progress = UiProgress::VolumeSaveProgress {
            label: "build-cache".to_owned(),
            done_bytes: 16 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
        };
        assert_eq!(
            event_lines(&progress, &mut state, false),
            ["[cakwe] volume (build-cache): saving 50% 16.00MiB/32.00MiB"]
        );
        let finished = UiProgress::VolumeSaveFinished {
            label: "build-cache".to_owned(),
            done_bytes: 32 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
            stored_bytes: 1024,
        };
        assert_eq!(
            event_lines(&finished, &mut state, false),
            ["[cakwe] volume (build-cache): saved 32.00MiB"]
        );
        assert!(
            state.plain_gates.is_empty(),
            "a finished save must remove its plain progress gate"
        );
        let cancelled = UiProgress::VolumeSaveCancelled {
            label: "build-cache".to_owned(),
            done_bytes: 1024,
            total_bytes: 32 * 1024 * 1024,
        };
        assert_eq!(
            event_lines(&cancelled, &mut state, false),
            ["[cakwe] volume (build-cache): save cancelled at 1.00KiB"]
        );
    }

    #[test]
    fn cached_base_disk_reports_cached_without_verbose() {
        let mut state = State::default();
        let cached = UiProgress::BaseDiskCached {
            manifest_digest: "sha256:abc".to_owned(),
        };
        let lines = event_lines(&cached, &mut state, false);
        assert_eq!(lines, ["[cakwe] base disk abc: ready (cached)"]);
    }

    #[test]
    fn verbose_mode_keeps_the_base_disk_lines() {
        let mut state = State::default();
        let ready = UiProgress::BaseDiskReady {
            manifest_digest: "sha256:abc".to_owned(),
            virtual_bytes: 10,
            stored_bytes: 5,
        };
        let cached = UiProgress::BaseDiskCached {
            manifest_digest: "sha256:abc".to_owned(),
        };
        assert_eq!(
            event_lines(&ready, &mut state, true),
            ["[cakwe] base disk abc: ready"]
        );
        assert_eq!(
            event_lines(&cached, &mut state, true),
            ["[cakwe] base disk abc: ready (cached)"]
        );
    }

    #[test]
    fn snapshot_spool_lines_show_start_progress_and_finish() {
        let mut state = State::default();
        let started = UiProgress::SnapshotSpoolStarted {
            label: "/data".to_owned(),
            total_bytes: 2048,
        };
        assert_eq!(
            event_lines(&started, &mut state, false),
            ["[cakwe] snapshot /data: copying 2.00KiB"]
        );

        let progress = UiProgress::SnapshotSpoolProgress {
            label: "/data".to_owned(),
            done_bytes: 1024,
            total_bytes: 2048,
        };
        assert_eq!(
            event_lines(&progress, &mut state, false),
            ["[cakwe] snapshot /data: copying 50% 1.00KiB/2.00KiB"]
        );
        assert_eq!(
            snapshot_progress_line("copying", "/data", 1024, 2048),
            "[cakwe] snapshot /data: copying 50% 1.00KiB/2.00KiB"
        );

        let finished = UiProgress::SnapshotSpoolFinished {
            label: "/data".to_owned(),
            done_bytes: 2048,
            total_bytes: 2048,
        };
        assert_eq!(
            event_lines(&finished, &mut state, false),
            ["[cakwe] snapshot /data: copied 2.00KiB"]
        );
    }

    #[test]
    fn snapshot_upload_lines_show_start_progress_and_finish() {
        let mut state = State::default();
        let started = UiProgress::SnapshotUploadStarted {
            label: "/data".to_owned(),
            total_bytes: 2048,
        };
        assert_eq!(
            event_lines(&started, &mut state, false),
            ["[cakwe] snapshot /data: uploading 2.00KiB"]
        );

        let progress = UiProgress::SnapshotUploadProgress {
            label: "/data".to_owned(),
            done_bytes: 1024,
            total_bytes: 2048,
        };
        assert_eq!(
            event_lines(&progress, &mut state, false),
            ["[cakwe] snapshot /data: uploading 50% 1.00KiB/2.00KiB"]
        );

        let finished = UiProgress::SnapshotUploadFinished {
            label: "/data".to_owned(),
            done_bytes: 2048,
            total_bytes: 2048,
        };
        assert_eq!(
            event_lines(&finished, &mut state, false),
            ["[cakwe] snapshot /data: uploaded 2.00KiB"]
        );
    }

    #[test]
    fn snapshot_progress_at_the_total_pins_no_extra_line() {
        let mut state = State::default();
        let events = [
            UiProgress::SnapshotSpoolProgress {
                label: "/data".to_owned(),
                done_bytes: 2048,
                total_bytes: 2048,
            },
            UiProgress::SnapshotUploadProgress {
                label: "/data".to_owned(),
                done_bytes: 2048,
                total_bytes: 2048,
            },
        ];
        for event in &events {
            let lines = event_lines(event, &mut state, false);
            assert!(lines.is_empty(), "the finish line must follow: {event:?}");
        }
    }

    #[test]
    fn verbose_mode_keeps_the_snapshot_lines() {
        let mut state = State::default();
        let started = UiProgress::SnapshotUploadStarted {
            label: "/data".to_owned(),
            total_bytes: 2048,
        };
        assert_eq!(
            event_lines(&started, &mut state, true),
            ["[cakwe] snapshot /data: uploading 2.00KiB"]
        );
    }

    #[test]
    fn layer_colons_stay_in_one_column() -> Result<(), Box<dyn std::error::Error>> {
        let mut state = State::default();
        let events = [
            UiProgress::LayerDownloadStarted {
                index: 0,
                total: 1,
                digest: "sha256:abc".to_owned(),
                size_bytes: 10,
            },
            UiProgress::LayerDownloaded {
                index: 0,
                total: 1,
                digest: LAYER.to_owned(),
                size_bytes: 10,
                elapsed_ms: 0,
            },
            UiProgress::LayerCached {
                index: 0,
                total: 1,
                digest: "sha256:def".to_owned(),
                size_bytes: 10,
            },
            UiProgress::LayerExtracted {
                index: 0,
                total: 1,
                digest: LAYER.to_owned(),
                elapsed_ms: 0,
            },
            UiProgress::LayerExtractStarted {
                index: 0,
                total: 1,
                digest: LAYER.to_owned(),
            },
        ];

        for event in &events {
            // Verbose mode pins the cached layer line.
            let lines = pinned_lines(event, &mut state, true);
            assert_eq!(lines.len(), 1, "one line must pin: {event:?}");
            let colon = lines[0].find(": ").ok_or("layer line must have a colon")?;
            assert_eq!(colon, 25, "colon column must not move: {}", lines[0]);
        }

        let digest_lines = pinned_lines(
            &UiProgress::PullFinished {
                reference: "alpine:3.20".to_owned(),
                manifest_digest: "sha256:abc".to_owned(),
                downloaded: 0,
                cached: 1,
                image_existed: true,
            },
            &mut state,
            true,
        );
        let digest_colon = digest_lines[0]
            .find(": ")
            .ok_or("digest line must have a colon")?;
        assert_eq!(digest_colon, 24, "summary lines name the reference");
        Ok(())
    }

    #[test]
    fn animated_bar_tracks_one_layer_download() {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Animated, false);
        renderer.report_progress(&UiProgress::LayerDownloadProgress {
            index: 0,
            total: 1,
            digest: LAYER.to_owned(),
            done_bytes: 5,
            total_bytes: 10,
        });
        let key = BarKey::LayerDownload(LAYER.to_owned());
        let bar = bar(&renderer, &key);
        assert!(bar.is_some(), "the download bar must exist");
        if let Some(bar) = bar {
            assert_eq!(bar.position(), 5, "the bar must track the done count");
            assert_eq!(bar.length(), Some(10), "the bar must track the total count");
            assert_eq!(bar.message().as_str(), "5B/10B");
            assert_eq!(
                bar.prefix().as_str(),
                layer_line(LAYER, "downloading").as_str()
            );
        }
    }

    #[test]
    fn a_download_start_creates_the_bar_in_animated_mode() {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Animated, false);
        renderer.report_progress(&UiProgress::LayerDownloadStarted {
            index: 0,
            total: 1,
            digest: LAYER.to_owned(),
            size_bytes: 10,
        });
        let key = BarKey::LayerDownload(LAYER.to_owned());
        let bar = bar(&renderer, &key);
        assert!(bar.is_some(), "the download bar must exist at the start");
        if let Some(bar) = bar {
            assert_eq!(bar.position(), 0, "the bar must start at zero");
            assert_eq!(bar.length(), Some(10), "the bar must carry the layer size");
            assert_eq!(bar.message().as_str(), "0B/10B");
            assert_eq!(
                bar.prefix().as_str(),
                layer_line(LAYER, "downloading").as_str()
            );
        }
        assert!(
            renderer.captured_lines().is_empty(),
            "an animated start must pin no line"
        );
    }

    #[test]
    fn a_download_finish_clears_the_bar_and_prints_the_complete_line() {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Animated, false);
        renderer.report_progress(&UiProgress::LayerDownloadStarted {
            index: 0,
            total: 1,
            digest: LAYER.to_owned(),
            size_bytes: 10,
        });
        renderer.report_progress(&UiProgress::LayerDownloaded {
            index: 0,
            total: 1,
            digest: LAYER.to_owned(),
            size_bytes: 10,
            elapsed_ms: 0,
        });
        assert_eq!(bar_count(&renderer), 0, "the finish must clear the bar");
        assert_eq!(
            renderer.captured_lines(),
            [layer_line(LAYER, "download complete (10B)")],
            "the finish must print the complete line"
        );
    }

    #[test]
    fn a_download_start_pins_the_pulling_line_in_plain_mode() {
        let plain = super::TerminalProgress::with_mode(super::Mode::Plain, false);
        plain.report_progress(&UiProgress::LayerDownloadStarted {
            index: 0,
            total: 1,
            digest: LAYER.to_owned(),
            size_bytes: 10,
        });
        assert_eq!(bar_count(&plain), 0, "plain mode must create no bar");
        assert_eq!(
            plain.captured_lines(),
            [layer_line(LAYER, "pulling fs layer (10B)")],
            "plain mode must pin the pulling line"
        );
    }

    #[test]
    fn a_finished_download_bar_prints_the_complete_line() {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Animated, false);
        renderer.report_progress(&UiProgress::LayerDownloadProgress {
            index: 0,
            total: 1,
            digest: LAYER.to_owned(),
            done_bytes: 5,
            total_bytes: 10,
        });
        renderer.report_progress(&UiProgress::LayerDownloaded {
            index: 0,
            total: 1,
            digest: LAYER.to_owned(),
            size_bytes: 10,
            elapsed_ms: 0,
        });
        assert_eq!(
            bar_count(&renderer),
            0,
            "the map must drop the finished bar"
        );
        assert_eq!(
            renderer.captured_lines(),
            [layer_line(LAYER, "download complete (10B)")],
            "the finish must print the complete line"
        );
    }

    #[test]
    fn a_complete_disk_convert_event_clears_the_bar() {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Animated, false);
        renderer.report_progress(&UiProgress::DiskConvertProgress {
            done_bytes: 50,
            total_bytes: 100,
        });
        assert_eq!(
            bar_count(&renderer),
            1,
            "partial progress must draw one bar"
        );
        renderer.report_progress(&UiProgress::DiskConvertProgress {
            done_bytes: 100,
            total_bytes: 100,
        });
        assert_eq!(
            bar_count(&renderer),
            0,
            "completion must clear the bar at once"
        );
        assert!(
            renderer.captured_lines().is_empty(),
            "a transient stage must pin no line"
        );
    }

    #[test]
    fn has_active_bars_tracks_the_bar_lifecycle() {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Animated, false);
        assert!(
            !renderer.has_active_bars(),
            "a new renderer has no active bar"
        );
        renderer.report_progress(&UiProgress::LayerDownloadStarted {
            index: 0,
            total: 1,
            digest: LAYER.to_owned(),
            size_bytes: 10,
        });
        assert!(
            renderer.has_active_bars(),
            "a started download has an active bar"
        );
        renderer.finish();
        assert!(!renderer.has_active_bars(), "finish clears the active bar");
    }

    #[test]
    fn a_force_line_prints_once_with_no_active_bar() {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Animated, false);
        assert!(
            !renderer.has_active_bars(),
            "the force line starts with no active bar"
        );
        renderer.print_line("[cakwe] step 1 (build): exit code 0");
        assert_eq!(
            renderer.captured_lines(),
            ["[cakwe] step 1 (build): exit code 0"],
            "the force line must print once"
        );
    }

    #[test]
    fn print_lines_keeps_each_block_adjacent_under_concurrent_writes() {
        let renderer = Arc::new(super::TerminalProgress::with_mode(
            super::Mode::Plain,
            false,
        ));
        let barrier = Arc::new(Barrier::new(2));
        let block_renderer = renderer.clone();
        let block_barrier = barrier.clone();
        let writer = std::thread::spawn(move || {
            block_barrier.wait();
            let lines = [
                "[cakwe] boot: ok".to_owned(),
                "[cakwe] boot: time=1.0s".to_owned(),
            ];
            for _ in 0..500 {
                block_renderer.print_lines(&lines);
            }
        });
        barrier.wait();
        for _ in 0..500 {
            renderer.print_line("[cakwe] other");
            std::thread::yield_now();
        }
        assert!(writer.join().is_ok(), "the block writer thread must finish");
        let lines = renderer.captured_lines();
        assert_eq!(lines.len(), 1_500, "every line must be captured");
        for (index, line) in lines.iter().enumerate() {
            if line == "[cakwe] boot: ok" {
                assert_eq!(
                    lines.get(index + 1).map(String::as_str),
                    Some("[cakwe] boot: time=1.0s"),
                    "the report line must follow the outcome line with no interleaved line: {lines:?}"
                );
            }
        }
    }

    #[test]
    fn finished_download_lines_print_in_event_order() {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Animated, false);
        renderer.report_progress(&UiProgress::LayerDownloadStarted {
            index: 0,
            total: 2,
            digest: LAYER.to_owned(),
            size_bytes: 10,
        });
        renderer.report_progress(&UiProgress::LayerDownloadStarted {
            index: 1,
            total: 2,
            digest: AGENT.to_owned(),
            size_bytes: 20,
        });
        assert!(
            renderer.has_active_bars(),
            "two started downloads keep bars active"
        );
        renderer.report_progress(&UiProgress::LayerDownloaded {
            index: 0,
            total: 2,
            digest: LAYER.to_owned(),
            size_bytes: 10,
            elapsed_ms: 0,
        });
        assert_eq!(
            renderer.captured_lines(),
            [layer_line(LAYER, "download complete (10B)")],
            "the first finish must print first"
        );
        renderer.report_progress(&UiProgress::LayerDownloaded {
            index: 1,
            total: 2,
            digest: AGENT.to_owned(),
            size_bytes: 20,
            elapsed_ms: 0,
        });
        assert_eq!(
            renderer.captured_lines(),
            [
                layer_line(LAYER, "download complete (10B)"),
                layer_line(AGENT, "download complete (20B)"),
            ],
            "finished lines must keep event order"
        );
        assert_eq!(bar_count(&renderer), 0, "both finishes clear both bars");
    }

    #[test]
    fn finish_clears_each_active_bar() {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Animated, false);
        renderer.report_progress(&UiProgress::ExportProgress {
            done_bytes: 1024,
            total_bytes: 2048,
        });
        assert_eq!(bar_count(&renderer), 1, "the export bar must exist");
        renderer.finish();
        assert_eq!(bar_count(&renderer), 0, "finish must clear the bar");
        renderer.finish();
    }

    #[test]
    fn finish_clears_bars_before_the_result_line() {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Animated, false);
        renderer.report_progress(&UiProgress::LayerDownloadStarted {
            index: 0,
            total: 1,
            digest: LAYER.to_owned(),
            size_bytes: 10,
        });
        let handle = bar(&renderer, &BarKey::LayerDownload(LAYER.to_owned()));
        assert!(
            handle.is_some(),
            "the download bar must exist before finish"
        );
        assert!(
            !matches!(handle, Some(ref progress_bar) if progress_bar.is_finished()),
            "the bar must still run before finish"
        );

        renderer.finish();

        assert!(
            matches!(handle, Some(ref progress_bar) if progress_bar.is_finished()),
            "finish must mark the bar finished before any result line prints"
        );
        assert_eq!(bar_count(&renderer), 0, "finish must drop every bar");

        renderer.report_progress(&UiProgress::PullFinished {
            reference: "alpine:3.20".to_owned(),
            manifest_digest: "sha256:abc".to_owned(),
            downloaded: 0,
            cached: 1,
            image_existed: true,
        });
        assert_eq!(
            renderer.captured_lines(),
            ["[cakwe] pull alpine:3.20: digest sha256:abc"],
            "the result line prints after the clear on a clean line"
        );
    }

    #[test]
    fn lock_recovers_after_the_holder_panics() {
        let lock = std::sync::Arc::new(super::TerminalLock::default());
        let poisoner = {
            let lock = lock.clone();
            std::thread::spawn(move || {
                let mut state = match lock.state.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                state.owner = Some(std::thread::current().id());
                state.depth = 1;
                assert_eq!(state.depth, 999, "holder dies holding poisoned state");
            })
        };
        assert!(poisoner.join().is_err(), "the holder thread must panic");

        let (sender, receiver) = std::sync::mpsc::channel();
        let acquirer = lock.clone();
        std::thread::spawn(move || {
            let _guard = acquirer.lock();
            let _ = sender.send(());
        });
        assert!(
            receiver.recv_timeout(Duration::from_secs(2)).is_ok(),
            "the lock must recover after the holder panics"
        );
    }

    #[test]
    fn finish_clears_plain_gates_for_the_next_export() {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Plain, false);
        renderer.report_progress(&UiProgress::ExportProgress {
            done_bytes: 20 * 1024 * 1024,
            total_bytes: 40 * 1024 * 1024,
        });
        assert_eq!(
            renderer.captured_lines(),
            ["[cakwe] export: exporting 50% 20.00MiB/40.00MiB"],
            "the first export must pin its due line"
        );

        // The error-exit path finishes the renderer. A stale gate
        // would throttle the smaller second export as a regression.
        renderer.finish();

        renderer.report_progress(&UiProgress::ExportProgress {
            done_bytes: 17 * 1024 * 1024,
            total_bytes: 34 * 1024 * 1024,
        });
        assert_eq!(
            renderer.captured_lines().last().map(String::as_str),
            Some("[cakwe] export: exporting 50% 17.00MiB/34.00MiB"),
            "the second export must pin its due line after finish"
        );
    }

    #[test]
    fn plain_mode_creates_no_bars() {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Plain, false);
        renderer.report_progress(&UiProgress::LayerDownloadProgress {
            index: 0,
            total: 1,
            digest: LAYER.to_owned(),
            done_bytes: 5,
            total_bytes: 10,
        });
        assert_eq!(bar_count(&renderer), 0, "plain mode must create no bar");
        assert!(
            renderer.captured_lines().is_empty(),
            "a small plain download progress must pin no line"
        );
    }

    #[test]
    fn plain_convert_progress_pins_a_throttled_line() {
        let mut state = State::default();
        let small = UiProgress::DiskConvertProgress {
            done_bytes: 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
        };
        assert_eq!(event_lines(&small, &mut state, false), Vec::<String>::new());
        let due = UiProgress::DiskConvertProgress {
            done_bytes: 17 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
        };
        assert_eq!(
            event_lines(&due, &mut state, false),
            ["[cakwe] disk: converting 53% 17.00MiB/32.00MiB"]
        );
        let total = UiProgress::DiskConvertProgress {
            done_bytes: 32 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
        };
        assert_eq!(event_lines(&total, &mut state, false), Vec::<String>::new());
        // The total drops the gate. A new convert pins a line again.
        assert_eq!(
            event_lines(&due, &mut state, false),
            ["[cakwe] disk: converting 53% 17.00MiB/32.00MiB"]
        );
    }

    #[test]
    fn plain_progress_line_waits_for_the_next_decile() {
        let mut state = State::default();
        let convert = |done_bytes: u64| UiProgress::DiskConvertProgress {
            done_bytes,
            total_bytes: 640 * 1024 * 1024,
        };
        assert_eq!(
            event_lines(&convert(64 * 1024 * 1024), &mut state, false),
            ["[cakwe] disk: converting 10% 64.00MiB/640.00MiB"]
        );
        // The throttle is due again. The decile is still one.
        assert_eq!(
            event_lines(&convert(80 * 1024 * 1024), &mut state, false),
            Vec::<String>::new()
        );
        assert_eq!(
            event_lines(&convert(128 * 1024 * 1024), &mut state, false),
            ["[cakwe] disk: converting 20% 128.00MiB/640.00MiB"]
        );
    }

    #[test]
    fn plain_export_lines_show_start_progress_and_finish() {
        let mut state = State::default();
        let started = UiProgress::ExportStarted { total_bytes: 2048 };
        assert_eq!(
            event_lines(&started, &mut state, false),
            ["[cakwe] export: exporting 2.00KiB"]
        );
        let progress = UiProgress::ExportProgress {
            done_bytes: 1024,
            total_bytes: 2048,
        };
        assert_eq!(
            event_lines(&progress, &mut state, false),
            Vec::<String>::new(),
            "a small plain export progress must pin no line"
        );
        let total = UiProgress::ExportProgress {
            done_bytes: 2048,
            total_bytes: 2048,
        };
        assert_eq!(event_lines(&total, &mut state, false), Vec::<String>::new());
        let finished = UiProgress::ExportFinished {
            done_bytes: 2048,
            total_bytes: 2048,
        };
        assert_eq!(
            event_lines(&finished, &mut state, false),
            ["[cakwe] export: exported 2.00KiB"]
        );
    }

    #[test]
    fn plain_download_progress_pins_a_throttled_line() {
        let mut state = State::default();
        let small = UiProgress::LayerDownloadProgress {
            index: 0,
            total: 1,
            digest: LAYER.to_owned(),
            done_bytes: 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
        };
        assert_eq!(event_lines(&small, &mut state, false), Vec::<String>::new());
        let due = UiProgress::LayerDownloadProgress {
            index: 0,
            total: 1,
            digest: LAYER.to_owned(),
            done_bytes: 17 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
        };
        assert_eq!(
            event_lines(&due, &mut state, false),
            [layer_line(LAYER, "downloading 53% 17.00MiB/32.00MiB")]
        );
    }

    #[test]
    fn plain_extract_lines_show_start_and_throttled_progress() {
        let mut state = State::default();
        let started = UiProgress::LayerExtractStarted {
            index: 0,
            total: 1,
            digest: LAYER.to_owned(),
        };
        assert_eq!(
            event_lines(&started, &mut state, false),
            [layer_line(LAYER, "extracting")]
        );
        let small = UiProgress::LayerExtractProgress {
            index: 0,
            total: 1,
            digest: LAYER.to_owned(),
            done_bytes: 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
        };
        assert_eq!(event_lines(&small, &mut state, false), Vec::<String>::new());
        let due = UiProgress::LayerExtractProgress {
            index: 0,
            total: 1,
            digest: LAYER.to_owned(),
            done_bytes: 17 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
        };
        assert_eq!(
            event_lines(&due, &mut state, false),
            [layer_line(LAYER, "extracting 53% 17.00MiB/32.00MiB")]
        );
        let extracted = UiProgress::LayerExtracted {
            index: 0,
            total: 1,
            digest: LAYER.to_owned(),
            elapsed_ms: 0,
        };
        assert_eq!(
            event_lines(&extracted, &mut state, false),
            [layer_line(LAYER, "extract complete")]
        );
    }

    #[test]
    fn the_agent_extract_start_stays_hidden_without_verbose() {
        let mut state = State::default();
        let _lines = pinned_lines(
            &UiProgress::BaseDiskBuildStarted {
                reference: "alpine:3.20".to_owned(),
                manifest_digest: "sha256:abc".to_owned(),
                layers: 1,
            },
            &mut state,
            false,
        );
        let started = UiProgress::LayerExtractStarted {
            index: 1,
            total: 2,
            digest: AGENT.to_owned(),
        };
        assert_eq!(
            event_lines(&started, &mut state, false),
            Vec::<String>::new()
        );
        assert_eq!(
            event_lines(&started, &mut state, true),
            [layer_line(AGENT, "extracting")]
        );
        let progress = UiProgress::LayerExtractProgress {
            index: 1,
            total: 2,
            digest: AGENT.to_owned(),
            done_bytes: 17 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
        };
        assert_eq!(
            event_lines(&progress, &mut state, false),
            Vec::<String>::new()
        );
    }

    #[test]
    fn an_export_start_creates_the_bar_in_animated_mode() {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Animated, false);
        renderer.report_progress(&UiProgress::ExportStarted { total_bytes: 2048 });
        let key = BarKey::Export;
        let bar = bar(&renderer, &key);
        assert!(bar.is_some(), "the export bar must exist");
        if let Some(bar) = bar {
            assert_eq!(bar.position(), 0, "the bar must start at zero");
            assert_eq!(bar.length(), Some(2048), "the bar must carry the total");
            assert_eq!(
                bar.prefix().as_str(),
                "[cakwe] export: exporting",
                "the bar must name the export stage"
            );
            assert_eq!(
                bar.message().as_str(),
                "0B/2.00KiB",
                "the bar must show the done byte count over the total byte count"
            );
        }
        assert!(
            renderer.captured_lines().is_empty(),
            "an animated start must pin no line"
        );
        renderer.report_progress(&UiProgress::ExportFinished {
            done_bytes: 2048,
            total_bytes: 2048,
        });
        assert_eq!(bar_count(&renderer), 0, "the finish must clear the bar");
        assert_eq!(
            renderer.captured_lines(),
            ["[cakwe] export: exported 2.00KiB"],
            "the finish must print the complete line"
        );
    }

    #[test]
    fn a_volume_compact_start_creates_the_bar_in_animated_mode() {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Animated, false);
        renderer.report_progress(&UiProgress::VolumeCompactStarted {
            label: "build-cache".to_owned(),
            total_bytes: 32 * 1024 * 1024,
        });
        let key = BarKey::VolumeCompact("build-cache".to_owned());
        let started_bar = bar(&renderer, &key);
        assert!(started_bar.is_some(), "the volume compact bar must exist");
        if let Some(bar) = started_bar {
            assert_eq!(bar.position(), 0, "the bar must start at zero");
            assert_eq!(bar.length(), Some(32 * 1024 * 1024));
            assert_eq!(
                bar.prefix().as_str(),
                "[cakwe] volume (build-cache): compacting",
                "the bar must name the volume and the compact stage"
            );
            assert_eq!(
                bar.message().as_str(),
                "0B/32.00MiB",
                "the bar must show the done and total byte counts"
            );
        }
        renderer.report_progress(&UiProgress::VolumeCompactProgress {
            label: "build-cache".to_owned(),
            done_bytes: 16 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
        });
        let moved_bar = bar(&renderer, &key);
        assert!(
            matches!(moved_bar, Some(ref moved) if moved.position() == 16 * 1024 * 1024),
            "the progress event must move the bar: {moved_bar:?}"
        );
        renderer.report_progress(&UiProgress::VolumeCompactFinished {
            label: "build-cache".to_owned(),
            done_bytes: 32 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
            completed: true,
        });
        assert_eq!(bar_count(&renderer), 0, "the finish must clear the bar");
        assert_eq!(
            renderer.captured_lines(),
            ["[cakwe] volume (build-cache): compacted 32.00MiB"],
            "the finish must print the complete line"
        );
    }

    #[test]
    fn a_volume_compact_finish_clears_the_bar_on_cancellation() {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Animated, false);
        renderer.report_progress(&UiProgress::VolumeCompactStarted {
            label: "build-cache".to_owned(),
            total_bytes: 32 * 1024 * 1024,
        });
        renderer.report_progress(&UiProgress::VolumeCompactProgress {
            label: "build-cache".to_owned(),
            done_bytes: 8 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
        });
        assert_eq!(bar_count(&renderer), 1, "the compact bar must stay active");
        renderer.report_progress(&UiProgress::VolumeCompactFinished {
            label: "build-cache".to_owned(),
            done_bytes: 8 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
            completed: false,
        });
        assert_eq!(
            bar_count(&renderer),
            0,
            "the finished event must clear the bar on cancellation"
        );
        assert_eq!(
            renderer.captured_lines(),
            ["[cakwe] volume (build-cache): compaction stopped at 8.00MiB"]
        );
    }

    #[test]
    fn a_volume_save_start_creates_the_bar_in_animated_mode() {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Animated, false);
        renderer.report_progress(&UiProgress::VolumeSaveStarted {
            label: "build-cache".to_owned(),
            total_bytes: 32 * 1024 * 1024,
        });
        let key = BarKey::VolumeSave("build-cache".to_owned());
        let started_bar = bar(&renderer, &key);
        assert!(started_bar.is_some(), "the volume save bar must exist");
        if let Some(bar) = started_bar {
            assert_eq!(bar.position(), 0, "the bar must start at zero");
            assert_eq!(bar.length(), Some(32 * 1024 * 1024));
            assert_eq!(
                bar.prefix().as_str(),
                "[cakwe] volume (build-cache): saving",
                "the bar must name the volume"
            );
        }
        renderer.report_progress(&UiProgress::VolumeSaveProgress {
            label: "build-cache".to_owned(),
            done_bytes: 16 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
        });
        let moved_bar = bar(&renderer, &key);
        assert!(
            matches!(moved_bar, Some(ref moved) if moved.position() == 16 * 1024 * 1024),
            "the progress event must move the bar: {moved_bar:?}"
        );
        renderer.report_progress(&UiProgress::VolumeSaveFinished {
            label: "build-cache".to_owned(),
            done_bytes: 32 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
            stored_bytes: 1024,
        });
        assert_eq!(bar_count(&renderer), 0, "the finish must clear the bar");
    }

    #[test]
    fn a_volume_save_cancel_clears_the_bar_in_animated_mode() {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Animated, false);
        renderer.report_progress(&UiProgress::VolumeSaveStarted {
            label: "build-cache".to_owned(),
            total_bytes: 32 * 1024 * 1024,
        });
        renderer.report_progress(&UiProgress::VolumeSaveProgress {
            label: "build-cache".to_owned(),
            done_bytes: 8 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
        });
        assert_eq!(bar_count(&renderer), 1, "the save bar must stay active");
        renderer.report_progress(&UiProgress::VolumeSaveCancelled {
            label: "build-cache".to_owned(),
            done_bytes: 8 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
        });
        assert_eq!(
            bar_count(&renderer),
            0,
            "the cancelled event must clear the bar"
        );
        assert_eq!(
            renderer.captured_lines(),
            ["[cakwe] volume (build-cache): save cancelled at 8.00MiB"]
        );
    }

    #[test]
    fn a_snapshot_start_creates_the_bar_in_animated_mode() {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Animated, false);
        renderer.report_progress(&UiProgress::SnapshotSpoolStarted {
            label: "/data".to_owned(),
            total_bytes: 2048,
        });
        let key = BarKey::SnapshotSpool("/data".to_owned());
        let bar = bar(&renderer, &key);
        assert!(bar.is_some(), "the copying bar must exist");
        if let Some(bar) = bar {
            assert_eq!(bar.position(), 0, "the bar must start at zero");
            assert_eq!(bar.length(), Some(2048), "the bar must carry the total");
            assert_eq!(
                bar.prefix().as_str(),
                "[cakwe] snapshot /data: copying",
                "the bar must name the stage and the snapshot"
            );
            assert_eq!(
                bar.message().as_str(),
                "0B/2.00KiB",
                "the bar must show the done byte count over the total byte count after the bar"
            );
        }
        assert!(
            renderer.captured_lines().is_empty(),
            "an animated start must pin no line"
        );

        renderer.report_progress(&UiProgress::SnapshotSpoolFinished {
            label: "/data".to_owned(),
            done_bytes: 2048,
            total_bytes: 2048,
        });
        assert_eq!(bar_count(&renderer), 0, "the finish must clear the bar");
        assert_eq!(
            renderer.captured_lines(),
            ["[cakwe] snapshot /data: copied 2.00KiB"],
            "the finish must print the complete line"
        );
    }

    #[test]
    fn prepare_phase_lines_show_counts_elapsed_and_state() {
        let mut state = State::default();
        let started = UiProgress::PrepareStarted {
            volumes: 2,
            snapshots: 1,
        };
        assert_eq!(
            event_lines(&started, &mut state, false),
            ["[cakwe] prepare: 2 volumes, 1 snapshot"]
        );
        let ready = UiProgress::PrepareFinished {
            elapsed_ms: 1300,
            completed: true,
        };
        assert_eq!(
            event_lines(&ready, &mut state, false),
            ["[cakwe] prepare: ready", "[cakwe] prepare: time=1.3s",]
        );
        let stopped = UiProgress::PrepareFinished {
            elapsed_ms: 2500,
            completed: false,
        };
        assert_eq!(
            event_lines(&stopped, &mut state, false),
            ["[cakwe] prepare: stopped", "[cakwe] prepare: time=2.5s",]
        );
        let single = UiProgress::PrepareStarted {
            volumes: 0,
            snapshots: 1,
        };
        assert_eq!(
            event_lines(&single, &mut state, false),
            ["[cakwe] prepare: 0 volumes, 1 snapshot"]
        );
    }

    #[test]
    fn volume_prepare_events_pin_progress_elapsed_and_stop_lines() {
        let mut state = State::default();
        let started = UiProgress::VolumePrepareStarted {
            label: "build-cache".to_owned(),
            total_bytes: 32 * 1024 * 1024,
        };
        assert_eq!(
            event_lines(&started, &mut state, false),
            ["[cakwe] volume (build-cache): preparing 32.00MiB"]
        );
        let progress = UiProgress::VolumePrepareProgress {
            label: "build-cache".to_owned(),
            done_bytes: 16 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
        };
        assert_eq!(
            progress.byte_counts(),
            Some((16 * 1024 * 1024, 32 * 1024 * 1024)),
            "the byte counts must carry done and total"
        );
        assert_eq!(
            event_lines(&progress, &mut state, false),
            ["[cakwe] volume (build-cache): preparing 50% 16.00MiB/32.00MiB"]
        );
        let earlier_decile = UiProgress::VolumePrepareProgress {
            label: "build-cache".to_owned(),
            done_bytes: 8 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
        };
        assert_eq!(
            event_lines(&earlier_decile, &mut state, false),
            Vec::<String>::new(),
            "plain lines must stay at new deciles"
        );
        let finished = UiProgress::VolumePrepareFinished {
            label: "build-cache".to_owned(),
            done_bytes: 32 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
            elapsed_ms: 1300,
            completed: true,
        };
        assert_eq!(
            event_lines(&finished, &mut state, false),
            [
                "[cakwe] volume (build-cache): prepared 32.00MiB",
                "[cakwe] volume (build-cache): time=1.3s",
            ]
        );
        assert!(
            state.plain_gates.is_empty(),
            "the finish must drop the plain progress gate"
        );
        let stopped = UiProgress::VolumePrepareFinished {
            label: "build-cache".to_owned(),
            done_bytes: 8 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
            elapsed_ms: 2500,
            completed: false,
        };
        assert_eq!(
            event_lines(&stopped, &mut state, false),
            [
                "[cakwe] volume (build-cache): preparing stopped at 8.00MiB",
                "[cakwe] volume (build-cache): time=2.5s",
            ]
        );
    }

    #[test]
    fn snapshot_prepare_events_pin_progress_elapsed_and_stop_lines() {
        let mut state = State::default();
        let started = UiProgress::SnapshotPrepareStarted {
            label: "/data".to_owned(),
        };
        assert_eq!(
            event_lines(&started, &mut state, false),
            ["[cakwe] snapshot /data: preparing"]
        );
        let progress = UiProgress::SnapshotPrepareProgress {
            label: "/data".to_owned(),
            done_bytes: 16 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
        };
        assert_eq!(
            event_lines(&progress, &mut state, false),
            ["[cakwe] snapshot /data: preparing 50% 16.00MiB/32.00MiB"]
        );
        let stopped = UiProgress::SnapshotPrepareFinished {
            label: "/data".to_owned(),
            done_bytes: 16 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
            elapsed_ms: 2500,
            completed: false,
        };
        assert_eq!(
            event_lines(&stopped, &mut state, false),
            [
                "[cakwe] snapshot /data: preparing stopped at 16.00MiB",
                "[cakwe] snapshot /data: time=2.5s",
            ]
        );
        let finished = UiProgress::SnapshotPrepareFinished {
            label: "/data".to_owned(),
            done_bytes: 32 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
            elapsed_ms: 1300,
            completed: true,
        };
        assert_eq!(
            event_lines(&finished, &mut state, false),
            [
                "[cakwe] snapshot /data: prepared 32.00MiB",
                "[cakwe] snapshot /data: time=1.3s",
            ]
        );
    }

    #[test]
    fn prepare_starts_create_and_finish_bars_in_animated_mode() {
        let renderer = super::TerminalProgress::with_mode(super::Mode::Animated, false);
        renderer.report_progress(&UiProgress::VolumePrepareStarted {
            label: "build-cache".to_owned(),
            total_bytes: 32 * 1024 * 1024,
        });
        let volume_key = BarKey::VolumePrepare("build-cache".to_owned());
        let volume_bar = bar(&renderer, &volume_key);
        assert!(
            matches!(volume_bar, Some(ref bar) if bar.position() == 0 && bar.length() == Some(32 * 1024 * 1024)),
            "the volume prepare bar must carry the total"
        );
        renderer.report_progress(&UiProgress::VolumePrepareProgress {
            label: "build-cache".to_owned(),
            done_bytes: 16 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
        });
        let moved_bar = bar(&renderer, &volume_key);
        assert!(
            matches!(moved_bar, Some(ref moved) if moved.position() == 16 * 1024 * 1024),
            "the volume prepare progress must move the bar"
        );
        renderer.report_progress(&UiProgress::VolumePrepareFinished {
            label: "build-cache".to_owned(),
            done_bytes: 32 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
            elapsed_ms: 1300,
            completed: true,
        });
        assert_eq!(bar_count(&renderer), 0, "the finish must clear the bar");

        renderer.report_progress(&UiProgress::SnapshotPrepareStarted {
            label: "/data".to_owned(),
        });
        let snapshot_key = BarKey::SnapshotPrepare("/data".to_owned());
        assert!(
            bar(&renderer, &snapshot_key).is_some(),
            "the snapshot prepare bar must exist"
        );
        renderer.report_progress(&UiProgress::SnapshotPrepareProgress {
            label: "/data".to_owned(),
            done_bytes: 16 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
        });
        let snapshot_bar = bar(&renderer, &snapshot_key);
        assert!(
            matches!(snapshot_bar, Some(ref moved) if moved.position() == 16 * 1024 * 1024 && moved.length() == Some(32 * 1024 * 1024)),
            "the snapshot progress must set the total and position"
        );
        renderer.report_progress(&UiProgress::SnapshotPrepareFinished {
            label: "/data".to_owned(),
            done_bytes: 32 * 1024 * 1024,
            total_bytes: 32 * 1024 * 1024,
            elapsed_ms: 1300,
            completed: true,
        });
        assert_eq!(bar_count(&renderer), 0, "the finish must clear the bar");
        assert_eq!(
            renderer.captured_lines(),
            [
                "[cakwe] volume (build-cache): prepared 32.00MiB",
                "[cakwe] volume (build-cache): time=1.3s",
                "[cakwe] snapshot /data: prepared 32.00MiB",
                "[cakwe] snapshot /data: time=1.3s",
            ]
        );
    }
}
