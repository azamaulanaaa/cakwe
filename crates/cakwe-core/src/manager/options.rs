//! Options for one image pull and one job run.

use crate::Platform;
use cakwe_progress::Progress;

use crate::admission::{CancelToken, QueuedNotice};
use crate::job::{FinishedStep, StartedStep, StepOutputChunk};
use crate::monitoring::{BootEvent, VmMonitorSample};
use crate::resource::ImageId;

/// Options for one image pull.
///
/// The default pulls the guest platform. Use [`PullOptions::platform`] to
/// select another workload platform.
#[derive(Clone, Debug, Default)]
pub struct PullOptions {
    pub(crate) platform: Option<Platform>,
    pub(crate) layer_bound: Option<usize>,
}

impl PullOptions {
    /// Create the default options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pull `platform` instead of the guest platform.
    ///
    /// The last call wins.
    pub fn platform(mut self, platform: Platform) -> Self {
        self.platform = Some(platform);
        self
    }

    /// Set the layer download bound for the pull.
    ///
    /// The bound caps the layer downloads in flight in this pull. The
    /// default derives from the host CPU budget. A value of zero clamps
    /// to one at use. The last call wins.
    pub fn layer_bound(mut self, bound: usize) -> Self {
        self.layer_bound = Some(bound);
        self
    }
}

/// Options for one job run.
///
/// Start with [`RunOptions::new`] and chain the setters. The default runs the
/// job with no callbacks and the manager progress sink. A new option is one
/// method, not a new run function.
#[derive(Default)]
pub struct RunOptions {
    pub(crate) image_id: Option<ImageId>,
    pub(crate) on_step: Option<StepSink>,
    pub(crate) on_step_start: Option<StartSink>,
    pub(crate) on_boot: Option<BootSink>,
    pub(crate) on_sample: Option<Box<dyn FnMut(VmMonitorSample) + Send>>,
    pub(crate) on_output: Option<Box<dyn FnMut(StepOutputChunk) + Send>>,
    pub(crate) on_queued: Option<Box<dyn FnMut(QueuedNotice) + Send>>,
    pub(crate) progress: Option<Progress>,
    pub(crate) cancel: Option<CancelToken>,
}

impl RunOptions {
    /// Create the default options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Run the indexed image instead of pulling the job reference.
    ///
    /// The image id replaces the image pull. The job image text can be empty.
    pub fn image_id(mut self, id: ImageId) -> Self {
        self.image_id = Some(id);
        self
    }

    /// Call `callback` after each step finishes.
    ///
    /// The callback runs on the thread that runs the steps. It must not block
    /// for long and must not panic. The last callback wins.
    pub fn on_step(mut self, callback: impl FnMut(FinishedStep) + Send + 'static) -> Self {
        self.on_step = Some(Box::new(callback));
        self
    }

    /// Call `callback` before each step starts.
    ///
    /// The callback runs on the thread that runs the steps. It must not block
    /// for long and must not panic. The last callback wins.
    pub fn on_step_start(mut self, callback: impl FnMut(StartedStep) + Send + 'static) -> Self {
        self.on_step_start = Some(Box::new(callback));
        self
    }

    /// Call `callback` for the boot start and the final boot report.
    ///
    /// The callback reports [`BootEvent::Started`] before boot work and
    /// [`BootEvent::Report`] with the final report on success, failure,
    /// and cancel. The callback runs on the session thread like the step
    /// callbacks. It must not block for long and must not panic. The last
    /// callback wins. The default has no callback.
    pub fn on_boot(mut self, callback: impl FnMut(BootEvent) + Send + 'static) -> Self {
        self.on_boot = Some(Box::new(callback));
        self
    }

    /// Call `callback` for each measured realtime sample.
    ///
    /// The callback runs on the sampler thread and on the session thread. It
    /// must not block for long and must not panic. The last callback wins.
    /// A sample is dropped when another thread is mid-call with the
    /// callback. Concurrent attempts do not queue behind the call.
    pub fn on_sample(mut self, callback: impl FnMut(VmMonitorSample) + Send + 'static) -> Self {
        self.on_sample = Some(Box::new(callback));
        self
    }

    /// Call `callback` for each guest output chunk during a step.
    ///
    /// The callback runs on the session execution thread. It must not block
    /// for long and must not panic. The last callback wins.
    /// A chunk is dropped when another thread is mid-call with the
    /// callback. Concurrent attempts do not queue behind the call.
    pub fn on_output(mut self, callback: impl FnMut(StepOutputChunk) + Send + 'static) -> Self {
        self.on_output = Some(Box::new(callback));
        self
    }

    /// Report progress to `progress` instead of the manager sink.
    ///
    /// The last sink wins.
    pub fn progress(mut self, progress: Progress) -> Self {
        self.progress = Some(progress);
        self
    }

    /// Call `callback` when admission queues the job.
    ///
    /// The callback may fire again. The callback fires again when
    /// the reason changes. The callback fires again when the position changes.
    /// The callback runs on the thread that calls the run.
    /// The callback must not block for long. The callback must not panic.
    /// The notice names the reason, the position, and the waited time.
    /// The last callback wins.
    pub fn on_queued(mut self, callback: impl FnMut(QueuedNotice) + Send + 'static) -> Self {
        self.on_queued = Some(Box::new(callback));
        self
    }

    /// Cancel the run cooperatively when a holder cancels `token`.
    ///
    /// The run checks the token while admission waits, between
    /// the setup phases, between steps, and during each guest
    /// step. Cancellation kills the running guest step, stops
    /// the session, and saves volume changes. The run then
    /// returns [`crate::Error::Cancelled`]. With no token, the run does
    /// not cancel. The last call wins.
    pub fn cancel_token(mut self, token: CancelToken) -> Self {
        self.cancel = Some(token);
        self
    }
}

impl std::fmt::Debug for RunOptions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RunOptions")
            .field("image_id", &self.image_id)
            .field("on_step", &self.on_step.is_some())
            .field("on_step_start", &self.on_step_start.is_some())
            .field("on_boot", &self.on_boot.is_some())
            .field("on_sample", &self.on_sample.is_some())
            .field("on_output", &self.on_output.is_some())
            .field("on_queued", &self.on_queued.is_some())
            .field("progress", &self.progress.is_some())
            .field("cancel", &self.cancel.is_some())
            .finish()
    }
}

/// The callback that receives each started step before the step runs.
pub(crate) type StartSink = Box<dyn FnMut(StartedStep) + Send>;

/// The callback that receives each finished step as the step finishes.
pub(crate) type StepSink = Box<dyn FnMut(FinishedStep) + Send>;

/// The callback that receives each boot event.
pub(crate) type BootSink = Box<dyn FnMut(BootEvent) + Send>;
