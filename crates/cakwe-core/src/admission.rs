//! Host admission for jobs.
//!
//! The `QueuedNotice` and `AdmissionPolicy` structs are deliberate data records
//! and expose public fields.
//!
//! The scheduler grants a job only when all checks pass.
//! The checks cover CPU, memory, the job count, and volumes.
//! A waiter holds no resources and no volume locks.
//! A holder releases all resources on drop.

use std::collections::{HashSet, VecDeque};
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

use crate::error::{Error, InputError, ResourceError, Result};
use crate::host::HostInfo;
use crate::resource::VolumeName;

/// The wait between two admission polls.
const POLL_INTERVAL: Duration = Duration::from_millis(200);

/// Why one job waits in the admission queue.
///
/// The resources variant names a CPU, memory, or job count block.
/// The volume variant names one held volume.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum QueuedReason {
    /// The job waits for resources.
    Resources,
    /// The job waits for one named volume.
    Volume(VolumeName),
}

/// One structured notice about one queued job.
///
/// The notice fires when the job enters the queue.
/// The notice fires again when the reason changes.
/// The notice fires again when the position changes.
/// The notice does not repeat an unchanged reason and position pair.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct QueuedNotice {
    /// Why the job waits.
    pub reason: QueuedReason,
    /// The 1-based position among waiters that have no grant yet.
    ///
    /// The count includes this job.
    pub position: u32,
    /// The time since this wait call started.
    pub waited: Duration,
}

impl QueuedNotice {
    /// Create one queued notice from its fields.
    pub fn new(reason: QueuedReason, position: u32, waited: Duration) -> Self {
        Self {
            reason,
            position,
            waited,
        }
    }
}

/// The sink that receives queued notices for one job.
pub(crate) type QueuedSink = Arc<Mutex<Option<Box<dyn FnMut(QueuedNotice) + Send>>>>;

/// A shared flag that cancels one job run cooperatively.
///
/// The caller clones the token into the run. Any holder calls
/// [`cancel`](CancelToken::cancel) to stop the run: admission
/// waits end, the running guest step is killed, and the run
/// returns [`Error::Cancelled`]. Clones share one flag.
#[derive(Clone, Debug)]
pub struct CancelToken(Arc<CancelState>);

/// The shared state behind one [`CancelToken`].
#[derive(Debug)]
struct CancelState {
    /// The cancel flag.
    cancelled: AtomicBool,
    /// Wakes admission waiters that hold the token.
    notify: Notify,
}

impl CancelToken {
    /// Create a token with the flag cleared.
    pub fn new() -> Self {
        Self(Arc::new(CancelState {
            cancelled: AtomicBool::new(false),
            notify: Notify::new(),
        }))
    }

    /// Set the flag. Every clone observes the cancellation.
    pub fn cancel(&self) {
        self.0.cancelled.store(true, Ordering::SeqCst);
        self.0.notify.notify_waiters();
    }

    /// Return `true` when a holder set the flag.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.cancelled.load(Ordering::SeqCst)
    }

    /// Wait until a holder sets the flag.
    pub(crate) async fn wait_cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let notified = self.0.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.is_cancelled() {
            return;
        }
        notified.await;
    }

    /// Return the shared flag for the guest exec wait.
    pub(crate) fn atomic(&self) -> &AtomicBool {
        &self.0.cancelled
    }
}

impl Default for CancelToken {
    fn default() -> Self {
        Self::new()
    }
}

/// How admission treats a job that does not fit now.
///
/// The default mode is [`AdmissionMode::Wait`].
/// Wait mode waits with no timeout.
/// FailFast mode returns an error at once.
/// Unlimited mode skips admission completely.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum AdmissionMode {
    /// Wait until the job fits.
    #[default]
    Wait,
    /// Return an error when the job does not fit.
    FailFast,
    /// Run the job with no admission check.
    Unlimited,
}

/// The operator limits for admission.
///
/// Start with [`AdmissionPolicy::new`] and chain the setters.
/// Each setter consumes the policy and returns it.
/// The last call for one field wins.
/// A missing limit means the host budget alone applies.
/// `CakweBuilder::prepare` rejects a zero limit.
/// The CPU overcommit factor scales the host CPU budget.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct AdmissionPolicy {
    /// How admission treats a job that does not fit.
    pub mode: AdmissionMode,
    /// The operator vCPU limit, or `None` for no operator limit.
    pub max_vcpus: Option<u32>,
    /// The operator memory limit in MiB, or `None` for no limit.
    pub max_memory_mib: Option<u32>,
    /// The operator concurrent job limit, or `None` for no limit.
    pub max_concurrent_jobs: Option<usize>,
    /// The operator queued job limit, or `None` for no limit.
    pub max_queued_jobs: Option<usize>,
    /// The CPU overcommit factor for the host CPU budget.
    pub cpu_overcommit: f64,
}

impl Default for AdmissionPolicy {
    fn default() -> Self {
        Self {
            mode: AdmissionMode::Wait,
            max_vcpus: None,
            max_memory_mib: None,
            max_concurrent_jobs: None,
            max_queued_jobs: None,
            cpu_overcommit: 1.0,
        }
    }
}

impl AdmissionPolicy {
    /// Create the default policy.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the admission mode. The last call wins.
    pub fn mode(mut self, mode: AdmissionMode) -> Self {
        self.mode = mode;
        self
    }

    /// Set the operator vCPU limit. The last call wins.
    pub fn max_vcpus(mut self, limit: u32) -> Self {
        self.max_vcpus = Some(limit);
        self
    }

    /// Set the operator memory limit in MiB. The last call wins.
    pub fn max_memory_mib(mut self, limit: u32) -> Self {
        self.max_memory_mib = Some(limit);
        self
    }

    /// Set the operator concurrent job limit. The last call wins.
    pub fn max_concurrent_jobs(mut self, limit: usize) -> Self {
        self.max_concurrent_jobs = Some(limit);
        self
    }

    /// Set the operator queued job limit. The last call wins.
    pub fn max_queued_jobs(mut self, limit: usize) -> Self {
        self.max_queued_jobs = Some(limit);
        self
    }

    /// Set the CPU overcommit factor. The last call wins.
    ///
    /// A factor of `2.0` doubles the host CPU budget.
    /// The operator vCPU limit still caps the budget.
    pub fn cpu_overcommit(mut self, factor: f64) -> Self {
        self.cpu_overcommit = factor;
        self
    }

    /// Check the policy values.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error`] when one limit is zero.
    /// Returns [`crate::Error`] when the overcommit factor is not valid.
    pub(crate) fn validate(&self) -> Result<()> {
        if self.max_vcpus == Some(0) {
            return Err(invalid_policy(
                "Set `max_vcpus` to a value greater than zero.",
            ));
        }
        if self.max_memory_mib == Some(0) {
            return Err(invalid_policy(
                "Set `max_memory_mib` to a value greater than zero.",
            ));
        }
        if self.max_concurrent_jobs == Some(0) {
            return Err(invalid_policy(
                "Set `max_concurrent_jobs` to a value greater than zero.",
            ));
        }
        if self.max_queued_jobs == Some(0) {
            return Err(invalid_policy(
                "Set `max_queued_jobs` to a value greater than zero.",
            ));
        }
        if !self.cpu_overcommit.is_finite() || self.cpu_overcommit <= 0.0 {
            return Err(invalid_policy(
                "Set `cpu_overcommit` to a finite value greater than zero.",
            ));
        }
        Ok(())
    }
}

/// Build one invalid policy error from one fix sentence.
fn invalid_policy(fix: &str) -> Error {
    Error::Input(InputError::InvalidAdmissionPolicy(fix.to_owned()))
}

/// One admission request from one job.
#[derive(Clone, Debug)]
pub(crate) struct AdmissionRequest {
    /// The requested vCPU count.
    pub(crate) vcpus: u32,
    /// The requested memory in MiB.
    pub(crate) memory_mib: u32,
    /// The requested volumes, in first use order.
    pub(crate) volumes: Vec<VolumeName>,
}

/// The return value of the live pressure check.
///
/// The check returns `true` when the host pressure blocks a grant
/// from the queue. `pressure_blocks` reads a fresh host probe.
/// `host_under_pressure` applies one configured check.
pub(crate) type PressureCheck = Arc<dyn Fn(&AdmissionRequest) -> bool + Send + Sync>;

/// Wait for a scheduler release notify or a cancel notify.
async fn wait_for_wake<F>(mut notified: std::pin::Pin<&mut F>, cancel: Option<&CancelToken>)
where
    F: std::future::Future<Output = ()>,
{
    tokio::select! {
        _ = notified.as_mut() => {}
        _ = wait_for_cancel(cancel) => {}
    }
}

/// Wait for a cancel notify when a token exists.
async fn wait_for_cancel(cancel: Option<&CancelToken>) {
    match cancel {
        Some(token) => token.wait_cancelled().await,
        None => std::future::pending::<()>().await,
    }
}

/// The result of one wait scan.
enum WaitStep {
    /// The scan granted this waiter.
    Granted(bool),
    /// The queue holds the limit of waiting jobs.
    QueueFull(usize),
    /// The waiter must wait for a later scan.
    Wait {
        /// The scan granted one other waiter.
        granted_any: bool,
        /// The queued notice for this waiter, when reason or position changed.
        notice: Option<QueuedNotice>,
    },
}

/// The scheduler that grants jobs against the host budgets.
///
/// The scheduler state uses one lock.
/// A scan grants waiters in queue order.
/// A blocked waiter stays in the queue.
/// A later waiter can pass a blocked waiter.
pub(crate) struct AdmissionScheduler {
    policy: AdmissionPolicy,
    budget_vcpus: u32,
    budget_memory_mib: u32,
    state: Mutex<AdmissionState>,
    notify: Notify,
    pressure: Option<PressureCheck>,
    #[cfg(test)]
    scans: AtomicUsize,
}

/// The mutable scheduler state.
///
/// Granted waiters stay in the queue until the waiter takes the permit.
/// The grant reserves the resources at scan time.
/// A cancelled granted waiter releases the reservation in drop.
#[derive(Default)]
struct AdmissionState {
    reserved_vcpus: u32,
    reserved_memory_mib: u32,
    running_jobs: usize,
    held_volumes: HashSet<VolumeName>,
    waiters: VecDeque<Waiter>,
    next_id: u64,
}

/// One queued admission request.
struct Waiter {
    /// The queue identity.
    id: u64,
    /// The requested vCPU count.
    vcpus: u32,
    /// The requested memory in MiB.
    memory_mib: u32,
    /// The requested volumes, in first use order.
    volumes: Vec<VolumeName>,
    /// The scan granted this waiter.
    granted: bool,
}

impl AdmissionScheduler {
    /// Create a scheduler from one policy and one host probe.
    pub(crate) fn new(
        policy: AdmissionPolicy,
        host: &HostInfo,
        pressure: Option<PressureCheck>,
    ) -> Self {
        Self::from_budgets(policy, host.budget_vcpus, host.budget_memory_mib, pressure)
    }

    /// Create a scheduler from explicit base budgets.
    ///
    /// The constructor applies the overcommit factor and the operator caps.
    /// Tests use the constructor with a fake host budget.
    fn from_budgets(
        policy: AdmissionPolicy,
        base_vcpus: Option<u32>,
        base_memory_mib: Option<u32>,
        pressure: Option<PressureCheck>,
    ) -> Self {
        Self {
            budget_vcpus: cpu_budget(base_vcpus, policy.clone()),
            budget_memory_mib: memory_budget(base_memory_mib, policy.clone()),
            policy,
            state: Mutex::new(AdmissionState::default()),
            notify: Notify::new(),
            pressure,
            #[cfg(test)]
            scans: AtomicUsize::new(0),
        }
    }

    /// Return the policy of the scheduler.
    pub(crate) fn policy(&self) -> AdmissionPolicy {
        self.policy.clone()
    }

    /// Return the effective budgets.
    ///
    /// A budget of `u32::MAX` means no known limit.
    pub(crate) fn budgets(&self) -> (u32, u32) {
        (self.budget_vcpus, self.budget_memory_mib)
    }

    /// Return the running and queued job counts.
    pub(crate) fn counts(&self) -> (usize, usize) {
        let state = self.lock_state();
        let queued = state
            .waiters
            .iter()
            .filter(|waiter| !waiter.granted)
            .count();
        (state.running_jobs, queued)
    }

    /// Lock the scheduler state.
    ///
    /// Lock poisoning is fatal. Resuming on poisoned state can
    /// corrupt reservations. The scan code holds the lock for
    /// short steps only.
    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal; resuming on poisoned state can corrupt reservations"
    )]
    fn lock_state(&self) -> MutexGuard<'_, AdmissionState> {
        self.state.lock().expect("admission state lock poisoned")
    }

    /// Release one granted reservation and wake the waiters.
    fn release(&self, vcpus: u32, memory_mib: u32, volumes: &[VolumeName]) {
        {
            let mut state = self.lock_state();
            release_values(&mut state, vcpus, memory_mib, volumes);
        }
        self.notify.notify_waiters();
    }

    /// Return `true` when the live host pressure blocks a queued grant.
    fn host_under_pressure(&self, request: &AdmissionRequest) -> bool {
        match &self.pressure {
            Some(check) => check(request),
            None => false,
        }
    }

    /// Acquire one permit for `request`.
    ///
    /// Wait mode waits with no timeout.
    /// FailFast mode returns an error when the job does not fit now.
    /// Unlimited mode returns an empty permit at once.
    /// Dropping the future while queued removes the waiter.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the job exceeds the host budget.
    /// Returns [`crate::Error`] when the queue is full.
    /// Returns [`crate::Error`] in FailFast mode when the job does not fit.
    pub(crate) async fn acquire(
        self: &Arc<Self>,
        request: AdmissionRequest,
        on_wait: Option<QueuedSink>,
    ) -> Result<AdmissionPermit> {
        self.acquire_cancellable(request, on_wait, None).await
    }

    /// Acquire one permit like [`acquire`](Self::acquire), unless
    /// `cancel` is set first.
    ///
    /// A set flag returns [`Error::Cancelled`] at once in FailFast
    /// mode, and from the cancel notify wakeup in Wait mode. The queued
    /// waiter leaves the queue when the call returns the error.
    /// # Errors
    ///
    /// Returns [`crate::Error`] when the job exceeds the host budget.
    /// Returns [`crate::Error`] when the queue is full.
    /// Returns [`crate::Error`] in FailFast mode when the job does not fit.
    /// Returns [`Error::Cancelled`] when `cancel` is set.
    pub(crate) async fn acquire_cancellable(
        self: &Arc<Self>,
        request: AdmissionRequest,
        on_wait: Option<QueuedSink>,
        cancel: Option<&CancelToken>,
    ) -> Result<AdmissionPermit> {
        if cancel.is_some_and(|token| token.is_cancelled()) {
            return Err(Error::Cancelled);
        }
        if self.policy.mode == AdmissionMode::Unlimited {
            return Ok(AdmissionPermit::empty());
        }
        if request.vcpus > self.budget_vcpus || request.memory_mib > self.budget_memory_mib {
            return Err(Error::Resource(ResourceError::ResourcesExceedHost {
                vcpus: request.vcpus,
                memory_mib: request.memory_mib,
                budget_vcpus: self.budget_vcpus,
                budget_memory_mib: self.budget_memory_mib,
            }));
        }
        match self.policy.mode {
            AdmissionMode::Wait => self.acquire_wait(request, on_wait, cancel).await,
            AdmissionMode::FailFast => self.acquire_fail_fast(&request),
            AdmissionMode::Unlimited => Ok(AdmissionPermit::empty()),
        }
    }

    /// Grant one permit in FailFast mode, or return the fit error.
    fn acquire_fail_fast(self: &Arc<Self>, request: &AdmissionRequest) -> Result<AdmissionPermit> {
        let mut state = self.lock_state();
        if fits(
            &state,
            request,
            self.budget_vcpus,
            self.budget_memory_mib,
            self.policy.clone(),
        ) {
            reserve_values(&mut state, request);
            return Ok(self.permit_for(request));
        }
        if let Some(volume) = first_held_volume(&state, &request.volumes) {
            return Err(Error::Resource(ResourceError::VolumeBusy(volume)));
        }
        if let Some(limit) = self.policy.max_concurrent_jobs
            && state.running_jobs >= limit
        {
            return Err(Error::Resource(ResourceError::TooManyRunningJobs {
                max_concurrent_jobs: limit,
            }));
        }
        Err(Error::Resource(ResourceError::InsufficientResources {
            vcpus: request.vcpus,
            memory_mib: request.memory_mib,
            available_vcpus: self.budget_vcpus.saturating_sub(state.reserved_vcpus),
            available_memory_mib: self
                .budget_memory_mib
                .saturating_sub(state.reserved_memory_mib),
        }))
    }

    /// Grant one permit in Wait mode.
    ///
    /// The first scan grants a job that fits at once.
    /// Later scans apply the live pressure check.
    /// The check does not block a grant when no job runs.
    /// The loop wakes on a release, on a cancel notify, and on the
    /// pressure timer only while a live pressure check can block a grant.
    async fn acquire_wait(
        self: &Arc<Self>,
        request: AdmissionRequest,
        on_wait: Option<QueuedSink>,
        cancel: Option<&CancelToken>,
    ) -> Result<AdmissionPermit> {
        let mut guard: Option<WaiterGuard> = None;
        let mut waited = false;
        let started = Instant::now();
        let mut last_reported: Option<(QueuedReason, u32)> = None;

        loop {
            #[cfg(test)]
            self.scans.fetch_add(1, Ordering::SeqCst);
            // Dropping the guard on this return removes the waiter
            // and releases a granted reservation.
            if cancel.is_some_and(|token| token.is_cancelled()) {
                return Err(Error::Cancelled);
            }
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let low_pressure = waited && self.host_under_pressure(&request);
            let mut poll_pressure = false;

            // The lock scope ends before the await.
            // The scope keeps the acquire future Send.
            let step = {
                let mut state = self.lock_state();
                let mut step = WaitStep::Wait {
                    granted_any: false,
                    notice: None,
                };

                if guard.is_none() {
                    let blocked = !fits(
                        &state,
                        &request,
                        self.budget_vcpus,
                        self.budget_memory_mib,
                        self.policy.clone(),
                    );
                    let full_limit = if blocked {
                        self.policy.max_queued_jobs.filter(|limit| {
                            let queued = state
                                .waiters
                                .iter()
                                .filter(|waiter| !waiter.granted)
                                .count();
                            queued >= *limit
                        })
                    } else {
                        None
                    };
                    match full_limit {
                        Some(limit) => step = WaitStep::QueueFull(limit),
                        None => {
                            let id = state.next_id;
                            state.next_id = state.next_id.saturating_add(1).max(1);
                            state.waiters.push_back(Waiter {
                                id,
                                vcpus: request.vcpus,
                                memory_mib: request.memory_mib,
                                volumes: request.volumes.clone(),
                                granted: false,
                            });
                            guard = Some(WaiterGuard {
                                scheduler: Arc::clone(self),
                                id,
                                armed: true,
                            });
                        }
                    }
                }

                if !matches!(step, WaitStep::QueueFull(_)) {
                    // Pressure defers grants only while a job runs.
                    // An empty scheduler always scans. A waiter that
                    // arrived during teardown otherwise never grants
                    // when idle host pressure persists.
                    let pressure_blocks = low_pressure && state.running_jobs > 0;
                    let granted_any = if pressure_blocks {
                        false
                    } else {
                        scan(
                            &mut state,
                            self.budget_vcpus,
                            self.budget_memory_mib,
                            self.policy.clone(),
                        )
                    };
                    let own_granted = guard.as_ref().is_some_and(|waiter_guard| {
                        state
                            .waiters
                            .iter()
                            .any(|waiter| waiter.id == waiter_guard.id && waiter.granted)
                    });
                    if own_granted {
                        if let Some(waiter_guard) = guard.as_mut() {
                            waiter_guard.armed = false;
                        }
                        if let Some(waiter_guard) = guard.as_ref() {
                            let id = waiter_guard.id;
                            if let Some(position) =
                                state.waiters.iter().position(|waiter| waiter.id == id)
                            {
                                let _removed = state.waiters.remove(position);
                            }
                        }
                        step = WaitStep::Granted(granted_any);
                    } else {
                        let reason = wait_reason(&state, &request);
                        let position = guard
                            .as_ref()
                            .map_or(1, |waiter_guard| queue_position(&state, waiter_guard.id));
                        let unchanged =
                            last_reported
                                .as_ref()
                                .is_some_and(|(seen_reason, seen_position)| {
                                    *seen_reason == reason && *seen_position == position
                                });
                        let notice = if unchanged {
                            None
                        } else {
                            last_reported = Some((reason.clone(), position));
                            Some(QueuedNotice {
                                reason,
                                position,
                                waited: started.elapsed(),
                            })
                        };
                        step = WaitStep::Wait {
                            granted_any,
                            notice,
                        };
                    }
                    // A live pressure probe can change while another job
                    // runs. With no pressure probe, or with no job running,
                    // a release or cancel notify is the only wakeup.
                    poll_pressure = self.pressure.is_some() && state.running_jobs > 0;
                }
                step
            };

            match step {
                WaitStep::Granted(granted_any) => {
                    if granted_any {
                        self.notify.notify_waiters();
                    }
                    return Ok(self.permit_for(&request));
                }
                WaitStep::QueueFull(limit) => {
                    return Err(Error::Resource(ResourceError::JobQueueFull {
                        max_queued_jobs: limit,
                    }));
                }
                WaitStep::Wait {
                    granted_any,
                    notice,
                } => {
                    if granted_any {
                        self.notify.notify_waiters();
                    }
                    if let Some(notice) = notice {
                        report_wait(&on_wait, notice);
                    }
                }
            }
            waited = true;
            if poll_pressure {
                let _elapsed =
                    tokio::time::timeout(POLL_INTERVAL, wait_for_wake(notified.as_mut(), cancel))
                        .await;
            } else {
                wait_for_wake(notified.as_mut(), cancel).await;
            }
        }
    }

    /// Build one permit for one granted request.
    fn permit_for(self: &Arc<Self>, request: &AdmissionRequest) -> AdmissionPermit {
        AdmissionPermit {
            scheduler: Some(Arc::clone(self)),
            vcpus: request.vcpus,
            memory_mib: request.memory_mib,
            volumes: request.volumes.clone(),
        }
    }
}

/// Apply the overcommit factor and the operator cap to one CPU budget.
fn cpu_budget(base: Option<u32>, policy: AdmissionPolicy) -> u32 {
    let from_host = base.map(|budget| {
        let scaled = f64::from(budget) * policy.cpu_overcommit;
        if scaled < 1.0 {
            1
        } else if scaled > f64::from(u32::MAX) {
            u32::MAX
        } else {
            scaled.floor() as u32
        }
    });
    cap_budget(from_host, policy.max_vcpus)
}

/// Apply the operator cap to one memory budget.
fn memory_budget(base: Option<u32>, policy: AdmissionPolicy) -> u32 {
    cap_budget(base, policy.max_memory_mib)
}

/// Return the smaller budget when both budgets exist.
///
/// One known budget wins against a missing budget.
/// Two missing budgets give no known limit.
fn cap_budget(base: Option<u32>, cap: Option<u32>) -> u32 {
    match (base, cap) {
        (Some(left), Some(right)) => left.min(right),
        (Some(left), None) => left,
        (None, Some(right)) => right,
        (None, None) => u32::MAX,
    }
}

/// Return `true` when one request fits the current reservations.
fn fits(
    state: &AdmissionState,
    request: &AdmissionRequest,
    budget_vcpus: u32,
    budget_memory_mib: u32,
    policy: AdmissionPolicy,
) -> bool {
    if request.vcpus > budget_vcpus.saturating_sub(state.reserved_vcpus) {
        return false;
    }
    if request.memory_mib > budget_memory_mib.saturating_sub(state.reserved_memory_mib) {
        return false;
    }
    if let Some(limit) = policy.max_concurrent_jobs
        && state.running_jobs >= limit
    {
        return false;
    }
    first_held_volume(state, &request.volumes).is_none()
}

/// Return the first requested volume that a holder owns.
fn first_held_volume(state: &AdmissionState, volumes: &[VolumeName]) -> Option<VolumeName> {
    volumes
        .iter()
        .find(|volume| state.held_volumes.contains(*volume))
        .cloned()
}

/// Add one granted request to the reservations.
fn reserve_values(state: &mut AdmissionState, request: &AdmissionRequest) {
    state.reserved_vcpus = state.reserved_vcpus.saturating_add(request.vcpus);
    state.reserved_memory_mib = state.reserved_memory_mib.saturating_add(request.memory_mib);
    state.running_jobs = state.running_jobs.saturating_add(1);
    for volume in &request.volumes {
        state.held_volumes.insert(volume.clone());
    }
}

/// Remove one granted request from the reservations.
fn release_values(state: &mut AdmissionState, vcpus: u32, memory_mib: u32, volumes: &[VolumeName]) {
    state.reserved_vcpus = state.reserved_vcpus.saturating_sub(vcpus);
    state.reserved_memory_mib = state.reserved_memory_mib.saturating_sub(memory_mib);
    state.running_jobs = state.running_jobs.saturating_sub(1);
    for volume in volumes {
        state.held_volumes.remove(volume);
    }
}

/// Grant every waiter that fits, in queue order.
///
/// A blocked waiter stays in the queue.
/// The scan returns `true` when the scan grants one waiter.
fn scan(
    state: &mut AdmissionState,
    budget_vcpus: u32,
    budget_memory_mib: u32,
    policy: AdmissionPolicy,
) -> bool {
    let mut granted_any = false;
    for index in 0..state.waiters.len() {
        let request = {
            let waiter = &state.waiters[index];
            if waiter.granted {
                continue;
            }
            AdmissionRequest {
                vcpus: waiter.vcpus,
                memory_mib: waiter.memory_mib,
                volumes: waiter.volumes.clone(),
            }
        };
        if fits(
            state,
            &request,
            budget_vcpus,
            budget_memory_mib,
            policy.clone(),
        ) {
            state.waiters[index].granted = true;
            reserve_values(state, &request);
            granted_any = true;
        }
    }
    granted_any
}

/// Build the reason for one queued job.
///
/// A volume conflict names the volume.
/// Another conflict names the resources.
fn wait_reason(state: &AdmissionState, request: &AdmissionRequest) -> QueuedReason {
    match first_held_volume(state, &request.volumes) {
        Some(volume) => QueuedReason::Volume(volume),
        None => QueuedReason::Resources,
    }
}

/// Return the 1-based queue position of one waiter.
///
/// The count includes only waiters with no grant yet.
/// The count follows queue order.
/// The count includes the waiter with `id`.
/// A missing waiter returns the count plus one.
fn queue_position(state: &AdmissionState, id: u64) -> u32 {
    let mut position = 0_u32;
    for waiter in &state.waiters {
        if waiter.granted {
            continue;
        }
        position = position.saturating_add(1);
        if waiter.id == id {
            return position;
        }
    }
    position.saturating_add(1)
}

/// Send one queued notice to the sink when the sink exists.
///
/// A notice is dropped when another thread is mid-call with the
/// callback. The callback runs outside the lock.
#[expect(
    clippy::expect_used,
    reason = "lock poisoning is fatal; losing a queued notice silently hides queue state"
)]
pub(crate) fn report_wait(on_wait: &Option<QueuedSink>, notice: QueuedNotice) {
    let Some(sink) = on_wait else {
        return;
    };
    let mut callback = sink
        .lock()
        .expect("queued notice sink lock poisoned")
        .take();
    if let Some(callback_ref) = callback.as_mut() {
        callback_ref(notice);
    }
    if let Some(callback_inner) = callback.take() {
        let mut slot = sink.lock().expect("queued notice sink lock poisoned");
        if slot.is_none() {
            *slot = Some(callback_inner);
        }
    }
}

/// One granted admission.
///
/// Drop releases the reservation and wakes the waiters.
pub(crate) struct AdmissionPermit {
    scheduler: Option<Arc<AdmissionScheduler>>,
    vcpus: u32,
    memory_mib: u32,
    volumes: Vec<VolumeName>,
}

impl AdmissionPermit {
    /// Create one empty permit with no reservation.
    fn empty() -> Self {
        Self {
            scheduler: None,
            vcpus: 0,
            memory_mib: 0,
            volumes: Vec::new(),
        }
    }
}

impl Drop for AdmissionPermit {
    fn drop(&mut self) {
        if let Some(scheduler) = self.scheduler.take() {
            scheduler.release(self.vcpus, self.memory_mib, &self.volumes);
        }
    }
}

impl std::fmt::Debug for AdmissionPermit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AdmissionPermit")
            .field("vcpus", &self.vcpus)
            .field("memory_mib", &self.memory_mib)
            .field("volumes", &self.volumes)
            .field("reserved", &self.scheduler.is_some())
            .finish()
    }
}

/// Remove one queued waiter when the acquire future drops.
///
/// The guard does nothing after the permit leaves the queue.
/// A granted entry releases the reservation in drop.
struct WaiterGuard {
    scheduler: Arc<AdmissionScheduler>,
    id: u64,
    armed: bool,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        {
            let mut state = self.scheduler.lock_state();
            if let Some(position) = state.waiters.iter().position(|waiter| waiter.id == self.id)
                && let Some(waiter) = state.waiters.remove(position)
                && waiter.granted
            {
                release_values(&mut state, waiter.vcpus, waiter.memory_mib, &waiter.volumes);
            }
        }
        self.scheduler.notify.notify_waiters();
    }
}

/// Return `true` when the live host pressure blocks a queued grant.
///
/// The check reads a fresh host probe.
/// Available memory below the request blocks the grant.
/// Available memory below 512 MiB blocks the grant.
/// A one minute load above twice the effective CPUs blocks the grant.
pub(crate) fn pressure_blocks(request: &AdmissionRequest) -> bool {
    let info = HostInfo::probe();
    let cgroup_headroom = match (info.cgroup_memory_max_mib, info.cgroup_memory_current_mib) {
        (Some(maximum), Some(current)) => Some(maximum.saturating_sub(current)),
        (Some(maximum), None) => Some(maximum),
        _ => None,
    };
    let available = match (info.available_memory_mib, cgroup_headroom) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (Some(left), None) => Some(left),
        (None, Some(right)) => Some(right),
        (None, None) => None,
    };
    if let Some(available) = available {
        let threshold = request.memory_mib.max(512);
        if available < threshold {
            return true;
        }
    }
    if let Some(load) = info.load_average_1m {
        let effective_cpus = match info.cgroup_cpu_max {
            Some(limit) => f64::from(info.logical_cpus).min(limit),
            None => f64::from(info.logical_cpus),
        };
        if effective_cpus > 0.0 && load > effective_cpus * 2.0 {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use super::{
        AdmissionMode, AdmissionPolicy, AdmissionRequest, AdmissionScheduler, CancelToken,
        HostInfo, QueuedNotice, QueuedReason, QueuedSink,
    };
    use crate::error::{Error, ResourceError};
    use crate::resource::VolumeName;

    /// Build one volume name for a test.
    fn volume(name: &str) -> VolumeName {
        name.parse().unwrap_or_else(|_| volume("cache"))
    }

    /// Build one request for a test.
    fn request(vcpus: u32, memory_mib: u32, volumes: &[&str]) -> AdmissionRequest {
        AdmissionRequest {
            vcpus,
            memory_mib,
            volumes: volumes.iter().map(|name| volume(name)).collect(),
        }
    }

    /// Build one sink that captures notices for a test.
    fn notice_sink() -> (QueuedSink, Arc<std::sync::Mutex<Vec<QueuedNotice>>>) {
        let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&captured);
        let sink: QueuedSink = Arc::new(std::sync::Mutex::new(Some(Box::new(move |notice| {
            if let Ok(mut list) = seen.lock() {
                list.push(notice);
            }
        }))));
        (sink, captured)
    }

    /// Return the captured notices.
    fn captured_notices(captured: &Arc<std::sync::Mutex<Vec<QueuedNotice>>>) -> Vec<QueuedNotice> {
        captured.lock().map(|list| list.clone()).unwrap_or_default()
    }

    /// Wait until one capture holds a notice with `position`.
    async fn wait_for_position(
        captured: &Arc<std::sync::Mutex<Vec<QueuedNotice>>>,
        position: u32,
    ) -> Vec<QueuedNotice> {
        for _attempt in 0..500 {
            let notices = captured_notices(captured);
            if notices.iter().any(|notice| notice.position == position) {
                return notices;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        captured_notices(captured)
    }

    /// Build one scheduler with a fake budget.
    fn scheduler(policy: AdmissionPolicy) -> Arc<AdmissionScheduler> {
        Arc::new(AdmissionScheduler::from_budgets(
            policy,
            Some(4),
            Some(8192),
            None,
        ))
    }

    #[test]
    fn policy_defaults_match_new() {
        assert_eq!(AdmissionPolicy::new(), AdmissionPolicy::default());
        assert_eq!(AdmissionPolicy::new().mode, AdmissionMode::Wait);
        assert_eq!(AdmissionPolicy::new().cpu_overcommit, 1.0);
        assert_eq!(AdmissionPolicy::new().max_vcpus, None);
    }

    #[test]
    fn policy_setters_last_call_wins() {
        let mut policy = AdmissionPolicy::new();
        policy = policy
            .mode(AdmissionMode::FailFast)
            .mode(AdmissionMode::Wait)
            .max_vcpus(2)
            .max_vcpus(8)
            .max_memory_mib(4096)
            .max_concurrent_jobs(3)
            .max_queued_jobs(5)
            .cpu_overcommit(2.0);

        assert_eq!(policy.mode, AdmissionMode::Wait);
        assert_eq!(policy.max_vcpus, Some(8));
        assert_eq!(policy.max_memory_mib, Some(4096));
        assert_eq!(policy.max_concurrent_jobs, Some(3));
        assert_eq!(policy.max_queued_jobs, Some(5));
        assert_eq!(policy.cpu_overcommit, 2.0);
    }

    #[test]
    fn policy_rejects_zero_limits() {
        for policy in [
            {
                let mut policy = AdmissionPolicy::new();
                policy = policy.max_vcpus(0);
                policy
            },
            {
                let mut policy = AdmissionPolicy::new();
                policy = policy.max_memory_mib(0);
                policy
            },
            {
                let mut policy = AdmissionPolicy::new();
                policy = policy.max_concurrent_jobs(0);
                policy
            },
            {
                let mut policy = AdmissionPolicy::new();
                policy = policy.max_queued_jobs(0);
                policy
            },
            {
                let mut policy = AdmissionPolicy::new();
                policy = policy.cpu_overcommit(0.0);
                policy
            },
        ] {
            assert!(policy.validate().is_err(), "policy must fail: {policy:?}");
        }
    }

    #[test]
    fn operator_cap_wins_against_the_host_budget() {
        let host = HostInfo {
            logical_cpus: 8,
            total_memory_mib: Some(16384),
            available_memory_mib: None,
            load_average_1m: None,
            cgroup_memory_max_mib: None,
            cgroup_memory_current_mib: None,
            cgroup_cpu_max: None,
            budget_vcpus: Some(7),
            budget_memory_mib: Some(14336),
        };
        let mut policy = AdmissionPolicy::new();
        policy = policy.max_vcpus(2);
        policy = policy.max_memory_mib(4096);
        let built = AdmissionScheduler::new(policy, &host, None);

        assert_eq!(built.budgets(), (2, 4096));
    }

    #[test]
    fn overcommit_scales_the_cpu_budget() {
        let mut policy = AdmissionPolicy::new();
        policy = policy.cpu_overcommit(2.0);
        let scheduler = scheduler(policy);

        assert_eq!(scheduler.budgets(), (8, 8192));
    }

    #[tokio::test]
    async fn never_fit_jobs_fail_at_once() -> Result<(), Box<dyn std::error::Error>> {
        let scheduler = scheduler(AdmissionPolicy::new());
        let oversized = scheduler.acquire(request(5, 1024, &[]), None).await;

        assert!(matches!(
            oversized,
            Err(Error::Resource(ResourceError::ResourcesExceedHost { .. }))
        ));
        let oversized_memory = scheduler.acquire(request(1, 16384, &[]), None).await;
        assert!(matches!(
            oversized_memory,
            Err(Error::Resource(ResourceError::ResourcesExceedHost { .. }))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn unlimited_mode_skips_the_budget_check() -> Result<(), Box<dyn std::error::Error>> {
        let mut policy = AdmissionPolicy::new();
        policy = policy.mode(AdmissionMode::Unlimited);
        let scheduler = scheduler(policy);
        let permit = scheduler
            .acquire(request(64, 1_048_576, &["cache"]), None)
            .await?;

        assert_eq!(scheduler.counts(), (0, 0));
        drop(permit);
        assert_eq!(scheduler.counts(), (0, 0));
        Ok(())
    }

    #[tokio::test]
    async fn a_job_fits_after_the_holder_releases() -> Result<(), Box<dyn std::error::Error>> {
        let scheduler = scheduler(AdmissionPolicy::new());
        let holder = scheduler.acquire(request(4, 8192, &[]), None).await?;

        let waiting = Arc::clone(&scheduler);
        let waiter =
            tokio::spawn(async move { waiting.acquire(request(2, 2048, &[]), None).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(scheduler.counts(), (1, 1));

        drop(holder);
        let permit = tokio::time::timeout(Duration::from_secs(5), waiter).await???;
        assert_eq!(scheduler.counts(), (1, 0));
        drop(permit);
        assert_eq!(scheduler.counts(), (0, 0));
        Ok(())
    }

    #[tokio::test]
    async fn jobs_that_fit_the_budget_run_concurrently() -> Result<(), Box<dyn std::error::Error>> {
        let scheduler = scheduler(AdmissionPolicy::new());

        // The fake budget holds 4 vCPUs and 8192 MiB. Two jobs that each
        // fit in half the budget, with disjoint volumes, both get a grant
        // at once. Neither job waits for the other.
        let first = scheduler.acquire(request(2, 2048, &["one"]), None).await?;
        let second = scheduler.acquire(request(2, 2048, &["two"]), None).await?;
        assert_eq!(scheduler.counts(), (2, 0));

        drop(first);
        drop(second);
        assert_eq!(scheduler.counts(), (0, 0));
        Ok(())
    }

    #[tokio::test]
    async fn a_cancelled_waiter_leaves_the_queue() -> Result<(), Box<dyn std::error::Error>> {
        let scheduler = scheduler(AdmissionPolicy::new());
        let holder = scheduler
            .acquire(request(1, 1024, &["cache"]), None)
            .await?;

        let cancel = CancelToken::new();
        let waiting = Arc::clone(&scheduler);
        let waiter_cancel = cancel.clone();
        let waiter = tokio::spawn(async move {
            waiting
                .acquire_cancellable(request(1, 1024, &["cache"]), None, Some(&waiter_cancel))
                .await
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(scheduler.counts(), (1, 1));

        cancel.cancel();
        let permit_result = tokio::time::timeout(Duration::from_secs(5), waiter).await??;
        assert!(
            matches!(permit_result, Err(Error::Cancelled)),
            "the cancelled waiter must fail as cancelled: {permit_result:?}"
        );
        assert_eq!(scheduler.counts(), (1, 0));

        drop(holder);
        assert_eq!(scheduler.counts(), (0, 0));
        let permit = scheduler
            .acquire(request(1, 1024, &["cache"]), None)
            .await?;
        drop(permit);
        assert_eq!(scheduler.counts(), (0, 0));
        Ok(())
    }

    #[tokio::test]
    async fn a_volume_waiter_proceeds_after_the_holder_drops()
    -> Result<(), Box<dyn std::error::Error>> {
        let scheduler = scheduler(AdmissionPolicy::new());
        let holder = scheduler
            .acquire(request(1, 1024, &["cache"]), None)
            .await?;

        let waiting = Arc::clone(&scheduler);
        let waiter =
            tokio::spawn(async move { waiting.acquire(request(1, 1024, &["cache"]), None).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(scheduler.counts(), (1, 1));

        // A failed holder also releases the volume.
        drop(holder);
        let permit = tokio::time::timeout(Duration::from_secs(5), waiter).await???;
        assert_eq!(scheduler.counts(), (1, 0));
        drop(permit);
        Ok(())
    }

    #[tokio::test]
    async fn opposite_order_volume_sets_do_not_deadlock() -> Result<(), Box<dyn std::error::Error>>
    {
        let scheduler = scheduler(AdmissionPolicy::new());
        let first = scheduler
            .acquire(request(1, 1024, &["one", "two"]), None)
            .await?;

        let waiting = Arc::clone(&scheduler);
        let second = tokio::spawn(async move {
            waiting
                .acquire(request(1, 1024, &["two", "one"]), None)
                .await
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(scheduler.counts(), (1, 1));

        drop(first);
        let permit = tokio::time::timeout(Duration::from_secs(5), second).await???;
        drop(permit);
        assert_eq!(scheduler.counts(), (0, 0));
        Ok(())
    }

    #[tokio::test]
    async fn drop_while_queued_removes_the_waiter() -> Result<(), Box<dyn std::error::Error>> {
        let scheduler = scheduler(AdmissionPolicy::new());
        let holder = scheduler.acquire(request(4, 8192, &[]), None).await?;

        let waiting = Arc::clone(&scheduler);
        let waiter =
            tokio::spawn(async move { waiting.acquire(request(2, 2048, &[]), None).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(scheduler.counts(), (1, 1));

        waiter.abort();
        let joined = waiter.await;
        assert!(joined.is_err(), "the aborted waiter must stop: {joined:?}");
        assert_eq!(scheduler.counts(), (1, 0));

        drop(holder);
        let permit = scheduler.acquire(request(2, 2048, &[]), None).await?;
        assert_eq!(scheduler.counts(), (1, 0));
        drop(permit);
        Ok(())
    }

    #[tokio::test]
    async fn queued_notice_fires_on_entry_with_resources_and_position_one()
    -> Result<(), Box<dyn std::error::Error>> {
        let scheduler = scheduler(AdmissionPolicy::new());
        let holder = scheduler.acquire(request(4, 8192, &[]), None).await?;
        let (sink, captured) = notice_sink();
        let waiting = Arc::clone(&scheduler);
        let waiter =
            tokio::spawn(async move { waiting.acquire(request(2, 2048, &[]), Some(sink)).await });

        let notices = wait_for_position(&captured, 1).await;
        assert!(
            !notices.is_empty(),
            "the entry notice must fire: {notices:?}"
        );
        assert_eq!(notices[0].reason, QueuedReason::Resources);
        assert_eq!(notices[0].position, 1);
        assert!(
            notices[0].waited < Duration::from_secs(5),
            "the waited time must stay small on entry: {notices:?}"
        );

        waiter.abort();
        let _joined = waiter.await;
        drop(holder);
        Ok(())
    }

    #[tokio::test]
    async fn queued_notice_names_the_held_volume() -> Result<(), Box<dyn std::error::Error>> {
        let scheduler = scheduler(AdmissionPolicy::new());
        let holder = scheduler
            .acquire(request(1, 1024, &["cache"]), None)
            .await?;
        let (sink, captured) = notice_sink();
        let waiting = Arc::clone(&scheduler);
        let waiter = tokio::spawn(async move {
            waiting
                .acquire(request(1, 1024, &["cache"]), Some(sink))
                .await
        });

        let notices = wait_for_position(&captured, 1).await;
        assert!(
            !notices.is_empty(),
            "the volume notice must fire: {notices:?}"
        );
        assert_eq!(notices[0].reason, QueuedReason::Volume(volume("cache")));

        waiter.abort();
        let _joined = waiter.await;
        drop(holder);
        Ok(())
    }

    #[tokio::test]
    async fn queued_notice_does_not_repeat_an_unchanged_reason_and_position()
    -> Result<(), Box<dyn std::error::Error>> {
        let scheduler = scheduler(AdmissionPolicy::new());
        let holder = scheduler.acquire(request(4, 8192, &[]), None).await?;
        let (sink, captured) = notice_sink();
        let waiting = Arc::clone(&scheduler);
        let waiter =
            tokio::spawn(async move { waiting.acquire(request(2, 2048, &[]), Some(sink)).await });

        let notices = wait_for_position(&captured, 1).await;
        assert_eq!(notices.len(), 1, "one entry notice must fire: {notices:?}");
        tokio::time::sleep(Duration::from_millis(500)).await;
        let notices = captured_notices(&captured);
        assert_eq!(
            notices.len(),
            1,
            "an unchanged pair must not repeat: {notices:?}"
        );

        waiter.abort();
        let _joined = waiter.await;
        drop(holder);
        Ok(())
    }

    #[tokio::test]
    async fn queue_position_decreases_after_the_waiter_ahead_cancels()
    -> Result<(), Box<dyn std::error::Error>> {
        let scheduler = scheduler(AdmissionPolicy::new());
        let holder = scheduler.acquire(request(4, 8192, &[]), None).await?;

        let (first_sink, first_captured) = notice_sink();
        let cancel = CancelToken::new();
        let first_cancel = cancel.clone();
        let waiting = Arc::clone(&scheduler);
        let first_waiter = tokio::spawn(async move {
            waiting
                .acquire_cancellable(request(2, 2048, &[]), Some(first_sink), Some(&first_cancel))
                .await
        });
        let first_notices = wait_for_position(&first_captured, 1).await;
        assert!(
            first_notices.iter().any(|notice| notice.position == 1),
            "the first waiter must hold position one: {first_notices:?}"
        );

        let (second_sink, second_captured) = notice_sink();
        let waiting = Arc::clone(&scheduler);
        let second_waiter = tokio::spawn(async move {
            waiting
                .acquire(request(2, 2048, &[]), Some(second_sink))
                .await
        });
        let second_notices = wait_for_position(&second_captured, 2).await;
        assert!(
            second_notices.iter().any(|notice| notice.position == 2),
            "the second waiter must hold position two first: {second_notices:?}"
        );

        cancel.cancel();
        let notices = wait_for_position(&second_captured, 1).await;
        let positions: Vec<u32> = notices.iter().map(|notice| notice.position).collect();
        assert!(
            positions.windows(2).any(|pair| pair == [2, 1]),
            "the position must decrease from two to one: {notices:?}"
        );
        assert!(
            notices
                .iter()
                .all(|notice| notice.reason == QueuedReason::Resources),
            "the reason must stay resources: {notices:?}"
        );

        let _first_joined = first_waiter.await;
        second_waiter.abort();
        let _joined = second_waiter.await;
        drop(holder);
        Ok(())
    }

    #[tokio::test]
    async fn fail_fast_returns_at_once_for_resources() -> Result<(), Box<dyn std::error::Error>> {
        let mut policy = AdmissionPolicy::new();
        policy = policy.mode(AdmissionMode::FailFast);
        let scheduler = scheduler(policy);
        let holder = scheduler.acquire(request(3, 4096, &[]), None).await?;

        let denied = scheduler.acquire(request(2, 2048, &[]), None).await;
        assert!(matches!(
            denied,
            Err(Error::Resource(ResourceError::InsufficientResources { .. }))
        ));
        drop(holder);
        Ok(())
    }

    #[tokio::test]
    async fn fail_fast_returns_volume_busy_for_a_volume() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut policy = AdmissionPolicy::new();
        policy = policy.mode(AdmissionMode::FailFast);
        let scheduler = scheduler(policy);
        let holder = scheduler
            .acquire(request(1, 1024, &["cache"]), None)
            .await?;

        let denied = scheduler.acquire(request(1, 1024, &["cache"]), None).await;
        assert!(matches!(
            denied,
            Err(Error::Resource(ResourceError::VolumeBusy(_)))
        ));
        drop(holder);
        Ok(())
    }

    #[tokio::test]
    async fn queue_full_fails_the_next_waiter() -> Result<(), Box<dyn std::error::Error>> {
        let mut policy = AdmissionPolicy::new();
        policy = policy.max_concurrent_jobs(1);
        policy = policy.max_queued_jobs(1);
        let scheduler = scheduler(policy);
        let holder = scheduler.acquire(request(1, 1024, &[]), None).await?;

        let waiting = Arc::clone(&scheduler);
        let waiter =
            tokio::spawn(async move { waiting.acquire(request(1, 1024, &[]), None).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(scheduler.counts(), (1, 1));

        let denied = scheduler.acquire(request(1, 1024, &[]), None).await;
        assert!(matches!(
            denied,
            Err(Error::Resource(ResourceError::JobQueueFull { .. }))
        ));

        waiter.abort();
        let _joined = waiter.await;
        drop(holder);
        Ok(())
    }

    #[tokio::test]
    async fn max_concurrent_jobs_limits_running_jobs() -> Result<(), Box<dyn std::error::Error>> {
        let mut policy = AdmissionPolicy::new();
        policy = policy.max_concurrent_jobs(1);
        let scheduler = scheduler(policy);
        let holder = scheduler.acquire(request(1, 1024, &[]), None).await?;

        let waiting = Arc::clone(&scheduler);
        let waiter =
            tokio::spawn(async move { waiting.acquire(request(1, 1024, &[]), None).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(scheduler.counts(), (1, 1));

        drop(holder);
        let permit = tokio::time::timeout(Duration::from_secs(5), waiter).await???;
        drop(permit);
        assert_eq!(scheduler.counts(), (0, 0));
        Ok(())
    }

    #[tokio::test]
    async fn pressure_does_not_block_a_grant_on_an_empty_scheduler()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut policy = AdmissionPolicy::new();
        policy = policy.max_concurrent_jobs(1);
        let scheduler = Arc::new(AdmissionScheduler::from_budgets(
            policy,
            Some(4),
            Some(8192),
            Some(Arc::new(move |_request| true)),
        ));
        let holder = scheduler.acquire(request(1, 1024, &[]), None).await?;

        let waiting = Arc::clone(&scheduler);
        let waiter =
            tokio::spawn(async move { waiting.acquire(request(1, 1024, &[]), None).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(scheduler.counts(), (1, 1));

        // The holder ends. Pressure stays high. The waiter still
        // grants because no job runs.
        drop(holder);
        let permit = tokio::time::timeout(Duration::from_secs(5), waiter).await???;
        drop(permit);
        assert_eq!(scheduler.counts(), (0, 0));
        Ok(())
    }

    #[tokio::test]
    async fn pressure_blocks_a_queued_grant_while_a_job_runs()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut policy = AdmissionPolicy::new();
        policy = policy.max_concurrent_jobs(2);
        let scheduler = Arc::new(AdmissionScheduler::from_budgets(
            policy,
            Some(4),
            Some(8192),
            Some(Arc::new(move |_request| true)),
        ));
        let first = scheduler.acquire(request(1, 1024, &[]), None).await?;
        let second = scheduler.acquire(request(1, 1024, &[]), None).await?;

        let waiting = Arc::clone(&scheduler);
        let waiter =
            tokio::spawn(async move { waiting.acquire(request(1, 1024, &[]), None).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(scheduler.counts(), (2, 1));

        // One holder ends. Pressure still blocks the queued grant.
        drop(first);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(scheduler.counts(), (1, 1));

        // The last holder ends. The grant proceeds despite pressure.
        drop(second);
        let permit = tokio::time::timeout(Duration::from_secs(5), waiter).await???;
        drop(permit);
        assert_eq!(scheduler.counts(), (0, 0));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_without_pressure_arms_no_timer_wakeup() -> Result<(), Box<dyn std::error::Error>>
    {
        let scheduler = Arc::new(AdmissionScheduler::from_budgets(
            AdmissionPolicy::new(),
            Some(4),
            Some(8192),
            None,
        ));
        let holder = scheduler.acquire(request(4, 8192, &[]), None).await?;
        let waiting = Arc::clone(&scheduler);
        let waiter =
            tokio::spawn(async move { waiting.acquire(request(2, 2048, &[]), None).await });
        for _ in 0..100 {
            if scheduler.counts().1 == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(scheduler.counts(), (1, 1));
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        let scans = scheduler.scans.load(Ordering::SeqCst);
        tokio::time::advance(Duration::from_secs(5)).await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            scheduler.scans.load(Ordering::SeqCst),
            scans,
            "a wait without a pressure probe must not poll on a timer"
        );

        drop(holder);
        let permit = tokio::time::timeout(Duration::from_millis(50), waiter).await???;
        drop(permit);
        assert_eq!(scheduler.counts(), (0, 0));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancel_notify_wakes_the_waiter_without_a_timer()
    -> Result<(), Box<dyn std::error::Error>> {
        let scheduler = Arc::new(AdmissionScheduler::from_budgets(
            AdmissionPolicy::new(),
            Some(4),
            Some(8192),
            None,
        ));
        let holder = scheduler.acquire(request(4, 8192, &[]), None).await?;
        let cancel = CancelToken::new();
        let token = cancel.clone();
        let waiting = Arc::clone(&scheduler);
        let waiter = tokio::spawn(async move {
            waiting
                .acquire_cancellable(request(2, 2048, &[]), None, Some(&token))
                .await
        });
        for _ in 0..100 {
            if scheduler.counts().1 == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(scheduler.counts(), (1, 1));
        cancel.cancel();
        let result = tokio::time::timeout(Duration::from_millis(50), waiter)
            .await
            .map_err(|_| "the cancelled waiter did not wake promptly")??;
        assert!(matches!(result, Err(Error::Cancelled)));
        assert_eq!(scheduler.counts(), (1, 0));
        drop(holder);
        assert_eq!(scheduler.counts(), (0, 0));
        Ok(())
    }
}
