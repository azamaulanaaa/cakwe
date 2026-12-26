//! The shared interrupt confirmation state machine.

use std::time::{Duration, Instant};

/// The window in which a second interrupt confirms an active action.
///
/// The window starts at a warning interrupt. A second interrupt inside
/// this window confirms the active action. The action is a server
/// shutdown, a job cancellation, or a volume-save cancellation. An
/// interrupt at or after this limit warns again. A terminate signal
/// confirms at once with no warning. Change this value to change the
/// confirmation window for every shutdown path.
pub const INTERRUPT_CONFIRM_WINDOW: Duration = Duration::from_secs(5);

/// One shutdown signal that feeds an [`InterruptStage`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterruptSignal {
    /// An interrupt signal from Ctrl+C.
    Interrupt,
    /// A terminate signal. The signal confirms at once with no warning.
    Terminate,
}

/// The action for one signal in the interrupt confirmation state machine.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterruptAction {
    /// Warn only. Active work continues and starts or restarts the window.
    Warn,
    /// Confirm the stop. Cancel the active work.
    Confirm,
}

/// Track interrupt signals for one phase.
///
/// The first interrupt warns. A second interrupt less than
/// [`INTERRUPT_CONFIRM_WINDOW`] after the last warning confirms. An
/// interrupt at or after that limit warns again and starts a new window.
/// Each later interrupt after a confirmation confirms again. A terminate
/// signal confirms at once and stays confirmed with no warning.
#[derive(Clone, Debug, Default)]
pub struct InterruptStage {
    /// The confirming signal arrived.
    confirmed: bool,
    /// The time of the last warning interrupt.
    warned_at: Option<Instant>,
}

impl InterruptStage {
    /// Create a stage with no signal yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Apply one signal at the current time and return its action.
    #[must_use]
    pub fn on_signal(&mut self, signal: InterruptSignal) -> InterruptAction {
        self.on_signal_at(signal, Instant::now())
    }

    /// Apply one signal at `now` and return its action.
    #[must_use]
    pub fn on_signal_at(&mut self, signal: InterruptSignal, now: Instant) -> InterruptAction {
        match signal {
            InterruptSignal::Interrupt => {
                if self.confirmed {
                    return InterruptAction::Confirm;
                }
                if let Some(warned_at) = self.warned_at
                    && now.saturating_duration_since(warned_at) < INTERRUPT_CONFIRM_WINDOW
                {
                    self.confirmed = true;
                    return InterruptAction::Confirm;
                }
                self.warned_at = Some(now);
                InterruptAction::Warn
            }
            InterruptSignal::Terminate => {
                self.confirmed = true;
                InterruptAction::Confirm
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupt_stage_warns_on_the_first_interrupt_and_confirms_within_the_window() {
        let mut stage = InterruptStage::new();
        let start = Instant::now();
        assert_eq!(
            stage.on_signal_at(InterruptSignal::Interrupt, start),
            InterruptAction::Warn,
            "the first interrupt must warn only"
        );
        assert_eq!(
            stage.on_signal_at(
                InterruptSignal::Interrupt,
                start + INTERRUPT_CONFIRM_WINDOW - Duration::from_millis(1)
            ),
            InterruptAction::Confirm,
            "the second interrupt inside the window must confirm"
        );
        assert_eq!(
            stage.on_signal(InterruptSignal::Interrupt),
            InterruptAction::Confirm,
            "each later interrupt must stay confirmed"
        );
    }

    #[test]
    fn interrupt_stage_warns_again_after_the_window_expires() {
        let mut stage = InterruptStage::new();
        let start = Instant::now();
        assert_eq!(
            stage.on_signal_at(InterruptSignal::Interrupt, start),
            InterruptAction::Warn,
            "the first interrupt must warn only"
        );
        let after_window = start + INTERRUPT_CONFIRM_WINDOW;
        assert_eq!(
            stage.on_signal_at(InterruptSignal::Interrupt, after_window),
            InterruptAction::Warn,
            "an interrupt at the window limit must warn again"
        );
        assert_eq!(
            stage.on_signal_at(
                InterruptSignal::Interrupt,
                after_window + INTERRUPT_CONFIRM_WINDOW - Duration::from_millis(1)
            ),
            InterruptAction::Confirm,
            "a second interrupt inside the new window must confirm"
        );
    }

    #[test]
    fn interrupt_stage_confirms_at_once_on_terminate() {
        let mut stage = InterruptStage::new();
        let start = Instant::now();
        assert_eq!(
            stage.on_signal_at(InterruptSignal::Terminate, start),
            InterruptAction::Confirm,
            "a terminate signal must confirm at once with no warning"
        );
        assert_eq!(
            stage.on_signal_at(InterruptSignal::Interrupt, start + Duration::from_millis(1)),
            InterruptAction::Confirm,
            "an interrupt after a terminate must stay confirmed"
        );
    }
}
