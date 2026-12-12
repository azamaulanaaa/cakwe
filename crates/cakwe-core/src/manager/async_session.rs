//! An async handle around a blocking session.
//!
//! The blocking session runs on one blocking thread at a time. A caller
//! sends one closure and awaits its result. The closure owns its inputs.

use std::sync::Arc;

use tokio::sync::Mutex;

use super::session::VmSession;
use crate::error::{Error, Result};
use crate::job::{Step, StepResult};

/// An async handle around a [`VmSession`].
///
/// The session methods are blocking. This handle runs each call on a
/// blocking thread, so an async caller does not block the runtime.
/// Use [`AsyncVmSession::call`] for a method that has no named wrapper.
pub struct AsyncVmSession {
    slot: AsyncSlot<VmSession>,
}

impl std::fmt::Debug for AsyncVmSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // A contended or poisoned slot reads as occupied.
        let occupied = match self.slot.inner.try_lock() {
            Ok(guard) => guard.is_some(),
            Err(_) => true,
        };
        formatter
            .debug_struct("AsyncVmSession")
            .field("occupied", &occupied)
            .finish_non_exhaustive()
    }
}

impl AsyncVmSession {
    /// Wrap one blocking session.
    pub fn new(session: VmSession) -> Self {
        Self {
            slot: AsyncSlot::new(session),
        }
    }

    /// Run `function` with the session on a blocking thread.
    ///
    /// The closure owns its inputs. It cannot borrow from the caller.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::SessionStopped`] when the session was taken.
    /// Returns [`crate::Error`] when the blocking task fails.
    pub async fn call<R>(
        &self,
        function: impl FnOnce(&mut VmSession) -> R + Send + 'static,
    ) -> Result<R>
    where
        R: Send + 'static,
    {
        self.slot.call(function).await
    }

    /// Run one step.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`VmSession::exec`].
    pub async fn exec(&self, step: Step) -> Result<StepResult> {
        self.call(move |session| session.exec(&step)).await?
    }

    /// Stop the VM and keep the session.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`VmSession::stop`].
    pub async fn stop(&self) -> Result<()> {
        self.call(VmSession::stop).await?
    }

    /// Stop the VM and drop the session.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`VmSession::delete`].
    pub async fn delete(self) -> Result<()> {
        let session = self.slot.take().await?;
        tokio::task::spawn_blocking(move || session.delete())
            .await
            .map_err(Error::from)?
    }
}

impl VmSession {
    /// Wrap this blocking session in an async handle.
    pub fn into_async(self) -> AsyncVmSession {
        AsyncVmSession::new(self)
    }
}

/// One value that async callers change on a blocking thread.
struct AsyncSlot<T> {
    inner: Arc<Mutex<Option<T>>>,
}

impl<T: Send + 'static> AsyncSlot<T> {
    /// Create a slot that holds `value`.
    fn new(value: T) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Some(value))),
        }
    }

    /// Run `function` with the value on a blocking thread.
    async fn call<R>(&self, function: impl FnOnce(&mut T) -> R + Send + 'static) -> Result<R>
    where
        R: Send + 'static,
    {
        let inner = self.inner.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = inner.blocking_lock();
            let value = guard.as_mut().ok_or(Error::SessionStopped)?;
            Ok(function(value))
        })
        .await
        .map_err(Error::from)?
    }

    /// Take the value out of the slot.
    async fn take(&self) -> Result<T> {
        let mut guard = self.inner.lock().await;
        guard.take().ok_or(Error::SessionStopped)
    }
}

#[cfg(test)]
mod tests {
    use super::AsyncSlot;
    use crate::error::{Error, Result};

    #[tokio::test(flavor = "multi_thread")]
    async fn a_call_changes_the_value() -> Result<()> {
        let slot = AsyncSlot::new(1_u32);

        let value = slot
            .call(|number| {
                *number += 1;
                *number
            })
            .await?;

        assert_eq!(value, 2);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_taken_slot_rejects_a_call() -> Result<()> {
        let slot = AsyncSlot::new(1_u32);
        assert_eq!(slot.take().await?, 1);

        assert!(matches!(
            slot.call(|_number| ()).await,
            Err(Error::SessionStopped)
        ));
        Ok(())
    }
}
