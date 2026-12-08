//! A lock between an image pull and the store sweep.
//!
//! The lock is an OS advisory lock on one file in the cache directory.
//! A pull holds the lock shared. The store sweep holds it exclusive.
//! The kernel releases the lock when the process exits, so a crash
//! leaves no stale lock.
//!
//! The lock covers the processes that share the cache directory. A
//! store that several hosts share needs their coordination.

use std::path::Path;

use crate::error::{Error, Result};

/// The lock file name under the cache `locks` directory.
const LOCK_NAME: &str = "store.lock";

/// A held store lock.
pub(crate) struct StoreLock {
    /// The open file that holds the lock.
    _file: std::fs::File,
}

impl StoreLock {
    /// Wait for the shared lock that a pull holds.
    ///
    /// The call waits while the store sweep holds the exclusive lock.
    /// The wait runs on a blocking thread.
    pub(crate) async fn shared(cache_dir: &Path) -> Result<Self> {
        let file = open(cache_dir)?;
        tokio::task::spawn_blocking(move || {
            file.lock_shared()?;
            Ok::<_, std::io::Error>(Self { _file: file })
        })
        .await
        .map_err(Error::Join)?
        .map_err(Error::from)
    }

    /// Try to take the exclusive lock for the store sweep.
    ///
    /// Returns `None` when a pull holds the shared lock.
    pub(crate) fn try_exclusive(cache_dir: &Path) -> Result<Option<Self>> {
        let file = open(cache_dir)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Self { _file: file })),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(error)) => Err(error.into()),
        }
    }
}

/// Open the lock file, creating it when it is missing.
fn open(cache_dir: &Path) -> Result<std::fs::File> {
    let directory = cache_dir.join("locks");
    std::fs::create_dir_all(&directory)?;
    Ok(std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.join(LOCK_NAME))?)
}

#[cfg(test)]
mod tests {
    use super::StoreLock;

    #[tokio::test]
    async fn one_writer_waits_for_the_readers() -> crate::error::Result<()> {
        let directory = tempfile::tempdir()?;

        let pull = StoreLock::shared(directory.path()).await?;
        assert!(
            StoreLock::try_exclusive(directory.path())?.is_none(),
            "the sweep must not start while a pull holds the lock"
        );

        drop(pull);
        assert!(
            StoreLock::try_exclusive(directory.path())?.is_some(),
            "the sweep can start after the pull"
        );
        Ok(())
    }
}
