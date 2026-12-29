//! Suspend and resume one process on Windows hosts.
//!
//! Windows has no SIGSTOP. `NtSuspendProcess` and `NtResumeProcess` in
//! ntdll are the freeze primitives for the guest network proxy.
//!
//! This file is the one place in this crate with unsafe code. The
//! crate lint set copies the workspace lint set and sets
//! `unsafe_code` to `deny` here. Each item that needs unsafe code
//! carries an `unsafe_code` expectation. Audit scope: two extern
//! functions and their two call sites in this file. Each function
//! takes the child process that the caller owns. The child keeps its
//! handle open for the whole call. The handle is never closed here.
//! The handle is never sent to another process.

use std::ffi::c_void;
use std::os::windows::io::{AsHandle, AsRawHandle};
use std::process::Child;

use crate::network_proxy::{NetworkProxyError, Result};

// SAFETY: each function takes one open process handle. The caller
// keeps the owning child alive for the whole call.
#[link(name = "ntdll")]
#[expect(
    unsafe_code,
    reason = "the block declares the Windows suspend functions"
)]
unsafe extern "system" {
    /// Freeze every thread of one process.
    fn NtSuspendProcess(process_handle: *mut c_void) -> i32;
    /// Resume every frozen thread of one process.
    fn NtResumeProcess(process_handle: *mut c_void) -> i32;
}

/// Freeze the process for `child`.
///
/// # Errors
///
/// Returns [`crate::NetworkProxyError::Io`] when the suspend call fails.
#[expect(
    unsafe_code,
    reason = "the function calls the Windows suspend function"
)]
pub(crate) fn suspend_process(child: &Child) -> Result<()> {
    // SAFETY: `child` owns an open process handle for its lifetime.
    // `Child::as_handle` borrows that handle, so the raw handle stays
    // valid and non-null for the whole call.
    let status = unsafe { NtSuspendProcess(child.as_handle().as_raw_handle()) };
    error_for_status(status, "suspend")
}

/// Resume the process for `child`.
///
/// # Errors
///
/// Returns [`crate::NetworkProxyError::Io`] when the resume call fails.
#[expect(unsafe_code, reason = "the function calls the Windows resume function")]
pub(crate) fn resume_process(child: &Child) -> Result<()> {
    // SAFETY: `child` owns an open process handle for its lifetime.
    // `Child::as_handle` borrows that handle, so the raw handle stays
    // valid and non-null for the whole call.
    let status = unsafe { NtResumeProcess(child.as_handle().as_raw_handle()) };
    error_for_status(status, "resume")
}

/// Return an error for one failed suspend status.
fn error_for_status(status: i32, action: &str) -> Result<()> {
    if status < 0 {
        return Err(NetworkProxyError::Io(std::io::Error::other(format!(
            "the network proxy {action} call failed with status `{status:#010x}`"
        ))));
    }
    Ok(())
}
