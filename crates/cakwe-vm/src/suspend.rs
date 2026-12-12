//! Suspend and resume one process on Windows hosts.
//!
//! Windows has no SIGSTOP. `NtSuspendProcess` and `NtResumeProcess` in
//! ntdll are the freeze primitives for the guest network proxy.
//!
//! This file is the one place in this crate with unsafe code. The
//! crate lint set copies the workspace lint set and sets
//! `unsafe_code` to `deny` here. The inner attribute below turns
//! that deny off for this file only. Audit scope: two extern
//! functions, their two call sites in this file, and the two
//! caller sites in `network_proxy.rs` that pass the child handle.
//! The handle comes from a child process the caller spawned. The
//! caller owns the child for the whole call. The handle is never
//! closed here. The handle is never sent to another process.
#![allow(unsafe_code)]

use std::ffi::c_void;

use crate::network_proxy::{NetworkProxyError, Result};

// SAFETY: each function takes one open process handle. The caller
// keeps the owning child alive for the whole call.
#[link(name = "ntdll")]
unsafe extern "system" {
    /// Freeze every thread of one process.
    fn NtSuspendProcess(process_handle: *mut c_void) -> i32;
    /// Resume every frozen thread of one process.
    fn NtResumeProcess(process_handle: *mut c_void) -> i32;
}

/// Freeze the process for `handle`.
///
/// # Errors
///
/// Returns [`crate::NetworkProxyError::Io`] when the suspend call fails.
pub(crate) fn suspend_process(handle: *mut c_void) -> Result<()> {
    // SAFETY: the caller passes the open handle of its own spawned child.
    // The child guard owns the process and keeps the handle open for
    // the whole call. The handle comes from `Child::as_handle` in
    // `network_proxy.rs`.
    let status = unsafe { NtSuspendProcess(handle) };
    error_for_status(status, "suspend")
}

/// Resume the process for `handle`.
///
/// # Errors
///
/// Returns [`crate::NetworkProxyError::Io`] when the resume call fails.
pub(crate) fn resume_process(handle: *mut c_void) -> Result<()> {
    // SAFETY: the caller passes the open handle of its own spawned child.
    // The child guard owns the process and keeps the handle open for
    // the whole call. The handle comes from `Child::as_handle` in
    // `network_proxy.rs`.
    let status = unsafe { NtResumeProcess(handle) };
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
