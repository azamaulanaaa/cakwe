// SPDX-License-Identifier: Apache-2.0
//
//! Types shared between the host side of libkrun (`libkrun_init`) and the
//! guest init binary (`krun-init`).
//!
//! The contract between the two is private to libkrun: both sides ship
//! together, so the wire format in [`control`] may change at any time.
//!
//! This copy is vendored in cakwe. The source is libkrun `init/common` at
//! revision `dce1c383b05b3a8df39b7ae2e5dc19143738bdf1`. This copy removes
//! the `ffi` feature. This copy keeps the `control` module on every
//! platform. Upstream gates `control` to Unix hosts. The module holds
//! plain protocol types only. Read `VENDORED.md` for the sync procedure.

pub mod control;
pub mod init_schema;

#[cfg(all(feature = "client", unix))]
pub mod client;
