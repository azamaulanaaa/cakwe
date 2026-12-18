// SPDX-License-Identifier: Apache-2.0
//
//! Types shared between the host side of libkrun (`libkrun_init`) and the
//! guest init binary (`krun-init`).
//!
//! The contract between the two is private to libkrun: both sides ship
//! together, so the wire format in [`control`] may change at any time.
//!
//! This copy is vendored in cakwe. The source is libkrun `init/common` at
//! revision `35010041be248e17d662730b1869d249151918e2`. This copy removes
//! the `ffi` feature. This copy keeps the `control` module on every
//! platform. Upstream gates `control` to Unix hosts. The module holds
//! plain protocol types only. Read `VENDORED.md` for the sync procedure.

pub mod control;
pub mod init_schema;

#[cfg(all(feature = "client", unix))]
pub mod client;
