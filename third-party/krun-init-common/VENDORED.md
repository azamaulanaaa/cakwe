# Vendored copy of krun-init-common

This directory holds a vendored copy of the `krun-init-common` crate.

The source is `init/common` in the libkrun 2.0.0 release. The release
commit is `35010041be248e17d662730b1869d249151918e2`. The crate is
licensed under Apache-2.0. Each source file keeps the upstream SPDX
header.

cakwe depends on this copy by path. The `cakwe-agent` crate uses the
control types and, in tests, the host client. The `cakwe-vm` crate
uses the control types on every host platform.

## Deviations from upstream

This copy removes the `ffi` feature. No cakwe crate enables the
feature. The removal drops the `ffier` dependency. The removal
drops the FFI re-export in `src/lib.rs`. The removal drops the
FFI export attribute in `src/init_schema.rs`.

This copy keeps the `control` module on every platform. Upstream
gates the module with `#[cfg(unix)]` in the 2.0.0 release. The
module holds plain protocol types. The module uses no platform
calls. The `cakwe-vm` client speaks the protocol on Windows hosts
through WinSock AF_UNIX sockets. A Unix-only gate breaks the
Windows build of `cakwe-vm`.

This copy forms its own workspace. An empty `[workspace]` table
in `Cargo.toml` marks the boundary. The cakwe workspace excludes
this directory. The cakwe workspace lints do not apply here.

## Sync procedure

1. Copy `init/common` from the new libkrun release over this
   directory.
2. Remove the `ffi` feature from `Cargo.toml`. Remove the `ffier`
   dependency. Remove the `ffi` re-export from `src/lib.rs`.
   Remove every `ffier` export attribute from the sources.
3. Remove `#[cfg(unix)]` from `pub mod control` in `src/lib.rs`.
4. Update the version in `Cargo.toml`. Update the release commit string
   in `src/lib.rs`. Update the release commit string in this file.
   Update the release commit string in `THIRD_PARTY_LICENSES.md`.
   Update the release commit string in
   `crates/cakwe-agent/src/server.rs`. Move the `libkrun` version in
   `crates/cakwe-vm/Cargo.toml` to the same release.
5. Run the tests of this crate:
   `cargo test --manifest-path third-party/krun-init-common/Cargo.toml`.
   The cakwe workspace excludes this crate. Workspace test runs
   skip the tests in this directory.
6. Run the workspace format check, clippy, and tests.
7. Run the Linux and Windows release builds on the cakwe server.
