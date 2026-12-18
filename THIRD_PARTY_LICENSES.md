# Third-party licenses

cakwe itself is dual-licensed under MIT OR Apache-2.0. The libkrunfw build
artifact that the `cakwe` CLI embeds has separate terms.

The `cakwe-vm` and `cakwe-core` libraries do not build, embed, or distribute
libkrunfw or the guest kernel. They load libkrunfw at runtime from the system,
or from a directory that the application sets. An SDK user can therefore ship
an application without taking on the libkrunfw distribution.

The `cakwe` CLI is the application that chooses to bundle libkrunfw. Its
release artifact must include the notices and the source offer below.

## libkrunfw library and build driver

The libkrunfw shared library and the Rust build driver in
`tools/libkrunfw-rs/` are licensed under **LGPL-2.1-only**. See
`tools/libkrunfw-rs/LICENSE` and `tools/libkrunfw-rs/NOTICE`.

The driver ports parts of libkrunfw's build code:

- the Rust bundler in `src/bundle.rs` ports `bin2cbundle.py`
- `abi.c` ports the libkrunfw C ABI wrapper

Keep the upstream attribution and license when you change those files.

## Guest kernel

The guest kernel inside libkrunfw is **GPL-2.0-only**. libkrunfw stores the
kernel image as data and does not execute code from it, so libkrunfw is not a
derivative work of the Linux kernel.

The kernel source is downloaded from:

```text
https://github.com/libkrun/linux/archive/refs/heads/libkrunfw-linux-7.3.x.tar.gz
```

The pinned SHA-256 is in `versions.toml`.

## qemu-user

qemu-user is in the **GPL-2.0 family**. The `cakwe-vm` and `cakwe-core`
libraries do not build, embed, or bundle qemu. The `cakwe` CLI embeds one
static qemu-user binary for the opposite architecture. An x86_64 build embeds
`qemu-aarch64-static` and an aarch64 build embeds `qemu-x86_64-static`.

The build uses `CAKWE_QEMU_<TARGET>_BIN` or `CAKWE_QEMU_DIR` when set.
Otherwise it downloads the pinned Debian `qemu-user-static` package, verifies
its SHA-256, and caches it under `target/qemu-cache`. The pinned version is
`7.2+dfsg-7+deb12u18+b3` from Debian bookworm. The pinned version and hashes
are in `versions.toml`. An x86_64 or aarch64 build fails
when it cannot obtain qemu.
Docs.rs builds embed none.

A release that ships qemu must include the qemu source and license for the
exact version. Record that version next to the release artifacts.

## gvproxy

gvproxy is licensed under **Apache-2.0**. The `cakwe-vm` and `cakwe-core`
libraries do not build, embed, or bundle gvproxy. The `cakwe` CLI embeds
one static gvproxy binary for the build target. The supervisor spawns it
for each VM with guest network access.

The build uses `CAKWE_GVPROXY_BIN` when it is set. Otherwise it downloads
the pinned gvproxy release binary, verifies its SHA-256, and caches it
under `target/gvproxy-cache`. The pinned version is `v0.9.1` from
`containers/gvisor-tap-vsock`. The pinned version and hashes are in
`versions.toml`. A
build for a mapped target fails when it cannot obtain gvproxy. Docs.rs
builds embed none.

## libkrun control protocol

`cakwe-agent` and `cakwe-vm` use a vendored copy of the
`krun-init-common` crate. The copy lives in
`third-party/krun-init-common/`. The copy holds the guest control
protocol types, the host client, and the init schema types.
`cakwe-vm` uses the protocol types and the default vsock port.
`cakwe-agent` tests use the host client. The vendored copy
removes the upstream `ffi` feature. The vendored copy keeps the
`control` module on every platform. Upstream gates the module to
Unix hosts at the pinned revision. The guest server does not
come from the library. `cakwe-agent` contains a vendored,
adapted copy of the guest server from libkrun
`init/init-binary/src/server.rs`. The vendored server copy drops
the upstream rlimit support. The vendored server copy adds
safety comments for the unsafe code. The vendored server copy
returns an error for a poisoned writer lock. The vendored crate
and the vendored server are licensed under **Apache-2.0**. The
pinned revision is `dce1c383b05b3a8df39b7ae2e5dc19143738bdf1`.
The revision matches the libkrun git dependency in
`crates/cakwe-vm/Cargo.toml`. Read
`third-party/krun-init-common/VENDORED.md` for the sync
procedure.

A release that ships `cakwe-vm`, `cakwe-core`, the `cakwe` CLI, or a
guest disk with the agent must include the Apache-2.0 license text
and notices for this component.

## cargo-deny scope

`cargo deny check` scans Cargo dependencies. It does not scan
`tools/libkrunfw-rs/` because the driver builds in its own workspace. Keep
this file and the driver's `LICENSE`/`NOTICE` in sync when the driver
changes.
