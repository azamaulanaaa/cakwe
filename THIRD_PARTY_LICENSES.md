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

The libkrunfw shared library and the Zig build driver in
`tools/libkrunfw-zig/` are licensed under **LGPL-2.1-only**. See
`tools/libkrunfw-zig/LICENSE` and `tools/libkrunfw-zig/NOTICE`.

The driver ports parts of libkrunfw's build code:

- `bundle.zig` ports `bin2cbundle.py`
- `abi.zig` ports the libkrunfw C ABI wrapper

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

## libkrun guest init and control protocol

The `cakwe-vm` library embeds the upstream `krun-init` guest init
binary through the `krun-init-blob` crate. The init binary boots the
guest, mounts the root disk, and starts the workload. It is licensed
under **Apache-2.0**. The source is in the libkrun repository at the
revision pinned in `crates/cakwe-vm/Cargo.toml`.

The `krun-init-common` library at the same revision provides the
guest control protocol: the host client, the guest server, and the
protocol types. `cakwe-vm` uses the host client and the default
vsock port. `cakwe-agent` uses the guest server in its `serve`
mode. It is licensed under **Apache-2.0**. The pinned revision is in
`crates/cakwe-vm/Cargo.toml` and `crates/cakwe-agent/Cargo.toml`.

A release that ships `cakwe-vm`, `cakwe-core`, the `cakwe` CLI, or a
guest disk with the agent must include the Apache-2.0 license text
and notices for these components.

## cargo-deny scope

`cargo deny check` scans Cargo dependencies. It does not scan
`tools/libkrunfw-zig/` because the driver is not a Cargo crate. Keep this file
and the driver's `LICENSE`/`NOTICE` in sync when the driver changes.
