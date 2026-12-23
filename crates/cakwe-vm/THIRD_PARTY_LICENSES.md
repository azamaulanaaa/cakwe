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
`crates/cakwe-libkrunfw/` are licensed under **LGPL-2.1-only**. See
`crates/cakwe-libkrunfw/LICENSE` and `crates/cakwe-libkrunfw/NOTICE`.

The root `cakwe` crate depends on the driver crate
`cakwe-libkrunfw` as a build dependency. The driver crate depends
on the `cakwe-clang` toolchain helper in `crates/cakwe-clang/`, which is also
licensed under **LGPL-2.1-only**. Cargo publishes both crates before
`cakwe`.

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
its SHA-256, and caches it under `target/qemu/<triple>/release`. The pinned version is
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
under `target/gvproxy/<triple>/release`. The pinned version is `v0.9.1` from
`containers/gvisor-tap-vsock`. The pinned version and hashes are in
`versions.toml`. A
build for a mapped target fails when it cannot obtain gvproxy. Docs.rs
builds embed none.

## Guest agent

The `cakwe` CLI embeds the static guest agent built from the `cakwe-agent`
package source through its `cakwe-agent` build dependency. `cakwe-agent` is
licensed under **MIT OR Apache-2.0**. The `cakwe-vm` and `cakwe-core`
libraries do not build or embed the guest agent. The application supplies
the agent file through `agent_bin`.

## Guest control protocol

`cakwe-agent` and `cakwe-vm` share the `cakwe-protocol` crate. The crate
owns the control protocol types, the length-prefixed wire codec, the host
client, and the guest control server. The whole crate, including the host
client, is licensed under **Apache-2.0** only.

The guest control server lives in `crates/cakwe-protocol/src/server.rs`,
behind the `server` feature. That file adapts
`init/init-binary/src/server.rs` from libkrun at commit
`35010041be248e17d662730b1869d249151918e2`, so it stays under
**Apache-2.0** with its upstream header. The adaptation drops the upstream
rlimit support, adds safety comments for the unsafe code, and returns an
error for a poisoned writer lock. The workspace depends on the released
`libkrun` 2.0.0 crate.

A release that ships `cakwe-vm`, `cakwe-core`, the `cakwe` CLI, or a
guest disk with the agent must include the Apache-2.0 license text and
the libkrun notice for that server file.

## cargo-deny scope

`cargo deny check` scans Cargo dependencies, including the
`cakwe-libkrunfw` and `cakwe-clang` build dependencies of the
`cakwe` crate. The `LGPL-2.1-only` license is allowed for those crates.
Keep this file and the `LICENSE`/`NOTICE` files in `crates/cakwe-libkrunfw/`
and `crates/cakwe-clang/` in sync when those crates change.
