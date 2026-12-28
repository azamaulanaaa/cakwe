# Third-party licenses

cakwe itself is dual-licensed under MIT OR Apache-2.0. The libkrunfw build
artifact that the `cakwe` CLI bundles when the matching feature is enabled has separate terms.

The `cakwe-vm` and `cakwe-core` libraries do not build, bundle, or distribute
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

- the Rust bundler in `src/kernel_bundle.rs` ports `bin2cbundle.py`
- `abi.c` ports the libkrunfw C ABI wrapper

Keep the upstream attribution and license when you change those files.

## Guest kernel

The guest kernel inside libkrunfw is **GPL-2.0-only**. libkrunfw stores the
kernel image as data and does not execute code from it, so libkrunfw is not a
derivative work of the Linux kernel.

The kernel source is vanilla Linux 7.3.8, downloaded from:

```text
https://cdn.kernel.org/pub/linux/kernel/v7.x/linux-7.3.8.tar.xz
```

The pinned SHA-256 is in `versions.toml`.

## qemu-user

qemu-user is in the **GPL-2.0 family**. The `cakwe-vm` and `cakwe-core`
libraries do not build or bundle qemu. With `bundle-qemu`, the `cakwe` CLI bundles one
static qemu-user binary for the opposite architecture. An x86_64 build bundles
`qemu-aarch64-static` and an aarch64 build bundles `qemu-x86_64-static`.

The build uses `CAKWE_QEMU_<TARGET>_BIN` or `CAKWE_QEMU_DIR` when set.
Otherwise it downloads the pinned Debian `qemu-user-static` package, verifies
its SHA-256, and caches it under `target/qemu/<triple>/release`. The pinned version is
`7.2+dfsg-7+deb12u18+b3` from Debian bookworm. The pinned version and hashes
are in `versions.toml`. An x86_64 or aarch64 build fails
when it cannot obtain qemu.
Docs.rs builds bundle none.

A release that ships qemu must include the qemu source and license for the
exact version. Record that version next to the release artifacts.

## gvproxy

gvproxy is licensed under **Apache-2.0**. The `cakwe-vm` and `cakwe-core`
libraries do not build or bundle gvproxy. With `bundle-gvproxy`, the `cakwe` CLI
bundles one static gvproxy binary for the build target. The supervisor spawns it
for each VM with guest network access.

The build uses `CAKWE_GVPROXY_BIN` when it is set. Otherwise it downloads
the pinned gvproxy release binary, verifies its SHA-256, and caches it
under `target/gvproxy/<triple>/release`. The pinned version is `v0.9.1` from
`containers/gvisor-tap-vsock`. The pinned version and hashes are in
`versions.toml`. A
build for a mapped target fails when it cannot obtain gvproxy. Docs.rs
builds bundle none.

## Guest agent

With `bundle-agent`, the `cakwe` CLI bundles the static guest agent built from
the `cakwe-agent` package source through its `cakwe-agent` build dependency.
Without the feature, the CLI resolves `CAKWE_AGENT_BIN` or an
executable-adjacent `cakwe-agent` file at runtime. `cakwe-agent` is
licensed under **MIT OR Apache-2.0**. The `cakwe-vm` and `cakwe-core`
libraries do not build or bundle the guest agent. The application supplies
the agent file as a required terminal builder parameter.

An aarch64 Linux agent build statically links libunwind 1.8.3 for its
unwinding entry points. libunwind is licensed under **MIT**. The build
downloads the upstream release tarball and verifies its pinned SHA-256:

```text
https://github.com/libunwind/libunwind/releases/download/v1.8.3/libunwind-1.8.3.tar.gz
be30d910e67f58d82e753231f1357f326a1a088acf126b21ff77e60aab19b90b
```

A release that ships the aarch64 guest agent must include the libunwind
MIT license notice.

## Guest control protocol

`cakwe-agent` and `cakwe-vm` share the `cakwe-protocol` crate. The crate
owns the control protocol types, the protobuf schema (`cakwe.guest.v1`), the
length-prefixed frame codec, the host client, and the guest control server.
The whole crate is licensed under **MIT OR Apache-2.0**.

The guest control server lives in `crates/cakwe-protocol/src/server.rs`,
behind the `server` feature. It is a cakwe-owned implementation with no
derived third-party code. The workspace depends on the released
`libkrun` 2.0.0 crate for the VMM.

A release that ships `cakwe-vm`, `cakwe-core`, the `cakwe` CLI, or a
guest disk with the agent must include the MIT and Apache-2.0 license texts.
No third-party notice is needed for the guest control protocol.

## cargo-deny scope

`cargo deny check` scans Cargo dependencies, including the
`cakwe-libkrunfw` and `cakwe-clang` build dependencies of the
`cakwe` crate. The `LGPL-2.1-only` license is allowed for those crates.
Keep this file and the `LICENSE`/`NOTICE` files in `crates/cakwe-libkrunfw/`
and `crates/cakwe-clang/` in sync when those crates change.
