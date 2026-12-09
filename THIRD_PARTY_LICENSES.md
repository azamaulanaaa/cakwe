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

The pinned SHA-256 is in `tools/libkrunfw-zig/target.zig`.

## qemu-user

qemu-user is in the **GPL-2.0 family**. The `cakwe-vm` and `cakwe-core`
libraries do not build, embed, or bundle qemu. The application supplies the
payload with `--qemu-dir` or `CAKWE_QEMU_DIR`, or uses a system installation.

A release that ships qemu must include the qemu source and license for the
exact version. The `cakwe` CLI does not bundle qemu by default.

## cargo-deny scope

`cargo deny check` scans Cargo dependencies. It does not scan
`tools/libkrunfw-zig/` because the driver is not a Cargo crate. Keep this file
and the driver's `LICENSE`/`NOTICE` in sync when the driver changes.
