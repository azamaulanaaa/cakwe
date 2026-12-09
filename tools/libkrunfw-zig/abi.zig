// SPDX-License-Identifier: LGPL-2.1-only
//! The libkrunfw ABI, implemented in Zig for each target.
//!
//! libkrun loads this as `libkrunfw.so.6`, `libkrunfw.6.dylib`, or
//! `libkrunfw.dll` and calls:
//!
//! - `krunfw_get_version()`, which must return 6
//! - `krunfw_get_kernel(load, entry, size)`, which returns the kernel image
//!
//! libkrun mmaps the returned pointer, so the image must be page-aligned.
//! `@embedFile` alone is not aligned enough; the first call copies the blob
//! into a 64 KiB-aligned allocation and keeps it alive for the process.

const std = @import("std");
const blob = @embedFile("blob.bin");
const meta = @import("meta.zig");

var aligned_kernel: ?[]align(65536) u8 = null;
var kernel_lock = std.atomic.Value(bool).init(false);

fn lockKernel() void {
    while (kernel_lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
        std.atomic.spinLoopHint();
    }
}

fn unlockKernel() void {
    kernel_lock.store(false, .release);
}

export fn krunfw_get_kernel(load: *usize, entry: *usize, size: *usize) ?[*]u8 {
    lockKernel();
    defer unlockKernel();

    if (aligned_kernel == null) {
        const mem = std.heap.page_allocator.alignedAlloc(
            u8,
            std.mem.Alignment.fromByteUnits(65536),
            blob.len,
        ) catch return null;
        @memcpy(mem, blob);
        aligned_kernel = mem;
    }
    const kernel = aligned_kernel.?;
    load.* = meta.load;
    entry.* = meta.entry;
    size.* = kernel.len;
    return kernel.ptr;
}

export fn krunfw_get_version() c_int {
    return 6;
}
