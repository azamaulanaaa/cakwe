// SPDX-License-Identifier: LGPL-2.1-only
//! Command line interface for the libkrunfw Zig driver.
//!
//! The driver is an implementation detail of `zig build`. The flags are the
//! contract with `build.zig`: target, driver directory, output directory, and
//! a debug `--print-spec`. Everything else comes from the environment
//! (`JOBS`, `FORCE`, `ZIG`, `LIBKRUNFW_DIR`,
//! `CAKWE_LIBKRUNFW_ZIG_CACHE`) or the current directory.

const std = @import("std");
const exec = @import("exec.zig");
const target_mod = @import("target.zig");

const Io = std.Io;
const Target = target_mod.Target;
const Spec = target_mod.Spec;

pub const Options = struct {
    target: ?Target = null,
    out_dir: ?[]const u8 = null,
    driver_dir: ?[]const u8 = null,
    print_spec: bool = false,
};

pub fn parseArgs(args: []const [:0]const u8) !Options {
    var opts = Options{};
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--target")) {
            i += 1;
            if (i == args.len) return error.MissingValue;
            opts.target = Target.fromName(args[i]) orelse
                Target.fromTriple(args[i]) orelse return error.UnknownTarget;
        } else if (std.mem.eql(u8, arg, "--out-dir")) {
            i += 1;
            if (i == args.len) return error.MissingValue;
            opts.out_dir = args[i];
        } else if (std.mem.eql(u8, arg, "--driver-dir")) {
            i += 1;
            if (i == args.len) return error.MissingValue;
            opts.driver_dir = args[i];
        } else if (std.mem.eql(u8, arg, "--print-spec")) {
            opts.print_spec = true;
        } else {
            std.debug.print("The command line contains an unknown argument: {s}\n", .{arg});
            return error.UnknownArgument;
        }
    }
    return opts;
}

pub fn printStatus(target: Target, spec: Spec) void {
    switch (spec.status) {
        .tested => {},
        .experimental => std.debug.print("Warning: {s} is experimental.\n", .{@tagName(target)}),
        .blocked => std.debug.print(
            "Warning: {s} is blocked. Windows guest boot does not work.\n",
            .{@tagName(target)},
        ),
        .unsupported => std.debug.print("Warning: {s} is not supported.\n", .{@tagName(target)}),
    }
}

pub fn printSpec(io: Io, target: Target, spec: Spec) void {
    exec.outPrint(io,
        \\target:      {s}
        \\zig target:  {s}
        \\cc target:   {s}
        \\kernel arch: {s}
        \\bundle:      {s} ({d}-byte pages)
        \\library:     {s}
        \\status:      {s}
        \\
    , .{
        @tagName(target),
        spec.zig_target,
        spec.zig_cc_target,
        spec.kernel_arch orelse "-",
        @tagName(spec.bundle_format),
        spec.page_size,
        spec.lib_name,
        @tagName(spec.status),
    });
    for (spec.quirks) |q| {
        exec.outPrint(io, "quirk:       {s} ({s})\n", .{ @tagName(q), q.reason() });
    }
}
