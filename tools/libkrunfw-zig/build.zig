// SPDX-License-Identifier: LGPL-2.1-only
//! Build libkrunfw from source with Zig.
//!
//! This is the Zig entry point. Run it from this directory. Kbuild still
//! compiles the guest kernel; the Zig driver in this directory supplies the
//! toolchain, the kernel bundle, and the libkrunfw ABI wrapper.
//!
//!   cd tools/libkrunfw-zig
//!   zig build
//!   zig build -Dlibkrunfw-target=linux-aarch64
//!   zig build -Dlibkrunfw-target=all
//!
//! The library is installed under `zig-out/lib/`.

const std = @import("std");
const builtin = @import("builtin");
const lkfw = @import("target.zig");

pub fn build(b: *std.Build) void {
    const requested = b.option(
        []const u8,
        "libkrunfw-target",
        "host, linux, linux-aarch64, windows, windows-aarch64, macos-aarch64, or all",
    ) orelse "host";

    const driver = b.addExecutable(.{
        .name = "libkrunfw-zig",
        .root_module = b.createModule(.{
            .root_source_file = b.path("orchestrate.zig"),
            .target = b.graph.host,
            .optimize = .ReleaseSafe,
        }),
    });

    const build_step = b.step("libkrunfw", "Build libkrunfw from source");

    if (std.mem.eql(u8, requested, "all")) {
        // "all" means all five matrix entries. The Windows entries are
        // buildable ABI artifacts, even though cakwe itself rejects Windows.
        // The drivers share one extracted kernel tree, so serialize them.
        var previous: ?*std.Build.Step = null;
        inline for (@typeInfo(lkfw.Target).@"enum".field_values) |value| {
            const run = addTarget(b, driver, @fromBackingInt(@intCast(value)), build_step);
            if (previous) |step| run.dependOn(step);
            previous = run;
        }
        return;
    }

    const name = if (std.mem.eql(u8, requested, "host")) hostTarget() else requested;
    const target = lkfw.Target.fromName(name) orelse
        lkfw.Target.fromTriple(name) orelse
        std.process.fatal("unknown libkrunfw target: {s}", .{name});
    _ = addTarget(b, driver, target, build_step);
}

fn addTarget(
    b: *std.Build,
    driver: *std.Build.Step.Compile,
    target: lkfw.Target,
    build_step: *std.Build.Step,
) *std.Build.Step {
    const spec = target.spec();

    const run = b.addRunArtifact(driver);
    // The driver owns its stamp. Always run it so a changed kernel tarball
    // cannot be hidden by Zig's static input list.
    run.has_side_effects = true;
    // Resolve relative --out-dir and --driver-dir against the build root, not
    // the directory the user invoked `zig build` from.
    run.setCwd(b.path("."));
    run.addArg("--target");
    run.addArg(@tagName(target));
    run.addArg("--driver-dir");
    run.addDirectoryArg(b.path("."));
    run.addArg("--out-dir");
    // A stable path keeps the stamp and the kernel cache across build.zig
    // changes. A Zig-generated output directory changes with the build graph.
    // The driver runs with this directory as cwd, so walk back to the
    // workspace target directory.
    const out_rel = b.fmt("../../target/libkrunfw-zig/zig/{s}", .{spec.default_out});
    run.addArg(out_rel);

    const lib_rel = b.fmt("{s}/{s}", .{ out_rel, spec.lib_name });
    const lib_abs = b.root.joinString(b.allocator, lib_rel) catch @panic("OOM");
    const lib = b.graph.cwdRelativePath(lib_abs);
    const install = b.addInstallLibFile(lib, spec.lib_name);
    install.step.dependOn(&run.step);
    b.getInstallStep().dependOn(&install.step);
    build_step.dependOn(&install.step);

    const version_rel = b.fmt("{s}/kernel-version.txt", .{out_rel});
    const version_abs = b.root.joinString(b.allocator, version_rel) catch @panic("OOM");
    const version = b.graph.cwdRelativePath(version_abs);
    const install_version = b.addInstallFile(version, "kernel-version.txt");
    install_version.step.dependOn(&run.step);
    b.getInstallStep().dependOn(&install_version.step);
    build_step.dependOn(&install_version.step);
    return &run.step;
}

/// Default to the library that the current host can run.
fn hostTarget() []const u8 {
    if (builtin.os.tag == .macos) return "macos-aarch64";
    if (builtin.os.tag == .windows) {
        return if (builtin.cpu.arch == .aarch64) "windows-aarch64" else "windows";
    }
    if (builtin.cpu.arch == .aarch64) return "linux-aarch64";
    return "linux";
}
