// SPDX-License-Identifier: LGPL-2.1-only
//! Zig orchestrator for the libkrunfw source build.
//!
//! This is the only build driver. The previous shell flow is gone; no bash
//! script is part of the build. Kbuild still runs through `make`, and its
//! recipes use `/bin/sh`.
//!
//! It does not replace Kbuild: the kernel is still compiled by make. Zig is
//! the C compiler, linker, and archiver through a compiled dispatcher
//! (`toolchain.zig`). The `.config` overrides are applied by `config.zig`.
//!
//! Run from the repository root:
//!   zig run tools/libkrunfw-zig/orchestrate.zig -- --target linux-aarch64 --print-spec
//!   zig run tools/libkrunfw-zig/orchestrate.zig -- --target linux-aarch64
//!
//! Environment variables: JOBS, FORCE, LIBKRUNFW_DIR,
//! CAKWE_LIBKRUNFW_ZIG_CACHE, ZIG.
//!
//! Module layout:
//!   target.zig     target matrix, quirks
//!   versions.zig   shared pin file parser for versions.toml
//!   cli.zig        options and output
//!   builder.zig    build steps (kernel stage, bundle/link stages)
//!   fetch.zig      source acquisition (libkrunfw clone, kernel tarball)
//!   toolchain.zig  Kbuild dispatcher (cc flag translation, ld/ar roles)
//!   nm.zig         nm role (symbol listing)
//!   readelf.zig    readelf role (header/reloc/note dumps)
//!   objdump.zig    objdump role (-h sections, else delegates to zig)
//!   objcopy.zig    objcopy/strip roles (image extraction, prefix rewrites)
//!   elf.zig        ELF64 reader shared by the binutils roles
//!   config.zig     kernel .config editor
//!   bundle.zig     kernel bundler
//!   abi.zig        libkrunfw ABI wrapper
//!   exec.zig       process and output helpers
//!   fsutil.zig     file system and stamp helpers
//!   errors.zig     error codes and messages

const std = @import("std");
const builtin = @import("builtin");

const Io = std.Io;

const builder = @import("builder.zig");
const cli = @import("cli.zig");
const errors = @import("errors.zig");
const fsutil = @import("fsutil.zig");
const versions_mod = @import("versions.zig");

pub fn main(init: std.process.Init) !void {
    dispatch(init) catch |err| {
        if (errors.get(err)) |diag| {
            std.debug.print("{s} {s}: {s}\n", .{ diag.code, @errorName(err), diag.message });
            std.process.exit(1);
        }
        return err;
    };
}

fn dispatch(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    const arena = init.arena.allocator();
    const env = init.environ_map;

    const args = try init.minimal.args.toSlice(arena);
    const opts = try cli.parseArgs(args);

    const target = opts.target orelse {
        std.debug.print("Pass --target with a target name or Rust triple.\n", .{});
        return error.UnknownTarget;
    };
    const spec = target.spec();

    if (opts.print_spec) {
        cli.printStatus(target, spec);
        cli.printSpec(io, target, spec);
        return;
    }

    // The status warning (experimental, blocked) prints for every build,
    // native and cross alike. The driver has no host gate: it builds
    // natively or cross-builds from any host.
    cli.printStatus(target, spec);

    const root = try std.process.currentPathAlloc(io, arena);
    const driver_arg = opts.driver_dir orelse try detectDriverDir(io, arena, root);
    const driver = try absolutePath(arena, root, driver_arg);
    // The driver lives in tools/libkrunfw-zig. Its cache and source tree
    // belong to the workspace, not to the directory it runs in.
    const workspace = workspaceRoot(driver) orelse root;

    const versions_path = try std.fs.path.join(arena, &.{ workspace, "versions.toml" });
    const versions = try versions_mod.readVersions(io, arena, versions_path);

    const cache = if (env.get("CAKWE_LIBKRUNFW_ZIG_CACHE")) |dir|
        try absolutePath(arena, workspace, dir)
    else
        try std.fs.path.join(arena, &.{ workspace, "target/libkrunfw-zig" });
    const src = if (env.get("LIBKRUNFW_DIR")) |dir|
        try absolutePath(arena, workspace, dir)
    else
        try std.fs.path.join(arena, &.{ cache, "src/libkrunfw" });
    // Keep the driver's artifacts under the cache by default. An explicit
    // --out-dir wins.
    const out = if (opts.out_dir) |dir|
        try absolutePath(arena, root, dir)
    else
        try std.fs.path.join(arena, &.{ cache, "zig", spec.default_out });
    const jobs = blk: {
        if (env.get("JOBS")) |value| {
            break :blk std.fmt.parseInt(usize, value, 10) catch return error.InvalidNumber;
        }
        break :blk std.Thread.getCpuCount() catch 4;
    };
    if (jobs < 1) {
        std.debug.print("JOBS must be at least 1.\n", .{});
        return error.InvalidNumber;
    }
    const force = std.mem.eql(u8, env.get("FORCE") orelse "0", "1");
    const zig = env.get("ZIG") orelse "zig";

    try builder.build(io, gpa, arena, target, spec, env, .{
        .cache = cache,
        .src = src,
        .driver = driver,
        .out = out,
        .jobs = jobs,
        .force = force,
        .zig = zig,
        .versions = versions,
    });
}

fn absolutePath(
    arena: std.mem.Allocator,
    cwd: []const u8,
    path: []const u8,
) ![]const u8 {
    if (std.fs.path.isAbsolute(path)) return std.fs.path.resolveAlloc(arena, &.{path});
    return std.fs.path.resolveAlloc(arena, &.{ cwd, path });
}

/// Return the workspace root for the conventional driver location.
///
/// The driver lives at `<workspace>/tools/libkrunfw-zig`. Anything else keeps
/// the caller's directory as the root.
fn workspaceRoot(driver: []const u8) ?[]const u8 {
    if (!std.mem.eql(u8, std.fs.path.basename(driver), "libkrunfw-zig")) return null;
    const tools_dir = std.fs.path.dirname(driver) orelse return null;
    if (!std.mem.eql(u8, std.fs.path.basename(tools_dir), "tools")) return null;
    return std.fs.path.dirname(tools_dir);
}

/// Find the directory that holds this driver's sources.
///
/// `@src().file` can be a bare filename when the driver is compiled from its
/// own directory. Falling back to the conventional tools location keeps the
/// stamp scoped to the driver instead of the whole repository.
fn detectDriverDir(io: Io, arena: std.mem.Allocator, root: []const u8) ![]const u8 {
    const src_dir = std.fs.path.dirname(@src().file) orelse ".";
    const candidate = if (std.fs.path.isAbsolute(src_dir))
        src_dir
    else
        try std.fs.path.join(arena, &.{ root, src_dir });
    if (isDriverDir(io, arena, candidate)) return candidate;

    const fallback = try std.fs.path.join(arena, &.{ root, "tools/libkrunfw-zig" });
    if (isDriverDir(io, arena, fallback)) return fallback;

    std.debug.print(
        "The driver sources are not found under {s}. Pass --driver-dir.\n",
        .{root},
    );
    return error.DriverDirNotFound;
}

fn isDriverDir(io: Io, arena: std.mem.Allocator, dir: []const u8) bool {
    const marker = std.fs.path.join(arena, &.{ dir, "orchestrate.zig" }) catch return false;
    return fsutil.pathExists(io, marker);
}
