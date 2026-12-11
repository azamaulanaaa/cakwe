// SPDX-License-Identifier: LGPL-2.1-only
//! Build steps for the libkrunfw Zig driver.
//!
//! The kernel is still built by Kbuild. This module supplies the toolchain,
//! the configuration overrides, the bundle step, and the wrapper link.

const std = @import("std");
const config = @import("config.zig");
const fetch = @import("fetch.zig");
const exec = @import("exec.zig");
const fsutil = @import("fsutil.zig");
const target_mod = @import("target.zig");
const versions_mod = @import("versions.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Spec = target_mod.Spec;
const Target = target_mod.Target;

pub const Paths = struct {
    cache: []const u8,
    src: []const u8,
    driver: []const u8,
    out: []const u8,
    jobs: usize,
    force: bool,
    zig: []const u8,
    versions: versions_mod.Versions,
};

pub fn build(
    io: Io,
    gpa: Allocator,
    arena: Allocator,
    target: Target,
    spec: Spec,
    env: *const std.process.Environ.Map,
    paths: Paths,
) !void {
    const cwd = std.Io.Dir.cwd();

    // One driver at a time. Every target shares the kernel source tree.
    // The cache path can be a symlink. Accept an existing directory.
    if (!fsutil.pathExists(io, paths.cache)) {
        try cwd.createDirPath(io, paths.cache);
    }
    const lock_path = try std.fs.path.join(arena, &.{ paths.cache, ".lock" });
    const lock_file = try cwd.createFile(io, lock_path, .{
        .read = true,
        .truncate = false,
        .lock = .exclusive,
    });
    defer lock_file.close(io);

    try requireTool(io, gpa, env, "git");
    // Pins the checkout to the libkrunfw commit in versions.toml. The stamp identity that matters
    // is the config file content hashed below, not the checkout's path or
    // whether unrelated files in it are dirty.
    try fetch.ensureLibkrunfwSource(io, gpa, arena, env, paths.src, paths.versions);

    const config_path = try std.fs.path.join(arena, &.{ paths.src, spec.kernel_config });
    const config_hash = try fsutil.sha256FileHex(io, gpa, arena, config_path);

    try cwd.createDirPath(io, paths.out);

    // Zig is the C compiler driver, so its exact version is a kernel input.
    // This used to be checked only on a full rebuild; now it is part of the
    // kernel stamp, which means a cache hit also requires Zig 0.17.x.
    try requireTool(io, gpa, env, paths.zig);
    const zig_version = try checkZigVersion(io, gpa, paths.zig);
    defer gpa.free(zig_version);

    const lib_path = try std.fs.path.join(arena, &.{ paths.out, spec.lib_name });
    const kernel_stamp_path = try std.fs.path.join(arena, &.{ paths.out, ".kernel-stamp" });
    // The built kernel image, preserved outside the shared kernel tree. The
    // tree is deleted on every kernel rebuild, so without this copy a later
    // bundle-only or library-only change could not reuse the kernel.
    const kernel_artifact = try std.fs.path.join(arena, &.{ paths.out, "kernel-image" });
    const kernel_version_path = try std.fs.path.join(arena, &.{ paths.out, "kernel-version.txt" });

    const kernel_stamp = try fsutil.stageStamp(io, gpa, arena, paths.driver, .kernel, &.{
        config_hash,
        paths.versions.kernel_sha256,
        paths.versions.kernel_commit,
        paths.versions.libkrunfw_commit,
        @tagName(target),
        spec.kernel_arch orelse "",
        spec.zig_cc_target,
        spec.bundle_input,
        zig_version,
    });

    var artifact_sha: []const u8 = "";
    const kernel_cached = blk: {
        if (paths.force) break :blk false;
        if (!try fsutil.stampFirstLineMatches(io, gpa, kernel_stamp_path, kernel_stamp)) break :blk false;
        if (!fsutil.pathExists(io, kernel_artifact)) break :blk false;
        const actual = fsutil.sha256FileHex(io, gpa, arena, kernel_artifact) catch break :blk false;
        if (!try fsutil.stampSecondLineMatches(io, gpa, kernel_stamp_path, actual)) break :blk false;
        artifact_sha = actual;
        break :blk true;
    };

    if (kernel_cached) {
        exec.outPrint(io, "The build reuses the cached kernel image: {s}\n", .{kernel_artifact});
        try ensureKernelVersion(io, gpa, arena, paths, kernel_version_path);
    } else {
        artifact_sha = try buildKernel(io, gpa, arena, spec, env, paths, kernel_stamp, kernel_stamp_path, kernel_artifact);
    }

    try bundleAndLink(io, gpa, arena, target, spec, paths, artifact_sha, kernel_stamp, kernel_artifact, lib_path);
}

fn buildKernel(
    io: Io,
    gpa: Allocator,
    arena: Allocator,
    spec: Spec,
    env: *const std.process.Environ.Map,
    paths: Paths,
    kernel_stamp: []const u8,
    kernel_stamp_path: []const u8,
    kernel_artifact: []const u8,
) ![]const u8 {
    const cwd = std.Io.Dir.cwd();
    try requireBuildTools(io, gpa, env);

    const tarball = try std.fs.path.join(arena, &.{ paths.src, target_mod.KERNEL_TARBALL });
    const kernel_url = try std.fmt.allocPrint(arena, "https://github.com/libkrun/linux/archive/{s}.tar.gz", .{paths.versions.kernel_commit});
    try fetch.ensureKernelTarball(io, gpa, arena, tarball, kernel_url, paths.versions.kernel_sha256);

    const kernel_dir = try std.fs.path.join(arena, &.{ paths.src, target_mod.KERNEL_DIR });
    try prepareKernelTree(io, gpa, arena, spec, paths, kernel_dir, tarball);

    var child_env = try env.clone(gpa);
    defer child_env.deinit();
    try child_env.put("ZIG_CC_TARGET", spec.zig_cc_target);
    try child_env.put("ZIG", paths.zig);
    const include_dir = try std.fs.path.join(arena, &.{ paths.driver, "include" });
    try child_env.put("ZIG_CC_INCLUDE", include_dir);

    // Build the Kbuild toolchain dispatcher once, then expose it under
    // the names Kbuild expects. This replaces the old bash wrappers and
    // the cross binutils package: the dispatcher provides the binutils
    // operations (nm/objcopy/objdump/readelf/strip) itself.
    const toolchain_src = try std.fs.path.join(arena, &.{ paths.driver, "toolchain.zig" });
    const toolchain_bin = try std.fs.path.join(arena, &.{ paths.out, "toolchain" });
    try exec.run(io, gpa, &.{
        paths.zig,
        "build-exe",
        toolchain_src,
        "-O",
        "ReleaseSafe",
        try std.fmt.allocPrint(arena, "-femit-bin={s}", .{toolchain_bin}),
    });

    const bin_dir = try std.fs.path.join(arena, &.{ paths.out, "bin" });
    try cwd.createDirPath(io, bin_dir);
    const zig_cc = try linkTool(io, arena, bin_dir, "zig-cc");
    const zig_ld = try linkTool(io, arena, bin_dir, "zig-ld");
    const zig_ar = try linkTool(io, arena, bin_dir, "zig-ar");
    const zig_nm = try linkTool(io, arena, bin_dir, "zig-nm");
    const zig_objcopy = try linkTool(io, arena, bin_dir, "zig-objcopy");
    const zig_objdump = try linkTool(io, arena, bin_dir, "zig-objdump");
    const zig_readelf = try linkTool(io, arena, bin_dir, "zig-readelf");
    const zig_strip = try linkTool(io, arena, bin_dir, "zig-strip");

    var make_args: std.ArrayList([]const u8) = .empty;
    defer make_args.deinit(gpa);
    try make_args.appendSlice(gpa, &.{ "make", "-C", kernel_dir });
    if (spec.kernel_arch) |arch| {
        try make_args.appendSlice(gpa, &.{
            try std.fmt.allocPrint(arena, "ARCH={s}", .{arch}),
            "CROSS_COMPILE=",
        });
    }
    try make_args.appendSlice(gpa, &.{
        try std.fmt.allocPrint(arena, "-j{d}", .{paths.jobs}),
        try std.fmt.allocPrint(arena, "CC={s}", .{zig_cc}),
        "HOSTCC=gcc",
        try std.fmt.allocPrint(arena, "LD={s}", .{zig_ld}),
        try std.fmt.allocPrint(arena, "AR={s}", .{zig_ar}),
        try std.fmt.allocPrint(arena, "NM={s}", .{zig_nm}),
        try std.fmt.allocPrint(arena, "OBJCOPY={s}", .{zig_objcopy}),
        try std.fmt.allocPrint(arena, "OBJDUMP={s}", .{zig_objdump}),
        try std.fmt.allocPrint(arena, "READELF={s}", .{zig_readelf}),
        try std.fmt.allocPrint(arena, "STRIP={s}", .{zig_strip}),
        try std.fmt.allocPrint(arena, "KBUILD_BUILD_TIMESTAMP={s}", .{target_mod.KBUILD_TIMESTAMP}),
        "KBUILD_BUILD_USER=root",
        "KBUILD_BUILD_HOST=libkrunfw",
    });

    const olddef_log = try std.fs.path.join(arena, &.{ paths.out, "olddefconfig.log" });
    try make_args.append(gpa, "olddefconfig");
    try exec.runLogged(io, gpa, make_args.items, olddef_log, &child_env);
    _ = make_args.pop();

    // olddefconfig can reselect symbols that a quirk disabled (KVM, for
    // example), so apply every quirk again after configuration.
    const dot_config = try std.fs.path.join(arena, &.{ kernel_dir, ".config" });
    for (spec.quirks) |q| {
        try config.apply(io, gpa, dot_config, q.changes());
    }

    const build_log = try std.fs.path.join(arena, &.{ paths.out, "kernel-build.log" });
    try exec.runLogged(io, gpa, make_args.items, build_log, &child_env);

    // syncconfig can drop symbols that do not exist or lack dependencies.
    // Verify the final auto.conf before bundling a wrong kernel.
    var verify_changes: std.ArrayList(config.Change) = .empty;
    defer verify_changes.deinit(gpa);
    try verify_changes.append(gpa, .{ .enable = false, .symbol = "HEADERS_INSTALL" });
    for (spec.quirks) |q| {
        try verify_changes.appendSlice(gpa, q.changes());
    }
    const auto_conf = try std.fs.path.join(arena, &.{ kernel_dir, "include/config/auto.conf" });
    if (!fsutil.pathExists(io, auto_conf)) {
        std.debug.print("Kbuild did not write {s}.\n", .{auto_conf});
        return error.ConfigVerificationFailed;
    }
    try config.verify(io, gpa, auto_conf, verify_changes.items);

    const utsrelease = try std.fs.path.join(arena, &.{ kernel_dir, "include/generated/utsrelease.h" });
    const kernel_version_text = readKernelVersion(io, gpa, arena, utsrelease) catch |err| {
        std.debug.print("The build cannot read the guest kernel version from {s}.\n", .{utsrelease});
        return err;
    };
    const kernel_version_file = try std.fs.path.join(arena, &.{ paths.out, "kernel-version.txt" });
    try writeKernelVersion(io, arena, kernel_version_file, kernel_version_text);

    // Preserve the kernel image before the shared tree is deleted by the
    // next kernel rebuild. Later stages read only this copy.
    const built_kernel = try std.fs.path.join(arena, &.{ kernel_dir, spec.bundle_input });
    try cwd.copyFile(built_kernel, cwd, kernel_artifact, io, .{});
    const artifact_sha = try fsutil.sha256FileHex(io, gpa, arena, kernel_artifact);
    try writeStampAtomic(io, arena, kernel_stamp_path, try std.fmt.allocPrint(arena, "{s}\n{s}\n", .{ kernel_stamp, artifact_sha }));
    return artifact_sha;
}

fn bundleAndLink(
    io: Io,
    gpa: Allocator,
    arena: Allocator,
    target: Target,
    spec: Spec,
    paths: Paths,
    artifact_sha: []const u8,
    kernel_stamp: []const u8,
    kernel_artifact: []const u8,
    lib_path: []const u8,
) !void {
    const cwd = std.Io.Dir.cwd();

    const blob = try std.fs.path.join(arena, &.{ paths.out, "blob.bin" });
    const meta = try std.fs.path.join(arena, &.{ paths.out, "meta.zig" });
    const page_size = try std.fmt.allocPrint(arena, "{d}", .{spec.page_size});
    const bundle_stamp_path = try std.fs.path.join(arena, &.{ paths.out, ".bundle-stamp" });
    const bundle_stamp = try fsutil.stageStamp(io, gpa, arena, paths.driver, .bundle, &.{
        artifact_sha,
        @tagName(target),
        @tagName(spec.bundle_format),
        page_size,
    });

    const bundle_cached = blk: {
        if (paths.force) break :blk false;
        if (!try fsutil.stampFirstLineMatches(io, gpa, bundle_stamp_path, bundle_stamp)) break :blk false;
        if (!fsutil.pathExists(io, blob) or !fsutil.pathExists(io, meta)) break :blk false;
        const actual_blob_sha = fsutil.sha256FileHex(io, gpa, arena, blob) catch break :blk false;
        if (!try fsutil.stampSecondLineMatches(io, gpa, bundle_stamp_path, actual_blob_sha)) break :blk false;
        break :blk true;
    };

    if (bundle_cached) {
        exec.outPrint(io, "The build reuses the cached bundle: {s}\n", .{blob});
    } else {
        const bin2cbundle_src = try std.fs.path.join(arena, &.{ paths.driver, "bundle.zig" });
        const bin2cbundle = try std.fs.path.join(arena, &.{ paths.out, "bin2cbundle" });
        try exec.run(io, gpa, &.{
            paths.zig,
            "build-exe",
            bin2cbundle_src,
            "-O",
            "ReleaseSafe",
            try std.fmt.allocPrint(arena, "-femit-bin={s}", .{bin2cbundle}),
        });

        const bundle_output = try exec.runCapture(io, gpa, &.{
            bin2cbundle,
            kernel_artifact,
            blob,
            meta,
            page_size,
            @tagName(spec.bundle_format),
        });
        defer gpa.free(bundle_output);
        exec.outPrint(io, "bundled {s}\n", .{bundle_output});

        const blob_sha = try fsutil.sha256FileHex(io, gpa, arena, blob);
        try writeStampAtomic(io, arena, bundle_stamp_path, try std.fmt.allocPrint(arena, "{s}\n{s}\n", .{ bundle_stamp, blob_sha }));
    }

    const stamp_path = try std.fs.path.join(arena, &.{ paths.out, ".stamp" });
    var lib_stamp_parts: std.ArrayList([]const u8) = .empty;
    defer lib_stamp_parts.deinit(arena);
    try lib_stamp_parts.appendSlice(arena, &.{
        kernel_stamp,
        bundle_stamp,
        artifact_sha,
        spec.zig_target,
        spec.lib_name,
    });
    try lib_stamp_parts.appendSlice(arena, spec.link_args);
    const lib_stamp = try fsutil.stageStamp(io, gpa, arena, paths.driver, .lib, lib_stamp_parts.items);

    if (!paths.force and try fsutil.stampMatches(io, gpa, stamp_path, lib_stamp) and fsutil.pathExists(io, lib_path)) {
        exec.outPrint(io, "The build reuses the cached library: {s}\n", .{lib_path});
        exec.outPrint(io, "Set CAKWE_LIBKRUNFW_BIN={s} to embed it.\n", .{lib_path});
        return;
    }

    const lib_zig_src = try std.fs.path.join(arena, &.{ paths.driver, "abi.zig" });
    const lib_zig = try std.fs.path.join(arena, &.{ paths.out, "lib.zig" });
    const lib_source = try cwd.readFileAlloc(io, lib_zig_src, gpa, .limited(1 << 20));
    defer gpa.free(lib_source);
    try cwd.writeFile(io, .{ .sub_path = lib_zig, .data = lib_source });

    var link_args: std.ArrayList([]const u8) = .empty;
    defer link_args.deinit(gpa);
    try link_args.appendSlice(gpa, &.{
        paths.zig,
        "build-lib",
        "-dynamic",
        "-O",
        "ReleaseSmall",
        "-target",
        spec.zig_target,
    });
    try link_args.appendSlice(gpa, spec.link_args);
    try link_args.appendSlice(gpa, &.{
        try std.fmt.allocPrint(arena, "-femit-bin={s}", .{lib_path}),
        lib_zig,
    });
    try exec.run(io, gpa, link_args.items);

    try writeStampAtomic(io, arena, stamp_path, lib_stamp);
    exec.outPrint(io, "The build made the library: {s}\n", .{lib_path});
    exec.outPrint(io, "Set CAKWE_LIBKRUNFW_BIN={s} to embed it.\n", .{lib_path});
}

fn linkTool(
    io: Io,
    arena: Allocator,
    bin_dir: []const u8,
    name: []const u8,
) ![]const u8 {
    const link = try std.fs.path.join(arena, &.{ bin_dir, name });
    // symLink does not overwrite an existing link.
    std.Io.Dir.cwd().deleteFile(io, link) catch {};
    try std.Io.Dir.cwd().symLink(io, "../toolchain", link, .{});
    return link;
}

fn prepareKernelTree(
    io: Io,
    gpa: Allocator,
    arena: Allocator,
    spec: Spec,
    paths: Paths,
    kernel_dir: []const u8,
    tarball: []const u8,
) !void {
    const cwd = std.Io.Dir.cwd();

    try cwd.deleteTree(io, kernel_dir);
    try cwd.createDirPath(io, paths.src);
    try exec.run(io, gpa, &.{ "tar", "--no-same-owner", "-xf", tarball, "-C", paths.src });
    const archive_name = try std.fmt.allocPrint(arena, "linux-{s}", .{paths.versions.kernel_commit});
    const archive_dir = try std.fs.path.join(arena, &.{ paths.src, archive_name });
    if (!std.mem.eql(u8, archive_dir, kernel_dir)) {
        try cwd.rename(archive_dir, cwd, kernel_dir, io);
    }

    const config_path = try std.fs.path.join(arena, &.{ paths.src, spec.kernel_config });
    const config_data = try cwd.readFileAlloc(io, config_path, gpa, .limited(1 << 20));
    defer gpa.free(config_data);
    const dot_config = try std.fs.path.join(arena, &.{ kernel_dir, ".config" });
    try cwd.writeFile(io, .{ .sub_path = dot_config, .data = config_data });

    // The UAPI header install tests are not part of the guest kernel image.
    try config.apply(io, gpa, dot_config, &.{
        .{ .enable = false, .symbol = "HEADERS_INSTALL" },
    });
    for (spec.quirks) |q| {
        try config.apply(io, gpa, dot_config, q.changes());
    }
}

fn requireBuildTools(
    io: Io,
    gpa: Allocator,
    env: *const std.process.Environ.Map,
) !void {
    // The binutils operations Kbuild needs (nm, objcopy, objdump,
    // readelf, strip) come from the toolchain dispatcher, so no host or
    // cross binutils package is required. Only the host-side build tools
    // are checked here.
    const base = [_][]const u8{ "make", "gcc", "curl", "tar", "bc", "bison", "flex", "perl" };
    for (base) |tool| {
        try requireTool(io, gpa, env, tool);
    }
}

fn requireTool(io: Io, gpa: Allocator, env: *const std.process.Environ.Map, tool: []const u8) !void {
    if (std.mem.indexOfScalar(u8, tool, '/') != null) {
        std.Io.Dir.cwd().access(io, tool, .{ .execute = true }) catch {
            std.debug.print("The build needs a tool that is not available: {s}\n", .{tool});
            return error.MissingTool;
        };
        return;
    }

    const path = env.get("PATH") orelse "";
    var it = std.mem.splitScalar(u8, path, ':');
    while (it.next()) |dir| {
        const full = try std.fs.path.join(gpa, &.{ if (dir.len == 0) "." else dir, tool });
        defer gpa.free(full);
        std.Io.Dir.cwd().access(io, full, .{ .execute = true }) catch continue;
        return;
    }
    std.debug.print("The build needs a tool that is not available: {s}\n", .{tool});
    return error.MissingTool;
}

/// Returns the installed Zig version (caller owns it). The version is a
/// kernel-stamp input, so the caller must not free it before stamping.
fn checkZigVersion(io: Io, gpa: Allocator, zig: []const u8) ![]u8 {
    const version = try exec.runCapture(io, gpa, &.{ zig, "version" });
    if (!std.mem.startsWith(u8, version, "0.17.")) {
        std.debug.print("The build needs Zig 0.17.x. The installed version is {s}.\n", .{version});
        gpa.free(version);
        return error.UnsupportedZigVersion;
    }
    return version;
}

/// Keep the kernel version file on a cache hit.
/// The function returns at once when the file holds a version.
/// The function reads the version from the extracted tree when the file is absent.
/// The function returns error.MissingKernelVersion when no source holds a version.
fn ensureKernelVersion(
    io: Io,
    gpa: Allocator,
    arena: Allocator,
    paths: Paths,
    version_path: []const u8,
) !void {
    const cwd = std.Io.Dir.cwd();
    if (fsutil.pathExists(io, version_path)) {
        const data = cwd.readFileAlloc(io, version_path, gpa, .limited(4096)) catch return error.MissingKernelVersion;
        defer gpa.free(data);
        if (std.mem.trim(u8, data, " \t\r\n").len > 0) return;
    }
    const kernel_dir = try std.fs.path.join(arena, &.{ paths.src, target_mod.KERNEL_DIR });
    const utsrelease = try std.fs.path.join(arena, &.{ kernel_dir, "include/generated/utsrelease.h" });
    const version = readKernelVersion(io, gpa, arena, utsrelease) catch |err| {
        std.debug.print("The build cannot read the guest kernel version from {s}.\n", .{utsrelease});
        return err;
    };
    try writeKernelVersion(io, arena, version_path, version);
}

/// Read the guest kernel version from one utsrelease.h file.
/// The function extracts the UTS_RELEASE text.
/// The function returns error.MissingKernelVersion when the file holds no version.
fn readKernelVersion(io: Io, gpa: Allocator, arena: Allocator, path: []const u8) ![]const u8 {
    const cwd = std.Io.Dir.cwd();
    const data = cwd.readFileAlloc(io, path, gpa, .limited(1 << 20)) catch return error.MissingKernelVersion;
    defer gpa.free(data);
    const marker = "UTS_RELEASE";
    const marker_at = std.mem.indexOf(u8, data, marker) orelse return error.MissingKernelVersion;
    const after_marker = data[marker_at + marker.len ..];
    const open_at = std.mem.indexOfScalar(u8, after_marker, '"') orelse return error.MissingKernelVersion;
    const rest = after_marker[open_at + 1 ..];
    const close_at = std.mem.indexOfScalar(u8, rest, '"') orelse return error.MissingKernelVersion;
    const version = std.mem.trim(u8, rest[0..close_at], " \t\r\n");
    if (version.len == 0) return error.MissingKernelVersion;
    return arena.dupe(u8, version);
}

/// Write the guest kernel version to one file.
/// The function writes the version text plus one newline.
/// The write is atomic.
fn writeKernelVersion(io: Io, arena: Allocator, path: []const u8, version: []const u8) !void {
    const data = try std.fmt.allocPrint(arena, "{s}\n", .{version});
    try writeStampAtomic(io, arena, path, data);
}

fn writeStampAtomic(io: Io, arena: Allocator, stamp_path: []const u8, stamp: []const u8) !void {
    const cwd = std.Io.Dir.cwd();
    const temp = try std.fmt.allocPrint(arena, "{s}.tmp", .{stamp_path});
    const file = try cwd.createFile(io, temp, .{});
    defer file.close(io);
    try file.writeStreamingAll(io, stamp);
    try file.sync(io);
    try cwd.rename(temp, cwd, stamp_path, io);
}
