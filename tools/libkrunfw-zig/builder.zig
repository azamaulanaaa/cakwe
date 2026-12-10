// SPDX-License-Identifier: LGPL-2.1-only
//! Build steps for the libkrunfw Zig driver.
//!
//! The kernel is still built by Kbuild. This module supplies the toolchain,
//! the configuration overrides, the bundle step, and the wrapper link.

const std = @import("std");
const builtin = @import("builtin");
const config = @import("config.zig");
const exec = @import("exec.zig");
const fsutil = @import("fsutil.zig");
const target_mod = @import("target.zig");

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
    try cwd.createDirPath(io, paths.cache);
    const lock_path = try std.fs.path.join(arena, &.{ paths.cache, ".lock" });
    const lock_file = try cwd.createFile(io, lock_path, .{
        .read = true,
        .truncate = false,
        .lock = .exclusive,
    });
    defer lock_file.close(io);

    try requireTool(io, gpa, env, "git");
    // Pins the checkout to LIBKRUNFW_COMMIT. The stamp identity that matters
    // is the config file content hashed below, not the checkout's path or
    // whether unrelated files in it are dirty.
    try ensureLibkrunfwSource(io, gpa, arena, env, paths);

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

    const kernel_stamp = try fsutil.stageStamp(io, gpa, arena, paths.driver, .kernel, &.{
        config_hash,
        target_mod.KERNEL_SHA256,
        target_mod.KERNEL_COMMIT,
        target_mod.LIBKRUNFW_COMMIT,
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
    } else {
        const binutils_prefix = effectiveBinutilsPrefix(spec, target);
        try requireBuildTools(io, gpa, env, binutils_prefix);

        const tarball = try std.fs.path.join(arena, &.{ paths.src, target_mod.KERNEL_TARBALL });
        const kernel_url = try std.fmt.allocPrint(arena, "https://github.com/libkrun/linux/archive/{s}.tar.gz", .{target_mod.KERNEL_COMMIT});
        try ensureKernelTarball(io, gpa, arena, tarball, kernel_url, target_mod.KERNEL_SHA256);

        const kernel_dir = try std.fs.path.join(arena, &.{ paths.src, target_mod.KERNEL_DIR });
        try prepareKernelTree(io, gpa, arena, spec, paths, kernel_dir, tarball);

        var child_env = try env.clone(gpa);
        defer child_env.deinit();
        try child_env.put("ZIG_CC_TARGET", spec.zig_cc_target);
        try child_env.put("ZIG", paths.zig);
        const include_dir = try std.fs.path.join(arena, &.{ paths.driver, "include" });
        try child_env.put("ZIG_CC_INCLUDE", include_dir);

        // Build the Kbuild toolchain dispatcher once, then expose it under the
        // three names Kbuild expects. This replaces the old bash wrappers.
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
            try std.fmt.allocPrint(arena, "NM={s}nm", .{binutils_prefix}),
            try std.fmt.allocPrint(arena, "OBJCOPY={s}objcopy", .{binutils_prefix}),
            try std.fmt.allocPrint(arena, "OBJDUMP={s}objdump", .{binutils_prefix}),
            try std.fmt.allocPrint(arena, "READELF={s}readelf", .{binutils_prefix}),
            try std.fmt.allocPrint(arena, "STRIP={s}strip", .{binutils_prefix}),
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

        // Preserve the kernel image before the shared tree is deleted by the
        // next kernel rebuild. Later stages read only this copy.
        const built_kernel = try std.fs.path.join(arena, &.{ kernel_dir, spec.bundle_input });
        try cwd.copyFile(built_kernel, cwd, kernel_artifact, io, .{});
        artifact_sha = try fsutil.sha256FileHex(io, gpa, arena, kernel_artifact);
        try writeStampAtomic(io, arena, kernel_stamp_path, try std.fmt.allocPrint(arena, "{s}\n{s}\n", .{ kernel_stamp, artifact_sha }));
    }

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
    const archive_name = try std.fmt.allocPrint(arena, "linux-{s}", .{target_mod.KERNEL_COMMIT});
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

/// Return the binutils name prefix for this host and target.
///
/// Cross-builds use the target prefix (for example `aarch64-linux-gnu-`).
/// A native build uses the host's unprefixed binutils, so it needs no
/// cross binutils package.
fn effectiveBinutilsPrefix(spec: Spec, target: Target) []const u8 {
    if (isNativeTarget(target)) return "";
    return spec.binutils_prefix;
}

/// Return whether this host is the native host for `target`.
fn isNativeTarget(target: Target) bool {
    return switch (target) {
        .linux_amd64 => builtin.os.tag == .linux and builtin.cpu.arch == .x86_64,
        .linux_arm64 => builtin.os.tag == .linux and builtin.cpu.arch == .aarch64,
        .windows_amd64 => builtin.os.tag == .windows and builtin.cpu.arch == .x86_64,
        .windows_arm64 => builtin.os.tag == .windows and builtin.cpu.arch == .aarch64,
        .macos_arm64 => builtin.os.tag == .macos and builtin.cpu.arch == .aarch64,
    };
}

fn requireBuildTools(
    io: Io,
    gpa: Allocator,
    env: *const std.process.Environ.Map,
    binutils_prefix: []const u8,
) !void {
    const base = [_][]const u8{ "make", "gcc", "curl", "tar", "bc", "bison", "flex", "perl" };
    for (base) |tool| {
        try requireTool(io, gpa, env, tool);
    }
    const suffixed = [_][]const u8{ "nm", "objcopy", "objdump", "readelf", "strip" };
    for (suffixed) |tool| {
        const name = try std.fmt.allocPrint(gpa, "{s}{s}", .{ binutils_prefix, tool });
        defer gpa.free(name);
        try requireTool(io, gpa, env, name);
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

fn ensureLibkrunfwSource(
    io: Io,
    gpa: Allocator,
    arena: Allocator,
    env: *const std.process.Environ.Map,
    paths: Paths,
) !void {
    const cwd = std.Io.Dir.cwd();
    const explicit = env.get("LIBKRUNFW_DIR") != null;

    if (explicit) {
        const makefile = try std.fs.path.join(arena, &.{ paths.src, "Makefile" });
        if (!fsutil.pathExists(io, makefile)) {
            std.debug.print("LIBKRUNFW_DIR has no Makefile: {s}\n", .{paths.src});
            return error.InvalidLibkrunfwDir;
        }
    } else {
        const git_dir = try std.fs.path.join(arena, &.{ paths.src, ".git" });
        if (!fsutil.pathExists(io, git_dir)) {
            try cwd.createDirPath(io, std.fs.path.dirname(paths.src) orelse ".");
            try exec.run(io, gpa, &.{
                "git",                                     "-c",      "http.lowSpeedLimit=1000", "-c",       "http.lowSpeedTime=30",
                "clone",                                   "--depth", "1",                       "--branch", target_mod.LIBKRUNFW_REF,
                "https://github.com/containers/libkrunfw", paths.src,
            });
        }
    }

    var commit = try gitRevParse(io, gpa, arena, paths.src);
    if (!std.mem.eql(u8, commit, target_mod.LIBKRUNFW_COMMIT)) {
        if (explicit) {
            std.debug.print(
                "LIBKRUNFW_DIR is at {s}, expected {s} ({s}). Use a tree at the pinned commit.\n",
                .{ commit, target_mod.LIBKRUNFW_REF, target_mod.LIBKRUNFW_COMMIT },
            );
            return error.LibkrunfwCommitMismatch;
        }

        // Recover the default checkout automatically.
        try gitFetchCheckout(io, gpa, arena, paths.src, target_mod.LIBKRUNFW_REF, target_mod.LIBKRUNFW_COMMIT);
        gpa.free(commit);
        commit = try gitRevParse(io, gpa, arena, paths.src);
        if (!std.mem.eql(u8, commit, target_mod.LIBKRUNFW_COMMIT)) {
            std.debug.print(
                "The libkrunfw checkout is still at {s}, expected {s} ({s}).\n",
                .{ commit, target_mod.LIBKRUNFW_REF, target_mod.LIBKRUNFW_COMMIT },
            );
            return error.LibkrunfwCommitMismatch;
        }
    }

    // The commit is pinned above. Nothing else about this checkout (its
    // path, unrelated dirty files) enters the stamp: the one file the build
    // consumes from it, the kernel config, is hashed by content.
    gpa.free(commit);
}

fn gitRevParse(io: Io, gpa: Allocator, arena: Allocator, src: []const u8) ![]u8 {
    const safe_dir = try std.fmt.allocPrint(arena, "safe.directory={s}", .{src});
    return exec.runCapture(io, gpa, &.{ "git", "-c", safe_dir, "-C", src, "rev-parse", "HEAD" });
}

fn gitFetchCheckout(
    io: Io,
    gpa: Allocator,
    arena: Allocator,
    src: []const u8,
    ref: []const u8,
    commit: []const u8,
) !void {
    const safe_dir = try std.fmt.allocPrint(arena, "safe.directory={s}", .{src});
    try exec.run(io, gpa, &.{
        "git", "-c", safe_dir, "-C", src, "fetch", "--depth", "1", "origin", ref,
    });
    try exec.run(io, gpa, &.{
        "git", "-c", safe_dir, "-C", src, "checkout", "--detach", commit,
    });
}

fn ensureKernelTarball(
    io: Io,
    gpa: Allocator,
    arena: Allocator,
    tarball: []const u8,
    url: []const u8,
    expected_sha: []const u8,
) !void {
    const cwd = std.Io.Dir.cwd();
    if (fsutil.pathExists(io, tarball)) {
        const actual = try fsutil.sha256FileHex(io, gpa, arena, tarball);
        if (std.mem.eql(u8, actual, expected_sha)) return;
        std.debug.print("The kernel tarball has the wrong SHA-256. The build downloads it again.\n", .{});
        cwd.deleteFile(io, tarball) catch {};
    }

    const temp = try std.fmt.allocPrint(arena, "{s}.tmp", .{tarball});
    cwd.deleteFile(io, temp) catch {};
    const parent = std.fs.path.dirname(tarball) orelse ".";
    try cwd.createDirPath(io, parent);

    exec.outPrint(io, "The build downloads the kernel tarball.\n", .{});
    try exec.run(io, gpa, &.{
        "curl", "-fL", "--connect-timeout", "30", "--retry", "3", "-o", temp, url,
    });

    const actual = try fsutil.sha256FileHex(io, gpa, arena, temp);
    if (!std.mem.eql(u8, actual, expected_sha)) {
        cwd.deleteFile(io, temp) catch {};
        std.debug.print("The kernel tarball does not match the pinned SHA-256 value. The actual value is {s}.\n", .{actual});
        return error.KernelChecksumMismatch;
    }
    try cwd.rename(temp, cwd, tarball, io);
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
