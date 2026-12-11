// SPDX-License-Identifier: LGPL-2.1-only
//! Source acquisition for the libkrunfw Zig driver: the pinned libkrunfw
//! checkout and the pinned kernel tarball. Downloads are verified (commit
//! pin for the checkout, SHA-256 for the tarball) and cached under the
//! builder cache directory.

const std = @import("std");
const exec = @import("exec.zig");
const fsutil = @import("fsutil.zig");
const versions_mod = @import("versions.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;

pub fn ensureLibkrunfwSource(
    io: Io,
    gpa: Allocator,
    arena: Allocator,
    env: *const std.process.Environ.Map,
    src_dir: []const u8,
    versions: versions_mod.Versions,
) !void {
    const cwd = std.Io.Dir.cwd();
    const explicit = env.get("LIBKRUNFW_DIR") != null;

    if (explicit) {
        const makefile = try std.fs.path.join(arena, &.{ src_dir, "Makefile" });
        if (!fsutil.pathExists(io, makefile)) {
            std.debug.print("LIBKRUNFW_DIR has no Makefile: {s}\n", .{src_dir});
            return error.InvalidLibkrunfwDir;
        }
    } else {
        const git_dir = try std.fs.path.join(arena, &.{ src_dir, ".git" });
        if (!fsutil.pathExists(io, git_dir)) {
            try cwd.createDirPath(io, std.fs.path.dirname(src_dir) orelse ".");
            try exec.run(io, gpa, &.{
                "git",                                     "-c",      "http.lowSpeedLimit=1000", "-c",       "http.lowSpeedTime=30",
                "clone",                                   "--depth", "1",                       "--branch", versions.libkrunfw_ref,
                "https://github.com/containers/libkrunfw", src_dir,
            });
        }
    }

    var commit = try gitRevParse(io, gpa, arena, src_dir);
    if (!std.mem.eql(u8, commit, versions.libkrunfw_commit)) {
        if (explicit) {
            std.debug.print(
                "LIBKRUNFW_DIR is at {s}, expected {s} ({s}). Use a tree at the pinned commit.\n",
                .{ commit, versions.libkrunfw_ref, versions.libkrunfw_commit },
            );
            return error.LibkrunfwCommitMismatch;
        }

        // Recover the default checkout automatically.
        try gitFetchCheckout(io, gpa, arena, src_dir, versions.libkrunfw_ref, versions.libkrunfw_commit);
        gpa.free(commit);
        commit = try gitRevParse(io, gpa, arena, src_dir);
        if (!std.mem.eql(u8, commit, versions.libkrunfw_commit)) {
            std.debug.print(
                "The libkrunfw checkout is still at {s}, expected {s} ({s}).\n",
                .{ commit, versions.libkrunfw_ref, versions.libkrunfw_commit },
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

pub fn ensureKernelTarball(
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
