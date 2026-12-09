// SPDX-License-Identifier: LGPL-2.1-only
//! File system and cache stamp helpers for the libkrunfw Zig driver.

const std = @import("std");
const target_mod = @import("target.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Target = target_mod.Target;
const Spec = target_mod.Spec;

pub fn pathExists(io: Io, path: []const u8) bool {
    std.Io.Dir.cwd().access(io, path, .{}) catch return false;
    return true;
}

pub fn stampMatches(io: Io, gpa: Allocator, path: []const u8, expected: []const u8) !bool {
    const data = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(4096)) catch return false;
    defer gpa.free(data);
    return std.mem.eql(u8, std.mem.trim(u8, data, " \t\r\n"), expected);
}

pub fn sha256FileHex(io: Io, gpa: Allocator, arena: Allocator, path: []const u8) ![]const u8 {
    const data = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1 << 30));
    defer gpa.free(data);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
    const hex = std.fmt.bytesToHex(digest, .lower);
    return arena.dupe(u8, hex[0..]);
}

pub fn computeStamp(
    io: Io,
    gpa: Allocator,
    arena: Allocator,
    driver: []const u8,
    target: Target,
    spec: Spec,
    kernel_sha: []const u8,
    config_hash: []const u8,
    source_id: []const u8,
) ![]const u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});

    // Hash every build input of the driver. The driver directory is explicit:
    // deriving it from @src().file can be a bare filename, which would hash the
    // whole repository instead.
    try hashTree(io, gpa, &hasher, driver);

    // A changed kernel config or libkrunfw checkout must invalidate the cache.
    hasher.update(config_hash);
    hasher.update("\x00");
    hasher.update(source_id);
    hasher.update("\x00");

    hasher.update(@tagName(target));
    hasher.update("\x00");
    hasher.update(@tagName(spec.bundle_format));
    hasher.update("\x00");
    hasher.update(try std.fmt.allocPrint(arena, "{d}", .{spec.page_size}));
    hasher.update("\x00");
    hasher.update(target_mod.LIBKRUNFW_REF);
    hasher.update("\x00");
    hasher.update(target_mod.LIBKRUNFW_COMMIT);
    hasher.update("\x00");
    hasher.update(kernel_sha);

    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    const hex = std.fmt.bytesToHex(digest, .lower);
    return std.fmt.allocPrint(arena, "{s}-{s}-{d}-{s}-{s}-{s}", .{
        hex[0..],
        @tagName(target),
        spec.page_size,
        @tagName(spec.bundle_format),
        target_mod.LIBKRUNFW_REF,
        kernel_sha,
    });
}

const HashItem = struct {
    path: []const u8,
    sym_link: bool,
};

fn hashTree(io: Io, gpa: Allocator, hasher: *std.crypto.hash.sha2.Sha256, base: []const u8) !void {
    var dir = try std.Io.Dir.cwd().openDir(io, base, .{ .iterate = true });
    defer dir.close(io);

    var walker = try dir.walk(gpa);
    defer walker.deinit();

    var items: std.ArrayList(HashItem) = .empty;
    defer {
        for (items.items) |item| gpa.free(item.path);
        items.deinit(gpa);
    }

    while (try walker.next(io)) |entry| {
        if (entry.kind != .file and entry.kind != .sym_link) continue;
        if (!isBuildInput(entry.path)) continue;
        try items.append(gpa, .{
            .path = try gpa.dupe(u8, entry.path),
            .sym_link = entry.kind == .sym_link,
        });
    }
    std.sort.heap(HashItem, items.items, {}, lessThanItem);

    for (items.items) |item| {
        hasher.update(item.path);
        hasher.update("\x00");
        const full = try std.fs.path.join(gpa, &.{ base, item.path });
        defer gpa.free(full);
        if (item.sym_link) {
            // A symlinked input must change the stamp when its target changes.
            var buffer: [Io.Dir.max_path_bytes]u8 = undefined;
            const len = try std.Io.Dir.cwd().readLink(io, full, &buffer);
            hasher.update("symlink\x00");
            hasher.update(buffer[0..len]);
        } else {
            try hashFile(io, hasher, full);
        }
    }
}

fn hashFile(io: Io, hasher: *std.crypto.hash.sha2.Sha256, path: []const u8) !void {
    const file = try std.Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);

    var buffer: [64 * 1024]u8 = undefined;
    var offset: u64 = 0;
    while (true) {
        const n = try file.readPositionalAll(io, &buffer, offset);
        hasher.update(buffer[0..n]);
        if (n < buffer.len) break;
        offset += n;
    }
}

/// Only build inputs affect the stamp. Documentation, license changes, and
/// generated build directories do not rebuild the kernel. Everything else is
/// hashed so a new input cannot be missed.
fn isBuildInput(path: []const u8) bool {
    if (std.mem.endsWith(u8, path, ".md")) return false;
    if (std.mem.eql(u8, path, "LICENSE")) return false;
    if (std.mem.eql(u8, path, "NOTICE")) return false;

    // `zig build` creates these next to the moved build.zig. Hashing them
    // would change the stamp on every run and force a kernel rebuild.
    var parts = std.mem.tokenizeAny(u8, path, "/\\");
    while (parts.next()) |part| {
        if (std.mem.eql(u8, part, ".zig-cache")) return false;
        if (std.mem.eql(u8, part, "zig-out")) return false;
        if (std.mem.eql(u8, part, "target")) return false;
    }
    return true;
}

fn lessThanItem(_: void, lhs: HashItem, rhs: HashItem) bool {
    return std.mem.order(u8, lhs.path, rhs.path) == .lt;
}
