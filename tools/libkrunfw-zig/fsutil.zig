// SPDX-License-Identifier: LGPL-2.1-only
//! File system and cache stamp helpers for the libkrunfw Zig driver.

const std = @import("std");

const Io = std.Io;
const Allocator = std.mem.Allocator;

pub fn pathExists(io: Io, path: []const u8) bool {
    std.Io.Dir.cwd().access(io, path, .{}) catch return false;
    return true;
}

pub fn stampMatches(io: Io, gpa: Allocator, path: []const u8, expected: []const u8) !bool {
    const data = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(4096)) catch return false;
    defer gpa.free(data);
    return std.mem.eql(u8, std.mem.trim(u8, data, " \t\r\n"), expected);
}

/// Stage stamp files hold two lines: the stage stamp, then the SHA-256 of
/// the stage's main output file. Checking the output hash catches a damaged
/// or truncated cached artifact whose stamp line still matches.
pub fn stampFirstLineMatches(io: Io, gpa: Allocator, path: []const u8, expected: []const u8) !bool {
    const line = (try stampLine(io, gpa, path, 0)) orelse return false;
    defer gpa.free(line);
    return std.mem.eql(u8, line, expected);
}

pub fn stampSecondLineMatches(io: Io, gpa: Allocator, path: []const u8, expected: []const u8) !bool {
    const line = (try stampLine(io, gpa, path, 1)) orelse return false;
    defer gpa.free(line);
    return std.mem.eql(u8, line, expected);
}

fn stampLine(io: Io, gpa: Allocator, path: []const u8, index: usize) !?[]u8 {
    const data = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(4096)) catch return null;
    defer gpa.free(data);
    var lines = std.mem.splitScalar(u8, std.mem.trim(u8, data, " \t\r\n"), '\n');
    var i: usize = 0;
    while (lines.next()) |line| : (i += 1) {
        if (i == index) {
            const duped = try gpa.dupe(u8, std.mem.trim(u8, line, " \t\r"));
            return duped;
        }
    }
    return null;
}

pub fn sha256FileHex(io: Io, gpa: Allocator, arena: Allocator, path: []const u8) ![]const u8 {
    const data = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1 << 30));
    defer gpa.free(data);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
    const hex = std.fmt.bytesToHex(digest, .lower);
    return arena.dupe(u8, hex[0..]);
}

/// One stamp per build stage, so a change in a late stage (the bundler, the
/// ABI wrapper) does not force the kernel to be recompiled, and a change in
/// orchestration-only files (`cli.zig`, `errors.zig`, logging in `exec.zig`)
/// forces nothing at all.
///
/// The driver directory is explicit: deriving it from @src().file can be a
/// bare filename, which would hash the whole repository instead.
pub const Stage = enum { kernel, bundle, lib };

fn stageInputs(stage: Stage) []const []const u8 {
    return switch (stage) {
        // Everything that can change the compiled kernel image. `builder.zig`
        // and `target.zig` stay here whole: the make arguments and the spec
        // table live in them, and splitting them further was not worth the
        // risk of missing an input.
        .kernel => &.{ "builder.zig", "config.zig", "target.zig", "toolchain.zig", "include" },
        .bundle => &.{"bundle.zig"},
        .lib => &.{"abi.zig"},
    };
}

/// Hash the stage's driver inputs plus caller-supplied extra parts (config
/// and artifact hashes, target dimensions, pinned versions). Callers pass
/// stamps of earlier stages as extra parts, so a kernel change cascades
/// into the bundle and library stamps without hashing their files again.
pub fn stageStamp(
    io: Io,
    gpa: Allocator,
    arena: Allocator,
    driver: []const u8,
    stage: Stage,
    extra_parts: []const []const u8,
) ![]const u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});

    hasher.update(@tagName(stage));
    hasher.update("\x00");
    for (stageInputs(stage)) |rel| {
        const full = try std.fs.path.join(gpa, &.{ driver, rel });
        defer gpa.free(full);
        try hashInput(io, gpa, &hasher, rel, full);
    }
    for (extra_parts) |part| {
        hasher.update(part);
        hasher.update("\x00");
    }

    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    const hex = std.fmt.bytesToHex(digest, .lower);
    return arena.dupe(u8, hex[0..]);
}

fn hashInput(io: Io, gpa: Allocator, hasher: *std.crypto.hash.sha2.Sha256, rel: []const u8, full: []const u8) !void {
    const cwd = std.Io.Dir.cwd();
    const stat = cwd.statFile(io, full, .{}) catch {
        // A broken symlink still has a target worth hashing.
        var buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
        const len = cwd.readLink(io, full, &buffer) catch return error.FileNotFound;
        hasher.update(rel);
        hasher.update("\x00symlink\x00");
        hasher.update(buffer[0..len]);
        hasher.update("\x00");
        return;
    };
    if (stat.kind == .directory) {
        try hashDir(io, gpa, hasher, rel, full);
        return;
    }
    hasher.update(rel);
    hasher.update("\x00");
    try hashFile(io, hasher, full);
}

fn hashDir(io: Io, gpa: Allocator, hasher: *std.crypto.hash.sha2.Sha256, display_prefix: []const u8, dir_path: []const u8) !void {
    var dir = try std.Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true });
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
        const display = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ display_prefix, item.path });
        defer gpa.free(display);
        hasher.update(display);
        hasher.update("\x00");
        const full = try std.fs.path.join(gpa, &.{ dir_path, item.path });
        defer gpa.free(full);
        if (item.sym_link) {
            // A symlinked input must change the stamp when its target changes.
            var buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
            const len = try std.Io.Dir.cwd().readLink(io, full, &buffer);
            hasher.update("symlink\x00");
            hasher.update(buffer[0..len]);
            hasher.update("\x00");
        } else {
            try hashFile(io, hasher, full);
        }
    }
}

const HashItem = struct {
    path: []const u8,
    sym_link: bool,
};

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
