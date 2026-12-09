// SPDX-License-Identifier: LGPL-2.1-only
//! Minimal kernel `.config` editor for the libkrunfw build.
//!
//! Kbuild ships `scripts/config` as a bash script. The build needs only
//! enable/disable of a few symbols, so this module edits `.config` directly and
//! removes the bash dependency.

const std = @import("std");
const Io = std.Io;

pub const Change = struct {
    /// `true` writes `CONFIG_X=y`; `false` writes `# CONFIG_X is not set`.
    enable: bool,
    /// The symbol name without the `CONFIG_` prefix.
    symbol: []const u8,
};

/// Apply `changes` to the config file at `path`.
pub fn apply(io: Io, gpa: std.mem.Allocator, path: []const u8, changes: []const Change) !void {
    try rejectDuplicates(changes);

    const cwd = std.Io.Dir.cwd();
    const data = try cwd.readFileAlloc(io, path, gpa, .limited(1 << 20));
    defer gpa.free(data);

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);

    const handled = try gpa.alloc(bool, changes.len);
    defer gpa.free(handled);
    @memset(handled, false);

    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        if (configSymbol(line)) |symbol| {
            if (findChange(changes, symbol)) |index| {
                handled[index] = true;
                try writeChange(gpa, &out, changes[index]);
                try out.append(gpa, '\n');
                continue;
            }
        }
        try out.appendSlice(gpa, line);
        try out.append(gpa, '\n');
    }

    // `splitScalar` yields a final empty item after a trailing newline.
    if (std.mem.endsWith(u8, out.items, "\n\n")) _ = out.pop();

    // `olddefconfig` may have removed a symbol from the file. Append it so the
    // change still takes effect.
    for (changes, handled) |change, seen| {
        if (seen) continue;
        try writeChange(gpa, &out, change);
        try out.append(gpa, '\n');
    }

    try cwd.writeFile(io, .{ .sub_path = path, .data = out.items });
}

/// Verify that every requested change survived Kbuild configuration.
///
/// `path` is normally `include/config/auto.conf`, which contains only enabled
/// symbols. A disabled symbol must be absent; an enabled symbol must be `y` or
/// `m`.
pub fn verify(io: Io, gpa: std.mem.Allocator, path: []const u8, changes: []const Change) !void {
    const cwd = std.Io.Dir.cwd();
    const data = try cwd.readFileAlloc(io, path, gpa, .limited(1 << 20));
    defer gpa.free(data);

    for (changes) |change| {
        const active = isEnabled(data, change.symbol);
        if (change.enable and !active) {
            std.debug.print(
                "The kernel config did not keep CONFIG_{s}=y. Check its Kconfig dependencies.\n",
                .{change.symbol},
            );
            return error.ConfigVerificationFailed;
        }
        if (!change.enable and active) {
            std.debug.print(
                "The kernel config kept CONFIG_{s} enabled after it was disabled.\n",
                .{change.symbol},
            );
            return error.ConfigVerificationFailed;
        }
    }
}

fn isEnabled(data: []const u8, symbol: []const u8) bool {
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "CONFIG_")) continue;
        const equal = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        if (!std.mem.eql(u8, line["CONFIG_".len..equal], symbol)) continue;
        const value = line[equal + 1 ..];
        return std.mem.eql(u8, value, "y") or std.mem.eql(u8, value, "m");
    }
    return false;
}

fn rejectDuplicates(changes: []const Change) !void {
    for (changes, 0..) |change, index| {
        for (changes[0..index]) |earlier| {
            if (std.mem.eql(u8, change.symbol, earlier.symbol)) {
                std.debug.print("The config change list repeats CONFIG_{s}.\n", .{change.symbol});
                return error.DuplicateChange;
            }
        }
    }
}

fn configSymbol(line: []const u8) ?[]const u8 {
    if (std.mem.startsWith(u8, line, "CONFIG_")) {
        const equal = std.mem.indexOfScalar(u8, line, '=') orelse return null;
        return line["CONFIG_".len..equal];
    }
    if (std.mem.startsWith(u8, line, "# CONFIG_") and
        std.mem.endsWith(u8, line, " is not set"))
    {
        return line["# CONFIG_".len .. line.len - " is not set".len];
    }
    return null;
}

fn findChange(changes: []const Change, symbol: []const u8) ?usize {
    for (changes, 0..) |change, index| {
        if (std.mem.eql(u8, change.symbol, symbol)) return index;
    }
    return null;
}

fn writeChange(gpa: std.mem.Allocator, out: *std.ArrayList(u8), change: Change) !void {
    if (change.enable) {
        try out.appendSlice(gpa, "CONFIG_");
        try out.appendSlice(gpa, change.symbol);
        try out.appendSlice(gpa, "=y");
    } else {
        try out.appendSlice(gpa, "# CONFIG_");
        try out.appendSlice(gpa, change.symbol);
        try out.appendSlice(gpa, " is not set");
    }
}
