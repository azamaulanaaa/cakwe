// SPDX-License-Identifier: LGPL-2.1-only
//! Process and output helpers for the libkrunfw Zig driver.

const std = @import("std");

const Io = std.Io;
const Allocator = std.mem.Allocator;

pub fn run(io: Io, gpa: Allocator, argv: []const []const u8) !void {
    const result = try std.process.run(gpa, io, .{ .argv = argv });
    defer gpa.free(result.stdout);
    defer gpa.free(result.stderr);
    if (!result.term.success()) {
        std.debug.print("The command failed ({t}):", .{result.term});
        for (argv) |arg| std.debug.print(" {s}", .{arg});
        std.debug.print("\n{s}\n", .{result.stderr});
        return error.CommandFailed;
    }
}

pub fn runCapture(io: Io, gpa: Allocator, argv: []const []const u8) ![]u8 {
    const result = try std.process.run(gpa, io, .{ .argv = argv });
    defer gpa.free(result.stdout);
    defer gpa.free(result.stderr);
    if (!result.term.success()) {
        std.debug.print("The command failed ({t}):", .{result.term});
        for (argv) |arg| std.debug.print(" {s}", .{arg});
        std.debug.print("\n{s}\n", .{result.stderr});
        return error.CommandFailed;
    }
    return gpa.dupe(u8, std.mem.trim(u8, result.stdout, " \t\r\n"));
}

pub fn runLogged(
    io: Io,
    gpa: Allocator,
    argv: []const []const u8,
    log_path: []const u8,
    environ_map: ?*const std.process.Environ.Map,
) !void {
    var log_file = try std.Io.Dir.cwd().createFile(io, log_path, .{});
    defer log_file.close(io);

    var child = try std.process.spawn(io, .{
        .argv = argv,
        .stdin = .ignore,
        .stdout = .{ .file = log_file },
        .stderr = .{ .file = log_file },
        .environ_map = environ_map,
    });
    defer child.kill(io);

    const term = try child.wait(io);
    if (!term.success()) {
        std.debug.print("The command failed ({t}): {s}\n", .{ term, argv[0] });
        printTail(io, gpa, log_path, 40);
        return error.CommandFailed;
    }
}

pub fn printTail(io: Io, gpa: Allocator, path: []const u8, max_lines: usize) void {
    const data = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(32 << 20)) catch return;
    defer gpa.free(data);

    var start = data.len;
    if (start > 0 and data[start - 1] == '\n') start -= 1;

    var lines: usize = 0;
    while (start > 0) {
        start -= 1;
        if (data[start] != '\n') continue;
        lines += 1;
        if (lines == max_lines) {
            start += 1;
            break;
        }
    }
    std.debug.print("{s}\n", .{data[start..]});
}

pub fn outPrint(io: Io, comptime fmt: []const u8, args: anytype) void {
    var buf: [8192]u8 = undefined;
    var writer = std.Io.File.stdout().writer(io, &buf);
    writer.interface.print(fmt, args) catch |err| {
        std.debug.print("The build cannot write its output: {t}\n", .{err});
        return;
    };
    writer.interface.flush() catch |err| {
        std.debug.print("The build cannot flush its output: {t}\n", .{err});
        return;
    };
}
