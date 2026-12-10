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

/// Run a command, streaming its stdout and stderr both to `log_path` and
/// live to this process's stdout/stderr. The log stays complete (a failed
/// build prints its tail from it), while the terminal shows the command's
/// own output as it is produced instead of staying blank for the whole
/// build. No synthetic progress lines are added: the log is the output.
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
        .stdout = .pipe,
        .stderr = .pipe,
        .environ_map = environ_map,
    });
    defer child.kill(io);

    var log_buf: [8192]u8 = undefined;
    var log_writer = log_file.writer(io, &log_buf);
    var out_buf: [8192]u8 = undefined;
    var out_writer = std.Io.File.stdout().writer(io, &out_buf);
    var err_buf: [8192]u8 = undefined;
    var err_writer = std.Io.File.stderr().writer(io, &err_buf);
    var term_ok = true;

    var multi_buffer: std.Io.File.MultiReader.Buffer(2) = undefined;
    var multi_reader: std.Io.File.MultiReader = undefined;
    multi_reader.init(gpa, io, multi_buffer.toStreams(), &.{ child.stdout.?, child.stderr.? });
    defer multi_reader.deinit();

    // Drain both pipes to EOF before waiting, as `std.process.run` does.
    // Waiting first would close the pipe ends and lose buffered output.
    while (multi_reader.fill(8192, .none)) |_| {
        for (0..2) |i| {
            const reader = multi_reader.reader(i);
            const data = reader.buffered();
            if (data.len == 0) continue;
            try teeWrite(data, &log_writer, if (i == 0) &out_writer else &err_writer, &term_ok);
            try reader.discardAll(data.len);
        }
    } else |err| switch (err) {
        error.EndOfStream => {},
        else => |e| return e,
    }
    try multi_reader.checkAnyError();

    const term = try child.wait(io);
    if (!term.success()) {
        std.debug.print("The command failed ({t}): {s}\n", .{ term, argv[0] });
        printTail(io, gpa, log_path, 40);
        return error.CommandFailed;
    }
}

fn teeWrite(
    data: []const u8,
    log_writer: *std.Io.File.Writer,
    term_writer: *std.Io.File.Writer,
    term_ok: *bool,
) !void {
    try log_writer.interface.writeAll(data);
    try log_writer.interface.flush();
    if (!term_ok.*) return;
    term_writer.interface.writeAll(data) catch {
        term_ok.* = false;
        return;
    };
    term_writer.interface.flush() catch {
        term_ok.* = false;
    };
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
