//! Executable entry point for the cakwe Zig example.

const std = @import("std");
const example = @import("root.zig");

pub fn main() !void {
    var buf: [128]u8 = undefined;
    const greeting = try example.formatGreeting(&buf, "cakwe");

    const stdout_file = std.io.getStdOut().writer();
    var bw = std.io.bufferedWriter(stdout_file);
    const stdout = bw.writer();

    try stdout.print("{s}\n", .{greeting});
    try stdout.print("words in greeting: {d}\n", .{example.countWords(greeting)});
    try bw.flush();
}

test "greeting for cakwe has four words" {
    var buf: [64]u8 = undefined;
    const greeting = try example.formatGreeting(&buf, "cakwe");
    try std.testing.expectEqual(@as(usize, 4), example.countWords(greeting));
}
