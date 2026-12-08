//! Greeting helpers for the cakwe Zig example.
//!
//! The executable in `main.zig` imports this file. `zig build docs`
//! generates documentation from the `///` comments in this file.

const std = @import("std");

/// Format a greeting for `name` into `buf` and return the written slice.
///
/// Returns `error.NoSpaceLeft` when `buf` is too small for the greeting.
/// The returned slice borrows `buf`, so it stays valid only while `buf`
/// stays alive.
pub fn formatGreeting(buf: []u8, name: []const u8) error{NoSpaceLeft}![]const u8 {
    return std.fmt.bufPrint(buf, "Hello, {s} from Zig!", .{name});
}

/// Count the words in `text`.
///
/// Words are maximal runs of ASCII letters and digits. Every other byte
/// (spaces, punctuation, newlines) separates words, so `"a, b!"` has two
/// words and `"0.14.1"` has three.
pub fn countWords(text: []const u8) usize {
    var count: usize = 0;
    var in_word = false;
    for (text) |byte| {
        if (isWordByte(byte)) {
            if (!in_word) {
                count += 1;
                in_word = true;
            }
        } else {
            in_word = false;
        }
    }
    return count;
}

/// Return `true` when `byte` can be part of a word.
fn isWordByte(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte);
}

test "formatGreeting writes the greeting" {
    var buf: [64]u8 = undefined;
    const greeting = try formatGreeting(&buf, "cakwe");
    try std.testing.expectEqualStrings("Hello, cakwe from Zig!", greeting);
}

test "formatGreeting fails when the buffer is too small" {
    var buf: [4]u8 = undefined;
    try std.testing.expectError(error.NoSpaceLeft, formatGreeting(&buf, "cakwe"));
}

test "countWords counts runs of letters and digits" {
    try std.testing.expectEqual(@as(usize, 0), countWords(""));
    try std.testing.expectEqual(@as(usize, 1), countWords("zig"));
    try std.testing.expectEqual(@as(usize, 3), countWords("hello from zig"));
    try std.testing.expectEqual(@as(usize, 5), countWords("zig 0.14.1 rocks!"));
}
