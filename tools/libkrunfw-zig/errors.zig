// SPDX-License-Identifier: LGPL-2.1-only
//! Error codes for the libkrunfw Zig driver.
//!
//! Each message is one or two short sentences. The message uses active voice
//! and a simple tense. The error name comes from the Zig error tag.

pub const Diagnostic = struct {
    code: []const u8,
    message: []const u8,
};

pub fn get(err: anyerror) ?Diagnostic {
    return switch (err) {
        error.UnsupportedZigVersion => .{
            .code = "CAKWE-E002",
            .message = "The build needs Zig 0.17.x.",
        },
        error.MissingTool => .{
            .code = "CAKWE-E003",
            .message = "The build cannot find a required tool.",
        },
        error.UnknownTarget => .{
            .code = "CAKWE-E004",
            .message = "The driver does not know the target name.",
        },
        error.UnknownArgument => .{
            .code = "CAKWE-E005",
            .message = "The driver does not know an argument on the command line.",
        },
        error.MissingValue => .{
            .code = "CAKWE-E006",
            .message = "An option has no value.",
        },
        error.InvalidLibkrunfwDir => .{
            .code = "CAKWE-E007",
            .message = "LIBKRUNFW_DIR has no Makefile.",
        },
        error.LibkrunfwCommitMismatch => .{
            .code = "CAKWE-E008",
            .message = "The libkrunfw checkout does not match the pinned commit.",
        },
        error.KernelChecksumMismatch => .{
            .code = "CAKWE-E009",
            .message = "The kernel tarball does not match the pinned SHA-256 value.",
        },
        error.CommandFailed => .{
            .code = "CAKWE-E010",
            .message = "A build command failed.",
        },
        error.InvalidNumber => .{
            .code = "CAKWE-E011",
            .message = "The driver cannot read a numeric option.",
        },
        error.DriverDirNotFound => .{
            .code = "CAKWE-E012",
            .message = "The driver sources are not found. Pass --driver-dir.",
        },
        error.DuplicateChange => .{
            .code = "CAKWE-E013",
            .message = "The config change list repeats a symbol.",
        },
        error.ConfigVerificationFailed => .{
            .code = "CAKWE-E014",
            .message = "A requested kernel config symbol did not survive configuration.",
        },
        error.InvalidVersionLine => .{
            .code = "CAKWE-E015",
            .message = "Write the line as a section header or a quoted `key = \"value\"` assignment.",
        },
        error.MissingVersionValue => .{
            .code = "CAKWE-E016",
            .message = "Add the missing value to the versions file.",
        },
        error.MissingKernelVersion => .{
            .code = "CAKWE-E017",
            .message = "The build cannot read the guest kernel version. Run the Zig driver build again.",
        },
        else => null,
    };
}
