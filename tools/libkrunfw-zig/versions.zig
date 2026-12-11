// SPDX-License-Identifier: LGPL-2.1-only
//! Parser for the shared payload pin file.
//!
//! The parser reads one text. The text holds section headers and assignments.
//! A section header has the form `[name]`.
//! An assignment has the form `key = "value"`.
//! Comment lines start with `#` and have no effect.
//! Blank lines have no effect.
//! The parser ignores an unknown section and the keys in that section.
//! The parser ignores an unknown key in a known section.
//! The parser keeps the last value for a duplicate key.
//! The parser rejects a line outside this subset.
//! The parser rejects a file with an empty required value.
//!
//! The pin file has two parsers. One parser lives in this module. One
//! parser lives in the Rust module `src/pinfile.rs`. The parsers accept
//! the same inputs. The parsers reject the same inputs. The defect texts
//! match character for character apart from substituted values. Tests in
//! each layer pin the defect texts. Change the defect texts in all layers
//! at the same time.
//!
//! The parser print holds the full canonical defect text. The diagnostic
//! in `errors.zig` holds a short generic fix text. The driver main prints
//! the diagnostic after the parser print.

const std = @import("std");

const Io = std.Io;
const Allocator = std.mem.Allocator;

/// The payload pins and licenses from the shared pin file.
pub const Versions = struct {
    /// The libkrunfw reference value.
    libkrunfw_ref: []const u8 = "",
    /// The libkrunfw commit value.
    libkrunfw_commit: []const u8 = "",
    /// The libkrunfw license value.
    libkrunfw_license: []const u8 = "",
    /// The guest kernel commit value.
    kernel_commit: []const u8 = "",
    /// The guest kernel archive SHA-256 value.
    kernel_sha256: []const u8 = "",
    /// The guest kernel license value.
    kernel_license: []const u8 = "",
    /// The qemu-user version value.
    qemu_version: []const u8 = "",
    /// The qemu-user amd64 package SHA-256 value.
    qemu_amd64_sha256: []const u8 = "",
    /// The qemu-user arm64 package SHA-256 value.
    qemu_arm64_sha256: []const u8 = "",
    /// The qemu-user license value.
    qemu_license: []const u8 = "",
    /// The gvproxy version value.
    gvproxy_version: []const u8 = "",
    /// The gvproxy linux amd64 SHA-256 value.
    gvproxy_linux_amd64_sha256: []const u8 = "",
    /// The gvproxy linux arm64 SHA-256 value.
    gvproxy_linux_arm64_sha256: []const u8 = "",
    /// The gvproxy darwin SHA-256 value.
    gvproxy_darwin_sha256: []const u8 = "",
    /// The gvproxy windows amd64 SHA-256 value.
    gvproxy_windows_amd64_sha256: []const u8 = "",
    /// The gvproxy windows arm64 SHA-256 value.
    gvproxy_windows_arm64_sha256: []const u8 = "",
    /// The gvproxy license value.
    gvproxy_license: []const u8 = "",
};

/// One section in the shared pin file.
const Section = enum { libkrunfw, kernel, qemu, gvproxy, unknown };

/// Read and parse the shared pin file at `path`.
/// The function returns the file read error when the read fails.
/// The function returns error.InvalidVersionLine for a line outside the subset.
/// The function returns error.MissingVersionValue for an empty required value.
pub fn readVersions(io: Io, arena: Allocator, path: []const u8) !Versions {
    const cwd = std.Io.Dir.cwd();
    const text = cwd.readFileAlloc(io, path, arena, .limited(1 << 20)) catch |err| {
        std.debug.print("The build cannot read the versions file {s}.\n", .{path});
        return err;
    };
    return parseVersionsText(arena, text);
}

/// Parse the shared pin file text.
/// The function reads only the text argument.
/// The function returns slices that reference the text argument.
/// The function writes defect texts with the arena allocator.
/// The function returns error.InvalidVersionLine for a line outside the subset.
/// The function returns error.MissingVersionValue for an empty required value.
pub fn parseVersionsText(arena: Allocator, text: []const u8) !Versions {
    var versions = Versions{};
    var section: ?Section = null;
    var lines = std.mem.splitScalar(u8, text, '\n');
    var line_number: usize = 1;
    while (lines.next()) |raw_line| : (line_number += 1) {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        if (line[0] == '[') {
            const name = sectionName(line) orelse {
                printInvalidLine(arena, line_number);
                return error.InvalidVersionLine;
            };
            section = sectionFromName(name);
            continue;
        }
        const eq_at = std.mem.indexOfScalar(u8, line, '=') orelse {
            printInvalidLine(arena, line_number);
            return error.InvalidVersionLine;
        };
        const key = std.mem.trim(u8, line[0..eq_at], " \t");
        const value_text = std.mem.trim(u8, line[eq_at + 1 ..], " \t");
        const value = quotedValue(value_text) orelse {
            printInvalidLine(arena, line_number);
            return error.InvalidVersionLine;
        };
        if (!validKey(key)) {
            printInvalidLine(arena, line_number);
            return error.InvalidVersionLine;
        }
        const current = section orelse {
            printInvalidLine(arena, line_number);
            return error.InvalidVersionLine;
        };
        assignValue(&versions, current, key, value);
    }
    try requireValue(arena, "libkrunfw.ref", versions.libkrunfw_ref);
    try requireValue(arena, "libkrunfw.commit", versions.libkrunfw_commit);
    try requireValue(arena, "libkrunfw.license", versions.libkrunfw_license);
    try requireValue(arena, "kernel.commit", versions.kernel_commit);
    try requireValue(arena, "kernel.sha256", versions.kernel_sha256);
    try requireValue(arena, "kernel.license", versions.kernel_license);
    try requireValue(arena, "qemu.version", versions.qemu_version);
    try requireValue(arena, "qemu.amd64_sha256", versions.qemu_amd64_sha256);
    try requireValue(arena, "qemu.arm64_sha256", versions.qemu_arm64_sha256);
    try requireValue(arena, "qemu.license", versions.qemu_license);
    try requireValue(arena, "gvproxy.version", versions.gvproxy_version);
    try requireValue(arena, "gvproxy.linux_amd64_sha256", versions.gvproxy_linux_amd64_sha256);
    try requireValue(arena, "gvproxy.linux_arm64_sha256", versions.gvproxy_linux_arm64_sha256);
    try requireValue(arena, "gvproxy.darwin_sha256", versions.gvproxy_darwin_sha256);
    try requireValue(arena, "gvproxy.windows_amd64_sha256", versions.gvproxy_windows_amd64_sha256);
    try requireValue(arena, "gvproxy.windows_arm64_sha256", versions.gvproxy_windows_arm64_sha256);
    try requireValue(arena, "gvproxy.license", versions.gvproxy_license);
    return versions;
}

/// Return the section name from one section header line.
/// The function returns null for a malformed header line.
fn sectionName(line: []const u8) ?[]const u8 {
    if (line.len < 3 or line[line.len - 1] != ']') return null;
    const name = std.mem.trim(u8, line[1 .. line.len - 1], " \t");
    if (name.len == 0) return null;
    if (std.mem.indexOfAny(u8, name, "[]\"") != null) return null;
    return name;
}

/// Return the section for one section name.
/// The function returns unknown for a name outside the subset.
fn sectionFromName(name: []const u8) Section {
    if (std.mem.eql(u8, name, "libkrunfw")) return .libkrunfw;
    if (std.mem.eql(u8, name, "kernel")) return .kernel;
    if (std.mem.eql(u8, name, "qemu")) return .qemu;
    if (std.mem.eql(u8, name, "gvproxy")) return .gvproxy;
    return .unknown;
}

/// Return the unquoted value from one quoted assignment value.
/// The function returns null when the text is not one quoted value.
fn quotedValue(value_text: []const u8) ?[]const u8 {
    if (value_text.len < 2) return null;
    if (value_text[0] != '"' or value_text[value_text.len - 1] != '"') return null;
    const value = value_text[1 .. value_text.len - 1];
    if (std.mem.indexOfScalar(u8, value, '"') != null) return null;
    return value;
}

/// Return true when `key` holds only lowercase letters, digits, and underscores.
/// The first character must be a lowercase letter.
fn validKey(key: []const u8) bool {
    if (key.len == 0) return false;
    if (key[0] < 'a' or key[0] > 'z') return false;
    for (key) |char| {
        const letter = char >= 'a' and char <= 'z';
        const digit = char >= '0' and char <= '9';
        if (!letter and !digit and char != '_') return false;
    }
    return true;
}

/// Write one value into the matching field.
/// The function ignores a key outside the subset for the section.
fn assignValue(versions: *Versions, section: Section, key: []const u8, value: []const u8) void {
    switch (section) {
        .libkrunfw => {
            if (std.mem.eql(u8, key, "ref")) versions.libkrunfw_ref = value;
            if (std.mem.eql(u8, key, "commit")) versions.libkrunfw_commit = value;
            if (std.mem.eql(u8, key, "license")) versions.libkrunfw_license = value;
        },
        .kernel => {
            if (std.mem.eql(u8, key, "commit")) versions.kernel_commit = value;
            if (std.mem.eql(u8, key, "sha256")) versions.kernel_sha256 = value;
            if (std.mem.eql(u8, key, "license")) versions.kernel_license = value;
        },
        .qemu => {
            if (std.mem.eql(u8, key, "version")) versions.qemu_version = value;
            if (std.mem.eql(u8, key, "amd64_sha256")) versions.qemu_amd64_sha256 = value;
            if (std.mem.eql(u8, key, "arm64_sha256")) versions.qemu_arm64_sha256 = value;
            if (std.mem.eql(u8, key, "license")) versions.qemu_license = value;
        },
        .gvproxy => {
            if (std.mem.eql(u8, key, "version")) versions.gvproxy_version = value;
            if (std.mem.eql(u8, key, "linux_amd64_sha256")) versions.gvproxy_linux_amd64_sha256 = value;
            if (std.mem.eql(u8, key, "linux_arm64_sha256")) versions.gvproxy_linux_arm64_sha256 = value;
            if (std.mem.eql(u8, key, "darwin_sha256")) versions.gvproxy_darwin_sha256 = value;
            if (std.mem.eql(u8, key, "windows_amd64_sha256")) versions.gvproxy_windows_amd64_sha256 = value;
            if (std.mem.eql(u8, key, "windows_arm64_sha256")) versions.gvproxy_windows_arm64_sha256 = value;
            if (std.mem.eql(u8, key, "license")) versions.gvproxy_license = value;
        },
        .unknown => {},
    }
}

/// Return an error when `value` is empty.
/// The function prints the canonical defect text for the dotted value name.
fn requireValue(arena: Allocator, name: []const u8, value: []const u8) !void {
    if (value.len == 0) {
        printMissingValue(arena, name);
        return error.MissingVersionValue;
    }
}

/// Write the canonical invalid line defect text.
/// The text states one problem and one fix.
fn printInvalidLine(arena: Allocator, line_number: usize) void {
    const message = invalidLineMessage(arena, line_number) catch return;
    std.debug.print("{s}\n", .{message});
}

/// Write the canonical missing value defect text.
/// The text states one problem and one fix.
fn printMissingValue(arena: Allocator, name: []const u8) void {
    const message = missingValueMessage(arena, name) catch return;
    std.debug.print("{s}\n", .{message});
}

/// Return the canonical invalid line defect text for one line number.
/// The caller owns the returned slice.
fn invalidLineMessage(arena: Allocator, line_number: usize) ![]const u8 {
    return std.fmt.allocPrint(arena, "`versions.toml` line `{d}` is not a valid assignment. Write the line as a section header or a quoted `key = \"value\"` assignment.", .{line_number});
}

/// Return the canonical missing value defect text for one value name.
/// The caller owns the returned slice.
fn missingValueMessage(arena: Allocator, name: []const u8) ![]const u8 {
    return std.fmt.allocPrint(arena, "`versions.toml` has no `{s}` value. Add the `{s}` value to the file.", .{ name, name });
}

const valid_file =
    \\[libkrunfw]
    \\ref = "v6.0.0"
    \\commit = "0197bbc420fdeed30831065ee83bc7450e23db03"
    \\license = "LGPL-2.1-only"
    \\[kernel]
    \\commit = "7da3f420c2531f5e6ef2d81e4a9ba65112c2feea"
    \\sha256 = "3d87857ee9cb95bd621ee4a9f67486ecbf9eb13531cbf3ce1666bc56b420e74a"
    \\license = "GPL-2.0-only"
    \\[qemu]
    \\version = "7.2+dfsg-7+deb12u18+b3"
    \\amd64_sha256 = "c3e3ba2bd87f8c5b9a5da5ef21b5a3b82d7c63b89dd448d9ddaa4eabc5b6e402"
    \\arm64_sha256 = "e420c417c12b42ca774795b62888d5388da0e08c1ef263dea1490e5ce4e32a0b"
    \\license = "GPL-2.0 family"
    \\[gvproxy]
    \\version = "0.9.1"
    \\linux_amd64_sha256 = "57130c0ca7f7d26e6980a8065afb097b7081bda81f866c87357b3eb614b8b4e3"
    \\linux_arm64_sha256 = "f5aa87a85f24d644b9533db705d874409d4ac4729e3d28e9f3c17928ab816300"
    \\darwin_sha256 = "25d14c07b1aa04a99ceca014be7fb723be045a8884320b59e5b14dbe58e1eff3"
    \\windows_amd64_sha256 = "67d39fd25bb883814c4d0e6d914d717e3795719a08818c516391f032a2d171dc"
    \\windows_arm64_sha256 = "cda8091bc4698510af3b094eb9c88bec100f2018b326140e2efab31d3e90360f"
    \\license = "Apache-2.0"
    \\
;

test "parseVersionsText accepts a valid file" {
    const versions = try parseVersionsText(std.testing.allocator, valid_file);
    try std.testing.expectEqualStrings("v6.0.0", versions.libkrunfw_ref);
    try std.testing.expectEqualStrings("0197bbc420fdeed30831065ee83bc7450e23db03", versions.libkrunfw_commit);
    try std.testing.expectEqualStrings("7da3f420c2531f5e6ef2d81e4a9ba65112c2feea", versions.kernel_commit);
    try std.testing.expectEqualStrings("GPL-2.0 family", versions.qemu_license);
    try std.testing.expectEqualStrings("0.9.1", versions.gvproxy_version);
}

test "parseVersionsText rejects a missing key" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const text =
        \\[libkrunfw]
        \\ref = "v6.0.0"
        \\
    ;
    try std.testing.expectError(error.MissingVersionValue, parseVersionsText(arena_state.allocator(), text));
}

test "parseVersionsText rejects a malformed line" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const text =
        \\[libkrunfw]
        \\ref = v6.0.0
        \\
    ;
    try std.testing.expectError(error.InvalidVersionLine, parseVersionsText(arena_state.allocator(), text));
}

test "parseVersionsText ignores an unknown section" {
    const text = valid_file ++ "[unknown]\nfoo = \"bar\"\n";
    const versions = try parseVersionsText(std.testing.allocator, text);
    try std.testing.expectEqualStrings("v6.0.0", versions.libkrunfw_ref);
}

test "parseVersionsText ignores an unknown key" {
    const text = std.mem.replaceOwned(u8, std.testing.allocator, valid_file, "ref = \"v6.0.0\"", "ref = \"v6.0.0\"\nextra = \"x\"") catch unreachable;
    defer std.testing.allocator.free(text);
    const versions = try parseVersionsText(std.testing.allocator, text);
    try std.testing.expectEqualStrings("v6.0.0", versions.libkrunfw_ref);
}

test "missing value message matches the canonical wording" {
    const message = try missingValueMessage(std.testing.allocator, "kernel.sha256");
    defer std.testing.allocator.free(message);
    try std.testing.expectEqualStrings("`versions.toml` has no `kernel.sha256` value. Add the `kernel.sha256` value to the file.", message);
}

test "invalid line message matches the canonical wording" {
    const message = try invalidLineMessage(std.testing.allocator, 2);
    defer std.testing.allocator.free(message);
    try std.testing.expectEqualStrings("`versions.toml` line `2` is not a valid assignment. Write the line as a section header or a quoted `key = \"value\"` assignment.", message);
}
