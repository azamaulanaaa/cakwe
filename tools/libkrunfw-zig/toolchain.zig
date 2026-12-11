// SPDX-License-Identifier: LGPL-2.1-only
//! Kbuild toolchain dispatcher for the libkrunfw Zig build.
//!
//! Kbuild invokes `CC`, `LD`, `AR`, `NM`, `OBJCOPY`, `OBJDUMP`, `READELF`,
//! and `STRIP` as ordinary programs. This module is compiled once and
//! exposed under eight names (`zig-cc`, `zig-ld`, `zig-ar`, `zig-nm`,
//! `zig-objcopy`, `zig-objdump`, `zig-readelf`, `zig-strip`). It selects
//! the role from `argv[0]` and forwards to Zig, or handles the binutils
//! roles itself: Zig has no `nm`/`readelf`/`strip` subcommands, and its
//! `objcopy` lacks `--remove-section` and `--dump-section`, so the kernel
//! build would otherwise still need a cross binutils package.
//!
//! The `cc` role carries the kernel-specific flag translation. Zig is stricter
//! than GCC and Clang, and a few Kbuild flags also change header resolution.
//! Each special case below exists because the kernel build failed without it.

const std = @import("std");

const nm_mod = @import("nm.zig");
const objcopy_mod = @import("objcopy.zig");
const objdump_mod = @import("objdump.zig");
const readelf_mod = @import("readelf.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;

const Role = enum { cc, ld, ar, nm, objcopy, objdump, readelf, strip };

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    const arena = init.arena.allocator();
    const env = init.environ_map;

    const args = try init.minimal.args.toSlice(arena);
    if (args.len == 0) return error.MissingProgramName;

    const role = roleOf(args[0]) orelse {
        std.debug.print("The toolchain name is not a known role: {s}\n", .{args[0]});
        return error.UnknownToolchainRole;
    };
    const zig = env.get("ZIG") orelse "zig";

    switch (role) {
        .cc => try runCc(io, gpa, arena, env, zig, args[1..]),
        .ld => try replaceWith(io, arena, zig, &.{"ld.lld"}, args[1..]),
        .ar => try replaceWith(io, arena, zig, &.{"ar"}, args[1..]),
        // The binutils roles allocate through the arena: they build many
        // temporary strings and never free them; the arena releases all
        // memory at process exit.
        .nm => try nm_mod.runNm(io, arena, arena, args[1..]),
        .objcopy => try objcopy_mod.runObjcopy(io, arena, arena, args[1..], false),
        .objdump => try objdump_mod.runObjdump(io, arena, arena, env, zig, args[1..]),
        .readelf => try readelf_mod.runReadelf(io, arena, args[1..]),
        .strip => try objcopy_mod.runObjcopy(io, arena, arena, args[1..], true),
    }
}

fn roleOf(program: []const u8) ?Role {
    const name = std.fs.path.basename(program);
    if (std.mem.endsWith(u8, name, "-nm") or std.mem.eql(u8, name, "nm")) return .nm;
    if (std.mem.endsWith(u8, name, "objcopy")) return .objcopy;
    if (std.mem.endsWith(u8, name, "objdump")) return .objdump;
    if (std.mem.endsWith(u8, name, "readelf")) return .readelf;
    if (std.mem.endsWith(u8, name, "strip")) return .strip;
    if (std.mem.endsWith(u8, name, "cc")) return .cc;
    if (std.mem.endsWith(u8, name, "ld")) return .ld;
    if (std.mem.endsWith(u8, name, "ar")) return .ar;
    return null;
}

fn replaceWith(
    io: Io,
    arena: Allocator,
    zig: []const u8,
    prefix: []const []const u8,
    args: []const [:0]const u8,
) !void {
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(arena);
    try argv.append(arena, zig);
    try argv.appendSlice(arena, prefix);
    for (args) |arg| try argv.append(arena, arg);
    return std.process.replace(io, .{ .argv = argv.items });
}

fn runCc(
    io: Io,
    gpa: Allocator,
    arena: Allocator,
    env: *const std.process.Environ.Map,
    zig: []const u8,
    raw_args: []const [:0]const u8,
) !void {
    var target: []const u8 = env.get("ZIG_CC_TARGET") orelse "x86_64-linux-musl";
    const include_dir: ?[]const u8 = env.get("ZIG_CC_INCLUDE");

    // Kbuild detects flag support by compiling /dev/null. Translate nothing
    // there: a probe must see the real Zig answer, or Kbuild records support
    // for flags this wrapper later rewrites.
    if (isProbe(raw_args)) {
        return runProbe(io, gpa, target, zig, raw_args);
    }

    var depfile: []const u8 = "";
    var out: []const u8 = "";
    var srcs: std.ArrayList([]const u8) = .empty;
    defer srcs.deinit(gpa);
    var args: std.ArrayList([]const u8) = .empty;
    defer args.deinit(gpa);

    var sanitize_requested = false;
    var compile_only = false;
    var preprocess = false;
    var assembly_only = false;
    var mcpu_seen = false;

    var i: usize = 0;
    while (i < raw_args.len) : (i += 1) {
        const a: []const u8 = raw_args[i];

        if (std.mem.startsWith(u8, a, "-Wp,-MMD,")) {
            depfile = a["-Wp,-MMD,".len..];
        } else if (std.mem.startsWith(u8, a, "-Wp,-MD,")) {
            depfile = a["-Wp,-MD,".len..];
        } else if (std.mem.eql(u8, a, "--target=arm-linux-gnueabi")) {
            target = "arm-linux-musl";
        } else if (std.mem.eql(u8, a, "--target=arm-linux-gnueabihf")) {
            target = "arm-linux-musleabihf";
        } else if (std.mem.startsWith(u8, a, "--target=")) {
            // Kbuild supplies its own Clang-style target. The driver chooses.
        } else if (std.mem.startsWith(u8, a, "-fpatchable-function-entry=")) {
            // Zig cannot parse the N,M form. The MVP image boots without padding.
        } else if (std.mem.eql(u8, a, "-mtune=generic")) {
            // Zig rejects "generic" as a CPU name; the default tuning is fine.
        } else if (std.mem.startsWith(u8, a, "-mtune=")) {
            try args.append(gpa, a);
        } else if (std.mem.eql(u8, a, "-march=x86-64")) {
            try args.append(gpa, "-march=x86_64");
        } else if (std.mem.startsWith(u8, a, "-march=arm")) {
            if (isAarch64(target)) {
                try args.append(gpa, try marchToCpu(arena, a));
                mcpu_seen = true;
            }
        } else if (std.mem.startsWith(u8, a, "-mcpu=")) {
            if (isAarch64(target)) {
                try args.append(gpa, try std.fmt.allocPrint(
                    arena,
                    "{s}+el2vmsa+el3",
                    .{a},
                ));
            } else {
                try args.append(gpa, a);
            }
            mcpu_seen = true;
        } else if (std.mem.eql(u8, a, "-Werror=unused-command-line-argument") or
            std.mem.eql(u8, a, "-Wunused-command-line-argument") or
            std.mem.eql(u8, a, "-Werror=unknown-warning-option") or
            std.mem.eql(u8, a, "-Werror=ignored-optimization-argument") or
            std.mem.eql(u8, a, "-Werror=option-ignored"))
        {
            // Kbuild promotes driver warnings to errors. Zig differs enough
            // that these flags reject otherwise valid commands.
        } else if (std.mem.eql(u8, a, "-fintegrated-as")) {
            // Zig accepts this flag but changes header handling, which drops
            // the kernel integer typedefs. The integrated assembler is default.
        } else if (std.mem.eql(u8, a, "-isystem")) {
            i += 1;
            if (i == raw_args.len) return error.MissingValue;
            // Zig resolves <asm-generic/...> to the uapi copy when the same
            // directory is both -I and -isystem. `-I include` already follows.
            if (!isKernelInclude(raw_args[i])) {
                try args.append(gpa, a);
                try args.append(gpa, raw_args[i]);
            }
        } else if (std.mem.eql(u8, a, "-m16")) {
            try args.append(gpa, a);
            if (std.mem.startsWith(u8, target, "x86")) target = "x86-linux-musl";
        } else if (std.mem.eql(u8, a, "-m32")) {
            if (std.mem.startsWith(u8, target, "x86")) target = "x86-linux-musl";
        } else if (std.mem.eql(u8, a, "-m64")) {
            if (std.mem.startsWith(u8, target, "x86")) target = "x86_64-linux-musl";
        } else if (std.mem.startsWith(u8, a, "-fsanitize=") or
            std.mem.startsWith(u8, a, "-fno-sanitize="))
        {
            sanitize_requested = true;
            try args.append(gpa, a);
        } else if (std.mem.eql(u8, a, "-c")) {
            compile_only = true;
        } else if (std.mem.eql(u8, a, "-E")) {
            preprocess = true;
            try args.append(gpa, a);
        } else if (std.mem.eql(u8, a, "-S")) {
            assembly_only = true;
            try args.append(gpa, a);
        } else if (std.mem.eql(u8, a, "-fsyntax-only")) {
            try args.append(gpa, a);
        } else if (std.mem.eql(u8, a, "-o")) {
            i += 1;
            if (i == raw_args.len) return error.MissingValue;
            out = raw_args[i];
            try args.append(gpa, a);
            try args.append(gpa, raw_args[i]);
        } else if (isSource(a)) {
            try srcs.append(gpa, a);
            try args.append(gpa, a);
        } else {
            try args.append(gpa, a);
        }
    }

    // Zig enables UBSAN by default at -O0. The kernel builds a few files at
    // -O0; without this, vmlinux has undefined __ubsan_handle_* references.
    if (!sanitize_requested) {
        try args.append(gpa, "-fno-sanitize=undefined");
    }
    if (compile_only and !preprocess and !assembly_only) {
        try args.append(gpa, "-c");
    }
    try args.append(gpa, "-Wno-unused-command-line-argument");

    // Zig's baseline aarch64 target does not enable EL2/EL3 system registers or
    // the SMCCC `smc` instruction. Kernel head code and smccc-call.S need both.
    if (isAarch64(target) and !mcpu_seen) {
        try args.append(gpa, "-mcpu=baseline+el2vmsa+el3");
    }

    // Keep Zig's arm_neon.h on the kernel integer typedefs, not musl's.
    if (include_dir) |dir| {
        try args.insert(gpa, 0, dir);
        try args.insert(gpa, 0, "-I");
    }

    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(gpa);
    try argv.appendSlice(gpa, &.{ zig, "cc", "-target", target });
    try argv.appendSlice(gpa, args.items);

    var child = try std.process.spawn(io, .{ .argv = argv.items });
    const term = try child.wait(io);

    // Kbuild's fixdep needs a dep file even when a compile is expected to fail.
    if (depfile.len != 0 and out.len != 0) {
        var text: std.ArrayList(u8) = .empty;
        defer text.deinit(gpa);
        try text.appendSlice(gpa, out);
        try text.append(gpa, ':');
        for (srcs.items) |src| {
            try text.append(gpa, ' ');
            try text.appendSlice(gpa, src);
        }
        try text.append(gpa, '\n');
        const file = try std.Io.Dir.cwd().createFile(io, depfile, .{});
        defer file.close(io);
        try file.writeStreamingAll(io, text.items);
    }

    switch (term) {
        .exited => |code| std.process.exit(code),
        .signal => |sig| {
            std.debug.print("zig cc terminated by signal {t}\n", .{sig});
            std.process.exit(1);
        },
        else => {
            std.debug.print("zig cc terminated unexpectedly\n", .{});
            std.process.exit(1);
        },
    }
}

fn isProbe(raw_args: []const [:0]const u8) bool {
    for (raw_args) |arg| {
        if (std.mem.eql(u8, arg, "/dev/null")) return true;
    }
    return false;
}

fn runProbe(
    io: Io,
    gpa: Allocator,
    target: []const u8,
    zig: []const u8,
    raw_args: []const [:0]const u8,
) !void {
    // Probes can target the 32-bit compat vDSO or the arm32 compat build.
    // Keep the target selection consistent with a real compile, but forward
    // every other flag untouched.
    var probe_target = target;
    for (raw_args) |arg| {
        if ((std.mem.eql(u8, arg, "-m16") or std.mem.eql(u8, arg, "-m32")) and
            std.mem.startsWith(u8, probe_target, "x86"))
        {
            probe_target = "x86-linux-musl";
        } else if (std.mem.eql(u8, arg, "-m64") and
            std.mem.startsWith(u8, probe_target, "x86"))
        {
            probe_target = "x86_64-linux-musl";
        } else if (std.mem.eql(u8, arg, "--target=arm-linux-gnueabi")) {
            probe_target = "arm-linux-musl";
        } else if (std.mem.eql(u8, arg, "--target=arm-linux-gnueabihf")) {
            probe_target = "arm-linux-musleabihf";
        }
    }

    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(gpa);
    try argv.appendSlice(gpa, &.{ zig, "cc", "-target", probe_target });
    for (raw_args) |arg| {
        // The wrapper owns the target. Keep every other flag untouched so the
        // probe sees Zig's real answer.
        if (std.mem.startsWith(u8, arg, "--target=")) continue;
        try argv.append(gpa, arg);
    }

    var child = try std.process.spawn(io, .{ .argv = argv.items });
    const term = try child.wait(io);
    switch (term) {
        .exited => |code| std.process.exit(code),
        .signal => |sig| {
            std.debug.print("zig cc probe terminated by signal {t}\n", .{sig});
            std.process.exit(1);
        },
        else => std.process.exit(1),
    }
}

fn marchToCpu(arena: Allocator, arg: []const u8) ![]const u8 {
    const spec = arg["-march=".len..];
    const plus = std.mem.indexOfScalar(u8, spec, '+');
    const base = if (plus) |index| spec[0..index] else spec;
    const features = if (plus) |index| spec[index..] else "";

    var level: []const u8 = "";
    if (std.mem.startsWith(u8, base, "armv8.") or std.mem.startsWith(u8, base, "armv9.")) {
        const prefix_len: usize = if (std.mem.startsWith(u8, base, "armv8.")) "armv8.".len else "armv9.".len;
        const major: []const u8 = if (std.mem.startsWith(u8, base, "armv8.")) "8" else "9";
        const rest = base[prefix_len..];
        if (std.mem.indexOfScalar(u8, rest, '-')) |dash| {
            const minor = rest[0..dash];
            level = try std.fmt.allocPrint(arena, "+v{s}_{s}a", .{ major, minor });
        }
    }

    return std.fmt.allocPrint(
        arena,
        "-mcpu=generic{s}{s}+el2vmsa+el3",
        .{ level, features },
    );
}

fn isKernelInclude(path: []const u8) bool {
    var trimmed = path;
    while (trimmed.len > 0 and (trimmed[trimmed.len - 1] == '/' or trimmed[trimmed.len - 1] == '\\')) {
        trimmed = trimmed[0 .. trimmed.len - 1];
    }
    if (std.mem.eql(u8, trimmed, "include")) return true;
    return std.mem.endsWith(u8, trimmed, "/include") or
        std.mem.endsWith(u8, trimmed, "\\include");
}

fn isAarch64(target: []const u8) bool {
    return std.mem.startsWith(u8, target, "aarch64");
}

fn isSource(arg: []const u8) bool {
    return std.mem.endsWith(u8, arg, ".c") or
        std.mem.endsWith(u8, arg, ".S") or
        std.mem.endsWith(u8, arg, ".s");
}
