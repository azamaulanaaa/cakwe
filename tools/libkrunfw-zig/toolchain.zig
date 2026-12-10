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
        .nm => try runNm(io, arena, arena, args[1..]),
        .objcopy => try runObjcopy(io, arena, arena, args[1..], false),
        .objdump => try runObjdump(io, arena, arena, env, zig, args[1..]),
        .readelf => try runReadelf(io, arena, args[1..]),
        .strip => try runObjcopy(io, arena, arena, args[1..], true),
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

// ---------------------------------------------------------------------------
// Binutils roles (nm, readelf, objcopy, objdump, strip)
//
// Kbuild needs only a small surface of these tools: symbol listing for
// kallsyms/vDSO offsets/export symbols, section extraction and stripping
// for the kernel image, and relocation/note dumps for the vDSO checks.
// Implement that surface directly over ELF64 files; anything outside it
// fails loudly instead of silently producing a wrong kernel.
// ---------------------------------------------------------------------------

const SHT_NULL = 0;
const SHT_PROGBITS = 1;
const SHT_SYMTAB = 2;
const SHT_STRTAB = 3;
const SHT_RELA = 4;
const SHT_NOBITS = 8;
const SHT_REL = 9;
const SHT_DYNSYM = 11;
const SHT_NOTE = 7;

const SHF_WRITE = 0x1;
const SHF_ALLOC = 0x2;
const SHF_EXECINSTR = 0x4;

const STB_LOCAL = 0;
const STB_WEAK = 2;
const STT_SECTION = 3;
const STT_FILE = 4;
const STT_GNU_IFUNC = 10;

const SHN_UNDEF = 0;
const SHN_ABS = 0xfff1;
const SHN_COMMON = 0xfff2;

const ElfSection = struct {
    index: usize = 0,
    name_off: u32 = 0,
    typ: u32 = SHT_NULL,
    flags: u64 = 0,
    addr: u64 = 0,
    offset: u64 = 0,
    size: u64 = 0,
    link: u32 = 0,
    info: u32 = 0,
    addralign: u64 = 0,
    entsize: u64 = 0,
    name: []const u8 = "",
};

const Elf = struct {
    data: []const u8,
    endian: std.builtin.Endian,
    typ: u16,
    machine: u16,
    entry: u64,
    phoff: u64,
    phnum: u64,
    phentsize: u64,
    shoff: u64,
    shentsize: u64,
    shstrndx: usize,
    sections: []ElfSection,
};

fn sliceAt(data: []const u8, off: usize, len: usize) ![]const u8 {
    if (off > data.len or len > data.len - off) return error.TruncatedElf;
    return data[off .. off + len];
}

fn ru16(endian: std.builtin.Endian, data: []const u8, off: usize) !u16 {
    const b = try sliceAt(data, off, 2);
    const v: u16 = @as(u16, b[0]) | (@as(u16, b[1]) << 8);
    return if (endian == .little) v else @byteSwap(v);
}

fn ru32(endian: std.builtin.Endian, data: []const u8, off: usize) !u32 {
    const b = try sliceAt(data, off, 4);
    var v: u32 = 0;
    var i: usize = 0;
    while (i < 4) : (i += 1) v |= @as(u32, b[i]) << @intCast(i * 8);
    return if (endian == .little) v else @byteSwap(v);
}

fn ru64(endian: std.builtin.Endian, data: []const u8, off: usize) !u64 {
    const b = try sliceAt(data, off, 8);
    var v: u64 = 0;
    var i: usize = 0;
    while (i < 8) : (i += 1) v |= @as(u64, b[i]) << @intCast(i * 8);
    return if (endian == .little) v else @byteSwap(v);
}

fn cstrAt(data: []const u8, off: usize, limit: usize) []const u8 {
    if (off >= limit or off >= data.len) return "";
    const end = @min(limit, data.len);
    var i = off;
    while (i < end and data[i] != 0) i += 1;
    return data[off..i];
}

fn parseElf(gpa: Allocator, data: []const u8) !Elf {
    if (data.len < 64 or data[0] != 0x7f or data[1] != 'E' or data[2] != 'L' or data[3] != 'F') {
        return error.NotElf;
    }
    if (data[4] != 2) return error.UnsupportedElfClass;
    const endian: std.builtin.Endian = switch (data[5]) {
        1 => .little,
        2 => .big,
        else => return error.UnsupportedElfEndian,
    };
    const e = endian;
    const shoff = try ru64(e, data, 0x28);
    const shentsize = try ru16(e, data, 0x3a);
    var shnum: u64 = try ru16(e, data, 0x3c);
    var shstrndx: usize = try ru16(e, data, 0x3e);

    const sections = blk: {
        if (shoff == 0) break :blk try gpa.alloc(ElfSection, 0);
        if (shnum == 0) {
            // Real count lives in section 0's sh_size.
            shnum = try ru64(e, data, @intCast(shoff + 32));
        }
        if (shstrndx == 0xffff) {
            shstrndx = try ru64(e, data, @intCast(shoff + 40));
        }
        const stride: usize = if (shentsize == 0) 64 else shentsize;
        const list = try gpa.alloc(ElfSection, @intCast(shnum));
        for (list, 0..) |*sec, i| {
            const base: usize = @intCast(shoff + @as(u64, @intCast(i)) * @as(u64, @intCast(stride)));
            sec.index = i;
            sec.name_off = try ru32(e, data, base + 0);
            sec.typ = try ru32(e, data, base + 4);
            sec.flags = try ru64(e, data, base + 8);
            sec.addr = try ru64(e, data, base + 16);
            sec.offset = try ru64(e, data, base + 24);
            sec.size = try ru64(e, data, base + 32);
            sec.link = try ru32(e, data, base + 40);
            sec.info = try ru32(e, data, base + 44);
            sec.addralign = try ru64(e, data, base + 48);
            sec.entsize = try ru64(e, data, base + 56);
        }
        break :blk list;
    };

    if (shstrndx < sections.len) {
        const strsec = sections[shstrndx];
        const limit: usize = @intCast(@min(strsec.offset + strsec.size, @as(u64, @intCast(data.len))));
        for (sections) |*sec| {
            sec.name = cstrAt(data, @as(usize, @intCast(strsec.offset)) + sec.name_off, limit);
        }
    }

    return .{
        .data = data,
        .endian = e,
        .typ = try ru16(e, data, 16),
        .machine = try ru16(e, data, 18),
        .entry = try ru64(e, data, 24),
        .phoff = try ru64(e, data, 32),
        .phnum = try ru16(e, data, 56),
        .phentsize = try ru16(e, data, 54),
        .shoff = shoff,
        .shentsize = shentsize,
        .shstrndx = shstrndx,
        .sections = sections,
    };
}

fn sectionBytes(elf: *const Elf, sec: *const ElfSection) ![]const u8 {
    if (sec.typ == SHT_NOBITS) return "";
    return sliceAt(elf.data, @intCast(sec.offset), @intCast(sec.size));
}

const ElfSym = struct {
    name: []const u8 = "",
    name_off: u32 = 0,
    info: u8 = 0,
    shndx: u16 = 0,
    value: u64 = 0,
    size: u64 = 0,
    file_offset: usize = 0,
};

fn parseSymbols(gpa: Allocator, elf: *const Elf, sec: *const ElfSection) ![]ElfSym {
    const entsize: usize = if (sec.entsize == 0) 24 else @intCast(sec.entsize);
    if (entsize < 24) return error.BadSymtab;
    const count: usize = @intCast(sec.size / entsize);
    const syms = try gpa.alloc(ElfSym, count);
    var strtab: []const u8 = "";
    if (sec.link < elf.sections.len) {
        strtab = try sectionBytes(elf, &elf.sections[sec.link]);
    }
    for (syms, 0..) |*sym, i| {
        const base: usize = @as(usize, @intCast(sec.offset)) + i * entsize;
        sym.file_offset = base;
        sym.name_off = try ru32(elf.endian, elf.data, base + 0);
        sym.info = elf.data[base + 4];
        sym.shndx = try ru16(elf.endian, elf.data, base + 6);
        sym.value = try ru64(elf.endian, elf.data, base + 8);
        sym.size = try ru64(elf.endian, elf.data, base + 16);
        sym.name = cstrAt(strtab, sym.name_off, strtab.len);
    }
    return syms;
}

fn symbolLetter(elf: *const Elf, sym: *const ElfSym) u8 {
    const bind = sym.info >> 4;
    const typ = sym.info & 0xf;
    if (sym.shndx == SHN_UNDEF) {
        return if (bind == STB_WEAK) 'w' else 'U';
    }
    if (sym.shndx == SHN_ABS) return 'A';
    if (sym.shndx == SHN_COMMON) return 'C';
    if (typ == STT_GNU_IFUNC) return 'I';
    var letter: u8 = 'N';
    if (sym.shndx < elf.sections.len) {
        const sec = &elf.sections[sym.shndx];
        letter = if (sec.flags & SHF_EXECINSTR != 0)
            'T'
        else if (sec.typ == SHT_NOBITS)
            'B'
        else if (sec.flags & SHF_WRITE != 0)
            'D'
        else
            'R';
    }
    if (bind == STB_WEAK) return if (letter == 'T') 'W' else 'V';
    if (bind == STB_LOCAL) return std.ascii.toLower(letter);
    return letter;
}

fn wildcardMatch(pattern: []const u8, text: []const u8) bool {
    var p: usize = 0;
    var t: usize = 0;
    var star_p: usize = std.math.maxInt(usize);
    var star_t: usize = 0;
    while (t < text.len) {
        if (p < pattern.len and pattern[p] == '*') {
            star_p = p;
            star_t = t;
            p += 1;
        } else if (p < pattern.len and pattern[p] == text[t]) {
            p += 1;
            t += 1;
        } else if (star_p != std.math.maxInt(usize)) {
            p = star_p + 1;
            star_t += 1;
            t = star_t;
        } else {
            return false;
        }
    }
    while (p < pattern.len and pattern[p] == '*') p += 1;
    return p == pattern.len;
}

fn writeStdout(io: Io, bytes: []const u8) !void {
    try std.Io.File.stdout().writeStreamingAll(io, bytes);
}

const NmEntry = struct {
    value: u64,
    size: u64,
    letter: u8,
    name: []const u8,
    undef: bool,
};

const NmOpts = struct {
    numeric_sort: bool = false,
    no_sort: bool = false,
    print_size: bool = false,
    undef_only: bool = false,
    defined_only: bool = false,
    extern_only: bool = false,
    debug_syms: bool = false,
};

fn nmLess(ctx: NmOpts, a: NmEntry, b: NmEntry) bool {
    if (ctx.numeric_sort) {
        if (a.value != b.value) return a.value < b.value;
        return std.mem.order(u8, a.name, b.name) == .lt;
    }
    const ord = std.mem.order(u8, a.name, b.name);
    if (ord != .eq) return ord == .lt;
    return a.value < b.value;
}

fn collectNmEntries(gpa: Allocator, elf: *const Elf, opts: NmOpts) ![]NmEntry {
    var entries: std.ArrayList(NmEntry) = .empty;
    defer entries.deinit(gpa);
    // Prefer the full symbol table; fall back to the dynamic one.
    var chosen: ?usize = null;
    for (elf.sections, 0..) |*sec, i| {
        if (sec.typ == SHT_SYMTAB) chosen = i;
    }
    if (chosen == null) {
        for (elf.sections, 0..) |*sec, i| {
            if (sec.typ == SHT_DYNSYM) chosen = i;
        }
    }
    const sec_index = chosen orelse return try entries.toOwnedSlice(gpa);
    const syms = try parseSymbols(gpa, elf, &elf.sections[sec_index]);
    for (syms) |*sym| {
        const typ = sym.info & 0xf;
        const bind = sym.info >> 4;
        if (!opts.debug_syms and (typ == STT_SECTION or typ == STT_FILE)) continue;
        if (!opts.debug_syms and sym.name.len == 0) continue;
        // ARM mapping symbols ($x/$d/$t) stay hidden, as with GNU nm.
        if (!opts.debug_syms and sym.name.len > 0 and sym.name[0] == '$') continue;
        const undef = sym.shndx == SHN_UNDEF;
        if (opts.undef_only and !undef) continue;
        if (opts.defined_only and undef) continue;
        if (opts.extern_only and bind == STB_LOCAL) continue;
        try entries.append(gpa, .{
            .value = sym.value,
            .size = sym.size,
            .letter = symbolLetter(elf, sym),
            .name = sym.name,
            .undef = undef,
        });
    }
    return try entries.toOwnedSlice(gpa);
}

fn appendNmEntries(io: Io, gpa: Allocator, out: *std.ArrayList(u8), entries: []NmEntry, opts: NmOpts) !void {
    _ = io;
    if (!opts.no_sort) std.mem.sort(NmEntry, entries, opts, nmLess);
    for (entries) |e| {
        const line = if (opts.print_size) blk: {
            if (e.undef) {
                break :blk try std.fmt.allocPrint(gpa, "{s:>16} {s:>16} {c} {s}\n", .{ "", "", e.letter, e.name });
            }
            break :blk try std.fmt.allocPrint(gpa, "{x:0>16} {x:0>16} {c} {s}\n", .{ e.value, e.size, e.letter, e.name });
        } else blk: {
            if (e.undef) {
                break :blk try std.fmt.allocPrint(gpa, "{s:>16} {c} {s}\n", .{ "", e.letter, e.name });
            }
            break :blk try std.fmt.allocPrint(gpa, "{x:0>16} {c} {s}\n", .{ e.value, e.letter, e.name });
        };
        try out.appendSlice(gpa, line);
    }
}

fn parseArDecimal(field: []const u8) usize {
    var v: usize = 0;
    for (field) |c| {
        if (c < '0' or c > '9') break;
        v = v * 10 + (c - '0');
    }
    return v;
}

fn appendArchiveNm(io: Io, gpa: Allocator, arena: Allocator, out: *std.ArrayList(u8), data: []const u8, opts: NmOpts, thin: bool) !void {
    _ = arena;
    var longnames: []const u8 = "";
    var pos: usize = 8;
    while (pos + 60 <= data.len) {
        const hdr = data[pos .. pos + 60];
        if (!std.mem.eql(u8, hdr[58..60], "`\n")) break;
        const size = parseArDecimal(hdr[48..58]);
        const body_start = pos + 60;
        var raw_end: usize = 16;
        while (raw_end > 0 and hdr[raw_end - 1] == ' ') raw_end -= 1;
        const raw_name = hdr[0..raw_end];
        var name: []const u8 = raw_name;
        var body: []const u8 = "";
        if (std.mem.startsWith(u8, raw_name, "#1/")) {
            const nlen = parseArDecimal(raw_name[3..]);
            name = data[body_start .. body_start + nlen];
            body = data[body_start + nlen .. body_start + size];
        } else {
            body = data[body_start..@min(body_start + size, data.len)];
            if (std.mem.eql(u8, raw_name, "//")) {
                longnames = body;
                pos = body_start + size + (size % 2);
                continue;
            }
            if (std.mem.eql(u8, raw_name, "/")) {
                pos = body_start + size + (size % 2);
                continue;
            }
            if (raw_name.len > 1 and raw_name[0] == '/') {
                const off = parseArDecimal(raw_name[1..]);
                if (off < longnames.len) {
                    name = cstrAt(longnames, off, longnames.len);
                    // GNU long names end with "/\n".
                    if (std.mem.endsWith(u8, name, "/")) name = name[0 .. name.len - 1];
                }
            } else if (std.mem.endsWith(u8, name, "/")) {
                name = name[0 .. name.len - 1];
            }
        }
        pos = body_start + size + (size % 2);
        if (pos > data.len + 1) break;
        const member_data = if (thin) blk: {
            const f = std.Io.Dir.cwd().readFileAlloc(io, name, gpa, .limited(1 << 31)) catch continue;
            break :blk f;
        } else body;
        const elf = parseElf(gpa, member_data) catch continue;
        const entries = try collectNmEntries(gpa, &elf, opts);
        if (entries.len == 0) continue;
        try out.appendSlice(gpa, try std.fmt.allocPrint(gpa, "\n{s}:\n", .{name}));
        try appendNmEntries(io, gpa, out, entries, opts);
    }
}

fn runNm(io: Io, gpa: Allocator, arena: Allocator, raw_args: []const [:0]const u8) !void {
    var opts = NmOpts{};
    var files: std.ArrayList([]const u8) = .empty;
    defer files.deinit(gpa);
    var i: usize = 0;
    var no_more_flags = false;
    while (i < raw_args.len) : (i += 1) {
        const a: []const u8 = raw_args[i];
        if (!no_more_flags and std.mem.eql(u8, a, "--")) {
            no_more_flags = true;
        } else if (!no_more_flags and std.mem.startsWith(u8, a, "--")) {
            if (std.mem.eql(u8, a, "--numeric-sort")) opts.numeric_sort = true else if (std.mem.eql(u8, a, "--no-sort")) opts.no_sort = true else if (std.mem.eql(u8, a, "--print-size")) opts.print_size = true else if (std.mem.eql(u8, a, "--undefined-only")) opts.undef_only = true else if (std.mem.eql(u8, a, "--defined-only")) opts.defined_only = true else if (std.mem.eql(u8, a, "--extern-only")) opts.extern_only = true else if (std.mem.eql(u8, a, "--debug-syms")) opts.debug_syms = true else if (std.mem.eql(u8, a, "--format=sysv") or std.mem.eql(u8, a, "--format=bsd")) {
                // Output shape is close enough for Kbuild's parsers.
            } else {
                std.debug.print("zig-nm: unsupported option: {s}\n", .{a});
                return error.UnsupportedNmOption;
            }
        } else if (!no_more_flags and a.len > 1 and a[0] == '-') {
            for (a[1..]) |c| {
                switch (c) {
                    'n' => opts.numeric_sort = true,
                    'p' => opts.no_sort = true,
                    'S' => opts.print_size = true,
                    'u' => opts.undef_only = true,
                    'g' => opts.extern_only = true,
                    'a' => opts.debug_syms = true,
                    'd' => {},
                    else => {
                        std.debug.print("zig-nm: unsupported option: -{c}\n", .{c});
                        return error.UnsupportedNmOption;
                    },
                }
            }
        } else {
            try files.append(gpa, a);
        }
    }
    if (!opts.no_sort and !opts.numeric_sort) {
        // GNU nm default is name sort; nmLess with numeric_sort=false does that.
    }
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    for (files.items) |path| {
        const data = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1 << 31));
        defer gpa.free(data);
        if (data.len >= 8 and (std.mem.eql(u8, data[0..8], "!<arch>\n") or std.mem.eql(u8, data[0..8], "!<thin>\n"))) {
            const thin = std.mem.eql(u8, data[0..8], "!<thin>\n");
            try appendArchiveNm(io, gpa, arena, &out, data, opts, thin);
            continue;
        }
        const elf = try parseElf(gpa, data);
        const entries = try collectNmEntries(gpa, &elf, opts);
        try appendNmEntries(io, gpa, &out, entries, opts);
    }
    try writeStdout(io, out.items);
}

fn machineName(machine: u16) []const u8 {
    return switch (machine) {
        3 => "Intel 80386",
        40 => "ARM",
        62 => "Advanced Micro Devices X86-64",
        183 => "AArch64",
        243 => "RISC-V",
        else => "Unknown",
    };
}

fn elfTypeName(typ: u16) []const u8 {
    return switch (typ) {
        0 => "NONE (None)",
        1 => "REL (Relocatable file)",
        2 => "EXEC (Executable file)",
        3 => "DYN (Shared object file)",
        4 => "CORE (Core file)",
        else => "Unknown",
    };
}

fn sectionTypeName(gpa: Allocator, typ: u32) ![]const u8 {
    return switch (typ) {
        0 => "NULL",
        1 => "PROGBITS",
        2 => "SYMTAB",
        3 => "STRTAB",
        4 => "RELA",
        5 => "HASH",
        6 => "DYNAMIC",
        7 => "NOTE",
        8 => "NOBITS",
        9 => "REL",
        11 => "DYNSYM",
        14 => "INIT_ARRAY",
        15 => "FINI_ARRAY",
        16 => "PREINIT_ARRAY",
        17 => "GROUP",
        18 => "SYMTAB_SHNDX",
        0x6ffffff6 => "GNU_HASH",
        0x6ffffffd => "VERDEF",
        0x6ffffffe => "VERNEED",
        0x6fffffff => "VERSYM",
        else => try std.fmt.allocPrint(gpa, "0x{x:0>8}", .{typ}),
    };
}

fn sectionFlagLetters(gpa: Allocator, flags: u64) ![]const u8 {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(gpa);
    if (flags & SHF_WRITE != 0) try buf.append(gpa, 'W');
    if (flags & SHF_ALLOC != 0) try buf.append(gpa, 'A');
    if (flags & SHF_EXECINSTR != 0) try buf.append(gpa, 'X');
    if (flags & 0x10 != 0) try buf.append(gpa, 'M');
    if (flags & 0x20 != 0) try buf.append(gpa, 'S');
    if (flags & 0x40 != 0) try buf.append(gpa, 'I');
    if (flags & 0x80 != 0) try buf.append(gpa, 'L');
    if (flags & 0x100 != 0) try buf.append(gpa, 'O');
    if (flags & 0x200 != 0) try buf.append(gpa, 'G');
    if (flags & 0x400 != 0) try buf.append(gpa, 'T');
    if (flags & 0x800 != 0) try buf.append(gpa, 'x');
    return buf.toOwnedSlice(gpa);
}

fn relocTypeName(gpa: Allocator, machine: u16, typ: u32) ![]const u8 {
    if (machine == 183) {
        const name: ?[]const u8 = switch (typ) {
            0 => "R_AARCH64_NONE",
            257 => "R_AARCH64_ABS64",
            258 => "R_AARCH64_ABS32",
            259 => "R_AARCH64_ABS16",
            260 => "R_AARCH64_PREL64",
            261 => "R_AARCH64_PREL32",
            262 => "R_AARCH64_PREL16",
            275 => "R_AARCH64_TLSDESC",
            282 => "R_AARCH64_LDST16_ABS_LO12_NC",
            283 => "R_AARCH64_LDST32_ABS_LO12_NC",
            284 => "R_AARCH64_LDST64_ABS_LO12_NC",
            285 => "R_AARCH64_MOVW_PREL_G0",
            291 => "R_AARCH64_LDST128_ABS_LO12_NC",
            299 => "R_AARCH64_MOVW_GOTOFF_G0",
            300 => "R_AARCH64_MOVW_GOTOFF_G0_NC",
            301 => "R_AARCH64_MOVW_GOTOFF_G1",
            302 => "R_AARCH64_MOVW_GOTOFF_G2",
            303 => "R_AARCH64_MOVW_GOTOFF_G3",
            307 => "R_AARCH64_GOTREL64",
            308 => "R_AARCH64_GOTREL32",
            1024 => "R_AARCH64_COPY",
            1025 => "R_AARCH64_GLOB_DAT",
            1026 => "R_AARCH64_JUMP_SLOT",
            1027 => "R_AARCH64_RELATIVE",
            1028 => "R_AARCH64_TLS_DTPMOD64",
            1029 => "R_AARCH64_TLS_DTPOFF64",
            1030 => "R_AARCH64_TLS_TPOFF64",
            1031 => "R_AARCH64_TLSDESC",
            1032 => "R_AARCH64_IRELATIVE",
            else => null,
        };
        if (name) |n| return n;
        return try std.fmt.allocPrint(gpa, "R_AARCH64_{d}_", .{typ});
    }
    if (machine == 62) {
        const name: ?[]const u8 = switch (typ) {
            0 => "R_X86_64_NONE",
            1 => "R_X86_64_64",
            2 => "R_X86_64_PC32",
            4 => "R_X86_64_PLT32",
            5 => "R_X86_64_COPY",
            6 => "R_X86_64_GLOB_DAT",
            7 => "R_X86_64_JUMP_SLOT",
            8 => "R_X86_64_RELATIVE",
            10 => "R_X86_64_32",
            11 => "R_X86_64_32S",
            16 => "R_X86_64_DTPMOD64",
            17 => "R_X86_64_DTPOFF64",
            18 => "R_X86_64_TPOFF64",
            37 => "R_X86_64_IRELATIVE",
            else => null,
        };
        if (name) |n| return n;
        return try std.fmt.allocPrint(gpa, "R_X86_64_{d}_", .{typ});
    }
    return try std.fmt.allocPrint(gpa, "R_{d}_", .{typ});
}

fn symTypeName(typ: u8) []const u8 {
    return switch (typ) {
        0 => "NOTYPE",
        1 => "OBJECT",
        2 => "FUNC",
        3 => "SECTION",
        4 => "FILE",
        5 => "COMMON",
        6 => "TLS",
        10 => "GNU_IFUNC",
        else => "NOTYPE",
    };
}

fn symBindName(bind: u8) []const u8 {
    return switch (bind) {
        0 => "LOCAL",
        1 => "GLOBAL",
        2 => "WEAK",
        else => "GLOBAL",
    };
}

fn appendReadelfHeader(gpa: Allocator, out: *std.ArrayList(u8), elf: *const Elf, path: []const u8) !void {
    _ = path;
    const e = elf.endian;
    const data = elf.data;
    const class_name = "ELF64";
    const data_name = if (e == .little) "2's complement, little endian" else "2's complement, big endian";
    const osabi = data[7];
    const osabi_name: []const u8 = switch (osabi) {
        0 => "UNIX - System V",
        3 => "UNIX - Linux",
        else => "UNIX - System V",
    };
    const flags = try ru32(e, data, 48);
    try out.appendSlice(gpa, try std.fmt.allocPrint(gpa,
        \\ELF Header:
        \\  Magic:   {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2} {x:0>2}
        \\  Class:                             {s}
        \\  Data:                              {s}
        \\  Version:                           1 (current)
        \\  OS/ABI:                            {s}
        \\  ABI Version:                       {d}
        \\  Type:                              {s}
        \\  Machine:                           {s}
        \\  Version:                           0x1
        \\  Entry point address:               0x{x}
        \\  Start of program headers:          {d} (bytes into file)
        \\  Start of section headers:          {d} (bytes into file)
        \\  Flags:                             0x{x}
        \\  Size of this header:               {d} (bytes)
        \\  Size of program headers:           {d} (bytes)
        \\  Number of program headers:         {d}
        \\  Size of section headers:           {d} (bytes)
        \\  Number of section headers:         {d}
        \\  Number of section header string table indexes: {d}
        \\
    , .{
        data[0],    data[1],   data[2],               data[3],       data[4],              data[5],                  data[6],          data[7],
        data[8],    data[9],   data[10],              data[11],      data[12],             data[13],                 data[14],         data[15],
        class_name, data_name, osabi_name,            data[8],       elfTypeName(elf.typ), machineName(elf.machine), elf.entry,        elf.phoff,
        elf.shoff,  flags,     try ru16(e, data, 52), elf.phentsize, elf.phnum,            elf.shentsize,            elf.sections.len, elf.shstrndx,
    }));
}

fn appendReadelfSections(gpa: Allocator, out: *std.ArrayList(u8), elf: *const Elf) !void {
    try out.appendSlice(gpa, "Section Headers:\n");
    try out.appendSlice(gpa, "  [Nr] Name              Type             Address           Off    Size   ES Flg Lk Inf Al\n");
    for (elf.sections) |*sec| {
        const tname = try sectionTypeName(gpa, sec.typ);
        const flg = try sectionFlagLetters(gpa, sec.flags);
        try out.appendSlice(gpa, try std.fmt.allocPrint(
            gpa,
            "  [{d:>2}] {s:<17} {s:<15}  {x:0>16}  {x:0>6} {x:0>6}  {x:0>2} {s:<3} {d:<2} {d:<3} {d}\n",
            .{ sec.index, sec.name, tname, sec.addr, sec.offset, sec.size, sec.entsize, flg, sec.link, sec.info, sec.addralign },
        ));
    }
    try out.appendSlice(gpa, "\n");
}

fn appendReadelfPrograms(gpa: Allocator, out: *std.ArrayList(u8), elf: *const Elf) !void {
    const e = elf.endian;
    try out.appendSlice(gpa, "Program Headers:\n");
    try out.appendSlice(gpa, "  Type           Offset             VirtAddr           PhysAddr               FileSiz            MemSiz              Flg Align\n");
    var i: u64 = 0;
    while (i < elf.phnum) : (i += 1) {
        const stride: usize = if (elf.phentsize == 0) 56 else @intCast(elf.phentsize);
        const base: usize = @as(usize, @intCast(elf.phoff)) + @as(usize, @intCast(i)) * stride;
        const ptype = try ru32(e, elf.data, base + 0);
        const pflags = try ru32(e, elf.data, base + 4);
        const poff = try ru64(e, elf.data, base + 8);
        const vaddr = try ru64(e, elf.data, base + 16);
        const paddr = try ru64(e, elf.data, base + 24);
        const filesz = try ru64(e, elf.data, base + 32);
        const memsz = try ru64(e, elf.data, base + 40);
        const palign = try ru64(e, elf.data, base + 48);
        const tname: []const u8 = switch (ptype) {
            0 => "NULL",
            1 => "LOAD",
            2 => "DYNAMIC",
            3 => "INTERP",
            4 => "NOTE",
            6 => "PHDR",
            7 => "TLS",
            0x6474e550 => "GNU_EH_FRAME",
            0x6474e551 => "GNU_STACK",
            0x6474e552 => "GNU_RELRO",
            else => "LOAD",
        };
        var flg_buf: [4]u8 = .{ ' ', ' ', ' ', 0 };
        if (pflags & 0x4 != 0) flg_buf[0] = 'R';
        if (pflags & 0x2 != 0) flg_buf[1] = 'W';
        if (pflags & 0x1 != 0) flg_buf[2] = 'E';
        try out.appendSlice(gpa, try std.fmt.allocPrint(
            gpa,
            "  {s:<15}0x{x:0>16} 0x{x:0>16} 0x{x:0>16} 0x{x:0>16} 0x{x:0>16}  {s} 0x{x}\n",
            .{ tname, poff, vaddr, paddr, filesz, memsz, flg_buf[0..3], palign },
        ));
    }
    try out.appendSlice(gpa, "\n");
}

fn appendReadelfSymbols(gpa: Allocator, out: *std.ArrayList(u8), elf: *const Elf) !void {
    for (elf.sections) |*sec| {
        if (sec.typ != SHT_SYMTAB and sec.typ != SHT_DYNSYM) continue;
        const syms = try parseSymbols(gpa, elf, sec);
        try out.appendSlice(gpa, try std.fmt.allocPrint(gpa, "Symbol table '{s}' contains {d} entries:\n", .{ sec.name, syms.len }));
        try out.appendSlice(gpa, "   Num:    Value          Size Type    Bind   Vis      Ndx Name\n");
        for (syms, 0..) |*sym, idx| {
            const ndx_text: []const u8 = if (sym.shndx == SHN_UNDEF)
                "UND"
            else if (sym.shndx == SHN_ABS)
                "ABS"
            else if (sym.shndx == SHN_COMMON)
                "COM"
            else
                try std.fmt.allocPrint(gpa, "{d}", .{sym.shndx});
            try out.appendSlice(gpa, try std.fmt.allocPrint(
                gpa,
                "{d:>6}: {x:0>16} {d:>5} {s:<7} {s:<6} DEFAULT  {s:<3} {s}\n",
                .{ idx, sym.value, sym.size, symTypeName(sym.info & 0xf), symBindName(sym.info >> 4), ndx_text, sym.name },
            ));
        }
        try out.appendSlice(gpa, "\n");
    }
}

fn appendReadelfRelocs(gpa: Allocator, out: *std.ArrayList(u8), elf: *const Elf) !void {
    const e = elf.endian;
    for (elf.sections) |*sec| {
        if (sec.typ != SHT_RELA and sec.typ != SHT_REL) continue;
        const is_rela = sec.typ == SHT_RELA;
        const entsize: usize = if (sec.entsize == 0) (if (is_rela) 24 else 16) else @intCast(sec.entsize);
        const min_entsize: usize = if (is_rela) 24 else 16;
        if (entsize < min_entsize) continue;
        const count: usize = @intCast(sec.size / entsize);
        try out.appendSlice(gpa, try std.fmt.allocPrint(gpa, "Relocation section '{s}' at offset 0x{x} contains {d} entries:\n", .{ sec.name, sec.offset, count }));
        // Resolve symbol names for the linked symtab.
        var linked_syms: []ElfSym = &.{};
        if (sec.link < elf.sections.len) {
            linked_syms = parseSymbols(gpa, elf, &elf.sections[sec.link]) catch &.{};
        }
        for (0..count) |idx| {
            const base: usize = @as(usize, @intCast(sec.offset)) + idx * entsize;
            const r_offset = try ru64(e, elf.data, base + 0);
            const r_info = try ru64(e, elf.data, base + 8);
            const r_sym: usize = @intCast(r_info >> 32);
            const r_type: u32 = @intCast(r_info & 0xffffffff);
            const tname = try relocTypeName(gpa, elf.machine, r_type);
            var sym_name: []const u8 = "";
            var sym_value: u64 = 0;
            if (r_sym < linked_syms.len) {
                sym_name = linked_syms[r_sym].name;
                sym_value = linked_syms[r_sym].value;
            }
            if (is_rela) {
                const addend = @as(i64, @bitCast(try ru64(e, elf.data, base + 16)));
                const sign: []const u8 = if (addend >= 0) "+" else "";
                try out.appendSlice(gpa, try std.fmt.allocPrint(
                    gpa,
                    "{x:0>16}  {x:0>16} {s:<24} {x:0>16} {s} {s}{d}\n",
                    .{ r_offset, r_info, tname, sym_value, sym_name, sign, addend },
                ));
            } else {
                try out.appendSlice(gpa, try std.fmt.allocPrint(
                    gpa,
                    "{x:0>16}  {x:0>16} {s:<24} {x:0>16} {s}\n",
                    .{ r_offset, r_info, tname, sym_value, sym_name },
                ));
            }
        }
        try out.appendSlice(gpa, "\n");
    }
}

fn appendReadelfNotes(gpa: Allocator, out: *std.ArrayList(u8), elf: *const Elf) !void {
    const e = elf.endian;
    for (elf.sections) |*sec| {
        if (sec.typ != SHT_NOTE) continue;
        const bytes = try sectionBytes(elf, sec);
        try out.appendSlice(gpa, try std.fmt.allocPrint(gpa, "Displaying notes found in: {s}\n", .{sec.name}));
        var pos: usize = 0;
        while (pos + 12 <= bytes.len) {
            const namesz: usize = @intCast(try ru32(e, bytes, pos + 0));
            const descsz: usize = @intCast(try ru32(e, bytes, pos + 4));
            const ntype = try ru32(e, bytes, pos + 8);
            const name_start = pos + 12;
            const name = cstrAt(bytes, name_start, @min(name_start + namesz, bytes.len));
            const desc_start = name_start + ((namesz + 3) & ~@as(usize, 3));
            const desc_end = @min(desc_start + descsz, bytes.len);
            const desc = if (desc_start <= desc_end) bytes[desc_start..desc_end] else "";
            try out.appendSlice(gpa, try std.fmt.allocPrint(gpa, "  {s:<18} 0x{x:0>8} NT_GNU_BUILD_ID (unique build ID bitstring)\n", .{ name, descsz }));
            if (std.mem.eql(u8, name, "GNU") and ntype == 3) {
                var hex: std.ArrayList(u8) = .empty;
                defer hex.deinit(gpa);
                for (desc) |b| try hex.appendSlice(gpa, try std.fmt.allocPrint(gpa, "{x:0>2}", .{b}));
                try out.appendSlice(gpa, try std.fmt.allocPrint(gpa, "    Build ID: {s}\n", .{hex.items}));
            }
            pos = desc_start + ((descsz + 3) & ~@as(usize, 3));
            if (descsz == 0 and namesz == 0) break;
        }
    }
}

fn runReadelf(io: Io, gpa: Allocator, raw_args: []const [:0]const u8) !void {
    var want_header = false;
    var want_programs = false;
    var want_sections = false;
    var want_symbols = false;
    var want_relocs = false;
    var want_notes = false;
    var any_flag = false;
    var files: std.ArrayList([]const u8) = .empty;
    defer files.deinit(gpa);
    for (raw_args) |a| {
        const arg: []const u8 = a;
        if (std.mem.startsWith(u8, arg, "--")) {
            any_flag = true;
            if (std.mem.eql(u8, arg, "--file-header")) want_header = true else if (std.mem.eql(u8, arg, "--program-headers")) want_programs = true else if (std.mem.eql(u8, arg, "--section-headers")) want_sections = true else if (std.mem.eql(u8, arg, "--syms")) want_symbols = true else if (std.mem.eql(u8, arg, "--relocs")) want_relocs = true else if (std.mem.eql(u8, arg, "--notes")) want_notes = true else if (std.mem.eql(u8, arg, "--wide")) {} else {
                std.debug.print("zig-readelf: unsupported option: {s}\n", .{arg});
                return error.UnsupportedReadelfOption;
            }
        } else if (arg.len > 1 and arg[0] == '-') {
            any_flag = true;
            for (arg[1..]) |c| {
                switch (c) {
                    'h' => want_header = true,
                    'l' => want_programs = true,
                    'S' => want_sections = true,
                    's' => want_symbols = true,
                    'r' => want_relocs = true,
                    'n' => want_notes = true,
                    'W', 'a', 'd', 'H', 'I' => {},
                    else => {
                        std.debug.print("zig-readelf: unsupported option: -{c}\n", .{c});
                        return error.UnsupportedReadelfOption;
                    },
                }
            }
        } else {
            try files.append(gpa, arg);
        }
    }
    if (!any_flag) {
        want_header = true;
        want_programs = true;
        want_sections = true;
    }
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    for (files.items, 0..) |path, idx| {
        if (files.items.len > 1) {
            try out.appendSlice(gpa, try std.fmt.allocPrint(gpa, "File: {s}\n", .{path}));
            _ = idx;
        }
        const data = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1 << 31));
        defer gpa.free(data);
        const elf = try parseElf(gpa, data);
        if (want_header) try appendReadelfHeader(gpa, &out, &elf, path);
        if (want_programs) try appendReadelfPrograms(gpa, &out, &elf);
        if (want_sections) try appendReadelfSections(gpa, &out, &elf);
        if (want_symbols) try appendReadelfSymbols(gpa, &out, &elf);
        if (want_relocs) try appendReadelfRelocs(gpa, &out, &elf);
        if (want_notes) try appendReadelfNotes(gpa, &out, &elf);
    }
    try writeStdout(io, out.items);
}

fn objdumpFormatName(elf: *const Elf) []const u8 {
    const endian_name = if (elf.endian == .little) "little" else "big";
    return switch (elf.machine) {
        62 => "elf64-x86-64",
        183 => if (elf.endian == .little) "elf64-littleaarch64" else "elf64-bigaarch64",
        40 => "elf32-littlearm",
        3 => "elf32-i386",
        else => blk: {
            _ = endian_name;
            break :blk "elf64-littleaarch64";
        },
    };
}

fn appendObjdumpSections(gpa: Allocator, out: *std.ArrayList(u8), elf: *const Elf, path: []const u8) !void {
    try out.appendSlice(gpa, try std.fmt.allocPrint(gpa, "{s}:     file format {s}\n\nSections:\n", .{ path, objdumpFormatName(elf) }));
    try out.appendSlice(gpa, "Idx Name          Size      VMA               LMA               File Off  Algn\n");
    for (elf.sections) |*sec| {
        var align_exp: u32 = 0;
        while (align_exp < 63 and sec.addralign > 1 and (@as(u64, 1) << @intCast(align_exp + 1)) <= sec.addralign) align_exp += 1;
        var flags: std.ArrayList(u8) = .empty;
        defer flags.deinit(gpa);
        if (sec.typ == SHT_PROGBITS) try flags.appendSlice(gpa, "CONTENTS, ");
        if (sec.flags & SHF_ALLOC != 0) try flags.appendSlice(gpa, "ALLOC, ");
        if (sec.flags & SHF_ALLOC != 0 and sec.offset != 0) try flags.appendSlice(gpa, "LOAD, ");
        if (sec.flags & SHF_EXECINSTR != 0) try flags.appendSlice(gpa, "CODE");
        if (sec.flags & SHF_WRITE != 0 and sec.flags & SHF_EXECINSTR == 0) try flags.appendSlice(gpa, "DATA");
        if (sec.flags & SHF_ALLOC != 0 and sec.flags & SHF_WRITE == 0) try flags.appendSlice(gpa, "READONLY");
        const flag_text = if (flags.items.len >= 2 and std.mem.endsWith(u8, flags.items, ", ")) flags.items[0 .. flags.items.len - 2] else flags.items;
        try out.appendSlice(gpa, try std.fmt.allocPrint(
            gpa,
            "{d:>3} {s:<13} {x:0>8}  {x:0>16}  {x:0>16}  {x:0>8}  2**{d}\n                  {s}\n",
            .{ sec.index, sec.name, sec.size, sec.addr, sec.addr, sec.offset, align_exp, flag_text },
        ));
    }
}

fn runObjdump(io: Io, gpa: Allocator, arena: Allocator, env: *const std.process.Environ.Map, zig: []const u8, raw_args: []const [:0]const u8) !void {
    _ = arena;
    var want_sections = false;
    var files: std.ArrayList([]const u8) = .empty;
    defer files.deinit(gpa);
    var delegate_args: std.ArrayList([]const u8) = .empty;
    defer delegate_args.deinit(gpa);
    var only_sections = true;
    for (raw_args) |a| {
        const arg: []const u8 = a;
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--section-headers")) {
            want_sections = true;
        } else if (std.mem.eql(u8, arg, "-t") or std.mem.eql(u8, arg, "--syms") or std.mem.eql(u8, arg, "--symbols")) {
            only_sections = false;
            try delegate_args.append(gpa, "--symbols");
        } else if (std.mem.eql(u8, arg, "-r") or std.mem.eql(u8, arg, "--relocs")) {
            only_sections = false;
            try delegate_args.append(gpa, "--relocs");
        } else if (std.mem.eql(u8, arg, "-x")) {
            only_sections = false;
            try delegate_args.append(gpa, "--all-headers");
        } else if (std.mem.startsWith(u8, arg, "-") and arg.len > 1 and arg[1] != '-') {
            // Combined short flags: handle h/t/r/x inside bundles.
            var handled = true;
            for (arg[1..]) |c| {
                switch (c) {
                    'h' => want_sections = true,
                    't' => {
                        only_sections = false;
                        try delegate_args.append(gpa, "--symbols");
                    },
                    'r' => {
                        only_sections = false;
                        try delegate_args.append(gpa, "--relocs");
                    },
                    'x' => {
                        only_sections = false;
                        try delegate_args.append(gpa, "--all-headers");
                    },
                    'd', 'D', 's', 'j' => {
                        std.debug.print("zig-objdump: unsupported option: -{c} (Zig has no disassembler dump here)\n", .{c});
                        return error.UnsupportedObjdumpOption;
                    },
                    else => handled = false,
                }
            }
            if (!handled) {
                std.debug.print("zig-objdump: unsupported option: {s}\n", .{arg});
                return error.UnsupportedObjdumpOption;
            }
        } else if (std.mem.startsWith(u8, arg, "--")) {
            only_sections = false;
            try delegate_args.append(gpa, arg);
        } else {
            try files.append(gpa, arg);
        }
    }
    if (!only_sections or delegate_args.items.len != 0) {
        var argv: std.ArrayList([]const u8) = .empty;
        defer argv.deinit(gpa);
        try argv.append(gpa, zig);
        try argv.append(gpa, "objdump");
        try argv.appendSlice(gpa, delegate_args.items);
        if (want_sections) try argv.append(gpa, "--section-headers");
        try argv.appendSlice(gpa, files.items);
        _ = env;
        var child = try std.process.spawn(io, .{ .argv = argv.items });
        const term = try child.wait(io);
        switch (term) {
            .exited => |code| {
                if (code != 0) std.process.exit(code);
            },
            else => std.process.exit(1),
        }
        return;
    }
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    for (files.items) |path| {
        const data = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1 << 31));
        defer gpa.free(data);
        const elf = try parseElf(gpa, data);
        try appendObjdumpSections(gpa, &out, &elf, path);
        try out.appendSlice(gpa, "\n");
    }
    try writeStdout(io, out.items);
}

fn isDebugSectionName(name: []const u8) bool {
    return std.mem.startsWith(u8, name, ".debug") or
        std.mem.startsWith(u8, name, ".zdebug") or
        std.mem.startsWith(u8, name, ".stab") or
        std.mem.eql(u8, name, ".gnu_debuglink");
}

fn removedByPatterns(name: []const u8, patterns: []const []const u8) bool {
    var excluded = false;
    for (patterns) |pat| {
        if (pat.len > 0 and pat[0] == '!') {
            if (wildcardMatch(pat[1..], name)) excluded = false;
        } else if (wildcardMatch(pat, name)) {
            excluded = true;
        }
    }
    return excluded;
}

const DumpSection = struct { section: []const u8, file: []const u8 };

const ObjcopyOpts = struct {
    output_target: ?[]const u8 = null,
    only_sections: std.ArrayList([]const u8) = .empty,
    remove_patterns: std.ArrayList([]const u8) = .empty,
    strip_unneeded: std.ArrayList([]const u8) = .empty,
    dumps: std.ArrayList(DumpSection) = .empty,
    prefix_symbols: ?[]const u8 = null,
    prefix_alloc_sections: ?[]const u8 = null,
    strip_all: bool = false,
    strip_debug: bool = false,
};

fn unsupportedObjcopy(arg: []const u8) error{UnsupportedObjcopyOption} {
    std.debug.print("zig-objcopy: unsupported option: {s}\n", .{arg});
    return error.UnsupportedObjcopyOption;
}

fn addDumpSection(gpa: Allocator, dumps: *std.ArrayList(DumpSection), value: []const u8) !void {
    const eq = std.mem.indexOfScalar(u8, value, '=') orelse {
        std.debug.print("zig-objcopy: --dump-section needs section=file: {s}\n", .{value});
        return error.UnsupportedObjcopyOption;
    };
    try dumps.append(gpa, .{ .section = value[0..eq], .file = value[eq + 1 ..] });
}

fn wu16(endian: std.builtin.Endian, buf: []u8, off: usize, v: u16) void {
    const x = if (endian == .little) v else @byteSwap(v);
    buf[off] = @intCast(x & 0xff);
    buf[off + 1] = @intCast((x >> 8) & 0xff);
}

fn wu32(endian: std.builtin.Endian, buf: []u8, off: usize, v: u32) void {
    const x = if (endian == .little) v else @byteSwap(v);
    buf[off] = @intCast(x & 0xff);
    buf[off + 1] = @intCast((x >> 8) & 0xff);
    buf[off + 2] = @intCast((x >> 16) & 0xff);
    buf[off + 3] = @intCast((x >> 24) & 0xff);
}

fn wu64(endian: std.builtin.Endian, buf: []u8, off: usize, v: u64) void {
    const x = if (endian == .little) v else @byteSwap(v);
    var i: usize = 0;
    while (i < 8) : (i += 1) buf[off + i] = @intCast((x >> @intCast(i * 8)) & 0xff);
}

fn alignUp(value: usize, alignment: usize) usize {
    if (alignment <= 1) return value;
    return (value + alignment - 1) & ~(alignment - 1);
}

/// Rewrite a relocatable ELF with every named symbol prefixed.
///
/// Symbol names live in the linked string table, which grows by the
/// prefix per symbol, so section contents are relaid out and section
/// headers updated. Symbol indices (used by relocations) do not change.
fn prefixSymbols(gpa: Allocator, orig: []const u8, prefix: []const u8, alloc_prefix: ?[]const u8) ![]u8 {
    const elf = try parseElf(gpa, orig);
    if (elf.typ != 1) {
        std.debug.print("zig-objcopy: --prefix-symbols needs a relocatable file\n", .{});
        return error.UnsupportedObjcopyOption;
    }
    const replacements = try gpa.alloc(?[]const u8, elf.sections.len);
    for (replacements) |*r| r.* = null;
    const new_name_offsets = try gpa.alloc(u32, elf.sections.len);
    for (new_name_offsets, elf.sections) |*off, *sec| off.* = sec.name_off;

    if (alloc_prefix) |ap| {
        if (elf.shstrndx < elf.sections.len) {
            var new_shstrtab: std.ArrayList(u8) = .empty;
            defer new_shstrtab.deinit(gpa);
            try new_shstrtab.append(gpa, 0);
            for (elf.sections, 0..) |*sec, idx| {
                if (sec.name.len == 0) continue;
                new_name_offsets[idx] = @intCast(new_shstrtab.items.len);
                if (sec.flags & SHF_ALLOC != 0) try new_shstrtab.appendSlice(gpa, ap);
                try new_shstrtab.appendSlice(gpa, sec.name);
                try new_shstrtab.append(gpa, 0);
            }
            replacements[elf.shstrndx] = try new_shstrtab.toOwnedSlice(gpa);
        }
    }

    for (elf.sections) |*sec| {
        if (sec.typ != SHT_SYMTAB) continue;
        const syms = try parseSymbols(gpa, &elf, sec);
        const entsize: usize = if (sec.entsize == 0) 24 else @intCast(sec.entsize);
        var new_strtab: std.ArrayList(u8) = .empty;
        defer new_strtab.deinit(gpa);
        try new_strtab.append(gpa, 0);
        const new_symtab = try gpa.dupe(u8, try sectionBytes(&elf, sec));
        for (syms, 0..) |*sym, idx| {
            const typ = sym.info & 0xf;
            var new_off: u32 = 0;
            if (sym.name.len > 0 and typ != STT_SECTION) {
                new_off = @intCast(new_strtab.items.len);
                try new_strtab.appendSlice(gpa, prefix);
                try new_strtab.appendSlice(gpa, sym.name);
                try new_strtab.append(gpa, 0);
            } else if (sym.name.len > 0) {
                new_off = @intCast(new_strtab.items.len);
                try new_strtab.appendSlice(gpa, sym.name);
                try new_strtab.append(gpa, 0);
            }
            wu32(elf.endian, new_symtab, idx * entsize, new_off);
        }
        replacements[sec.index] = new_symtab;
        if (sec.link < elf.sections.len) {
            replacements[sec.link] = try new_strtab.toOwnedSlice(gpa);
        }
    }

    const stride: usize = if (elf.shentsize == 0) 64 else @intCast(elf.shentsize);
    const new_offsets = try gpa.alloc(usize, elf.sections.len);
    const new_sizes = try gpa.alloc(usize, elf.sections.len);
    var cursor: usize = 64;
    if (elf.phnum > 0) cursor = @intCast(elf.phoff + elf.phnum * elf.phentsize);
    cursor = alignUp(cursor, 8);
    for (elf.sections, 0..) |*sec, idx| {
        const content_len: usize = if (replacements[idx]) |r| r.len else @intCast(sec.size);
        new_sizes[idx] = content_len;
        if (sec.typ == SHT_NULL) {
            new_offsets[idx] = 0;
            continue;
        }
        cursor = alignUp(cursor, @intCast(@max(sec.addralign, 1)));
        new_offsets[idx] = cursor;
        if (sec.typ != SHT_NOBITS) cursor += content_len;
    }
    const new_shoff = alignUp(cursor, 8);
    const total = new_shoff + elf.sections.len * stride;
    const out = try gpa.alloc(u8, total);
    @memset(out, 0);
    @memcpy(out[0..64], orig[0..64]);
    wu64(elf.endian, out, 0x28, @intCast(new_shoff));
    if (elf.phnum > 0) {
        const ph_end: usize = @intCast(elf.phoff + elf.phnum * elf.phentsize);
        @memcpy(out[@intCast(elf.phoff)..ph_end], orig[@intCast(elf.phoff)..ph_end]);
    }
    for (elf.sections, 0..) |*sec, idx| {
        const hdr_base = new_shoff + idx * stride;
        const orig_base: usize = @as(usize, @intCast(elf.shoff)) + idx * stride;
        @memcpy(out[hdr_base .. hdr_base + @min(stride, 64)], orig[orig_base .. orig_base + @min(stride, 64)]);
        wu32(elf.endian, out, hdr_base + 0, new_name_offsets[idx]);
        if (sec.typ == SHT_NULL) continue;
        wu64(elf.endian, out, hdr_base + 24, @intCast(new_offsets[idx]));
        wu64(elf.endian, out, hdr_base + 32, @intCast(new_sizes[idx]));
        if (sec.typ == SHT_NOBITS) continue;
        const content: []const u8 = if (replacements[idx]) |r| r else try sectionBytes(&elf, sec);
        @memcpy(out[new_offsets[idx] .. new_offsets[idx] + content.len], content);
    }
    return out;
}

fn processObjcopyFile(io: Io, gpa: Allocator, opts: *ObjcopyOpts, input_path: []const u8, output_path: []const u8) !void {
    const orig = try std.Io.Dir.cwd().readFileAlloc(io, input_path, gpa, .limited(1 << 31));
    defer gpa.free(orig);
    var data = try gpa.dupe(u8, orig);
    defer gpa.free(data);
    var elf = try parseElf(gpa, data);
    if (opts.prefix_symbols != null or opts.prefix_alloc_sections != null) {
        data = try prefixSymbols(gpa, data, opts.prefix_symbols orelse "", opts.prefix_alloc_sections);
        elf = try parseElf(gpa, data);
    }

    // Section extraction runs on the input as-is, before any removal.
    for (opts.dumps.items) |dump| {
        var found: ?*const ElfSection = null;
        for (elf.sections) |*sec| {
            if (std.mem.eql(u8, sec.name, dump.section)) {
                found = sec;
                break;
            }
        }
        const sec = found orelse {
            std.debug.print("zig-objcopy: section not found: {s}\n", .{dump.section});
            return error.MissingSection;
        };
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = dump.file, .data = try sectionBytes(&elf, sec) });
    }

    const is_binary = if (opts.output_target) |t| std.mem.eql(u8, t, "binary") else false;
    const is_elf_target = if (opts.output_target) |t| std.mem.startsWith(u8, t, "elf") else true;
    if (opts.output_target != null and !is_binary and !is_elf_target) {
        std.debug.print("zig-objcopy: unsupported output target: {s}\n", .{opts.output_target.?});
        return error.UnsupportedObjcopyOption;
    }

    if (is_binary) {
        var min_addr: u64 = std.math.maxInt(u64);
        var max_addr: u64 = 0;
        for (elf.sections) |*sec| {
            // GNU objcopy binary output spans only PROGBITS sections;
            // NOBITS (.bss/.tbss) ranges inside the span read as zeros
            // but do not extend it.
            if (sec.flags & SHF_ALLOC == 0 or sec.typ == SHT_NULL or sec.typ == SHT_NOBITS or sec.size == 0) continue;
            if (opts.only_sections.items.len > 0) {
                var keep = false;
                for (opts.only_sections.items) |only| {
                    if (wildcardMatch(only, sec.name)) keep = true;
                }
                if (!keep) continue;
            }
            if (removedByPatterns(sec.name, opts.remove_patterns.items)) continue;
            min_addr = @min(min_addr, sec.addr);
            max_addr = @max(max_addr, sec.addr + sec.size);
        }
        var image: []u8 = &.{};
        if (min_addr != std.math.maxInt(u64) and max_addr > min_addr) {
            image = try gpa.alloc(u8, @intCast(max_addr - min_addr));
            @memset(image, 0);
            for (elf.sections) |*sec| {
                if (sec.flags & SHF_ALLOC == 0 or sec.typ == SHT_NULL or sec.size == 0) continue;
                if (opts.only_sections.items.len > 0) {
                    var keep = false;
                    for (opts.only_sections.items) |only| {
                        if (wildcardMatch(only, sec.name)) keep = true;
                    }
                    if (!keep) continue;
                }
                if (removedByPatterns(sec.name, opts.remove_patterns.items)) continue;
                if (sec.typ == SHT_NOBITS) continue;
                const bytes = try sectionBytes(&elf, sec);
                const start: usize = @intCast(sec.addr - min_addr);
                @memcpy(image[start .. start + bytes.len], bytes);
            }
        }
        defer if (image.len > 0) gpa.free(image);
        if (!std.mem.eql(u8, output_path, "/dev/null")) {
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = output_path, .data = image });
        }
        return;
    }

    // Same-format copy: zero the section headers of removed sections and
    // blank unneeded symbol names in place. File layout stays valid for
    // the loaders and tools that consume Kbuild output (program headers
    // and section contents are untouched).
    const removed = try gpa.alloc(bool, elf.sections.len);
    defer gpa.free(removed);
    @memset(removed, false);
    for (elf.sections, 0..) |*sec, idx| {
        if (sec.typ == SHT_NULL) continue;
        const special = sec.typ == SHT_SYMTAB or sec.typ == SHT_DYNSYM or sec.typ == SHT_STRTAB or idx == elf.shstrndx;
        if (opts.only_sections.items.len > 0 and !special) {
            var keep = false;
            for (opts.only_sections.items) |only| {
                if (wildcardMatch(only, sec.name)) keep = true;
            }
            if (!keep) removed[idx] = true;
        }
        if (removedByPatterns(sec.name, opts.remove_patterns.items)) removed[idx] = true;
        if (opts.strip_debug and isDebugSectionName(sec.name)) removed[idx] = true;
        if (opts.strip_all and sec.typ == SHT_SYMTAB) {
            removed[idx] = true;
            if (sec.link < elf.sections.len) removed[sec.link] = true;
        }
    }
    const stride: usize = if (elf.shentsize == 0) 64 else @intCast(elf.shentsize);
    for (elf.sections, 0..) |*sec, idx| {
        _ = sec;
        if (!removed[idx]) continue;
        const base: usize = @as(usize, @intCast(elf.shoff)) + idx * stride;
        const hdr = data[base .. base + @min(stride, data.len - base)];
        @memset(hdr, 0);
    }
    if (opts.strip_unneeded.items.len > 0) {
        for (elf.sections, 0..) |*sec, idx| {
            if (removed[idx]) continue;
            if (sec.typ != SHT_SYMTAB and sec.typ != SHT_DYNSYM) continue;
            const syms = try parseSymbols(gpa, &elf, sec);
            for (syms) |*sym| {
                for (opts.strip_unneeded.items) |pat| {
                    if (wildcardMatch(pat, sym.name)) {
                        data[sym.file_offset] = 0;
                        data[sym.file_offset + 1] = 0;
                        data[sym.file_offset + 2] = 0;
                        data[sym.file_offset + 3] = 0;
                    }
                }
            }
        }
    }
    if (!std.mem.eql(u8, output_path, "/dev/null")) {
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = output_path, .data = data });
    }
}

fn runObjcopy(io: Io, gpa: Allocator, arena: Allocator, raw_args: []const [:0]const u8, strip_mode: bool) !void {
    _ = arena;
    var opts = ObjcopyOpts{};
    if (strip_mode) {
        opts.strip_all = true;
        opts.strip_debug = true;
    }
    var files: std.ArrayList([]const u8) = .empty;
    defer files.deinit(gpa);
    var outfile: ?[]const u8 = null;
    var i: usize = 0;
    while (i < raw_args.len) : (i += 1) {
        const a: []const u8 = raw_args[i];
        var handled_long = true;
        if (std.mem.startsWith(u8, a, "--output-target=")) {
            opts.output_target = a["--output-target=".len..];
        } else if (std.mem.eql(u8, a, "--output-target")) {
            i += 1;
            if (i >= raw_args.len) return error.MissingValue;
            opts.output_target = raw_args[i];
        } else if (std.mem.startsWith(u8, a, "--only-section=")) {
            try opts.only_sections.append(gpa, a["--only-section=".len..]);
        } else if (std.mem.eql(u8, a, "--only-section")) {
            i += 1;
            if (i >= raw_args.len) return error.MissingValue;
            try opts.only_sections.append(gpa, raw_args[i]);
        } else if (std.mem.startsWith(u8, a, "--remove-section=")) {
            try opts.remove_patterns.append(gpa, a["--remove-section=".len..]);
        } else if (std.mem.eql(u8, a, "--remove-section")) {
            i += 1;
            if (i >= raw_args.len) return error.MissingValue;
            try opts.remove_patterns.append(gpa, raw_args[i]);
        } else if (std.mem.startsWith(u8, a, "--dump-section=")) {
            try addDumpSection(gpa, &opts.dumps, a["--dump-section=".len..]);
        } else if (std.mem.eql(u8, a, "--dump-section")) {
            i += 1;
            if (i >= raw_args.len) return error.MissingValue;
            try addDumpSection(gpa, &opts.dumps, raw_args[i]);
        } else if (std.mem.startsWith(u8, a, "--strip-unneeded-symbol=")) {
            try opts.strip_unneeded.append(gpa, a["--strip-unneeded-symbol=".len..]);
        } else if (std.mem.eql(u8, a, "--strip-unneeded-symbol")) {
            i += 1;
            if (i >= raw_args.len) return error.MissingValue;
            try opts.strip_unneeded.append(gpa, raw_args[i]);
        } else if (std.mem.startsWith(u8, a, "--prefix-alloc-sections=")) {
            opts.prefix_alloc_sections = a["--prefix-alloc-sections=".len..];
        } else if (std.mem.eql(u8, a, "--prefix-alloc-sections")) {
            i += 1;
            if (i >= raw_args.len) return error.MissingValue;
            opts.prefix_alloc_sections = raw_args[i];
        } else if (std.mem.startsWith(u8, a, "--prefix-symbols=")) {
            opts.prefix_symbols = a["--prefix-symbols=".len..];
        } else if (std.mem.eql(u8, a, "--prefix-symbols")) {
            i += 1;
            if (i >= raw_args.len) return error.MissingValue;
            opts.prefix_symbols = raw_args[i];
        } else if (std.mem.eql(u8, a, "--strip-all")) {
            opts.strip_all = true;
        } else if (std.mem.eql(u8, a, "--strip-debug")) {
            opts.strip_debug = true;
            if (strip_mode) opts.strip_all = false;
        } else if (std.mem.eql(u8, a, "--wildcard") or std.mem.eql(u8, a, "--verbose")) {
            // No-ops for the operations implemented here.
        } else if (std.mem.startsWith(u8, a, "--")) {
            handled_long = false;
        }
        if (handled_long and std.mem.startsWith(u8, a, "--")) {
            continue;
        }
        if (!handled_long) return unsupportedObjcopy(a);
        if (std.mem.startsWith(u8, a, "--")) continue;
        if (a.len > 1 and a[0] == '-') {
            var j: usize = 1;
            while (j < a.len) : (j += 1) {
                const c = a[j];
                switch (c) {
                    'S' => opts.strip_all = true,
                    'g' => {
                        opts.strip_debug = true;
                        if (strip_mode) opts.strip_all = false;
                    },
                    'w', 'v' => {},
                    'O', 'j', 'R', 'o' => {
                        const value: []const u8 = if (j + 1 < a.len) a[j + 1 ..] else blk: {
                            i += 1;
                            if (i >= raw_args.len) return error.MissingValue;
                            break :blk raw_args[i];
                        };
                        switch (c) {
                            'O' => opts.output_target = value,
                            'j' => try opts.only_sections.append(gpa, value),
                            'R' => try opts.remove_patterns.append(gpa, value),
                            'o' => outfile = value,
                            else => unreachable,
                        }
                        break;
                    },
                    else => return unsupportedObjcopy(a),
                }
            }
        } else {
            try files.append(gpa, a);
        }
    }
    defer opts.only_sections.deinit(gpa);
    defer opts.remove_patterns.deinit(gpa);
    defer opts.strip_unneeded.deinit(gpa);
    defer opts.dumps.deinit(gpa);

    if (strip_mode) {
        if (files.items.len == 0) return error.MissingValue;
        if (outfile != null and files.items.len != 1) {
            std.debug.print("zig-strip: -o needs exactly one input file\n", .{});
            return error.MissingValue;
        }
        for (files.items) |f| {
            try processObjcopyFile(io, gpa, &opts, f, outfile orelse f);
        }
        return;
    }
    if (files.items.len == 1) {
        try processObjcopyFile(io, gpa, &opts, files.items[0], files.items[0]);
    } else if (files.items.len == 2) {
        try processObjcopyFile(io, gpa, &opts, files.items[0], files.items[1]);
    } else {
        std.debug.print("zig-objcopy: expected infile [outfile]\n", .{});
        return error.MissingValue;
    }
}
