// SPDX-License-Identifier: LGPL-2.1-only
//! `objdump` role of the Kbuild toolchain dispatcher: the `-h` section
//! dump the kernel build uses; other modes delegate to `zig objdump`
//! with translated flags (Zig has no disassembler dump here).

const std = @import("std");

const elf_mod = @import("elf.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;

const Elf = elf_mod.Elf;
const ElfSection = elf_mod.ElfSection;
const ElfSym = elf_mod.ElfSym;
const SHT_NULL = elf_mod.SHT_NULL;
const SHT_PROGBITS = elf_mod.SHT_PROGBITS;
const SHT_SYMTAB = elf_mod.SHT_SYMTAB;
const SHT_STRTAB = elf_mod.SHT_STRTAB;
const SHT_RELA = elf_mod.SHT_RELA;
const SHT_NOBITS = elf_mod.SHT_NOBITS;
const SHT_REL = elf_mod.SHT_REL;
const SHT_DYNSYM = elf_mod.SHT_DYNSYM;
const SHT_NOTE = elf_mod.SHT_NOTE;
const SHF_WRITE = elf_mod.SHF_WRITE;
const SHF_ALLOC = elf_mod.SHF_ALLOC;
const SHF_EXECINSTR = elf_mod.SHF_EXECINSTR;
const STB_LOCAL = elf_mod.STB_LOCAL;
const STB_WEAK = elf_mod.STB_WEAK;
const STT_SECTION = elf_mod.STT_SECTION;
const STT_FILE = elf_mod.STT_FILE;
const STT_GNU_IFUNC = elf_mod.STT_GNU_IFUNC;
const SHN_UNDEF = elf_mod.SHN_UNDEF;
const SHN_ABS = elf_mod.SHN_ABS;
const SHN_COMMON = elf_mod.SHN_COMMON;
const ru16 = elf_mod.ru16;
const ru32 = elf_mod.ru32;
const ru64 = elf_mod.ru64;
const cstrAt = elf_mod.cstrAt;
const parseElf = elf_mod.parseElf;
const sectionBytes = elf_mod.sectionBytes;
const parseSymbols = elf_mod.parseSymbols;
const symbolLetter = elf_mod.symbolLetter;
const wildcardMatch = elf_mod.wildcardMatch;

fn writeStdout(io: Io, bytes: []const u8) !void {
    try std.Io.File.stdout().writeStreamingAll(io, bytes);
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

pub fn runObjdump(io: Io, gpa: Allocator, arena: Allocator, env: *const std.process.Environ.Map, zig: []const u8, raw_args: []const [:0]const u8) !void {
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
