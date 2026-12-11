// SPDX-License-Identifier: LGPL-2.1-only
//! `nm` role of the Kbuild toolchain dispatcher: symbol listing for
//! kallsyms, vDSO offsets, and export-symbol generation, over ELF
//! objects and archives (see `elf.zig` for parsing).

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

pub fn runNm(io: Io, gpa: Allocator, arena: Allocator, raw_args: []const [:0]const u8) !void {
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
