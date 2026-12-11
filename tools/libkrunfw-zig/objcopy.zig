// SPDX-License-Identifier: LGPL-2.1-only
//! `objcopy` and `strip` roles of the Kbuild toolchain dispatcher:
//! binary extraction, section removal/stripping, `--dump-section`, and
//! the `--prefix-symbols`/`--prefix-alloc-sections` rewrites the arm64
//! PI build needs. Anything outside that surface fails loudly.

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
    if (elf.typ != 1 or !elf.is64) {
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

pub fn runObjcopy(io: Io, gpa: Allocator, arena: Allocator, raw_args: []const [:0]const u8, strip_mode: bool) !void {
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
