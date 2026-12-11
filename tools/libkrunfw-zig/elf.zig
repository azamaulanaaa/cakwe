// SPDX-License-Identifier: LGPL-2.1-only
//! Minimal ELF64 reader for the binutils roles (`nm.zig`, `readelf.zig`, `objdump.zig`, `objcopy.zig`).
//!
//! Parses section headers, symbol tables, and relocation sections of the
//! objects Kbuild produces and consumes (relocatables, executables, shared
//! objects; archives are handled one level up). It also provides the
//! wildcard matcher and symbol-type letters the `nm` role needs.

const std = @import("std");

pub const Allocator = std.mem.Allocator;

pub const SHT_NULL = 0;
pub const SHT_PROGBITS = 1;
pub const SHT_SYMTAB = 2;
pub const SHT_STRTAB = 3;
pub const SHT_RELA = 4;
pub const SHT_NOBITS = 8;
pub const SHT_REL = 9;
pub const SHT_DYNSYM = 11;
pub const SHT_NOTE = 7;

pub const SHF_WRITE = 0x1;
pub const SHF_ALLOC = 0x2;
pub const SHF_EXECINSTR = 0x4;

pub const STB_LOCAL = 0;
pub const STB_WEAK = 2;
pub const STT_SECTION = 3;
pub const STT_FILE = 4;
pub const STT_GNU_IFUNC = 10;

pub const SHN_UNDEF = 0;
pub const SHN_ABS = 0xfff1;
pub const SHN_COMMON = 0xfff2;

pub const ElfSection = struct {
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

pub const Elf = struct {
    data: []const u8,
    endian: std.builtin.Endian,
    is64: bool,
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

pub fn ru16(endian: std.builtin.Endian, data: []const u8, off: usize) !u16 {
    const b = try sliceAt(data, off, 2);
    const v: u16 = @as(u16, b[0]) | (@as(u16, b[1]) << 8);
    return if (endian == .little) v else @byteSwap(v);
}

pub fn ru32(endian: std.builtin.Endian, data: []const u8, off: usize) !u32 {
    const b = try sliceAt(data, off, 4);
    var v: u32 = 0;
    var i: usize = 0;
    while (i < 4) : (i += 1) v |= @as(u32, b[i]) << @intCast(i * 8);
    return if (endian == .little) v else @byteSwap(v);
}

pub fn ru64(endian: std.builtin.Endian, data: []const u8, off: usize) !u64 {
    const b = try sliceAt(data, off, 8);
    var v: u64 = 0;
    var i: usize = 0;
    while (i < 8) : (i += 1) v |= @as(u64, b[i]) << @intCast(i * 8);
    return if (endian == .little) v else @byteSwap(v);
}

pub fn cstrAt(data: []const u8, off: usize, limit: usize) []const u8 {
    if (off >= limit or off >= data.len) return "";
    const end = @min(limit, data.len);
    var i = off;
    while (i < end and data[i] != 0) i += 1;
    return data[off..i];
}

pub fn parseElf(gpa: Allocator, data: []const u8) !Elf {
    if (data.len < 52 or data[0] != 0x7f or data[1] != 'E' or data[2] != 'L' or data[3] != 'F') {
        return error.NotElf;
    }
    const is64 = switch (data[4]) {
        1 => false,
        2 => true,
        else => return error.UnsupportedElfClass,
    };
    const endian: std.builtin.Endian = switch (data[5]) {
        1 => .little,
        2 => .big,
        else => return error.UnsupportedElfEndian,
    };
    const e = endian;
    // Header field offsets differ by class (ELF32 packs the pointer-sized
    // fields at half width, starting at entry).
    const shoff: u64 = if (is64) try ru64(e, data, 0x28) else try ru32(e, data, 32);
    const phoff: u64 = if (is64) try ru64(e, data, 32) else try ru32(e, data, 28);
    const entry: u64 = if (is64) try ru64(e, data, 24) else try ru32(e, data, 24);
    const phentsize_at: usize = if (is64) 54 else 42;
    const phnum_at: usize = if (is64) 56 else 44;
    const shentsize_at: usize = if (is64) 0x3a else 46;
    const shnum_at: usize = if (is64) 0x3c else 48;
    const shstrndx_at: usize = if (is64) 0x3e else 50;
    const shentsize = try ru16(e, data, shentsize_at);
    var shnum: u64 = try ru16(e, data, shnum_at);
    var shstrndx: usize = try ru16(e, data, shstrndx_at);

    const sections = blk: {
        if (shoff == 0) break :blk try gpa.alloc(ElfSection, 0);
        if (shnum == 0) {
            // Real count lives in section 0's sh_size.
            shnum = if (is64) try ru64(e, data, @intCast(shoff + 32)) else try ru32(e, data, @intCast(shoff + 20));
        }
        if (shstrndx == 0xffff) {
            shstrndx = if (is64) @intCast(try ru64(e, data, @intCast(shoff + 40))) else try ru32(e, data, @intCast(shoff + 24));
        }
        const stride: usize = if (shentsize == 0) (if (is64) 64 else 40) else shentsize;
        const list = try gpa.alloc(ElfSection, @intCast(shnum));
        for (list, 0..) |*sec, i| {
            const base: usize = @intCast(shoff + @as(u64, @intCast(i)) * @as(u64, @intCast(stride)));
            sec.index = i;
            sec.name_off = try ru32(e, data, base + 0);
            sec.typ = try ru32(e, data, base + 4);
            if (is64) {
                sec.flags = try ru64(e, data, base + 8);
                sec.addr = try ru64(e, data, base + 16);
                sec.offset = try ru64(e, data, base + 24);
                sec.size = try ru64(e, data, base + 32);
                sec.link = try ru32(e, data, base + 40);
                sec.info = try ru32(e, data, base + 44);
                sec.addralign = try ru64(e, data, base + 48);
                sec.entsize = try ru64(e, data, base + 56);
            } else {
                sec.flags = try ru32(e, data, base + 8);
                sec.addr = try ru32(e, data, base + 12);
                sec.offset = try ru32(e, data, base + 16);
                sec.size = try ru32(e, data, base + 20);
                sec.link = try ru32(e, data, base + 24);
                sec.info = try ru32(e, data, base + 28);
                sec.addralign = try ru32(e, data, base + 32);
                sec.entsize = try ru32(e, data, base + 36);
            }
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
        .is64 = is64,
        .typ = try ru16(e, data, 16),
        .machine = try ru16(e, data, 18),
        .entry = entry,
        .phoff = phoff,
        .phnum = try ru16(e, data, phnum_at),
        .phentsize = try ru16(e, data, phentsize_at),
        .shoff = shoff,
        .shentsize = shentsize,
        .shstrndx = shstrndx,
        .sections = sections,
    };
}

pub fn sectionBytes(elf: *const Elf, sec: *const ElfSection) ![]const u8 {
    if (sec.typ == SHT_NOBITS) return "";
    return sliceAt(elf.data, @intCast(sec.offset), @intCast(sec.size));
}

pub const ElfSym = struct {
    name: []const u8 = "",
    name_off: u32 = 0,
    info: u8 = 0,
    shndx: u16 = 0,
    value: u64 = 0,
    size: u64 = 0,
    file_offset: usize = 0,
};

pub fn parseSymbols(gpa: Allocator, elf: *const Elf, sec: *const ElfSection) ![]ElfSym {
    const default_size: usize = if (elf.is64) 24 else 16;
    const entsize: usize = if (sec.entsize == 0) default_size else @intCast(sec.entsize);
    if (entsize < default_size) return error.BadSymtab;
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
        if (elf.is64) {
            sym.info = elf.data[base + 4];
            sym.shndx = try ru16(elf.endian, elf.data, base + 6);
            sym.value = try ru64(elf.endian, elf.data, base + 8);
            sym.size = try ru64(elf.endian, elf.data, base + 16);
        } else {
            sym.value = try ru32(elf.endian, elf.data, base + 4);
            sym.size = try ru32(elf.endian, elf.data, base + 8);
            sym.info = elf.data[base + 12];
            sym.shndx = try ru16(elf.endian, elf.data, base + 14);
        }
        sym.name = cstrAt(strtab, sym.name_off, strtab.len);
    }
    return syms;
}

pub fn symbolLetter(elf: *const Elf, sym: *const ElfSym) u8 {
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

pub fn wildcardMatch(pattern: []const u8, text: []const u8) bool {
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
