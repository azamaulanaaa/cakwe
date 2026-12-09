// SPDX-License-Identifier: LGPL-2.1-only
//! Bundle a guest kernel image for libkrunfw.
//!
//! This is the Zig replacement for libkrunfw's `bin2cbundle.py`. It writes:
//!
//! - `blob.bin`: the contiguous kernel image libkrun maps into the guest
//! - `meta.zig`: the load and entry addresses `krunfw_get_kernel` reports
//!
//! x86_64 uses an ELF `vmlinux`; arm64 uses the raw `Image` at load address
//! `0x80000000`. The page size is a command-line argument: 64 KiB for Linux
//! and macOS, 4 KiB for Windows.

const std = @import("std");

fn readU16(b: []const u8, off: usize) u16 {
    return std.mem.readVarInt(u16, b[off..][0..2], .little);
}

fn readU32(b: []const u8, off: usize) u32 {
    return std.mem.readVarInt(u32, b[off..][0..4], .little);
}

fn readU64(b: []const u8, off: usize) u64 {
    return std.mem.readVarInt(u64, b[off..][0..8], .little);
}

const Format = enum {
    elf,
    raw,
};

fn parseFormat(value: []const u8) !Format {
    if (std.mem.eql(u8, value, "elf")) return .elf;
    if (std.mem.eql(u8, value, "raw")) return .raw;
    return error.BadFormat;
}

fn roundUp(value: u64, page: u64) u64 {
    return (value + page - 1) / page * page;
}

fn segmentFits(data_len: u64, offset: u64, size: u64) bool {
    return offset <= data_len and size <= data_len - offset;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const alloc = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 4 or args.len > 6) {
        std.debug.print(
            "usage: {s} <input> <blob-out> <meta-out> [page-size] [elf|raw]\n",
            .{args[0]},
        );
        return error.BadArgs;
    }
    const page: u64 = if (args.len >= 5)
        try std.fmt.parseInt(u64, args[4], 10)
    else
        65536;
    if (page < 4096 or !std.math.isPowerOfTwo(page)) return error.BadPageSize;
    const format: Format = if (args.len == 6)
        try parseFormat(args[5])
    else
        .elf;

    const data = try std.Io.Dir.cwd().readFileAlloc(
        io,
        args[1],
        alloc,
        .limited(512 * 1024 * 1024),
    );
    defer alloc.free(data);
    if (data.len == 0) return error.EmptyInput;

    var load_addr: u64 = 0;
    var entry_addr: u64 = 0;
    var size: u64 = 0;
    var blob: []u8 = undefined;

    switch (format) {
        .raw => {
            // arm64 Image: raw bytes copied to 0x80000000, padded to a page.
            load_addr = 0x8000_0000;
            entry_addr = 0x8000_0000;
            size = roundUp(@as(u64, @intCast(data.len)), page);
            blob = try alloc.alloc(u8, @intCast(size));
            @memset(blob, 0);
            @memcpy(blob[0..data.len], data);
        },
        .elf => {
            // x86_64 vmlinux: flatten PT_LOAD segments into one image.
            if (data.len < 64 or
                !std.mem.eql(u8, data[0..4], "\x7fELF") or
                data[4] != 2 or
                data[5] != 1)
            {
                return error.NotElf64LittleEndian;
            }
            if (readU16(data, 18) != 62) {
                return error.NotX86_64;
            }

            entry_addr = readU64(data, 24);
            const phoff = readU64(data, 32);
            const phentsize = readU16(data, 54);
            const phnum = readU16(data, 56);
            const data_len: u64 = @intCast(data.len);

            if (phentsize < 56 or phoff > data_len) return error.BadProgramHeader;
            if (phnum > (data_len - phoff) / phentsize) return error.BadProgramHeader;

            var found = false;
            var end_addr: u64 = 0;

            var i: usize = 0;
            while (i < phnum) : (i += 1) {
                const p = @as(usize, @intCast(phoff)) + i * phentsize;
                if (readU32(data, p) != 1) continue; // PT_LOAD
                const p_offset = readU64(data, p + 8);
                const p_paddr = readU64(data, p + 24);
                const p_filesz = readU64(data, p + 32);
                if (!segmentFits(data_len, p_offset, p_filesz)) return error.BadSegment;
                if (!found) {
                    load_addr = p_paddr;
                    found = true;
                } else if (p_paddr < load_addr) {
                    return error.BadSegment;
                }
                if (p_filesz > std.math.maxInt(u64) - p_paddr) return error.BadSegment;
                if (p_paddr + p_filesz > end_addr) end_addr = p_paddr + p_filesz;
            }
            if (!found) return error.NoLoadSegments;

            size = roundUp(end_addr - load_addr, page);
            if (entry_addr < load_addr or entry_addr >= load_addr + size) return error.BadEntryAddress;
            blob = try alloc.alloc(u8, @intCast(size));
            @memset(blob, 0);

            i = 0;
            while (i < phnum) : (i += 1) {
                const p = @as(usize, @intCast(phoff)) + i * phentsize;
                if (readU32(data, p) != 1) continue;
                const p_offset = readU64(data, p + 8);
                const p_paddr = readU64(data, p + 24);
                const p_filesz = readU64(data, p + 32);
                if (!segmentFits(data_len, p_offset, p_filesz)) return error.BadSegment;
                if (p_paddr < load_addr) return error.BadSegment;
                const start: usize = @intCast(p_offset);
                const n: usize = @intCast(p_filesz);
                const dst: usize = @intCast(p_paddr - load_addr);
                if (dst > blob.len or n > blob.len - dst) return error.BadSegment;
                @memcpy(blob[dst .. dst + n], data[start .. start + n]);
            }
        },
    }
    defer alloc.free(blob);

    {
        const f = try std.Io.Dir.cwd().createFile(io, args[2], .{});
        defer f.close(io);
        try f.writeStreamingAll(io, blob);
    }
    {
        var meta_buf: [256]u8 = undefined;
        const meta = try std.fmt.bufPrint(
            &meta_buf,
            "pub const load: usize = 0x{x};\npub const entry: usize = 0x{x};\n",
            .{ load_addr, entry_addr },
        );
        const f = try std.Io.Dir.cwd().createFile(io, args[3], .{});
        defer f.close(io);
        try f.writeStreamingAll(io, meta);
    }
    {
        var buf: [256]u8 = undefined;
        var writer = std.Io.File.stdout().writer(io, &buf);
        writer.interface.print(
            "load=0x{x} entry=0x{x} size={d}\n",
            .{ load_addr, entry_addr, size },
        ) catch {};
        writer.interface.flush() catch {};
    }
}
