// SPDX-License-Identifier: LGPL-2.1-only
//! Target matrix and kernel quirks for the libkrunfw Zig driver.

const std = @import("std");
const config = @import("config.zig");

pub const LIBKRUNFW_REF = "v6.0.0";
pub const LIBKRUNFW_COMMIT = "0197bbc420fdeed30831065ee83bc7450e23db03";
// Only KERNEL_COMMIT and KERNEL_SHA256 change on a kernel bump. The
// directory and tarball names below are stable local staging paths.
pub const KERNEL_COMMIT = "7da3f420c2531f5e6ef2d81e4a9ba65112c2feea";
pub const KERNEL_DIR = "linux-kernel";
pub const KERNEL_TARBALL = "tarballs/kernel.tar.gz";
pub const KERNEL_SHA256 = "3d87857ee9cb95bd621ee4a9f67486ecbf9eb13531cbf3ce1666bc56b420e74a";
pub const KBUILD_TIMESTAMP = "Wed Nov 25 03:57:23 PM CET 2026";

pub const Status = enum { tested, experimental, blocked, unsupported };
pub const BundleFormat = enum { elf, raw };

pub const Quirk = enum {
    disable_compat_vdso,
    disable_guest_kvm,
    enable_hyperv_arm64,

    pub fn changes(q: Quirk) []const config.Change {
        return switch (q) {
            .disable_compat_vdso => &.{.{ .enable = false, .symbol = "COMPAT_VDSO" }},
            .disable_guest_kvm => &.{.{ .enable = false, .symbol = "KVM" }},
            // On arm64, HYPERV depends on ARM64 && !CPU_BIG_ENDIAN. The x86
            // symbols HYPERVISOR_GUEST, HYPERV_TIMER, HYPERV_UTILS, and
            // PCI_HYPERV do not exist or do not apply here.
            .enable_hyperv_arm64 => &.{.{ .enable = true, .symbol = "HYPERV" }},
        };
    }

    pub fn reason(q: Quirk) []const u8 {
        return switch (q) {
            .disable_compat_vdso => "Kbuild builds the 32-bit vDSO with an arm32 target.",
            .disable_guest_kvm => "Cakwe uses the host hypervisor. The hyp code needs EL2 features.",
            .enable_hyperv_arm64 => "The arm64 Windows guest needs Hyper-V core support.",
        };
    }
};

pub const Spec = struct {
    kernel_config: []const u8,
    kernel_arch: ?[]const u8,
    bundle_input: []const u8,
    bundle_format: BundleFormat,
    page_size: u32,
    zig_cc_target: []const u8,
    zig_target: []const u8,
    lib_name: []const u8,
    default_out: []const u8,
    link_args: []const []const u8 = &.{},
    binutils_prefix: []const u8 = "",
    status: Status,
    quirks: []const Quirk = &.{},
};

pub const Target = enum {
    linux_amd64,
    linux_arm64,
    windows_amd64,
    windows_arm64,
    macos_arm64,

    pub fn spec(t: Target) Spec {
        return switch (t) {
            .linux_amd64 => .{
                .kernel_config = "config-libkrunfw_x86_64",
                .kernel_arch = null,
                .bundle_input = "vmlinux",
                .bundle_format = .elf,
                .page_size = 65536,
                .zig_cc_target = "x86_64-linux-musl",
                .zig_target = "x86_64-linux-gnu",
                .lib_name = "libkrunfw.so.6.0.0",
                .default_out = "out",
                .link_args = &.{"-fsoname=libkrunfw.so.6"},
                .status = .tested,
            },
            .windows_amd64 => .{
                .kernel_config = "config-libkrunfw-windows_x86_64",
                .kernel_arch = null,
                .bundle_input = "vmlinux",
                .bundle_format = .elf,
                .page_size = 4096,
                .zig_cc_target = "x86_64-linux-musl",
                .zig_target = "x86_64-windows-gnu",
                .lib_name = "libkrunfw.dll",
                .default_out = "out-windows",
                .status = .blocked,
            },
            .linux_arm64 => .{
                .kernel_config = "config-libkrunfw_aarch64",
                .kernel_arch = "arm64",
                .bundle_input = "arch/arm64/boot/Image",
                .bundle_format = .raw,
                .page_size = 65536,
                .zig_cc_target = "aarch64-linux-musl",
                .zig_target = "aarch64-linux-gnu",
                .lib_name = "libkrunfw-aarch64-linux.so.6.0.0",
                .default_out = "out-linux-aarch64",
                .link_args = &.{"-fsoname=libkrunfw.so.6"},
                .binutils_prefix = "aarch64-linux-gnu-",
                .status = .experimental,
                .quirks = &.{ .disable_compat_vdso, .disable_guest_kvm },
            },
            .windows_arm64 => .{
                .kernel_config = "config-libkrunfw_aarch64",
                .kernel_arch = "arm64",
                .bundle_input = "arch/arm64/boot/Image",
                .bundle_format = .raw,
                .page_size = 4096,
                .zig_cc_target = "aarch64-linux-musl",
                .zig_target = "aarch64-windows-gnu",
                .lib_name = "libkrunfw-aarch64-windows.dll",
                .default_out = "out-windows-aarch64",
                .binutils_prefix = "aarch64-linux-gnu-",
                .status = .blocked,
                .quirks = &.{ .disable_compat_vdso, .disable_guest_kvm, .enable_hyperv_arm64 },
            },
            .macos_arm64 => .{
                .kernel_config = "config-libkrunfw_aarch64",
                .kernel_arch = "arm64",
                .bundle_input = "arch/arm64/boot/Image",
                .bundle_format = .raw,
                .page_size = 65536,
                .zig_cc_target = "aarch64-linux-musl",
                .zig_target = "aarch64-macos",
                .lib_name = "libkrunfw-aarch64-macos.dylib",
                .default_out = "out-macos-aarch64",
                .binutils_prefix = "aarch64-linux-gnu-",
                .status = .experimental,
                .quirks = &.{ .disable_compat_vdso, .disable_guest_kvm },
            },
        };
    }

    pub fn fromName(name: []const u8) ?Target {
        const info = @typeInfo(Target).@"enum";
        inline for (info.field_names, info.field_values) |field_name, field_value| {
            if (std.mem.eql(u8, field_name, name)) return @as(Target, @fromBackingInt(@intCast(field_value)));
        }
        if (std.mem.eql(u8, name, "linux") or std.mem.eql(u8, name, "linux-x86_64")) return .linux_amd64;
        if (std.mem.eql(u8, name, "windows") or std.mem.eql(u8, name, "windows-x86_64")) return .windows_amd64;
        if (std.mem.eql(u8, name, "linux-aarch64")) return .linux_arm64;
        if (std.mem.eql(u8, name, "windows-aarch64")) return .windows_arm64;
        if (std.mem.eql(u8, name, "macos-aarch64")) return .macos_arm64;
        return null;
    }

    pub fn fromTriple(triple: []const u8) ?Target {
        if (std.mem.eql(u8, triple, "x86_64-unknown-linux-gnu") or
            std.mem.eql(u8, triple, "x86_64-unknown-linux-musl")) return .linux_amd64;
        if (std.mem.eql(u8, triple, "aarch64-unknown-linux-gnu") or
            std.mem.eql(u8, triple, "aarch64-unknown-linux-musl")) return .linux_arm64;
        if (std.mem.eql(u8, triple, "x86_64-pc-windows-gnu") or
            std.mem.eql(u8, triple, "x86_64-pc-windows-msvc")) return .windows_amd64;
        if (std.mem.eql(u8, triple, "aarch64-pc-windows-gnu") or
            std.mem.eql(u8, triple, "aarch64-pc-windows-msvc")) return .windows_arm64;
        if (std.mem.eql(u8, triple, "aarch64-apple-darwin")) return .macos_arm64;
        return null;
    }
};
