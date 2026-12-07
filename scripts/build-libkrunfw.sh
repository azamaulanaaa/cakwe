#!/usr/bin/env bash
# Build libkrunfw from source for every cakwe host target.
#
# Variants:
#   linux-x86_64     libkrunfw-x86_64-linux.so.6.0.0
#   linux-aarch64    libkrunfw-aarch64-linux.so.6.0.0
#   windows-x86_64   libkrunfw-x86_64-windows.dll
#   windows-aarch64  libkrunfw-aarch64-windows.dll
#   macos-aarch64    libkrunfw-aarch64-macos.dylib
#
# Usage:
#   scripts/build-libkrunfw.sh [variant ...]        (default: all)
#
# Environment:
#   LIBKRUNFW_DIR   libkrunfw checkout (default: ./libkrunfw, clone
#                   https://github.com/containers/libkrunfw there first)
#   OUT_DIR         artifact directory (default: dist/libkrunfw)
#   JOBS            parallel kernel jobs (default: nproc)
#
# Host needs a kernel build toolchain per selected variant:
#   make gcc bc bison flex libelf-dev libssl-dev python3-pyelftools
#   plus gcc-aarch64-linux-gnu (arm64 variants),
#   gcc-mingw-w64-x86-64 (windows-x86_64, final link only), and
#   clang with lld (windows-aarch64 and macos-aarch64 final links).
#
# arm64 notes: the kernel calls this arch "arm64"; libkrunfw calls it
# "aarch64". Upstream builds arm64 variants only on arm64 hosts. From
# x86_64 hosts this script drives the kernel and bundle by hand.
# Windows arm64 has no upstream config: it derives from the arm64
# Linux config plus the Hyper-V options of the Windows x86_64 config.
#
# Output: the artifacts plus SHA256SUMS. Paste the hashes into
# crates/cakwe-vm/build.rs and publish the files where
# CAKWE_LIBKRUNFW_URL_BASE points. cakwe then embeds them with
# CAKWE_LIBKRUNFW_DOWNLOAD=1 (the default), or use them directly
# with CAKWE_LIBKRUNFW_BIN.
set -euo pipefail

LIBKRUNFW_DIR="${LIBKRUNFW_DIR:-./libkrunfw}"
OUT_DIR="${OUT_DIR:-dist/libkrunfw}"
JOBS="${JOBS:-$(nproc)}"
KERNEL_TARBALL="tarballs/libkrunfw-linux-7.3.x.tar.gz"
KERNEL_DIR="linux-libkrunfw-linux-7.3.x"
KERNEL_REMOTE="https://github.com/libkrun/linux/archive/refs/heads/libkrunfw-linux-7.3.x.tar.gz"

die() {
    echo "build-libkrunfw: $*" >&2
    exit 1
}

command -v make >/dev/null || die "make not found. Install a kernel build toolchain."
command -v python3 >/dev/null || die "python3 not found (bin2cbundle.py needs pyelftools)."
[ -f "$LIBKRUNFW_DIR/Makefile" ] || die "$LIBKRUNFW_DIR/Makefile not found. Clone https://github.com/containers/libkrunfw into $LIBKRUNFW_DIR or set LIBKRUNFW_DIR."

mkdir -p "$OUT_DIR"

prepare() {
    # $1 = kernel config file name inside the libkrunfw checkout
    # $2 = extra assignments for the kernel build (arch, cross compiler)
    local config="$1"
    local arch_args="${2:-}"
    make -C "$LIBKRUNFW_DIR" clean >/dev/null
    if [ ! -f "$LIBKRUNFW_DIR/$KERNEL_TARBALL" ]; then
        echo "build-libkrunfw: downloading kernel tarball"
        mkdir -p "$LIBKRUNFW_DIR/tarballs"
        curl -fsSL "$KERNEL_REMOTE" -o "$LIBKRUNFW_DIR/$KERNEL_TARBALL"
    fi
    rm -rf "$LIBKRUNFW_DIR/$KERNEL_DIR"
    tar --no-same-owner -xf "$LIBKRUNFW_DIR/$KERNEL_TARBALL" -C "$LIBKRUNFW_DIR" \
        || tar -xf "$LIBKRUNFW_DIR/$KERNEL_TARBALL" -C "$LIBKRUNFW_DIR"
    cp "$LIBKRUNFW_DIR/$config" "$LIBKRUNFW_DIR/$KERNEL_DIR/.config"
    # shellcheck disable=SC2086 # arch_args is a deliberate word list
    make -C "$LIBKRUNFW_DIR/$KERNEL_DIR" $arch_args olddefconfig >/dev/null
}

cross_prefix() {
    # Echo the cross gcc prefix for arm64 kernel builds on this host.
    if [ "$(uname -m)" = "aarch64" ]; then
        echo ""
    else
        command -v aarch64-linux-gnu-gcc >/dev/null \
            || die "aarch64-linux-gnu-gcc not found. Install gcc-aarch64-linux-gnu."
        echo "aarch64-linux-gnu-"
    fi
}

build_arm64_image() {
    # Build arch/arm64/boot/Image from the prepared tree. $1 = cross prefix.
    make -C "$LIBKRUNFW_DIR/$KERNEL_DIR" ARCH=arm64 CROSS_COMPILE="$1" -j"$JOBS"
}

bundle() {
    # $1 = target OS for bin2cbundle (Linux, Darwin, Windows)
    # $2 = bundle type (vmlinux, Image)
    # $3 = kernel image path
    python3 "$LIBKRUNFW_DIR/bin2cbundle.py" --os "$1" -t "$2" "$3" \
        "$LIBKRUNFW_DIR/kernel.c"
}

build_linux_x86_64() {
    prepare config-libkrunfw_x86_64
    make -C "$LIBKRUNFW_DIR" -j"$JOBS"
    cp "$LIBKRUNFW_DIR/libkrunfw.so.6.0.0" "$OUT_DIR/libkrunfw-x86_64-linux.so.6.0.0"
    echo "built $OUT_DIR/libkrunfw-x86_64-linux.so.6.0.0"
}

build_linux_aarch64() {
    local cross
    cross="$(cross_prefix)"
    prepare config-libkrunfw_aarch64 "ARCH=arm64 CROSS_COMPILE=$cross"
    build_arm64_image "$cross"
    bundle Linux Image "$LIBKRUNFW_DIR/$KERNEL_DIR/arch/arm64/boot/Image"
    "${cross}gcc" -fPIC -DABI_VERSION=6 -shared -Wl,-soname,libkrunfw.so.6 \
        -o "$LIBKRUNFW_DIR/libkrunfw.so.6.0.0" "$LIBKRUNFW_DIR/kernel.c"
    "${cross}strip" "$LIBKRUNFW_DIR/libkrunfw.so.6.0.0" || true
    cp "$LIBKRUNFW_DIR/libkrunfw.so.6.0.0" "$OUT_DIR/libkrunfw-aarch64-linux.so.6.0.0"
    echo "built $OUT_DIR/libkrunfw-aarch64-linux.so.6.0.0"
}

build_windows_x86_64() {
    command -v x86_64-w64-mingw32-gcc >/dev/null \
        || die "x86_64-w64-mingw32-gcc not found. Install gcc-mingw-w64-x86-64."
    prepare config-libkrunfw-windows_x86_64
    make -C "$LIBKRUNFW_DIR" OS=Windows -j"$JOBS"
    cp "$LIBKRUNFW_DIR/libkrunfw.dll" "$OUT_DIR/libkrunfw-x86_64-windows.dll"
    echo "built $OUT_DIR/libkrunfw-x86_64-windows.dll"
}

build_windows_aarch64() {
    command -v clang >/dev/null || die "clang not found. Install clang and lld for the arm64 DLL link."
    local cross
    cross="$(cross_prefix)"
    prepare config-libkrunfw_aarch64 "ARCH=arm64 CROSS_COMPILE=$cross"
    # Mirror the Windows x86_64 config's Hyper-V guest options.
    "$LIBKRUNFW_DIR/$KERNEL_DIR/scripts/config" --file "$LIBKRUNFW_DIR/$KERNEL_DIR/.config" \
        --enable HYPERVISOR_GUEST --enable HYPERV --enable HYPERV_TIMER \
        --enable HYPERV_UTILS --enable PCI_HYPERV
    make -C "$LIBKRUNFW_DIR/$KERNEL_DIR" ARCH=arm64 CROSS_COMPILE="$cross" olddefconfig >/dev/null
    build_arm64_image "$cross"
    bundle Windows Image "$LIBKRUNFW_DIR/$KERNEL_DIR/arch/arm64/boot/Image"
    # No mingw arm64 toolchain is packaged for Linux hosts, so link with
    # clang + lld in nostdlib mode. The bundle calls nothing from a CRT.
    # The stub supplies the DLL entry point the COFF link expects.
    local stub="$LIBKRUNFW_DIR/dllmain-stub.c"
    printf '%s\n' 'int DllMainCRTStartup(void *h, unsigned long reason, void *reserved) { (void)h; (void)reason; (void)reserved; return 1; }' >"$stub"
    clang -target aarch64-windows-gnu -fuse-ld=lld -shared -nostdlib \
        -DABI_VERSION=6 -O2 -o "$LIBKRUNFW_DIR/libkrunfw.dll" \
        "$LIBKRUNFW_DIR/kernel.c" "$stub" \
        -Wl,--kill-at -Wl,--nxcompat
    cp "$LIBKRUNFW_DIR/libkrunfw.dll" "$OUT_DIR/libkrunfw-aarch64-windows.dll"
    echo "built $OUT_DIR/libkrunfw-aarch64-windows.dll"
}

build_macos_aarch64() {
    command -v clang >/dev/null || die "clang not found. Install clang and lld for the Mach-O link."
    local cross
    cross="$(cross_prefix)"
    # The macOS library wraps the same arm64 Image as the Linux one.
    # Build it fresh: a tree left by another variant has another config.
    prepare config-libkrunfw_aarch64 "ARCH=arm64 CROSS_COMPILE=$cross"
    build_arm64_image "$cross"
    bundle Darwin Image "$LIBKRUNFW_DIR/$KERNEL_DIR/arch/arm64/boot/Image"
    # The bundle calls nothing from libSystem. Link with clang + lld in
    # nostdlib mode: no macOS SDK sysroot is needed on any host OS.
    clang -target arm64-apple-darwin -fuse-ld=lld -shared -nostdlib \
        -DABI_VERSION=6 -O2 \
        -Wl,-install_name,@rpath/libkrunfw.6.dylib \
        -o "$LIBKRUNFW_DIR/libkrunfw.6.dylib" "$LIBKRUNFW_DIR/kernel.c"
    cp "$LIBKRUNFW_DIR/libkrunfw.6.dylib" "$OUT_DIR/libkrunfw-aarch64-macos.dylib"
    echo "built $OUT_DIR/libkrunfw-aarch64-macos.dylib"
}

selected=("$@")
want() {
    [ "${#selected[@]}" -eq 0 ] && return 0
    local v
    for v in "${selected[@]}"; do [ "$v" = "$1" ] && return 0; done
    return 1
}

want linux-x86_64 && build_linux_x86_64
want linux-aarch64 && build_linux_aarch64
want windows-x86_64 && build_windows_x86_64
want windows-aarch64 && build_windows_aarch64
want macos-aarch64 && build_macos_aarch64

(cd "$OUT_DIR" && sha256sum libkrunfw-* > SHA256SUMS)
echo "wrote $OUT_DIR/SHA256SUMS:"
cat "$OUT_DIR/SHA256SUMS"
