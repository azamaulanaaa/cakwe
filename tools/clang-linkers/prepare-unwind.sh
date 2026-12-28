#!/bin/sh
# Build or reuse the static aarch64 libunwind compatibility directory.
# Usage: prepare-unwind.sh <work-dir> <clang-resource-dir> <sysroot-or-empty>
set -eu

work=$1
resource=$2
sysroot=$3
compatibility_dir="$work/compatibility"
stamp="$work/stamp"
version=1.8.3
url="https://github.com/libunwind/libunwind/releases/download/v1.8.3/libunwind-1.8.3.tar.gz"
sha="be30d910e67f58d82e753231f1357f326a1a088acf126b21ff77e60aab19b90b"
expected_stamp=$(printf '%s\n%s\n%s\n%s\n' "$version" "$sha" "$resource" "$sysroot")

stamp_matches() {
  [ -f "$stamp" ] && [ "$(cat "$stamp")" = "$expected_stamp" ]
}

complete() {
  stamp_matches \
    && [ -f "$compatibility_dir/libgcc_s.so" ] \
    && [ -f "$compatibility_dir/libgcc.a" ] \
    && [ -f "$compatibility_dir/libgcc_eh.a" ] \
    && [ -f "$compatibility_dir/libunwind.a" ]
}

if complete; then
  exit 0
fi

mkdir -p "$work"
lock="$work/.lock"
while ! mkdir "$lock" 2>/dev/null; do
  if complete; then
    exit 0
  fi
  sleep 1
done
cleanup() {
  rmdir "$lock" 2>/dev/null || true
}
trap cleanup EXIT HUP INT TERM

if complete; then
  exit 0
fi

tarball="$work/libunwind-$version.tar.gz"
if [ ! -f "$tarball" ] || [ "$(sha256sum "$tarball" | cut -d' ' -f1)" != "$sha" ]; then
  rm -f "$tarball" "$tarball.tmp"
  curl -fsSL --retry 3 -o "$tarball.tmp" "$url"
  if [ "$(sha256sum "$tarball.tmp" | cut -d' ' -f1)" != "$sha" ]; then
    echo "the libunwind download has the wrong SHA-256" >&2
    rm -f "$tarball.tmp"
    exit 1
  fi
  mv "$tarball.tmp" "$tarball"
fi

source_root="$work/source"
rm -rf "$source_root" "$compatibility_dir"
mkdir -p "$source_root"
tar -xzf "$tarball" -C "$source_root"
src="$source_root/libunwind-$version"

shell_quote() {
  printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

cc="$work/configure-clang"
if [ -n "$sysroot" ]; then
  printf '#!/bin/sh\nexec %s --target=aarch64-linux-gnu --sysroot=%s -resource-dir=%s --rtlib=compiler-rt -fuse-ld=lld "$@"\n' \
    "$(shell_quote clang)" "$(shell_quote "$sysroot")" "$(shell_quote "$resource")" > "$cc"
else
  printf '#!/bin/sh\nexec %s --target=aarch64-linux-gnu -resource-dir=%s --rtlib=compiler-rt -fuse-ld=lld "$@"\n' \
    "$(shell_quote clang)" "$(shell_quote "$resource")" > "$cc"
fi
chmod +x "$cc"

ar=llvm-ar
if ! command -v "$ar" >/dev/null 2>&1; then
  ar=ar
fi
ranlib=llvm-ranlib
if ! command -v "$ranlib" >/dev/null 2>&1; then
  ranlib=ranlib
fi
jobs=${JOBS:-4}
case "$jobs" in
  ''|*[!0-9]*|0) jobs=4 ;;
esac
if [ "$jobs" -gt 8 ]; then
  jobs=8
fi

log="$work/build.log"
if ! (cd "$src" && sh ./configure --host=aarch64-linux-gnu --prefix="$work/install" \
  --enable-static --disable-shared --enable-cxx-exceptions \
  --disable-coredump --disable-documentation --disable-tests \
  CC="$cc" AR="$ar" RANLIB="$ranlib" CFLAGS="-O2 -fPIC" >"$log" 2>&1); then
  cat "$log" >&2
  exit 1
fi
if ! (cd "$src" && make -C src -j "$jobs" >>"$log" 2>&1); then
  cat "$log" >&2
  exit 1
fi

built="$src/src/.libs/libunwind.a"
builtins="$resource/lib/linux/libclang_rt.builtins-aarch64.a"
if [ ! -f "$built" ]; then
  echo "the libunwind build did not produce $built" >&2
  exit 1
fi
if [ ! -f "$builtins" ]; then
  echo "the compiler-rt build does not hold $builtins" >&2
  exit 1
fi

mkdir -p "$compatibility_dir"
cp "$built" "$compatibility_dir/libunwind.a"
cp "$built" "$compatibility_dir/libgcc_eh.a"
cp "$builtins" "$compatibility_dir/libgcc.a"
printf 'INPUT("%s" "%s")\n' "$compatibility_dir/libunwind.a" "$compatibility_dir/libgcc.a" > "$compatibility_dir/libgcc_s.so"
printf '%s\n%s\n%s\n%s\n' "$version" "$sha" "$resource" "$sysroot" > "$stamp"
