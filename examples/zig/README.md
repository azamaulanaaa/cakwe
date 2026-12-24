# Cakwe Zig example

A tiny Zig program that prints a greeting and counts its words.
Build and run it three ways: on your machine, as a static binary in
a guest (a small VM), or built entirely inside a guest.

Run the first two sections from this directory.

## On your machine

You need Zig 0.14.1 for this section.

```sh
zig build test
zig build
./zig-out/bin/cakwe_zig_example
```

You get:

```text
Hello, cakwe from Zig!
words in greeting: 4
```

## Static binary in a guest

Build a static binary for x86_64 Linux, then run it in an Alpine
guest. On an ARM machine, use `-Dtarget=aarch64-linux-musl` instead.
A static binary needs no loader or libraries in the guest.

```sh
zig build -Dtarget=x86_64-linux-musl -Doptimize=ReleaseSafe
mkdir -p zigbin
cp zig-out/bin/cakwe_zig_example zigbin/
cakwe run --data-dir ./zigbin:/data alpine:3.22 /data/cakwe_zig_example
```

`--data-dir` copies `zigbin/` into the guest at `/data`. The guest
can write there, but cakwe throws guest writes away, so your host
directory never changes.

## Built inside a guest

`cakwe.yaml` runs the whole flow in the guest: install Zig with apk,
check formatting, run the tests, build the program, emit docs, and
run it. From the repository root:

```sh
cakwe run --file examples/zig/cakwe.yaml
```

The job copies this directory to `/work` in the guest. Steps mount
two volumes (named disks cakwe mounts in the guest). `zig-cache`
holds Zig's global cache at `/zig-cache`. `zig-out` holds build
output at `/work/zig-out`, ready to export after the job. The build
step starts both fresh each run.

A small Zig quirk: the docs step builds docs twice. Zig 0.14.1 can
race itself opening the cache directory, and the emitted docs copy
races the `builtin.zig` write. The first build creates the cache
directory, so the second one passes. See
<https://github.com/ziglang/zig/issues/21881>.

## Get files out of the guest

The `zig-out` volume is the way back. Export it to a directory on
your machine after a run:

```sh
cakwe volume export zig-out ./zig-out-export
```

You get the build output as it landed in the guest: `bin/` with the
program and `docs/` with the documentation.

## Layout

- `src/main.zig` — the program entry point.
- `src/root.zig` — greeting helpers and their tests.
- `build.zig` — build, run, test, format, and docs steps.
- `build.zig.zon` — the Zig package manifest (minimum Zig 0.14.1, no dependencies).
- `cakwe.yaml` — the guest job above.
