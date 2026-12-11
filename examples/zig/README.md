# Cakwe Zig example

This example builds a small Zig program. It then runs the program
inside a cakwe guest.

## Requirements

- Zig 0.14.1 on the host, for the host and static-binary sections.
  The in-guest job installs Zig with `apk` instead.
- Cakwe

## Build and test on the host

```sh
zig build test
zig build
./zig-out/bin/cakwe_zig_example
```

The program prints a greeting. It also prints the word count.

## Run the static binary in a guest

Build a static binary for the guest architecture. The build below
targets x86_64 Linux with musl. Match the target to the host machine.

```sh
zig build -Dtarget=x86_64-linux-musl -Doptimize=ReleaseSafe
mkdir -p zigbin
cp zig-out/bin/cakwe_zig_example zigbin/
cakwe run --data-dir ./zigbin:/data alpine:3.22 /data/cakwe_zig_example
```

The binary runs as the guest command. It needs no loader and no
shared library in the guest. The `--data-dir` option snapshots the
host directory for the job. There is no read-only suffix. The guest
mount is writable, but cakwe discards guest writes. The host
directory never changes. The run output shows the greeting from
the guest.

## Build inside the guest with cakwe.yaml

`cakwe.yaml` builds the example inside the guest. The `data`
entry snapshots this directory to `/work` for the whole job. The
guest writes to a private per-job copy. Cakwe discards those writes
at the end of the job. Build output therefore stays in the guest.
The `.cakweignore` file in this directory excludes `zig-out/`,
`.zig-cache/`, and `zigbin/` from the snapshot.
It never enters the guest.

Setup creates no volume. Cakwe creates the `zig-cache` volume when the job
first mounts it. Run this command from the repository root:

```sh
cakwe run --file examples/zig/cakwe.yaml
```

The job installs Zig with `apk`. It then runs format, test, build,
docs, and the program.

The docs step passes `-Ddocs`. The executable emits documentation only
when the option is set. Zig 0.14.1 can fail a build that emits docs:

```text
error: unable to open directory '/zig-cache/b/<hash>': FileNotFound
```

The docs copy runs in parallel with the `builtin.zig` write and can open
the global cache directory before the write creates it. Without `-Ddocs`,
no docs copy runs. This is a Zig race, not a cakwe error. The failure
depends on timing, so a retry can pass. See
<https://github.com/ziglang/zig/issues/21881>.

To bring build output back to the host, write it to a volume in a
step. Export the volume after the job. The export writes a
directory. It does not write a tar archive:

```sh
cakwe volume export zig-cache ./zig-cache-out
```

The guest agent writes `/etc/resolv.conf` at boot. It uses fixed
public resolvers (1.1.1.1, then 1.0.0.1), identical on every host:
guest DNS is isolated from the host resolver by design. The default per-job upper disk is
sized from the planned rootfs base disk, which adds at least 512MiB
of slack. Guest package installs such as Zig plus LLVM therefore fit
on the upper disk.

## Layout

- `src/root.zig` holds the greeting helpers. Unit tests live there.
- `src/main.zig` holds the executable entry point.
- `build.zig` builds the executable, the tests, the format check,
  and the documentation (with `-Ddocs`).
- `cakwe.yaml` holds the in-guest build job.
- `.cakweignore` excludes local build output from the snapshot.
