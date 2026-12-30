# Configuration

This document covers jobs, steps, environments, resources, volumes, snapshots, caches, and the `.cakweignore` file.

## Jobs and configuration

For multi-step jobs, use a YAML file (version 1). This example is taken from the proven job in examples/zig/cakwe.yaml (its header comments are omitted) — it builds a small Zig program inside the guest:

```yaml
version: "1"
image: alpine:3.22
cwd: /work
timeout: "600s"
env:
  CI: "true"
  ZIG_GLOBAL_CACHE_DIR: "/zig-cache"
# One CPU is plenty for this example.
resources:
  vcpus: 1
  memory: 2GiB
  disk: 4GiB
data:
  - dir: .
    path: /work
steps:
  - name: install-zig
    cmd: ["apk", "add", "--no-cache", "zig"]
  - name: version
    cmd: ["zig", "version"]
  - name: fmt
    cmd: ["zig", "build", "fmt"]
  # Tests keep their own local cache. A shared local cache can fail
  # the next plain build.
  - name: test
    cmd: ["zig", "build", "--cache-dir", "/tmp/zig-test-cache", "test"]
    timeout: "300s"
    volumes:
      - name: zig-cache
        path: /zig-cache
        size: 512MiB
  - name: build
    cmd: ["zig", "build", "-Doptimize=ReleaseSafe"]
    volumes:
      - name: zig-cache
        path: /zig-cache
        size: 512MiB
        fresh: true
      - name: zig-out
        path: /work/zig-out
        size: 128MiB
        fresh: true
  # Docs build twice. Zig 0.14.1 can race itself opening the cache
  # directory. The first build creates it, so the second passes.
  # See README.md.
  - name: docs
    run: zig build -Ddocs docs || zig build -Ddocs docs; test -f zig-out/docs/index.html && ls zig-out/docs
    volumes:
      - name: zig-cache
        path: /zig-cache
        size: 512MiB
      - name: zig-out
        path: /work/zig-out
        size: 128MiB
  - name: run
    cmd: ["/work/zig-out/bin/cakwe_zig_example"]
    volumes:
      - name: zig-out
        path: /work/zig-out
        size: 128MiB
```

```sh
cakwe config check examples/zig/cakwe.yaml   # check a file without running it ('-' reads stdin)
cakwe config fmt examples/zig/cakwe.yaml     # format a file in place
cakwe run --file examples/zig/cakwe.yaml     # run it
```

- Run these from the repository root.
- The data entry snapshots the directory containing the YAML file (examples/zig/), so copy that whole directory — not just the YAML — when adapting the example.
- The docs step's “See README.md” comment refers to examples/zig/README.md.

**Steps:**

- Each step sets exactly one command form:
  - run — a shell script.
  - cmd — an argument list; the program is the first element.
- Optional per step: env, env_unset, cwd, timeout, volumes, network.
- A step network value overrides the job value for that step only. The next step gets the job value again.

**Job level:**

- Optional: cwd (default for steps without one), env, env_unset, timeout, platform, resources, data, volumes.

**Volumes:**

- A missing volume is created before the job starts.
- size sets a new volume's virtual size.
- fresh: true wipes the volume contents at mount time.
- overlay: true mounts the volume as an overlay over the image directory instead of a plain directory.
- A writable volume mount uses ext4 discard, so ext4 reports freed blocks to the virtual disk as discard requests.
- Before boot, cakwe reports volume preparation with the volume name in parentheses, byte progress, and elapsed time. A volume that loads from the store shows the load bytes. A volume that needs a new local copy shows the conversion bytes. A failed or stopped preparation keeps its progress state visible until the error line. For example, a volume line starts with `[cakwe] volume (cache):`.
- Before boot, cakwe reports snapshot disk preparation with the guest mount path, byte progress, and elapsed time. The snapshot phase starts after the snapshot spool is ready.
- When a named volume or cache saves a standalone snapshot-free qcow2 image, cakwe compacts it before zstd. A save skips compaction when the image has no zero mapping range to reclaim. A save reports volume compaction progress before the zstd save progress. A skipped or unsupported preflight reports no compact events. A compaction that stops early reports that it stopped. A cancelled save reports a cancellation line and keeps its local copy for a later retry. Background volume saves use the manager progress sink. Server background saves log each stage boundary, while byte progress stays at debug level and obeys a throttle for each concurrent volume stage. When the compacted file is smaller, it replaces the local working image before zstd to lower temporary disk use. The manager tries to remove the session hard link at volume handoff. When the removal succeeds, the replacement releases the old inode before zstd. A failed removal logs a warning and does not stop the save. Unreferenced and discarded clusters then leave the stored archive. The virtual disk size stays the same. Other qcow2 images are compressed unchanged. The stored archive format is zstd only; a stored archive in any other format is invalid. The manager replaces a corrupt stored volume copy with a fresh empty volume.
- An existing volume with a different size is an error.
- A mount path with a . or .. segment is rejected.

**Data entries:**

- dir is a host directory; path is an absolute guest mount path.
- A relative dir resolves against the configuration file's directory.
- With stdin input (-), a relative dir resolves against the current directory.
- An absolute dir is valid.
- In version 1, data entries set dir and path only.

**File mode and resources:**

- The `--env`, `--env-file`, `--env-unset`, `--vcpus`, `--memory-mib`, and `--disk-mib` options override the matching file values in file mode.
- The image name, the command, the `--run` option, and the other run options conflict with file mode.
- resources.network works in file mode.
- resources.vcpus sets the vCPU count. An omitted value defaults to 2. A zero value uses the executing host's vCPU budget, clamped to 255. A zero `--vcpus` flag is an error.
- resources.memory sets the guest memory and resources.disk sets the minimum writable upper disk. Each accepts a human byte size such as `4GiB` (`Ki`, `Mi`, `Gi`, or `Ti` with an optional `B`) or an integer byte count. The size must be a whole number of MiB. A string must be greater than zero. The `--memory-mib` and `--disk-mib` CLI options override these values in MiB.
  - `memory` defaults to 2048 MiB and must be positive.
  - `disk` defaults to 0, and `disk: 0` uses the rootfs base size.
  - A nonzero disk value rounds up to a whole 128 MiB group.
  - The larger of the base size and that minimum wins.
  - It never changes the cached base disk — see [Base disk cache](#base-disk-cache).
  - Before volume attach and VM start, the manager checks the cache filesystem free space against the upper disk size. A job fails with an insufficient-disk-space error when the filesystem has too little free space. A failed free-space check logs a warning and skips the check.

## Volumes, snapshots, and caches

```sh
cakwe volume create cargo-cache --size 8GiB   # optional: a run creates a missing volume
cakwe volume ls
cakwe volume rm cargo-cache
cakwe volume export cargo-cache ./cache-out   # write the volume as a directory
# With --server the volume content streams from the server to this host,
# and this host extracts the stream into the target directory.

cakwe run --data-dir ./fixtures:/data alpine:3.20 ls /data
```

- Mount a volume for one step with -v NAME:/path.
- Mount a snapshot for the whole job with --data-dir HOSTDIR:/path:
  - Repeatable; the host directory resolves against the current directory.
- volume export fails on an entry with a non-UTF-8 name or link target, instead of renaming it lossily.

### Snapshot semantics

- A snapshot is not a live mount and not a bind mount.
- Cakwe spools the host directory before the job starts.
  - The guest sees the spool-time content.
  - Later host changes are invisible.
- The mount is always writable in the guest — formatters, code generators, and build tools can write freely.
- The writable disk is a private per-job copy:
  - Guest writes are discarded at the end of the job.
  - Nothing ever writes back to the host directory.
- To return data to the host, write it to a volume, then export the volume.
- A snapshot has no name; its disk is built directly for the job and never stored.

### The `.cakweignore` file

Put this file at the root of the snapshot directory to exclude paths:

- It is read at the root and in each subdirectory the walk enters.
- A nested file governs the subtree below its directory.
- A deeper file wins over a shallower file.
- A regular `.cakweignore` enters the guest as a regular file at any level; a symlink named `.cakweignore` is kept as a symlink and supplies no rules.
- Each line is one pattern.

Pattern rules:

- Blank lines match nothing. A # starts a comment.
- A pattern starting with ! negates a match. The last matching pattern decides.
- A trailing / matches directories only.
- A leading /, or a / in the middle, anchors at the directory that holds the file.
- A pattern without / matches the basename at any depth below that directory.
- Single-character wildcards do not cross /; a ** segment matches zero or more path segments; bracket expressions are character classes.
- A backslash before a leading # or ! removes the special meaning.
- Cakwe does not descend into an excluded directory, so a negation cannot include a file inside one.

Spooling:

- Preserves empty directories, dotfiles, file modes (masked to 0777), and modification times.
- Keeps symlinks as symlinks, without following them.
- A FIFO, socket, or device file is an error naming the relative path — add it to the ignore file to exclude it.

### Base disk cache

Cakwe prepares each image once and reuses the prepared disk for later jobs, so repeat runs do not extract the image again.

```sh
cakwe cache ls        # KEY REFERENCE STORED_SIZE
cakwe cache rm KEY    # remove one disk
cakwe cache rm --all  # remove every disk that no indexed image needs
```

- cache rm refuses a disk that an indexed image uses — remove the image first.
- cache rm --all removes every unreferenced disk and reports each referenced key as skipped.
- image rm removes the image record, its base disk, and every store object that no image needs. The object sweep is skipped while a pull runs.
- Do not remove a base disk while a job from that image runs: the VM has it attached read-only as its lower root disk.

For how the prepared disk, the per-job writable disk, and volumes fit together, see [How it works](development.md#how-it-works-behind-the-curtain).

## Foreign-architecture workloads

- An x86_64 host can run a linux/arm64 image.
- An arm64 host can run a linux/amd64 image.
- The foreign image runs inside the same microVM, with its programs emulated transparently — your steps work unchanged.

```yaml
version: "1"
image: alpine:3.22
platform: linux/arm64
steps:
  - name: machine
    cmd: ["uname", "-m"]
```

```sh
cakwe run --platform linux/arm64 alpine:3.22 uname -m
cakwe pull --platform linux/arm64 alpine:3.22   # the same reference can stay indexed for more than one platform
```

**Where the qemu binary comes from:**

The CLI selects one qemu directory — the --qemu-dir option or the CAKWE_QEMU_DIR setting if set, else the bundled qemu cache directory when the CLI was built with `bundle-qemu`, else the qemu/ directory next to the executable if one exists, otherwise the directory containing the executable. An explicit directory that lacks the file does not fall back to the bundled copy. With that directory selection fixed, resolution continues in order:

1. qemu-<arch>-static in the selected qemu directory.
2. The architecture-specific setting (for example CAKWE_QEMU_AARCH64_BIN).
3. The CAKWE_QEMU_BIN setting.
4. A binary named qemu-<arch>-static in /usr/bin, /usr/local/bin, /bin, or PATH.
5. The object store.

**Bundled copy:**

- The `bundle-qemu` feature bundles the opposite-architecture qemu-user binary. The default build bundles no qemu payload and resolves an external binary as above.
- An explicit qemu directory is selected instead of the bundled copy; if it lacks the file, resolution continues with the architecture-specific setting instead of falling back to the bundled copy.
- Use the architecture-specific setting when one server runs several foreign guest architectures.
- The global setting applies to one qemu architecture at a time.

**Coverage and requirements:**

- Accepted guest architectures are amd64, arm64, arm, 386, riscv64, ppc64, ppc64le, and s390x (Linux only); any other architecture is rejected regardless of an external qemu binary.
- amd64 and arm64 workloads are tested on x86_64 hosts.
- The bundled copy covers only the opposite architecture.
- For another guest architecture, provide the interpreter as above, or the job fails with a missing-emulator error.
- The binary must be statically linked and built for the host architecture (the architecture the guest kernel runs on), not the emulated workload architecture — for example, qemu-aarch64-static on an x86_64 host is an x86_64 binary.

**Limits:**

- Expect a slowdown of 5 to 20 times. Use a cross toolchain for pure builds.
- qemu-user does not emulate every kernel feature: setuid and file capabilities, some ptrace and io_uring cases, and kernel modules are unreliable.
- The guest is always Linux, on every host — there is no macOS or Windows guest.
  - macOS, Windows, and Linux differ only as hosts (the hypervisor: HVF, WHP, KVM).
  - A job on a macOS host runs a Linux guest, and that macOS-host runtime path is not tested yet (see [Supported platforms](development.md#supported-platforms)).

