# Command reference

**Global options** (put them before the subcommand):

| Option | Environment variable | Default |
|---|---|---|
| --store-dir | CAKWE_STORE_DIR | $XDG_DATA_HOME/cakwe/store, else ~/.local/share/cakwe/store (else a local .cakwe/cakwe/store when there is no home directory) |
| --cache-dir | CAKWE_CACHE_DIR | $XDG_CACHE_HOME/cakwe/cache, else ~/.cache/cakwe/cache (else a local .cakwe/cakwe/cache when there is no home directory) |
| --qemu-dir | CAKWE_QEMU_DIR | — |
| --server | CAKWE_ADDR | — |
| --token | CAKWE_TOKEN | — |
| --verbose | — | — |

**Output:**

- Progress and app lines go to standard error. Guest output and result lines stay on standard output.
- A run with volumes or snapshots shows preparation progress before `[cakwe] boot: starting`. Each preparation finish prints an outcome line and a separate elapsed-time report line. The outcome line says `ready` on success and `stopped` after a failure, timeout, or cancel. Image lines keep their existing form. Boot lines use one outcome line and one report line.
- Each volume progress or status line puts the volume name in parentheses, for example `[cakwe] volume (cache): preparing ...`.
- The display strips ANSI escape sequences from guest output. The display drops control bytes other than line feeds. Captured guest bytes stay exact.
- Background volume saves report compaction and save start, finish, stopped, and cancellation lines. Plain and animated UI byte progress obeys throttling. Server byte progress logs stay at debug level and obey throttling. A cancelled save keeps its local copy for a later retry.
- --verbose shows cached layers and disk details.
- RUST_LOG filters diagnostics (client default: warn).

| Command | Purpose |
|---|---|
| run [-f FILE \| IMAGE [COMMAND...]] | Run a config file, a --run script, or one command in an image |
| pull [--platform OS/ARCH] IMAGE | Pull an OCI image into the store |
| image ls\|inspect\|rm | List, inspect (by manifest-digest ID), or remove images. rm --all removes every image |
| stats | Stream realtime stats from the active server jobs (needs a server) |
| volume create\|ls\|inspect\|rm\|export | Manage durable volumes. rm --all removes every volume that no session holds |
| cache ls\|rm | List prepared base disks, or remove disks. rm --all removes every unreferenced disk |
| config check FILE | Check a configuration file and run no job (- reads stdin) |
| config fmt [--check] FILE... | Format configuration files in place (- without --check writes formatted text to standard output; - with --check writes nothing) |
| serve [--listen ADDR] [--no-network] [--token TOKEN] [--max-vcpus N] [--max-memory-mib MIB] [--max-jobs N] [--max-queued-jobs N] [--admission-mode MODE] | Start the job server (default 127.0.0.1:50051) |
| version | Print this binary's source-aware version, host platform, and bundled payload versions (libkrunfw, guest kernel, qemu-user, gvproxy) with licenses and provenance. An absent libkrunfw, qemu-user, or gvproxy payload prints as not embedded. The kernel line appears only when a kernel payload is bundled. The guest agent is not listed. With `--server`, also print the server block, the server storage free-space line when reported, and server platform. The `-V` and `--version` flags print only the plain clap version (`cakwe <version>`). The `version` command and the server block print the source-aware version. See [Version suffix](development.md#version-suffix). |
| completions SHELL | Print a shell completion script for SHELL to standard output |

**Options for run:**

In file mode, the env and resource options below override the matching file values. The other options apply to ad-hoc run only.

- --run SCRIPT — run a shell script (via /bin/sh -c).
- -e / --env NAME=value — set an environment variable (repeatable).
- --env-file FILE — load environment variables from a file (repeatable).
- --env-unset NAME — remove an environment variable.
- -w / --workdir PATH — set the working directory.
- --timeout DURATION — bound the run time.
- -v / --volume NAME:/path — mount a volume for one step.
- --data-dir HOSTDIR:/path — mount a snapshot for the whole job (repeatable).
- --platform OS/ARCH — select the workload platform.
- --vcpus N — set the VM vCPU count (default: 2, from 1 to 255).
- --memory-mib MIB — set the VM memory in MiB (default: 2048).
- --disk-mib MIB — set the minimum upper disk size in MiB (default: 0, the rootfs base size).
- --network — enable guest networking. Guest networking is disabled by default in ad-hoc run; pass --network to enable it.

