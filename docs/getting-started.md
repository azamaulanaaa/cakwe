# Getting started

This guide covers installation, a first local command, a first YAML job, and a first remote server job. It uses `cakwe` in `PATH`. For a source build, use `./target/release/cakwe` instead.

## Host requirements

- Tested hosts are x86_64 Linux (GNU) and aarch64 Linux (GNU) with KVM, plus x86_64 Windows (GNU) with WHP.
- On Linux, your user needs access to `/dev/kvm`.
- The guest is always Linux. The host can be Linux, Windows, or experimental macOS. See [Supported platforms](development.md#supported-platforms).

## Install

Choose one option.

**GitHub release binary:** When a release is available, download an archive from [GitHub Releases](https://github.com/azamaulanaaa/cakwe/releases). Extract the archive and add `cakwe` (`cakwe.exe` on Windows) to `PATH`. A release archive includes the libkrunfw, qemu, gvproxy, and agent payloads. It does not include the optional kernel payload.

**Source build:** Follow [Prerequisites: mise first](development.md#prerequisites-mise-first). On x86_64 Linux, build the CLI with the runtime payloads:

```sh
mise install
cargo build --release --features bundle-libkrunfw,bundle-qemu,bundle-gvproxy,bundle-agent
```

A default `cargo build --release` bundles no payloads. To install a source checkout with cargo, run `cargo install --path .`. It needs Rust 1.89 or newer. It also bundles no payloads by default. Supply external payload files or enable payload features to run jobs.

## First local command

Run one command in an image:

```sh
cakwe run alpine:3.20 echo hello from the guest
```

`cakwe run` passes the trailing values as the program and arguments. It uses no shell. To use shell syntax, run a script with `--run`:

```sh
cakwe run --run 'echo hello' alpine:3.20
```

The image must contain `/bin/sh` for `--run`. Guest network access is off by default for an ad-hoc run. Add `--network` to enable it.

## First YAML job

Save this file as `cakwe.yaml` in a project directory:

```yaml
version: "1"
image: alpine:3.22
cwd: /work
timeout: "300s"
resources:
  vcpus: 1
  memory: 1GiB
  disk: 1GiB
data:
  - dir: .
    path: /work
volumes:
  - name: build-cache
    path: /cache
    size: 128MiB
steps:
  - name: list-files
    cmd: ["ls", "-la", "/work"]
  - name: save-cache
    run: echo cached > /cache/marker && cat /cache/marker
```

The job snapshots the directory that holds `cakwe.yaml` to `/work`. The named volume `build-cache` persists between runs and mounts at `/cache`. The `list-files` step runs a program directly. The `save-cache` step uses `/bin/sh` through `run`.

Check, format, and run the file:

```sh
cakwe config check cakwe.yaml
cakwe config fmt cakwe.yaml
cakwe run --file cakwe.yaml
```

`config check` checks the file and runs no job. `config fmt` formats the file in place. The `config` commands take the file as a positional value. Do not use `--file` with `config`.

A snapshot is a copy made before the job starts. Guest writes to `/work` are discarded when the job ends. Cakwe never writes to the host directory. A volume persists between jobs. Cakwe saves volume changes when the job ends, including after a failed job. Set `fresh: true` on a volume mount to wipe the volume at mount time.

To copy data from a volume to the host, run:

```sh
cakwe volume export build-cache ./cache-out
```

The target directory must not exist or must be an empty directory. See [Configuration](configuration.md) for all job fields and [Volumes, snapshots, and caches](configuration.md#volumes-snapshots-and-caches) for volume and snapshot rules.

## First remote server job

Start a server on your host:

```sh
cakwe serve --listen 127.0.0.1:50051 --token secret
```

Use another terminal to submit the job:

```sh
cakwe --server http://127.0.0.1:50051 --token secret run --file cakwe.yaml
```

You can use environment variables instead:

```sh
export CAKWE_ADDR=http://127.0.0.1:50051
export CAKWE_TOKEN=secret
cakwe run --file cakwe.yaml
```

`CAKWE_ADDR` sets only the client `--server` address. It does not set the server listen address. `serve` refuses to run while `CAKWE_ADDR` or `--server` is set. Set the token with `--token`, with `serve --token`, or with `CAKWE_TOKEN`. If two token values are set, they must match.

`serve` refuses a non-loopback listen address without a token. The token travels in cleartext. Use it only on trusted networks or through a loopback tunnel. `config check` and `config fmt` always run locally. Add `--no-network` to `serve` to disable guest networking for every job.

See [Server mode](server.md) for admission, authentication, and shutdown rules. See [Command reference](cli.md) for all global options and commands.

## Next steps

- [Configuration](configuration.md): job fields, volumes, snapshots, caches, and `.cakweignore`.
- [Server mode](server.md): remote jobs, admission, and logging.
- [Command reference](cli.md): global options, output, commands, and options for `run`.
- [LLM getting started](getting-started.llm.md): compact reference for AI assistants.
- [Development](development.md): prerequisites, builds, checks, and supported platforms.
- [Rust SDK](sdk.md): workspace libraries and builders.
