# cakwe getting started (LLM reference)

Self-contained facts for running cakwe jobs locally and through a server. Commands use `cakwe` in `PATH`. For a source build, use `./target/release/cakwe` instead.

## Install and build

- Tested hosts: x86_64 Linux GNU and aarch64 Linux GNU with KVM, plus x86_64 Windows GNU with WHP. On Linux, the user needs access to `/dev/kvm`.
- The host is not the guest. The guest is always Linux, on every host. Host paths are not guest paths.
- A default source build bundles no payloads. Release archives for the tested targets include the libkrunfw, qemu, gvproxy, and agent payloads. Releases do not include `bundle-kernel`.
- Source build on the x86_64 Linux reference host: follow [Prerequisites: mise first](development.md#prerequisites-mise-first), then run:

```sh
mise install
cargo build --release --features bundle-libkrunfw,bundle-qemu,bundle-gvproxy,bundle-agent
```

- Prebuilt release archives are on [GitHub Releases](https://github.com/azamaulanaaa/cakwe/releases) when a release is available.
- `cargo install --path .` needs Rust 1.89 or newer. It bundles no payloads by default. Supply external payload files or enable payload features to run jobs.

## Command forms

Global options go before the subcommand.

```sh
cakwe run IMAGE COMMAND...          # no shell. First value is the program.
cakwe run --run 'SCRIPT' IMAGE      # /bin/sh -c. Image needs /bin/sh.
cakwe run --file FILE               # YAML job. -f FILE is the short option.
cakwe config check FILE             # positional FILE. - reads stdin. Runs no job.
cakwe config fmt [--check] FILE...  # positional FILE. Formats in place.
cakwe serve --listen ADDR --token TOKEN
cakwe --server URL --token TOKEN run --file FILE
```

- Ad-hoc run network access is off by default. Add `--network` to enable it.
- Ad-hoc run options: `--run`, `-e/--env`, `--env-file`, `--env-unset`, `-w/--workdir`, `--timeout`, `-v/--volume`, `--data-dir`, `--platform`, `--vcpus`, `--memory-mib`, `--disk-mib`, `--network`.
- File mode accepts only these ad-hoc overrides: `--env`, `--env-file`, `--env-unset`, `--vcpus`, `--memory-mib`, `--disk-mib`. Image, command, `--run`, `--workdir`, `--timeout`, `--volume`, `--data-dir`, `--platform`, and `--network` conflict with `--file`.
- `config check` and `config fmt` take the file as a positional value. `--file` is not a `config` option. `config fmt --check` does not rewrite files. For file inputs, it prints each differing path and exits 1 when any differs, else 0. Stdin `-` with `--check` writes no output. `-` must be the only operand. Without `--check`, `-` writes formatted text to stdout.
- `config check` and `config fmt` always run locally, even when `--server` or `CAKWE_ADDR` is set.

## YAML v1 job shape

```yaml
version: "1"
image: alpine:3.22
cwd: /work
timeout: "600s"
env:
  CI: "true"
env_unset: ["HTTP_PROXY"]
resources:
  vcpus: 2
  memory: 2GiB
  disk: 4GiB
  network: true
data:
  - dir: .
    path: /work
volumes:
  - name: cache
    path: /cache
    size: 1GiB
    fresh: false
steps:
  - name: check
    cmd: ["ls", "/work"]
  - name: build
    run: echo built > /cache/marker
    env:
      MODE: "release"
    timeout: "300s"
    network: false
    volumes:
      - name: output
        path: /out
        size: 128MiB
        fresh: true
```

- `version` is required and accepts quoted `"1"` or unquoted numeric `1`. Unknown fields fail the check.
- Job fields: required `image` (nonempty). Optional `platform`, `env`, `env_unset`, `cwd`, `timeout`, `resources`, `data`, `volumes`, `steps`. A job with no steps succeeds after boot.
- Step fields: required unique nonempty `name`. Set exactly one of `cmd` (argument list) or `run` (shell script). Optional `env`, `env_unset`, `cwd`, `timeout`, `volumes`, `network`.
- Steps run in order. A failing step stops the job. `cmd` uses no shell. `run` uses `/bin/sh -c` and needs `/bin/sh` in the image.
- `cwd` must be an absolute path that starts with `/`. A step uses the job `cwd` when the step sets none.

### Env, resources, network, and timeouts

- `env` is a mapping of names to string values. `env_unset` is a list of names. Layers are image, job, then step. A step `env` value replaces the job value for that step only. A name cannot repeat in one list or appear in both `env` and `env_unset` at the same layer.
- `timeout` is a string with one number and one lowercase suffix: `s`, `m`, or `h`. The value must be greater than zero. A job timeout is the default for each step. A step timeout overrides it. At the deadline, cakwe sends `SIGKILL` to the step.
- `resources.vcpus` defaults to 2. A YAML value of 0 uses the host vCPU budget, clamped to 255. A CLI `--vcpus 0` is an error.
- `resources.memory` defaults to 2048 MiB and must be positive. `resources.disk` defaults to 0 and uses the rootfs base size. A nonzero disk rounds up to a 128 MiB group.
- Size values use `Ki`, `Mi`, `Gi`, or `Ti` with an optional `B`, or an integer byte count. Resource sizes must be a whole number of MiB. Volume sizes must be a multiple of 128 MiB.
- `resources.network` defaults to `true` in YAML. A step `network` value overrides the job value for that step only. Ad-hoc run network is off by default and needs `--network`. `serve --no-network` disables guest networking for every job.

### Volumes and snapshots

- `volumes` can sit at job level or step level. Each entry has `name` and an absolute guest `path`. Optional `size` sets a new volume's size. A new volume defaults to 1GiB when `size` is omitted. Optional `fresh` defaults to `false`. Optional `overlay` defaults to `false`.
- Cakwe creates a missing volume before the job starts. An existing volume with a different size is an error.
- Volumes persist between jobs. Cakwe saves volume changes when the job ends, including after a failed job. `fresh: true` wipes the volume at mount time.
- `data` entries have host `dir` and an absolute guest `path`. A relative `dir` resolves against the config file directory. With stdin (`-`), it resolves against the current directory.
- Cakwe spools each snapshot before the job starts. The guest sees the spool-time copy. The mount is writable in the guest. Guest writes are discarded at job end and never write back to the host directory.
- Return data to the host through a volume. Run `cakwe volume export NAME DIR`. The target `DIR` must not exist or must be an empty existing directory.

## Output and exit codes

- Progress lines, `[cakwe]` app lines, step headers, the stderr marker, and step status lines go to standard error.
- Guest stdout and guest stderr bytes go to standard output. The display strips ANSI escape sequences and control bytes other than line feed. Captured bytes stay exact.
- The process exit code is 0 on a successful job. A failed job returns the first failing step code. A timed-out step gives exit code 124. Setup errors outside a step exit 1.
- `RUST_LOG` filters client diagnostics. The client default is `warn`.

## Server, address, and token

```sh
# Terminal 1: start the server (default listen 127.0.0.1:50051)
cakwe serve --listen 127.0.0.1:50051 --token secret

# Terminal 2: submit through the same CLI
CAKWE_ADDR=http://127.0.0.1:50051 CAKWE_TOKEN=secret cakwe run --file cakwe.yaml
```

- `CAKWE_ADDR` sets only the client `--server` destination. It does not set the `serve` listen address. `serve` refuses to run while `--server` or `CAKWE_ADDR` is set.
- Set the server token with global `--token`, with `serve --token`, or with `CAKWE_TOKEN`. If both token options are set, they must match.
- The server refuses a non-loopback listen address with no token.
- The token travels in cleartext. Use it only on trusted networks or through a loopback tunnel.
- `cakwe --server URL config check FILE` still runs locally.

## Common failure causes

- KVM permission error on Linux: grant the user access to `/dev/kvm`.
- VM start fails after a default source build: the build bundles no payloads. Enable payload features or supply external payload files.
- `cmd` with pipes, redirects, or shell expansion fails: `cmd` uses no shell. Use `run` with an image that contains `/bin/sh`.
- Files written to a snapshot are missing on the host: snapshots never write back. Write to a volume and export it.
- A cache is unexpectedly empty: `fresh: true` wipes the volume at mount time.
- Volume size error: use a size that is a multiple of 128 MiB. An existing volume keeps its size.
- `cakwe config check --file FILE` fails: `config` takes a positional `FILE`.
- Timeout value is rejected: use a lowercase suffix `s`, `m`, or `h`.
- Network fails in an ad-hoc run: ad-hoc network is off by default. Add `--network`. YAML `resources.network` defaults to true.
- Snapshot path is wrong in a YAML job: a relative `dir` resolves against the YAML file directory, not the shell working directory.
- `serve` refuses to start: unset `CAKWE_ADDR` and remove `--server`. Use `--listen` for the server bind address.
- Remote client gets an authentication error: set the same token on the server and client.
- `env` and `env_unset` conflict for one name at one layer: remove the name from one list.

## Reference links

- [Configuration](configuration.md): full job schema, volumes, snapshots, caches, and `.cakweignore`.
- [Server mode](server.md): admission, shutdown, diagnostics, and logging.
- [Command reference](cli.md): global options, output, and all commands.
- [Development](development.md): prerequisites, builds, checks, and supported platforms.
- [Rust SDK](sdk.md): workspace libraries and builders.
