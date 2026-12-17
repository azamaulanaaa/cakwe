---
name: cakwe-yaml
description: "Use when the user asks to create, update, or fix a cakwe job YAML file for a development workflow. Triggers: cakwe.yaml, .cakwe job file, CI pipeline in cakwe, add a step, add a cache volume, run a build in a VM, convert a local command to a cakwe job."
version: 0.1.0
---

# Cakwe YAML

Write a job file that proves one thing clearly. Keep steps in order. Keep caches explicit. Validate before the first full run.

## Default path

Write job files to `.cakwe/{codename}.yaml` in the user repo.

- Exception: a task or an existing example layout places the job beside the code, for example `examples/{name}/cakwe.yaml` beside the sources in `examples/{name}/` (see `examples/zig/cakwe.yaml`). Follow the task or existing layout over the default path. Note the discrepancy in the handoff.
- The codename is lowercase kebab-case.
- The codename states purpose and scope. Examples are `test`, `lint`, `build`, and `release-x86_64-linux`.
- One purpose fills one file.
- Update the existing file when the codename already exists. Do not create a near-duplicate name.

## Questions to answer

Resolve each question from repo files first. Ask the user only for unknowns. Attach a proposed default to each question you ask.

**Goal**

1. What must the job prove or produce? Checks only, or artifacts to export?
2. What is the success signal? Exit code, test output, or a named artifact file?

**Repo and toolchain**

3. Which entry commands already exist? Read a Makefile, `mise.toml`, scripts, and CI files.
4. Does the base image already contain the toolchain? If not, which install steps are needed?

**Steps**

5. What is the ordered command list?
6. Which steps need shell features such as pipes, redirects, variables, or several commands? Those steps use `run`. Every other step uses `cmd`.
7. Does the image contain `/bin/sh` for each `run` step?

**Inputs**

8. Does the job need a host directory snapshot through `data`? Which directory should enter the guest?
9. What must `.cakweignore` exclude? Common candidates are `target/`, `.git/`, local caches, and exported artifact directories such as `go-out-export/`.

**Volumes**

10. Which directories must persist between runs as caches?
11. What volume name, guest path, and size does each cache need?
12. What is the freshness policy per cache? Clean on every run, or keep partial progress?
13. Do artifacts leave through a volume export, or is stdout the only output?

**Resources and execution**

14. What vCPU count, memory, and disk do the builds need?
15. Does the job need network access for downloads? If not, keep the job hermetic.
16. Does the job run local, or through a server address the user supplies?

## Procedure

1. Inspect the workspace. Read existing `.cakwe/*.yaml` files, `mise.toml`, build scripts, and CI files. Answer every question you can from evidence. List the unknowns.
2. Ask only the unknowns. Group the questions in one message. Propose a default for each question.
3. Create `.cakwe/` if missing. Draft the file at `.cakwe/{codename}.yaml`.
4. Use job-level `volumes` for mounts that span all steps. Use step `volumes` only for mounts one step needs.
5. Pick `cmd` or `run` per step by the shell-feature rule. Default to `cmd`.
6. Add cache volumes with the freshness policy from question 12. Add an output volume plus report steps when artifacts matter.
7. Validate in a loop. Run `cakwe config check .cakwe/{codename}.yaml`. Fix each typed error. Then run `cakwe config fmt .cakwe/{codename}.yaml`.
8. Smoke run the smallest useful form first. Run one check step before the full pipeline. If the image pull fails with a registry or network error, retry once and check `cakwe cache ls`. One transient pull failure is environment evidence, not YAML evidence. Do not rewrite the job for a pull failure that a retry clears.
9. Hand off with four facts. Name the run command. Name the volumes created. Name the export command for artifacts, with the export destination inside the project directory. Add that destination to `.cakweignore` and `.gitignore` before any rerun, so a later snapshot does not spool the exported artifacts back into the guest. Name the resource knobs worth tuning first.

## YAML skeleton

```yaml
version: "1"
image: debian:13-slim
cwd: /work
timeout: "600s"
env:
  CI: "true"
resources:
  vcpus: 4
  memory_mib: 8192
  disk_mib: 4096
  network: true
data:
  - dir: .
    path: /work
volumes:
  - name: build-cache
    path: /cache
    size: 8GiB
steps:
  - name: check
    cmd: ["make", "check"]
  - name: build
    env:
      CARGO_TARGET_DIR: "/cache/cargo-target"
    cmd: ["make", "build"]
    timeout: "1800s"
```

## Rules

- Set exactly one of `cmd` and `run` per step. Set neither form twice.
- `cmd` is an argument list. The first item is the program. Args pass literally with no shell expansion.
- `run` is a shell script. Cakwe runs it with `/bin/sh -c`. The image must contain `/bin/sh`.
- Prefer `cmd` for one program. Use `run` only for shell features.
- A missing volume is created before the job starts. A size that differs from the stored volume is an error.
- `fresh: true` wipes the volume contents at mount time. Use it for guaranteed clean caches and for poisoned cache resets.
- Step volume mounts are per-step. A mount exists only in steps that declare it, at the `path` that step declares. Output written to `/out` in a build step is absent in a later run step unless that step mounts the same volume at `/out` (or its command uses that step's mount path). Producer output path, each step mount path, and each consumer command path must agree step by step.
- A `data` snapshot is a spool-time copy. It is not a live mount. Guest writes never return to the host directory.
- Return data to the host through a volume. Export the volume after the job.
- Keep file mode free of ad-hoc run options. File mode and ad-hoc options do not combine.
- `cakwe config check <job-file>` and `cakwe config fmt <job-file>` take the job file as a positional argument. `--file` belongs to `cakwe run` and fails under `config` with exit 2.
- Pass server credentials through the environment. Use `CAKWE_TOKEN` and `CAKWE_ADDR` in the shell command. Never write a real token into a committed YAML file or comment.
- State resources explicitly for build jobs. A server can queue or reject a request above its budget.

## Stop conditions

Stop and ask when one of these facts stays unknown after inspection:

- No entry command exists in the repo and the user names none.
- A `run` step needs a shell and the image has no `/bin/sh`.
- A cache volume would hold user data with no agreed freshness policy.
- A server run needs an address or token the user did not supply.
