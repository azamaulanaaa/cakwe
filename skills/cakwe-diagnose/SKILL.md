---
name: cakwe-diagnose
description: "Use when a cakwe job fails, times out, hangs in queue, returns a wrong result, or cache behaviour looks wrong. Triggers: job failed, step failed, timeout, queued job, volume busy, cache poisoned, works local but fails on server, diagnose this cakwe run."
version: 0.1.0
---

# Cakwe Diagnose

Classify the failure from evidence first. Change one variable at a time. Preserve the failing state before any destructive test.

Volume mounts are per-step. A mount in step A, at step A's `path`, is not visible in step B unless step B mounts the same volume, and step B sees it only at step B's `path`. A step command path must resolve inside its own step's mounts.

## Questions to answer

Resolve each question from logs and files first. Ask the user only for unknowns.

**Run identity**

1. Which job file or ad-hoc command ran? Local run, or through a server address?
2. What is the `cakwe version` output? For a server run, what is the server block from `cakwe --server <addr> version`?

**Failure shape**

3. Which step failed? What are the step name and exit code from the log?
4. Is the failure immediate, a timeout, or a queue wait with no start?
5. Does it repeat on every run, or was it a one-off?

**Change and cache**

6. What changed since the last green run? Code, YAML, image, cache, or host?
7. Does the job use cache volumes? Which mounts set `fresh: true`?
8. Did a failed run save partial writes into a cache that later runs reuse?

**Platform**

9. Does the job run a foreign architecture image? Which `platform` value applies?
10. Does any `run` step assume a shell that the image may not contain?

## Procedure

1. Pin the identity. Record the exact command, the YAML path, and the version output. Add the server block for server runs.
2. Classify the failure from evidence. Pick one class from this list:
   - Step failure with a nonzero exit code
   - Missing executable at the VM stage (`execve: No such file or directory`, with no step exit code). Check the command path against that step's own volume mounts first.
   - Timeout, with exit code 124 after the step deadline
   - Admission wait or budget rejection
   - Volume lock or volume busy conflict
   - Missing emulator for a foreign architecture
   - Spool error for a special file in a snapshot directory
   - Network failure inside the guest
3. Export data before any destructive test. Run `volume export` on each volume the job touched — cache volumes and output volumes count; a failing step's mounts are the minimum set. For a server run: `cakwe --server "$CAKWE_ADDR" volume export <name> <dest>`. The export destination must not exist or must be an empty directory. Use a scratch destination outside the repo and outside the project snapshot (for example `/tmp/opencode/evidence-<case>/`) for evidence exports, so exported cache contents never spool back into a later guest. A `fresh` rerun destroys the failing cache state. Export comes first.
4. Reproduce small. Run `cakwe config check <job-file>` (positional argument; `--file` fails under `config`). If no failing log exists yet, one full run to capture the failing evidence is the reproduction run; it is not a blind rerun. After evidence exists, shrink to the failing step where possible and do not rerun the full pipeline repeatedly while a smaller probe can isolate the step. File mode has no single-step selector: probe the step with an ad-hoc run that replicates that step's image, `--volume <name>:<path>` mounts, and command, for example `cakwe --server "$CAKWE_ADDR" run --volume go-out:/work/go-out alpine:3.22 --run 'ls -l /out; /out/cakwe-go-example'`. Ad-hoc options do not combine with `--file`. Prefer the direct-exec form (`run <image> <program> [args...]`) when the failing step uses `cmd`, so the probe reproduces the same exec error class; a `--run` shell probe turns a missing executable into shell exit 127 instead.
5. Test the cache theory with one variable change. Rerun the failing step with `fresh: true` on the suspect volume only. A pass after fresh means a poisoned cache. The same failure means the cache is innocent.
6. For queue waits, read the wait reason, elapsed wait, and queue position. Check volume holders first. Then check the vCPU and memory budget against the job request.
7. For server runs, stay client-visible first. Use the stats stream and the log lines the client already receives. Ask for server stderr or cache dir access only when client evidence cannot explain the failure.
8. For foreign architecture failures, confirm the `platform` value, the selected qemu binary path in the error, and shell availability for `run` steps.
9. Fix one variable in the YAML. When a command path and a mount path disagree, fix the minority reference: the producer output path (for example a build `-o` path) and the consumer command path normally agree, so the outlier mount path is usually the change. If the references tie, state the assumption in the report. Revalidate with `cakwe config check <job-file>` and `cakwe config fmt --check <job-file>` (the `--check` form validates without rewriting the file). Rerun the failing step. Then rerun the full job.
10. Report four facts. Name the failure class. Quote the evidence lines. Name the one change made. Name the rerun result.

## Evidence order

Prefer evidence in this order:

1. Step stdout, stderr, and exit code
2. Queue reason, elapsed wait, and queue position
3. Exported volume contents from before any fresh rerun
4. Version output with payload provenance
5. Server log lines at verbose level for server runs

Do not edit resources or caches to make a failure disappear before steps 1 to 5 produce evidence.

## Escalation

Stop fixing YAML when evidence points at cakwe itself. Collect one bundle:

- The exact command and YAML file content
- The `cakwe version` output
- The server block output for server runs
- The failing step log tail
- The host platform and the image platform

Hand the bundle to the user as an upstream bug report. State the suspected component in one sentence.

## Safety rules

- Export cache volumes before any `fresh: true` test rerun.
- Do not run `volume rm`, cache removal, or prune without explicit user approval.
- Change one variable per test rerun. Name the variable before the rerun.
- Keep snapshot expectations straight. Guest writes to a snapshot never return to the host directory. Use a volume export to inspect job output files.
