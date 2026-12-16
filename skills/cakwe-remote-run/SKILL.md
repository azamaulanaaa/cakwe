---
name: cakwe-remote-run
description: "Use when the user asks to run tests, builds, or benchmarks on a cakwe server, or to offload a job from the local machine. Triggers: cakwe server run, remote build, run tests on the server, benchmark on the CI machine, CAKWE_ADDR job, offload to cakwe server."
version: 1.0.0
---

# Cakwe Remote Run

Run a job on a user-supplied cakwe server. Validate local first. Read the queue state before submit. Collect results that survive the run.

## Questions to answer

Resolve each question from the environment and repo files first. Ask the user only for unknowns.

**Workload**

1. Which workload type applies? Testing, build, or benchmark. The type changes the closing procedure.
2. Which job file applies? Prefer an existing `.cakwe/{codename}.yaml` file. Use the `cakwe-yaml` skill when no file exists.

**Server**

3. Which server endpoint applies? Read `CAKWE_ADDR` from the environment first.
4. Is `CAKWE_TOKEN` set in the environment? Never write a real token into a YAML file, a script, or a transcript.

**Load and queues**

5. What vCPU and memory does the job request? Compare the request against the server budget when the server exposes one. The CLI may expose no budget field in `version`, `stats`, or `volume ls`; in that case record the request, state that no budget was exposed, and do not invent one.
6. Which cache volumes does the job reuse? Another job may hold those names.

**Benchmark only**

7. Cold cache or warm cache for measured runs?
8. How many measured runs are needed? Default is three measured runs after one warmup run.

## Procedure

1. Verify the server. Run `cakwe --server "$CAKWE_ADDR" version`. Record the server block, payload versions, and host platform. On a version mismatch between client and server, state the risk before submit.
2. Validate local. Run `cakwe config check <job-file>` and `cakwe config fmt <job-file>`. The job file is a positional argument for `config`; `--file` belongs to `run` and fails under `config` with exit 2. These commands always run local.
3. Check server load and volumes. Take a short timed stats sample: `timeout 10s cakwe --server "$CAKWE_ADDR" stats`. With no active job the sample prints the header, a `no active job` notice, and ends; that proves idle at sample time only, not budget headroom. With an active job the stream does not end by itself; the sample informs the submit decision and must never block the submit. List server volumes with `cakwe --server "$CAKWE_ADDR" volume ls`. Note running jobs, queued jobs, held volumes, and the vCPU budget. A stored volume size that differs from the YAML size fails the submit; resolve the mismatch before submit.
4. Compare the request against the budget when the server exposes one. A request above budget fails at once in admission modes that enforce the budget. Reduce the request or pick another server before submit. When no budget is exposed, proceed with the recorded request and treat an admission rejection at submit as the budget evidence; hand that evidence to the `cakwe-diagnose` skill instead of guessing a smaller request silently.
5. Submit through the server. Global options go before the subcommand.

```sh
cakwe --server "$CAKWE_ADDR" run --file .cakwe/{codename}.yaml
```

One transient registry pull failure at submit is environment evidence, not job evidence. Retry the submit once. A pull failure that repeats is diagnosis input; do not guess YAML changes for it.

6. Follow queue notices. Record the wait reason, elapsed wait, and queue position. A volume wait usually means another job holds a named cache.
7. Collect results. Keep step exit codes and step outputs. Export result volumes when the job writes artifacts to a volume. Global options go before the subcommand, and the export destination sits inside the project directory:

```sh
cakwe --server "$CAKWE_ADDR" volume export {volume-name} {project-dir}/{export-dir}
```

Add the export directory to `.cakweignore` and `.gitignore` before any rerun. The export destination must not exist or must be empty; when an earlier export populates it, replace only that export directory's contents on the host before exporting again. Verify the exported artifact path exists on the host after the export.

## Workload branches

**Testing.** Report pass or fail per step. On a failure, hand off to the `cakwe-diagnose` skill. Do not edit the job file inside this skill past one-variable fixes from a diagnosis.

**Build.** Confirm the report and hash steps inside the job. Export the output volume after the run. Verify the artifact hash on the local host before any install or publish step.

**Benchmark.** Follow the validity rules below. Never fall back to a local run for a benchmark without telling the user that comparability is lost.

## Benchmark validity rules

- Discard one warmup run. The warmup absorbs image pull and cache effects.
- Run three measured runs by default. Report the median and the range. Never report a single run as a result.
- Keep image, resources, cache policy, and command identical across measured runs.
- Check before each measured run that no competing job shares the host. A run under competing load is contaminated. Discard it and rerun after the queue clears.
- Record cold or warm cache state for every measured run.
- Compare numbers only from the same server and the same image digest.
- State the confound plainly when local and server numbers differ in hardware. Do not rank results across different hosts as equal conditions.

## Queue and fallback rules

- Do not auto-cancel a queued job. The server admission mode governs waiting.
- For test and build workloads, ask the user before a local fallback when the queue wait grows long. A local run changes the host and can change the result.
- For benchmark workloads, never fall back to a local run silently. Ask first. State the comparability loss in the question.

## Stop conditions

Stop and ask when one of these facts stays unknown:

- No server endpoint exists in `CAKWE_ADDR` and the user names none.
- The token is required by the server and `CAKWE_TOKEN` is unset.
- The job request exceeds the server budget and no smaller request is acceptable.
- A benchmark needs a cache state or a run count the user did not choose.

This skill assumes a server the user already runs. Starting a new server is a separate setup task. Ask for explicit direction before any `cakwe serve` command.
