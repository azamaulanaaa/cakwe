# Server mode

Run the same binary as a server on your CI machines or workstations, and submit jobs to it from any cakwe CLI, optionally protected with a bearer token:

```sh
# Terminal 1: start the server (defaults to 127.0.0.1:50051)
cakwe serve --listen 127.0.0.1:50051 --token secret

# Terminal 2: use it through the same CLI
cakwe --server http://127.0.0.1:50051 --token secret run --file examples/zig/cakwe.yaml
```

**Address and token:**

- The token can come from CAKWE_TOKEN. CAKWE_ADDR sets only the client --server destination; it does not set the serve listen address, and serve refuses to run while --server/CAKWE_ADDR is set.
- Set the token with the global --token option or with serve --token. If both are set, the values must match.
- Cakwe refuses a non-loopback listen address with no token.
- The token travels in cleartext — use it only on trusted networks or through a loopback tunnel.
- config check and config fmt always run locally.
- Add --no-network to serve to disable guest networking for every job that server runs.

**Admission:**

- Admission uses the host CPU and memory budget.
- Jobs run concurrently while the host budget and volume locks allow it.
- A job over budget fails at once, except in unlimited mode, which skips admission entirely.
- A job that fits later waits with no timeout.
- A job also waits while another job holds a named volume.
- Wait mode retries an external volume lock, shows a queued notice, and fails with an error after 600 seconds.
- Before a job attaches volumes or starts its VM, cakwe checks the cache filesystem free space against the upper disk size. A job fails with an insufficient-disk-space error when the cache filesystem has too little space. A failed free-space check logs a warning and skips the check.
- Operator limits: --max-vcpus, --max-memory-mib, --max-jobs, --max-queued-jobs.
- --admission-mode fail-fast returns an error instead of a wait.
- --admission-mode unlimited skips admission.
- The server default sets no concurrent-job limit; --max-jobs N caps it.
- Volume export fails at once when a job holds the volume.

**Signals and shutdown:**

- The first SIGINT on an idle server starts a clean shutdown. It logs no interrupt warning and no cancellation event.
- The first SIGINT on a busy server logs a warning and keeps the server running. A server is busy while it has an accepted job, an active pull stream, an active export stream, or a running background volume save. A job counts from `run_job` acceptance through task completion, including cleanup and teardown.
- A second SIGINT within 5 seconds or a terminate signal confirms shutdown. A confirmed shutdown with active work logs one `server_shutdown_cancel` event with the work counts, then cancels each job token and each running volume save and stops the transport for active pull and export streams. A shutdown with no active work logs no cancellation event.
- The server waits for active job tasks to finish or unwind before it joins the volume saves. The wait uses the existing cleanup grace bound. A volume save that starts during job teardown after confirmation is cancelled without another key press.
- A cancelled job logs `job_cancelled` and `job_cleanup_finished`. A signal-driven shutdown ends with `server_shutdown` and returns exit code 0.

**Disk diagnostics and temp cleanup:**

- The server start log includes `cache_available_bytes` when the cache filesystem reports free space.
- `cakwe --server URL version` prints a `server storage: <size> free` line when the server reports cache free space. The line is absent when the server reports no cache free space.
- At startup the server removes stale cakwe-owned temporary entries from the top level of the cache directory. The server removes only entries with the `cakwe-session-`, `cakwe-volume-`, `cakwe-snapshot-`, and `cakwe-export-` prefixes. A top-level symbolic link stays in place even when its name has an owned prefix. Removing an owned directory removes its nested entries without following symbolic link targets. Other entries stay. The server assumes it is the only owner of its cache directory.

**Display and logging:**

- Queued jobs show the wait reason, elapsed wait, and queue position. Local runs show the same.
- Before boot, a job with volumes or snapshots shows one prepare start line with the volume and snapshot counts. It shows one prepare outcome line and one prepare report line with the elapsed time. The outcome line says `ready` on success and `stopped` after a failure, timeout, or cancel. Each volume that loads or is created shows a start line, an outcome line, and a report line with elapsed time. Each volume line puts the volume name in parentheses, for example `[cakwe] volume (cache): preparing ...`. Each snapshot shows the same three lines. A valid local volume copy shows no per-volume lines. A corrupt-store replacement starts another preparation attempt with its own start line. A prepared volume or snapshot shows byte progress when it is available. A newly created volume also shows its preparation byte progress. The prepare phase ends before `[cakwe] boot: starting`. The boot time does not include preparation.
- A job prints `[cakwe] boot: starting` before boot work. The job prints one boot outcome line and one boot report line before the first step line or before an error line.
- The boot outcome line is `[cakwe] boot: ok` on success. It is `[cakwe] boot: failed phase=<name>` or `[cakwe] boot: cancelled phase=<name>` on failure or cancel. The boot report line shows the total boot time and the completed phase times. A phase that boot did not reach stays out of the report line.
- Local and remote clients print the same boot lines. A direct boot session prints no boot lines.
- `JobReport.time_taken` keeps its meaning. The `root`, `monitor`, `mounts`, and `network` boot phases also count in the job time. The `disk`, `vm`, and `guest` boot phases do not count in the job time.
- Background volume saves log compaction and save start, finish, stopped, and cancellation lines. Client display lines put the volume name in parentheses. Server log events keep the raw volume name in label. Byte progress lines stay at debug level. Each concurrent volume stage keeps its own throttle.
- The server logs to standard error, one line per event. --verbose and RUST_LOG control the detail; CAKWE_LOG_FORMAT=json gives machine-readable lines.

