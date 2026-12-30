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

**Disk diagnostics and temp cleanup:**

- The server start log includes `cache_available_bytes` when the cache filesystem reports free space.
- `cakwe --server URL version` prints a `server storage: <size> free` line when the server reports cache free space. The line is absent when the server reports no cache free space.
- At startup the server removes stale cakwe-owned temporary entries from the top level of the cache directory. The server removes only entries with the `cakwe-session-`, `cakwe-volume-`, `cakwe-snapshot-`, and `cakwe-export-` prefixes. A top-level symbolic link stays in place even when its name has an owned prefix. Removing an owned directory removes its nested entries without following symbolic link targets. Other entries stay. The server assumes it is the only owner of its cache directory.

**Display and logging:**

- Queued jobs show the wait reason, elapsed wait, and queue position. Local runs show the same.
- Before boot, a job with volumes or snapshots shows one prepare start line with the volume and snapshot counts. It shows one prepare finish line with the elapsed time. The finish line says `ready` on success and `stopped` after a failure, timeout, or cancel. Each volume that loads or is created shows a start line and a finish line with elapsed time. Each snapshot shows a start line and a finish line with elapsed time. A valid local volume copy shows no per-volume lines. A corrupt-store replacement starts another preparation attempt with its own start line. A prepared volume or snapshot shows byte progress when it is available. A newly created volume also shows its preparation byte progress. The prepare phase ends before `[cakwe] boot: starting`. The boot time does not include preparation.
- A job prints `[cakwe] boot: starting` before boot work. The job prints one boot report line before the first step line or before an error line.
- The boot report shows the total boot time and the completed phase times. A failed or cancelled line names the failed or cancelled phase. A phase that boot did not reach stays out of the line.
- Local and remote clients print the same boot lines. A direct boot session prints no boot lines.
- `JobReport.time_taken` keeps its meaning. The `root`, `monitor`, `mounts`, and `network` boot phases also count in the job time. The `disk`, `vm`, and `guest` boot phases do not count in the job time.
- The server logs to standard error, one line per event. --verbose and RUST_LOG control the detail; CAKWE_LOG_FORMAT=json gives machine-readable lines.

