# Cakwe Go example

This example is a small Go program. It prints a greeting and counts
its words. Build and run the example three ways. Run it on your
machine, as a static binary in a guest (a small VM), or fully inside a
guest.

Run the first two sections from this directory.

## On your machine

You need Go 1.24 or newer for this section.

```sh
go test ./...
go run .
```

You get:

```text
Hello, cakwe from Go!
words in greeting: 4
```

Check the formatting and run vet:

```sh
gofmt -l .
go vet ./...
```

## Static binary in a guest

Build a static binary for x86_64 Linux. Run it in an Alpine guest.
On an ARM machine, use `GOARCH=arm64` instead. A static Go binary
(`CGO_ENABLED=0`) needs no loader or libraries in the guest.

```sh
mkdir -p gobin
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o gobin/cakwe-go-example .
cakwe run --data-dir ./gobin:/data alpine:3.22 /data/cakwe-go-example
```

`--data-dir` copies `gobin/` into the guest at `/data`. The guest can
write there. Cakwe discards every write from the guest, so the host
directory does not change.

## Built inside a guest

The `cakwe.yaml` job runs all steps inside the guest. The job installs
Go with `apk`. It checks formatting, runs vet, and runs the tests. It
builds the program, writes the docs, and runs the program. Run this
command from the repository root:

```sh
cakwe run --file examples/go/cakwe.yaml
```

The job copies this directory to `/work` in the guest. Steps mount two
named volumes: `go-cache` and `go-out`. `go-cache` holds the Go build,
module, and path caches at `/go-cache`. `go-out` holds the build output
at `/work/go-out`, ready to export after the job. The build step mounts
both volumes with `fresh: true`, so each run starts from a clean build.
The docs step uses both volumes again. The run step mounts only
`go-out`.

## Export files from the guest

Export the `go-out` volume to copy the build output from the guest.
From this directory, run this command after the job:

```sh
cakwe volume export go-out ./go-out-export
```

The program is at `go-out-export/bin/cakwe-go-example`. The `go doc`
output is in `go-out-export/docs/` (`main.txt` and `greeting.txt`).

## Layout

- `main.go` — the program entry point.
- `greeting/greeting.go` — greeting helpers and their docs.
- `main_test.go`, `greeting/greeting_test.go` — the tests.
- `go.mod` — the module file. The module has no dependencies.
- `cakwe.yaml` — the guest job above.
