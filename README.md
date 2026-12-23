# 👀 Tattle

Launch an app or command and report every TCP/UDP destination it tries to reach.
Built for CI checks, AI agents, and ECS-style containers.

> **AI usage:** this project is heavily built with AI. Expect bugs, and please
> open an issue or PR when something is off.

```sh
tattle check --duration 5 -- ./my-app
```

```text
---------- tattle report ----------
tattle check: ./my-app
  verdict: network-detected, 2 event(s), overflow 0, 5003ms, exit: duration
  DIRECTION  PROTO  REMOTE       dns              BLOCKED  COUNT  PID   PROCESS
  outbound   tcp    1.1.1.1:443  one.one.one.one  true     1      1234  my-app
  outbound   udp    8.8.8.8:53   -                true     1      1234  my-app
-----------------------------------
```

The static Linux binary runs on Alpine, Debian, and Ubuntu without `libc` or `root`.  
macOS builds natively for arm64 and amd64.

## ECS / containers

The main way to use `tattle` is as the container entrypoint. You get the same
network report in ECS, Docker, or any other container platform.

```sh
tattle run --live --report /tmp/tattle-report.json --grace 15 -- node server.js
```

Keep `--grace` (the wait between SIGTERM and SIGKILL) under the ECS `stopTimeout`
(default 30s). On SIGTERM, `tattle` forwards the signal to the app, writes the
report, and exits 0; `--live` streams events to stderr/CloudWatch as they happen.
The container filesystem is ephemeral, so mount a volume for `--report` or use
`--snapshot-interval` for partial reports.

## Install

Linux packages are built for `amd64` and `arm64`. Homebrew picks your macOS
architecture and the Docker image picks the target platform.

### Homebrew formula (macOS and Linux)

```sh
brew install tdtgit/tap/tattle
```

### Debian / Ubuntu

```sh
curl -fsSLO "https://github.com/tdtgit/tattle/releases/latest/download/tattle_linux_$(uname -m).deb"
sudo apt install "./tattle_linux_$(uname -m).deb"
```

### Alpine

```sh
curl -fsSLO "https://github.com/tdtgit/tattle/releases/latest/download/tattle_linux_$(uname -m).apk"
sudo apk add --allow-untrusted "./tattle_linux_$(uname -m).apk"
```

### Docker

Copy the static binary from the multi-arch image:

```dockerfile
COPY --from=tdtgit/tattle /usr/bin/tattle /usr/bin/tattle
```

### From source

```sh
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o tattle .
```

The `.deb` and `.apk` files are release assets, not a hosted apt/apk repository.

## Modes and flags

| Mode | Network | Exit |
| --- | --- | --- |
| `run` | Allowed and recorded | Target's exit code; signal exits use `128+signal` |
| `check` | Denied (`EACCES`) and recorded | `0` clean, `2` network detected, `1` launch/usage error |

- `--report PATH` writes the JSON report atomically (default `-`, stderr).
- `--json` prints JSON instead of the human summary.
- `--duration SECONDS` stops the process group after SECONDS (`0` = run until exit).
- `--grace SECONDS` waits between SIGTERM and SIGKILL (default 20).
- `--fail-fast` stops at the first event (useful for `check`).
- `--snapshot-interval SEC` rewrites `--report` periodically while running.
- `--live` prints each new connection/request event to stderr as observed in both modes (`blocked=false` for `run`, `blocked=true` for `check`).
- Color is enabled when stderr is a terminal: allowed connections are green and blocked ones are red. `NO_COLOR` or `TERM=dumb` disables it; `FORCE_COLOR=1` forces it.
- `--block` makes `run` deny outbound traffic like `check` while keeping `run`'s exit-code behavior.
- `--capture BACKEND` selects the capture backend: `auto` (default; seccomp on Linux, sandbox/lsof on macOS) or `ebpf` (Linux only, privileged; see below).
- `--` separates tattle flags from the target command.

On `SIGTERM`/`SIGINT`, tattle forwards the signal to the target process group,
waits up to `--grace`, then sends `SIGKILL`. The report is written before exit.
On normal child exit, any leftover descendants are killed and cleaned up.
A macOS `.app` directory is resolved through its `Info.plist` to `CFBundleExecutable`.

## Report

Each run produces one JSON object. Events are aggregated by
`(pid, direction, proto, ip, port, dns_name, blocked)` in a table capped at 1000
entries, with any extra events counted in `overflow_count`. Each entry has
`count`, `first_seen_ms`, and `last_seen_ms`. `verdict` is `clean` or
`network-detected`. `exit.stop_reason` is `exit`, `duration`, `sigterm`, `sigint`,
or `fail-fast`. `blocked` is true for denied attempts in `check` and `run --block`.

Example event fields:

```json
{
  "direction": "outbound", "proto": "tcp",
  "remote_ip": "1.1.1.1", "remote_port": 443,
  "dns_name": null, "blocked": false,
  "first_pid": 1234, "process": "curl",
  "count": 1, "first_seen_ms": 281, "last_seen_ms": 281
}
```

## Platform support and limits

Linux (`seccomp-notify`) intercepts IPv4/IPv6 `connect`, `sendto`, and
`sendmsg` across the process tree. `run` allows these calls and `check` returns
`EACCES`. It needs kernel 5.5+, with no root or libseccomp. It does not cover
`sendmmsg`, inherited sockets, or raw-socket/io_uring paths. `no_new_privs` is
set for the monitored tree; if the supervisor dies, blocked syscalls fail with
`ENOSYS`. `check` is an enforced kernel deny; `run` logging is diagnostic and
not a security boundary.

macOS (`sandbox-exec+lsof`) support is best effort. `check` runs the target
under `sandbox-exec` and logs violations, usually with `*` as the destination
and no DNS names. `run` polls `lsof` every 200 ms and misses short-lived
connections and DNS lookups. Apple has deprecated `sandbox-exec`.

### Optional Linux eBPF capture (`--capture=ebpf`)

For privileged Linux deployments (EC2, sidecars; not Fargate). It needs kernel
5.8+, `CAP_BPF`, `CAP_NET_ADMIN`, and `CAP_PERFMON` (or root), a writable
cgroup v2 mount, and tracefs or debugfs mounted. Missing requirements fail
before launch and point to `--capture=auto`. The release binary remains static.

It captures IPv4/IPv6 TCP/UDP destinations from `connect`, `sendto`, `sendmsg`,
and `sendmmsg`, plus DNS query names from UDP port 53 packets, scoped to the
target cgroup (including children), with PID/process. `run` allows and records.
`check` and `run --block` deny connect and unconnected UDP send with `EPERM` and
still record the attempt. Limits: `check` denies connected UDP at `connect`, so
no DNS name is captured; inherited sockets, `write`/`sendfile` on connected UDP,
multiple connected `sendmmsg` messages, and traffic before the cgroup are not
captured.

`internal/tattle/ebpf_capture.o` is built from
`internal/tattle/bpf/ebpf_capture.c` with `make ebpf-object` (requires `clang`,
`libbpf-dev`, and Linux headers).

## Tests

```sh
go test ./...
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o tattle-linux-arm64 .
```

The privileged eBPF end-to-end test is skipped by default (it needs root or the
capabilities above, cgroup v2, and tracefs). Run it on a suitable Linux host or
privileged container:

```sh
sudo TATTLE_EBPF_E2E=1 go test ./tests -run TestLinuxEBPFEndToEnd -v
# If tracefs is not mounted:
sudo mount -t tracefs tracefs /sys/kernel/tracing
```
