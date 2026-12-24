# 👀 Tattle

Run any app or command and see every TCP/UDP destination it tries to reach.
Tattle can let calls through while recording them (`run`) or deny them and
report each attempt (`check`), with the pid, process, and destination attached.
Made for CI checks, AI agents, and ECS-style containers.
> **AI usage:** this project is heavily built with AI. Expect bugs, and please
> open an issue or PR when something is off.

## Quick start

```sh
tattle run -- curl -L http://apps.datuan.dev
```

```text

---------- tattle report ----------
tattle run: curl -L http://apps.datuan.dev
verdict: network-detected, 3 event(s), overflow 0, 457ms, exit: exit (0)

------------------------------------------------------------------------------------------------------------
DIRECTION | PROTO | REMOTE            | dns             | BLOCKED | COUNT | PID  | PROCESS
outbound  | udp   | 8.8.8.8:53        | apps.datuan.dev | false   | 1     | 1234 | curl
outbound  | tcp   | 104.21.87.154:80  | -               | false   | 1     | 1234 | curl
outbound  | tcp   | 104.21.87.154:443 | -               | false   | 1     | 1234 | curl
------------------------------------------------------------------------------------------------------------
```

`check` denies network access and exits `2` if anything was attempted. `run`
allows and records traffic, and forwards signals to the wrapped command.

```sh
tattle run --live --report /tmp/tattle-report.json --grace 15 -- node server.js
```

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
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o tattle-linux-arm64 .
```

The `.deb` and `.apk` files are release assets, not a hosted apt/apk repository.

## Modes

| Mode | Network | Exit |
| --- | --- | --- |
| `run` | Allowed and recorded | Target's exit code; signal exits use `128+signal` |
| `check` | Denied (`EACCES`) and recorded | `0` clean, `2` network detected, `1` launch/usage error |

## Flags

| Flag | Description |
| --- | --- |
| `--capture BACKEND` | Selects the capture backend: `auto` (default; seccomp on Linux, sandbox/lsof on macOS), `ebpf` (Linux only, privileged; see below), or `pktap` (macOS `run` only, privileged; see below). |
| `--live` | Prints each new connection/request event to stderr as observed in both modes (`blocked=false` for `run`, `blocked=true` for `check`). |
| `--report PATH` | Writes the JSON report atomically (default `-`, stderr). |
| `--json` | Prints JSON instead of the human summary. |
| `--duration SECONDS` | Stops the process group after SECONDS (`0` = run until exit). |
| `--grace SECONDS` | Waits between SIGTERM and SIGKILL (default 20). |
| `--fail-fast` | Stops at the first event (useful for `check`). |
| `--snapshot-interval SEC` | Rewrites `--report` periodically while running. |
| `--block` | Makes `run` deny outbound traffic like `check` while keeping `run`'s exit-code behavior. |
| `--` | Separates tattle flags from the target command. |

Color is enabled when stderr is a terminal: allowed connections are green and blocked ones are red. `NO_COLOR` or `TERM=dumb` disables it; `FORCE_COLOR=1` forces it.

When `CI` is unset or false, human output is the aligned table above. When
`CI` is truthy (`true`, `1`, ...), the report switches to one grep-friendly
`key=value` line per summary/event for CI logs:

```text
[tattle] summary mode=check verdict=network-detected events=2 overflow=0 duration_ms=5003 stop_reason=duration
[tattle] event direction=outbound proto=tcp remote=1.1.1.1:443 dns=one.one.one.one blocked=true count=1 pid=1234 process="my-app"
```

`--json` is available when a machine-readable report is needed.

## ECS / containers

Use `tattle run` as the container entrypoint. Keep `--grace` below the ECS
`stopTimeout` (default 30s). On SIGTERM, tattle forwards the signal, waits up
to `--grace`, writes the report, and exits 0; `--live` streams events to
stderr/CloudWatch. The container filesystem is ephemeral, so mount a volume for
`--report` or use `--snapshot-interval` for partial reports.

## Report

Each run produces one JSON object. Events are aggregated by
`(pid, direction, proto, ip, port, dns_name, blocked)` in a table capped at 1000
entries, with any extra events counted in `overflow_count`. Each entry has
`count`, `first_seen_ms`, and `last_seen_ms`. `verdict` is `clean` or
`network-detected`. `exit.stop_reason` is `exit`, `duration`, `sigterm`, `sigint`,
or `fail-fast`. `blocked` is true for denied attempts in `check` and `run --block`.
`count` is the number of capture observations for that row, not necessarily
distinct connections: on Linux each intercepted `connect`/`sendto`/`sendmsg`
increments it, while on macOS `run` each `lsof` poll where the connection is
still visible increments it.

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

## Docs

See [DEEPDIVE.md](DEEPDIVE.md) for how capture works on Linux and macOS.
