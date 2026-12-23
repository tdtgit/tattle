# tattle Plan: Cross-platform Runtime Network Monitor

## Goal

`tattle` launches an application or command, records every network destination
it tries to reach (TCP, UDP, DNS, IPv6), and reports the result. Two use cases:

1. **CI / verification**: prove a process does not talk to the internet.
2. **Wrapper / ECS container**: run beside a long-lived service, record its
   network activity for its whole lifetime, and emit a report when stopped.

The early Python/macOS prototype has been removed; the Go implementation in
the repository root is the tool.

## CLI Design

```sh
# Wrapper: runs alongside the app, forwards signals, reports on exit
tattle run -- node server.js
tattle run ./my-app
tattle run --report /var/log/tattle/report.json -- node server.js

# Check: deny network and report blocked attempts (CI)
tattle check -- node server.js
tattle check --duration 10 --json -- /Applications/WinBox.app
```

- `run` is the default action for ECS/containers. It records and allows traffic,
  and never blocks the app unless `--block` is passed.
- `check` denies and records traffic. Exit `2` if anything was attempted.
- Common flags: `--report <path>` (`-` = stderr), `--json`, `--duration <sec>`
  (optional; default is until the process exits), `--block`, `--grace <sec>`
  (default 20, must stay under ECS `stopTimeout`), `--fail-fast`,
  `--snapshot-interval <sec>`.
- Child stdout/stderr are inherited untouched so ECS/CloudWatch logs keep
  working. The final report goes to `--report` (default stderr) to avoid mixing
  with application stdout.
- Unix convention: `--` separates tattle flags from the target command.

## Lifecycle: Running Beside the App

`run` is a supervisor, not a sandbox that owns the app:

- Fork/exec the target as its own process group; tattle stays parent.
- Set `PR_SET_CHILD_SUBREAPER` so grandchildren that daemonize are re-parented
  to tattle rather than escaping to init, and reap them with `wait4(-1)`.
- On `SIGTERM`/`SIGINT`: forward the signal to the target process group, wait up
  to `--grace`, then `SIGKILL` remaining descendants. If tattle is PID 1 in a
  container, it must handle signals explicitly (PID 1 ignores default actions).
- Write the report after children exit, before exiting. Add a fallback alarm at
  `grace - 1s` that flushes a partial report in case a child refuses to die.
  ECS `SIGKILL` after `stopTimeout` cannot be caught, so optional periodic
  snapshots cover that case.
- Exit code: child's exit code when it stops on its own; `0` on clean
  `SIGTERM` shutdown; `143` if escalation to `SIGKILL` was needed.
- Seccomp filters are inherited across fork and exec, so worker processes and
  shell children stay covered without extra setup.

## Capture Backends

| Platform | Run (allow + record) | Check (deny + record) | Requirements |
| --- | --- | --- | --- |
| Linux | seccomp user notification, default allow | seccomp user notification, default deny (`EACCES`) | Kernel >= 5.5 for `CONTINUE`; no root |
| macOS | `lsof` polling (unprivileged) | `sandbox-exec` + unified log + `lsof` phase | No root |
| Linux (optional, phase 2) | eBPF tracepoints (cgroup-scoped) | cgroup BPF hooks (EPERM) | `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON` or privileged |

### Linux: seccomp user notification (primary)

- Child installs a seccomp filter with `SECCOMP_FILTER_FLAG_NEW_LISTENER`
  after `PR_SET_NO_NEW_PRIVS`, hands the listener fd to the parent, then `exec`s
  the target on the same OS thread. The filter persists across exec and into
  all descendants. `TSYNC` is not needed because the helper is replaced by the
  target before any other filtered thread matters.
- Handoff caveat: if the filter also intercepts `sendmsg`, the helper cannot
  use `sendmsg` + `SCM_RIGHTS` to hand over the listener fd, because the parent
  does not yet have the listener to answer that notification. Use
  `pidfd_open` + `pidfd_getfd` from the parent (child passes the numeric listener
  fd over the plain socketpair), or another non-filtered channel; verify
  `pidfd_getfd` under the target runtime before depending on it.
- Intercept `connect`, `sendto`, `sendmsg`. Parent reads `sockaddr` / `msghdr`
  with `process_vm_readv`, extracts IPv4/IPv6 address and port, and replies:
  - `SECCOMP_USER_NOTIF_FLAG_CONTINUE` in `run` mode (allow), or
  - `-EACCES` in `check`/`--block` mode (deny).
- Non-INET families (AF_UNIX, netlink) are inspected and continued immediately.
  UNIX-socket handshakes are not reported as internet traffic.
- DNS: UDP `sendto` to port 53 has its payload read to extract the query name;
  connected-socket lookups appear as `connect` to port 53. DNS-over-TCP name
  parsing is phase 2. Direct resolution to `/run/systemd/resolve` or mDNSResponder
  shows as UDP/TCP to the local resolver plus DNS name when parseable.
- Caveats to design around:
  - Kernel 5.0 has `NEW_LISTENER` but not `CONTINUE`; require >= 5.5 or fall back
    to deny-only mode.
  - All `connect`/`sendto`/`sendmsg` go through the supervisor, including
    AF_UNIX; benchmark high-throughput apps and keep the reply loop fast.
  - A hostile app could mutate `sockaddr` between inspection and `CONTINUE`.
    This is fine for diagnostics/audit; do not advertise `run` as a security
    boundary. `check` returns `EACCES` in-kernel and is enforceable.
  - If the supervisor dies, blocked syscalls fail with `ENOSYS`. Document it.
  - `no_new_privs` prevents setuid binaries from gaining privileges inside the
    monitored tree. Usually irrelevant in containers; note it.
- If seeding the filter before exec is awkward in the runtime language, re-exec
  tattle as a tiny internal `__seccomp-exec` helper (same binary) that installs
  the filter, passes the listener fd, and then `exec`s the target.

### Linux: optional eBPF (privileged) — implemented

For deployments that can grant capabilities (ECS on EC2, sidecar with shared
network namespace), eBPF sees the actual connections and DNS packets without
syscall interception overhead or TOCTOU. Not usable on Fargate. Keep it behind
`--capture=ebpf` so the default remains unprivileged and portable.

Implementation: `internal/tattle/ebpf_linux.go` uses `cilium/ebpf` tracepoints
and kprobes for IPv4/IPv6 `connect`, `sendto`, `sendmsg`, and `sendmmsg`,
including connected UDP sends, scoped to a per-run cgroup v2 under the current
cgroup. It records PID/process, destination, and UDP port 53 query names,
aggregating into the existing `Collector`. `check` and `run --block` attach
cgroup BPF hooks that deny connect and unconnected UDP send with `EPERM` and
record the attempt. The BPF C source is `internal/tattle/bpf/ebpf_capture.c`;
the checked-in `internal/tattle/ebpf_capture.o` is embedded and rebuilt with
`make ebpf-object` (clang + libbpf headers). `CGO_ENABLED=0` builds still work.

Requirements: kernel 5.8+, `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON` (or root),
writable cgroup v2, and mounted tracefs/debugfs. Missing requirements fail
before launching the target and point to `--capture=auto`. Limits: `check` denies
connected UDP at `connect`, so no DNS name is captured; inherited sockets,
`write`/`sendfile` on connected UDP, multiple connected `sendmmsg` messages, and
traffic before the target enters the cgroup are not captured.

### macOS

- Keep the current behavior: `sandbox-exec` + `com.apple.sandbox.reporting`
  for `check`; `lsof` polling for `run`. Signal forwarding and report-on-exit
  are new.
- `lsof` misses connections shorter than the poll interval and all DNS names.
  A real fix needs a signed Network Extension or Endpoint Security entitlement,
  which is out of scope for the unprivileged CLI.
- Bundle entry point: direct executable launch works for most apps; apps that
  require LaunchServices (`open`) may behave differently.

## Report Format (schema v1)

Long-running services need bounded memory: aggregate by
`(pid-tree, proto, remote_ip, remote_port, dns_name)` with first/last seen,
count, and blocked flag. Cap unique entries with an overflow counter.

```json
{
  "tool": "tattle",
  "schema": 1,
  "mode": "run",
  "platform": "linux/amd64",
  "capture": "seccomp-notify",
  "command": ["node", "server.js"],
  "started_at": "2026-12-21T21:00:00Z",
  "duration_ms": 3600000,
  "exit": { "code": 0, "signal": null, "stop_reason": "sigterm" },
  "verdict": "network-detected",
  "events": [
    {
      "direction": "outbound",
      "proto": "tcp",
      "remote_ip": "159.148.147.251",
      "remote_port": 443,
      "dns_name": "upgrade.mikrotik.com",
      "blocked": false,
      "first_pid": 97787,
      "process": "WinBox",
      "count": 1,
      "first_seen_ms": 281,
      "last_seen_ms": 281
    }
  ],
  "overflow_count": 0,
  "note": null
}
```

`attempts` / `connections` / `listeners` from the MVP become event types in v1;
`check` keeps exit codes `0` clean, `2` detected, `1` usage/launch error.

## Multi-Arch and Distro Support

Targets: `linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64`.
(armv7 optional if needed.)

- Linux: one static binary, `CGO_ENABLED=0`, no libc dependency -> runs on
  Ubuntu, Debian, and Alpine (musl) alike. No libseccomp dependency; build the
  BPF program in-process with per-architecture syscall tables.
- Per-arch differences: syscall numbers for `connect`/`sendto`/`sendmsg`,
  `sockaddr` layouts, ioctl constants. Isolate in a build-tagged `internal/sys`
  package with unit tests for amd64 and arm64.
- macOS: cross-compile with `CGO_ENABLED=0`, then `lipo` amd64+arm64 into a
  universal binary. Sign/notarize if distributed outside developer machines.
- Packaging: static tarballs + checksums, minimal container images
  (`scratch`/`alpine`/`debian-slim`), optional `.deb`/`.apk`; `goreleaser` or a
  small Makefile cross-build matrix.

## ECS Deployment Notes

- Use `tattle run --report /tmp/tattle-report.json -- node server.js` as the
  container entrypoint. Keep `--grace` below ECS `stopTimeout` (default 30s).
- Manual service stop sends `SIGTERM` to PID 1; tattle forwards it, waits for
  the app, flushes the report, then exits. Verify `stopTimeout` headroom.
- `--report` path is lost when the task stops unless mounted to EFS or written
  to a sidecar; therefore also emit the final summary to stderr (CloudWatch).
  A periodic snapshot to a mounted path covers abrupt `SIGKILL` stops.
- Validate seccomp user-notify on the target runtime first (spike below):
  Fargate kernel version and ECS seccomp profile may restrict flags or the
  `seccomp` syscall. Fallback if blocked: unprivileged fallback via `/proc`
  polling (weak), or EC2 launch type with eBPF/sidecar.

## Go vs Rust

| Factor | Go | Rust |
| --- | --- | --- |
| Static cross-compile (linux/darwin, amd64/arm64) | Trivial with `CGO_ENABLED=0`; musl-safe out of the box | Works but needs target toolchains / `cargo-zigbuild` for musl; more CI setup |
| Pre-exec seccomp setup | Works via re-exec helper + `LockOSThread` (verified on Fargate in spike) | Single-threaded before `main`; direct install + `fork/exec` is simpler |
| Low-level syscalls, ioctl, fd passing | Verbose but fine with `golang.org/x/sys/unix` | More ergonomic with `nix`/`libc`; fewer surprises |
| eBPF (if phase 2) | `cilium/ebpf`, pure Go, mature | `aya`, pure Rust, also mature |
| Concurrency for supervisor + signal loop + report | Goroutines make it simple | Threads/tokio or `signal-hook` + poll loop; more design |
| Binary size / startup | Larger binary (~3-8 MB), fast enough startup | Smaller binary, no GC; marginal advantage here |
| ECS/container ecosystem | Same language as Docker/containerd/runc; easy static images | Fine, smaller images possible with musl/scratch |
| Safety around fd inheritance / teardown | GC and runtime threads need care | Stronger compile-time guarantees; no runtime threads |
| Team/AI iteration speed | High; single toolchain, fast builds | Moderate; more unsafe blocks and build plumbing |

**Recommendation: Go.**

- The hardest problem is lifecycle + cross-platform packaging, not raw syscall
  throughput. Go gives one static binary for all Linux distros/arches plus
  macOS, with simple signal/supervisor code and mature eBPF libraries if needed.
- The seccomp re-exec helper is a known pattern (runc), and a small amount of
  `unsafe`/raw-syscall code is unavoidable in either language.
- Pick Rust only if privileged eBPF capture or zero-allocation syscall handling
  becomes the core product and the team is comfortable maintaining a custom
  musl cross-compile pipeline.

## Spike Results (2026-12-21)

Validated on ECS Fargate, `ap-southeast-1`, platform version `1.4.0`, kernel
`6.1.193`, in a temporary cluster/ECR repo/log group (all cleaned up):

- A 2.5 MB static `linux/amd64` Go binary in a `FROM scratch` image ran as the
  container entrypoint. No shell or libc needed.
- Go helper installed `connect`/`sendto` filter with
  `SECCOMP_FILTER_FLAG_NEW_LISTENER` after `PR_SET_NO_NEW_PRIVS`, passed the
  listener fd over an inherited socketpair with `sendmsg` + `SCM_RIGHTS`, then
  `syscall.Exec`'d itself. The filter survived exec into the target.
- Parent received notifications and read destination sockaddrs with
  `process_vm_readv`:
  - `connect 1.1.1.1:443` -> `CONTINUE` -> target got `EINPROGRESS` (allowed)
  - `connect 1.1.1.1:80` -> `-EACCES` -> target got `EACCES` (blocked)
  - `sendto 1.1.1.1:53` -> `CONTINUE` -> target got success
- `aws ecs stop-task` sent `SIGTERM` to tattle as container PID 1; it forwarded
  `SIGTERM` to the child process group, the child flushed and exited, tattle
  printed its final report, and the container exited with code `0`
  (`stopCode=UserInitiated`). No ECS `initProcessEnabled` was needed for the
  handler to receive SIGTERM.
- Open items from the spike: run as non-root UID (test ran as scratch default
  UID 0), validate `sendmsg` interception handoff (likely `pidfd_getfd`), and
  run the same checks on arm64 Fargate and Ubuntu/Debian/Alpine bases.

The temporary ECS spike sources were removed during cleanup.

## Milestones

0. **Spike (1-2 days)**: core seccomp user-notify (`NEW_LISTENER`, `CONTINUE`),
   `process_vm_readv`, listener-fd handoff, and PID-1 SIGTERM handling are
   verified on Fargate amd64 (see above). Remaining: `sendmsg` interception /
   `pidfd_getfd`, non-root UID, arm64, and Ubuntu/Debian/Alpine containers.
1. **Go scaffold**: CLI parsing, report schema, process supervisor (process
   group, subreaper, signal forwarding, grace timer, exit codes), lsof-free
   lifecycle tests.
2. **Linux capture**: seccomp filter per arch, sockaddr/msghdr decode, IPv4/IPv6,
   UDP DNS query-name extraction, allow-unix filtering, deny mode, aggregation.
3. **macOS port**: sandbox-exec deny, unified-log parse, lsof run mode, bundle
   launch, signal forwarding.
4. **ECS hardening**: stderr summary, report file + periodic snapshot, alarm
   flush at `grace - 1s`, process-group cleanup, PID 1 handling.
5. **CI and packaging**: unit tests, fixture smoke tests (clean, TCP leak, DNS
   leak, child-process leak, SIGTERM report) on Ubuntu/Debian/Alpine containers
   for amd64/arm64, macOS runners for both arches, static release artifacts.
6. **Optional eBPF backend**: `--capture=ebpf` for privileged EC2/sidecar use —
   implemented on Linux (tracepoint capture, cgroup BPF deny, static build,
   unit tests + env-gated privileged e2e test).

## Risks and Open Questions

- ~~Fargate may restrict seccomp flags or `seccomp(2)`~~: resolved on Fargate
  1.4.0/kernel 6.1.193 amd64 for `connect`/`sendto` and `NEW_LISTENER` +
  `CONTINUE`. Still unverified: non-root UID, arm64, `pidfd_getfd` for the
  `sendmsg` handoff, and older kernels without `CONTINUE`.
- `sendmsg`/`connect` interception adds latency to Unix-socket-heavy processes;
  measure on Node/Python/Go services and consider a kernel-side fast path or
  eBPF default where available.
- DNS names can only be recovered from packets or logs; resolvers using local
  sockets need special handling (systemd-resolved, mDNSResponder).
- On macOS, unprivileged `run` cannot see short connections or DNS; this is a
  platform limit unless a signed system extension is shipped.
- STOP signal behavior on ECS affects the grace window; report flush must be
  tested against real task stop with a slow-shutdown app.
