# Tattle detection internals

This document describes how `tattle` observes or blocks network calls. For
usage, flags, and output format see [README.md](README.md).

## Capture pipeline

The supervisor starts the target as a child process group, captures network
activity, and forwards signals. On Linux, capture is installed inside a
re-executed helper before `exec`ing the target; the filter persists across
`exec` and is inherited by every descendant. On macOS, capture is either
`sandbox-exec` plus unified-log parsing (`check`) or periodic `lsof` polling
(`run`).

Each observed destination is aggregated in a bounded collector keyed by
`(pid, direction, proto, remote_ip, remote_port, dns_name, blocked)`, capped at
1000 entries with an overflow counter. Each capture hit increments the row's
`count`: on Linux that is one per intercepted syscall, and on macOS `run` one
per `lsof` poll where the connection is still visible, so `count` is not a
distinct-connection count.

## Linux: seccomp user notification

### Filter setup and handoff

`tattle` re-execs itself as `__seccomp_exec` with a socketpair on fd 3:

1. The helper calls `prctl(PR_SET_NO_NEW_PRIVS, 1)` and pins itself to one OS
   thread with `LockOSThread`.
2. It loads a classic BPF seccomp filter with
   `SECCOMP_FILTER_FLAG_NEW_LISTENER`, routed through the `__seccomp_exec`
   helper before the target runs.
3. The filter checks the audit architecture and intercepts only `connect`,
   `sendto`, and `sendmsg`; every other syscall returns `SECCOMP_RET_ALLOW`.
   Matching syscalls return `SECCOMP_RET_USER_NOTIF`. Syscall numbers come from
   the build-tagged `seccomp_arch_amd64.go` / `seccomp_arch_arm64.go` files.
4. The helper passes the listener fd to the parent over the socketpair using
   the non-filtered `sendmmsg` syscall with `SCM_RIGHTS`, then `exec`s the
   target on the same thread. `TSYNC` is not needed: the helper is replaced by
   the target before other filtered threads matter.

The parent receives the listener fd and runs an `ioctl` loop
(`SECCOMP_IOCTL_NOTIF_RECV` / `SECCOMP_IOCTL_NOTIF_SEND`). `run` continues the
syscall (`SECCOMP_USER_NOTIF_FLAG_CONTINUE`); `check` and `--block` return
`-EACCES`. In deny mode the block is kernel-enforced; `run` logging is
diagnostic and not a security boundary because the target can mutate arguments
between inspection and `CONTINUE`.

`run` needs kernel 5.5 or newer for `CONTINUE`. On kernel 5.0–5.4 only
`check` works (deny-only); older kernels are rejected.

### Inspecting syscalls

The parent maps the notifying thread to its thread-group ID (reading `Tgid`
from `/proc/<pid>/status`) and reads target memory with `process_vm_readv`,
falling back to `/proc/<pid>/mem`:

- `connect(fd, addr, addrlen)`: reads `sockaddr` up to 128 bytes.
- `sendto(fd, buf, len, flags, dest, destlen)`: when `dest` is present, reads
  the destination sockaddr and up to 512 bytes of payload for DNS.
- `sendmsg(fd, msg, flags)`: reads a 56-byte `msghdr` (`msghdr` / `msgbuf`
  layout), then `msg_name` up to 128 bytes and the first `iovec` payload up to
  512 bytes.

`AF_INET`/`AF_INET6` destinations are decoded into IP and port; addresses are
handled in network byte order, ports are big-endian, and IPv6 uses the 16-byte
address at offset 8. Non-INET families (`AF_UNIX`, netlink, etc.) are allowed
and not reported as internet traffic. A send without a destination address is
treated as a write on an already-connected socket and allowed even in deny
mode, so `sendmsg`-based IPC such as `SCM_RIGHTS` on `AF_UNIX` keeps working.

### DNS names

For UDP traffic to port 53, the captured query payload is parsed for the first
QNAME: DNS header (12 bytes), a sequence of length-prefixed labels ending in a
zero byte. Compressed or malformed names return an empty name. Connected-socket
lookups appear as `connect` to port 53 without a payload, so no name is
extracted. DNS-over-TCP and name parsing inside connected UDP writes are not
implemented.

### Protocol classification

`connect` defaults to `tcp`; `sendto`/`sendmsg` default to `udp`. To refine
`connect`, the parent reads the socket inode from `/proc/<pid>/fd/<fd>` and
searches `/proc/net/{tcp,tcp6,udp,udp6}`. An unbound socket is not listed
there, so it next tries `pidfd_open` + `pidfd_getfd` + `getsockopt(SO_TYPE)`.

If the container's seccomp profile blocks `pidfd_getfd` (Docker's default
profile does), that fallback fails and an unbound connected UDP socket is
reported as `tcp`. This is a known limitation, shown in the usage note.

### Supervisor and lifecycle

The target runs in its own process group. On Linux the supervisor sets
`PR_SET_CHILD_SUBREAPER` and reaps with `wait4(-1)` so daemonized grandchildren
stay in the tree; on macOS descendants come from `ps -axo pid=,ppid=`. Signals
are forwarded to the process group and descendants; after `--grace` seconds
remaining processes are killed with `SIGKILL`. If the supervisor itself is
PID 1 in a container, handlers are installed explicitly. If the supervisor
dies, blocked syscalls fail with `ENOSYS`.

`PR_SET_NO_NEW_PRIVS` is set for the monitored tree, preventing setuid binaries
from gaining privileges. The filter is inherited across fork and exec, so shell
and worker children stay covered without extra setup.

### Linux limits

- `sendmmsg` is not intercepted, so batched sends (including some Go networking
  paths) can be missed.
- Sockets inherited from outside the monitored tree are not covered.
- Raw-socket and `io_uring` paths are not covered.
- DNS-over-TCP is not parsed.
- Optional privileged eBPF capture (`--capture=ebpf`) is not implemented.

## macOS

### `run`: lsof polling

Every 200 ms the backend discovers the target PID plus descendants, invokes
`lsof -F pcnPT -nP -i -a -p <pids>`, and parses `p`, `c`, `P` (protocol), `n`
(name), and `T` (state) records. Names with `->` become outbound events;
`LISTEN` names become listen events. This misses connections shorter than the
poll interval and all DNS names. The bundled app case resolves a `.app`
directory through `Info.plist`'s `CFBundleExecutable` using `plutil`.

### `run`: optional pktap capture

With `--capture=pktap` (root required), `run` creates a `pktap` BPF interface
and installs a byte-load filter that accepts outgoing packet headers. Each
packet header carries the sending pid and command name, so flows shorter than
the 200ms lsof poll are seen and attributed per process. Packets are parsed as
IPv4/IPv6 TCP/UDP; fragmented packets and loopback traffic are ignored. DNS
names come only from plain UDP/53 queries sent by the target, so queries made by
macOS mDNSResponder or over DoH are not named. `check` mode does not support
pktap.

### `check`: sandbox-exec and unified log

`check` runs the target under `/usr/bin/sandbox-exec` with a profile denying
`network*`. A `log stream --style compact --predicate 'eventMessage CONTAINS
"Sandbox:"'` process runs alongside it and feeds a background scanner. Sandbox
violation lines are matched with a regex, filtered to PIDs in the target tree,
and turned into events; Unix-domain destinations are ignored except
`mDNSResponder`. Denied connections never open, so the log usually reports `*`
as the destination and never DNS names. `lsof` cannot recover destinations
that the sandbox blocked.

The default macOS modes are best effort; Apple has deprecated `sandbox-exec`,
and unprivileged capture cannot see short-lived connections or DNS without a
signed Network Extension or Endpoint Security entitlement. The opt-in pktap
backend closes some of that gap but needs root.
