//go:build linux

package tattle

import (
	"fmt"
	"time"
)

func newBackend(opts ModeOptions, started time.Time) backend {
	if normalizeCapture(opts.Capture) == "ebpf" {
		return newEBPFBackend(opts, started)
	}
	return newSeccompBackend(opts, started)
}

func validateCapture(capture string) error {
	switch normalizeCapture(capture) {
	case "auto", "seccomp", "ebpf":
		return nil
	default:
		return fmt.Errorf("unknown --capture %q (valid: auto, ebpf)", capture)
	}
}

func captureName(capture string) string {
	if normalizeCapture(capture) == "ebpf" {
		return "ebpf"
	}
	return "seccomp-notify"
}

func platformNote(capture string) *string {
	if normalizeCapture(capture) == "ebpf" {
		s := "Linux eBPF capture observes connect/sendto/sendmsg with tracepoints for the session cgroup, with no syscall interception. check and --block use cgroup BPF hooks (denied calls fail with EPERM). Needs CAP_BPF, CAP_NET_ADMIN, CAP_PERFMON (or root), a writable cgroup v2, mounted tracefs/debugfs, and kernel 5.8+. Connected UDP sends without a destination argument, sendmmsg, inherited sockets, and traffic before the target enters the cgroup are not captured."
		return &s
	}
	s := "Linux seccomp capture intercepts connect/sendto/sendmsg; sendmmsg (including Go net) and sockets inherited from outside the process are not intercepted. In check, dns_name is recorded only from intercepted UDP port 53 queries. Connected UDP sockets may be reported as tcp when pidfd_getfd is blocked by the container seccomp profile."
	return &s
}
