//go:build linux

package tattle

import "time"

func newBackend(opts ModeOptions, started time.Time) backend {
	return newSeccompBackend(opts, started)
}

func backendCaptureName() string { return "seccomp-notify" }

func platformNote() *string {
	s := "Linux seccomp capture intercepts connect/sendto/sendmsg; sendmmsg (including Go net) and sockets inherited from outside the process are not intercepted. In check, dns_name is recorded only from intercepted UDP port 53 queries."
	return &s
}
