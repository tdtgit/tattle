//go:build !linux && !darwin

package tattle

import (
	"errors"
	"fmt"
	"os"
	"time"
)

func runSeccompHelper(args []string) int {
	fmt.Fprintln(os.Stderr, "tattle: seccomp helper is only available on Linux")
	return 1
}

type unsupportedBackend struct{}

func (unsupportedBackend) Name() string { return "unavailable" }
func (unsupportedBackend) Launch(*Collector, bool) (int, error) {
	return 0, errors.New("runtime capture is not implemented on this platform yet (Linux only in this build)")
}
func (unsupportedBackend) Poll(time.Duration, int) {}
func (unsupportedBackend) Close()                  {}

func newBackend(ModeOptions, time.Time) backend { return unsupportedBackend{} }

func validateCapture(capture string) error {
	switch normalizeCapture(capture) {
	case "auto":
		return nil
	case "ebpf":
		return fmt.Errorf("--capture=ebpf is only available on Linux; omit --capture or use --capture=auto")
	default:
		return fmt.Errorf("unknown --capture %q (valid: auto)", capture)
	}
}

func captureName(string) string { return "unavailable" }

func runEBPFHelper(args []string) int {
	fmt.Fprintln(os.Stderr, "tattle: ebpf helper is only available on Linux")
	return 1
}

func platformNote(string) *string {
	s := "Runtime capture is not implemented on this platform yet."
	return &s
}
