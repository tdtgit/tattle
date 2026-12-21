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

func backendCaptureName() string { return "unavailable" }

func platformNote() *string {
	s := "Runtime capture is not implemented on this platform yet."
	return &s
}
