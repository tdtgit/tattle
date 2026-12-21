package tattle

import (
	"os/signal"
	"syscall"
)

// takeTerminalForeground gives pid control of the terminal so interactive
// prompts work while the child is in its own process group.
func takeTerminalForeground(pid int) func() {
	noop := func() {}
	if pid <= 1 {
		return noop
	}
	prev, err := terminalForeground()
	if err != nil || prev != syscall.Getpgrp() {
		return noop
	}
	signal.Ignore(syscall.SIGTTOU)
	if err := setTerminalForeground(pid); err != nil {
		signal.Reset(syscall.SIGTTOU)
		return noop
	}
	return func() {
		_ = setTerminalForeground(prev)
		signal.Reset(syscall.SIGTTOU)
	}
}
