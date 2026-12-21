//go:build linux

package tattle

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const prSetChildSubreaper = 36

func prepareSupervisor() {
	// Become a subreaper so daemonized grandchildren stay under our tree.
	_, _, _ = syscall.RawSyscall6(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0, 0, 0, 0)
}

func descendantPIDs() []int {
	self := os.Getpid()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	children := make(map[int][]int)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		data, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		if err != nil {
			continue
		}
		s := string(data)
		end := strings.LastIndexByte(s, ')')
		if end < 0 || end+2 >= len(s) {
			continue
		}
		fields := strings.Fields(s[end+1:])
		if len(fields) < 2 {
			continue
		}
		ppid, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}
		children[ppid] = append(children[ppid], pid)
	}
	var out []int
	stack := append([]int(nil), children[self]...)
	seen := make(map[int]bool)
	for len(stack) > 0 {
		pid := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[pid] {
			continue
		}
		seen[pid] = true
		out = append(out, pid)
		stack = append(stack, children[pid]...)
	}
	return out
}

func signalTree(mainPID int, sig syscall.Signal) {
	if mainPID <= 1 {
		return
	}
	// The main child is a process-group leader.
	_ = syscall.Kill(-mainPID, sig)
	_ = syscall.Kill(mainPID, sig)
	// Also catch descendants that changed process group (subreaper keeps them
	// as our descendants).
	for _, pid := range descendantPIDs() {
		_ = syscall.Kill(pid, sig)
	}
}

// cleanupDescendants stops processes left behind after the main child exited.
func cleanupDescendants(mainPID int) {
	if mainPID <= 1 {
		return
	}
	signalTree(mainPID, syscall.SIGKILL)
	for i := 0; i < 10; i++ {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
		if err == syscall.EINTR {
			continue
		}
		if pid <= 0 {
			break
		}
	}
}

func procName(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
