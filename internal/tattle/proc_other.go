//go:build !linux

package tattle

import (
	"bytes"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

func prepareSupervisor() {}

func descendantPIDs(mainPID int) []int {
	out, err := exec.Command("ps", "-axo", "pid=,ppid=").Output()
	if err != nil {
		return nil
	}
	children := make(map[int][]int)
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pid, err1 := strconv.Atoi(fields[0])
		ppid, err2 := strconv.Atoi(fields[1])
		if err1 != nil || err2 != nil {
			continue
		}
		children[ppid] = append(children[ppid], pid)
	}
	var pids []int
	var walk func(pid int)
	walk = func(pid int) {
		for _, c := range children[pid] {
			pids = append(pids, c)
			walk(c)
		}
	}
	walk(mainPID)
	return pids
}

func signalTree(mainPID int, sig syscall.Signal) {
	if mainPID <= 1 {
		return
	}
	_ = syscall.Kill(-mainPID, sig)
	_ = syscall.Kill(mainPID, sig)
	for _, pid := range descendantPIDs(mainPID) {
		_ = syscall.Kill(pid, sig)
	}
}

func cleanupDescendants(mainPID int) {
	if mainPID > 1 {
		signalTree(mainPID, syscall.SIGKILL)
	}
}

func procName(pid int) string {
	out, err := exec.Command("ps", "-o", "comm=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(bytes.TrimSpace(out)))
}
