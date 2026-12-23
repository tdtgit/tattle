//go:build linux

package tests

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func requireEBPFPrivileges(t *testing.T) {
	t.Helper()
	if os.Getenv("TATTLE_EBPF_E2E") != "1" {
		t.Skip("set TATTLE_EBPF_E2E=1 to run privileged --capture=ebpf tests")
	}
	rel, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		t.Skipf("cannot read kernel release: %v", err)
	}
	parts := strings.SplitN(strings.TrimSpace(string(rel)), ".", 3)
	if len(parts) < 2 {
		t.Skipf("unrecognized kernel release %q", rel)
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || major < 5 || (major == 5 && minor < 8) {
		t.Skipf("kernel %s is older than 5.8", strings.TrimSpace(string(rel)))
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Skipf("cannot read capabilities: %v", err)
	}
	for _, line := range strings.Split(string(status), "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		caps, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "CapEff:")), 16, 64)
		if err != nil {
			t.Skipf("cannot parse CapEff: %v", err)
		}
		for _, bit := range []uint{12, 38, 39} { // CAP_NET_ADMIN, CAP_PERFMON, CAP_BPF
			if caps&(1<<bit) == 0 {
				t.Skip("requires CAP_BPF, CAP_NET_ADMIN, and CAP_PERFMON (or root)")
			}
		}
		break
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		t.Skip("requires a cgroup v2 mount")
	}
	cgroupPath := "/sys/fs/cgroup"
	if data, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "0::") {
				rel := strings.TrimSpace(strings.TrimPrefix(line, "0::"))
				cgroupPath = filepath.Join(cgroupPath, strings.TrimPrefix(rel, "/"))
				break
			}
		}
	}
	if err := syscall.Access(cgroupPath, 2); err != nil {
		t.Skipf("cgroup v2 %s is not writable: %v", cgroupPath, err)
	}
}

func runEBPFCapture(t *testing.T, tattle, fixture, mode string, fixtureArgs ...string) (int, Report, string) {
	t.Helper()
	args := []string{mode, "--capture=ebpf", "--json"}
	if mode == "check" {
		args = append(args, "--duration", "5")
	}
	args = append(args, "--", fixture)
	args = append(args, fixtureArgs...)
	cmd := exec.Command(tattle, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("%s %v: %v", mode, fixtureArgs, err)
		}
		code = ee.ExitCode()
	}
	var rep Report
	if err := json.Unmarshal(stderr.Bytes(), &rep); err != nil {
		t.Fatalf("decode %s %v report: %v\nstderr:\n%s\nstdout:\n%s", mode, fixtureArgs, err, stderr.String(), stdout.String())
	}
	return code, rep, stdout.String()
}

func TestLinuxEBPFEndToEnd(t *testing.T) {
	requireEBPFPrivileges(t)
	tattle, fixture := buildTestBinaries(t)

	t.Run("run records udp dns and allows", func(t *testing.T) {
		code, rep, _ := runEBPFCapture(t, tattle, fixture, "run", "dns")
		if code != 0 || rep.Capture != "ebpf" || rep.Verdict != "network-detected" {
			t.Fatalf("code=%d capture=%q verdict=%q events=%+v", code, rep.Capture, rep.Verdict, rep.Events)
		}
		ev, ok := findEvent(rep, "udp", "192.0.2.53", 53)
		if !ok || ev.Blocked || ev.DNSName == nil || *ev.DNSName != "example.com" || ev.FirstPID <= 0 || ev.Process == "" || ev.Process == "unknown" {
			t.Fatalf("missing recorded dns event: %+v", rep.Events)
		}
	})

	t.Run("run records connected sendmmsg dns and allows", func(t *testing.T) {
		code, rep, _ := runEBPFCapture(t, tattle, fixture, "run", "dns-connected-result")
		if code != 0 || rep.Capture != "ebpf" || rep.Verdict != "network-detected" {
			t.Fatalf("code=%d capture=%q verdict=%q events=%+v", code, rep.Capture, rep.Verdict, rep.Events)
		}
		ev, ok := findEvent(rep, "udp", "192.0.2.53", 53)
		if !ok || ev.Blocked || ev.DNSName == nil || *ev.DNSName != "example.com" {
			t.Fatalf("missing connected dns event: %+v", rep.Events)
		}
	})

	t.Run("check denies connected udp dns at connect", func(t *testing.T) {
		code, rep, stdout := runEBPFCapture(t, tattle, fixture, "check", "dns-connected-result")
		if code != 2 || rep.Capture != "ebpf" || rep.Verdict != "network-detected" {
			t.Fatalf("code=%d capture=%q verdict=%q events=%+v stdout=%q", code, rep.Capture, rep.Verdict, rep.Events, stdout)
		}
		ev, ok := findEvent(rep, "udp", "192.0.2.53", 53)
		if !ok || !ev.Blocked || ev.DNSName != nil {
			t.Fatalf("missing blocked connected udp event: %+v", rep.Events)
		}
		if !strings.Contains(stdout, "DNS_CONNECTED_ERR=") || !(strings.Contains(stdout, "operation not permitted") || strings.Contains(stdout, "permission denied")) {
			t.Fatalf("connect was not denied: %q", stdout)
		}
	})

	t.Run("check denies tcp with eperm", func(t *testing.T) {
		code, rep, stdout := runEBPFCapture(t, tattle, fixture, "check", "tcp-result")
		if code != 2 || rep.Capture != "ebpf" || rep.Verdict != "network-detected" {
			t.Fatalf("code=%d capture=%q verdict=%q events=%+v stdout=%q", code, rep.Capture, rep.Verdict, rep.Events, stdout)
		}
		ev, ok := findEvent(rep, "tcp", "192.0.2.1", 443)
		if !ok || !ev.Blocked {
			t.Fatalf("missing blocked tcp event: %+v", rep.Events)
		}
		if !strings.Contains(stdout, "CONNECT_ERR=") || !(strings.Contains(stdout, "operation not permitted") || strings.Contains(stdout, "permission denied")) {
			t.Fatalf("connect was not denied: %q", stdout)
		}
	})

	t.Run("check denies udp dns with eperm", func(t *testing.T) {
		code, rep, stdout := runEBPFCapture(t, tattle, fixture, "check", "dns-result")
		if code != 2 || rep.Capture != "ebpf" || rep.Verdict != "network-detected" {
			t.Fatalf("code=%d capture=%q verdict=%q events=%+v stdout=%q", code, rep.Capture, rep.Verdict, rep.Events, stdout)
		}
		ev, ok := findEvent(rep, "udp", "192.0.2.53", 53)
		if !ok || !ev.Blocked || ev.DNSName == nil || *ev.DNSName != "example.com" {
			t.Fatalf("missing blocked dns event: %+v", rep.Events)
		}
		if !strings.Contains(stdout, "SENDTO_ERR=") || !(strings.Contains(stdout, "operation not permitted") || strings.Contains(stdout, "permission denied")) {
			t.Fatalf("sendto was not denied: %q", stdout)
		}
	})
}
