//go:build linux

package tests

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func buildTestBinaries(t *testing.T) (tattle, fixture string) {
	t.Helper()
	dir := t.TempDir()
	tattle = filepath.Join(dir, "tattle")
	fixture = filepath.Join(dir, "fixture")
	build := func(pkg, out string) {
		cmd := exec.Command("go", "build", "-o", out, pkg)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build %s: %v\n%s", pkg, err, out)
		}
	}
	build("..", tattle)
	build("./testdata/leak", fixture)
	return tattle, fixture
}

func runCheck(t *testing.T, tattle, fixture, mode string) (code int, rep Report, stderr string) {
	t.Helper()
	cmd := exec.Command(tattle, "check", "--json", "--", fixture, mode)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("check %s: %v", mode, err)
		}
		code = ee.ExitCode()
	}
	stderr = errBuf.String()
	if err := json.Unmarshal([]byte(stderr), &rep); err != nil {
		t.Fatalf("check %s: decode report: %v\nstderr:\n%s\nstdout:\n%s", mode, err, stderr, out.String())
	}
	return code, rep, stderr
}

func TestLinuxEndToEnd(t *testing.T) {
	tattle, fixture := buildTestBinaries(t)

	t.Run("clean", func(t *testing.T) {
		code, rep, _ := runCheck(t, tattle, fixture, "clean")
		if code != 0 || rep.Verdict != "clean" || len(rep.Events) != 0 {
			t.Fatalf("code=%d verdict=%q events=%+v", code, rep.Verdict, rep.Events)
		}
	})

	t.Run("tcp leak", func(t *testing.T) {
		code, rep, _ := runCheck(t, tattle, fixture, "tcp")
		if code != 2 || rep.Verdict != "network-detected" {
			t.Fatalf("code=%d verdict=%q events=%+v", code, rep.Verdict, rep.Events)
		}
		ev, ok := findEvent(rep, "tcp", "192.0.2.1", 443)
		if !ok || !ev.Blocked {
			t.Fatalf("missing blocked tcp event: %+v", rep.Events)
		}
	})

	t.Run("dns leak", func(t *testing.T) {
		code, rep, _ := runCheck(t, tattle, fixture, "dns")
		if code != 2 {
			t.Fatalf("code=%d events=%+v", code, rep.Events)
		}
		ev, ok := findEvent(rep, "udp", "192.0.2.53", 53)
		if !ok || !ev.Blocked || ev.DNSName == nil || *ev.DNSName != "example.com" {
			t.Fatalf("missing dns event: %+v", rep.Events)
		}
	})

	t.Run("child process leak", func(t *testing.T) {
		code, rep, _ := runCheck(t, tattle, fixture, "child")
		if code != 2 {
			t.Fatalf("code=%d events=%+v", code, rep.Events)
		}
		ev, ok := findEvent(rep, "tcp", "192.0.2.1", 443)
		if !ok || !ev.Blocked || ev.FirstPID <= 0 {
			t.Fatalf("missing child tcp event: %+v", rep.Events)
		}
	})

	t.Run("sigterm report", func(t *testing.T) {
		cmd := exec.Command(tattle, "run", "--json", "--grace", "2", "--", fixture, "sigterm")
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		var errBuf bytes.Buffer
		cmd.Stderr = &errBuf
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		ready := make(chan string, 1)
		go func() {
			line, _ := bufio.NewReader(stdout).ReadString('\n')
			ready <- line
		}()
		select {
		case line := <-ready:
			if strings.TrimSpace(line) != "READY" {
				_ = cmd.Process.Kill()
				t.Fatalf("fixture did not report ready: %q (%s)", line, errBuf.String())
			}
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			t.Fatal("timed out waiting for fixture")
		}
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		code := 0
		if err := cmd.Wait(); err != nil {
			var ee *exec.ExitError
			if !errors.As(err, &ee) {
				t.Fatalf("wait: %v", err)
			}
			code = ee.ExitCode()
		}
		var rep Report
		if err := json.Unmarshal(errBuf.Bytes(), &rep); err != nil {
			t.Fatalf("decode report: %v\n%s", err, errBuf.String())
		}
		if code != 0 || rep.Mode != "run" || rep.Exit.StopReason != "sigterm" || rep.Verdict != "clean" {
			t.Fatalf("code=%d report=%+v", code, rep)
		}
	})
}

func TestLinuxRealToolsCheck(t *testing.T) {
	tattle, _ := buildTestBinaries(t)
	cases := []struct {
		bin  string
		args []string
	}{
		{"dig", []string{"@1.1.1.1", "example.com"}},
		{"nslookup", []string{"example.com", "1.1.1.1"}},
		{"host", []string{"example.com", "1.1.1.1"}},
		{"curl", []string{"-sS", "-m", "2", "http://1.1.1.1/"}},
		{"ping", []string{"-c", "1", "-W", "1", "1.1.1.1"}},
		{"nc", []string{"-z", "-w", "1", "1.1.1.1", "80"}},
		{"traceroute", []string{"-m", "1", "-w", "1", "1.1.1.1"}},
	}
	for _, c := range cases {
		t.Run(c.bin, func(t *testing.T) {
			if _, err := exec.LookPath(c.bin); err != nil {
				t.Skipf("%s not installed", c.bin)
			}
			report := filepath.Join(t.TempDir(), "report.json")
			cmd := exec.Command(tattle, append([]string{"check", "--report", report, "--", c.bin}, c.args...)...)
			var out bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &out
			err := cmd.Run()
			code := 0
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else if err != nil {
				t.Fatalf("run tattle: %v", err)
			}
			raw, rerr := os.ReadFile(report)
			if rerr != nil {
				t.Fatalf("read report: %v\n%s", rerr, out.String())
			}
			var rep Report
			if jerr := json.Unmarshal(raw, &rep); jerr != nil {
				t.Fatalf("decode report: %v\n%s", jerr, raw)
			}
			if code != 2 || rep.Verdict != "network-detected" {
				if c.bin == "traceroute" && strings.Contains(strings.ToLower(out.String()), "privilege") {
					t.Skipf("traceroute lacks privileges in this environment: %s", out.String())
				}
				if c.bin == "ping" && (strings.Contains(out.String(), "missing cap_net_raw") || strings.Contains(out.String(), "socket: Operation not permitted")) {
					t.Skipf("ping lacks raw socket privileges in this environment: %s", out.String())
				}
				t.Fatalf("code=%d verdict=%q events=%+v\noutput:\n%s", code, rep.Verdict, rep.Events, out.String())
			}
			found := false
			for _, ev := range rep.Events {
				if ev.Blocked && ev.Process == c.bin {
					found = true
				}
			}
			if !found {
				t.Fatalf("no blocked event for %s: %+v", c.bin, rep.Events)
			}
		})
	}
}

func findEvent(rep Report, proto, ip string, port int) (Event, bool) {
	for _, ev := range rep.Events {
		if ev.Proto == proto && ev.RemoteIP == ip && ev.RemotePort == port {
			return ev, true
		}
	}
	return Event{}, false
}
