//go:build darwin

package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildTattle(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "tattle")
	cmd := exec.Command("go", "build", "-o", out, "..")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, b)
	}
	return out
}

// TestDarwinRealToolsCheck verifies that common network tools run under
// `tattle check` produce blocked events instead of failing before the sandbox
// sees their traffic. traceroute is omitted: it is setuid on macOS and
// sandbox-exec refuses to exec it.
func TestDarwinRealToolsCheck(t *testing.T) {
	if _, err := os.Stat("/usr/bin/sandbox-exec"); err != nil {
		t.Skip("sandbox-exec not available")
	}
	tattle := buildTattle(t)
	cases := []struct {
		bin  string
		args []string
	}{
		{"dig", []string{"@1.1.1.1", "example.com"}},
		{"nslookup", []string{"example.com", "1.1.1.1"}},
		{"host", []string{"example.com", "1.1.1.1"}},
		{"curl", []string{"-sS", "-m", "3", "http://example.com/"}},
		{"ping", []string{"-c", "1", "-W", "1000", "example.com"}},
		{"nc", []string{"-z", "-w", "1", "1.1.1.1", "80"}},
	}
	for _, c := range cases {
		t.Run(c.bin, func(t *testing.T) {
			if _, err := exec.LookPath(c.bin); err != nil {
				t.Skipf("%s not installed", c.bin)
			}
			report := filepath.Join(t.TempDir(), "report.json")
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, tattle, append([]string{"check", "--report", report, "--", c.bin}, c.args...)...)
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
			if strings.Contains(out.String(), "bind: Operation not permitted") {
				t.Fatalf("%s failed on local bind:\n%s", c.bin, out.String())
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
				if c.bin == "curl" {
					snap, _ := exec.Command("/usr/bin/log", "show", "--last", "20s", "--predicate", `eventMessage CONTAINS "Sandbox:"`, "--style", "compact").CombinedOutput()
					deny, _ := exec.Command("/usr/bin/log", "show", "--last", "20s", "--predicate", `eventMessage CONTAINS "deny" OR eventMessage CONTAINS[c] "curl"`, "--style", "compact").CombinedOutput()
					path, _ := exec.LookPath(c.bin)
					ver, _ := exec.Command(path, "--version").CombinedOutput()
					file, _ := exec.Command("/usr/bin/file", "-L", path).CombinedOutput()
					env := []string{}
					for _, kv := range os.Environ() {
						if strings.Contains(strings.ToLower(kv), "proxy") {
							env = append(env, kv)
						}
					}
					t.Fatalf("code=%d verdict=%q events=%+v path=%s\noutput:\n%s\nrecent sandbox log:\n%s\ndeny/curl log:\n%s\nver=%s\nfile=%s\nenv=%v", code, rep.Verdict, rep.Events, path, out.String(), snap, deny, ver, file, env)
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
