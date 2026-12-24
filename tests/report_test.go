package tests

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCollectorLiveCallbackPerNewKey(t *testing.T) {
	c := NewCollector(time.Now(), 2)
	var got []Event
	c.SetOnNew(func(ev Event) { got = append(got, ev) })
	c.Add("outbound", "tcp", "1.1.1.1", 443, "", false, 10, "node")
	c.Add("outbound", "tcp", "1.1.1.1", 443, "", false, 10, "node")
	c.Add("outbound", "tcp", "8.8.8.8", 53, "dns.google", false, 10, "node")
	c.Add("outbound", "tcp", "9.9.9.9", 443, "", false, 10, "node")
	if len(got) != 2 {
		t.Fatalf("got %d live events, want 2", len(got))
	}
	if got[0].RemoteIP != "1.1.1.1" || got[1].RemoteIP != "8.8.8.8" || got[1].DNSName == nil || *got[1].DNSName != "dns.google" {
		t.Fatalf("unexpected live events: %#v", got)
	}
}

func TestLiveEventLine(t *testing.T) {
	dns := "example.com"
	line := liveEventLine(Event{Direction: "outbound", Proto: "tcp", RemoteIP: "2001:db8::1", RemotePort: 443, FirstSeenMS: 120, FirstPID: 7, Process: "node", DNSName: &dns})
	want := "[tattle] +120ms outbound tcp [2001:db8::1]:443 pid=7 process=node blocked=false dns=example.com"
	if line != want {
		t.Fatalf("live line = %q, want %q", line, want)
	}
}

func TestCollectorAggregatesSortsAndFiresOnce(t *testing.T) {
	c := NewCollector(time.Now(), 10)
	fired := make(chan struct{}, 2)
	c.SetOnEvent(func() { fired <- struct{}{} })

	c.Add("outbound", "tcp", "1.1.1.1", 80, "", false, 100, "app")
	c.Add("outbound", "tcp", "1.1.1.1", 80, "", false, 100, "app")
	c.Add("outbound", "udp", "8.8.8.8", 53, "example.com", true, 100, "app")
	c.Add("outbound", "tcp", "1.1.1.1", 443, "", false, 101, "other")
	c.Add("outbound", "tcp", "1.1.1.1", 80, "", true, 100, "app")

	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("onEvent was not called")
	}
	time.Sleep(20 * time.Millisecond)
	select {
	case <-fired:
		t.Fatal("onEvent called more than once")
	default:
	}

	events, overflow := c.Snapshot()
	if overflow != 0 || len(events) != 4 {
		t.Fatalf("got %d events, overflow %d; want 4, 0", len(events), overflow)
	}
	if events[0].Count != 2 || events[0].RemotePort != 80 || events[0].FirstPID != 100 {
		t.Fatalf("unexpected first event: %+v", events[0])
	}
	if events[1].Blocked != true || events[1].Count != 1 || events[1].RemotePort != 80 {
		t.Fatalf("blocked state should be a separate event: %+v", events[1])
	}
	if events[2].Proto != "udp" || events[2].DNSName == nil || *events[2].DNSName != "example.com" {
		t.Fatalf("dns event not aggregated: %+v", events[2])
	}
	if events[3].RemotePort != 443 || events[3].FirstPID != 101 || events[3].Process != "other" {
		t.Fatalf("unexpected pid 101 event: %+v", events[3])
	}
}

func TestCollectorOverflowIsBounded(t *testing.T) {
	c := NewCollector(time.Now(), 2)
	c.Add("outbound", "tcp", "1.1.1.1", 1, "", false, 1, "a")
	c.Add("outbound", "tcp", "1.1.1.1", 2, "", false, 1, "a")
	c.Add("outbound", "tcp", "1.1.1.1", 3, "", false, 1, "a")
	c.Add("outbound", "tcp", "1.1.1.1", 1, "", false, 1, "a") // existing key: count only
	events, overflow := c.Snapshot()
	if len(events) != 2 || overflow != 1 {
		t.Fatalf("got %d events, overflow %d; want 2, 1", len(events), overflow)
	}
	if events[0].Count != 2 {
		t.Fatalf("duplicate existing key should increase count: %+v", events[0])
	}
	if got := verdictFor(events, overflow); got != "network-detected" {
		t.Fatalf("verdict=%q", got)
	}
	if got := verdictFor(nil, 1); got != "network-detected" {
		t.Fatalf("overflow-only verdict=%q", got)
	}
	if got := verdictFor(nil, 0); got != "clean" {
		t.Fatalf("clean verdict=%q", got)
	}
}

func TestBuildReportEmptyEventsJSON(t *testing.T) {
	opts := ModeOptions{Mode: "check", Command: []string{"/bin/true"}}
	started := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	r := buildReport(opts, started, 250*time.Millisecond, exitPtrs(intPtr(0), nil, "exit"), nil, 0)
	if r.Verdict != "clean" || r.Events == nil {
		t.Fatalf("unexpected report: verdict=%q events=%#v", r.Verdict, r.Events)
	}
	raw, err := r.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"events": []`) {
		t.Fatalf("empty events should encode as []:\n%s", raw)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"tool", "schema", "mode", "platform", "capture", "command", "started_at", "duration_ms", "exit", "verdict", "events", "overflow_count", "note"} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("missing JSON key %q", key)
		}
	}
	if r.DurationMS != 250 {
		t.Errorf("duration_ms=%d", r.DurationMS)
	}
	if !strings.Contains(r.Human(), "verdict: clean, 0 event(s)") {
		t.Errorf("human output missing summary: %q", r.Human())
	}
}

func TestHumanTableOmitsEmptyDNSColumn(t *testing.T) {
	r := Report{
		Tool: reportTool, Mode: "run", Command: []string{"app"}, Verdict: "network-detected",
		Events: []Event{
			{Direction: "outbound", Proto: "tcp", RemoteIP: "1.1.1.1", RemotePort: 443, FirstPID: 10, Process: "curl", Count: 1},
		},
	}
	human := r.Human()
	if strings.Contains(human, "| dns") || strings.Contains(human, "| -") {
		t.Fatalf("unexpected dns column: %q", human)
	}
	if !strings.Contains(human, "REMOTE") || !strings.Contains(human, "1.1.1.1:443") {
		t.Fatalf("missing table content: %q", human)
	}
}

func TestHumanTable(t *testing.T) {
	dns := "example.com"
	r := Report{
		Tool: reportTool, Mode: "run", Command: []string{"app"}, Verdict: "network-detected",
		Events: []Event{
			{Direction: "outbound", Proto: "tcp", RemoteIP: "1.1.1.1", RemotePort: 443, FirstPID: 10, Process: "curl", Count: 1},
			{Direction: "inbound", Proto: "udp", RemoteIP: "2606:4700:4700::1111", RemotePort: 53, DNSName: &dns, Blocked: true, FirstPID: 11, Process: "d", Count: 2},
		},
	}
	human := r.Human()
	lines := strings.Split(human, "\n")
	headerIdx := -1
	for i, line := range lines {
		if strings.Contains(line, "DIRECTION") {
			headerIdx = i
			break
		}
	}
	if headerIdx < 3 || headerIdx+4 >= len(lines) {
		t.Fatalf("missing table/dividers in %q", human)
	}
	if strings.TrimSpace(lines[headerIdx-2]) != "" {
		t.Fatalf("missing blank line before table: %q", human)
	}
	isDivider := func(s string) bool {
		return len(s) > 0 && strings.Trim(s, "-") == ""
	}
	if !isDivider(lines[headerIdx-1]) || !isDivider(lines[headerIdx+3]) {
		t.Fatalf("missing top/bottom divider: %q", human)
	}
	if strings.TrimSpace(lines[headerIdx+4]) != "" {
		t.Fatalf("missing blank line after table: %q", human)
	}

	parseRow := func(s string) []string {
		parts := strings.Split(s, "|")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		return parts
	}
	want := [][]string{
		{"DIRECTION", "PROTO", "REMOTE", "dns", "BLOCKED", "COUNT", "PID", "PROCESS"},
		{"outbound", "tcp", "1.1.1.1:443", "-", "false", "1", "10", "curl"},
		{"inbound", "udp", "[2606:4700:4700::1111]:53", "example.com", "true", "2", "11", "d"},
	}
	var pipePos []int
	for i, w := range want {
		line := lines[headerIdx+i]
		got := parseRow(line)
		if strings.Join(got, "|") != strings.Join(w, "|") {
			t.Errorf("row %d cells = %q, want %q", i, got, w)
		}
		var pos []int
		for off := 0; ; {
			i := strings.Index(line[off:], "|")
			if i < 0 {
				break
			}
			pos = append(pos, off+i)
			off += i + 1
		}
		if i == 0 {
			pipePos = pos
			continue
		}
		same := len(pos) == len(pipePos)
		for j := range pos {
			if j >= len(pipePos) || pos[j] != pipePos[j] {
				same = false
				break
			}
		}
		if !same {
			t.Errorf("row %d pipes misaligned: %v, want %v\n%s", i, pos, pipePos, human)
		}
	}
}

func TestReportCIOutput(t *testing.T) {
	dns := "example.com"
	note := "note text"
	r := Report{
		Tool: reportTool, Mode: "check", Command: []string{"app"}, Verdict: "network-detected",
		DurationMS: 120, OverflowCount: 3, Note: &note,
		Exit: Exit{Code: intPtr(0), StopReason: "exit"},
		Events: []Event{
			{Direction: "outbound", Proto: "tcp", RemoteIP: "1.1.1.1", RemotePort: 443, FirstPID: 10, Process: "my app", Count: 1},
			{Direction: "outbound", Proto: "udp", RemoteIP: "2606:4700:4700::1111", RemotePort: 53, DNSName: &dns, Blocked: true, FirstPID: 11, Process: "curl", Count: 2},
		},
	}
	lines := strings.Split(strings.TrimSuffix(r.CI(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %d lines: %q", len(lines), r.CI())
	}
	if lines[0] != "[tattle] summary mode=check verdict=network-detected events=2 overflow=3 duration_ms=120 stop_reason=exit exit_code=0" {
		t.Errorf("summary = %q", lines[0])
	}
	if lines[1] != `[tattle] event direction=outbound proto=tcp remote=1.1.1.1:443 dns=- blocked=false count=1 pid=10 process="my app"` {
		t.Errorf("event 1 = %q", lines[1])
	}
	if lines[2] != `[tattle] event direction=outbound proto=udp remote=[2606:4700:4700::1111]:53 dns=example.com blocked=true count=2 pid=11 process="curl"` {
		t.Errorf("event 2 = %q", lines[2])
	}
	if strings.Contains(r.CI(), "note text") {
		t.Errorf("CI output should not include the note: %q", r.CI())
	}
	if strings.Contains(r.CI(), " | ") {
		t.Errorf("CI output contains table separators: %q", r.CI())
	}
}

func TestCIEnabled(t *testing.T) {
	orig, had := os.LookupEnv("CI")
	defer func() {
		if had {
			_ = os.Setenv("CI", orig)
		} else {
			_ = os.Unsetenv("CI")
		}
	}()
	cases := []struct {
		val  string
		set  bool
		want bool
	}{
		{"", false, false},
		{"", true, false},
		{"false", true, false},
		{"FALSE", true, false},
		{"0", true, false},
		{"no", true, false},
		{"off", true, false},
		{"true", true, true},
		{"1", true, true},
		{"github", true, true},
	}
	for _, tc := range cases {
		if tc.set {
			_ = os.Setenv("CI", tc.val)
		} else {
			_ = os.Unsetenv("CI")
		}
		if got := ciEnabled(); got != tc.want {
			t.Errorf("CI=%q (set=%t): got %t, want %t", tc.val, tc.set, got, tc.want)
		}
	}
}

func TestParseDurationFlag(t *testing.T) {
	good := map[string]time.Duration{
		"5":     5 * time.Second,
		"0.5":   500 * time.Millisecond,
		"2s":    2 * time.Second,
		"500ms": 500 * time.Millisecond,
		"0":     0,
	}
	for raw, want := range good {
		got, err := parseDurationFlag("duration", raw)
		if err != nil || got != want {
			t.Errorf("parseDurationFlag(%q) = %v, %v; want %v", raw, got, err, want)
		}
	}
	for _, raw := range []string{"", "abc", "-1", "-1s", "NaN", "Inf", "+Inf", "1e300"} {
		if got, err := parseDurationFlag("duration", raw); err == nil {
			t.Errorf("parseDurationFlag(%q) = %v; want error", raw, got)
		}
	}
}

func TestAtomicWriteFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	if err := atomicWriteFile(path, []byte("first version")); err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(path, []byte("short")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "short" {
		t.Fatalf("file content = %q", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("leftover temp files: %v", entries)
	}
}

func TestColorReportAndLiveLine(t *testing.T) {
	note := "note"
	ev := Event{Direction: "outbound", Proto: "tcp", RemoteIP: "1.1.1.1", RemotePort: 443, Blocked: true, FirstPID: 7, Process: "node"}
	allow := Event{Direction: "outbound", Proto: "tcp", RemoteIP: "1.1.1.1", RemotePort: 443, FirstPID: 8, Process: "node"}
	r := Report{Tool: "tattle", Mode: "check", Command: []string{"node"}, Verdict: "network-detected", Events: []Event{ev, allow}, Note: &note, Exit: Exit{StopReason: "exit"}}
	plain := r.HumanWithColor(false)
	colored := r.HumanWithColor(true)
	if strings.Contains(plain, "\x1b[") {
		t.Fatalf("plain report contains ANSI escape")
	}
	if !strings.Contains(colored, ansiRed) || !strings.Contains(colored, ansiGreen) {
		t.Fatalf("colored report missing blocked red or allowed green: %q", colored)
	}
	if strings.Contains(colored, "1.1.1.1:443\x1b") {
		t.Fatalf("unexpected escape inside table cell")
	}
	if plain != r.Human() {
		t.Fatalf("Human() should remain uncolored")
	}
}

func TestColorEnabledEnvironment(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	t.Setenv("FORCE_COLOR", "1")
	if colorEnabled(os.Stderr) {
		t.Fatalf("NO_COLOR must disable color even with FORCE_COLOR")
	}
	t.Setenv("NO_COLOR", "")
	os.Unsetenv("NO_COLOR")
	t.Setenv("TERM", "xterm-256color")
	if !colorEnabled(os.Stderr) {
		t.Fatalf("FORCE_COLOR should enable color")
	}
	t.Setenv("FORCE_COLOR", "0")
	f, err := os.CreateTemp(t.TempDir(), "not-a-tty")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if colorEnabled(f) {
		t.Fatalf("color should be disabled on a regular file")
	}
}
