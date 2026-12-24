//go:build darwin

package tattle

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	darwinPollInterval = 200 * time.Millisecond
	sandboxProfile     = "(version 1)\n(allow default)\n(deny network*)\n(allow network-bind (local ip))\n"
)

var (
	sandboxViolationRe = regexp.MustCompile(`Sandbox: (.+?)\((\d+)\) deny\(\d+\) (network-[a-z]+)(?: (.*))?$`)
	sandboxPortRe      = regexp.MustCompile(`:(\d+)$`)
)

func runSeccompHelper(args []string) int {
	fmt.Fprintln(os.Stderr, "tattle: seccomp helper is only available on Linux")
	return 1
}

func runEBPFHelper(args []string) int {
	fmt.Fprintln(os.Stderr, "tattle: ebpf helper is only available on Linux")
	return 1
}

func newBackend(opts ModeOptions, started time.Time) backend {
	return &darwinBackend{opts: opts, seen: make(map[string]bool)}
}

type darwinBackend struct {
	opts        ModeOptions
	deny        bool
	col         *Collector
	mainPID     int
	cmd         *exec.Cmd
	profilePath string
	logCmd      *exec.Cmd
	logDone     chan struct{}
	logMu       sync.Mutex
	lines       []string
	lastPoll    time.Duration
	seen        map[string]bool
	launchedAt  time.Time
	restoreTerm func()
	pktap       *pktapCapture
}

func (b *darwinBackend) Name() string {
	if b.pktap != nil {
		return "pktap"
	}
	if b.deny {
		return "sandbox-log"
	}
	return "lsof-poll"
}

func (b *darwinBackend) Launch(col *Collector, deny bool) (int, error) {
	b.deny = deny
	b.col = col
	if normalizeCapture(b.opts.Capture) == "pktap" {
		if deny {
			return 0, fmt.Errorf("--capture=pktap cannot be used in check mode; use --capture=auto")
		}
		cap, err := startPktapCapture(col)
		if err != nil {
			return 0, fmt.Errorf("start pktap capture: %w (pktap needs root)", err)
		}
		b.pktap = cap
	}
	exe := b.opts.Exe
	args := b.opts.Argv[1:]
	if deny {
		f, err := os.CreateTemp("", "tattle-*.sb")
		if err != nil {
			return 0, err
		}
		b.profilePath = f.Name()
		if _, err := io.WriteString(f, sandboxProfile); err != nil {
			_ = f.Close()
			_ = os.Remove(b.profilePath)
			return 0, err
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(b.profilePath)
			return 0, err
		}
		if err := b.startLogStream(); err != nil {
			_ = os.Remove(b.profilePath)
			return 0, err
		}
		// Let log stream attach before the sandboxed process can generate events.
		time.Sleep(300 * time.Millisecond)
		args = append([]string{"-f", b.profilePath, exe}, args...)
		exe = "/usr/bin/sandbox-exec"
	}
	cmd := exec.Command(exe, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		if b.logCmd != nil && b.logCmd.Process != nil {
			_ = b.logCmd.Process.Kill()
			_ = b.logCmd.Wait()
		}
		if b.pktap != nil {
			b.pktap.Close()
			b.pktap = nil
		}
		return 0, err
	}
	b.cmd = cmd
	b.mainPID = cmd.Process.Pid
	b.launchedAt = time.Now()
	b.restoreTerm = takeTerminalForeground(b.mainPID)
	if b.pktap != nil {
		pids := append([]int{b.mainPID}, descendantPIDs(b.mainPID)...)
		b.pktap.SetPIDs(b.mainPID, pids)
	}
	return b.mainPID, nil
}

func (b *darwinBackend) startLogStream() error {
	cmd := exec.Command("/usr/bin/log", "stream", "--style", "compact", "--predicate", `eventMessage CONTAINS "Sandbox:"`)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start unified log capture: %w", err)
	}
	b.logCmd = cmd
	b.logDone = make(chan struct{})
	go func() {
		defer close(b.logDone)
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Text()
			b.logMu.Lock()
			b.lines = append(b.lines, line)
			b.logMu.Unlock()
		}
	}()
	return nil
}

func (b *darwinBackend) Poll(elapsed time.Duration, mainPID int) {
	if b.lastPoll != 0 && elapsed-b.lastPoll < darwinPollInterval {
		return
	}
	b.lastPoll = elapsed
	if b.pktap != nil {
		pids := append([]int{mainPID}, descendantPIDs(mainPID)...)
		b.pktap.SetPIDs(mainPID, pids)
		return
	}
	if b.deny {
		b.collectDeny()
		return
	}
	b.collectLsof()
}

func (b *darwinBackend) collectDeny() {
	b.logMu.Lock()
	lines := b.lines
	b.lines = nil
	b.logMu.Unlock()
	if len(lines) == 0 || b.col == nil {
		return
	}
	b.collectDenyLines(lines)
}

func (b *darwinBackend) collectDenyLines(lines []string) int {
	added := 0
	pids := map[int]bool{b.mainPID: true}
	for _, pid := range descendantPIDs(b.mainPID) {
		pids[pid] = true
	}
	for _, line := range lines {
		m := sandboxViolationRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		pid, err := strconv.Atoi(m[2])
		if err != nil || !pids[pid] {
			continue
		}
		name, op, dest := m[1], m[3], strings.TrimSpace(m[4])
		if dest != "" && strings.HasPrefix(dest, "/") && !strings.HasSuffix(dest, "/mDNSResponder") {
			continue // Unix-domain socket, not internet traffic.
		}
		key := fmt.Sprintf("%d|%s|%s", pid, op, dest)
		if b.seen[key] {
			continue
		}
		b.seen[key] = true
		direction := "bind"
		if strings.HasSuffix(op, "outbound") {
			direction = "outbound"
		} else if strings.HasSuffix(op, "inbound") {
			direction = "inbound"
		}
		proto := "unknown"
		ip := dest
		port := 0
		if pm := sandboxPortRe.FindStringSubmatch(dest); pm != nil {
			port, _ = strconv.Atoi(pm[1])
		}
		if dest == "" || strings.HasPrefix(dest, "remote:") || strings.HasPrefix(dest, "local:") {
			ip = "*"
		}
		if dest != "" && strings.HasSuffix(dest, "/mDNSResponder") {
			proto, ip, port = "udp", "mDNSResponder", 53
		}
		b.col.Add(direction, proto, ip, port, "", true, pid, name)
		added++
	}
	return added
}

// sweepLog reads violations from the unified log store. The streaming process
// can deliver lines later than the fixed post-exit grace, so the final report
// always sweeps the store as well.
func (b *darwinBackend) sweepLog() {
	if b.launchedAt.IsZero() {
		return
	}
	start := b.launchedAt.Add(-time.Second).Format("2006-01-02 15:04:05")
	// The kernel can flush a duplicate-report entry a little after exit.
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			time.Sleep(250 * time.Millisecond)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		out, err := exec.CommandContext(ctx, "/usr/bin/log", "show", "--start", start, "--predicate", `eventMessage CONTAINS "Sandbox:"`, "--style", "compact").Output()
		cancel()
		if err == nil && b.collectDenyLines(strings.Split(string(out), "\n")) > 0 {
			return
		}
	}
}

func (b *darwinBackend) collectLsof() {
	if b.col == nil || b.mainPID <= 0 {
		return
	}
	pids := map[int]bool{b.mainPID: true}
	for _, pid := range descendantPIDs(b.mainPID) {
		pids[pid] = true
	}
	list := make([]int, 0, len(pids))
	for pid := range pids {
		list = append(list, pid)
	}
	sort.Ints(list)
	parts := make([]string, len(list))
	for i, pid := range list {
		parts[i] = strconv.Itoa(pid)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/lsof", "-F", "pcnPT", "-nP", "-i", "-a", "-p", strings.Join(parts, ",")).Output()
	if err != nil && len(out) == 0 {
		return
	}
	ParseLsofOutput(string(out), b.col)
}

func ParseLsofOutput(text string, col *Collector) {
	var pid int
	var cmd, proto, name, state string
	flush := func() {
		if pid == 0 || name == "" {
			return
		}
		if local, remote, ok := strings.Cut(name, "->"); ok {
			_ = local
			if host, port, ok := SplitHostPort(remote); ok {
				col.Add("outbound", proto, host, port, "", false, pid, cmd)
			}
			return
		}
		if state == "LISTEN" {
			if host, port, ok := SplitHostPort(name); ok {
				col.Add("listen", proto, host, port, "", false, pid, cmd)
			}
		}
	}
	for _, line := range strings.Split(text, "\n") {
		if len(line) < 2 {
			continue
		}
		tag, val := line[0], line[1:]
		switch tag {
		case 'p':
			flush()
			pid = 0
			if n, err := strconv.Atoi(val); err == nil {
				pid = n
			}
			cmd, proto, name, state = "", "", "", ""
		case 'c':
			cmd = val
		case 'P':
			proto = strings.ToLower(val)
		case 'n':
			flush()
			name, state = val, ""
		case 'T':
			if strings.HasPrefix(val, "ST=") {
				state = val[3:]
			}
		}
	}
	flush()
}

func SplitHostPort(s string) (string, int, bool) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 || i == len(s)-1 {
		return "", 0, false
	}
	port, err := strconv.Atoi(s[i+1:])
	if err != nil || port <= 0 {
		return "", 0, false
	}
	host := strings.Trim(s[:i], "[]")
	if host == "" || host == "*" {
		return host, port, true
	}
	return host, port, true
}

func (b *darwinBackend) Close() {
	if b.pktap != nil {
		b.pktap.Close()
		b.pktap = nil
	}
	if b.restoreTerm != nil {
		b.restoreTerm()
		b.restoreTerm = nil
	}
	if b.deny {
		if b.logCmd != nil && b.logCmd.Process != nil {
			_ = b.logCmd.Process.Kill()
			_ = b.logCmd.Wait()
			if b.logDone != nil {
				select {
				case <-b.logDone:
				case <-time.After(time.Second):
				}
			}
		}
		b.collectDeny()
		b.sweepLog()
	}
	if b.profilePath != "" {
		_ = os.Remove(b.profilePath)
	}
}
