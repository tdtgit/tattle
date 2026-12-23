//go:build linux

package tattle

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

//go:embed ebpf_capture.o
var ebpfCaptureELF []byte

type ebpfConfig struct {
	CgroupID uint64
	Arg1Off  uint32
	Arg2Off  uint32
	Arg3Off  uint32
	Deny     uint32
}

type ebpfBackend struct {
	opts        ModeOptions
	mu          sync.Mutex
	closed      bool
	col         *Collector
	deny        bool
	coll        *ebpf.Collection
	ring        *ringbuf.Reader
	done        chan struct{}
	links       []link.Link
	cgroupPath  string
	restoreTerm func()
}

func newEBPFBackend(opts ModeOptions, started time.Time) *ebpfBackend {
	return &ebpfBackend{opts: opts}
}

func (b *ebpfBackend) Name() string { return "ebpf" }

func (b *ebpfBackend) Poll(time.Duration, int) {}

func (b *ebpfBackend) Launch(col *Collector, deny bool) (int, error) {
	if err := checkEBPFPrereqs(); err != nil {
		return 0, err
	}
	cgroupPath, _, err := createEBPFCgroup()
	if err != nil {
		return 0, err
	}
	b.cgroupPath = cgroupPath
	b.col = col
	b.deny = deny
	pid, err := b.start()
	if err != nil {
		b.Close()
		return 0, err
	}
	return pid, nil
}

func (b *ebpfBackend) start() (int, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(ebpfCaptureELF))
	if err != nil {
		return 0, fmt.Errorf("ebpf capture: %w (use --capture=auto for the default seccomp capture)", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return 0, fmt.Errorf("ebpf capture requires CAP_BPF/CAP_NET_ADMIN/CAP_PERFMON and kernel BPF support: %w; use --capture=auto for the default seccomp capture", err)
	}
	b.coll = coll
	cfgMap := coll.Maps["cfg"]
	if cfgMap == nil {
		return 0, errors.New("ebpf capture object is missing cfg map")
	}
	st, err := os.Stat(b.cgroupPath)
	if err != nil {
		return 0, fmt.Errorf("ebpf capture: stat cgroup: %w", err)
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("ebpf capture: cannot read cgroup id")
	}
	c1, c2, c3, err := kprobeArgOffsets()
	if err != nil {
		return 0, err
	}
	var denyFlag uint32
	if b.deny {
		denyFlag = 1
	}
	if err := cfgMap.Update(uint32(0), ebpfConfig{CgroupID: uint64(stat.Ino), Arg1Off: c1, Arg2Off: c2, Arg3Off: c3, Deny: denyFlag}, ebpf.UpdateAny); err != nil {
		return 0, fmt.Errorf("ebpf capture: set cgroup id: %w", err)
	}

	for _, tp := range []struct{ prog, name string }{
		{"trace_sendto", "sys_enter_sendto"},
		{"trace_sendmsg", "sys_enter_sendmsg"},
		{"trace_sendmmsg", "sys_enter_sendmmsg"},
	} {
		prog := coll.Programs[tp.prog]
		if prog == nil {
			return 0, fmt.Errorf("ebpf capture object is missing program %s", tp.prog)
		}
		l, err := link.Tracepoint("syscalls", tp.name, prog, nil)
		if err != nil {
			return 0, fmt.Errorf("ebpf capture: attach %s tracepoint: %w (needs tracefs/debugfs; use --capture=auto for the default seccomp capture)", tp.name, err)
		}
		b.links = append(b.links, l)
	}
	for _, kp := range []struct{ prog, symbol string }{
		{"trace_tcp4_pre_connect", "tcp_v4_pre_connect"},
		{"trace_tcp6_pre_connect", "tcp_v6_pre_connect"},
		{"trace_udp4_pre_connect", "udp_pre_connect"},
		{"trace_udp6_pre_connect", "udpv6_pre_connect"},
		{"trace_udp_sendmsg4", "udp_sendmsg"},
		{"trace_udp_sendmsg6", "udpv6_sendmsg"},
	} {
		prog := coll.Programs[kp.prog]
		if prog == nil {
			return 0, fmt.Errorf("ebpf capture object is missing program %s", kp.prog)
		}
		l, err := link.Kprobe(kp.symbol, prog, nil)
		if err != nil {
			return 0, fmt.Errorf("ebpf capture: attach %s kprobe: %w (needs tracefs/debugfs; use --capture=auto for the default seccomp capture)", kp.symbol, err)
		}
		b.links = append(b.links, l)
	}
	if b.deny {
		for _, cg := range []struct {
			prog   string
			attach ebpf.AttachType
		}{
			{"deny_connect4", ebpf.AttachCGroupInet4Connect},
			{"deny_connect6", ebpf.AttachCGroupInet6Connect},
			{"deny_sendmsg4", ebpf.AttachCGroupUDP4Sendmsg},
			{"deny_sendmsg6", ebpf.AttachCGroupUDP6Sendmsg},
		} {
			prog := coll.Programs[cg.prog]
			if prog == nil {
				return 0, fmt.Errorf("ebpf capture object is missing program %s", cg.prog)
			}
			l, err := link.AttachCgroup(link.CgroupOptions{
				Path:    b.cgroupPath,
				Attach:  cg.attach,
				Program: prog,
			})
			if err != nil {
				return 0, fmt.Errorf("ebpf capture: attach %s deny hook: %w", cg.prog, err)
			}
			b.links = append(b.links, l)
		}
	}

	eventsMap := coll.Maps["events"]
	if eventsMap == nil {
		return 0, errors.New("ebpf capture object is missing events map")
	}
	reader, err := ringbuf.NewReader(eventsMap)
	if err != nil {
		return 0, fmt.Errorf("ebpf capture: open ring buffer (needs kernel 5.8+): %w", err)
	}
	b.ring = reader
	b.done = make(chan struct{})
	go b.readLoop(reader)

	self, err := os.Executable()
	if err != nil {
		return 0, err
	}
	argv0 := ""
	if len(b.opts.Argv) > 0 {
		argv0 = b.opts.Argv[0]
	} else if len(b.opts.Command) > 0 {
		argv0 = b.opts.Command[0]
	}
	helperArgs := []string{self, "__ebpf_exec", b.cgroupPath, b.opts.Exe, argv0}
	if len(b.opts.Argv) > 1 {
		helperArgs = append(helperArgs, b.opts.Argv[1:]...)
	}
	statusR, statusW, err := os.Pipe()
	if err != nil {
		return 0, err
	}
	proc, err := os.StartProcess(self, helperArgs, &os.ProcAttr{
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr, statusW},
		Env:   os.Environ(),
		Sys:   &syscall.SysProcAttr{Setpgid: true},
	})
	_ = statusW.Close()
	if err != nil {
		_ = statusR.Close()
		return 0, err
	}
	pid := proc.Pid
	b.restoreTerm = takeTerminalForeground(pid)

	type statusResult struct {
		msg string
		err error
	}
	statusCh := make(chan statusResult, 1)
	go func() {
		data, err := io.ReadAll(statusR)
		statusCh <- statusResult{msg: string(data), err: err}
	}()
	var res statusResult
	select {
	case res = <-statusCh:
	case <-time.After(5 * time.Second):
		res = statusResult{err: errors.New("timed out waiting for helper")}
	}
	_ = statusR.Close()
	if res.err != nil || res.msg != "O" {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		_, _ = proc.Wait()
		if strings.HasPrefix(res.msg, "E:") {
			return 0, errors.New("ebpf helper: " + strings.TrimPrefix(res.msg, "E:"))
		}
		if res.err != nil && res.msg == "" {
			return 0, fmt.Errorf("ebpf helper failed before exec: %w", res.err)
		}
		return 0, fmt.Errorf("ebpf helper failed: %q", res.msg)
	}
	proc.Release()
	return pid, nil
}

func (b *ebpfBackend) readLoop(reader *ringbuf.Reader) {
	defer close(b.done)
	for {
		rec, err := reader.Read()
		if err != nil {
			return
		}
		decoded, ok := decodeEBPFEvent(rec.RawSample)
		if !ok {
			continue
		}
		b.col.Add("outbound", decoded.Proto, decoded.IP, decoded.Port, decoded.DNS, b.deny, decoded.PID, decoded.Process)
	}
}

func (b *ebpfBackend) Close() {
	if b.restoreTerm != nil {
		b.restoreTerm()
		b.restoreTerm = nil
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	ringReader := b.ring
	done := b.done
	links := b.links
	b.links = nil
	coll := b.coll
	b.coll = nil
	cgroupPath := b.cgroupPath
	b.cgroupPath = ""
	b.mu.Unlock()

	if ringReader != nil {
		_ = ringReader.Flush()
		if done != nil {
			select {
			case <-done:
			case <-time.After(2 * time.Second):
			}
		}
		_ = ringReader.Close()
	}
	for _, l := range links {
		_ = l.Close()
	}
	if coll != nil {
		coll.Close()
	}
	if cgroupPath != "" {
		_ = os.Remove(cgroupPath)
	}
}

func checkEBPFPrereqs() error {
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err == nil {
		var rel []byte
		for _, c := range uts.Release {
			if c == 0 {
				break
			}
			rel = append(rel, byte(c))
		}
		if major, minor, ok := parseKernelVersion(string(rel)); ok && (major < 5 || (major == 5 && minor < 8)) {
			return fmt.Errorf("linux %s: --capture=ebpf needs kernel 5.8+; use --capture=auto for the default seccomp capture", string(rel))
		}
	}
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		v, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "CapEff:")), 16, 64)
		if err != nil {
			return nil
		}
		var missing []string
		for _, c := range []struct {
			bit  uint
			name string
		}{
			{12, "CAP_NET_ADMIN"},
			{38, "CAP_PERFMON"},
			{39, "CAP_BPF"},
		} {
			if v&(1<<c.bit) == 0 {
				missing = append(missing, c.name)
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("--capture=ebpf is missing %s; run privileged or as root, or use --capture=auto for the default seccomp capture", strings.Join(missing, ", "))
		}
		break
	}
	if !tracefsMounted() {
		return errors.New("--capture=ebpf needs tracefs or debugfs mounted at /sys/kernel/tracing or /sys/kernel/debug/tracing; mount tracefs or use --capture=auto for the default seccomp capture")
	}
	return nil
}

func tracefsMounted() bool {
	for _, p := range []string{"/sys/kernel/tracing/events/syscalls", "/sys/kernel/debug/tracing/events/syscalls"} {
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			return true
		}
	}
	return false
}

func createEBPFCgroup() (string, uint64, error) {
	mount, err := findCgroup2Mount()
	if err != nil {
		return "", 0, fmt.Errorf("--capture=ebpf needs cgroup v2: %w; use --capture=auto for the default seccomp capture", err)
	}
	base := mount
	if rel := currentCgroupPath(); rel != "" {
		candidate := filepath.Join(mount, strings.TrimPrefix(rel, "/"))
		if st, err := os.Stat(candidate); err == nil && st.IsDir() {
			base = candidate
		}
	}
	name := fmt.Sprintf("tattle-ebpf-%d-%d", os.Getpid(), time.Now().UnixNano())
	path := filepath.Join(base, name)
	if err := os.Mkdir(path, 0o755); err != nil {
		return "", 0, fmt.Errorf("--capture=ebpf needs a writable cgroup v2 at %s: %w; use --capture=auto for the default seccomp capture", base, err)
	}
	st, err := os.Stat(path)
	if err != nil {
		_ = os.Remove(path)
		return "", 0, fmt.Errorf("--capture=ebpf: stat cgroup: %w", err)
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		_ = os.Remove(path)
		return "", 0, errors.New("--capture=ebpf: cannot read cgroup id")
	}
	return path, uint64(stat.Ino), nil
}

func findCgroup2Mount() (string, error) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			sep := -1
			for i, f := range fields {
				if f == "-" {
					sep = i
					break
				}
			}
			if sep >= 4 && sep+1 < len(fields) && fields[sep+1] == "cgroup2" {
				return unescapeMountPoint(fields[4]), nil
			}
		}
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err == nil {
		return "/sys/fs/cgroup", nil
	}
	return "", errors.New("no cgroup2 mount found")
}

func kprobeArgOffsets() (uint32, uint32, uint32, error) {
	switch runtime.GOARCH {
	case "amd64":
		// struct pt_regs: di=112, si=104, dx=96 on x86_64.
		return 112, 104, 96, nil
	case "arm64":
		// struct pt_regs: regs[0..2] at 0, 8, 16 on arm64.
		return 0, 8, 16, nil
	default:
		return 0, 0, 0, fmt.Errorf("--capture=ebpf supports Linux amd64 and arm64, not %s; use --capture=auto for the default seccomp capture", runtime.GOARCH)
	}
}

func unescapeMountPoint(s string) string {
	s = strings.ReplaceAll(s, `\040`, " ")
	s = strings.ReplaceAll(s, `\011`, "\t")
	s = strings.ReplaceAll(s, `\012`, "\n")
	s = strings.ReplaceAll(s, `\134`, `\`)
	return s
}

func currentCgroupPath() string {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "0::") {
			return strings.TrimSpace(strings.TrimPrefix(line, "0::"))
		}
	}
	return ""
}

// runEBPFHelper is the re-exec child: enter the session cgroup, tell the
// parent it is ready, then exec the target.
func runEBPFHelper(args []string) int {
	writeStatus := func(msg string) {
		_, _ = syscall.Write(3, []byte(msg))
	}
	fail := func(msg string) int {
		writeStatus("E:" + msg)
		_ = syscall.Close(3)
		fmt.Fprintln(os.Stderr, "tattle: "+msg)
		return 1
	}
	if len(args) < 3 {
		return fail("internal ebpf helper: missing args")
	}
	cgroupPath, exe, argv0 := args[0], args[1], args[2]
	targetArgv := append([]string{argv0}, args[3:]...)
	if err := os.WriteFile(filepath.Join(cgroupPath, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0); err != nil {
		return fail("join cgroup: " + err.Error())
	}
	writeStatus("O")
	_ = syscall.Close(3)
	if err := syscall.Exec(exe, targetArgv, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "tattle: exec %s: %v\n", exe, err)
		return 1
	}
	return 0
}
