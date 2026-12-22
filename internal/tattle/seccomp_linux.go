//go:build linux

package tattle

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	seccompFilterFlagNewListener = 8
	SeccompUserNotifFlagContinue = 1
	SeccompRetUserNotif          = 0x7FC00000
	SeccompRetAllow              = 0x7FFF0000

	seccompIoctlNotifRecv = 0xC0502100
	seccompIoctlNotifSend = 0xC0182101

	auditArchOffset  = 4
	SyscallNrOffset  = 0
	maxSockaddrBytes = 128
	maxDNSQueryBytes = 512
)

type sockFprog struct {
	Len    uint16
	_      [6]byte
	Filter *syscall.SockFilter
}

type SeccompData struct {
	Nr                 int32
	Arch               uint32
	InstructionPointer uint64
	Args               [6]uint64
}

type SeccompNotif struct {
	ID    uint64
	PID   uint32
	Flags uint32
	Data  SeccompData
}

type SeccompNotifResp struct {
	ID    uint64
	Val   int64
	Error int32
	Flags uint32
}

type remoteIovec struct {
	Base uintptr
	Len  uint64
}

type MMsgHdr struct {
	Name       *byte
	Namelen    uint32
	_          uint32
	Iov        *syscall.Iovec
	Iovlen     uint64
	Control    *byte
	Controllen uint64
	Flags      int32
	_          int32
	MsgLen     uint32
	_          uint32
}

// runSeccompHelper is the re-exec child: install the filter, hand the listener
// fd to the parent with sendmmsg (not intercepted), then exec the target.
func runSeccompHelper(args []string) int {
	if len(args) < 3 {
		fmt.Fprintln(os.Stderr, "tattle: internal seccomp helper: missing args")
		return 1
	}
	mode, exe, argv0 := args[0], args[1], args[2]
	targetArgv := append([]string{argv0}, args[3:]...)
	_ = mode // allow/deny is applied by the parent for each notification

	runtime.LockOSThread()
	if _, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); e != 0 {
		helperFail("prctl no_new_privs: " + e.Error())
		return 1
	}
	prog := BuildSeccompProgram()
	fprog := sockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	listenerFD, _, e := syscall.RawSyscall(sysSeccomp, seccompSetModeFilt, seccompFilterFlagNewListener, uintptr(unsafe.Pointer(&fprog)))
	runtime.KeepAlive(prog)
	if e != 0 {
		helperFail("seccomp filter: " + e.Error())
		return 1
	}
	fd := int(listenerFD)
	syscall.CloseOnExec(fd)
	if err := sendFDviaSendmmsg(3, fd); err != nil {
		_, _ = syscall.Write(3, []byte("E:"+err.Error()))
		return 1
	}
	// The target inherits our environment and cwd; stdio is already fds 0/1/2.
	if err := syscall.Exec(exe, targetArgv, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "tattle: exec %s: %v\n", exe, err)
		return 1
	}
	return 0
}

func helperFail(msg string) {
	_, _ = syscall.Write(3, []byte("E:"+msg))
}

func BuildSeccompProgram() []syscall.SockFilter {
	syscalls := []uint32{SysConnect, SysSendto, SysSendmsg}
	prog := []syscall.SockFilter{
		{Code: 0x20, K: auditArchOffset},                                // LD W ABS arch
		{Code: 0x15, Jt: 0, Jf: uint8(len(syscalls) + 2), K: AuditArch}, // JEQ arch -> load nr, else ALLOW
		{Code: 0x20, K: SyscallNrOffset},                                // LD W ABS nr
	}
	for i, nr := range syscalls {
		jf := uint8(0)
		if i == len(syscalls)-1 {
			jf = 1 // last mismatch skips USER_NOTIF to reach ALLOW
		}
		prog = append(prog, syscall.SockFilter{
			Code: 0x15,
			Jt:   uint8(len(syscalls) - 1 - i), // match -> USER_NOTIF
			Jf:   jf,                           // mismatch -> next check
			K:    nr,
		})
	}
	prog = append(prog,
		syscall.SockFilter{Code: 0x06, K: SeccompRetUserNotif},
		syscall.SockFilter{Code: 0x06, K: SeccompRetAllow},
	)
	return prog
}

func sendFDviaSendmmsg(sock, fd int) error {
	ctrl := make([]byte, syscall.CmsgSpace(4))
	hdr := (*syscall.Cmsghdr)(unsafe.Pointer(&ctrl[0]))
	hdr.Level = syscall.SOL_SOCKET
	hdr.Type = syscall.SCM_RIGHTS
	hdr.SetLen(syscall.CmsgLen(4))
	*(*int32)(unsafe.Pointer(&ctrl[syscall.CmsgLen(0)])) = int32(fd)

	data := []byte{1}
	iov := syscall.Iovec{Base: &data[0], Len: 1}
	msg := MMsgHdr{
		Iov:        &iov,
		Iovlen:     1,
		Control:    &ctrl[0],
		Controllen: uint64(len(ctrl)),
	}
	n, _, e := syscall.RawSyscall6(sysSendmmsg, uintptr(sock), uintptr(unsafe.Pointer(&msg)), 1, 0, 0, 0)
	runtime.KeepAlive(ctrl)
	runtime.KeepAlive(data)
	runtime.KeepAlive(iov)
	if e != 0 {
		return e
	}
	if n != 1 {
		return errors.New("sendmmsg returned no message")
	}
	return nil
}

func recvListenerFD(sock int) (int, error) {
	buf := make([]byte, 256)
	oob := make([]byte, 256)
	for {
		n, oobn, _, _, err := syscall.Recvmsg(sock, buf, oob, 0)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return -1, err
		}
		if oobn > 0 {
			msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
			if err != nil {
				return -1, err
			}
			for _, m := range msgs {
				fds, err := syscall.ParseUnixRights(&m)
				if err == nil && len(fds) > 0 {
					return fds[0], nil
				}
			}
		}
		if n == 0 {
			return -1, io.EOF
		}
		msg := strings.TrimSpace(string(buf[:n]))
		if strings.HasPrefix(msg, "E:") {
			return -1, errors.New(strings.TrimPrefix(msg, "E:"))
		}
		return -1, fmt.Errorf("handshake failed: %q", msg)
	}
}

type SeccompBackend struct {
	opts        ModeOptions
	mu          sync.Mutex
	closed      bool
	fd          int
	Col         *Collector
	Deny        bool
	sock        int
	child       *os.Process
	notify      chan struct{}
	started     time.Time
	restoreTerm func()
}

func newSeccompBackend(opts ModeOptions, started time.Time) *SeccompBackend {
	return &SeccompBackend{opts: opts, fd: -1, started: started}
}

func (b *SeccompBackend) Name() string { return "seccomp-notify" }

func (b *SeccompBackend) Launch(col *Collector, deny bool) (int, error) {
	if err := checkKernelSupport(!deny); err != nil {
		return 0, err
	}
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET, 0)
	if err != nil {
		return 0, err
	}
	parentSock, childSock := pair[0], pair[1]
	childFile := os.NewFile(uintptr(childSock), "seccomp-sock")
	self, err := os.Executable()
	if err != nil {
		_ = childFile.Close()
		_ = syscall.Close(parentSock)
		return 0, err
	}
	mode := "allow"
	if deny {
		mode = "deny"
	}
	argv0 := ""
	if len(b.opts.Argv) > 0 {
		argv0 = b.opts.Argv[0]
	} else if len(b.opts.Command) > 0 {
		argv0 = b.opts.Command[0]
	}
	helperArgs := []string{self, "__seccomp_exec", mode, b.opts.Exe, argv0}
	if len(b.opts.Argv) > 1 {
		helperArgs = append(helperArgs, b.opts.Argv[1:]...)
	}
	proc, err := os.StartProcess(self, helperArgs, &os.ProcAttr{
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr, childFile},
		Env:   os.Environ(),
		Sys:   &syscall.SysProcAttr{Setpgid: true},
	})
	_ = childFile.Close()
	if err != nil {
		_ = syscall.Close(parentSock)
		return 0, err
	}
	b.restoreTerm = takeTerminalForeground(proc.Pid)
	listenerFD, err := recvListenerFD(parentSock)
	_ = syscall.Close(parentSock)
	if err != nil {
		if b.restoreTerm != nil {
			b.restoreTerm()
			b.restoreTerm = nil
		}
		_ = syscall.Kill(-proc.Pid, syscall.SIGKILL)
		_, _ = proc.Wait()
		return 0, err
	}
	pid := proc.Pid
	proc.Release()
	b.mu.Lock()
	b.fd = listenerFD
	b.Col = col
	b.Deny = deny
	b.closed = false
	b.sock = parentSock
	b.mu.Unlock()
	go b.notifyLoop(listenerFD)
	return pid, nil
}

func checkKernelSupport(needContinue bool) error {
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err != nil {
		return nil // let the seccomp syscall report the real problem
	}
	release := make([]byte, 0, len(uts.Release))
	for _, c := range uts.Release {
		if c == 0 {
			break
		}
		release = append(release, byte(c))
	}
	major, minor, ok := parseKernelVersion(string(release))
	if !ok {
		return nil
	}
	if major < 5 {
		return fmt.Errorf("linux %s: tattle needs kernel 5.0+ for seccomp user notifications", release)
	}
	if needContinue && major == 5 && minor < 5 {
		return fmt.Errorf("linux %s: tattle run needs kernel 5.5+ for seccomp CONTINUE; use check (deny-only) or upgrade", release)
	}
	return nil
}

func parseKernelVersion(s string) (major, minor int, ok bool) {
	parts := strings.SplitN(s, ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	var err error
	if major, err = strconv.Atoi(parts[0]); err != nil {
		return 0, 0, false
	}
	minorStr := parts[1]
	for i := 0; i < len(minorStr); i++ {
		if minorStr[i] < '0' || minorStr[i] > '9' {
			minorStr = minorStr[:i]
			break
		}
	}
	if minor, err = strconv.Atoi(minorStr); err != nil {
		return 0, 0, false
	}
	return major, minor, true
}

func (b *SeccompBackend) Poll(time.Duration, int) {}

func (b *SeccompBackend) Close() {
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
	fd := b.fd
	b.fd = -1
	b.mu.Unlock()
	if fd >= 0 {
		_ = syscall.Close(fd)
	}
}

func (b *SeccompBackend) notifyLoop(fd int) {
	for {
		var notif SeccompNotif
		_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), seccompIoctlNotifRecv, uintptr(unsafe.Pointer(&notif)))
		if e != 0 {
			if e == syscall.EINTR || e == syscall.ENOENT {
				continue
			}
			b.mu.Lock()
			closed := b.closed
			b.mu.Unlock()
			if closed {
				return
			}
			if e == syscall.EBADF || e == syscall.ENOTTY || e == syscall.EINVAL {
				return
			}
			continue
		}
		b.mu.Lock()
		if b.closed {
			b.mu.Unlock()
			return
		}
		resp := b.HandleNotification(&notif)
		b.mu.Unlock()
		_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), seccompIoctlNotifSend, uintptr(unsafe.Pointer(&resp)))
	}
}

func (b *SeccompBackend) HandleNotification(n *SeccompNotif) SeccompNotifResp {
	resp := SeccompNotifResp{ID: n.ID}
	allow := func() SeccompNotifResp {
		resp.Flags = SeccompUserNotifFlagContinue
		return resp
	}
	deny := func() SeccompNotifResp {
		resp.Error = -int32(syscall.EACCES)
		return resp
	}

	pid := threadGroupID(int(n.PID))
	nr := n.Data.Nr
	args := n.Data.Args

	var sockaddr []byte
	var dnsPayload []byte
	needAddr := false
	switch nr {
	case SysConnect:
		needAddr = true
		_ = needAddr
		sockaddr = b.readRemote(pid, args[1], minU64(args[2], maxSockaddrBytes))
	case SysSendto:
		if args[4] != 0 && args[5] >= 2 {
			sockaddr = b.readRemote(pid, args[4], minU64(args[5], maxSockaddrBytes))
			dnsPayload = b.readRemote(pid, args[1], minU64(args[2], maxDNSQueryBytes))
		}
	case SysSendmsg:
		hdr := b.readRemote(pid, args[1], 56)
		if len(hdr) == 56 {
			namePtr := binary.LittleEndian.Uint64(hdr[0:8])
			nameLen := binary.LittleEndian.Uint32(hdr[8:12])
			if namePtr != 0 && nameLen >= 2 {
				sockaddr = b.readRemote(pid, namePtr, minU64(uint64(nameLen), maxSockaddrBytes))
				iovPtr := binary.LittleEndian.Uint64(hdr[16:24])
				if iovPtr != 0 {
					iov := b.readRemote(pid, iovPtr, 16)
					if len(iov) == 16 {
						base := binary.LittleEndian.Uint64(iov[0:8])
						length := binary.LittleEndian.Uint64(iov[8:16])
						dnsPayload = b.readRemote(pid, base, minU64(length, maxDNSQueryBytes))
					}
				}
			}
		}
	default:
		return allow()
	}

	if len(sockaddr) < 2 {
		if b.Deny {
			return deny()
		}
		return allow()
	}
	family := binary.LittleEndian.Uint16(sockaddr[0:2])
	if family != syscall.AF_INET && family != syscall.AF_INET6 {
		return allow() // AF_UNIX, netlink, etc. are not internet traffic
	}
	ip, port, ok := ParseINetSockaddr(sockaddr)
	if !ok {
		if b.Deny {
			return deny()
		}
		return allow()
	}
	fdNum := int(args[0])
	proto := "udp"
	if nr == SysConnect {
		proto = "tcp"
		if p := socketProto(pid, fdNum); p != "" {
			proto = p
		} else if p := socketKind(pid, fdNum); p != "" {
			proto = p
		}
	} else if p := socketProto(pid, fdNum); p != "" {
		proto = p
	}
	dnsName := ""
	if proto == "udp" && port == 53 && len(dnsPayload) > 0 {
		dnsName = ParseDNSQueryName(dnsPayload)
	}
	procName := procName(pid)
	if procName == "" {
		procName = "unknown"
	}
	b.Col.Add("outbound", proto, ip, port, dnsName, b.Deny, pid, procName)
	if b.Deny {
		return deny()
	}
	return allow()
}

func minU64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

func (b *SeccompBackend) readRemote(pid int, remote uint64, size uint64) []byte {
	if remote == 0 || size == 0 {
		return nil
	}
	if size > maxDNSQueryBytes {
		size = maxDNSQueryBytes
	}
	buf := make([]byte, int(size))
	local := remoteIovec{Base: uintptr(unsafe.Pointer(&buf[0])), Len: size}
	remoteIov := remoteIovec{Base: uintptr(remote), Len: size}
	n, _, e := syscall.Syscall6(sysProcessVMReadv, uintptr(pid),
		uintptr(unsafe.Pointer(&local)), 1,
		uintptr(unsafe.Pointer(&remoteIov)), 1, 0)
	runtime.KeepAlive(buf)
	if e == 0 && int(n) == len(buf) {
		return buf
	}
	// Fallback for environments where process_vm_readv is unavailable.
	f, err := os.Open("/proc/" + strconv.Itoa(pid) + "/mem")
	if err != nil {
		return nil
	}
	defer f.Close()
	nr, err := f.ReadAt(buf, int64(remote))
	if err != nil || nr <= 0 {
		return nil
	}
	return buf[:nr]
}

func ParseINetSockaddr(b []byte) (ip string, port int, ok bool) {
	if len(b) < 2 {
		return "", 0, false
	}
	family := binary.LittleEndian.Uint16(b[0:2])
	switch family {
	case syscall.AF_INET:
		if len(b) < 8 {
			return "", 0, false
		}
		port = int(binary.BigEndian.Uint16(b[2:4]))
		ip = net.IP(b[4:8]).String()
		return ip, port, true
	case syscall.AF_INET6:
		if len(b) < 24 {
			return "", 0, false
		}
		port = int(binary.BigEndian.Uint16(b[2:4]))
		ip = net.IP(b[8:24]).String()
		return ip, port, true
	}
	return "", 0, false
}

// socketProto reads the socket inode for pid/fd and finds it in /proc/net.
func socketProto(pid, fd int) string {
	link, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/fd/" + strconv.Itoa(fd))
	if err != nil || !strings.HasPrefix(link, "socket:[") {
		return ""
	}
	inode := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
	if inode == "" {
		return ""
	}
	for _, entry := range []struct{ path, proto string }{
		{"/proc/net/tcp", "tcp"},
		{"/proc/net/tcp6", "tcp"},
		{"/proc/net/udp", "udp"},
		{"/proc/net/udp6", "udp"},
	} {
		data, err := os.ReadFile(entry.path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) > 9 && fields[9] == inode {
				return entry.proto
			}
		}
	}
	return ""
}

// socketKind asks the kernel for SO_TYPE when an unbound socket is not listed in /proc/net yet.
func socketKind(pid, fd int) string {
	pidfd, _, errno := syscall.Syscall(434, uintptr(pid), 0, 0)
	if errno != 0 {
		return ""
	}
	defer syscall.Close(int(pidfd))
	dup, _, errno := syscall.Syscall(438, pidfd, uintptr(fd), 0)
	if errno != 0 {
		return ""
	}
	defer syscall.Close(int(dup))
	typ, err := syscall.GetsockoptInt(int(dup), syscall.SOL_SOCKET, syscall.SO_TYPE)
	if err != nil {
		return ""
	}
	switch typ {
	case syscall.SOCK_STREAM:
		return "tcp"
	case syscall.SOCK_DGRAM:
		return "udp"
	}
	return ""
}

func threadGroupID(pid int) int {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return pid
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Tgid:") {
			if v, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "Tgid:"))); err == nil && v > 0 {
				return v
			}
		}
	}
	return pid
}

// ParseDNSQueryName extracts the first QNAME from a DNS query packet.
func ParseDNSQueryName(pkt []byte) string {
	if len(pkt) < 12 {
		return ""
	}
	qd := binary.BigEndian.Uint16(pkt[4:6])
	if qd == 0 {
		return ""
	}
	pos := 12
	var labels []string
	for i := 0; i < 128; i++ {
		if pos >= len(pkt) {
			return ""
		}
		l := int(pkt[pos])
		pos++
		if l == 0 {
			if len(labels) == 0 {
				return ""
			}
			return strings.Join(labels, ".")
		}
		if l&0xC0 != 0 || l > 63 || pos+l > len(pkt) {
			return ""
		}
		labels = append(labels, string(pkt[pos:pos+l]))
		pos += l
		if len(strings.Join(labels, ".")) > 253 {
			return ""
		}
	}
	return ""
}
