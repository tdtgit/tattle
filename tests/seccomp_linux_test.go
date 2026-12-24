//go:build linux

package tests

import (
	"encoding/binary"
	"net"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"
	"unsafe"

	fw "tattle/internal/tattle"
)

const (
	auditArch                    = fw.AuditArch
	sysConnect                   = fw.SysConnect
	sysSendto                    = fw.SysSendto
	sysSendmsg                   = fw.SysSendmsg
	syscallNrOffset              = fw.SyscallNrOffset
	seccompRetAllow              = fw.SeccompRetAllow
	seccompRetUserNotif          = fw.SeccompRetUserNotif
	seccompUserNotifFlagContinue = fw.SeccompUserNotifFlagContinue
)

type (
	seccompData      = fw.SeccompData
	seccompNotif     = fw.SeccompNotif
	seccompNotifResp = fw.SeccompNotifResp
	mmMsgHdr         = fw.MMsgHdr
)

var (
	buildSeccompProgram = fw.BuildSeccompProgram
	parseINetSockaddr   = fw.ParseINetSockaddr
	parseDNSQueryName   = fw.ParseDNSQueryName
)

func evalSeccompProgram(prog []syscall.SockFilter, arch, nr uint32) uint32 {
	var acc uint32
	for pc := 0; pc < len(prog); {
		ins := prog[pc]
		switch ins.Code {
		case 0x20: // BPF_LD | BPF_W | BPF_ABS
			if ins.K == syscallNrOffset {
				acc = nr
			} else {
				acc = arch
			}
			pc++
		case 0x15: // BPF_JMP | BPF_JEQ | BPF_K
			if acc == ins.K {
				pc += 1 + int(ins.Jt)
			} else {
				pc += 1 + int(ins.Jf)
			}
		case 0x06: // BPF_RET | BPF_K
			return ins.K
		default:
			panic("unexpected BPF opcode in test evaluator")
		}
		if pc > len(prog) {
			panic("BPF program ran past the end")
		}
	}
	panic("BPF program did not return")
}

func TestSeccompProgramOnlyInterceptsInetSyscalls(t *testing.T) {
	prog := buildSeccompProgram()
	intercepted := map[uint32]bool{
		sysConnect: true,
		sysSendto:  true,
		sysSendmsg: true,
	}
	for nr := uint32(0); nr < 400; nr++ {
		want := uint32(seccompRetAllow)
		if intercepted[nr] {
			want = seccompRetUserNotif
		}
		if got := evalSeccompProgram(prog, auditArch, nr); got != want {
			t.Fatalf("nr %d: got %#x, want %#x", nr, got, want)
		}
	}
	for _, nr := range []uint32{sysConnect, sysSendto, sysSendmsg} {
		if got := evalSeccompProgram(prog, 0xdeadbeef, nr); got != seccompRetAllow {
			t.Fatalf("wrong arch nr %d: got %#x, want ALLOW", nr, got)
		}
	}
}

func TestABIStructSizes(t *testing.T) {
	if got := unsafe.Sizeof(seccompData{}); got != 64 {
		t.Fatalf("seccomp_data size = %d, want 64", got)
	}
	if got := unsafe.Sizeof(seccompNotif{}); got != 80 {
		t.Fatalf("seccomp_notif size = %d, want 80", got)
	}
	if got := unsafe.Sizeof(seccompNotifResp{}); got != 24 {
		t.Fatalf("seccomp_notif_resp size = %d, want 24", got)
	}
	if got := unsafe.Sizeof(mmMsgHdr{}); got != 64 {
		t.Fatalf("msghdr size = %d, want 64", got)
	}
	offsets := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"Name", unsafe.Offsetof(mmMsgHdr{}.Name), 0},
		{"Namelen", unsafe.Offsetof(mmMsgHdr{}.Namelen), 8},
		{"Iov", unsafe.Offsetof(mmMsgHdr{}.Iov), 16},
		{"Iovlen", unsafe.Offsetof(mmMsgHdr{}.Iovlen), 24},
		{"Control", unsafe.Offsetof(mmMsgHdr{}.Control), 32},
		{"Controllen", unsafe.Offsetof(mmMsgHdr{}.Controllen), 40},
		{"Flags", unsafe.Offsetof(mmMsgHdr{}.Flags), 48},
	}
	for _, o := range offsets {
		if o.got != o.want {
			t.Errorf("mmMsgHdr.%s offset = %d, want %d", o.name, o.got, o.want)
		}
	}
}

func TestParseINetSockaddr(t *testing.T) {
	v4 := make([]byte, 16)
	binary.LittleEndian.PutUint16(v4[0:2], uint16(syscall.AF_INET))
	binary.BigEndian.PutUint16(v4[2:4], 443)
	copy(v4[4:8], net.ParseIP("1.2.3.4").To4())
	if ip, port, ok := parseINetSockaddr(v4); !ok || ip != "1.2.3.4" || port != 443 {
		t.Fatalf("v4 got (%q,%d,%v)", ip, port, ok)
	}
	if _, _, ok := parseINetSockaddr(v4[:4]); ok {
		t.Fatal("truncated v4 sockaddr accepted")
	}

	v6 := make([]byte, 28)
	binary.LittleEndian.PutUint16(v6[0:2], uint16(syscall.AF_INET6))
	binary.BigEndian.PutUint16(v6[2:4], 853)
	copy(v6[8:24], net.ParseIP("2001:db8::1").To16())
	if ip, port, ok := parseINetSockaddr(v6); !ok || ip != "2001:db8::1" || port != 853 {
		t.Fatalf("v6 got (%q,%d,%v)", ip, port, ok)
	}
	if _, _, ok := parseINetSockaddr(nil); ok {
		t.Fatal("empty sockaddr accepted")
	}
	if _, _, ok := parseINetSockaddr([]byte{1, 0}); ok {
		t.Fatal("AF_UNIX accepted as INET")
	}
}

func dnsQuery(host string) []byte {
	header := make([]byte, 12)
	binary.BigEndian.PutUint16(header[4:6], 1)
	pkt := append([]byte{}, header...)
	start := 0
	for i := 0; i <= len(host); i++ {
		if i == len(host) || host[i] == '.' {
			pkt = append(pkt, byte(i-start))
			pkt = append(pkt, host[start:i]...)
			start = i + 1
		}
	}
	pkt = append(pkt, 0, 0, 1, 0, 1)
	return pkt
}

func TestParseDNSQueryName(t *testing.T) {
	if got := parseDNSQueryName(dnsQuery("www.example.com")); got != "www.example.com" {
		t.Fatalf("got %q", got)
	}
	compressed := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1}
	if got := parseDNSQueryName(compressed); got != "" {
		t.Fatalf("compressed qname parsed as %q", got)
	}
	if got := parseDNSQueryName(nil); got != "" {
		t.Fatalf("empty packet parsed as %q", got)
	}
	truncated := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x'}
	if got := parseDNSQueryName(truncated); got != "" {
		t.Fatalf("truncated label parsed as %q", got)
	}
}

func sockaddr4(ip string, port int) []byte {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint16(b[0:2], uint16(syscall.AF_INET))
	binary.BigEndian.PutUint16(b[2:4], uint16(port))
	copy(b[4:8], net.ParseIP(ip).To4())
	return b
}

// pidfdGetfdBlocked reports whether the container seccomp profile denies
// pidfd_getfd, in which case unbound UDP sockets cannot be told from TCP.
func pidfdGetfdBlocked() bool {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return true
	}
	defer syscall.Close(fd)
	pidfd, _, errno := syscall.Syscall(434, uintptr(os.Getpid()), 0, 0)
	if errno != 0 {
		return true
	}
	defer syscall.Close(int(pidfd))
	dup, _, errno := syscall.Syscall(438, pidfd, uintptr(fd), 0)
	if errno != 0 {
		return true
	}
	syscall.Close(int(dup))
	return false
}

func TestHandleNotificationConnectUsesSocketType(t *testing.T) {
	blocked := pidfdGetfdBlocked()
	tidCh := make(chan int, 1)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		runtime.LockOSThread()
		tidCh <- syscall.Gettid()
		<-stop
	}()
	tid := <-tidCh
	sa := sockaddr4("1.2.3.4", 53)
	for _, tc := range []struct {
		name string
		pid  int
		typ  int
		want string
	}{
		{"udp non-leader thread", tid, syscall.SOCK_DGRAM, "udp"},
		{"tcp", os.Getpid(), syscall.SOCK_STREAM, "tcp"},
	} {
		fd, err := syscall.Socket(syscall.AF_INET, tc.typ, 0)
		if err != nil {
			t.Fatalf("socket: %v", err)
		}
		c := NewCollector(time.Now(), 10)
		b := &fw.SeccompBackend{Col: c}
		n := seccompNotif{ID: 1, PID: uint32(tc.pid)}
		n.Data.Nr = sysConnect
		n.Data.Args[0] = uint64(fd)
		n.Data.Args[1] = uint64(uintptr(unsafe.Pointer(&sa[0])))
		n.Data.Args[2] = uint64(len(sa))
		b.HandleNotification(&n)
		runtime.KeepAlive(sa)
		syscall.Close(fd)
		events, _ := c.Snapshot()
		want := tc.want
		if blocked && want == "udp" {
			want = "tcp" // documented fallback when pidfd_getfd is blocked
		}
		if len(events) != 1 || events[0].Proto != want || events[0].FirstPID != os.Getpid() {
			t.Fatalf("%s connect event: %+v (want proto %s)", tc.name, events, want)
		}
	}
}

func TestHandleNotificationConnectAndSendmsg(t *testing.T) {
	pid := os.Getpid()
	c := NewCollector(time.Now(), 10)
	b := &fw.SeccompBackend{Col: c}
	sa := sockaddr4("1.2.3.4", 443)

	// connect(fd, sockaddr, 16): allowed, emits tcp event.
	n := seccompNotif{ID: 1, PID: uint32(pid)}
	n.Data.Nr = sysConnect
	n.Data.Args[0] = ^uint64(0)
	n.Data.Args[1] = uint64(uintptr(unsafe.Pointer(&sa[0])))
	n.Data.Args[2] = uint64(len(sa))
	resp := b.HandleNotification(&n)
	if resp.Flags != seccompUserNotifFlagContinue {
		t.Fatalf("connect allow response=%+v", resp)
	}

	// sendmsg(fd, msghdr, 0) to UDP port 53 with a DNS query: allowed, dns extracted.
	n2 := seccompNotif{ID: 2, PID: uint32(pid)}
	n2.Data.Nr = sysSendmsg
	n2.Data.Args[0] = ^uint64(0)
	saDNS := sockaddr4("9.9.9.9", 53)
	pkt := dnsQuery("sendmsg.example.com")
	iov := syscall.Iovec{Base: &pkt[0], Len: uint64(len(pkt))}
	hdr := mmMsgHdr{
		Name:    &saDNS[0],
		Namelen: uint32(len(saDNS)),
		Iov:     &iov,
		Iovlen:  1,
	}
	n2.Data.Args[1] = uint64(uintptr(unsafe.Pointer(&hdr)))
	resp = b.HandleNotification(&n2)
	runtime.KeepAlive(hdr)
	runtime.KeepAlive(pkt)
	runtime.KeepAlive(iov)
	runtime.KeepAlive(saDNS)
	if resp.Flags != seccompUserNotifFlagContinue {
		t.Fatalf("sendmsg allow response=%+v", resp)
	}
	events, _ := c.Snapshot()
	if len(events) != 2 {
		t.Fatalf("got %d events: %+v", len(events), events)
	}
	if events[0].RemoteIP != "1.2.3.4" || events[0].RemotePort != 443 || events[0].Proto != "tcp" || events[0].Blocked {
		t.Fatalf("connect event: %+v", events[0])
	}
	if events[1].Proto != "udp" || events[1].RemotePort != 53 || events[1].DNSName == nil || *events[1].DNSName != "sendmsg.example.com" {
		t.Fatalf("sendmsg event: %+v", events[1])
	}

	// Same call in deny mode gets EACCES and records blocked=true.
	b.Deny = true
	n3 := seccompNotif{ID: 3, PID: uint32(pid)}
	n3.Data.Nr = sysConnect
	n3.Data.Args[0] = ^uint64(0)
	n3.Data.Args[1] = uint64(uintptr(unsafe.Pointer(&sa[0])))
	n3.Data.Args[2] = uint64(len(sa))
	resp = b.HandleNotification(&n3)
	if resp.Error != -int32(syscall.EACCES) || resp.Flags != 0 {
		t.Fatalf("deny response=%+v", resp)
	}

	// Non-INET destination is always allowed, even in deny mode.
	unixSA := make([]byte, 16)
	binary.LittleEndian.PutUint16(unixSA[0:2], uint16(syscall.AF_UNIX))
	n4 := seccompNotif{ID: 4, PID: uint32(pid)}
	n4.Data.Nr = sysConnect
	n4.Data.Args[0] = ^uint64(0)
	n4.Data.Args[1] = uint64(uintptr(unsafe.Pointer(&unixSA[0])))
	n4.Data.Args[2] = uint64(len(unixSA))
	resp = b.HandleNotification(&n4)
	if resp.Error != 0 || resp.Flags != seccompUserNotifFlagContinue {
		t.Fatalf("unix allow response=%+v", resp)
	}

	// Nameless sends on connected sockets must stay allowed in deny mode and
	// must not add events (e.g. SCM_RIGHTS on AF_UNIX, or a connected inet flow).
	before, _ := c.Snapshot()
	hdr2 := mmMsgHdr{}
	n5 := seccompNotif{ID: 5, PID: uint32(pid)}
	n5.Data.Nr = sysSendmsg
	n5.Data.Args[0] = ^uint64(0)
	n5.Data.Args[1] = uint64(uintptr(unsafe.Pointer(&hdr2)))
	resp = b.HandleNotification(&n5)
	runtime.KeepAlive(hdr2)
	if resp.Error != 0 || resp.Flags != seccompUserNotifFlagContinue {
		t.Fatalf("nameless sendmsg response=%+v", resp)
	}
	n6 := seccompNotif{ID: 6, PID: uint32(pid)}
	n6.Data.Nr = sysSendto
	n6.Data.Args[0] = ^uint64(0)
	resp = b.HandleNotification(&n6)
	if resp.Error != 0 || resp.Flags != seccompUserNotifFlagContinue {
		t.Fatalf("nameless sendto response=%+v", resp)
	}
	if events, _ := c.Snapshot(); len(events) != len(before) {
		t.Fatalf("nameless sends added events: %+v", events)
	}
}
