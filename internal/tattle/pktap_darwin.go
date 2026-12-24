//go:build darwin

package tattle

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	pktapHeaderLen = 156
	pktapDLT       = 149 // DLT_USER2, Apple's DLT_PKTAP on macOS
	pthTypePacket  = 1
	pthFlagDirOut  = 0x2
	biocSWantPktap = 0xc004427f // _IOWR('B', 127, u_int)
	pktapBufferLen = 1 << 20
)

func validateCapture(capture string) error {
	switch normalizeCapture(capture) {
	case "auto", "pktap":
		return nil
	default:
		return fmt.Errorf("unknown --capture %q (valid: auto, pktap)", capture)
	}
}

func captureName(capture string) string {
	if normalizeCapture(capture) == "pktap" {
		return "pktap"
	}
	return "sandbox-exec+lsof"
}

func platformNote(capture string) *string {
	if normalizeCapture(capture) == "pktap" {
		s := "macOS pktap capture reads the pid from each outgoing packet and needs root. It records outgoing TCP/UDP flows of the target process tree; DNS names come only from plain UDP/53 queries sent by the target (mDNSResponder and DoH queries stay unnamed). Loopback, fragmented packets, and pktap-delayed or v2 headers are not handled."
		return &s
	}
	s := "macOS capture is best effort. run allows traffic and checks open connections every 200ms, so it misses shorter connections and DNS names. check blocks traffic and reads sandbox denial events from the system log; those events usually show the address as '*' and never include DNS names."
	return &s
}

type ifreq32 struct {
	Name [16]byte
	Data [16]byte
}

func pktapIoctl(fd int, req uintptr, arg unsafe.Pointer) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(arg))
	if errno != 0 {
		return errno
	}
	return nil
}

type pktapEvent struct {
	pid   int
	comm  string
	proto string
	ip    string
	port  int
	dns   string
}

type pktapCapture struct {
	fd       int
	bufLen   int
	ifname   string
	col      *Collector
	mu       sync.Mutex
	mainPID  int
	pidSet   map[int]bool
	pidAt    time.Time
	seen     map[eventKey]bool
	stop     chan struct{}
	done     chan struct{}
	closeOne sync.Once
	debug    bool
	pkts     int
	parsed   int
	pidRej   int
	accepted int
}

func startPktapCapture(col *Collector) (*pktapCapture, error) {
	ifname, err := createPktapInterface()
	if err != nil {
		return nil, err
	}
	fd, err := openBPFDevice()
	if err != nil {
		destroyPktapInterface(ifname)
		return nil, err
	}
	fail := func(err error) (*pktapCapture, error) {
		_ = unix.Close(fd)
		destroyPktapInterface(ifname)
		return nil, err
	}
	if err := configurePktapBPF(fd, ifname); err != nil {
		return fail(err)
	}
	var blen uint32
	if err := pktapIoctl(fd, unix.BIOCGBLEN, unsafe.Pointer(&blen)); err != nil {
		return fail(fmt.Errorf("BIOCGBLEN: %w", err))
	}
	if blen == 0 {
		return fail(errors.New("bpf buffer length is 0"))
	}
	c := &pktapCapture{
		fd:     fd,
		ifname: ifname,
		col:    col,
		pidSet: make(map[int]bool),
		seen:   make(map[eventKey]bool),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
		bufLen: int(blen),
		debug:  os.Getenv("TATTLE_PKTAP_DEBUG") != "",
	}
	if c.debug {
		fmt.Fprintf(os.Stderr, "tattle: pktap debug: ifname=%s buflen=%d\n", ifname, blen)
	}
	go c.run()
	return c, nil
}

func (c *pktapCapture) run() {
	defer close(c.done)
	buf := make([]byte, c.bufLen)
	poll := []unix.PollFd{{Fd: int32(c.fd), Events: unix.POLLIN}}
	for {
		select {
		case <-c.stop:
			return
		default:
		}
		poll[0].Revents = 0
		n, err := unix.Poll(poll, 100)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return
		}
		if n == 0 {
			continue
		}
		if poll[0].Revents&unix.POLLNVAL != 0 {
			return
		}
		if poll[0].Revents&unix.POLLIN == 0 {
			if poll[0].Revents&(unix.POLLERR|unix.POLLHUP) != 0 {
				return
			}
			continue
		}
		rn, rerr := unix.Read(c.fd, buf)
		if rerr != nil {
			if rerr == unix.EINTR || rerr == unix.EAGAIN {
				continue
			}
			if c.debug {
				fmt.Fprintf(os.Stderr, "tattle: pktap debug: read error: %v\n", rerr)
			}
			return
		}
		if rn <= 0 {
			continue
		}
		if c.debug {
			fmt.Fprintf(os.Stderr, "tattle: pktap debug: read %d bytes\n", rn)
		}
		c.handleBuffer(buf[:rn])
	}
}

func (c *pktapCapture) handleBuffer(buf []byte) {
	off := 0
	for off+20 <= len(buf) {
		caplen := int(binary.LittleEndian.Uint32(buf[off+8 : off+12]))
		hdrlen := int(binary.LittleEndian.Uint16(buf[off+16 : off+18]))
		if hdrlen < 18 || hdrlen > len(buf)-off {
			return
		}
		start := off + hdrlen
		end := start + caplen
		if caplen <= 0 || end > len(buf) {
			return
		}
		c.handlePacket(buf[start:end])
		off += (hdrlen + caplen + 3) &^ 3
	}
}

func (c *pktapCapture) handlePacket(pkt []byte) {
	c.pkts++
	if c.debug && c.pkts <= 20 && len(pkt) >= pktapHeaderLen {
		le := binary.LittleEndian
		fmt.Fprintf(os.Stderr, "tattle: pktap debug: pkt len=%d hdrlen=%d type=%d dlt=%d flags=0x%x fam=%d pre=%d pid=%d epid=%d comm=%q proto=%d\n",
			len(pkt), le.Uint32(pkt[0:4]), le.Uint32(pkt[4:8]), le.Uint32(pkt[8:12]), le.Uint32(pkt[36:40]),
			le.Uint32(pkt[40:44]), le.Uint32(pkt[44:48]), int32(le.Uint32(pkt[52:56])), int32(le.Uint32(pkt[84:88])), cstr(pkt[56:73]), pkt[73])
	}
	ev, ok := parsePktapPacket(pkt)
	if !ok || c.col == nil {
		return
	}
	c.parsed++
	if !c.allows(ev.pid) {
		c.pidRej++
		return
	}
	key := eventKey{pid: ev.pid, direction: "outbound", proto: ev.proto, ip: ev.ip, port: ev.port, dns: ev.dns}
	c.mu.Lock()
	if c.seen[key] {
		c.mu.Unlock()
		return
	}
	c.seen[key] = true
	c.mu.Unlock()
	c.accepted++
	if c.debug {
		fmt.Fprintf(os.Stderr, "tattle: pktap debug: accept pid=%d comm=%q %s %s:%d dns=%q\n", ev.pid, ev.comm, ev.proto, ev.ip, ev.port, ev.dns)
	}
	c.col.Add("outbound", ev.proto, ev.ip, ev.port, ev.dns, false, ev.pid, ev.comm)
}

func (c *pktapCapture) SetPIDs(mainPID int, pids []int) {
	c.mu.Lock()
	c.mainPID = mainPID
	c.pidSet = make(map[int]bool, len(pids))
	for _, p := range pids {
		c.pidSet[p] = true
	}
	c.pidAt = time.Now()
	c.mu.Unlock()
}

func (c *pktapCapture) allows(pid int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pidSet[pid] {
		return true
	}
	if c.mainPID <= 0 || time.Since(c.pidAt) < 100*time.Millisecond {
		return false
	}
	c.pidAt = time.Now()
	pids := append([]int{c.mainPID}, descendantPIDs(c.mainPID)...)
	c.pidSet = make(map[int]bool, len(pids))
	for _, p := range pids {
		c.pidSet[p] = true
	}
	return c.pidSet[pid]
}

func (c *pktapCapture) Close() {
	c.closeOne.Do(func() {
		close(c.stop)
		select {
		case <-c.done:
		case <-time.After(500 * time.Millisecond):
		}
		_ = unix.Close(c.fd)
		destroyPktapInterface(c.ifname)
		if c.debug {
			fmt.Fprintf(os.Stderr, "tattle: pktap debug: stats pkts=%d parsed=%d pid_rejected=%d accepted=%d\n", c.pkts, c.parsed, c.pidRej, c.accepted)
		}
	})
}

func createPktapInterface() (string, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	var ifr ifreq32
	copy(ifr.Name[:], "pktap")
	if err := pktapIoctl(fd, unix.SIOCIFCREATE, unsafe.Pointer(&ifr)); err != nil {
		return "", fmt.Errorf("create pktap interface: %w", err)
	}
	name := cstr(ifr.Name[:])
	if name == "" {
		return "", errors.New("create pktap interface: empty name")
	}
	return name, nil
}

func destroyPktapInterface(name string) {
	if name == "" {
		return
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return
	}
	defer unix.Close(fd)
	var ifr ifreq32
	copy(ifr.Name[:], name)
	_ = pktapIoctl(fd, unix.SIOCIFDESTROY, unsafe.Pointer(&ifr))
}

func openBPFDevice() (int, error) {
	var last error
	for i := 0; i < 256; i++ {
		fd, err := unix.Open(fmt.Sprintf("/dev/bpf%d", i), unix.O_RDWR, 0)
		if err != nil {
			if err == unix.EBUSY {
				last = err
				continue
			}
			return -1, err
		}
		if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
			_ = unix.Close(fd)
			last = err
			continue
		}
		return fd, nil
	}
	if last == nil {
		last = errors.New("no /dev/bpf device available")
	}
	return -1, last
}

type bpfInsn struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

type bpfProgram struct {
	Len   uint32
	Insns *bpfInsn
}

func configurePktapBPF(fd int, ifname string) error {
	one := uint32(1)
	if err := pktapIoctl(fd, biocSWantPktap, unsafe.Pointer(&one)); err != nil {
		return fmt.Errorf("BIOCSWANTPKTAP: %w", err)
	}
	bsize := uint32(pktapBufferLen)
	if err := pktapIoctl(fd, unix.BIOCSBLEN, unsafe.Pointer(&bsize)); err != nil {
		return fmt.Errorf("BIOCSBLEN: %w", err)
	}
	var ifr ifreq32
	copy(ifr.Name[:], ifname)
	if err := pktapIoctl(fd, unix.BIOCSETIF, unsafe.Pointer(&ifr)); err != nil {
		return fmt.Errorf("BIOCSETIF %s: %w", ifname, err)
	}
	if err := pktapIoctl(fd, unix.BIOCIMMEDIATE, unsafe.Pointer(&one)); err != nil {
		return fmt.Errorf("BIOCIMMEDIATE: %w", err)
	}
	dlt := uint32(pktapDLT)
	if err := pktapIoctl(fd, unix.BIOCSDLT, unsafe.Pointer(&dlt)); err != nil {
		return fmt.Errorf("BIOCSDLT: %w", err)
	}
	insns := []bpfInsn{
		{Code: 0x30, K: 4},   // ldb [4]  pth_type_next low byte (BPF loads are big-endian)
		{Code: 0x15, Jt: 0, Jf: 3, K: pthTypePacket},
		{Code: 0x30, K: 36},  // ldb [36] pth_flags low byte
		{Code: 0x45, Jt: 0, Jf: 1, K: pthFlagDirOut},
		{Code: 0x06, K: 0xffffffff}, // ret #-1
		{Code: 0x06, K: 0},          // ret #0
	}
	prog := bpfProgram{Len: uint32(len(insns)), Insns: &insns[0]}
	if err := pktapIoctl(fd, unix.BIOCSETF, unsafe.Pointer(&prog)); err != nil {
		return fmt.Errorf("BIOCSETF: %w", err)
	}
	return nil
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func parsePktapPacket(buf []byte) (pktapEvent, bool) {
	var ev pktapEvent
	if len(buf) < pktapHeaderLen {
		return ev, false
	}
	le := binary.LittleEndian
	hdrLen := int(le.Uint32(buf[0:4]))
	if hdrLen < pktapHeaderLen || hdrLen > len(buf) {
		return ev, false
	}
	if le.Uint32(buf[4:8]) != pthTypePacket {
		return ev, false
	}
	if le.Uint32(buf[36:40])&pthFlagDirOut == 0 {
		return ev, false
	}
	dlt := le.Uint32(buf[8:12])
	protoFam := le.Uint32(buf[40:44])
	preLen := int(le.Uint32(buf[44:48]))
	pid := int(int32(le.Uint32(buf[52:56])))
	if pid <= 0 {
		pid = int(int32(le.Uint32(buf[84:88])))
	}
	if pid <= 0 {
		return ev, false
	}
	comm := cstr(buf[56:73])
	if comm == "" {
		comm = cstr(buf[88:105])
	}
	data := buf[hdrLen:]
	off := pktapIPOffset(data, dlt, preLen, protoFam)
	if off < 0 {
		return ev, false
	}
	ip, proto, dport, payload, ok := parseIPPacket(data[off:])
	if !ok {
		return ev, false
	}
	dns := ""
	if proto == "udp" && dport == 53 {
		dns = ParseDNSQueryName(payload)
	}
	return pktapEvent{pid: pid, comm: comm, proto: proto, ip: ip, port: dport, dns: dns}, true
}

func pktapIPOffset(data []byte, dlt uint32, preLen int, protoFam uint32) int {
	valid := func(off int) bool {
		if off < 0 || off >= len(data) {
			return false
		}
		v := data[off] >> 4
		switch protoFam {
		case 2:
			return v == 4
		case 30:
			return v == 6
		default:
			return v == 4 || v == 6
		}
	}
	cands := make([]int, 0, 6)
	switch dlt {
	case 1: // DLT_EN10MB
		cands = append(cands, 14)
		if len(data) >= 18 && (binary.BigEndian.Uint16(data[12:14]) == 0x8100 || binary.BigEndian.Uint16(data[12:14]) == 0x88a8) {
			cands = append(cands, 18)
		}
	case 0: // DLT_NULL
		cands = append(cands, 4)
	case 12: // DLT_RAW
		cands = append(cands, 0)
	}
	cands = append(cands, preLen, 0, 4, 14, 18)
	for _, off := range cands {
		if valid(off) {
			return off
		}
	}
	return -1
}

func parseIPPacket(data []byte) (ip, proto string, dport int, payload []byte, ok bool) {
	if len(data) < 1 {
		return "", "", 0, nil, false
	}
	var l4 []byte
	var protoNum byte
	switch data[0] >> 4 {
	case 4:
		if len(data) < 20 {
			return "", "", 0, nil, false
		}
		ihl := int(data[0]&0x0f) * 4
		if ihl < 20 || len(data) < ihl {
			return "", "", 0, nil, false
		}
		if binary.BigEndian.Uint16(data[6:8])&0x1fff != 0 {
			return "", "", 0, nil, false
		}
		protoNum = data[9]
		ip = net.IP(data[16:20]).String()
		l4 = data[ihl:]
	case 6:
		if len(data) < 40 {
			return "", "", 0, nil, false
		}
		protoNum = data[6]
		ip = net.IP(data[24:40]).String()
		off := 40
		for i := 0; i < 8; i++ {
			switch protoNum {
			case 0, 43, 60: // hop-by-hop, routing, destination options
				if len(data) < off+8 {
					return "", "", 0, nil, false
				}
				next := data[off]
				hlen := (int(data[off+1]) + 1) * 8
				if hlen < 8 || len(data) < off+hlen {
					return "", "", 0, nil, false
				}
				off += hlen
				protoNum = next
				continue
			case 51: // authentication header
				if len(data) < off+8 {
					return "", "", 0, nil, false
				}
				next := data[off]
				hlen := (int(data[off+1]) + 2) * 4
				if hlen < 8 || len(data) < off+hlen {
					return "", "", 0, nil, false
				}
				off += hlen
				protoNum = next
				continue
			case 44: // fragments are skipped
				return "", "", 0, nil, false
			}
			break
		}
		l4 = data[off:]
	default:
		return "", "", 0, nil, false
	}
	if len(l4) < 4 {
		return "", "", 0, nil, false
	}
	switch protoNum {
	case 6:
		if len(l4) < 20 {
			return "", "", 0, nil, false
		}
		proto = "tcp"
		dport = int(binary.BigEndian.Uint16(l4[2:4]))
		thl := int(l4[12]>>4) * 4
		if thl < 20 || len(l4) < thl {
			payload = nil
		} else {
			payload = l4[thl:]
		}
	case 17:
		if len(l4) < 8 {
			return "", "", 0, nil, false
		}
		proto = "udp"
		dport = int(binary.BigEndian.Uint16(l4[2:4]))
		payload = l4[8:]
	default:
		return "", "", 0, nil, false
	}
	if dport <= 0 {
		return "", "", 0, nil, false
	}
	return ip, proto, dport, payload, true
}
