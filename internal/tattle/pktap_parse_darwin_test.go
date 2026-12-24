//go:build darwin

package tattle

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

func testPktapHeader(dlt, protoFam, preLen uint32, flags uint32, pid int, comm string) []byte {
	h := make([]byte, pktapHeaderLen)
	le := binary.LittleEndian
	le.PutUint32(h[0:4], pktapHeaderLen)
	le.PutUint32(h[4:8], pthTypePacket)
	le.PutUint32(h[8:12], dlt)
	le.PutUint32(h[36:40], flags)
	le.PutUint32(h[40:44], protoFam)
	le.PutUint32(h[44:48], preLen)
	le.PutUint32(h[52:56], uint32(int32(pid)))
	copy(h[56:73], comm)
	return h
}

func testIPv4TCP(dst net.IP, port uint16) []byte {
	ip := make([]byte, 20+20)
	ip[0] = 0x45
	ip[2] = 0
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], net.IPv4(10, 0, 0, 2).To4())
	copy(ip[16:20], dst.To4())
	binary.BigEndian.PutUint16(ip[20:22], 40000)
	binary.BigEndian.PutUint16(ip[22:24], port)
	ip[32] = 0x50 // data offset 5 words
	return ip
}

func testDNSQuery(qname string) []byte {
	dns := make([]byte, 12)
	binary.BigEndian.PutUint16(dns[0:2], 0x1234)
	dns[2] = 0x01
	binary.BigEndian.PutUint16(dns[4:6], 1)
	for _, label := range strings.Split(qname, ".") {
		if label == "" {
			continue
		}
		dns = append(dns, byte(len(label)))
		dns = append(dns, label...)
	}
	dns = append(dns, 0, 0, 1, 0, 1)
	return dns
}

func testIPv6UDPDNS(dst net.IP, port uint16, qname string) []byte {
	dns := testDNSQuery(qname)
	ip := make([]byte, 40+8+len(dns))
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], uint16(8+len(dns)))
	ip[6] = 17
	copy(ip[8:24], net.ParseIP("2001:db8::1").To16())
	copy(ip[24:40], dst.To16())
	binary.BigEndian.PutUint16(ip[40:42], 40001)
	binary.BigEndian.PutUint16(ip[42:44], port)
	binary.BigEndian.PutUint16(ip[44:46], uint16(8+len(dns)))
	copy(ip[48:], dns)
	return ip
}

func TestParsePktapPacketIPv4TCP(t *testing.T) {
	h := testPktapHeader(1, 2, 14, pthFlagDirOut, 4321, "curl")
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)
	buf := append(h, eth...)
	buf = append(buf, testIPv4TCP(net.IPv4(1, 1, 1, 1), 443)...)
	ev, ok := parsePktapPacket(buf)
	if !ok {
		t.Fatal("expected packet to parse")
	}
	if ev.pid != 4321 || ev.comm != "curl" || ev.proto != "tcp" || ev.ip != "1.1.1.1" || ev.port != 443 || ev.dns != "" {
		t.Fatalf("unexpected event: %+v", ev)
	}
}

func TestParsePktapPacketIPv6UDPDNS(t *testing.T) {
	h := testPktapHeader(0, 30, 4, pthFlagDirOut, 99, "dig")
	buf := append(h, 0, 0, 0, 30)
	buf = append(buf, testIPv6UDPDNS(net.ParseIP("2001:4860:4860::8888"), 53, "example.com")...)
	ev, ok := parsePktapPacket(buf)
	if !ok {
		t.Fatal("expected packet to parse")
	}
	if ev.pid != 99 || ev.proto != "udp" || ev.ip != "2001:4860:4860::8888" || ev.port != 53 || ev.dns != "example.com" {
		t.Fatalf("unexpected event: %+v", ev)
	}
}

func TestParsePktapPacketRejectsInbound(t *testing.T) {
	h := testPktapHeader(1, 2, 14, 0x1, 4321, "curl")
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)
	buf := append(h, eth...)
	buf = append(buf, testIPv4TCP(net.IPv4(1, 1, 1, 1), 443)...)
	if _, ok := parsePktapPacket(buf); ok {
		t.Fatal("inbound packet must be rejected")
	}
}
