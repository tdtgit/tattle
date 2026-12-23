package tattle

import (
	"encoding/binary"
	"net"
	"testing"
)

func testEBPFEvent(proto byte, family byte, ip net.IP, port, pid int, comm string, dns []byte) []byte {
	b := make([]byte, ebpfEventSize)
	binary.LittleEndian.PutUint32(b[0:4], uint32(pid))
	binary.BigEndian.PutUint16(b[4:6], uint16(port))
	b[6] = proto
	b[7] = family
	copy(b[8:24], ip)
	copy(b[24:40], comm)
	if len(dns) > 128 {
		panic("test dns payload too long")
	}
	binary.LittleEndian.PutUint16(b[40:42], uint16(len(dns)))
	copy(b[44:172], dns)
	return b
}

func TestDecodeEBPFEvent(t *testing.T) {
	query := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}

	t.Run("tcp ipv4", func(t *testing.T) {
		raw := testEBPFEvent(0, 4, net.IPv4(192, 0, 2, 1).To4(), 443, 1234, "curl", nil)
		got, ok := decodeEBPFEvent(raw)
		if !ok {
			t.Fatal("decode failed")
		}
		want := ebpfDecoded{Proto: "tcp", IP: "192.0.2.1", Port: 443, PID: 1234, Process: "curl"}
		if got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("udp dns ipv4", func(t *testing.T) {
		raw := testEBPFEvent(1, 4, net.IPv4(192, 0, 2, 53).To4(), 53, 99, "dig", query)
		got, ok := decodeEBPFEvent(raw)
		if !ok {
			t.Fatal("decode failed")
		}
		if got.Proto != "udp" || got.IP != "192.0.2.53" || got.Port != 53 || got.Process != "dig" || got.DNS != "example.com" {
			t.Fatalf("got %+v", got)
		}
	})

	t.Run("ipv6", func(t *testing.T) {
		raw := testEBPFEvent(0, 6, net.ParseIP("2001:db8::1").To16(), 8443, 7, "app", nil)
		got, ok := decodeEBPFEvent(raw)
		if !ok {
			t.Fatal("decode failed")
		}
		if got.IP != "2001:db8::1" || got.Port != 8443 || got.Proto != "tcp" {
			t.Fatalf("got %+v", got)
		}
	})

	t.Run("defaults and ignores non-dns payload", func(t *testing.T) {
		raw := testEBPFEvent(1, 4, net.IPv4(192, 0, 2, 1).To4(), 123, 1, "", query)
		got, ok := decodeEBPFEvent(raw)
		if !ok {
			t.Fatal("decode failed")
		}
		if got.Process != "unknown" || got.DNS != "" {
			t.Fatalf("got %+v", got)
		}
	})

	t.Run("bad input", func(t *testing.T) {
		if _, ok := decodeEBPFEvent(make([]byte, ebpfEventSize-1)); ok {
			t.Fatal("short event decoded")
		}
		raw := testEBPFEvent(0, 4, net.IPv4(192, 0, 2, 1).To4(), 443, 1, "x", nil)
		raw[7] = 9
		if _, ok := decodeEBPFEvent(raw); ok {
			t.Fatal("unknown address family decoded")
		}
	})
}
