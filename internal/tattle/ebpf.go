package tattle

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
)

const ebpfEventSize = 172

type ebpfDecoded struct {
	Proto   string
	IP      string
	Port    int
	PID     int
	Process string
	DNS     string
}

func decodeEBPFEvent(raw []byte) (ebpfDecoded, bool) {
	if len(raw) != ebpfEventSize {
		return ebpfDecoded{}, false
	}
	pid := int(binary.LittleEndian.Uint32(raw[0:4]))
	port := int(binary.BigEndian.Uint16(raw[4:6]))
	protoByte := raw[6]
	family := raw[7]
	ipBytes := raw[8:24]
	commBytes := raw[24:40]
	dnsLen := int(binary.LittleEndian.Uint16(raw[40:42]))
	dnsBytes := raw[44:172]
	proto := "udp"
	if protoByte == 0 {
		proto = "tcp"
	}
	var ip string
	switch family {
	case 4:
		ip = net.IP(ipBytes[:4]).String()
	case 6:
		ip = net.IP(ipBytes[:16]).String()
	default:
		return ebpfDecoded{}, false
	}
	if n := bytes.IndexByte(commBytes, 0); n >= 0 {
		commBytes = commBytes[:n]
	}
	proc := strings.TrimSpace(string(commBytes))
	if proc == "" {
		proc = "unknown"
	}
	dns := ""
	if proto == "udp" && port == 53 && dnsLen > 0 {
		if dnsLen > len(dnsBytes) {
			dnsLen = len(dnsBytes)
		}
		dns = ParseDNSQueryName(dnsBytes[:dnsLen])
	}
	return ebpfDecoded{Proto: proto, IP: ip, Port: port, PID: pid, Process: proc, DNS: dns}, true
}
