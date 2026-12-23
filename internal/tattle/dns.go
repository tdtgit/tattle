package tattle

import (
	"encoding/binary"
	"strings"
)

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
