//go:build darwin

package tests

import (
	"testing"
	"time"

	fw "tattle/internal/tattle"
)

var splitHostPort = fw.SplitHostPort
var parseLsofOutput = fw.ParseLsofOutput

func TestSplitHostPort(t *testing.T) {
	cases := []struct {
		in   string
		host string
		port int
		ok   bool
	}{
		{"1.1.1.1:443", "1.1.1.1", 443, true},
		{"[2606:4700:4700::1111]:53", "2606:4700:4700::1111", 53, true},
		{"*:8080", "*", 8080, true},
		{"1.1.1.1", "", 0, false},
		{"1.1.1.1:notaport", "", 0, false},
		{"1.1.1.1:0", "", 0, false},
	}
	for _, c := range cases {
		host, port, ok := splitHostPort(c.in)
		if ok != c.ok || host != c.host || port != c.port {
			t.Errorf("splitHostPort(%q) = %q,%d,%v; want %q,%d,%v", c.in, host, port, ok, c.host, c.port, c.ok)
		}
	}
}

func TestParseLsofOutput(t *testing.T) {
	sample := "p123\ncbash\nPTCP\nn10.0.0.2:50000->1.1.1.1:443\nTST=ESTABLISHED\n" +
		"p124\ncserver\nPTCP\nn*:8080\nTST=LISTEN\nn[fe80::1]:4444->[2606:4700:4700::1111]:53\n" +
		"p125\ncother\nPUDP\nn*:5353\n"
	col := NewCollector(time.Now(), 10)
	parseLsofOutput(sample, col)
	events, _ := col.Snapshot()
	if len(events) != 3 {
		t.Fatalf("got %d events, want 3: %+v", len(events), events)
	}
	got := map[string]Event{}
	for _, ev := range events {
		got[ev.Direction+"|"+ev.Process] = ev
	}
	if ev, ok := got["outbound|bash"]; !ok || ev.FirstPID != 123 || ev.Proto != "tcp" || ev.RemoteIP != "1.1.1.1" || ev.RemotePort != 443 {
		t.Errorf("bash outbound event = %+v (present=%v)", ev, ok)
	}
	if ev, ok := got["outbound|server"]; !ok || ev.FirstPID != 124 || ev.RemoteIP != "2606:4700:4700::1111" || ev.RemotePort != 53 {
		t.Errorf("server outbound event = %+v (present=%v)", ev, ok)
	}
	if ev, ok := got["listen|server"]; !ok || ev.FirstPID != 124 || ev.RemoteIP != "*" || ev.RemotePort != 8080 {
		t.Errorf("server listen event = %+v (present=%v)", ev, ok)
	}
}
