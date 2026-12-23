//go:build linux

package tattle

import (
	"bytes"
	"testing"

	"github.com/cilium/ebpf"
)

func TestEBPFCaptureObject(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(ebpfCaptureELF))
	if err != nil {
		t.Fatalf("parse embedded ebpf object: %v", err)
	}
	for _, name := range []string{
		"trace_tcp4_pre_connect", "trace_tcp6_pre_connect",
		"trace_udp4_pre_connect", "trace_udp6_pre_connect",
		"trace_udp_sendmsg4", "trace_udp_sendmsg6",
		"trace_sendto", "trace_sendmsg", "trace_sendmmsg",
		"deny_connect4", "deny_connect6", "deny_sendmsg4", "deny_sendmsg6",
	} {
		if spec.Programs[name] == nil {
			t.Errorf("missing program %s", name)
		}
	}
	if spec.Maps["events"] == nil || spec.Maps["events"].Type != ebpf.RingBuf {
		t.Errorf("missing ringbuf events map")
	}
	if spec.Maps["cfg"] == nil || spec.Maps["cfg"].Type != ebpf.Array {
		t.Errorf("missing array cfg map")
	}
	if spec.Maps["pending_dns"] == nil || spec.Maps["pending_dns"].Type != ebpf.PerCPUArray {
		t.Errorf("missing percpu pending_dns map")
	}
}
