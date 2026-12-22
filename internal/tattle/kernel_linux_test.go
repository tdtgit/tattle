//go:build linux

package tattle

import "testing"

func TestParseKernelVersion(t *testing.T) {
	cases := []struct {
		in           string
		major, minor int
		ok           bool
	}{
		{"6.1.193", 6, 1, true},
		{"5.15.0-1057-aws", 5, 15, true},
		{"5.4-rc1", 5, 4, true},
		{"4.19.0", 4, 19, true},
		{"nope", 0, 0, false},
		{"5", 0, 0, false},
		{"5.x", 0, 0, false},
	}
	for _, c := range cases {
		major, minor, ok := parseKernelVersion(c.in)
		if major != c.major || minor != c.minor || ok != c.ok {
			t.Errorf("parseKernelVersion(%q) = %d,%d,%v; want %d,%d,%v", c.in, major, minor, ok, c.major, c.minor, c.ok)
		}
	}
}
