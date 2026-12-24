package tattle

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"
	"unicode/utf8"
)

const (
	reportTool       = "tattle"
	reportSchema     = 1
	defaultMaxEvents = 1000
)

// Exit describes how the supervised command ended.
type Exit struct {
	Code       *int   `json:"code"`
	Signal     *int   `json:"signal"`
	StopReason string `json:"stop_reason"`
}

// Event is one aggregated network destination.
type Event struct {
	Direction   string  `json:"direction"`
	Proto       string  `json:"proto"`
	RemoteIP    string  `json:"remote_ip"`
	RemotePort  int     `json:"remote_port"`
	DNSName     *string `json:"dns_name"`
	Blocked     bool    `json:"blocked"`
	FirstPID    int     `json:"first_pid"`
	Process     string  `json:"process"`
	Count       int     `json:"count"`
	FirstSeenMS int64   `json:"first_seen_ms"`
	LastSeenMS  int64   `json:"last_seen_ms"`
}

// Report is the schema v1 JSON document.
type Report struct {
	Tool          string   `json:"tool"`
	Schema        int      `json:"schema"`
	Mode          string   `json:"mode"`
	Platform      string   `json:"platform"`
	Capture       string   `json:"capture"`
	Command       []string `json:"command"`
	StartedAt     string   `json:"started_at"`
	DurationMS    int64    `json:"duration_ms"`
	Exit          Exit     `json:"exit"`
	Verdict       string   `json:"verdict"`
	Events        []Event  `json:"events"`
	OverflowCount int      `json:"overflow_count"`
	Note          *string  `json:"note"`
}

type eventKey struct {
	pid       int
	direction string
	proto     string
	ip        string
	port      int
	dns       string
	blocked   bool
}

// Collector aggregates events with bounded memory.
type Collector struct {
	mu       sync.Mutex
	started  time.Time
	max      int
	entries  map[eventKey]*Event
	overflow int
	onEvent  func()
	onNew    func(Event)
	fired    bool
}

func NewCollector(started time.Time, max int) *Collector {
	if max <= 0 {
		max = defaultMaxEvents
	}
	return &Collector{
		started: started,
		max:     max,
		entries: make(map[eventKey]*Event),
	}
}

// SetOnEvent installs a callback fired for the first event in each new key.
func (c *Collector) SetOnEvent(fn func()) {
	c.mu.Lock()
	c.onEvent = fn
	c.mu.Unlock()
}

// SetOnNew installs a callback fired synchronously for each newly seen event key.
func (c *Collector) SetOnNew(fn func(Event)) {
	c.mu.Lock()
	c.onNew = fn
	c.mu.Unlock()
}

func (c *Collector) Add(direction, proto, ip string, port int, dns string, blocked bool, pid int, process string) {
	c.mu.Lock()
	now := time.Since(c.started).Milliseconds()
	added := c.addLocked(direction, proto, ip, port, dns, blocked, pid, process, now)
	fn := c.onNew
	c.mu.Unlock()
	if added != nil && fn != nil {
		fn(*added)
	}
}

func (c *Collector) addLocked(direction, proto, ip string, port int, dns string, blocked bool, pid int, process string, now int64) *Event {
	key := eventKey{pid: pid, direction: direction, proto: proto, ip: ip, port: port, dns: dns, blocked: blocked}
	if ev, ok := c.entries[key]; ok {
		ev.Count++
		ev.LastSeenMS = now
		return nil
	}
	if len(c.entries) >= c.max {
		c.overflow++
		c.fireEventLocked()
		return nil
	}
	var dnsPtr *string
	if dns != "" {
		name := dns
		dnsPtr = &name
	}
	ev := &Event{
		Direction:   direction,
		Proto:       proto,
		RemoteIP:    ip,
		RemotePort:  port,
		DNSName:     dnsPtr,
		Blocked:     blocked,
		FirstPID:    pid,
		Process:     process,
		Count:       1,
		FirstSeenMS: now,
		LastSeenMS:  now,
	}
	c.entries[key] = ev
	c.fireEventLocked()
	copy := *ev
	return &copy
}

func (c *Collector) fireEventLocked() {
	if c.onEvent != nil && !c.fired {
		c.fired = true
		go c.onEvent()
	}
}

func (c *Collector) Snapshot() ([]Event, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	events := make([]Event, 0, len(c.entries))
	for _, ev := range c.entries {
		events = append(events, *ev)
	}
	sort.Slice(events, func(i, j int) bool {
		a, b := events[i], events[j]
		if a.FirstSeenMS != b.FirstSeenMS {
			return a.FirstSeenMS < b.FirstSeenMS
		}
		if a.FirstPID != b.FirstPID {
			return a.FirstPID < b.FirstPID
		}
		if a.Direction != b.Direction {
			return a.Direction < b.Direction
		}
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		if a.RemoteIP != b.RemoteIP {
			return a.RemoteIP < b.RemoteIP
		}
		if a.RemotePort != b.RemotePort {
			return a.RemotePort < b.RemotePort
		}
		ad, bd := "", ""
		if a.DNSName != nil {
			ad = *a.DNSName
		}
		if b.DNSName != nil {
			bd = *b.DNSName
		}
		if ad != bd {
			return ad < bd
		}
		if a.Blocked != b.Blocked {
			return !a.Blocked
		}
		return false
	})
	return events, c.overflow
}

func LiveEventLine(ev Event) string {
	dns := "-"
	if ev.DNSName != nil {
		dns = *ev.DNSName
	}
	return fmt.Sprintf("[tattle] +%dms %s %s %s pid=%d process=%s blocked=%t dns=%s",
		ev.FirstSeenMS, ev.Direction, ev.Proto, net.JoinHostPort(ev.RemoteIP, strconv.Itoa(ev.RemotePort)),
		ev.FirstPID, ev.Process, ev.Blocked, dns)
}

func VerdictFor(events []Event, overflow int) string {
	if len(events) > 0 || overflow > 0 {
		return "network-detected"
	}
	return "clean"
}

func (r Report) exitLabel() string {
	if r.Exit.Code != nil {
		return fmt.Sprintf("%s (%d)", r.Exit.StopReason, *r.Exit.Code)
	}
	if r.Exit.Signal != nil {
		return fmt.Sprintf("%s (signal %d)", r.Exit.StopReason, *r.Exit.Signal)
	}
	return r.Exit.StopReason
}

// CIEnabled reports whether CI is set to a truthy value. CI=false, CI=0, and
// an unset CI keep the interactive table output.
func CIEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("CI"))) {
	case "", "false", "0", "no", "off":
		return false
	}
	return true
}

// Human renders a concise human-readable report.
func (r Report) Human() string {
	return r.HumanWithColor(false)
}

func (r Report) HumanWithColor(color bool) string {
	var b strings.Builder
	b.WriteString("\n" + paint(color, ansiDim, "---------- tattle report ----------") + "\n")
	fmt.Fprintf(&b, "%s %s: %s\n", paint(color, ansiBold, r.Tool), r.Mode, strings.Join(r.Command, " "))
	verdictColor := ansiGreen
	if r.Verdict == "network-detected" {
		verdictColor = ansiYellow
	}
	fmt.Fprintf(&b, "verdict: %s, %d event(s), overflow %d, %dms, exit: %s\n",
		paint(color, verdictColor, r.Verdict), len(r.Events), r.OverflowCount, r.DurationMS, r.exitLabel())
	if len(r.Events) > 0 {
		showDNS := false
		for _, ev := range r.Events {
			if ev.DNSName != nil {
				showDNS = true
				break
			}
		}
		var table strings.Builder
		tw := tabwriter.NewWriter(&table, 0, 4, 1, ' ', 0)
		if showDNS {
			fmt.Fprintln(tw, "DIRECTION\t| PROTO\t| REMOTE\t| dns\t| BLOCKED\t| COUNT\t| PID\t| PROCESS")
		} else {
			fmt.Fprintln(tw, "DIRECTION\t| PROTO\t| REMOTE\t| BLOCKED\t| COUNT\t| PID\t| PROCESS")
		}
		for _, ev := range r.Events {
			remote := net.JoinHostPort(ev.RemoteIP, strconv.Itoa(ev.RemotePort))
			if showDNS {
				dns := "-"
				if ev.DNSName != nil {
					dns = *ev.DNSName
				}
				fmt.Fprintf(tw, "%s\t| %s\t| %s\t| %s\t| %t\t| %d\t| %d\t| %s\n",
					ev.Direction, ev.Proto, remote, dns, ev.Blocked, ev.Count, ev.FirstPID, ev.Process)
			} else {
				fmt.Fprintf(tw, "%s\t| %s\t| %s\t| %t\t| %d\t| %d\t| %s\n",
					ev.Direction, ev.Proto, remote, ev.Blocked, ev.Count, ev.FirstPID, ev.Process)
			}
		}
		_ = tw.Flush()
		lines := strings.Split(strings.TrimSuffix(table.String(), "\n"), "\n")
		width := 0
		for _, line := range lines {
			if n := utf8.RuneCountInString(line); n > width {
				width = n
			}
		}
		divider := strings.Repeat("-", width)

		b.WriteString("\n" + paint(color, ansiDim, divider) + "\n")
		b.WriteString(paint(color, ansiBold, lines[0]) + "\n")
		for i, ev := range r.Events {
			rowColor := ansiGreen
			if ev.Blocked {
				rowColor = ansiRed
			}
			b.WriteString(paint(color, rowColor, lines[i+1]) + "\n")
		}
		b.WriteString(paint(color, ansiDim, divider) + "\n\n")
	}
	return b.String()
}

func (r Report) exitFields() string {
	switch {
	case r.Exit.Code != nil:
		return fmt.Sprintf("stop_reason=%s exit_code=%d", r.Exit.StopReason, *r.Exit.Code)
	case r.Exit.Signal != nil:
		return fmt.Sprintf("stop_reason=%s exit_signal=%d", r.Exit.StopReason, *r.Exit.Signal)
	default:
		return fmt.Sprintf("stop_reason=%s", r.Exit.StopReason)
	}
}

// CI renders one grep-friendly key=value line per summary/event for CI logs.
func (r Report) CI() string {
	var b strings.Builder
	fmt.Fprintf(&b, "[tattle] summary mode=%s verdict=%s events=%d overflow=%d duration_ms=%d %s\n",
		r.Mode, r.Verdict, len(r.Events), r.OverflowCount, r.DurationMS, r.exitFields())
	for _, ev := range r.Events {
		dns := "-"
		if ev.DNSName != nil {
			dns = *ev.DNSName
		}
		remote := net.JoinHostPort(ev.RemoteIP, strconv.Itoa(ev.RemotePort))
		fmt.Fprintf(&b, "[tattle] event direction=%s proto=%s remote=%s dns=%s blocked=%t count=%d pid=%d process=%q\n",
			ev.Direction, ev.Proto, remote, dns, ev.Blocked, ev.Count, ev.FirstPID, ev.Process)
	}
	return b.String()
}

func (r Report) JSON() ([]byte, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
