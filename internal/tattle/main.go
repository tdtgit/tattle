package tattle

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const defaultGrace = 20 * time.Second

func ParseDurationFlag(name, value string) (time.Duration, error) {
	if v, err := strconv.ParseFloat(value, 64); err == nil {
		if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) || v > float64(1<<62)/float64(time.Second) {
			return 0, fmt.Errorf("--%s must be a finite, non-negative number of seconds", name)
		}
		return time.Duration(v * float64(time.Second)), nil
	}
	d, err := time.ParseDuration(value)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("--%s expects seconds (e.g. 5 or 0.5) or a duration (e.g. 5s)", name)
	}
	return d, nil
}

func usage() {
	fmt.Fprint(os.Stderr, `tattle: launch a command and report its network activity

usage:
  tattle check [flags] [--] COMMAND [ARGS...]
  tattle run   [flags] [--] COMMAND [ARGS...]

modes:
  check   deny inet outbound, report blocked attempts; exit 0 clean, 2 detected
  run     allow network while logging; exit code is the command's exit code

flags:
  --capture BACKEND          capture backend: auto (default), ebpf (Linux), pktap (macOS)
  --live                     print new connections to stderr as they happen
  --report PATH              write JSON report (default -, stderr)
  --json                     print JSON to stderr (or summary line with --report)
  --duration SECONDS         SIGTERM the process group after SECONDS (default 0)
  --grace SECONDS            wait before SIGKILL after SIGTERM (default 20)
  --fail-fast                stop as soon as the first network event is seen
  --snapshot-interval SEC    rewrite --report every SEC while running
  --block                    (run) deny inet outbound instead of only logging
`)
}

func RealMain(args []string) int {
	if len(args) > 0 && args[0] == "__seccomp_exec" {
		return runSeccompHelper(args[1:])
	}
	if len(args) > 0 && args[0] == "__ebpf_exec" {
		return runEBPFHelper(args[1:])
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		usage()
		if len(args) == 0 {
			if note := platformNote("auto"); note != nil {
				fmt.Fprintf(os.Stderr, "\nnote: %s\n", *note)
			}
			return 1
		}
		return 0
	}
	mode := args[0]
	if mode != "check" && mode != "run" {
		fmt.Fprintf(os.Stderr, "tattle: unknown mode %q\n", mode)
		usage()
		return 1
	}
	opts, err := parseModeFlags(mode, args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage()
			return 0
		}
		fmt.Fprintf(os.Stderr, "tattle: %v\n", err)
		return 1
	}
	if err := validateCapture(opts.Capture); err != nil {
		fmt.Fprintf(os.Stderr, "tattle: %v\n", err)
		return 1
	}
	if len(opts.Command) == 0 {
		fmt.Fprintln(os.Stderr, "tattle: missing command")
		usage()
		return 1
	}
	if opts.SnapshotInterval > 0 && (opts.Report == "" || opts.Report == "-") {
		fmt.Fprintln(os.Stderr, "tattle: --snapshot-interval requires --report PATH")
		return 1
	}

	exe, argv0, err := resolveTarget(opts.Command[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "tattle: %v\n", err)
		return 1
	}
	opts.Exe = exe
	opts.Argv = append([]string{argv0}, opts.Command[1:]...)

	return runSession(opts)
}

func parseModeFlags(mode string, args []string) (ModeOptions, error) {
	opts := ModeOptions{Mode: mode, Report: "-", Grace: defaultGrace}
	fs := flag.NewFlagSet("tattle "+mode, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = usage
	fs.StringVar(&opts.Report, "report", "-", "write JSON report to path (- for stderr)")
	fs.BoolVar(&opts.JSON, "json", false, "print JSON report to stderr")
	fs.Func("duration", "SIGTERM process group after N seconds (0 = none)", func(s string) error {
		d, err := ParseDurationFlag("duration", s)
		if err != nil {
			return err
		}
		opts.Duration = d
		return nil
	})
	fs.Func("grace", "seconds between SIGTERM and SIGKILL", func(s string) error {
		d, err := ParseDurationFlag("grace", s)
		if err != nil {
			return err
		}
		opts.Grace = d
		return nil
	})
	fs.BoolVar(&opts.FailFast, "fail-fast", false, "stop at first network event")
	fs.BoolVar(&opts.Live, "live", false, "print each new network event to stderr as it happens")
	fs.StringVar(&opts.Capture, "capture", "auto", "capture backend: auto, ebpf (Linux), pktap (macOS)")
	fs.Func("snapshot-interval", "rewrite --report every N seconds", func(s string) error {
		d, err := ParseDurationFlag("snapshot-interval", s)
		if err != nil {
			return err
		}
		opts.SnapshotInterval = d
		return nil
	})
	if mode == "run" {
		fs.BoolVar(&opts.Block, "block", false, "deny inet outbound instead of allowing")
	}
	if err := fs.Parse(args); err != nil {
		return opts, err
	}
	if opts.Grace <= 0 {
		return opts, errors.New("--grace must be positive")
	}
	opts.Command = append([]string(nil), fs.Args()...)
	return opts, nil
}

func resolveTarget(target string) (exe, argv0 string, err error) {
	info, statErr := os.Stat(target)
	if statErr == nil && info.IsDir() {
		exe, err := resolveApp(target)
		if err != nil {
			return "", "", err
		}
		return exe, exe, nil
	}
	p, err := exec.LookPath(target)
	if err != nil {
		return "", "", err
	}
	return p, target, nil
}

func normalizeCapture(capture string) string {
	switch capture {
	case "", "auto", "default":
		return "auto"
	case "seccomp", "seccomp-notify":
		return "seccomp"
	default:
		return capture
	}
}

func BuildReport(opts ModeOptions, startedAt time.Time, elapsed time.Duration, exit Exit, events []Event, overflow int) Report {
	note := platformNote(opts.Capture)
	rep := Report{
		Tool:          reportTool,
		Schema:        reportSchema,
		Mode:          opts.Mode,
		Platform:      runtime.GOOS + "/" + runtime.GOARCH,
		Capture:       captureName(opts.Capture),
		Command:       opts.Command,
		StartedAt:     startedAt.UTC().Format(time.RFC3339),
		DurationMS:    elapsed.Milliseconds(),
		Exit:          exit,
		Verdict:       VerdictFor(events, overflow),
		Events:        events,
		OverflowCount: overflow,
		Note:          note,
	}
	if rep.Events == nil {
		rep.Events = []Event{}
	}
	return rep
}

func AtomicWriteFile(path string, data []byte) error {
	dir := "."
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		dir = path[:i]
		if dir == "" {
			dir = "/"
		}
	}
	f, err := os.CreateTemp(dir, ".tattle-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmp)
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := f.Chmod(0o644); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func writeHumanReport(r Report) error {
	if CIEnabled() {
		_, err := os.Stderr.WriteString(r.CI())
		return err
	}
	_, err := os.Stderr.WriteString(r.HumanWithColor(ColorEnabled(os.Stderr)))
	return err
}

func writeReport(opts ModeOptions, r Report, partial bool) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	path := opts.Report
	if path == "" || path == "-" {
		if opts.JSON {
			_, err = os.Stderr.Write(data)
			return err
		}
		return writeHumanReport(r)
	}
	if err := AtomicWriteFile(path, data); err != nil {
		return err
	}
	if partial {
		return nil
	}
	if opts.JSON {
		_, err = fmt.Fprintf(os.Stderr, "%s %s: %s, %d event(s), %dms, exit %s, report %s\n",
			r.Tool, r.Mode, r.Verdict, len(r.Events), r.DurationMS, r.exitLabel(), path)
		if err != nil {
			return err
		}
		return nil
	}
	return writeHumanReport(r)
}

func runSession(opts ModeOptions) int {
	startedAt := time.Now()
	col := NewCollector(startedAt, defaultMaxEvents)
	if opts.Live {
		liveColor := ColorEnabled(os.Stderr)
		col.SetOnNew(func(ev Event) {
			line := LiveEventLine(ev)
			if liveColor {
				code := ansiGreen
				if ev.Blocked {
					code = ansiRed
				}
				line = paint(true, code, line)
			}
			fmt.Fprintln(os.Stderr, line)
		})
	}
	be := newBackend(opts, startedAt)

	emitPartial := func(exit Exit) {
		events, overflow := col.Snapshot()
		rep := BuildReport(opts, startedAt, time.Since(startedAt), exit, events, overflow)
		if err := writeReport(opts, rep, true); err != nil {
			fmt.Fprintf(os.Stderr, "tattle: snapshot report: %v\n", err)
		}
	}

	finalExit, code, err := supervise(opts, col, be, startedAt, emitPartial)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tattle: %v\n", err)
		return 1
	}
	events, overflow := col.Snapshot()
	final := BuildReport(opts, startedAt, time.Since(startedAt), finalExit, events, overflow)
	if opts.Mode == "check" {
		if final.Verdict == "network-detected" {
			code = 2
		} else {
			code = 0
		}
	}
	if err := writeReport(opts, final, false); err != nil {
		fmt.Fprintf(os.Stderr, "tattle: report: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	return code
}
