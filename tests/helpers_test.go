package tests

import (
	"time"

	fw "tattle/internal/tattle"
)

type Event = fw.Event
type Report = fw.Report
type ModeOptions = fw.ModeOptions
type Exit = fw.Exit

const (
	reportTool = "tattle"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
)

var (
	NewCollector      = fw.NewCollector
	parseDurationFlag = fw.ParseDurationFlag
	atomicWriteFile   = fw.AtomicWriteFile
	colorEnabled      = fw.ColorEnabled
	ciEnabled         = fw.CIEnabled
	verdictFor        = fw.VerdictFor
)

func liveEventLine(ev Event) string {
	return fw.LiveEventLine(ev)
}

func buildReport(opts ModeOptions, startedAt time.Time, elapsed time.Duration, exit Exit, events []Event, overflow int) Report {
	return fw.BuildReport(opts, startedAt, elapsed, exit, events, overflow)
}

func intPtr(v int) *int { return &v }

func exitPtrs(code *int, sig *int, reason string) Exit {
	return Exit{Code: code, Signal: sig, StopReason: reason}
}
