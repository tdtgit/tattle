package tattle

import (
	"os"
	"os/signal"
	"syscall"
	"time"
)

const pollInterval = 25 * time.Millisecond

type backend interface {
	Name() string
	// Launch starts the command and capture, returning the main child PID.
	Launch(col *Collector, deny bool) (pid int, err error)
	// Poll is called periodically while supervising (lsof backends use it).
	Poll(elapsed time.Duration, mainPID int)
	// Close stops capture after the session ends.
	Close()
}

type ModeOptions struct {
	Mode             string
	Command          []string
	Exe              string
	Argv             []string
	Report           string
	JSON             bool
	Duration         time.Duration
	Block            bool
	Grace            time.Duration
	FailFast         bool
	SnapshotInterval time.Duration
	Live             bool
	Capture          string
}

func exitPtrs(code *int, sig *int, reason string) Exit {
	return Exit{Code: code, Signal: sig, StopReason: reason}
}

func intPtr(v int) *int { return &v }

type childWait struct {
	got    bool
	status syscall.WaitStatus
}

func reapChildren(mainPID int, mainWait *childWait) (remaining bool) {
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
		if pid > 0 {
			if pid == mainPID {
				mainWait.got = true
				mainWait.status = ws
			}
			continue
		}
		if err == syscall.EINTR {
			continue
		}
		if pid == 0 {
			return true
		}
		if err == syscall.ECHILD {
			return false
		}
		return false
	}
}

func supervise(opts ModeOptions, col *Collector, be backend, startedAt time.Time, emit func(Exit)) (Exit, int, error) {
	prepareSupervisor()

	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)

	failCh := make(chan struct{}, 1)
	if opts.FailFast {
		col.SetOnEvent(func() {
			select {
			case failCh <- struct{}{}:
			default:
			}
		})
	}

	mainPID, err := be.Launch(col, opts.Mode == "check" || opts.Block)
	if err != nil {
		return Exit{}, 1, err
	}
	defer be.Close()

	tick := time.NewTicker(pollInterval)
	defer tick.Stop()

	var durationC <-chan time.Time
	var durationTimer *time.Timer
	if opts.Duration > 0 {
		durationTimer = time.NewTimer(opts.Duration)
		defer durationTimer.Stop()
		durationC = durationTimer.C
	}

	var snapC <-chan time.Time
	if opts.SnapshotInterval > 0 {
		st := time.NewTicker(opts.SnapshotInterval)
		defer st.Stop()
		snapC = st.C
	}

	var (
		stopRequested bool
		stopReason    string
		escalated     bool
		mainWait      childWait
		graceTimer    *time.Timer
		graceC        <-chan time.Time
		fallbackTimer *time.Timer
		fallbackC     <-chan time.Time
		fallbackDone  bool
		killTimer     *time.Timer
		killC         <-chan time.Time
	)

	defer func() {
		if graceTimer != nil {
			graceTimer.Stop()
		}
		if fallbackTimer != nil {
			fallbackTimer.Stop()
		}
		if killTimer != nil {
			killTimer.Stop()
		}
	}()

	requestStop := func(reason string, sig syscall.Signal) {
		if stopRequested {
			return
		}
		stopRequested = true
		stopReason = reason
		signalTree(mainPID, sig)
		grace := opts.Grace
		graceTimer = time.NewTimer(grace)
		graceC = graceTimer.C
		delay := grace - time.Second
		if delay < 0 {
			delay = 0
		}
		fallbackTimer = time.NewTimer(delay)
		fallbackC = fallbackTimer.C
	}

	childExit := func() (Exit, int) {
		if stopRequested {
			if escalated {
				return exitPtrs(intPtr(143), nil, stopReason), 143
			}
			code := 0
			if stopReason == "sigint" {
				code = 130
			}
			return exitPtrs(intPtr(code), nil, stopReason), code
		}
		if mainWait.status.Exited() {
			code := mainWait.status.ExitStatus()
			return exitPtrs(intPtr(code), nil, "exit"), code
		}
		if mainWait.status.Signaled() {
			sig := int(mainWait.status.Signal())
			code := 128 + sig
			return exitPtrs(nil, intPtr(sig), "exit"), code
		}
		return exitPtrs(intPtr(0), nil, "exit"), 0
	}

	for {
		remaining := reapChildren(mainPID, &mainWait)
		be.Poll(time.Since(startedAt), mainPID)
		if mainWait.got || !remaining {
			cleanupDescendants(mainPID)
			ex, code := childExit()
			return ex, code, nil
		}

		select {
		case sig := <-sigCh:
			if stopRequested {
				// Repeated signal while stopping: escalate immediately.
				signalTree(mainPID, syscall.SIGKILL)
				escalated = true
				continue
			}
			switch sig {
			case syscall.SIGINT:
				requestStop("sigint", syscall.SIGINT)
			default:
				requestStop("sigterm", syscall.SIGTERM)
			}
		case <-durationC:
			durationC = nil
			requestStop("duration", syscall.SIGTERM)
		case <-failCh:
			requestStop("fail-fast", syscall.SIGTERM)
		case <-graceC:
			graceC = nil
			remaining := reapChildren(mainPID, &mainWait)
			if mainWait.got || !remaining {
				continue
			}
			signalTree(mainPID, syscall.SIGKILL)
			escalated = true
			killTimer = time.NewTimer(5 * time.Second)
			killC = killTimer.C
		case <-fallbackC:
			fallbackC = nil
			if !fallbackDone && stopRequested {
				fallbackDone = true
				emit(exitPtrs(nil, nil, stopReason))
			}
		case <-killC:
			// SIGKILL did not reap everything within 5s (e.g. D-state).
			ex, code := childExit()
			return ex, code, nil
		case <-snapC:
			emit(exitPtrs(nil, nil, "running"))
		case <-tick.C:
		}
	}
}
