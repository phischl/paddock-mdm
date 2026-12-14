// Package osupdates runs and reports the device's operating system updates (plan M5b decisions 6–8): `paddockd updates
// run` (regular updates, started by paddock-updates.timer) writes its result for the agent, which reports it, and the
// agent recognizes the runs of unattended-upgrades (daily security updates) from apt-daily-upgrade.service and its log.
// A pending reboot is reported; the device restarts only under an organization's enforce policy, for a restart the
// operating system asked for (ADR 0058 decision 6), and that is the reboot manager's work, not this package's.
package osupdates

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/fsutil"
	"github.com/phischl/paddock-mdm/agent/internal/paths"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// RunLimit bounds `paddockd updates run`, apt-get update and dist-upgrade together (plan M5b decision 6); the 15
// minutes of other package operations would cut a large upgrade short.
const RunLimit = 60 * time.Minute

// maxError bounds the error of a run (the server records at most 256 characters).
const maxError = 240

// PackageTool runs apt-get or dpkg non-interactively with a timeout; a run killed at the timeout returns an error
// wrapping context.DeadlineExceeded.
type PackageTool func(ctx context.Context, timeout time.Duration, args ...string) (output string, exit int, err error)

// LockWait is how long apt waits for a dpkg lock held by another package operation (plan M3b risk R1); the
// himmelblaud shield of the run waits as long before it stops the daemon.
const LockWait = 10 * time.Minute

// lockWait is LockWait as apt's option.
var lockWait = []string{"-o", "DPkg::Lock::Timeout=" + strconv.Itoa(int(LockWait/time.Second))}

// Hold runs the transactions of run with himmelblaud held stopped (reconcile.NSSShield.Run, plan M5a N6); action
// names them.
type Hold func(ctx context.Context, action string, run func() (string, int, error)) (string, int, error)

// RunRegular updates the package lists and upgrades every package that is not held (apt-get dist-upgrade with
// --force-confold), both within RunLimit, and returns the result of kind regular. A signal does not stop apt halfway,
// which would leave dpkg broken: the run ends at RunLimit. An installation interrupted earlier is finished with
// `dpkg --configure -a` first. The dist-upgrade step, with that repair and its retry, runs as one hold (nil: none);
// the package list update runs before it.
func RunRegular(ctx context.Context, apt, dpkg PackageTool, hold Hold, now func() time.Time, rebootRequired func() bool) protocol.UpdatesRun {
	r := protocol.UpdatesRun{Kind: protocol.UpdatesKindRegular, StartedAt: now().UTC(), HeldBack: []string{}}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), RunLimit)
	defer cancel()
	step := func(args ...string) (string, error) {
		full := append(append([]string{}, lockWait...), args...)
		out, exit, err := apt(ctx, RunLimit, full...)
		if err == nil && exit != 0 && strings.Contains(out, "dpkg was interrupted") {
			if dout, dexit, derr := dpkg(ctx, RunLimit, "--configure", "-a"); derr != nil || dexit != 0 {
				return dout, fmt.Errorf("dpkg --configure -a: exit %d %v: %s", dexit, derr, lastLine(dout))
			}
			out, exit, err = apt(ctx, RunLimit, full...)
		}
		switch {
		case err != nil:
			return out, fmt.Errorf("apt-get %s: %w", args[len(args)-1], err)
		case exit != 0:
			return out, fmt.Errorf("apt-get %s: exit %d: %s", args[len(args)-1], exit, lastLine(out))
		}
		return out, nil
	}
	_, err := step("-q", "update")
	if err == nil {
		var out string
		upgrade := func() (string, int, error) {
			out, err := step("-y", "-q", "-o", "Dpkg::Options::=--force-confold", "dist-upgrade")
			return out, 0, err
		}
		if hold == nil {
			out, _, err = upgrade()
		} else {
			var exit int
			out, exit, err = hold(ctx, "apt-get dist-upgrade", upgrade)
			if err == nil && exit != 0 {
				err = fmt.Errorf("apt-get dist-upgrade: exit %d: %s", exit, lastLine(out))
			}
		}
		r.Upgraded, r.HeldBack = ParseDistUpgrade(out)
	}
	r.FinishedAt = now().UTC()
	r.RebootRequired = rebootRequired()
	r.Result = protocol.UpdatesResultOK
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		r.Result, r.Error = protocol.UpdatesResultTimeout, truncate(err.Error())
	case err != nil:
		r.Result, r.Error = protocol.UpdatesResultFailed, truncate(err.Error())
	}
	return r
}

var upgradedLine = regexp.MustCompile(`(?m)^(\d+) upgraded, \d+ newly installed`)

// ParseDistUpgrade reads the number of upgraded packages and the packages kept back from apt-get's output.
func ParseDistUpgrade(out string) (upgraded int, heldBack []string) {
	heldBack = []string{}
	if m := upgradedLine.FindStringSubmatch(out); m != nil {
		upgraded, _ = strconv.Atoi(m[1])
	}
	inKeptBack := false
	for line := range strings.Lines(out) {
		switch {
		case strings.HasPrefix(line, "The following packages have been kept back:"),
			strings.HasPrefix(line, "The following held packages will be changed:"),
			strings.HasPrefix(line, "The following upgrades have been deferred"):
			inKeptBack = true
		case inKeptBack && strings.HasPrefix(line, " "):
			for _, p := range strings.Fields(line) {
				if len(heldBack) < protocol.MaxHeldBack {
					heldBack = append(heldBack, p)
				}
			}
		default:
			inKeptBack = false
		}
	}
	return upgraded, heldBack
}

// ParseUnattendedLog reads the last run in the log of unattended-upgrades: when it started, how many packages it
// upgraded, which it kept back, and whether it logged an error. ok is false when the log has no run.
func ParseUnattendedLog(log []byte) (run protocol.UpdatesRun, ok bool) {
	run = protocol.UpdatesRun{Kind: protocol.UpdatesKindSecurity, HeldBack: []string{}, Result: protocol.UpdatesResultOK}
	sc := bufio.NewScanner(bytes.NewReader(log))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		at, level, msg, parsed := logLine(line)
		if !parsed {
			continue
		}
		switch {
		case strings.HasPrefix(msg, "Starting unattended upgrades script"):
			run = protocol.UpdatesRun{Kind: protocol.UpdatesKindSecurity, StartedAt: at, HeldBack: []string{}, Result: protocol.UpdatesResultOK}
			ok = true
		case strings.HasPrefix(msg, "Packages that will be upgraded:"):
			run.Upgraded = len(strings.Fields(strings.TrimPrefix(msg, "Packages that will be upgraded:")))
		case strings.HasPrefix(msg, "Packages that are kept back:"), strings.HasPrefix(msg, "Packages that are held back:"):
			for _, p := range strings.Fields(msg[strings.Index(msg, ":")+1:]) {
				if len(run.HeldBack) < protocol.MaxHeldBack {
					run.HeldBack = append(run.HeldBack, p)
				}
			}
		case level == "ERROR" && ok:
			run.Result, run.Error = protocol.UpdatesResultFailed, truncate(msg)
		}
	}
	return run, ok
}

// logLine splits "2026-10-08 06:12:01,123 INFO message".
func logLine(line string) (time.Time, string, string, bool) {
	f := strings.SplitN(line, " ", 4)
	if len(f) < 4 {
		return time.Time{}, "", "", false
	}
	at, err := time.ParseInLocation("2006-01-02 15:04:05,000", f[0]+" "+f[1], time.Local)
	if err != nil {
		return time.Time{}, "", "", false
	}
	return at.UTC(), f[2], f[3], true
}

// UnitRun is the last run of a unit: when its main process started and exited, and its result.
type UnitRun struct {
	Started, Exited time.Time
	Result          string
}

// ParseUnitRun reads `systemctl show --timestamp=unix -p ExecMainStartTimestamp,ExecMainExitTimestamp,Result <unit>`
// (apt-daily-upgrade.service is a oneshot, which never becomes active, so it has no ActiveExitTimestamp). ok is false
// before the first run ended.
func ParseUnitRun(out string) (run UnitRun, ok bool) {
	unix := func(v string) time.Time {
		if sec, err := strconv.ParseInt(strings.TrimPrefix(v, "@"), 10, 64); err == nil && sec > 0 {
			return time.Unix(sec, 0).UTC()
		}
		return time.Time{}
	}
	for line := range strings.Lines(out) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch k {
		case "ExecMainStartTimestamp":
			run.Started = unix(v)
		case "ExecMainExitTimestamp":
			run.Exited = unix(v)
		case "Result":
			run.Result = v
		}
	}
	return run, !run.Exited.IsZero()
}

// logSlack is how much earlier than the unit's start a run in the unattended-upgrades log may begin and still belong
// to it (clock granularity of systemd's timestamps).
const logSlack = time.Minute

// SecurityRun is the report of the last run of apt-daily-upgrade.service: the counts of the unattended-upgrades log
// run that began during it, or none (apt.systemd.daily may decide not to run unattended-upgrades at all), the unit's
// times, and failed when the unit failed.
func SecurityRun(unit UnitRun, log []byte, rebootRequired bool) protocol.UpdatesRun {
	run, found := ParseUnattendedLog(log)
	if !found || run.StartedAt.Before(unit.Started.Add(-logSlack)) || run.StartedAt.After(unit.Exited) {
		run = protocol.UpdatesRun{Kind: protocol.UpdatesKindSecurity, HeldBack: []string{}, Result: protocol.UpdatesResultOK}
	}
	if !unit.Started.IsZero() {
		run.StartedAt = unit.Started
	}
	run.FinishedAt, run.RebootRequired = unit.Exited, rebootRequired
	if unit.Result != "success" {
		run.Result = protocol.UpdatesResultFailed
		if run.Error == "" {
			run.Error = "apt-daily-upgrade.service: " + unit.Result
		}
	}
	return run
}

// RebootRequired reports whether a package asked for a reboot (/var/run/reboot-required).
func RebootRequired(l paths.Layout) bool {
	_, err := os.Stat(l.RebootRequired())
	return err == nil
}

// WriteResult stores the result of a regular run for the agent.
func WriteResult(l paths.Layout, r protocol.UpdatesRun) error {
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return fsutil.WriteFile(l.UpdatesResult(), data, 0o600, 0o700)
}

// ReadResult returns the stored result of the last regular run; nil without one.
func ReadResult(l paths.Layout) (*protocol.UpdatesRun, error) {
	data, err := os.ReadFile(l.UpdatesResult())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r protocol.UpdatesRun
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("updates result: %w", err)
	}
	return &r, nil
}

func lastLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

func truncate(s string) string {
	if len(s) > maxError {
		return s[:maxError]
	}
	return s
}
