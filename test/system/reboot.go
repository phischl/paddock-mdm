package system

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// rebootInhibitTimeout bounds how long a reboot waits for block inhibitors: the agent's first APT run (Himmelblau)
// takes about a minute, a slow mirror several.
const rebootInhibitTimeout = 15 * time.Minute

// rebootOutcome is how the guest answered `systemctl reboot`.
type rebootOutcome int

const (
	// rebootAccepted: the reboot is under way (or the connection broke as the guest went down; requireRebooted or
	// the caller's wait for the next boot proves it).
	rebootAccepted rebootOutcome = iota
	// rebootInhibited: logind refused the reboot for a block inhibitor (APT 3.2 holds one during dpkg, PDK-462).
	rebootInhibited
	// rebootFailed: refused for any other reason.
	rebootFailed
)

// classifyReboot decides on the answer to `sudo systemctl reboot` over SSH: out is its output, code the exit code of
// ssh (-1 when ssh was killed, e.g. by the context, as the guest went down), inhibitors the shutdown block inhibitors
// listed after a refusal.
func classifyReboot(out string, code int, inhibitors []string) rebootOutcome {
	switch {
	case code == 0, code == 255, code == -1:
		// ssh exits 255 when the guest drops the connection while shutting down.
		return rebootAccepted
	case strings.Contains(out, "inhibit"), len(inhibitors) > 0:
		return rebootInhibited
	default:
		return rebootFailed
	}
}

// shutdownBlockers returns the lines of `systemd-inhibit --list` that block a shutdown (WHAT includes shutdown, MODE
// is block). WHO and WHY may contain blanks, so the columns are anchored on the numeric UID and PID
// (WHO… UID USER PID COMM WHAT WHY… MODE).
func shutdownBlockers(list string) []string {
	numeric := func(s string) bool { _, err := strconv.Atoi(s); return err == nil }
	var lines []string
	for _, line := range strings.Split(list, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 7 || fields[len(fields)-1] != "block" {
			continue
		}
		for i := 1; i+4 < len(fields)-1; i++ {
			if numeric(fields[i]) && numeric(fields[i+2]) {
				if slices.Contains(strings.Split(fields[i+4], ":"), "shutdown") {
					lines = append(lines, strings.Join(fields, " "))
				}
				break
			}
		}
	}
	return lines
}

// sshExitCode is the exit code of an SSH call: 0 without error, -1 when ssh did not exit by itself.
func sshExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode()
	}
	return -1
}

// bootID is the guest's /proc/sys/kernel/random/boot_id, which changes with every boot.
func (v *VM) bootID(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := v.SSH(ctx, nil, "cat /proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatalf("%s: read the boot ID: %v: %s", v.Name, err, out)
	}
	return strings.TrimSpace(out)
}

// requestReboot asks the guest to reboot, retrying while a block inhibitor holds the shutdown off, and waits until
// SSH is gone; it returns the boot ID before the reboot for requireRebooted. It never overrides the inhibitors
// (systemctl -i): that would cut a package run in half.
func (v *VM) requestReboot(t *testing.T) string {
	t.Helper()
	before := v.bootID(t)
	deadline := time.Now().Add(rebootInhibitTimeout)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		out, err := v.SSHNoRetry(ctx, nil, "sudo systemctl reboot")
		var blockers []string
		code := sshExitCode(err)
		if code > 0 && code != 255 {
			list, _ := v.SSH(ctx, nil, "systemd-inhibit --list --no-pager")
			blockers = shutdownBlockers(list)
		}
		cancel()
		switch classifyReboot(out, code, blockers) {
		case rebootAccepted:
			v.waitSSHDown(t)
			return before
		case rebootInhibited:
			if time.Now().After(deadline) {
				t.Fatalf("%s: reboot still inhibited after %s: %s; inhibitors: %q", v.Name, rebootInhibitTimeout,
					strings.TrimSpace(out), blockers)
			}
			t.Logf("%s: reboot inhibited, retrying: %s; inhibitors: %q", v.Name, strings.TrimSpace(out), blockers)
			time.Sleep(10 * time.Second)
		default:
			t.Fatalf("%s: sudo systemctl reboot failed: %v: %s", v.Name, err, out)
		}
	}
}

// requireRebooted fails the test unless the guest, answering SSH again, runs a boot other than before: an sshd
// restart during a refused reboot also takes SSH down for a moment (PDK-462).
func (v *VM) requireRebooted(t *testing.T, before string) {
	t.Helper()
	if after := v.bootID(t); after == before {
		t.Fatalf("%s did not reboot: boot ID %s unchanged", v.Name, before)
	}
}

// rebootStatePath is the state file of the agent's reboot manager (agent/internal/reboot.StateFile, plan M20 decision
// 5). The reboot gates read it and, with paddockd stopped, backdate its times: no clock hook exists (plan M20 §8).
const rebootStatePath = "/var/lib/paddock/state/reboot.json"

// rebootFlag is the operating system's restart flag the agent watches.
const rebootFlag = "/var/run/reboot-required"

// Summaries of the agent's restart notice (mode notify) and restart warning (mode enforce), English and German (plan
// M20 §6.5; agent/internal/reboot/texts.go).
var (
	rebootNoticeSummaries  = []string{"Paddock: restart needed", "Paddock: Neustart erforderlich"}
	rebootWarningSummaries = []string{"Paddock: restart scheduled", "Paddock: Neustart geplant"}
)

// rebootState is the part of reboot.json the gates assert on.
type rebootState struct {
	PendingSince  time.Time `json:"pending_since"`
	DeferralsUsed int       `json:"deferrals_used"`
	DeferredUntil time.Time `json:"deferred_until"`
	Warned        struct {
		Target time.Time       `json:"target"`
		Levels []time.Duration `json:"levels"`
	} `json:"warned"`
	FinalWarnedAt  *time.Time `json:"final_warned_at"`
	InhibitedSince *time.Time `json:"inhibited_since"`
	InhibitReason  string     `json:"inhibit_reason"`
}

// editRebootState sets the times of reboot.json named in set (UTC, whole seconds) and keeps every other field as the
// agent wrote it.
func editRebootState(raw []byte, set map[string]time.Time) ([]byte, error) {
	var st map[string]any
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("reboot state %q: %w", raw, err)
	}
	for key, at := range set {
		st[key] = at.UTC().Truncate(time.Second).Format(time.RFC3339)
	}
	return json.Marshal(st)
}

// rebootStateTime is the time at key in reboot.json; an error when it is missing or no RFC 3339 time.
func rebootStateTime(raw []byte, key string) (time.Time, error) {
	var st map[string]any
	if err := json.Unmarshal(raw, &st); err != nil {
		return time.Time{}, fmt.Errorf("reboot state %q: %w", raw, err)
	}
	s, ok := st[key].(string)
	if !ok {
		return time.Time{}, fmt.Errorf("reboot state has no %s: %s", key, raw)
	}
	at, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("reboot state %s: %w", key, err)
	}
	return at, nil
}

// notificationCount counts the Notify calls of a dbus-monitor log (ssNotifyMonitor) whose summary is one of summaries:
// dbus-monitor prints each string argument on a line of its own. A Notify sent by a connection that itself received a
// Notify before is the notification server handing the same notification on (GNOME forwards it to the shell within
// a millisecond) and is not counted again.
func notificationCount(log string, summaries []string) int {
	n := 0
	received := map[string]bool{}
	counting := false
	for _, line := range strings.Split(log, "\n") {
		arg := strings.TrimSpace(line)
		if f := strings.Fields(arg); len(f) > 0 && (f[0] == "method" || f[0] == "signal" || f[0] == "error") {
			counting = false
			if f[0] == "method" && strings.HasSuffix(arg, "member=Notify") {
				sender, dest := busField(f, "sender="), busField(f, "destination=")
				counting = !received[sender]
				received[dest] = true
			}
			continue
		}
		if !counting {
			continue
		}
		for _, s := range summaries {
			if arg == "string "+strconv.Quote(s) {
				n++
				counting = false
				break
			}
		}
	}
	return n
}

// busField returns the value of the key=value field of a dbus-monitor header line, or "".
func busField(fields []string, key string) string {
	for _, f := range fields {
		if v, ok := strings.CutPrefix(f, key); ok {
			return v
		}
	}
	return ""
}
