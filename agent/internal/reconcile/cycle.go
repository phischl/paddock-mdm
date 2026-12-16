package reconcile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A protected unit that was stopped and started again between two passes is running at both passes, so its state
// alone does not show the stop (PDK-1399). systemd gives every start of a unit a new InvocationID and counts its
// automatic restarts in NRestarts; the agent compares both with the last pass (PDK-1400) and reports a change that
// none of these explains: Paddock's own stop or start of the unit (UnitActions), a package transaction (the dpkg log)
// or a hold of the shield in progress (NSSShield.Holds, checked by the login reconciler before it reads the unit).

// UnitActionsRecord keeps Paddock's own stops and starts of protected units, so that the agent does not report them
// as a stop/start cycle. `paddockd updates run` writes it too, so it is a file and not memory.
const UnitActionsRecord = "/var/lib/paddock/state/unit-actions.json"

// DpkgLog is dpkg's log of package transactions; its rotated predecessor ends in ".1" (logrotate's delaycompress).
const DpkgLog = "/var/log/dpkg.log"

const (
	// unitActionsKeep is how long a record of an own action is kept: a pass after a suspend can look back hours.
	unitActionsKeep = 24 * time.Hour
	// unitActionsMax bounds the records; the oldest go first.
	unitActionsMax = 64
	// ownActionSlack widens an own action for the delay between the agent's clock reading and systemd's timestamp.
	ownActionSlack = 30 * time.Second
	// dpkgSlack is the distance from a dpkg log entry within which a cycle counts as the package transaction's:
	// needrestart restarts services after dpkg has finished, also those whose own package did not change.
	dpkgSlack = 2 * time.Minute
	// dpkgLogTime is the layout of the timestamp that starts every dpkg log line, in local time.
	dpkgLogTime = "2006-01-02 15:04:05"
)

// unitRun is one run of a unit as systemd identifies it; seen is when a pass read it.
type unitRun struct {
	invocation, restarts string
	seen                 time.Time
}

// known reports whether systemd named the run; an unknown run is never compared.
func (r unitRun) known() bool { return r.invocation != "" }

// same reports whether r and o are the same run, ignoring when they were seen.
func (r unitRun) same(o unitRun) bool {
	return r.invocation == o.invocation && r.restarts == o.restarts
}

// unitStatus is what one `systemctl show` tells about a unit: its observed state (see watchState), its run, and when
// it last entered the inactive and the active state (zero: never or unknown).
type unitStatus struct {
	state                string
	run                  unitRun
	stoppedAt, startedAt time.Time
}

// showTime parses a timestamp of `systemctl show --timestamp=unix` ("@<seconds>"); anything else is zero.
func showTime(v string) time.Time {
	s, ok := strings.CutPrefix(v, "@")
	if !ok {
		return time.Time{}
	}
	sec, err := strconv.ParseInt(s, 10, 64)
	if err != nil || sec <= 0 {
		return time.Time{}
	}
	return time.Unix(sec, 0)
}

// cycle returns the state to report for cur, a running unit, against prev, its run on the last pass: "" when either
// run is unknown, the run is the same, or an own action or a package transaction explains the change;
// WatchFailed when systemd restarted the unit after it exited (NRestarts grew), WatchInactive for a stop and start by
// someone else.
func cycle(ctx context.Context, sys fileReader, actions *UnitActions, unit string, prev unitRun, cur unitStatus, now time.Time) string {
	if !prev.known() || !cur.run.known() || prev.same(cur.run) {
		return ""
	}
	from, to := prev.seen, now
	if cur.startedAt.After(prev.seen) {
		from, to = cur.startedAt, cur.startedAt
	}
	if cur.stoppedAt.After(prev.seen) && !cur.stoppedAt.After(to) {
		from = cur.stoppedAt
	}
	switch {
	case actions.covers(unit, from, to):
		slog.InfoContext(ctx, "protected unit restarted by Paddock", "unit", unit)
		return ""
	case dpkgActive(sys, from.Add(-dpkgSlack), to.Add(dpkgSlack)):
		slog.InfoContext(ctx, "protected unit restarted during a package transaction", "unit", unit)
		return ""
	}
	if p, err := strconv.ParseUint(prev.restarts, 10, 64); err == nil {
		if c, err := strconv.ParseUint(cur.run.restarts, 10, 64); err == nil && c > p {
			return WatchFailed
		}
	}
	return WatchInactive
}

// fileReader reads a file like System.ReadFile.
type fileReader interface {
	ReadFile(path string) ([]byte, fs.FileInfo, error)
}

// dpkgActive reports whether the dpkg log, or its rotated predecessor, has an entry between from and to. A log that
// cannot be read has none.
func dpkgActive(sys fileReader, from, to time.Time) bool {
	for _, path := range []string{DpkgLog, DpkgLog + ".1"} {
		data, _, err := sys.ReadFile(path)
		if err != nil || data == nil {
			continue
		}
		if found, before := dpkgEntryWithin(data, from, to); found {
			return true
		} else if before {
			// The current log already reaches back past from: its predecessor is older still.
			return false
		}
	}
	return false
}

// dpkgEntryWithin scans a dpkg log from its end: found is an entry between from and to, before that the log has an
// entry older than from.
func dpkgEntryWithin(data []byte, from, to time.Time) (found, before bool) {
	for len(data) > 0 {
		i := bytes.LastIndexByte(bytes.TrimRight(data, "\n"), '\n')
		line := data[i+1:]
		data = data[:max(i, 0)]
		if len(line) < len(dpkgLogTime) {
			continue
		}
		t, err := time.ParseInLocation(dpkgLogTime, string(line[:len(dpkgLogTime)]), time.Local)
		switch {
		case err != nil:
			continue
		case t.Before(from):
			return false, true
		case !t.After(to):
			return true, false
		}
	}
	return false, false
}

// unitActionsSys is the part of System the record of own actions uses.
type unitActionsSys interface {
	fileReader
	WriteFileAtomic(path string, data []byte, mode fs.FileMode, uid, gid int) error
}

// UnitActions records Paddock's own stops and starts of protected units in UnitActionsRecord. A nil UnitActions
// records nothing and covers nothing. Writes are serialized within the process; the agent's and `paddockd updates
// run`'s writes for himmelblaud happen under the shield lock.
type UnitActions struct {
	Sys unitActionsSys
	// Now is the clock (nil: time.Now).
	Now func() time.Time

	mu sync.Mutex
}

// unitAction is one own action: unit may be stopped or started between From and Until.
type unitAction struct {
	Unit  string    `json:"unit"`
	From  time.Time `json:"from"`
	Until time.Time `json:"until"`
}

func (u *UnitActions) now() time.Time {
	if u.Now != nil {
		return u.Now()
	}
	return time.Now()
}

func (u *UnitActions) read() []unitAction {
	data, _, err := u.Sys.ReadFile(UnitActionsRecord)
	if err != nil || data == nil {
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			slog.Warn("reading the record of own unit actions failed", "error", err)
		}
		return nil
	}
	var list []unitAction
	if err := json.Unmarshal(data, &list); err != nil {
		slog.Warn("ignoring an unreadable record of own unit actions", "error", err)
		return nil
	}
	return list
}

// Record notes that Paddock may stop or start units between from and until. A record of the same unit and start is
// replaced, so that a hold first recorded up to its latest end is narrowed to its real end. A failed write is logged:
// the action then may be reported as a cycle, which is the safe side.
func (u *UnitActions) Record(units []string, from, until time.Time) {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	cutoff := u.now().Add(-unitActionsKeep)
	list := slices.DeleteFunc(u.read(), func(a unitAction) bool {
		return a.Until.Before(cutoff) || (slices.Contains(units, a.Unit) && a.From.Equal(from))
	})
	for _, unit := range units {
		list = append(list, unitAction{Unit: unit, From: from.UTC(), Until: until.UTC()})
	}
	list = list[max(len(list)-unitActionsMax, 0):]
	data, err := json.Marshal(list)
	if err == nil {
		err = u.Sys.WriteFileAtomic(UnitActionsRecord, data, 0o600, 0, 0)
	}
	if err != nil {
		slog.Error("recording an own unit action failed", "units", units, "error", err)
	}
}

// covers reports whether an own action on unit overlaps the time from to.
func (u *UnitActions) covers(unit string, from, to time.Time) bool {
	if u == nil {
		return false
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.ContainsFunc(u.read(), func(a unitAction) bool {
		return a.Unit == unit && !a.From.Add(-ownActionSlack).After(to) && !a.Until.Add(ownActionSlack).Before(from)
	})
}
