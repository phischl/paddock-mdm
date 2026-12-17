package reconcile

import (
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

	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// A protected unit that was stopped and started again between two passes is running at both passes, so its state
// alone does not show the stop (PDK-1399). systemd gives every start of a unit a new InvocationID and counts its
// automatic restarts in NRestarts; the agent compares both with the last pass (PDK-1400) and reports a change that
// none of these explains: Paddock's own stop or start of the unit (UnitActions), a package transaction it can be
// attributed to (needrestart's log, or a changed package shipping the unit's binary or a library it maps), or a hold
// of the shield in progress (NSSShield.Holds, checked by the login reconciler before it reads the unit). A cycle during
// package activity that is not attributable is still reported, with a reason of its own.

// UnitActionsRecord keeps Paddock's own stops and starts of protected units, so that the agent does not report them
// as a stop/start cycle. `paddockd updates run` writes it too, so it is a file and not memory.
const UnitActionsRecord = "/var/lib/paddock/state/unit-actions.json"

// UnitActionsLock serializes the writers of UnitActionsRecord across processes: the agent and `paddockd updates run`.
const UnitActionsLock = "/var/lib/paddock/state/unit-actions.lock"

// unitActionsLockWait bounds the wait for UnitActionsLock; a record written without it may lose another's.
const unitActionsLockWait = 10 * time.Second

// LoginRunsRecord and WatchRunsRecord keep the runs the login and the watch reconciler saw last, with the boot they
// belong to, so that the first pass after an agent restart compares the runs of the same boot (PDK-1400).
const (
	LoginRunsRecord = "/var/lib/paddock/state/login-runs.json"
	WatchRunsRecord = "/var/lib/paddock/state/watch-runs.json"
)

// BootID is the kernel's identifier of the running boot; a run of another boot is never compared.
const BootID = "/proc/sys/kernel/random/boot_id"

// DpkgLog is dpkg's log of package transactions; its rotated predecessor ends in ".1" (logrotate's delaycompress).
const DpkgLog = "/var/log/dpkg.log"

const (
	// unitActionsKeep is how long a record of an own action is kept: a pass after a suspend can look back hours.
	unitActionsKeep = 24 * time.Hour
	// unitActionsMax bounds the records; the oldest go first.
	unitActionsMax = 64
	// ownActionSlack widens an own action for the delay between the agent's clock reading and systemd's timestamp.
	ownActionSlack = 30 * time.Second
	// dpkgSlack is the distance from a dpkg log entry within which a cycle counts as during package activity:
	// needrestart restarts services after dpkg has finished.
	dpkgSlack = 2 * time.Minute
	// dpkgChangeSpan bounds how far before the cycle window a change in a contiguous run counts: no-op dpkg actions
	// chained by a local administrator could otherwise keep a run open and let an old upgrade excuse any later cycle.
	// An hour covers the long runs of a regular upgrade.
	dpkgChangeSpan = time.Hour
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

// unitStatus is what one `systemctl show` tells about a unit: its observed state (see watchState), its run, when it
// last entered the inactive and the active state (zero: never or unknown), and its process.
type unitStatus struct {
	state                string
	run                  unitRun
	stoppedAt, startedAt time.Time
	// mainPID and binaries are the main process and the ExecStart binaries, which tie a cycle to a package.
	mainPID  int
	binaries []string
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

// cycle returns the state and reason to report for cur, a running unit, against prev, its run on the last pass. Nothing
// ("") when either run is unknown, the run is the same, an own action of Paddock overlaps the cycle, or the cycle is
// attributable to a package transaction in its window (packageCause). A cycle during package activity that is not
// attributable is reported with protocol.TamperServiceCyclePackageActivity, every other one with
// protocol.TamperServiceCycle. The state is WatchFailed when systemd restarted the unit after it exited (NRestarts
// grew), WatchInactive for a stop and start.
func cycle(ctx context.Context, sys fileReader, actions *UnitActions, unit string, prev unitRun, cur unitStatus, now time.Time) (state, reason string) {
	if !prev.known() || !cur.run.known() || prev.same(cur.run) {
		return "", ""
	}
	from, to := prev.seen, now
	if cur.startedAt.After(prev.seen) {
		from, to = cur.startedAt, cur.startedAt
	}
	if cur.stoppedAt.After(prev.seen) && !cur.stoppedAt.After(to) {
		from = cur.stoppedAt
	}
	if actions.covers(unit, from, to) {
		slog.InfoContext(ctx, "protected unit restarted by Paddock", "unit", unit)
		return "", ""
	}
	reason = protocol.TamperServiceCycle
	if active, packages := dpkgChanges(sys, from.Add(-dpkgSlack), to.Add(dpkgSlack)); active {
		if cause := packageCause(sys, unit, cur, packages, from.Add(-dpkgSlack), to.Add(dpkgSlack)); cause != "" {
			slog.InfoContext(ctx, "protected unit restarted by a package transaction", "unit", unit, "cause", cause)
			return "", ""
		}
		reason = protocol.TamperServiceCyclePackageActivity
	}
	state = WatchInactive
	if p, err := strconv.ParseUint(prev.restarts, 10, 64); err == nil {
		if c, err := strconv.ParseUint(cur.run.restarts, 10, 64); err == nil && c > p {
			state = WatchFailed
		}
	}
	return state, reason
}

// fileReader reads a file like System.ReadFile.
type fileReader interface {
	ReadFile(path string) ([]byte, fs.FileInfo, error)
}

// dpkgChanges reports whether a contiguous dpkg run (entries of the dpkg log and its rotated predecessor no more than
// dpkgSlack apart) overlaps from to, and the packages (with architecture where dpkg names one) those runs changed:
// installed, upgraded to another version, removed or purged. A whole run counts, because needrestart restarts services
// after the last entry of a long run whose library upgrades lie far before, but only changes within dpkgChangeSpan
// before from. A reinstall (the same version) or a line
// that only configures or triggers changes nothing: it must not excuse a cycle. A log that cannot be read has none.
func dpkgChanges(sys fileReader, from, to time.Time) (active bool, packages []string) {
	var entries []dpkgEntry
	for _, path := range []string{DpkgLog + ".1", DpkgLog} {
		if data, _, err := sys.ReadFile(path); err == nil && data != nil {
			entries = append(entries, dpkgEntries(data)...)
		}
	}
	for i := 0; i < len(entries); {
		j := i + 1
		for j < len(entries) && entries[j].at.Sub(entries[j-1].at) <= dpkgSlack {
			j++
		}
		if run := entries[i:j]; !run[0].at.After(to) && !run[len(run)-1].at.Before(from) {
			active = true
			for _, e := range run {
				if e.changed != "" && !e.at.Before(from.Add(-dpkgChangeSpan)) && !slices.Contains(packages, e.changed) {
					packages = append(packages, e.changed)
				}
			}
		}
		i = j
	}
	return active, packages
}

// dpkgEntry is one line of the dpkg log: its time, and the package it changed ("" for none).
type dpkgEntry struct {
	at      time.Time
	changed string
}

// dpkgEntries parses a dpkg log in its order, skipping lines without a timestamp.
func dpkgEntries(data []byte) []dpkgEntry {
	var out []dpkgEntry
	for _, line := range strings.Split(string(data), "\n") {
		if len(line) < len(dpkgLogTime) {
			continue
		}
		t, err := time.ParseInLocation(dpkgLogTime, line[:len(dpkgLogTime)], time.Local)
		if err != nil {
			continue
		}
		// "<date> <time> install|upgrade|remove|purge <package> <old version> <new version>"; every other line
		// (startup, status, configure, trigproc, conffile) changes no package's files.
		e := dpkgEntry{at: t}
		if f := strings.Fields(line); len(f) >= 6 && slices.Contains([]string{"install", "upgrade", "remove", "purge"}, f[2]) && f[4] != f[5] {
			e.changed = f[3]
		}
		out = append(out, e)
	}
	return out
}

// needrestartLogs are the logs that keep the output of an apt run's hooks, needrestart's "systemctl restart <unit>"
// among it: apt's terminal log and that of unattended-upgrades. Both are sections from "Log started: <time>" to
// "Log ended: <time>".
var needrestartLogs = []string{"/var/log/apt/term.log", "/var/log/unattended-upgrades/unattended-upgrades-dpkg.log"}

// dpkgInfo is dpkg's database directory; <package>.list lists the files of an installed package.
const dpkgInfo = "/var/lib/dpkg/info/"

// packageCause names what attributes a cycle of unit between from and to to a package transaction that changed
// packages: needrestart's log naming the unit, or a package among packages that ships the unit's ExecStart binary or a
// file the new process maps (its libraries, read from /proc/<MainPID>/maps). "" is not attributable. The files are read
// when a cycle is classified, which is rare, so nothing is cached.
func packageCause(sys fileReader, unit string, cur unitStatus, packages []string, from, to time.Time) string {
	for _, path := range needrestartLogs {
		if data, _, err := sys.ReadFile(path); err == nil && data != nil && needrestartNames(data, unit, from, to) {
			return "needrestart"
		}
	}
	files := unitFiles(sys, cur)
	if len(files) == 0 {
		return ""
	}
	for _, pkg := range packages {
		name, _, _ := strings.Cut(pkg, ":")
		for _, list := range []string{dpkgInfo + pkg + ".list", dpkgInfo + name + ".list"} {
			data, _, err := sys.ReadFile(list)
			if err != nil || data == nil {
				continue
			}
			for _, line := range strings.Split(string(data), "\n") {
				if files[usrMerged(line)] {
					return "package " + name
				}
			}
			break
		}
	}
	return ""
}

// needrestartNames reports whether a section of an apt log that overlaps from to has a line "systemctl restart …"
// naming unit.
func needrestartNames(data []byte, unit string, from, to time.Time) bool {
	const started, ended, layout = "Log started: ", "Log ended: ", "2006-01-02  15:04:05"
	var begin time.Time
	named := false
	for _, line := range strings.Split(string(data), "\n") {
		switch {
		case strings.HasPrefix(line, started):
			begin, _ = time.ParseInLocation(layout, strings.TrimPrefix(line, started), time.Local)
			named = false
		case strings.HasPrefix(line, ended):
			end, err := time.ParseInLocation(layout, strings.TrimPrefix(line, ended), time.Local)
			if err == nil && named && !begin.IsZero() && !begin.After(to) && !end.Before(from) {
				return true
			}
			named = false
		case strings.Contains(line, "systemctl restart ") && slices.Contains(strings.Fields(line), unit):
			named = true
		}
	}
	return false
}

// unitFiles are the files of a running unit's process: the ExecStart binaries and the files /proc/<MainPID>/maps
// names, in usrMerged form.
func unitFiles(sys fileReader, cur unitStatus) map[string]bool {
	files := map[string]bool{}
	for _, p := range cur.binaries {
		files[usrMerged(p)] = true
	}
	if cur.mainPID > 0 {
		if data, _, err := sys.ReadFile("/proc/" + strconv.Itoa(cur.mainPID) + "/maps"); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				// address perms offset dev inode path; the path may contain spaces and end in " (deleted)".
				f := strings.SplitN(line, " ", 6)
				if len(f) < 6 {
					continue
				}
				if p := strings.TrimSuffix(strings.TrimSpace(f[5]), " (deleted)"); strings.HasPrefix(p, "/") {
					files[usrMerged(p)] = true
				}
			}
		}
	}
	return files
}

// usrMerged maps a path below /usr/bin, /usr/sbin and /usr/lib* to the path below / it equals on a merged-/usr system,
// because dpkg lists a file under the path its package ships while the process sees the other one.
func usrMerged(p string) string {
	for _, dir := range []string{"/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib32/", "/usr/lib64/", "/usr/libx32/"} {
		if rest, ok := strings.CutPrefix(p, dir); ok {
			return dir[len("/usr"):] + rest
		}
	}
	return p
}

// execPaths are the path= values of a systemd ExecStart property.
func execPaths(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ";") {
		if p, ok := strings.CutPrefix(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(part), "{")), "path="); ok && strings.HasPrefix(p, "/") {
			out = append(out, p)
		}
	}
	return out
}

// unitActionsSys is the part of System the record of own actions uses.
type unitActionsSys interface {
	fileReader
	WriteFileAtomic(path string, data []byte, mode fs.FileMode, uid, gid int) error
}

// UnitActions records Paddock's own stops and starts of protected units in UnitActionsRecord. A nil UnitActions
// records nothing and covers nothing. Writes are serialized within the process and, with LockFile, across processes.
type UnitActions struct {
	Sys unitActionsSys
	// Now is the clock (nil: time.Now).
	Now func() time.Time
	// LockFile is the device path of UnitActionsLock (root included); "" serializes within the process only, which
	// only unit tests do.
	LockFile string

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
	if u.LockFile != "" {
		f, err := lockFile(context.Background(), u.LockFile, time.After(unitActionsLockWait))
		if err != nil {
			slog.Warn("recording an own unit action without the lock", "error", err)
		} else {
			defer func() { _ = f.Close() }()
		}
	}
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

// UnitRuns keeps the run of each unit a reconciler saw last in a file, with the boot it belongs to. A nil UnitRuns
// keeps nothing. A run is written only when it changes; a failed write or read is logged and leaves the reconciler
// with its memory, which after an agent restart compares nothing (the safe side for a false report, not for a missed
// one).
type UnitRuns struct {
	Sys  unitActionsSys
	Path string

	mu     sync.Mutex
	loaded bool
	boot   string
	runs   map[string]storedRun
}

// storedRun is a unitRun as UnitRuns writes it.
type storedRun struct {
	Invocation string    `json:"invocation"`
	Restarts   string    `json:"restarts"`
	Seen       time.Time `json:"seen"`
}

type storedRuns struct {
	Boot string               `json:"boot"`
	Runs map[string]storedRun `json:"runs"`
}

// load reads the record once; a record of another boot, or no boot ID, keeps no run.
func (u *UnitRuns) load() {
	if u.loaded {
		return
	}
	u.loaded = true
	u.runs = map[string]storedRun{}
	boot, _, err := u.Sys.ReadFile(BootID)
	if err != nil || boot == nil {
		slog.Warn("boot ID unknown; runs before an agent restart are not compared", "error", err)
		return
	}
	u.boot = strings.TrimSpace(string(boot))
	data, _, err := u.Sys.ReadFile(u.Path)
	if err != nil || data == nil {
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			slog.Warn("reading the record of unit runs failed", "path", u.Path, "error", err)
		}
		return
	}
	var rec storedRuns
	if err := json.Unmarshal(data, &rec); err != nil {
		slog.Warn("ignoring an unreadable record of unit runs", "path", u.Path, "error", err)
		return
	}
	if rec.Boot == u.boot && rec.Runs != nil {
		u.runs = rec.Runs
	}
}

// get returns the run of unit kept for this boot; unknown when none is.
func (u *UnitRuns) get(unit string) unitRun {
	if u == nil {
		return unitRun{}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.load()
	r := u.runs[unit]
	return unitRun{invocation: r.Invocation, restarts: r.Restarts, seen: r.Seen}
}

// set keeps r as the run of unit; an unknown r drops it.
func (u *UnitRuns) set(unit string, r unitRun) {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.load()
	old, had := u.runs[unit]
	switch {
	case !r.known() && !had:
		return
	case !r.known():
		delete(u.runs, unit)
	case had && old.Invocation == r.invocation && old.Restarts == r.restarts:
		return
	default:
		u.runs[unit] = storedRun{Invocation: r.invocation, Restarts: r.restarts, Seen: r.seen.UTC()}
	}
	u.write()
}

// clear drops every run.
func (u *UnitRuns) clear() {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.load()
	if len(u.runs) == 0 {
		return
	}
	u.runs = map[string]storedRun{}
	u.write()
}

func (u *UnitRuns) write() {
	if u.boot == "" {
		return
	}
	data, err := json.Marshal(storedRuns{Boot: u.boot, Runs: u.runs})
	if err == nil {
		err = u.Sys.WriteFileAtomic(u.Path, data, 0o600, 0, 0)
	}
	if err != nil {
		slog.Error("recording the unit runs failed", "path", u.Path, "error", err)
	}
}
