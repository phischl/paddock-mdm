package reboot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// monday is Monday, 7 December 2026, 00:00 UTC.
var monday = time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)

type notice struct {
	uid     int
	summary string
	body    string
}

type event struct {
	typ  string
	data any
}

// device is the fake clock and device of the manager.
type device struct {
	t      *testing.T
	path   string
	now    time.Time
	flag   bool
	policy *bundle.Reboot
	// bootClock is the wall-clock moment of the boot, so the uptime advances with now; uptime, when set, is a fixed
	// uptime instead. uptimeErr fails every uptime read.
	bootClock time.Time
	uptime    time.Duration
	uptimeErr error
	boot      string
	// unreached are UIDs whose sessions a notification does not reach; sessErr fails every session listing.
	unreached  []int
	sessErr    error
	reportOnly bool
	sysErr     error
	blocked    string
	inhib      []Inhibitor
	inhibErr   error
	exit       int
	uids       []int
	notices    []notice
	// later are the callbacks of the Later button of each warning shown with one, labels its texts.
	later  []func()
	labels []string
	events []event
	calls  [][]string
	callAt []time.Time
	// atCall is the persisted state and the number of events at each systemctl call.
	atCall       []State
	eventsAtCall []int
}

func newDevice(t *testing.T, policy *bundle.Reboot) *device {
	t.Helper()
	d := &device{t: t, path: filepath.Join(t.TempDir(), "state", "reboot.json"), now: monday, flag: true, policy: policy,
		bootClock: monday.Add(-30 * 24 * time.Hour), boot: "boot-1", uids: []int{1000}}
	d.pendingFor(monday)
	return d
}

func (d *device) manager() *Manager {
	m := New(Config{
		Path:   d.path,
		Flag:   func() bool { return d.flag },
		Policy: func() *bundle.Reboot { return d.policy },
		Now:    func() time.Time { return d.now },
		Uptime: func() (time.Duration, string, error) {
			if d.uptimeErr != nil {
				return 0, "", d.uptimeErr
			}
			if d.uptime != 0 {
				return d.uptime, d.boot, nil
			}
			return d.now.Sub(d.bootClock), d.boot, nil
		},
		ReportOnly: func() bool { return d.reportOnly },
		Blocked: func(context.Context) string {
			return d.blocked
		},
		Inhibitors: func(context.Context) ([]Inhibitor, error) { return d.inhib, d.inhibErr },
		Systemctl: func(_ context.Context, args ...string) (string, int, error) {
			d.calls = append(d.calls, args)
			d.callAt = append(d.callAt, d.now)
			st, err := load(d.path)
			if err != nil {
				d.t.Fatal(err)
			}
			d.atCall = append(d.atCall, st)
			d.eventsAtCall = append(d.eventsAtCall, len(d.events))
			return "", d.exit, d.sysErr
		},
		Sessions: func(context.Context) ([]int, error) { return d.uids, d.sessErr },
		Notify: func(_ context.Context, uid int, summary, body string) bool {
			d.notices = append(d.notices, notice{uid, summary, body})
			return !slices.Contains(d.unreached, uid)
		},
		NotifyLater: func(_ context.Context, uid int, summary, body, label string, onLater func()) bool {
			d.notices = append(d.notices, notice{uid, summary, body})
			d.later, d.labels = append(d.later, onLater), append(d.labels, label)
			return !slices.Contains(d.unreached, uid)
		},
		Language: func() string { return "en" },
		Location: time.UTC,
		Emit:     func(typ string, data any) { d.events = append(d.events, event{typ, data}) },
	})
	m.Start(context.Background())
	return m
}

// run ticks every step from the current time until end (inclusive) and returns the last status.
func (d *device) run(m *Manager, end time.Time, step time.Duration) *protocol.RebootStatus {
	var s *protocol.RebootStatus
	for ; !d.now.After(end); d.now = d.now.Add(step) {
		s = m.Tick(context.Background())
	}
	d.now = end
	return s
}

func (d *device) warnings() []notice {
	var w []notice
	for _, n := range d.notices {
		if n.summary == "Paddock: restart scheduled" {
			w = append(w, n)
		}
	}
	return w
}

func (d *device) state() State {
	st, err := load(d.path)
	if err != nil {
		d.t.Fatal(err)
	}
	return st
}

func enforce(deadlineDays int, windows ...bundle.SoftwareWindow) *bundle.Reboot {
	return &bundle.Reboot{Mode: bundle.RebootModeEnforce, NotifyAfterDays: 0, DeadlineDays: deadlineDays, MaxDeferrals: 2,
		DeferralHours: 24, Windows: windows}
}

// pendingFor starts the device with the flag first seen at since.
func (d *device) pendingFor(since time.Time) {
	if err := save(d.path, State{PendingSince: since}); err != nil {
		d.t.Fatal(err)
	}
}

func (d *device) assertNoForbiddenArgs() {
	d.t.Helper()
	for _, c := range d.calls {
		for _, a := range c {
			if a == "--force" || a == "-f" || a == "-i" || a == "--check-inhibitors=yes" {
				d.t.Fatalf("forbidden argument in %q", c)
			}
		}
	}
}

// TestNotifyOncePerSessionPerDay: mode notify, flag present for two days, notify_after_days 1 → one notice per
// session in each 24 hours from the first day on, never a restart (decision 7).
func TestNotifyOncePerSessionPerDay(t *testing.T) {
	d := newDevice(t, &bundle.Reboot{Mode: bundle.RebootModeNotify, NotifyAfterDays: 1, DeadlineDays: 7, DeferralHours: 24})
	d.uids = []int{1000, 811622788}
	m := d.manager()
	s := d.run(m, monday.Add(23*time.Hour+50*time.Minute), 10*time.Minute)
	if len(d.notices) != 0 || s.State != StatePending {
		t.Fatalf("notices before notify_after_days: %+v, state %q", d.notices, s.State)
	}
	s = d.run(m, monday.Add(47*time.Hour+50*time.Minute), 10*time.Minute)
	if len(d.notices) != 2 || d.notices[0].uid != 1000 || d.notices[1].uid != 811622788 || s.State != StateNotified {
		t.Fatalf("first day: notices %+v, state %q", d.notices, s.State)
	}
	if d.notices[0].summary != "Paddock: restart needed" || !strings.Contains(d.notices[0].body, "restart this device") {
		t.Fatalf("notice text %+v", d.notices[0])
	}
	d.run(m, monday.Add(48*time.Hour), 10*time.Minute)
	if len(d.notices) != 4 {
		t.Fatalf("second day: notices %+v", d.notices)
	}
	if len(d.calls) != 0 || s.DueAt != nil || len(d.events) != 0 {
		t.Fatalf("mode notify: calls %q, due %v, events %+v", d.calls, s.DueAt, d.events)
	}
	if st := d.state(); len(st.LastNotified) != 2 || !st.PendingSince.Equal(monday) {
		t.Fatalf("persisted %+v", st)
	}
}

// TestNotifyPersistsAcrossRestart: an agent restart does not repeat a notice within 24 hours.
func TestNotifyPersistsAcrossRestart(t *testing.T) {
	d := newDevice(t, &bundle.Reboot{Mode: bundle.RebootModeNotify, NotifyAfterDays: 0, DeadlineDays: 7, DeferralHours: 24})
	d.manager().Tick(context.Background())
	d.now = d.now.Add(time.Hour)
	d.manager().Tick(context.Background())
	if len(d.notices) != 1 {
		t.Fatalf("notices %+v", d.notices)
	}
}

// TestEnforceRestartsInWindow: the target moves to the window, the three warnings come before it, and the restart
// is one `systemctl reboot --check-inhibitors=no` inside the window with restart_boot_id written before and no
// event spooled (decisions 8, 8a and 11).
func TestEnforceRestartsInWindow(t *testing.T) {
	window := bundle.SoftwareWindow{Days: []int{1}, StartMinute: 120, DurationMinutes: 60, Timezone: "UTC"}
	d := newDevice(t, enforce(7, window))
	d.pendingFor(monday.Add(-7 * 24 * time.Hour))
	d.now = monday.Add(-time.Hour)
	m := d.manager()
	s := d.run(m, monday.Add(2*time.Hour-5*time.Minute), 5*time.Minute)
	if len(d.calls) != 0 {
		t.Fatalf("restart before the window: %q", d.calls)
	}
	target := monday.Add(2 * time.Hour)
	if s.State != StateScheduled || s.DueAt == nil || !s.DueAt.Equal(target) {
		t.Fatalf("status %+v", s)
	}
	if w := d.warnings(); len(w) != 3 || !strings.Contains(w[0].body, "2026-12-07 02:00") || w[0].uid != 1000 ||
		!strings.Contains(w[0].body, "postpone 2 more time(s)") {
		t.Fatalf("warnings %+v", w)
	}
	s = d.run(m, monday.Add(2*time.Hour+10*time.Minute), 5*time.Minute)
	if len(d.calls) != 1 || !slices.Equal(d.calls[0], []string{"reboot", "--check-inhibitors=no"}) || !d.callAt[0].Equal(target) {
		t.Fatalf("calls %q at %v", d.calls, d.callAt)
	}
	d.assertNoForbiddenArgs()
	at := d.atCall[0]
	if at.RestartBootID != "boot-1" || at.RestartRequestedAt == nil || !at.RestartRequestedAt.Equal(target) || d.eventsAtCall[0] != 0 {
		t.Fatalf("state at the call %+v, events before it %d", at, d.eventsAtCall[0])
	}
	if len(d.events) != 0 || s.State != StateScheduled {
		t.Fatalf("events %+v, status %+v", d.events, s)
	}
}

// TestEnforceWindowClosed: the target passed and a final warning was shown 20 minutes ago, but the window is closed:
// no restart; the target moves to the next opening.
func TestEnforceWindowClosed(t *testing.T) {
	window := bundle.SoftwareWindow{Days: []int{2}, StartMinute: 120, DurationMinutes: 60, Timezone: "UTC"}
	d := newDevice(t, enforce(1, window))
	d.now = monday.Add(12 * time.Hour)
	final := d.now.Add(-20 * time.Minute)
	if err := save(d.path, State{PendingSince: monday.Add(-48 * time.Hour), FinalWarnedAt: &final,
		Warned: Warned{Target: monday.Add(-24 * time.Hour), Levels: Levels}}); err != nil {
		t.Fatal(err)
	}
	m := d.manager()
	s := m.Tick(context.Background())
	if len(d.calls) != 0 {
		t.Fatalf("restart outside the window: %q", d.calls)
	}
	if want := monday.Add(26 * time.Hour); s.DueAt == nil || !s.DueAt.Equal(want) {
		t.Fatalf("due %v, want the next opening %v", s.DueAt, want)
	}
}

// TestEnforceResumeAfterTarget: a device asleep from target − 2h to target + 3h shows exactly one 15-minute warning
// at once and restarts no earlier than 15 minutes later (decision 8 step 1).
func TestEnforceResumeAfterTarget(t *testing.T) {
	d := newDevice(t, enforce(1))
	target := monday.Add(24 * time.Hour)
	d.now = target.Add(-2 * time.Hour)
	m := d.manager()
	m.Tick(context.Background())
	if w := d.warnings(); len(w) != 1 || !strings.Contains(w[0].body, "2026-12-08 00:00") {
		t.Fatalf("24-hour warning: %+v", w)
	}
	d.now = target.Add(3 * time.Hour)
	s := m.Tick(context.Background())
	resumed := d.now
	if w := d.warnings(); len(w) != 2 || !strings.Contains(w[1].body, "2026-12-08 03:15") {
		t.Fatalf("after the resume: %+v", w)
	}
	if s.DueAt == nil || !s.DueAt.Equal(resumed.Add(FinalWarning)) {
		t.Fatalf("due %v", s.DueAt)
	}
	d.run(m, resumed.Add(14*time.Minute), time.Minute)
	if len(d.calls) != 0 || len(d.warnings()) != 2 {
		t.Fatalf("within 15 minutes: calls %q, warnings %d", d.calls, len(d.warnings()))
	}
	d.run(m, resumed.Add(15*time.Minute), time.Minute)
	if len(d.calls) != 1 || !d.callAt[0].Equal(resumed.Add(FinalWarning)) {
		t.Fatalf("calls %q at %v", d.calls, d.callAt)
	}
}

// TestEnforceStaleFinalWarning: a jump of more than 60 minutes after the final warning shows it again before any
// restart (decision 8 step 2).
func TestEnforceStaleFinalWarning(t *testing.T) {
	d := newDevice(t, enforce(1))
	target := monday.Add(24 * time.Hour)
	d.now = target.Add(-10 * time.Minute)
	m := d.manager()
	m.Tick(context.Background())
	if len(d.warnings()) != 1 {
		t.Fatalf("collapsed warnings %+v", d.warnings())
	}
	d.now = d.now.Add(61 * time.Minute)
	m.Tick(context.Background())
	if len(d.calls) != 0 || len(d.warnings()) != 2 {
		t.Fatalf("after the jump: calls %q, warnings %d", d.calls, len(d.warnings()))
	}
	shown := d.now
	d.run(m, shown.Add(FinalWarning), time.Minute)
	if len(d.calls) != 1 || !d.callAt[0].Equal(shown.Add(FinalWarning)) {
		t.Fatalf("calls %q at %v", d.calls, d.callAt)
	}
}

// TestInhibitorFilter: block and block-weak with shutdown hold the restart off; delay, sleep only and idle only do
// not (decision 8a).
func TestInhibitorFilter(t *testing.T) {
	for _, tc := range []struct {
		inh    Inhibitor
		blocks bool
	}{
		{Inhibitor{What: "shutdown", Mode: "block"}, true},
		{Inhibitor{What: "sleep:shutdown:idle", Mode: "block-weak"}, true},
		{Inhibitor{What: "shutdown", Mode: "delay"}, false},
		{Inhibitor{What: "sleep", Mode: "block"}, false},
		{Inhibitor{What: "idle", Mode: "block"}, false},
		{Inhibitor{What: "handle-power-key:shutdownish", Mode: "block"}, false},
	} {
		d := newDevice(t, enforce(1))
		d.now = monday.Add(25 * time.Hour)
		d.inhib = []Inhibitor{tc.inh}
		m := d.manager()
		d.run(m, d.now.Add(FinalWarning), time.Minute)
		if got := len(d.calls) == 0; got != tc.blocks {
			t.Fatalf("%+v: blocked %v", tc.inh, got)
		}
		if tc.blocks {
			if st := d.state(); st.InhibitedSince == nil || st.InhibitReason != ReasonInhibited {
				t.Fatalf("%+v: state %+v", tc.inh, st)
			}
		}
	}
}

// TestInhibitorListFails: a failed D-Bus call prevents the restart without counting as inhibited (state blocked).
func TestInhibitorListFails(t *testing.T) {
	d := newDevice(t, enforce(1))
	d.now = monday.Add(25 * time.Hour)
	d.inhibErr = errors.New("no system bus")
	m := d.manager()
	s := d.run(m, d.now.Add(FinalWarning), time.Minute)
	if len(d.calls) != 0 || s.State != StateBlocked || d.state().InhibitedSince != nil || len(d.events) != 0 {
		t.Fatalf("calls %q, status %+v, events %+v", d.calls, s, d.events)
	}
}

// TestBlockConditions: each condition of decision 9 alone holds the restart off and emits no event; the uptime
// guard is the manager's own.
func TestBlockConditions(t *testing.T) {
	for name, set := range map[string]func(d *device){
		"agent condition": func(d *device) { d.blocked = "disk_conversion" },
		"uptime":          func(d *device) { d.uptime = 9 * time.Minute },
	} {
		d := newDevice(t, enforce(1))
		d.now = monday.Add(25 * time.Hour)
		set(d)
		m := d.manager()
		s := d.run(m, d.now.Add(time.Hour), time.Minute)
		if len(d.calls) != 0 || len(d.events) != 0 || s.State != StateBlocked || d.state().InhibitedSince != nil {
			t.Fatalf("%s: calls %q, events %+v, status %+v", name, d.calls, d.events, s)
		}
	}
}

// TestInhibitedGiveUp: a blocking inhibitor is retried every 15 minutes; after 24 hours reboot.failed{inhibited}
// and a new restart moment a day later (decision 10).
func TestInhibitedGiveUp(t *testing.T) {
	d := newDevice(t, enforce(1))
	d.now = monday.Add(25 * time.Hour)
	d.inhib = []Inhibitor{{What: "shutdown", Who: "backup", Mode: "block"}}
	attempts := 0
	m := d.manager()
	m.c.Inhibitors = func(context.Context) ([]Inhibitor, error) { attempts++; return d.inhib, nil }
	first := d.now.Add(FinalWarning)
	d.run(m, first.Add(GiveUpAfter-time.Minute), time.Minute)
	// Every 15 minutes, with the hourly re-shown final warning adding its 15 minutes once an hour.
	if len(d.events) != 0 || attempts < 70 || attempts > 96 {
		t.Fatalf("before 24 hours: events %+v, attempts %d", d.events, attempts)
	}
	d.run(m, first.Add(GiveUpAfter+30*time.Minute), time.Minute)
	if len(d.events) != 1 || d.events[0].typ != protocol.EventRebootFailed || d.events[0].data != (Failed{Reason: ReasonInhibited}) {
		t.Fatalf("events %+v", d.events)
	}
	st := d.state()
	if st.InhibitedSince != nil || st.DeferredUntil.IsZero() || st.DeferralsUsed != 0 || len(d.calls) != 0 {
		t.Fatalf("after the give-up: %+v, calls %q", st, d.calls)
	}
	if want := first.Add(GiveUpAfter).Add(GiveUpAfter); st.DeferredUntil.Sub(want).Abs() > 30*time.Minute {
		t.Fatalf("deferred until %v, want about %v", st.DeferredUntil, want)
	}
}

// TestCommandFailedGiveUp: a non-zero exit of systemctl clears the request, retries after 15 minutes and gives up
// after 24 hours with reason command_failed.
func TestCommandFailedGiveUp(t *testing.T) {
	d := newDevice(t, enforce(1))
	d.now = monday.Add(25 * time.Hour)
	d.exit = 1
	m := d.manager()
	first := d.now.Add(FinalWarning)
	d.run(m, first.Add(time.Hour), time.Minute)
	if len(d.calls) < 2 {
		t.Fatalf("calls %d", len(d.calls))
	}
	for i := 1; i < len(d.callAt); i++ {
		if d.callAt[i].Sub(d.callAt[i-1]) < RetryInterval {
			t.Fatalf("retry after %v", d.callAt[i].Sub(d.callAt[i-1]))
		}
	}
	if st := d.state(); st.RestartBootID != "" || st.RestartRequestedAt != nil || st.InhibitReason != ReasonCommandFailed {
		t.Fatalf("state after a failed call %+v", st)
	}
	d.run(m, first.Add(GiveUpAfter+30*time.Minute), time.Minute)
	if len(d.events) != 1 || d.events[0].data != (Failed{Reason: ReasonCommandFailed}) {
		t.Fatalf("events %+v", d.events)
	}
	d.assertNoForbiddenArgs()
}

// TestPerformedAtNextStart: a start in a new boot reports reboot.performed once with the state's values; a start in
// the same boot clears the request without an event (decision 11).
func TestPerformedAtNextStart(t *testing.T) {
	requested := monday
	for _, tc := range []struct {
		boot   string
		policy *bundle.Reboot
		events int
	}{
		{"boot-2", enforce(1), 1},
		{"boot-1", enforce(1), 0},
		{"boot-2", nil, 0},
	} {
		d := newDevice(t, tc.policy)
		d.boot = tc.boot
		if err := save(d.path, State{PendingSince: monday.Add(-72 * time.Hour), DeferralsUsed: 2, RestartBootID: "boot-1",
			RestartRequestedAt: &requested}); err != nil {
			t.Fatal(err)
		}
		d.manager()
		if len(d.events) != tc.events {
			t.Fatalf("%+v: events %+v", tc, d.events)
		}
		if tc.events == 1 && (d.events[0].typ != protocol.EventRebootPerformed ||
			d.events[0].data != (Performed{PendingSince: monday.Add(-72 * time.Hour), DeferralsUsed: 2})) {
			t.Fatalf("event %+v", d.events[0])
		}
		if st := d.state(); st.RestartBootID != "" || st.RestartRequestedAt != nil {
			t.Fatalf("%+v: state %+v", tc, st)
		}
	}
}

// TestPerformedThenFlagGone: after the restart the flag is gone; the event is spooled first, then the state goes.
func TestPerformedThenFlagGone(t *testing.T) {
	d := newDevice(t, enforce(1))
	d.boot, d.flag = "boot-2", false
	if err := save(d.path, State{PendingSince: monday, RestartBootID: "boot-1"}); err != nil {
		t.Fatal(err)
	}
	m := d.manager()
	if s := m.Tick(context.Background()); s != nil || len(d.events) != 1 {
		t.Fatalf("status %+v, events %+v", s, d.events)
	}
	if _, err := os.Stat(d.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state file: %v", err)
	}
}

// TestFlagGoneClearsState: without the flag the state file goes and health carries no reboot object.
func TestFlagGoneClearsState(t *testing.T) {
	d := newDevice(t, enforce(1))
	m := d.manager()
	if s := m.Tick(context.Background()); s == nil || !s.PendingSince.Equal(monday) {
		t.Fatalf("status %+v", s)
	}
	d.flag = false
	d.now = d.now.Add(time.Minute)
	if s := m.Tick(context.Background()); s != nil {
		t.Fatalf("status %+v", s)
	}
	if _, err := os.Stat(d.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state file: %v", err)
	}
	d.flag = true
	d.now = d.now.Add(time.Minute)
	if s := m.Tick(context.Background()); !s.PendingSince.Equal(d.now) {
		t.Fatalf("a new pending restart starts now: %+v", s)
	}
}

// TestWithoutRebootSection: only pending_since is tracked; no notice, no warning, no restart, no event (default
// off, decision 6).
func TestWithoutRebootSection(t *testing.T) {
	for _, policy := range []*bundle.Reboot{nil, {Mode: bundle.RebootModeOff}} {
		d := newDevice(t, policy)
		d.pendingFor(monday.Add(-30 * 24 * time.Hour))
		m := d.manager()
		s := d.run(m, monday.Add(2*time.Hour), time.Minute)
		if len(d.notices) != 0 || len(d.calls) != 0 || len(d.events) != 0 || s.State != StatePending || s.DueAt != nil ||
			!s.PendingSince.Equal(monday.Add(-30*24*time.Hour)) {
			t.Fatalf("%+v: notices %+v, calls %q, events %+v, status %+v", policy, d.notices, d.calls, d.events, s)
		}
	}
}

// TestNoRestartWithoutSystemctl: a manager without the device's systemctl never restarts.
func TestNoRestartWithoutSystemctl(t *testing.T) {
	d := newDevice(t, enforce(1))
	d.now = monday.Add(25 * time.Hour)
	m := d.manager()
	m.c.Systemctl = nil
	if s := d.run(m, d.now.Add(time.Hour), time.Minute); s.State != StateBlocked {
		t.Fatalf("status %+v", s)
	}
}

// TestRequestedRestartWaits: after an accepted systemctl reboot the manager neither calls again nor warns while the
// shutdown runs; a restart that did not happen within 15 minutes counts as a failed command.
func TestRequestedRestartWaits(t *testing.T) {
	d := newDevice(t, enforce(1))
	d.now = monday.Add(25 * time.Hour)
	m := d.manager()
	d.run(m, d.now.Add(FinalWarning+RequestTimeout-time.Minute), time.Minute)
	if len(d.calls) != 1 {
		t.Fatalf("calls %q", d.calls)
	}
	d.run(m, d.now.Add(2*time.Minute), time.Minute)
	if st := d.state(); st.InhibitReason != ReasonCommandFailed || st.RestartBootID != "" {
		t.Fatalf("state %+v", st)
	}
}

// TestTarget: the restart target with and without windows (decision 8).
func TestTarget(t *testing.T) {
	mon2 := bundle.SoftwareWindow{Days: []int{1}, StartMinute: 120, DurationMinutes: 60, Timezone: "UTC"}
	daily := bundle.SoftwareWindow{Days: []int{1, 2, 3, 4, 5, 6, 7}, StartMinute: 22 * 60, DurationMinutes: 360, Timezone: "UTC"}
	h := func(n float64) time.Time { return monday.Add(time.Duration(n * float64(time.Hour))) }
	for _, tc := range []struct {
		name      string
		base, now time.Time
		windows   []bundle.SoftwareWindow
		want      time.Time
	}{
		{"no windows", h(5), h(1), nil, h(5)},
		{"base inside a window", h(2.5), h(1), []bundle.SoftwareWindow{mon2}, h(2.5)},
		{"base before the window", h(1), h(0), []bundle.SoftwareWindow{mon2}, h(2)},
		{"base after the window", h(4), h(0), []bundle.SoftwareWindow{mon2}, h(2 + 7*24)},
		{"passed, outside", h(1), h(1.5), []bundle.SoftwareWindow{mon2}, h(2)},
		{"passed, inside its opening", h(1), h(2.5), []bundle.SoftwareWindow{mon2}, h(2)},
		{"passed, inside base's opening", h(2.2), h(2.5), []bundle.SoftwareWindow{mon2}, h(2.2)},
		{"window over midnight", h(1), h(3), []bundle.SoftwareWindow{daily}, h(1)},
		{"earliest of two", h(5), h(0), []bundle.SoftwareWindow{daily, mon2}, h(22)},
	} {
		if got := Target(tc.base, tc.now, tc.windows); !got.Equal(tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestGermanTexts: the German catalog without deferrals left drops the deferral sentence.
func TestGermanTexts(t *testing.T) {
	c := texts("de")
	if c.noticeSummary != "Paddock: Neustart erforderlich" || strings.Contains(c.warningBody(monday, 0), "verschieben") ||
		!strings.Contains(c.warningBody(monday, 1), "1-mal") {
		t.Fatalf("catalog %+v", c)
	}
	if strings.Contains(texts("en").warningBody(monday, 0), "postpone") {
		t.Fatal("English text offers a deferral with none left")
	}
}

// TestUserSignsInAfterFinalWarning: the final warning reached nobody (only the login screen was up); a user who signs
// in before the restart moment gets it again and the restart waits 15 minutes more (review 1, B1).
func TestUserSignsInAfterFinalWarning(t *testing.T) {
	d := newDevice(t, enforce(1))
	d.now = monday.Add(25 * time.Hour)
	d.uids = nil
	m := d.manager()
	m.Tick(context.Background())
	if len(d.warnings()) != 0 {
		t.Fatalf("warnings without a session %+v", d.warnings())
	}
	d.uids = []int{1000}
	d.run(m, monday.Add(25*time.Hour+FinalWarning), time.Minute)
	shown := d.now
	if w := d.warnings(); len(w) != 1 || w[0].uid != 1000 || len(d.calls) != 0 {
		t.Fatalf("warnings %+v, calls %q", w, d.calls)
	}
	d.run(m, shown.Add(FinalWarning-time.Minute), time.Minute)
	if len(d.calls) != 0 {
		t.Fatalf("restart within 15 minutes of the warning the user saw: %v", d.callAt)
	}
	d.run(m, shown.Add(FinalWarning), time.Minute)
	if len(d.calls) != 1 {
		t.Fatalf("calls %q", d.calls)
	}
}

// TestWarningReachedNobody: while a session exists that no warning reaches, the device does not restart.
func TestWarningReachedNobody(t *testing.T) {
	d := newDevice(t, enforce(1))
	d.now = monday.Add(25 * time.Hour)
	d.unreached = []int{1000}
	m := d.manager()
	s := d.run(m, d.now.Add(3*time.Hour), time.Minute)
	if len(d.calls) != 0 || len(d.warnings()) < 2 || s.State != StateScheduled {
		t.Fatalf("calls %q, warnings %d, status %+v", d.calls, len(d.warnings()), s)
	}
}

// TestNoSessionRestarts: an unattended device (no session) restarts at its restart moment.
func TestNoSessionRestarts(t *testing.T) {
	d := newDevice(t, enforce(1))
	d.now = monday.Add(25 * time.Hour)
	d.uids = nil
	m := d.manager()
	d.run(m, d.now.Add(FinalWarning), time.Minute)
	if len(d.calls) != 1 {
		t.Fatalf("calls %q", d.calls)
	}
}

// TestSessionListFailsHolds: a session list that fails at the restart moment holds the restart (fail safe).
func TestSessionListFailsHolds(t *testing.T) {
	d := newDevice(t, enforce(1))
	d.now = monday.Add(25 * time.Hour)
	m := d.manager()
	m.Tick(context.Background())
	d.sessErr = errors.New("loginctl failed")
	s := d.run(m, d.now.Add(time.Hour), time.Minute)
	if len(d.calls) != 0 || s.State != StateBlocked {
		t.Fatalf("calls %q, status %+v", d.calls, s)
	}
}

// TestClockStepAfterFinalWarning: a forward step of the wall clock does not shorten the 15 minutes after the final
// warning; boot time counts too (review 1, m3).
func TestClockStepAfterFinalWarning(t *testing.T) {
	d := newDevice(t, enforce(1))
	d.now = monday.Add(25 * time.Hour)
	m := d.manager()
	m.Tick(context.Background())
	shown := d.now
	d.now = d.now.Add(40 * time.Minute)
	d.bootClock = d.bootClock.Add(39 * time.Minute)
	m.Tick(context.Background())
	if len(d.calls) != 0 {
		t.Fatal("restart one minute of boot time after the warning")
	}
	d.run(m, shown.Add(40*time.Minute+14*time.Minute), time.Minute)
	if len(d.calls) != 1 || len(d.warnings()) != 1 {
		t.Fatalf("calls %v, warnings %d", d.callAt, len(d.warnings()))
	}
}

// TestReportOnlyNoWarnings: a report-only bundle under enforce neither warns of a restart nor restarts (review 1, m4).
func TestReportOnlyNoWarnings(t *testing.T) {
	d := newDevice(t, enforce(1))
	d.now = monday.Add(25 * time.Hour)
	d.reportOnly = true
	m := d.manager()
	s := d.run(m, d.now.Add(3*time.Hour), time.Minute)
	if len(d.warnings()) != 0 || len(d.calls) != 0 || s.State != StateBlocked {
		t.Fatalf("warnings %+v, calls %q, status %+v", d.warnings(), d.calls, s)
	}
}

// TestNewBootStartsAfresh: after reboot.performed a flag present again is a new pending restart from now, with no
// warning and no restart carried over (review 1, M1).
func TestNewBootStartsAfresh(t *testing.T) {
	d := newDevice(t, enforce(7))
	d.now = monday.Add(10 * 24 * time.Hour)
	final := d.now.Add(-time.Hour)
	since := d.now.Add(-time.Hour)
	if err := save(d.path, State{PendingSince: monday, RestartBootID: "boot-1", FinalWarnedAt: &final, InhibitedSince: &since,
		Warned: Warned{Target: monday.Add(7 * 24 * time.Hour), Levels: Levels}}); err != nil {
		t.Fatal(err)
	}
	d.boot = "boot-2"
	m := d.manager()
	s := d.run(m, d.now.Add(time.Hour), time.Minute)
	if len(d.events) != 1 || len(d.warnings()) != 0 || len(d.calls) != 0 || !s.PendingSince.Equal(monday.Add(10*24*time.Hour)) {
		t.Fatalf("events %+v, warnings %+v, calls %q, status %+v", d.events, d.warnings(), d.calls, s)
	}
	if st := d.state(); st.InhibitedSince != nil || st.FinalWarnedAt != nil {
		t.Fatalf("state carried over %+v", st)
	}
}

// TestSystemctlKilledKeepsRequest: a systemctl call that did not finish (stopped by the shutdown) keeps the request,
// so the next start in a new boot reports reboot.performed (review 1, m1).
func TestSystemctlKilledKeepsRequest(t *testing.T) {
	d := newDevice(t, enforce(1))
	d.now = monday.Add(25 * time.Hour)
	d.sysErr = errors.New("signal: terminated")
	m := d.manager()
	d.run(m, d.now.Add(FinalWarning), time.Minute)
	if st := d.state(); len(d.calls) != 1 || st.RestartBootID != "boot-1" || st.InhibitedSince != nil {
		t.Fatalf("calls %q, state %+v", d.calls, st)
	}
	d.boot = "boot-2"
	d.manager()
	if len(d.events) != 1 || d.events[0].typ != protocol.EventRebootPerformed {
		t.Fatalf("events %+v", d.events)
	}
}

// TestUptimeErrorAtStartKeepsRequest: an unreadable boot ID at start keeps the request, also when the flag is gone,
// and the next tick that reads it reports reboot.performed (review 1, m2).
func TestUptimeErrorAtStartKeepsRequest(t *testing.T) {
	d := newDevice(t, enforce(1))
	if err := save(d.path, State{PendingSince: monday, RestartBootID: "boot-1"}); err != nil {
		t.Fatal(err)
	}
	d.boot, d.flag, d.uptimeErr = "boot-2", false, errors.New("no /proc")
	m := d.manager()
	m.Tick(context.Background())
	if st := d.state(); st.RestartBootID != "boot-1" || len(d.events) != 0 {
		t.Fatalf("state %+v, events %+v", st, d.events)
	}
	d.uptimeErr = nil
	m.Tick(context.Background())
	if len(d.events) != 1 || d.events[0].typ != protocol.EventRebootPerformed {
		t.Fatalf("events %+v", d.events)
	}
	if _, err := os.Stat(d.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state file: %v", err)
	}
}

// TestCorruptStateNoRestart: a corrupt state file starts afresh: a new pending time and no restart (review 1, m5).
func TestCorruptStateNoRestart(t *testing.T) {
	d := newDevice(t, enforce(1))
	if err := os.WriteFile(d.path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.now = monday.Add(25 * time.Hour)
	m := d.manager()
	s := d.run(m, d.now.Add(2*time.Hour), time.Minute)
	if len(d.calls) != 0 || !s.PendingSince.Equal(monday.Add(25*time.Hour)) {
		t.Fatalf("calls %q, status %+v", d.calls, s)
	}
}

// TestUptimeErrorAtRestartMoment: an unreadable uptime at the restart moment holds the restart (review 1, m5).
func TestUptimeErrorAtRestartMoment(t *testing.T) {
	d := newDevice(t, enforce(1))
	d.now = monday.Add(25 * time.Hour)
	m := d.manager()
	m.Tick(context.Background())
	d.uptimeErr = errors.New("no /proc")
	s := d.run(m, d.now.Add(time.Hour), time.Minute)
	if len(d.calls) != 0 || s.State != StateBlocked {
		t.Fatalf("calls %q, status %+v", d.calls, s)
	}
}
