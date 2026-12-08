package reboot

import (
	"context"
	"encoding/json"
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

// deferDevice is a device with an enforced restart one day after the flag, ticked until the 1-hour warning.
func deferDevice(t *testing.T) (*device, *Manager, time.Time) {
	t.Helper()
	d := newDevice(t, enforce(1))
	m := d.manager()
	target := monday.Add(24 * time.Hour)
	d.now = target.Add(-time.Hour)
	m.Tick(context.Background())
	return d, m, target
}

func TestDeferWithinTheDayBeforeTheTarget(t *testing.T) {
	d, m, target := deferDevice(t)
	if v := m.View(); v.State != StateScheduled || !v.CanDefer || v.MaxDeferrals != 2 || v.DeferralHours != 24 || v.DueAt == nil {
		t.Fatalf("view %+v", v)
	}
	v, err := m.Defer(context.Background())
	if err != nil || v.DeferralsUsed != 1 || v.DueAt == nil || !v.DueAt.Equal(target.Add(24*time.Hour)) || v.State != StateScheduled {
		t.Fatalf("Defer = %+v, %v", v, err)
	}
	st := d.state()
	if st.DeferralsUsed != 1 || !st.DeferredUntil.Equal(target.Add(24*time.Hour)) || st.FinalWarnedAt != nil || len(st.Warned.Levels) != 0 {
		t.Fatalf("state %+v", st)
	}
	var deferred []event
	for _, e := range d.events {
		if e.typ == protocol.EventRebootDeferred {
			deferred = append(deferred, e)
		}
	}
	if len(deferred) != 1 || deferred[0].data != (Deferred{DeferralsUsed: 1, MaxDeferrals: 2}) {
		t.Fatalf("events %+v", d.events)
	}
	raw, _ := json.Marshal(deferred[0].data)
	for _, key := range []string{"uid", "user"} {
		if strings.Contains(string(raw), key) {
			t.Errorf("the event names %s: %s", key, raw)
		}
	}
	d.run(m, target.Add(23*time.Hour), time.Minute)
	if len(d.calls) != 0 {
		t.Fatalf("restarted during the deferral: %q", d.calls)
	}
}

// TestDeferAfterTheTargetPassed: the device was off past its target; the warning shown after the resume allows a
// deferral from now on (decision 15).
func TestDeferAfterTheTargetPassed(t *testing.T) {
	d := newDevice(t, enforce(1))
	m := d.manager()
	target := monday.Add(24 * time.Hour)
	d.now = target.Add(3 * time.Hour)
	m.Tick(context.Background())
	if len(d.warnings()) == 0 {
		t.Fatal("no warning after the resume")
	}
	v, err := m.Defer(context.Background())
	if err != nil || v.DueAt == nil || !v.DueAt.Equal(d.now.Add(24*time.Hour)) {
		t.Fatalf("Defer = %+v, %v", v, err)
	}
	d.run(m, d.now.Add(23*time.Hour), time.Minute)
	if len(d.calls) != 0 {
		t.Fatalf("restarted during the deferral: %q", d.calls)
	}
}

func TestDeferWithoutWarningMoreThanADayAway(t *testing.T) {
	d := newDevice(t, enforce(3))
	m := d.manager()
	m.Tick(context.Background())
	if _, err := m.Defer(context.Background()); !errors.Is(err, ErrNotScheduled) {
		t.Fatalf("Defer = %v", err)
	}
	if v := m.View(); v.CanDefer || v.State == StateNone {
		t.Fatalf("view %+v", v)
	}
	if len(d.events) != 0 || d.state().DeferralsUsed != 0 {
		t.Fatalf("events %+v", d.events)
	}
}

func TestDeferRefusals(t *testing.T) {
	t.Run("nothing pending", func(t *testing.T) {
		d := newDevice(t, enforce(1))
		d.flag = false
		m := d.manager()
		m.Tick(context.Background())
		if _, err := m.Defer(context.Background()); !errors.Is(err, ErrNotScheduled) {
			t.Fatalf("Defer = %v", err)
		}
		if v := m.View(); v.State != StateNone {
			t.Fatalf("view %+v", v)
		}
	})
	t.Run("mode notify", func(t *testing.T) {
		d := newDevice(t, &bundle.Reboot{Mode: bundle.RebootModeNotify, DeadlineDays: 1, MaxDeferrals: 2, DeferralHours: 24})
		m := d.manager()
		d.now = monday.Add(23 * time.Hour)
		m.Tick(context.Background())
		if _, err := m.Defer(context.Background()); !errors.Is(err, ErrNotScheduled) {
			t.Fatalf("Defer = %v", err)
		}
	})
	t.Run("without a reboot section", func(t *testing.T) {
		d := newDevice(t, nil)
		m := d.manager()
		m.Tick(context.Background())
		if _, err := m.Defer(context.Background()); !errors.Is(err, ErrNotScheduled) {
			t.Fatalf("Defer = %v", err)
		}
		if v := m.View(); v.State != StateNone || len(d.events) != 0 {
			t.Fatalf("view %+v, events %+v", v, d.events)
		}
	})
	t.Run("report only", func(t *testing.T) {
		d, m, _ := deferDevice(t)
		d.reportOnly = true
		if _, err := m.Defer(context.Background()); !errors.Is(err, ErrNotScheduled) {
			t.Fatalf("Defer = %v", err)
		}
	})
	t.Run("restart requested", func(t *testing.T) {
		d, m, target := deferDevice(t)
		d.run(m, target.Add(5*time.Minute), time.Minute)
		if len(d.calls) != 1 {
			t.Fatalf("calls %q", d.calls)
		}
		if _, err := m.Defer(context.Background()); !errors.Is(err, ErrNotScheduled) {
			t.Fatalf("Defer = %v", err)
		}
	})
}

func TestDeferLimit(t *testing.T) {
	d, m, _ := deferDevice(t)
	for i := 1; i <= 2; i++ {
		if v, err := m.Defer(context.Background()); err != nil || v.DeferralsUsed != i {
			t.Fatalf("Defer %d = %+v, %v", i, v, err)
		}
		d.now = d.now.Add(24*time.Hour - 30*time.Minute)
		m.Tick(context.Background())
	}
	v := m.View()
	if v.CanDefer || v.DeferralsUsed != 2 {
		t.Fatalf("view %+v", v)
	}
	before := d.state()
	if _, err := m.Defer(context.Background()); !errors.Is(err, ErrNoDeferralsLeft) {
		t.Fatalf("Defer = %v", err)
	}
	if after := d.state(); after.DeferralsUsed != before.DeferralsUsed || !after.DeferredUntil.Equal(before.DeferredUntil) {
		t.Fatalf("a refused deferral changed the state: %+v", after)
	}
}

func TestDeferFromTheNotification(t *testing.T) {
	d, m, target := deferDevice(t)
	if len(d.later) == 0 || d.labels[len(d.labels)-1] != "Later" {
		t.Fatalf("the warning has no button: %v", d.labels)
	}
	d.later[len(d.later)-1]()
	if st := d.state(); st.DeferralsUsed != 1 || !st.DeferredUntil.Equal(target.Add(24*time.Hour)) {
		t.Fatalf("state %+v", st)
	}
	d.later[len(d.later)-1]()
	if st := d.state(); st.DeferralsUsed != 1 {
		t.Fatalf("a stale button deferred again: %+v", st)
	}
	_ = m
}

func TestNoButtonWithoutDeferralsLeft(t *testing.T) {
	d := newDevice(t, &bundle.Reboot{Mode: bundle.RebootModeEnforce, DeadlineDays: 1, MaxDeferrals: 0, DeferralHours: 24})
	m := d.manager()
	d.now = monday.Add(23 * time.Hour)
	m.Tick(context.Background())
	if len(d.warnings()) == 0 || len(d.later) != 0 {
		t.Fatalf("warnings %d, buttons %d", len(d.warnings()), len(d.later))
	}
	if _, err := m.Defer(context.Background()); !errors.Is(err, ErrNoDeferralsLeft) {
		t.Fatalf("Defer = %v", err)
	}
}

func TestGermanLaterLabel(t *testing.T) {
	if texts("de").laterLabel != "Später" || texts("en").laterLabel != "Later" {
		t.Fatal("labels")
	}
}

// TestDeferSaveFailsChangesNothing: a deferral that cannot be recorded leaves the counter, the moment, the warnings
// and the events as they were.
func TestDeferSaveFailsChangesNothing(t *testing.T) {
	d, m, _ := deferDevice(t)
	before := d.state()
	dir := filepath.Dir(d.path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if f, err := os.CreateTemp(dir, "probe"); err == nil {
		_ = f.Close()
		t.Skip("the state directory stays writable (running as root)")
	}
	if _, err := m.Defer(context.Background()); err == nil || errors.Is(err, ErrNotScheduled) || errors.Is(err, ErrNoDeferralsLeft) {
		t.Fatalf("Defer = %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	after := d.state()
	if after.DeferralsUsed != 0 || !after.DeferredUntil.Equal(before.DeferredUntil) || len(after.Warned.Levels) != len(before.Warned.Levels) {
		t.Fatalf("state changed: %+v", after)
	}
	for _, e := range d.events {
		if e.typ == protocol.EventRebootDeferred {
			t.Fatal("an event for a deferral that was not recorded")
		}
	}
	if v := m.View(); v.DeferralsUsed != 0 || !v.CanDefer {
		t.Fatalf("view %+v", v)
	}
}

// TestDeferDueAtFollowsTheWindow: the deferred moment is moved to the next opening of the window.
func TestDeferDueAtFollowsTheWindow(t *testing.T) {
	window := bundle.SoftwareWindow{Days: []int{1}, StartMinute: 120, DurationMinutes: 60, Timezone: "UTC"}
	d := newDevice(t, enforce(7, window))
	d.pendingFor(monday.Add(-7 * 24 * time.Hour))
	d.now = monday.Add(time.Hour)
	m := d.manager()
	m.Tick(context.Background())
	v, err := m.Defer(context.Background())
	want := monday.Add(7*24*time.Hour + 2*time.Hour)
	if err != nil || v.DueAt == nil || !v.DueAt.Equal(want) {
		t.Fatalf("Defer = %+v, %v; want due %v", v, err, want)
	}
}

// TestNotificationFallsBackWithoutAction: a notify-send that does not know --action fails the button variant; the
// warning is then shown without a button and counts as shown.
func TestNotificationFallsBackWithoutAction(t *testing.T) {
	d := newDevice(t, enforce(1))
	m := d.manager()
	m.c.NotifyLater = func(context.Context, int, string, string, string, func()) bool { return false }
	d.now = monday.Add(23 * time.Hour)
	m.Tick(context.Background())
	if len(d.warnings()) != 1 {
		t.Fatalf("warnings %d", len(d.warnings()))
	}
	d.run(m, monday.Add(24*time.Hour-14*time.Minute), time.Minute)
	if st := d.state(); st.FinalWarnedAt == nil || !slices.Contains(st.FinalWarnedUIDs, 1000) {
		t.Fatalf("the final warning did not count as shown: %+v", st)
	}
	d.run(m, monday.Add(24*time.Hour+time.Minute), time.Minute)
	if len(d.calls) != 1 {
		t.Fatalf("calls %q", d.calls)
	}
}

// TestOldButtonsCannotSpendMoreDeferrals: a button is bound to the target of its warning; after one deferral the
// buttons of earlier warnings are void, while the socket still defers.
func TestOldButtonsCannotSpendMoreDeferrals(t *testing.T) {
	d := newDevice(t, enforce(1))
	m := d.manager()
	target := monday.Add(24 * time.Hour)
	d.now = target.Add(-23 * time.Hour)
	m.Tick(context.Background())
	d.now = target.Add(-time.Hour)
	m.Tick(context.Background())
	if len(d.later) < 2 {
		t.Fatalf("buttons %d", len(d.later))
	}
	d.later[0]()
	if st := d.state(); st.DeferralsUsed != 1 {
		t.Fatalf("first button: %+v", st)
	}
	d.later[1]()
	if st := d.state(); st.DeferralsUsed != 1 {
		t.Fatalf("an old button spent a second deferral: %+v", st)
	}
	d.now = target.Add(time.Hour)
	m.Tick(context.Background())
	if _, err := m.Defer(context.Background()); err != nil {
		t.Fatalf("the socket deferral: %v", err)
	}
}
