package reboot

import (
	"context"
	"encoding/json"
	"errors"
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
