package reconcile_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/reconcile"
	"github.com/phischl/paddock-mdm/agent/internal/reconcile/fakesys"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

func cycled(unit, state string) event {
	return event{protocol.EventTamperServiceStopped, `{"unit":"` + unit + `","state":"` + state + `","reason":"cycle"}`}
}

// dpkgLine is a line of the dpkg log at t, in the local time dpkg writes.
func dpkgLine(t time.Time, rest string) string {
	return t.Local().Format("2006-01-02 15:04:05") + " " + rest + "\n"
}

// cycleWatch is a watch of wazuh-agent.service, which systemd reports with its run, after the first pass.
func cycleWatch(t *testing.T) (*fakesys.System, *reconcile.Watch, *[]event, func() []event) {
	t.Helper()
	sys, w, events := watchFixture(t)
	sys.Units["wazuh-agent.service"].Invocation = "run1"
	r := watchResource(t, "wazuh-agent.service")
	pass := func() []event {
		t.Helper()
		applyWatch(t, w, r)
		return takeEvents(events)
	}
	if got := pass(); len(got) != 0 {
		t.Fatalf("first pass reported %v", got)
	}
	return sys, w, events, pass
}

// TestWatchReportsStopStartCycle (PDK-1400): a watched unit that was stopped and started again between two passes runs
// at both, and is reported once, with state inactive and reason cycle; Plan sees the new run so that a drift pass
// applies the section.
func TestWatchReportsStopStartCycle(t *testing.T) {
	ctx := context.Background()
	sys, w, _, pass := cycleWatch(t)
	r := watchResource(t, "wazuh-agent.service")
	if plan, err := w.Plan(ctx, r); err != nil || len(plan) != 0 {
		t.Fatalf("plan of an unchanged run %v (%v)", plan, err)
	}
	base := time.Now()
	sys.Units["wazuh-agent.service"].Cycle(base.Add(5*time.Second), base.Add(15*time.Second))
	if plan, err := w.Plan(ctx, r); err != nil || !slices.Equal(plan, []string{"observe wazuh-agent.service run"}) {
		t.Fatalf("plan after a cycle %v (%v)", plan, err)
	}
	if got := pass(); !slices.Equal(got, []event{cycled("wazuh-agent.service", reconcile.WatchInactive)}) {
		t.Fatalf("events of a cycle %v", got)
	}
	if got := pass(); len(got) != 0 {
		t.Fatalf("a cycle reported twice: %v", got)
	}
	if plan, err := w.Plan(ctx, r); err != nil || len(plan) != 0 {
		t.Fatalf("plan after the reported cycle %v (%v)", plan, err)
	}
	if calls := sys.TakeCalls(); len(calls) != 0 {
		t.Fatalf("the watch acted on a unit: %v", calls)
	}
}

// TestWatchReportsAutomaticRestart (PDK-1400): a unit that exited and was restarted by systemd between two passes
// (NRestarts grew) is reported as failed.
func TestWatchReportsAutomaticRestart(t *testing.T) {
	sys, _, _, pass := cycleWatch(t)
	u := sys.Units["wazuh-agent.service"]
	u.NRestarts++
	u.Invocation += "+"
	u.ActiveEnter = time.Now().Add(5 * time.Second)
	if got := pass(); !slices.Equal(got, []event{cycled("wazuh-agent.service", reconcile.WatchFailed)}) {
		t.Fatalf("events of an automatic restart %v", got)
	}
}

// TestCycleNeedsABaseline (PDK-1400): the first pass after the agent starts knows no earlier run and reports nothing,
// and a unit without an InvocationID is never compared.
func TestCycleNeedsABaseline(t *testing.T) {
	sys, w, events := watchFixture(t)
	u := sys.Units["wazuh-agent.service"]
	u.Invocation = "run1"
	u.Cycle(time.Now().Add(-time.Minute), time.Now().Add(-30*time.Second))
	r := watchResource(t, "wazuh-agent.service", "falcon-sensor.service")
	applyWatch(t, w, r)
	sys.Units["falcon-sensor.service"].Active = false
	sys.Units["falcon-sensor.service"].Active = true
	applyWatch(t, w, r)
	if got := takeEvents(events); len(got) != 0 {
		t.Fatalf("reported without a baseline: %v", got)
	}
}

// TestCycleDuringAPackageTransaction (PDK-1400): a cycle near an entry of the dpkg log, also of the rotated log, is a
// package upgrade (the package's own restart or needrestart's) and not reported; a log entry far from the cycle does
// not explain it.
func TestCycleDuringAPackageTransaction(t *testing.T) {
	base := time.Now()
	for _, tc := range []struct {
		name      string
		log, old  string
		wantEvent bool
	}{
		{name: "during the transaction", log: dpkgLine(base.Add(-time.Hour), "startup archives unpack") +
			dpkgLine(base.Add(8*time.Second), "status installed wazuh-agent:amd64 4.9.1-1")},
		{name: "needrestart after the transaction", log: dpkgLine(base.Add(-90*time.Second), "status installed libssl3t64:amd64 3.0.13-0ubuntu3.5")},
		{name: "rotated log", log: dpkgLine(base.Add(time.Hour), "garbled future entry"),
			old: dpkgLine(base.Add(-time.Hour), "startup") + dpkgLine(base.Add(10*time.Second), "configure wazuh-agent:amd64")},
		{name: "unrelated transaction", log: dpkgLine(base.Add(-time.Hour), "status installed vim:amd64 2:9.1"), wantEvent: true},
		{name: "unreadable log", log: "not a dpkg log\n", wantEvent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sys, _, _, pass := cycleWatch(t)
			sys.Files[reconcile.DpkgLog] = &fakesys.File{Data: []byte(tc.log), Mode: 0o644}
			if tc.old != "" {
				sys.Files[reconcile.DpkgLog+".1"] = &fakesys.File{Data: []byte(tc.old), Mode: 0o644}
			}
			sys.Units["wazuh-agent.service"].Cycle(base.Add(5*time.Second), base.Add(15*time.Second))
			got := pass()
			if tc.wantEvent != (len(got) == 1) || len(got) > 1 {
				t.Fatalf("events %v, want an event: %v", got, tc.wantEvent)
			}
		})
	}
}

// TestCycleByPaddockItself (PDK-1400): a cycle within a recorded own action of Paddock, also one recorded by another
// process such as `paddockd updates run`, is not reported; a record of another unit or another time does not explain
// it.
func TestCycleByPaddockItself(t *testing.T) {
	base := time.Now()
	for _, tc := range []struct {
		name        string
		unit        string
		from, until time.Time
		wantEvent   bool
	}{
		{name: "own restart", unit: "wazuh-agent.service", from: base.Add(4 * time.Second), until: base.Add(16 * time.Second)},
		{name: "another unit", unit: "falcon-sensor.service", from: base.Add(4 * time.Second), until: base.Add(16 * time.Second), wantEvent: true},
		{name: "an earlier action", unit: "wazuh-agent.service", from: base.Add(-time.Hour), until: base.Add(-50 * time.Minute), wantEvent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sys, w, _, pass := cycleWatch(t)
			w.Actions = &reconcile.UnitActions{Sys: sys}
			(&reconcile.UnitActions{Sys: sys}).Record([]string{tc.unit}, tc.from, tc.until)
			sys.Units["wazuh-agent.service"].Cycle(base.Add(5*time.Second), base.Add(15*time.Second))
			if got := pass(); tc.wantEvent != (len(got) == 1) || len(got) > 1 {
				t.Fatalf("events %v, want an event: %v", got, tc.wantEvent)
			}
		})
	}
}

// TestUnitActionsRecord (PDK-1400): a record of the same unit and start replaces the earlier one, records older than a
// day go, and a failed write records nothing but does not fail.
func TestUnitActionsRecord(t *testing.T) {
	sys := fakesys.New()
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	a := &reconcile.UnitActions{Sys: sys, Now: func() time.Time { return now }}
	a.Record([]string{"x.service"}, now.Add(-48*time.Hour), now.Add(-47*time.Hour))
	a.Record([]string{"x.service", "y.service"}, now, now.Add(12*time.Minute))
	a.Record([]string{"x.service", "y.service"}, now, now.Add(time.Minute))
	got := string(sys.Files[reconcile.UnitActionsRecord].Data)
	want := `[{"unit":"x.service","from":"2026-12-16T12:00:00Z","until":"2026-12-16T12:01:00Z"},` +
		`{"unit":"y.service","from":"2026-12-16T12:00:00Z","until":"2026-12-16T12:01:00Z"}]`
	if got != want {
		t.Fatalf("record %s, want %s", got, want)
	}
	sys.FailWrite = reconcile.UnitActionsRecord
	a.Record([]string{"z.service"}, now, now)
	if string(sys.Files[reconcile.UnitActionsRecord].Data) != want {
		t.Fatalf("a failed write changed the record")
	}
	var nilActions *reconcile.UnitActions
	nilActions.Record([]string{"x.service"}, now, now)
}

// loginCycleFixture is a device with Himmelblau installed and himmelblaud reporting its run, after a first pass, with
// the record of own actions and the shield wired as in the agent.
func loginCycleFixture(t *testing.T) (*fakesys.System, *reconcile.Login, *[]event) {
	t.Helper()
	sys, l, events := loginFixture(t)
	ctx := context.Background()
	if res := l.Apply(ctx, loginResource(t, loginSpec())); res.Status != reconcile.Changed {
		t.Fatalf("install %+v", res)
	}
	actions := &reconcile.UnitActions{Sys: sys}
	l.Actions = actions
	l.Shield = &reconcile.NSSShield{Sys: sys, Events: l.Events, Actions: actions}
	sys.FlatpakScript = map[string]fakesys.OutputReply{shieldTimerLine: {}}
	sys.Units["himmelblaud.service"].Invocation = "run1"
	l.Apply(ctx, loginResource(t, loginSpec()))
	if got := takeEvents(events); slices.ContainsFunc(got, func(e event) bool { return e.typ == protocol.EventTamperServiceStopped }) {
		t.Fatalf("first pass reported %v", got)
	}
	sys.TakeCalls()
	return sys, l, events
}

func tamperEvents(evs []event) []event {
	return slices.DeleteFunc(evs, func(e event) bool { return e.typ != protocol.EventTamperServiceStopped })
}

// TestLoginReportsDaemonStopStartCycle (PDK-1400, the manual `systemctl stop himmelblaud; sleep 10; systemctl start
// himmelblaud`): reported once in the next pass, as a run that changed, and the daemon is not touched.
func TestLoginReportsDaemonStopStartCycle(t *testing.T) {
	sys, l, events := loginCycleFixture(t)
	ctx := context.Background()
	r := loginResource(t, loginSpec())
	base := time.Now()
	sys.Units["himmelblaud.service"].Cycle(base.Add(5*time.Second), base.Add(15*time.Second))
	if changes, err := l.Plan(ctx, r); err != nil || !slices.Equal(changes, []string{"observe himmelblaud.service run"}) {
		t.Fatalf("Plan after a cycle %v (%v)", changes, err)
	}
	for range 2 {
		if res := l.Apply(ctx, r); res.Status != reconcile.OK {
			t.Fatalf("Apply %+v", res)
		}
	}
	if got := tamperEvents(takeEvents(events)); !slices.Equal(got, []event{cycled("himmelblaud.service", reconcile.WatchInactive)}) {
		t.Fatalf("events %v, want one cycle", got)
	}
	if calls := sys.TakeCalls(); slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "systemctl") }) {
		t.Fatalf("the agent acted on a cycle: %v", calls)
	}
	if changes, _ := l.Plan(ctx, r); len(changes) != 0 {
		t.Fatalf("Plan after the reported cycle %v", changes)
	}
}

// TestLoginOwnRestartIsNoCycle (PDK-1400): the agent's restart of himmelblaud after a configuration change is recorded
// and not reported.
func TestLoginOwnRestartIsNoCycle(t *testing.T) {
	sys, l, events := loginCycleFixture(t)
	ctx := context.Background()
	s := loginSpec()
	// A local edit of the configuration is reverted with a restart.
	sys.Files[reconcile.HimmelblauConf].Data = []byte("[global]\npam_allow_groups = everyone\n")
	res := l.Apply(ctx, loginResource(t, s))
	if calls := sys.TakeCalls(); !slices.Contains(calls, "systemctl restart himmelblaud.service") {
		t.Fatalf("no restart: %+v %v", res, calls)
	}
	l.Apply(ctx, loginResource(t, s))
	if got := tamperEvents(takeEvents(events)); len(got) != 0 {
		t.Fatalf("own restart reported: %v", got)
	}
}

// TestLoginShieldHoldIsNoCycle (PDK-1400): a hold of the shield that ended between two passes, its marker gone, is
// recorded and not reported; without the record the same stop and start is a cycle.
func TestLoginShieldHoldIsNoCycle(t *testing.T) {
	for _, recorded := range []bool{true, false} {
		sys, l, events := loginCycleFixture(t)
		ctx := context.Background()
		if !recorded {
			l.Shield.Actions = nil
		}
		if _, _, err := l.Shield.Run(ctx, "apt-get install", func() (string, int, error) { return "", 0, nil }); err != nil {
			t.Fatal(err)
		}
		if sys.Files[reconcile.NSSShieldMarker] != nil || sys.Units["himmelblaud.service"].Invocation == "run1" {
			t.Fatalf("hold not finished or the daemon not restarted")
		}
		l.Apply(ctx, loginResource(t, loginSpec()))
		if got := tamperEvents(takeEvents(events)); recorded != (len(got) == 0) {
			t.Fatalf("recorded %v: events %v", recorded, got)
		}
	}
}

// TestLoginReportedStopIsNoCycle: a stop reported as such is not reported again as a cycle when the daemon runs again.
func TestLoginReportedStopIsNoCycle(t *testing.T) {
	sys, l, events := loginCycleFixture(t)
	ctx := context.Background()
	r := loginResource(t, loginSpec())
	sys.Units["himmelblaud.service"].Active = false
	l.Apply(ctx, r)
	sys.Units["himmelblaud.service"].Cycle(time.Now(), time.Now().Add(time.Second))
	l.Apply(ctx, r)
	if got := tamperEvents(takeEvents(events)); !slices.Equal(got, []event{{protocol.EventTamperServiceStopped, `{"unit":"himmelblaud.service","state":"inactive"}`}}) {
		t.Fatalf("events %v, want the stop only", got)
	}
}
