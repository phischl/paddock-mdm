package apply_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/apply"
	"github.com/phischl/paddock-mdm/agent/internal/reconcile"
	"github.com/phischl/paddock-mdm/agent/internal/reconcile/fakesys"
	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/policy"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// triggerBundle is a bundle of file resources with triggers (path → triggers; the content is the path plus tag).
func triggerBundle(t *testing.T, version int64, tag string, files map[string][]string, extra ...bundle.Resource) *bundle.Bundle {
	t.Helper()
	rs := slices.Clone(extra)
	for p, ts := range files {
		r, err := bundle.FileResource(bundle.FileSpec{Path: p, Mode: "0644", Owner: "root", Group: "root", Content: p + tag, Triggers: ts})
		if err != nil {
			t.Fatal(err)
		}
		rs = append(rs, r)
	}
	bundle.SortResources(rs)
	return &bundle.Bundle{SchemaVersion: 1, BundleVersion: version, Resources: rs}
}

// trig is an applier on a fake system with a fake clock and its managed.json.
type trig struct {
	sys  *fakesys.System
	a    *apply.Applier
	path string
	now  time.Time
}

func newTrig(t *testing.T) *trig {
	t.Helper()
	tr := &trig{sys: fakesys.New(), path: filepath.Join(t.TempDir(), "managed.json"), now: time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)}
	for _, u := range []string{"a.service", "b.service", "c.service"} {
		tr.sys.Units[u] = &fakesys.Unit{State: "enabled", Active: true}
	}
	tr.restart(t)
	return tr
}

// restart replaces the applier with one that loads managed.json, as an agent restart does.
func (tr *trig) restart(t *testing.T) {
	t.Helper()
	m, err := reconcile.LoadManaged(tr.path)
	if err != nil {
		t.Fatal(err)
	}
	tr.a = apply.New(tr.sys, m, nil).WithClock(func() time.Time { return tr.now })
}

// managed is managed.json as persisted.
func (tr *trig) managed(t *testing.T) *reconcile.Managed {
	t.Helper()
	m, err := reconcile.LoadManaged(tr.path)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// clean fails unless managed.json holds no pending trigger, removal record or retry entry.
func (tr *trig) clean(t *testing.T) {
	t.Helper()
	if m := tr.managed(t); len(m.PendingTriggers) != 0 || len(m.Removed) != 0 || len(m.Retry) != 0 {
		t.Fatalf("managed.json not clean: pending %v, removed %v, retry %v", m.PendingTriggers, m.Removed, m.Retry)
	}
}

// drift is a drift pass that only runs the due triggers.
func (tr *trig) drift(ctx context.Context, b *bundle.Bundle) apply.Report {
	return tr.a.ApplyResources(ctx, b, nil)
}

// commands are the calls of a pass other than file writes and removals.
func commands(calls []string) []string {
	return slices.DeleteFunc(calls, func(c string) bool { return strings.HasPrefix(c, "write ") || strings.HasPrefix(c, "remove ") })
}

func outcome(rep apply.Report, id string) (protocol.BundleAppliedResource, int) {
	var out protocol.BundleAppliedResource
	n := 0
	for _, r := range rep.Resources {
		if r.ID == id {
			out = r
			n++
		}
	}
	return out, n
}

// TestTriggerRunsOncePerChange: two changed files naming dconf_update run it once; unchanged files run nothing.
func TestTriggerRunsOncePerChange(t *testing.T) {
	ctx := context.Background()
	tr := newTrig(t)
	files := map[string][]string{"/etc/dconf/db/local.d/10-a": {"dconf_update"}, "/etc/dconf/db/local.d/10-b": {"dconf_update"}}
	if rep := tr.a.Apply(ctx, triggerBundle(t, 1, "", files)); len(rep.Errors) != 0 {
		t.Fatalf("report %+v", rep)
	}
	if got := commands(tr.sys.TakeCalls()); !slices.Equal(got, []string{"dconf update"}) {
		t.Fatalf("calls %v", got)
	}
	tr.a.Apply(ctx, triggerBundle(t, 2, "", files))
	if got := tr.sys.TakeCalls(); len(got) != 0 {
		t.Fatalf("unchanged files ran %v", got)
	}
	tr.clean(t)
}

// TestTriggerOrder: plan M22 decision 10 — all five kinds in one pass, a unit with reload and restart restarted only,
// and the pass between the file resources and the units.
func TestTriggerOrder(t *testing.T) {
	ctx := context.Background()
	tr := newTrig(t)
	unit, err := bundle.UnitResource(bundle.UnitSpec{Unit: "a.service", Enabled: true, Active: true})
	if err != nil {
		t.Fatal(err)
	}
	tr.a.Apply(ctx, triggerBundle(t, 1, "", map[string][]string{
		"/etc/one.conf":   {"restart_unit:c.service", "reload_unit:b.service", "dconf_update"},
		"/etc/two.conf":   {"reload_unit:c.service", "update_ca_certificates", "restart_unit:a.service"},
		"/etc/three.conf": {"systemd_daemon_reload", "reload_unit:a.service"},
	}, unit))
	want := []string{
		"systemctl daemon-reload", "update-ca-certificates", "dconf update", "systemctl reload b.service",
		"systemctl try-restart a.service", "systemctl try-restart c.service",
	}
	if got := commands(tr.sys.TakeCalls()); !slices.Equal(got, want) {
		t.Fatalf("calls %v\nwant  %v", got, want)
	}
}

// TestTriggerFailureBackoffAndRetry: a failing trigger marks every file naming it failed and stays pending; a drift
// pass runs it only after its backoff (5 min, then 10 min), and its success reports the files as drift corrected
// (plan M22 decisions 12, 75 and 77).
func TestTriggerFailureBackoffAndRetry(t *testing.T) {
	ctx := context.Background()
	tr := newTrig(t)
	b := triggerBundle(t, 1, "", map[string][]string{
		"/etc/a.conf": {"restart_unit:a.service"}, "/etc/b.conf": {"restart_unit:a.service", "dconf_update"},
		"/etc/c.conf": {"dconf_update"},
	})
	tr.sys.FailCmd = "systemctl try-restart a.service"
	rep := tr.a.Apply(ctx, b)
	for _, id := range []string{"file:/etc/a.conf", "file:/etc/b.conf"} {
		if r, _ := outcome(rep, id); r.Status != protocol.ResourceFailed || r.Message != "trigger_failed: restart_unit:a.service" {
			t.Errorf("%s: %+v", id, r)
		}
	}
	if r, _ := outcome(rep, "file:/etc/c.conf"); r.Status != protocol.ResourceApplied {
		t.Errorf("c: %+v", r)
	}
	if len(rep.Errors) != 2 || rep.Changed != 3 {
		t.Fatalf("report %+v", rep)
	}
	m := tr.managed(t)
	if !slices.Equal(m.PendingTriggers, []string{"restart_unit:a.service"}) || m.Retry["restart_unit:a.service"].Failures != 1 ||
		!m.Retry["restart_unit:a.service"].NextAttempt.Equal(tr.now.Add(5*time.Minute)) {
		t.Fatalf("pending %v, retry %+v", m.PendingTriggers, m.Retry)
	}
	tr.sys.TakeCalls()

	if ids := apply.Drifted(tr.a.Plan(ctx, b)); len(ids) != 0 || tr.a.TriggersDue() {
		t.Fatalf("nothing drifted (%v) and the trigger backs off", ids)
	}
	tr.drift(ctx, b)
	if calls := tr.sys.TakeCalls(); len(calls) != 0 {
		t.Fatalf("a drift pass within the backoff ran %v", calls)
	}
	tr.now = tr.now.Add(5 * time.Minute)
	if !tr.a.TriggersDue() {
		t.Fatal("due after the backoff")
	}
	tr.drift(ctx, b)
	if calls := tr.sys.TakeCalls(); !slices.Equal(calls, []string{"systemctl try-restart a.service"}) {
		t.Fatalf("retry ran %v", calls)
	}
	if r := tr.managed(t).Retry["restart_unit:a.service"]; r.Failures != 2 || !r.NextAttempt.Equal(tr.now.Add(10*time.Minute)) {
		t.Fatalf("second backoff %+v", r)
	}
	tr.now = tr.now.Add(10 * time.Minute)
	tr.sys.FailCmd = ""
	rep = tr.drift(ctx, b)
	if calls := tr.sys.TakeCalls(); !slices.Equal(calls, []string{"systemctl try-restart a.service"}) || len(rep.Errors) != 0 {
		t.Fatalf("calls %v, report %+v", calls, rep)
	}
	if !slices.Equal(rep.ChangedIDs, []string{"file:/etc/a.conf", "file:/etc/b.conf"}) {
		t.Fatalf("drift corrected %v", rep.ChangedIDs)
	}
	tr.clean(t)
	tr.drift(ctx, b)
	if calls := tr.sys.TakeCalls(); len(calls) != 0 {
		t.Fatalf("a finished trigger ran again: %v", calls)
	}
}

// TestPendingTriggerSurvivesRestart: an agent stopped after the triggers and a removal record were persisted and
// before they ran runs them at its next pass, a drift pass included, from managed.json alone; a pending trigger the
// policy refuses is dropped and never run (plan M22 decision 74, §8 item 7).
func TestPendingTriggerSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	tr := newTrig(t)
	b := triggerBundle(t, 1, "", map[string][]string{"/etc/b.conf": {"restart_unit:b.service"}})
	tr.a.Apply(ctx, b)
	tr.sys.TakeCalls()
	m := tr.managed(t)
	// restart_unit:gdm.service stands for a managed.json changed outside the agent: the policy refuses it.
	if _, err := m.AddPending([]string{"restart_unit:b.service", "restart_unit:gdm.service"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddRemoval("/etc/gone.conf", []string{"dconf_update"}); err != nil {
		t.Fatal(err)
	}
	tr.restart(t)
	if !tr.a.TriggersDue() {
		t.Fatal("pending triggers not loaded")
	}
	tr.drift(ctx, b)
	if calls := tr.sys.TakeCalls(); !slices.Equal(calls, []string{"dconf update", "systemctl try-restart b.service"}) {
		t.Fatalf("drift pass ran %v", calls)
	}
	tr.clean(t)

	if _, err := tr.managed(t).AddRemoval("/etc/gone.conf", []string{"dconf_update"}); err != nil {
		t.Fatal(err)
	}
	tr.restart(t)
	tr.a.Apply(ctx, b)
	if calls := tr.sys.TakeCalls(); !slices.Equal(calls, []string{"dconf update"}) {
		t.Fatalf("apply pass ran %v", calls)
	}
	tr.clean(t)
}

// TestUnnamedTriggerDropped (§8 item 1): a file that stays but no longer names a pending trigger drops it with a
// note; nothing runs.
func TestUnnamedTriggerDropped(t *testing.T) {
	ctx := context.Background()
	tr := newTrig(t)
	tr.sys.FailCmd = "systemctl try-restart a.service"
	tr.a.Apply(ctx, triggerBundle(t, 1, "", map[string][]string{"/etc/a.conf": {"restart_unit:a.service"}}))
	tr.sys.TakeCalls()
	rep := tr.a.Apply(ctx, triggerBundle(t, 2, "", map[string][]string{"/etc/a.conf": nil}))
	if calls := tr.sys.TakeCalls(); len(calls) != 0 {
		t.Fatalf("ran %v", calls)
	}
	if r, _ := outcome(rep, "file:/etc/a.conf"); r.Status != protocol.ResourceApplied || r.Message != "trigger_dropped: restart_unit:a.service" {
		t.Fatalf("outcome %+v", r)
	}
	if len(rep.Errors) != 0 || rep.Changed != 0 {
		t.Fatalf("a note is no failure or change: %+v", rep)
	}
	tr.clean(t)
}

// TestTriggerNamedByRemainingFile (§8 item 2): a trigger named by two files stays pending while one of them is in the
// bundle; that file reports its failure.
func TestTriggerNamedByRemainingFile(t *testing.T) {
	ctx := context.Background()
	tr := newTrig(t)
	tr.a.Apply(ctx, triggerBundle(t, 1, "", map[string][]string{"/etc/a.conf": {"dconf_update"}, "/etc/b.conf": {"dconf_update"}}))
	tr.sys.FailCmd = "dconf update"
	rep := tr.a.Apply(ctx, triggerBundle(t, 2, "", map[string][]string{"/etc/a.conf": {"dconf_update"}}))
	if r, _ := outcome(rep, "file:/etc/a.conf"); r.Status != protocol.ResourceFailed || r.Message != "trigger_failed: dconf_update" {
		t.Fatalf("remaining file %+v", r)
	}
	if r, _ := outcome(rep, "file:/etc/b.conf"); r.Status != protocol.ResourceApplied {
		t.Fatalf("removed file %+v", r)
	}
	if m := tr.managed(t); !slices.Equal(m.PendingTriggers, []string{"dconf_update"}) || len(m.Removed) != 0 {
		t.Fatalf("pending %v, removed %v", m.PendingTriggers, m.Removed)
	}
}

// TestReloadReplacedByRestart (§8 item 3): a pending reload whose file now names a restart of the same unit is
// delivered by the restart, without a drop note.
func TestReloadReplacedByRestart(t *testing.T) {
	ctx := context.Background()
	tr := newTrig(t)
	tr.sys.FailCmd = "systemctl reload a.service"
	tr.a.Apply(ctx, triggerBundle(t, 1, "", map[string][]string{"/etc/a.conf": {"reload_unit:a.service"}}))
	tr.sys.TakeCalls()
	tr.sys.FailCmd = ""
	rep := tr.a.Apply(ctx, triggerBundle(t, 2, "", map[string][]string{"/etc/a.conf": {"restart_unit:a.service"}}))
	if calls := tr.sys.TakeCalls(); !slices.Equal(calls, []string{"systemctl try-restart a.service"}) {
		t.Fatalf("calls %v", calls)
	}
	if r, _ := outcome(rep, "file:/etc/a.conf"); r.Status != protocol.ResourceApplied || r.Message != "" {
		t.Fatalf("outcome %+v", r)
	}
	tr.clean(t)
}

// removedCA applies a CA file that names no trigger and removes it with a failing update-ca-certificates.
func removedCA(t *testing.T, tr *trig) string {
	t.Helper()
	ctx := context.Background()
	ca := policy.CARoot + "corp.crt"
	tr.a.Apply(ctx, triggerBundle(t, 1, "", map[string][]string{ca: nil}))
	tr.sys.TakeCalls()
	tr.sys.FailCmd = "update-ca-certificates"
	rep := tr.a.Apply(ctx, triggerBundle(t, 2, "", nil))
	if r, _ := outcome(rep, "file:"+ca); r.Status != protocol.ResourceFailed || r.Message != "trigger_failed: update_ca_certificates" {
		t.Fatalf("removed CA file %+v", r)
	}
	if calls := tr.sys.TakeCalls(); !slices.Equal(calls, []string{"remove " + ca, "update-ca-certificates"}) {
		t.Fatalf("calls %v", calls)
	}
	return ca
}

// TestRemovedCAFileRetries (§8 items 4 and 5): a failing removal trigger of a CA file is kept by its record through
// unrelated bundles, reported in every apply pass, backs off in drift passes up to 24 h and, once it exits 0 in a
// drift pass, leaves managed.json and reports the file as drift corrected.
func TestRemovedCAFileRetries(t *testing.T) {
	ctx := context.Background()
	tr := newTrig(t)
	ca := removedCA(t, tr)
	empty := triggerBundle(t, 2, "", nil)
	tr.drift(ctx, empty)
	if calls := tr.sys.TakeCalls(); len(calls) != 0 {
		t.Fatalf("drift pass before NextAttempt ran %v", calls)
	}
	tr.now = tr.now.Add(5 * time.Minute)
	tr.drift(ctx, empty)
	if calls := tr.sys.TakeCalls(); !slices.Equal(calls, []string{"update-ca-certificates"}) {
		t.Fatalf("drift pass after NextAttempt ran %v", calls)
	}
	for v := int64(3); v <= 12; v++ {
		rep := tr.a.Apply(ctx, triggerBundle(t, v, "", map[string][]string{"/etc/x.conf": nil}))
		if r, _ := outcome(rep, "file:"+ca); r.Status != protocol.ResourceFailed || r.Message != "trigger_failed: update_ca_certificates" {
			t.Fatalf("v%d: %+v", v, r)
		}
	}
	m := tr.managed(t)
	r := m.Retry[policy.TriggerUpdateCACertificates]
	if r.Failures != 12 || r.NextAttempt.Sub(tr.now) != 24*time.Hour || !slices.Equal(m.Removed[ca], []string{"update_ca_certificates"}) {
		t.Fatalf("retry %+v, removed %v", r, m.Removed)
	}
	tr.now = r.NextAttempt
	tr.sys.FailCmd = ""
	tr.sys.TakeCalls()
	rep := tr.drift(ctx, triggerBundle(t, 12, "", map[string][]string{"/etc/x.conf": nil}))
	if calls := tr.sys.TakeCalls(); !slices.Equal(calls, []string{"update-ca-certificates"}) || !slices.Equal(rep.ChangedIDs, []string{"file:" + ca}) {
		t.Fatalf("calls %v, drift corrected %v", calls, rep.ChangedIDs)
	}
	tr.clean(t)
}

// TestCAFileShippedAgain (§8 item 6, decision 81): a later bundle with the file at the same path ends the removal
// record; with the trigger it runs once, without it is dropped with a note.
func TestCAFileShippedAgain(t *testing.T) {
	ctx := context.Background()
	for _, named := range []bool{true, false} {
		tr := newTrig(t)
		ca := removedCA(t, tr)
		tr.sys.FailCmd = ""
		var ts []string
		if named {
			ts = []string{"update_ca_certificates"}
		}
		rep := tr.a.Apply(ctx, triggerBundle(t, 4, "", map[string][]string{ca: ts}))
		r, n := outcome(rep, "file:"+ca)
		calls := commands(tr.sys.TakeCalls())
		switch {
		case n != 1 || r.Status != protocol.ResourceApplied:
			t.Fatalf("named %v: %d outcomes, %+v", named, n, r)
		case named && (r.Message != "" || !slices.Equal(calls, []string{"update-ca-certificates"})):
			t.Fatalf("named: %+v, calls %v", r, calls)
		case !named && (r.Message != "trigger_dropped: update_ca_certificates" || len(calls) != 0):
			t.Fatalf("not named: %+v, calls %v", r, calls)
		}
		tr.clean(t)
	}
}

// TestBackoffSurvivesRestart (§8 item 8) and the clock jump (§8 item 13).
func TestBackoffSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	tr := newTrig(t)
	m := tr.managed(t)
	if _, err := m.AddRemoval("/etc/gone.conf", []string{"dconf_update"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Failed("dconf_update", tr.now, apply.TriggerRetryBase, apply.TriggerRetryMax); err != nil {
		t.Fatal(err)
	}
	tr.restart(t)
	if tr.a.TriggersDue() {
		t.Fatal("a restart must not reset the backoff")
	}
	tr.drift(ctx, triggerBundle(t, 1, "", nil))
	if calls := tr.sys.TakeCalls(); len(calls) != 0 {
		t.Fatalf("ran %v", calls)
	}

	// The clock went back 30 days after the failure.
	if err := tr.managed(t).Failed("dconf_update", tr.now.Add(30*24*time.Hour), apply.TriggerRetryBase, apply.TriggerRetryMax); err != nil {
		t.Fatal(err)
	}
	tr.restart(t)
	if !tr.a.TriggersDue() {
		t.Fatal("a NextAttempt beyond the maximum (clock went back) is due")
	}
	tr.drift(ctx, triggerBundle(t, 1, "", nil))
	if calls := tr.sys.TakeCalls(); !slices.Equal(calls, []string{"dconf update"}) {
		t.Fatalf("ran %v", calls)
	}
	tr.clean(t)
}

// TestTriggerWithoutSourceDropped (§8 item 9): an apply pass drops a pending trigger nobody names and never runs it
// (a drift pass does not prune, see TestDriftDoesNotPrune); a report-only pass leaves managed.json byte-identical.
func TestTriggerWithoutSourceDropped(t *testing.T) {
	ctx := context.Background()
	tr := newTrig(t)
	m := tr.managed(t)
	if _, err := m.AddPending([]string{"dconf_update", "restart_unit:a.service"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddRemoval("/etc/gone.conf", []string{"systemd_daemon_reload"}); err != nil {
		t.Fatal(err)
	}
	tr.restart(t)
	before, err := os.ReadFile(tr.path)
	if err != nil {
		t.Fatal(err)
	}
	ro := triggerBundle(t, 1, "", map[string][]string{"/etc/a.conf": {"dconf_update"}})
	ro.Mode = bundle.ModeReportOnly
	tr.a.Apply(ctx, ro)
	if after, _ := os.ReadFile(tr.path); !bytes.Equal(before, after) || len(tr.sys.TakeCalls()) != 0 {
		t.Fatal("a report-only pass changed managed.json or ran something")
	}

	tr.sys.FailCmd = "systemctl daemon-reload"
	rep := tr.a.Apply(ctx, triggerBundle(t, 1, "", nil))
	if calls := tr.sys.TakeCalls(); !slices.Equal(calls, []string{"systemctl daemon-reload"}) {
		t.Fatalf("only the removal trigger runs: %v", calls)
	}
	if m := tr.managed(t); !slices.Equal(m.PendingTriggers, []string{"systemd_daemon_reload"}) {
		t.Fatalf("pending %v", m.PendingTriggers)
	}
	if r, _ := outcome(rep, "file:/etc/gone.conf"); r.Message != "trigger_failed: systemd_daemon_reload" || len(rep.Resources) != 1 {
		t.Fatalf("report %+v", rep.Resources)
	}
}

// TestUnitAbsent (§8 item 11, decision 82): a unit trigger whose unit systemd no longer knows counts as done and is
// reported as a note, not a failure; a loaded unit or a failed query takes the failure path.
func TestUnitAbsent(t *testing.T) {
	ctx := context.Background()
	unitFile := "/etc/systemd/system/foo.service"
	start := func(t *testing.T) *trig {
		tr := newTrig(t)
		tr.sys.Units["foo.service"] = &fakesys.Unit{State: "enabled", Active: true}
		tr.a.Apply(ctx, triggerBundle(t, 1, "", map[string][]string{unitFile: {"systemd_daemon_reload", "restart_unit:foo.service"}}))
		tr.sys.TakeCalls()
		// systemd forgets the unit at the daemon-reload of the removal pass.
		delete(tr.sys.Units, "foo.service")
		return tr
	}
	tr := start(t)
	rep := tr.a.Apply(ctx, triggerBundle(t, 2, "", nil))
	if calls := tr.sys.TakeCalls(); !slices.Equal(calls, []string{"remove " + unitFile, "systemctl daemon-reload", "systemctl try-restart foo.service"}) {
		t.Fatalf("calls %v", calls)
	}
	if r, _ := outcome(rep, "file:"+unitFile); r.Status != protocol.ResourceApplied || r.Message != "trigger_dropped: unit_absent: restart_unit:foo.service" {
		t.Fatalf("outcome %+v", r)
	}
	if len(rep.Errors) != 0 {
		t.Fatalf("errors %+v", rep.Errors)
	}
	tr.clean(t)

	for name, setup := range map[string]func(*trig){
		"loaded": func(tr *trig) {
			tr.sys.Shows["foo.service"] = "LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
		},
		"query failed": func(tr *trig) {
			tr.sys.FailCmd = "systemctl show --timestamp=unix -p LoadState -p ActiveState -p SubState -p InvocationID -p NRestarts -p InactiveEnterTimestamp -p ActiveEnterTimestamp -p MainPID -p ExecStart -- foo.service"
		},
	} {
		tr := start(t)
		setup(tr)
		rep := tr.a.Apply(ctx, triggerBundle(t, 2, "", nil))
		if r, _ := outcome(rep, "file:"+unitFile); r.Status != protocol.ResourceFailed || r.Message != "trigger_failed: restart_unit:foo.service" {
			t.Errorf("%s: %+v", name, r)
		}
		if m := tr.managed(t); !slices.Equal(m.PendingTriggers, []string{"restart_unit:foo.service"}) || m.Retry["restart_unit:foo.service"].Failures != 1 {
			t.Errorf("%s: pending %v, retry %v", name, m.PendingTriggers, m.Retry)
		}
	}

	tr = newTrig(t)
	rep = tr.a.Apply(ctx, triggerBundle(t, 1, "", map[string][]string{"/etc/bar.conf": {"restart_unit:bar.service"}}))
	if r, _ := outcome(rep, "file:/etc/bar.conf"); r.Status != protocol.ResourceApplied || r.Message != "trigger_dropped: unit_absent: restart_unit:bar.service" {
		t.Fatalf("named trigger of a missing unit: %+v", r)
	}
	tr.clean(t)
}

// TestRemovalRetryCap (§8 item 12, decision 83): a removal record's service trigger is dropped at its 10th failure
// after the removal; a named trigger is never capped.
func TestRemovalRetryCap(t *testing.T) {
	ctx := context.Background()
	tr := newTrig(t)
	tr.sys.FailCmd = "systemctl try-restart a.service"
	named := triggerBundle(t, 1, "", map[string][]string{"/etc/a.conf": {"restart_unit:a.service"}})
	for range 12 {
		tr.a.Apply(ctx, named)
	}
	if m := tr.managed(t); m.Retry["restart_unit:a.service"].Failures != 12 || !slices.Equal(m.PendingTriggers, []string{"restart_unit:a.service"}) {
		t.Fatalf("a named trigger is not capped: %+v", m)
	}

	tr = newTrig(t)
	tr.sys.FailCmd = "systemctl try-restart a.service"
	for range 9 {
		tr.a.Apply(ctx, named)
	}
	other := triggerBundle(t, 2, "", map[string][]string{"/etc/x.conf": nil})
	for i := 1; i <= 10; i++ {
		rep := tr.a.Apply(ctx, other)
		r, _ := outcome(rep, "file:/etc/a.conf")
		m := tr.managed(t)
		if i < 10 {
			if r.Status != protocol.ResourceFailed || m.Retry["restart_unit:a.service"].Failures != i {
				t.Fatalf("failure %d after the removal: %+v, retry %+v", i, r, m.Retry)
			}
			continue
		}
		if r.Status != protocol.ResourceApplied || r.Message != "trigger_dropped: retries_exhausted: restart_unit:a.service" {
			t.Fatalf("10th failure: %+v", r)
		}
	}
	tr.clean(t)
}

// TestReportOnlyTriggerLines: report-only mode lists the triggers of a planned change and runs nothing (plan M22
// decision 13).
func TestReportOnlyTriggerLines(t *testing.T) {
	ctx := context.Background()
	tr := newTrig(t)
	tr.a.Apply(ctx, triggerBundle(t, 1, "", map[string][]string{"/etc/old.conf": {"reload_unit:a.service"}, "/etc/same.conf": {"dconf_update"}}))
	tr.sys.TakeCalls()
	b := triggerBundle(t, 2, "", map[string][]string{"/etc/new.conf": {"restart_unit:b.service", "dconf_update"}, "/etc/same.conf": {"dconf_update"}})
	b.Mode = bundle.ModeReportOnly
	rep := tr.a.Apply(ctx, b)
	if r, _ := outcome(rep, "file:/etc/new.conf"); !slices.Equal(r.Changes, []string{"create", "trigger restart_unit:b.service", "trigger dconf_update"}) {
		t.Errorf("new: %v", r.Changes)
	}
	if r, _ := outcome(rep, "file:/etc/same.conf"); r.Status != protocol.ResourceApplied || len(r.Changes) != 0 {
		t.Errorf("same: %+v", r)
	}
	if r, _ := outcome(rep, "file:/etc/old.conf"); !slices.Equal(r.Changes, []string{"remove", "trigger reload_unit:a.service"}) {
		t.Errorf("old: %v", r.Changes)
	}
	if calls := tr.sys.TakeCalls(); len(calls) != 0 {
		t.Fatalf("report-only ran %v", calls)
	}
	tr.clean(t)
}

// TestTriggerArgvIsFixed: every command a trigger pass runs is one of the fixed forms of plan M22 decision 11; no
// shell and no bundle value but a validated unit name.
func TestTriggerArgvIsFixed(t *testing.T) {
	ctx := context.Background()
	tr := newTrig(t)
	tr.a.Apply(ctx, triggerBundle(t, 1, "", map[string][]string{
		"/etc/a.conf": {"systemd_daemon_reload", "update_ca_certificates", "dconf_update", "reload_unit:a.service"},
		"/etc/b.conf": {"restart_unit:b.service", "reload_unit:c.service"},
	}))
	fixed := []string{"systemctl daemon-reload", "update-ca-certificates", "dconf update"}
	for _, c := range commands(tr.sys.TakeCalls()) {
		argv := strings.Fields(c)
		if slices.Contains(argv, "sh") || slices.Contains(argv, "bash") || strings.ContainsAny(c, ";|&$`") {
			t.Errorf("shell in %q", c)
		}
		if slices.Contains(fixed, c) {
			continue
		}
		if len(argv) != 3 || argv[0] != "systemctl" || (argv[1] != "reload" && argv[1] != "try-restart") ||
			policy.ValidateTrigger(policy.TriggerRestartUnit+argv[2]) != nil {
			t.Errorf("unexpected command %q", c)
		}
	}
}

// TestIsSecurityTrigger: the closed set of decision 83.
func TestIsSecurityTrigger(t *testing.T) {
	for _, tc := range []struct {
		t    string
		want bool
	}{
		{"systemd_daemon_reload", true}, {"update_ca_certificates", true}, {"dconf_update", true},
		{"reload_unit:a.service", false}, {"restart_unit:a.service", false},
	} {
		if apply.IsSecurityTrigger(tc.t) != tc.want {
			t.Errorf("%s", tc.t)
		}
	}
}

// TestDriftDoesNotPrune (review 2, main §M20): a bundle wrote a file whose trigger became pending, the agent stopped
// before the trigger pass and restarted on its older cached bundle, which does not name the trigger. A drift pass on
// that bundle (server unreachable) must not drop it; when the newer bundle arrives and the file already matches, the
// trigger has run exactly once.
func TestDriftDoesNotPrune(t *testing.T) {
	ctx := context.Background()
	tr := newTrig(t)
	v1 := triggerBundle(t, 1, "", map[string][]string{"/etc/a.conf": nil})
	tr.a.Apply(ctx, v1)
	v2 := triggerBundle(t, 2, "-v2", map[string][]string{"/etc/a.conf": {"dconf_update"}})
	// The write of v2's file, then a stop before its trigger pass: the file reconciler alone.
	f := &reconcile.File{Sys: tr.sys, Managed: tr.managed(t)}
	if res := f.Apply(ctx, v2.Resources[0]); res.Status != reconcile.Changed {
		t.Fatalf("v2 write %+v", res)
	}
	tr.sys.TakeCalls()
	tr.restart(t)
	tr.drift(ctx, v1)
	if m := tr.managed(t); len(m.PendingTriggers) != 0 {
		t.Fatalf("pending after the drift pass %v", m.PendingTriggers)
	}
	tr.a.Apply(ctx, v2)
	if calls := tr.sys.TakeCalls(); !slices.Equal(calls, []string{"dconf update"}) {
		t.Fatalf("calls over drift pass and v2: %v", calls)
	}
	tr.clean(t)
}

// TestStopDuringTriggerPass (review 2): a trigger cut off by the agent's stop is no failure: no backoff, no count
// toward the cap, no report; it stays pending.
func TestStopDuringTriggerPass(t *testing.T) {
	tr := newTrig(t)
	ctx, cancel := context.WithCancel(context.Background())
	tr.sys.FailCmd = "systemctl try-restart a.service"
	b := triggerBundle(t, 1, "", map[string][]string{"/etc/a.conf": {"restart_unit:a.service"}})
	cancel()
	rep := tr.a.Apply(ctx, b)
	if r, _ := outcome(rep, "file:/etc/a.conf"); r.Status != protocol.ResourceApplied || r.Message != "" {
		t.Fatalf("outcome %+v", r)
	}
	if m := tr.managed(t); !slices.Equal(m.PendingTriggers, []string{"restart_unit:a.service"}) || len(m.Retry) != 0 {
		t.Fatalf("pending %v, retry %v", m.PendingTriggers, m.Retry)
	}
}

// TestSecurityRemovalTriggersNeverCapped (review 2, decision 83): removal-record dconf_update and
// systemd_daemon_reload failing 12 times stay pending with a 24 h backoff.
func TestSecurityRemovalTriggersNeverCapped(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct{ trigger, cmd string }{
		{"dconf_update", "dconf update"}, {"systemd_daemon_reload", "systemctl daemon-reload"},
	} {
		tr := newTrig(t)
		tr.a.Apply(ctx, triggerBundle(t, 1, "", map[string][]string{"/etc/a.conf": {tc.trigger}}))
		tr.sys.FailCmd = tc.cmd
		other := triggerBundle(t, 2, "", map[string][]string{"/etc/x.conf": nil})
		var rep apply.Report
		for range 12 {
			rep = tr.a.Apply(ctx, other)
		}
		m := tr.managed(t)
		if r := m.Retry[tc.trigger]; r.Failures != 12 || r.NextAttempt.Sub(tr.now) != 24*time.Hour ||
			!slices.Equal(m.PendingTriggers, []string{tc.trigger}) || !slices.Equal(m.Removed["/etc/a.conf"], []string{tc.trigger}) {
			t.Fatalf("%s: retry %+v, pending %v, removed %v", tc.trigger, r, m.PendingTriggers, m.Removed)
		}
		if r, _ := outcome(rep, "file:/etc/a.conf"); r.Status != protocol.ResourceFailed || r.Message != "trigger_failed: "+tc.trigger {
			t.Fatalf("%s: %+v", tc.trigger, r)
		}
	}
}

// TestRetriesExhaustedInDriftPass (review 2, decision 83): the 10th failure in a drift pass drops the removal trigger
// and reports file:P as drift corrected, so the server row leaves failed.
func TestRetriesExhaustedInDriftPass(t *testing.T) {
	ctx := context.Background()
	tr := newTrig(t)
	tr.a.Apply(ctx, triggerBundle(t, 1, "", map[string][]string{"/etc/a.conf": {"restart_unit:a.service"}}))
	tr.sys.FailCmd = "systemctl try-restart a.service"
	empty := triggerBundle(t, 2, "", nil)
	tr.a.Apply(ctx, empty)
	for i := 2; i <= 10; i++ {
		tr.now = tr.managed(t).Retry["restart_unit:a.service"].NextAttempt
		rep := tr.drift(ctx, empty)
		if i < 10 {
			if len(rep.ChangedIDs) != 0 || tr.managed(t).Retry["restart_unit:a.service"].Failures != i {
				t.Fatalf("failure %d: %+v", i, rep)
			}
			continue
		}
		if !slices.Equal(rep.ChangedIDs, []string{"file:/etc/a.conf"}) {
			t.Fatalf("10th failure: %+v", rep)
		}
	}
	tr.clean(t)
}

// TestRestartTriggerIsNoCycle (PDK-1400): a restart_unit trigger is the agent's own restart; it is recorded, so that a
// watch of the same unit does not report the new run as a stop/start cycle.
func TestRestartTriggerIsNoCycle(t *testing.T) {
	ctx := context.Background()
	tr := newTrig(t)
	tr.now = time.Now()
	tr.sys.Units["a.service"].Invocation = "run1"
	actions := &reconcile.UnitActions{Sys: tr.sys}
	tr.a = tr.a.WithUnitActions(actions)
	var events []string
	w := &reconcile.Watch{Sys: tr.sys, Actions: actions, Events: &reconcile.Events{Emit: func(typ string, _ any) { events = append(events, typ) }}}
	watch, err := bundle.WatchResource(bundle.WatchSpec{Units: []string{"a.service"}})
	if err != nil {
		t.Fatal(err)
	}
	w.Apply(ctx, watch)
	tr.a.Apply(ctx, triggerBundle(t, 1, "", map[string][]string{"/etc/a.conf": {"restart_unit:a.service"}}))
	if tr.sys.Units["a.service"].Invocation == "run1" {
		t.Fatal("the trigger did not restart the unit")
	}
	w.Apply(ctx, watch)
	if len(events) != 0 {
		t.Fatalf("own restart reported: %v", events)
	}
}
