package apply_test

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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

func triggerFixture(t *testing.T) (*fakesys.System, *apply.Applier, string) {
	t.Helper()
	sys := fakesys.New()
	for _, u := range []string{"a.service", "b.service", "c.service"} {
		sys.Units[u] = &fakesys.Unit{State: "enabled", Active: true}
	}
	path := filepath.Join(t.TempDir(), "managed.json")
	m, err := reconcile.LoadManaged(path)
	if err != nil {
		t.Fatal(err)
	}
	return sys, apply.New(sys, m, nil), path
}

// commands are the calls of a pass other than file writes and removals.
func commands(calls []string) []string {
	return slices.DeleteFunc(calls, func(c string) bool { return strings.HasPrefix(c, "write ") || strings.HasPrefix(c, "remove ") })
}

// TestTriggerRunsOncePerChange: two changed files naming dconf_update run it once; unchanged files run nothing.
func TestTriggerRunsOncePerChange(t *testing.T) {
	ctx := context.Background()
	sys, a, _ := triggerFixture(t)
	files := map[string][]string{"/etc/dconf/db/local.d/10-a": {"dconf_update"}, "/etc/dconf/db/local.d/10-b": {"dconf_update"}}
	if rep := a.Apply(ctx, triggerBundle(t, 1, "", files)); len(rep.Errors) != 0 {
		t.Fatalf("report %+v", rep)
	}
	if got := commands(sys.TakeCalls()); !slices.Equal(got, []string{"dconf update"}) {
		t.Fatalf("calls %v", got)
	}
	a.Apply(ctx, triggerBundle(t, 2, "", files))
	if got := sys.TakeCalls(); len(got) != 0 {
		t.Fatalf("unchanged files ran %v", got)
	}
	if a.TriggersPending() {
		t.Fatal("a successful trigger must leave pending")
	}
}

// TestTriggerOrder: plan M22 decision 10 — all five kinds in one pass, a unit with reload and restart restarted only,
// and the pass between the file resources and the units.
func TestTriggerOrder(t *testing.T) {
	ctx := context.Background()
	sys, a, _ := triggerFixture(t)
	unit, err := bundle.UnitResource(bundle.UnitSpec{Unit: "a.service", Enabled: true, Active: true})
	if err != nil {
		t.Fatal(err)
	}
	b := triggerBundle(t, 1, "", map[string][]string{
		"/etc/one.conf":   {"restart_unit:c.service", "reload_unit:b.service", "dconf_update"},
		"/etc/two.conf":   {"reload_unit:c.service", "update_ca_certificates", "restart_unit:a.service"},
		"/etc/three.conf": {"systemd_daemon_reload", "reload_unit:a.service"},
	}, unit)
	a.Apply(ctx, b)
	want := []string{
		"systemctl daemon-reload", "update-ca-certificates", "dconf update", "systemctl reload b.service",
		"systemctl try-restart a.service", "systemctl try-restart c.service",
	}
	if got := commands(sys.TakeCalls()); !slices.Equal(got, want) {
		t.Fatalf("calls %v\nwant  %v", got, want)
	}
}

// TestTriggerFailureAndRetry: a failing trigger marks every file naming it failed, stays pending, runs again at the
// next drift pass and leaves pending once it exits 0 (plan M22 decision 12).
func TestTriggerFailureAndRetry(t *testing.T) {
	ctx := context.Background()
	sys, a, path := triggerFixture(t)
	b := triggerBundle(t, 1, "", map[string][]string{
		"/etc/a.conf": {"restart_unit:a.service"}, "/etc/b.conf": {"restart_unit:a.service", "dconf_update"},
		"/etc/c.conf": {"dconf_update"},
	})
	sys.FailCmd = "systemctl try-restart a.service"
	rep := a.Apply(ctx, b)
	got := map[string]protocol.BundleAppliedResource{}
	for _, r := range rep.Resources {
		got[r.ID] = r
	}
	for _, id := range []string{"file:/etc/a.conf", "file:/etc/b.conf"} {
		if r := got[id]; r.Status != protocol.ResourceFailed || r.Message != "trigger_failed: restart_unit:a.service" {
			t.Errorf("%s: %+v", id, r)
		}
	}
	if r := got["file:/etc/c.conf"]; r.Status != protocol.ResourceApplied {
		t.Errorf("c: %+v", r)
	}
	if len(rep.Errors) != 2 || rep.Changed != 3 {
		t.Fatalf("report %+v", rep)
	}
	m, err := reconcile.LoadManaged(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(m.PendingTriggers, []string{"restart_unit:a.service"}) {
		t.Fatalf("pending %v", m.PendingTriggers)
	}
	sys.TakeCalls()

	if ids := apply.Drifted(a.Plan(ctx, b)); len(ids) != 0 || !a.TriggersPending() {
		t.Fatalf("nothing drifted (%v), but the trigger is pending", ids)
	}
	rep = a.ApplyResources(ctx, b, nil)
	if calls := sys.TakeCalls(); !slices.Equal(calls, []string{"systemctl try-restart a.service"}) {
		t.Fatalf("retry ran %v", calls)
	}
	if len(rep.Errors) != 2 {
		t.Fatalf("the retry fails again: %+v", rep)
	}
	sys.FailCmd = ""
	rep = a.ApplyResources(ctx, b, nil)
	if calls := sys.TakeCalls(); !slices.Equal(calls, []string{"systemctl try-restart a.service"}) || len(rep.Errors) != 0 || a.TriggersPending() {
		t.Fatalf("calls %v, report %+v", calls, rep)
	}
	if m, _ := reconcile.LoadManaged(path); len(m.PendingTriggers) != 0 {
		t.Fatalf("persisted pending %v", m.PendingTriggers)
	}
	a.ApplyResources(ctx, b, nil)
	if calls := sys.TakeCalls(); len(calls) != 0 {
		t.Fatalf("a finished trigger ran again: %v", calls)
	}
}

// TestPendingTriggerSurvivesRestart: an agent killed after the triggers were persisted and before they ran runs them
// at its next pass, from managed.json alone; a pending trigger the policy refuses is dropped and never run.
func TestPendingTriggerSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	sys, _, path := triggerFixture(t)
	m, err := reconcile.LoadManaged(path)
	if err != nil {
		t.Fatal(err)
	}
	// restart_unit:gdm.service stands for a managed.json changed outside the agent: the policy refuses it.
	if _, err := m.AddPending([]string{"restart_unit:b.service", "systemd_daemon_reload", "restart_unit:gdm.service"}); err != nil {
		t.Fatal(err)
	}
	m2, err := reconcile.LoadManaged(path)
	if err != nil {
		t.Fatal(err)
	}
	a := apply.New(sys, m2, nil)
	if !a.TriggersPending() {
		t.Fatal("pending triggers not loaded")
	}
	a.ApplyResources(ctx, triggerBundle(t, 1, "", nil), nil)
	if calls := sys.TakeCalls(); !slices.Equal(calls, []string{"systemctl daemon-reload", "systemctl try-restart b.service"}) {
		t.Fatalf("calls %v", calls)
	}
	if a.TriggersPending() {
		t.Fatal("still pending")
	}
	if m3, err := reconcile.LoadManaged(path); err != nil || len(m3.PendingTriggers) != 0 {
		t.Fatalf("the refused trigger must leave managed.json: %v, %v", m3, err)
	}
}

// TestRemovedCAFileRunsUpdate: removing the only file below the CA root runs update-ca-certificates (plan M22
// decision 14), and a removed file's failed trigger is reported under its resource ID once.
func TestRemovedCAFileRunsUpdate(t *testing.T) {
	ctx := context.Background()
	sys, a, _ := triggerFixture(t)
	ca := policy.CARoot + "corp.crt"
	a.Apply(ctx, triggerBundle(t, 1, "", map[string][]string{ca: {"update_ca_certificates"}, "/etc/x.conf": {"reload_unit:a.service"}}))
	sys.TakeCalls()
	rep := a.Apply(ctx, triggerBundle(t, 2, "", nil))
	if calls := sys.TakeCalls(); !slices.Equal(calls, []string{"remove /etc/x.conf", "remove " + ca, "update-ca-certificates", "systemctl reload a.service"}) {
		t.Fatalf("calls %v", calls)
	}
	if len(rep.Errors) != 0 {
		t.Fatalf("report %+v", rep)
	}

	a.Apply(ctx, triggerBundle(t, 3, "", map[string][]string{ca: nil}))
	sys.TakeCalls()
	sys.FailCmd = "update-ca-certificates"
	rep = a.Apply(ctx, triggerBundle(t, 4, "", nil))
	if len(rep.Errors) != 1 || rep.Errors[0].ID != "file:"+ca || rep.Errors[0].Message != "trigger_failed: update_ca_certificates" {
		t.Fatalf("report %+v", rep)
	}
	if rep = a.ApplyResources(ctx, triggerBundle(t, 4, "", nil), nil); len(rep.Errors) != 0 || !a.TriggersPending() {
		t.Fatalf("the removed file is reported once: %+v", rep)
	}
}

// TestReportOnlyTriggerLines: report-only mode lists the triggers of a planned change and runs nothing (plan M22
// decision 13).
func TestReportOnlyTriggerLines(t *testing.T) {
	ctx := context.Background()
	sys, a, _ := triggerFixture(t)
	a.Apply(ctx, triggerBundle(t, 1, "", map[string][]string{"/etc/old.conf": {"reload_unit:a.service"}, "/etc/same.conf": {"dconf_update"}}))
	sys.TakeCalls()
	b := triggerBundle(t, 2, "", map[string][]string{"/etc/new.conf": {"restart_unit:b.service", "dconf_update"}, "/etc/same.conf": {"dconf_update"}})
	b.Mode = bundle.ModeReportOnly
	rep := a.Apply(ctx, b)
	got := map[string]protocol.BundleAppliedResource{}
	for _, r := range rep.Resources {
		got[r.ID] = r
	}
	if c := got["file:/etc/new.conf"].Changes; !slices.Equal(c, []string{"create", "trigger restart_unit:b.service", "trigger dconf_update"}) {
		t.Errorf("new: %v", c)
	}
	if r := got["file:/etc/same.conf"]; r.Status != protocol.ResourceApplied || len(r.Changes) != 0 {
		t.Errorf("same: %+v", r)
	}
	if c := got["file:/etc/old.conf"].Changes; !slices.Equal(c, []string{"remove", "trigger reload_unit:a.service"}) {
		t.Errorf("old: %v", c)
	}
	if calls := sys.TakeCalls(); len(calls) != 0 || a.TriggersPending() {
		t.Fatalf("report-only ran %v", calls)
	}
}

// TestTriggerArgvIsFixed: every command a trigger pass runs is one of the fixed forms of plan M22 decision 11; no
// shell and no bundle value but a validated unit name.
func TestTriggerArgvIsFixed(t *testing.T) {
	ctx := context.Background()
	sys, a, _ := triggerFixture(t)
	a.Apply(ctx, triggerBundle(t, 1, "", map[string][]string{
		"/etc/a.conf": {"systemd_daemon_reload", "update_ca_certificates", "dconf_update", "reload_unit:a.service"},
		"/etc/b.conf": {"restart_unit:b.service", "reload_unit:c.service"},
	}))
	fixed := []string{"systemctl daemon-reload", "update-ca-certificates", "dconf update"}
	for _, c := range commands(sys.TakeCalls()) {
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
