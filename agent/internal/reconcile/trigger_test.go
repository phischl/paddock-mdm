package reconcile_test

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/reconcile"
	"github.com/phischl/paddock-mdm/agent/internal/reconcile/fakesys"
	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/policy"
)

func triggerFile(t *testing.T, spec bundle.FileSpec) bundle.Resource {
	t.Helper()
	if spec.Mode == "" {
		spec.Mode, spec.Owner, spec.Group = "0644", "root", "root"
	}
	r, err := bundle.FileResource(spec)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestOrderTriggers: plan M22 decision 10 — kinds in fixed order, units sorted, each trigger once, a reload made
// redundant by a restart of the same unit, refused triggers left out.
func TestOrderTriggers(t *testing.T) {
	got := reconcile.OrderTriggers([]string{
		"restart_unit:b.service", "reload_unit:b.service", "dconf_update", "reload_unit:c.service",
		"restart_unit:a.service", "update_ca_certificates", "systemd_daemon_reload", "dconf_update",
		"restart_unit:dbus.service", "reload_unit:x.socket", "shell",
	})
	want := []reconcile.TriggerStep{
		{Trigger: "systemd_daemon_reload", Covers: []string{"systemd_daemon_reload"}},
		{Trigger: "update_ca_certificates", Covers: []string{"update_ca_certificates"}},
		{Trigger: "dconf_update", Covers: []string{"dconf_update"}},
		{Trigger: "reload_unit:c.service", Covers: []string{"reload_unit:c.service"}},
		{Trigger: "restart_unit:a.service", Covers: []string{"restart_unit:a.service"}},
		{Trigger: "restart_unit:b.service", Covers: []string{"restart_unit:b.service", "reload_unit:b.service"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("steps %+v", got)
	}
	if steps := reconcile.OrderTriggers(nil); len(steps) != 0 {
		t.Fatalf("no pending triggers: %+v", steps)
	}
}

// TestRunTriggerCommands: plan M22 decision 11 — one fixed command per trigger, no shell, the unit the only argument
// taken from the trigger; a refused trigger runs nothing.
func TestRunTriggerCommands(t *testing.T) {
	ctx := context.Background()
	sys := fakesys.New()
	sys.Units["app.service"] = &fakesys.Unit{State: "enabled", Active: true}
	for trigger, want := range map[string]string{
		"systemd_daemon_reload":                 "systemctl daemon-reload",
		"update_ca_certificates":                "update-ca-certificates",
		"dconf_update":                          "dconf update",
		"reload_unit:app.service":               "systemctl reload app.service",
		"restart_unit:app.service":              "systemctl try-restart app.service",
		"reload_unit:ssh.service":               "systemctl reload ssh.service",
		"restart_unit:systemd-resolved.service": "systemctl try-restart systemd-resolved.service",
	} {
		sys.Units["ssh.service"] = &fakesys.Unit{State: "enabled", Active: true}
		sys.Units["systemd-resolved.service"] = &fakesys.Unit{State: "enabled", Active: true}
		if err := reconcile.RunTrigger(ctx, sys, trigger); err != nil {
			t.Errorf("%s: %v", trigger, err)
		}
		if calls := sys.TakeCalls(); !slices.Equal(calls, []string{want}) {
			t.Errorf("%s ran %v, want %q", trigger, calls, want)
		}
	}
	for _, refused := range []string{"sh -c reboot", "restart_unit:gdm.service", "reload_unit:app.service; reboot", "restart_unit:dbus-org.freedesktop.login1.service"} {
		if err := reconcile.RunTrigger(ctx, sys, refused); !errors.Is(err, policy.ErrInvalidTrigger) {
			t.Errorf("%q: %v", refused, err)
		}
	}
	if calls := sys.TakeCalls(); len(calls) != 0 {
		t.Fatalf("refused triggers ran %v", calls)
	}
	sys.FailCmd = "dconf update"
	if err := reconcile.RunTrigger(ctx, sys, "dconf_update"); err == nil {
		t.Fatal("a non-zero exit must be an error")
	}
	if reconcile.TriggerTimeout.Seconds() != 120 {
		t.Fatalf("timeout %v", reconcile.TriggerTimeout)
	}
}

// TestFileTriggersBecomePending: a changed file's triggers are persisted as pending before anything runs, an
// unchanged file adds none, and a failed write takes back what it added (plan M22 decisions 9 and 10).
func TestFileTriggersBecomePending(t *testing.T) {
	ctx := context.Background()
	sys := fakesys.New()
	path := filepath.Join(t.TempDir(), "managed.json")
	m, err := reconcile.LoadManaged(path)
	if err != nil {
		t.Fatal(err)
	}
	f := &reconcile.File{Sys: sys, Managed: m}
	r := triggerFile(t, bundle.FileSpec{Path: "/etc/app.conf", Content: "a\n", Triggers: []string{"restart_unit:app.service", "dconf_update"}})
	if res := f.Apply(ctx, r); res.Status != reconcile.Changed {
		t.Fatalf("apply %+v", res)
	}
	if calls := sys.TakeCalls(); !slices.Equal(calls, []string{"write /etc/app.conf"}) {
		t.Fatalf("the file reconciler runs no trigger itself: %v", calls)
	}
	again, err := reconcile.LoadManaged(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(again.PendingTriggers, []string{"dconf_update", "restart_unit:app.service"}) ||
		!slices.Equal(again.Triggers["/etc/app.conf"], []string{"restart_unit:app.service", "dconf_update"}) {
		t.Fatalf("managed.json %+v", again)
	}
	if err := m.RemovePending("dconf_update", "restart_unit:app.service"); err != nil {
		t.Fatal(err)
	}
	if res := f.Apply(ctx, r); res.Status != reconcile.OK || len(m.PendingTriggers) != 0 {
		t.Fatalf("unchanged file: %+v, pending %v", res, m.PendingTriggers)
	}

	sys.FailWrite = "/etc/other.conf"
	if res := f.Apply(ctx, triggerFile(t, bundle.FileSpec{Path: "/etc/other.conf", Content: "o", Triggers: []string{"dconf_update"}})); res.Status != reconcile.Error {
		t.Fatalf("failed write: %+v", res)
	}
	if len(m.PendingTriggers) != 0 {
		t.Fatalf("a failed write must not leave its triggers pending: %v", m.PendingTriggers)
	}
}

// TestFileTriggerListUpdatedWithoutChange: a new trigger list on an unchanged file is recorded for a later removal.
func TestFileTriggerListUpdatedWithoutChange(t *testing.T) {
	ctx := context.Background()
	f := &reconcile.File{Sys: fakesys.New(), Managed: managed(t)}
	f.Apply(ctx, triggerFile(t, bundle.FileSpec{Path: "/etc/app.conf", Content: "a"}))
	f.Apply(ctx, triggerFile(t, bundle.FileSpec{Path: "/etc/app.conf", Content: "a", Triggers: []string{"dconf_update"}}))
	if got := f.RemovalTriggers("/etc/app.conf"); !slices.Equal(got, []string{"dconf_update"}) || len(f.Managed.PendingTriggers) != 0 {
		t.Fatalf("removal triggers %v, pending %v", got, f.Managed.PendingTriggers)
	}
}

// TestFileRefusesInvalidTriggers: the agent re-validates the trigger list with the server's closed list.
func TestFileRefusesInvalidTriggers(t *testing.T) {
	ctx := context.Background()
	sys := fakesys.New()
	f := &reconcile.File{Sys: sys, Managed: managed(t)}
	for _, ts := range [][]string{
		{"restart_unit:gdm.service"}, {"restart_unit:display-manager.service"}, {"reload_unit:app.socket"},
		{"/bin/sh"}, {"dconf_update", "dconf_update"},
		{"dconf_update", "systemd_daemon_reload", "update_ca_certificates", "reload_unit:a.service", "reload_unit:b.service"},
	} {
		if res := f.Apply(ctx, triggerFile(t, bundle.FileSpec{Path: "/etc/app.conf", Content: "a", Triggers: ts})); res.Status != reconcile.Error {
			t.Errorf("%v: %+v", ts, res)
		}
	}
	if calls := sys.TakeCalls(); len(calls) != 0 || len(f.Managed.PendingTriggers) != 0 {
		t.Fatalf("calls %v, pending %v", calls, f.Managed.PendingTriggers)
	}
}

// TestFileBase64Content: content_base64 is written decoded and hashed over the bytes (plan M22 decision 8).
func TestFileBase64Content(t *testing.T) {
	ctx := context.Background()
	sys := fakesys.New()
	f := &reconcile.File{Sys: sys, Managed: managed(t)}
	data := []byte{0, 1, 2, 0xff, '\n'}
	r := triggerFile(t, bundle.FileSpec{Path: "/opt/app/blob", ContentBase64: base64.StdEncoding.EncodeToString(data)})
	if res := f.Apply(ctx, r); res.Status != reconcile.Changed || !slices.Equal(sys.Files["/opt/app/blob"].Data, data) {
		t.Fatalf("apply %+v, data %v", res, sys.Files["/opt/app/blob"])
	}
	if changes, err := f.Plan(ctx, r); err != nil || len(changes) != 0 {
		t.Fatalf("plan after apply: %v, %v", changes, err)
	}
	r.Spec = []byte(`{"path":"/opt/app/blob","mode":"0644","owner":"root","group":"root","content":"","content_base64":"AAEC/wo=","content_sha256":"00"}`)
	if res := f.Apply(ctx, r); res.Status != reconcile.Error {
		t.Fatalf("hash mismatch: %+v", res)
	}
}

// TestFileRemoveMakesTriggersPending: a removed file's recorded triggers become pending, a file below the CA root
// adds update_ca_certificates (plan M22 decision 14), and a locally modified file that stays adds nothing.
func TestFileRemoveMakesTriggersPending(t *testing.T) {
	ctx := context.Background()
	sys := fakesys.New()
	f := &reconcile.File{Sys: sys, Managed: managed(t)}
	ca := policy.CARoot + "corp.crt"
	f.Apply(ctx, triggerFile(t, bundle.FileSpec{Path: ca, Content: "pem"}))
	f.Apply(ctx, triggerFile(t, bundle.FileSpec{Path: "/etc/app.conf", Content: "a", Triggers: []string{"reload_unit:app.service"}}))
	f.Apply(ctx, triggerFile(t, bundle.FileSpec{Path: "/etc/edited.conf", Content: "e", Triggers: []string{"dconf_update"}}))
	sys.Files["/etc/edited.conf"].Data = []byte("local")
	if err := f.Managed.RemovePending(slices.Clone(f.Managed.PendingTriggers)...); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{ca, "/etc/app.conf"} {
		if err := f.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Remove("/etc/edited.conf"); !errors.Is(err, reconcile.ErrModified) {
		t.Fatal(err)
	}
	if want := []string{"reload_unit:app.service", "update_ca_certificates"}; !slices.Equal(f.Managed.PendingTriggers, want) {
		t.Fatalf("pending %v, want %v", f.Managed.PendingTriggers, want)
	}
	if len(f.Managed.Triggers) != 0 {
		t.Fatalf("forgotten files keep no triggers: %v", f.Managed.Triggers)
	}
	want := map[string][]string{ca: {"update_ca_certificates"}, "/etc/app.conf": {"reload_unit:app.service"}}
	if !reflect.DeepEqual(f.Managed.Removed, want) {
		t.Fatalf("removal records %v, want %v (none for the modified file)", f.Managed.Removed, want)
	}
}

// TestFileRemoveFailureRestoresRecord: a failed deletion takes back the pending triggers it added and restores the
// previous record and backoff of the path, in managed.json too (plan M22 interfaces).
func TestFileRemoveFailureRestoresRecord(t *testing.T) {
	ctx := context.Background()
	sys := fakesys.New()
	path := filepath.Join(t.TempDir(), "managed.json")
	m, err := reconcile.LoadManaged(path)
	if err != nil {
		t.Fatal(err)
	}
	f := &reconcile.File{Sys: sys, Managed: m}
	f.Apply(ctx, triggerFile(t, bundle.FileSpec{Path: "/etc/app.conf", Content: "a", Triggers: []string{"dconf_update", "reload_unit:app.service"}}))
	if err := m.RemovePending(slices.Clone(m.PendingTriggers)...); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddRemoval("/etc/app.conf", []string{"dconf_update"}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	if err := m.Failed("dconf_update", now, time.Minute, time.Hour); err != nil {
		t.Fatal(err)
	}
	sys.FailRemove = "/etc/app.conf"
	if err := f.Remove("/etc/app.conf"); err == nil {
		t.Fatal("the deletion must fail")
	}
	again, err := reconcile.LoadManaged(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(again.PendingTriggers, []string{"dconf_update"}) || !reflect.DeepEqual(again.Removed, map[string][]string{"/etc/app.conf": {"dconf_update"}}) ||
		again.Retry["dconf_update"].Failures != 1 {
		t.Fatalf("not restored: pending %v, removed %v, retry %v", again.PendingTriggers, again.Removed, again.Retry)
	}
}

// TestManagedRemovalRecordsAndBackoff: AddRemoval merges records and resets the failures of what it adds; Failed
// doubles from base to max; Due honours the backoff and a clock that went back; PruneTriggers ends records of
// shipped paths and named triggers, replaces a reload by a named restart and drops orphans (plan M22 decisions
// 73–76, 83).
func TestManagedRemovalRecordsAndBackoff(t *testing.T) {
	m := managed(t)
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	if _, err := m.AddPending([]string{"restart_unit:x.service"}); err != nil {
		t.Fatal(err)
	}
	var delays []time.Duration
	for range 11 {
		if err := m.Failed("restart_unit:x.service", now, 5*time.Minute, 24*time.Hour); err != nil {
			t.Fatal(err)
		}
		delays = append(delays, m.Retry["restart_unit:x.service"].NextAttempt.Sub(now))
	}
	want := []time.Duration{5, 10, 20, 40, 80, 160, 320, 640, 1280, 1440, 1440}
	for i := range want {
		if delays[i] != want[i]*time.Minute {
			t.Fatalf("delays %v", delays)
		}
	}
	if m.Due("restart_unit:x.service", now, 24*time.Hour) || !m.Due("restart_unit:x.service", now.Add(24*time.Hour), 24*time.Hour) ||
		!m.Due("restart_unit:x.service", now.Add(-time.Hour), 24*time.Hour) || !m.Due("dconf_update", now, 24*time.Hour) {
		t.Fatal("due")
	}
	added, err := m.AddRemoval("/etc/a", []string{"restart_unit:x.service", "dconf_update"})
	if err != nil || !slices.Equal(added, []string{"dconf_update"}) {
		t.Fatalf("added %v, %v", added, err)
	}
	if _, ok := m.Retry["restart_unit:x.service"]; ok {
		t.Fatal("AddRemoval resets the failures of a trigger it records")
	}
	if _, err := m.AddRemoval("/etc/a", []string{"update_ca_certificates"}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(m.Removed["/etc/a"], []string{"dconf_update", "restart_unit:x.service", "update_ca_certificates"}) {
		t.Fatalf("merged record %v", m.Removed["/etc/a"])
	}
	if _, err := m.AddRemoval("/etc/b", []string{"systemd_daemon_reload"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddPending([]string{"reload_unit:y.service", "reload_unit:z.service"}); err != nil {
		t.Fatal(err)
	}
	dropped, err := m.PruneTriggers([]string{"dconf_update", "restart_unit:y.service"}, []string{"/etc/b"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(dropped, []string{"reload_unit:z.service", "systemd_daemon_reload"}) {
		t.Fatalf("dropped %v", dropped)
	}
	if !reflect.DeepEqual(m.Removed, map[string][]string{"/etc/a": {"restart_unit:x.service", "update_ca_certificates"}}) {
		t.Fatalf("records %v", m.Removed)
	}
	if want := []string{"dconf_update", "restart_unit:x.service", "restart_unit:y.service", "update_ca_certificates"}; !slices.Equal(m.PendingTriggers, want) {
		t.Fatalf("pending %v", m.PendingTriggers)
	}
	if err := m.RemovePending("update_ca_certificates", "restart_unit:x.service"); err != nil || len(m.Removed) != 0 {
		t.Fatalf("records after success %v, %v", m.Removed, err)
	}
}

// TestManagedJSONCompatibility: removed_triggers and trigger_retry round-trip; a managed.json without them loads.
func TestManagedJSONCompatibility(t *testing.T) {
	path := filepath.Join(t.TempDir(), "managed.json")
	if err := os.WriteFile(path, []byte(`{"files":{"/etc/a":"00"},"pending_triggers":["dconf_update"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := reconcile.LoadManaged(path)
	if err != nil || m.Removed != nil || m.Retry != nil || !slices.Equal(m.PendingTriggers, []string{"dconf_update"}) {
		t.Fatalf("old file: %+v, %v", m, err)
	}
	if _, err := m.AddRemoval("/etc/a", []string{"dconf_update"}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	if err := m.Failed("dconf_update", now, time.Minute, time.Hour); err != nil {
		t.Fatal(err)
	}
	again, err := reconcile.LoadManaged(path)
	if err != nil || !reflect.DeepEqual(again.Removed, m.Removed) || !again.Retry["dconf_update"].NextAttempt.Equal(now.Add(time.Minute)) {
		t.Fatalf("round trip %+v, %v", again, err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), `"removed_triggers"`) || !strings.Contains(string(data), `"trigger_retry"`) {
		t.Fatalf("json %s", data)
	}
}

// TestUnitAbsent: only systemd's own not-found makes a unit absent (plan M22 decision 82).
func TestUnitAbsent(t *testing.T) {
	ctx := context.Background()
	sys := fakesys.New()
	sys.Units["app.service"] = &fakesys.Unit{State: "enabled", Active: true}
	if absent, err := reconcile.UnitAbsent(ctx, sys, "gone.service"); err != nil || !absent {
		t.Fatalf("missing unit: %v, %v", absent, err)
	}
	if absent, err := reconcile.UnitAbsent(ctx, sys, "app.service"); err != nil || absent {
		t.Fatalf("loaded unit: %v, %v", absent, err)
	}
	sys.Shows["masked.service"] = "LoadState=masked\nActiveState=inactive\n"
	if absent, _ := reconcile.UnitAbsent(ctx, sys, "masked.service"); absent {
		t.Fatal("masked is not absent")
	}
	sys.FailCmd = "systemctl show --timestamp=unix -p LoadState -p ActiveState -p SubState -p InvocationID -p NRestarts -p InactiveEnterTimestamp -p ActiveEnterTimestamp -p MainPID -p ExecStart -- gone.service"
	if absent, err := reconcile.UnitAbsent(ctx, sys, "gone.service"); err == nil || absent {
		t.Fatalf("failed query: %v, %v", absent, err)
	}
}

// deadlineSys records the deadline of every trigger command it is given.
type deadlineSys struct {
	*fakesys.System
	deadlines []time.Time
}

func (d *deadlineSys) record(ctx context.Context) {
	if dl, ok := ctx.Deadline(); ok {
		d.deadlines = append(d.deadlines, dl)
	}
}

func (d *deadlineSys) Systemctl(ctx context.Context, args ...string) (string, int, error) {
	d.record(ctx)
	return d.System.Systemctl(ctx, args...)
}

func (d *deadlineSys) UpdateCACertificates(ctx context.Context) (string, int, error) {
	d.record(ctx)
	return d.System.UpdateCACertificates(ctx)
}

func (d *deadlineSys) Dconf(ctx context.Context, args ...string) (string, int, error) {
	d.record(ctx)
	return d.System.Dconf(ctx, args...)
}

// TestRunTriggerDeadline (review 1): every trigger command gets a deadline of at most 120 s from the call, also when
// the caller's context has none.
func TestRunTriggerDeadline(t *testing.T) {
	sys := &deadlineSys{System: fakesys.New()}
	sys.Units["app.service"] = &fakesys.Unit{State: "enabled", Active: true}
	triggers := []string{"systemd_daemon_reload", "update_ca_certificates", "dconf_update", "reload_unit:app.service", "restart_unit:app.service"}
	for _, trigger := range triggers {
		start := time.Now()
		if err := reconcile.RunTrigger(context.Background(), sys, trigger); err != nil {
			t.Fatalf("%s: %v", trigger, err)
		}
		dl := sys.deadlines[len(sys.deadlines)-1]
		if dl.Before(start.Add(119*time.Second)) || dl.After(time.Now().Add(120*time.Second)) {
			t.Errorf("%s: deadline %v after the call, want 120s", trigger, dl.Sub(start))
		}
	}
	if len(sys.deadlines) != len(triggers) {
		t.Fatalf("%d of %d commands had a deadline", len(sys.deadlines), len(triggers))
	}
}
