package app_test

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/desktop"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

func idleMinutes(n int) *int { return &n }

func newDesktopPolicies(t *testing.T, h privilegesHarness) *app.DesktopPolicies {
	t.Helper()
	pool, err := db.NewOrgPool(context.Background(), pgtest.SharedPaddock(t).API, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return app.NewDesktopPolicies(h.runner, pool)
}

// TestDesktopSettings (PDK-1189, ADR 0062): operators set the organization's desktop policy with one audit event per
// attempt carrying the new and the old values, an idle lock outside 1 to 60 minutes is 422 invalid_request, an auditor
// reads but does not write, without a row the policy is off, and switching it on without an idle lock sets 10 minutes.
func TestDesktopSettings(t *testing.T) {
	h := newPrivilegesHarness(t)
	policies := newDesktopPolicies(t, h)
	operator := h.account(t, principal.RoleOrgOperator, false)
	auditor := h.account(t, principal.RoleOrgAuditor, false)
	ctx := func(p principal.Principal) context.Context { return principal.With(context.Background(), p) }

	if s, err := policies.GetSettings(ctx(auditor)); err != nil || s.Enabled || s.UpdatedAt != nil || !s.LockOnSuspend {
		t.Fatalf("default settings = %+v, %v", s, err)
	}
	on := desktop.Settings{Enabled: true, IdleLockMinutes: idleMinutes(10), LockOnSuspend: true, DisableAutomount: true}
	got := h.during(t, func() {
		if _, err := policies.UpdateSettings(ctx(auditor), on); !errors.Is(err, problem.Forbidden) {
			t.Errorf("auditor update = %v", err)
		}
		for _, bad := range []int{0, 61, -1} {
			in := on
			in.IdleLockMinutes = idleMinutes(bad)
			if _, err := policies.UpdateSettings(ctx(operator), in); !errors.Is(err, problem.InvalidRequestUnprocessed) {
				t.Errorf("idle lock %d = %v", bad, err)
			}
		}
	})
	want := []string{"settings.desktop_changed:denied:forbidden", "settings.desktop_changed:failure:invalid_request",
		"settings.desktop_changed:failure:invalid_request", "settings.desktop_changed:failure:invalid_request"}
	if !slices.Equal(got, want) {
		t.Fatalf("actions %v", got)
	}
	if s, err := policies.GetSettings(ctx(auditor)); err != nil || s.Enabled {
		t.Fatalf("settings after refused writes = %+v, %v", s, err)
	}

	s, err := policies.UpdateSettings(ctx(operator), on)
	if err != nil || !reflect.DeepEqual(s.Settings, on) || s.UpdatedAt == nil {
		t.Fatalf("update = %+v, %v", s, err)
	}
	ev := h.lastEvent(t)
	if ev.Params["enabled"] != true || ev.Params["idle_lock_minutes"] != float64(10) || ev.Params["disable_automount"] != true ||
		ev.Params["old_enabled"] != false || ev.Params["old_idle_lock_minutes"] != nil {
		t.Fatalf("changed event %+v", ev.Params)
	}

	// While the policy stays on, no idle lock leaves it unmanaged.
	unmanaged := desktop.Settings{Enabled: true, HideUserList: true}
	if s, err := policies.UpdateSettings(ctx(operator), unmanaged); err != nil || s.IdleLockMinutes != nil || s.LockOnSuspend {
		t.Fatalf("unmanaged idle lock = %+v, %v", s, err)
	}
	if ev := h.lastEvent(t); ev.Params["old_idle_lock_minutes"] != float64(10) || ev.Params["idle_lock_minutes"] != nil {
		t.Fatalf("unmanaged event %+v", ev.Params)
	}
	off := desktop.Settings{LockOnSuspend: true}
	if _, err := policies.UpdateSettings(ctx(operator), off); err != nil {
		t.Fatalf("switch off = %v", err)
	}

	// Switching on without an idle lock sets the default.
	s, err = policies.UpdateSettings(ctx(operator), desktop.Settings{Enabled: true})
	if err != nil || s.IdleLockMinutes == nil || *s.IdleLockMinutes != desktop.DefaultIdleLockMinutes {
		t.Fatalf("default idle lock = %+v, %v", s, err)
	}
	if ev := h.lastEvent(t); ev.Params["idle_lock_minutes"] != float64(10) || ev.Params["old_enabled"] != false {
		t.Fatalf("default event %+v", ev.Params)
	}
}

// TestDesktopGroupPolicy (PDK-1189, ADR 0062): write roles set and remove a device group's override with one audit
// event per attempt, the range is checked, a group without an override and another organization's group are not
// found.
func TestDesktopGroupPolicy(t *testing.T) {
	h := newPrivilegesHarness(t)
	policies := newDesktopPolicies(t, h)
	operator := h.account(t, principal.RoleOrgOperator, false)
	auditor := h.account(t, principal.RoleOrgAuditor, false)
	ctx := func(p principal.Principal) context.Context { return principal.With(context.Background(), p) }
	group := uuid.Must(uuid.NewV7())
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.super.Exec(context.Background(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO device_group (id, organization_id, name) VALUES ($1, $2, 'laptops')`, group, h.org)
	strict := desktop.Settings{Enabled: true, IdleLockMinutes: idleMinutes(5), DisableTelemetry: true}

	got := h.during(t, func() {
		if _, err := policies.SetGroupPolicy(ctx(auditor), group, strict); !errors.Is(err, problem.Forbidden) {
			t.Errorf("auditor set = %v", err)
		}
		bad := strict
		bad.IdleLockMinutes = idleMinutes(0)
		if _, err := policies.SetGroupPolicy(ctx(operator), group, bad); !errors.Is(err, problem.InvalidRequestUnprocessed) {
			t.Errorf("idle lock 0 = %v", err)
		}
		if err := policies.DeleteGroupPolicy(ctx(operator), group); !errors.Is(err, problem.NotFound) {
			t.Errorf("delete without a policy = %v", err)
		}
		if _, err := policies.GroupPolicy(ctx(auditor), group); !errors.Is(err, problem.NotFound) {
			t.Errorf("get without a policy = %v", err)
		}
	})
	want := []string{"device_group.desktop_policy_changed:denied:forbidden", "device_group.desktop_policy_changed:failure:invalid_request",
		"device_group.desktop_policy_removed:failure:not_found"}
	if !slices.Equal(got, want) {
		t.Fatalf("actions %v", got)
	}

	row, err := policies.SetGroupPolicy(ctx(operator), group, strict)
	if err != nil || !reflect.DeepEqual(app.DesktopOf(row), strict) {
		t.Fatalf("set = %+v, %v", row, err)
	}
	if ev := h.lastEvent(t); ev.Params["name"] != "laptops" || ev.Params["idle_lock_minutes"] != float64(5) || ev.Params["old_enabled"] != nil {
		t.Fatalf("changed event %+v", ev.Params)
	}
	// A boolean set only in this group's row is stored with it; the idle lock may stay unset.
	lenient := desktop.Settings{Enabled: true, DisableAutomount: true}
	if _, err := policies.SetGroupPolicy(ctx(operator), group, lenient); err != nil {
		t.Fatalf("replace = %v", err)
	}
	if ev := h.lastEvent(t); ev.Params["disable_automount"] != true || ev.Params["idle_lock_minutes"] != nil || ev.Params["old_idle_lock_minutes"] != float64(5) {
		t.Fatalf("replaced event %+v", ev.Params)
	}
	if row, err := policies.GroupPolicy(ctx(auditor), group); err != nil || !reflect.DeepEqual(app.DesktopOf(row), lenient) {
		t.Fatalf("get = %+v, %v", row, err)
	}

	other := uuid.Must(uuid.NewV7())
	otherGroup := uuid.Must(uuid.NewV7())
	exec("INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'O', 'active')", other, "o"+other.String()[24:])
	exec("INSERT INTO device_group (id, organization_id, name) VALUES ($1, $2, 'foreign')", otherGroup, other)
	exec(`INSERT INTO device_group_desktop_policy (organization_id, device_group_id, enabled) VALUES ($1, $2, true)`, other, otherGroup)
	if _, err := policies.GroupPolicy(ctx(auditor), otherGroup); !errors.Is(err, problem.NotFound) {
		t.Fatalf("foreign get = %v", err)
	}
	if _, err := policies.SetGroupPolicy(ctx(operator), otherGroup, strict); !errors.Is(err, problem.NotFound) {
		t.Fatalf("foreign set = %v", err)
	}
	if err := policies.DeleteGroupPolicy(ctx(operator), otherGroup); !errors.Is(err, problem.NotFound) {
		t.Fatalf("foreign delete = %v", err)
	}

	if err := policies.DeleteGroupPolicy(ctx(operator), group); err != nil {
		t.Fatalf("delete = %v", err)
	}
	if ev := h.lastEvent(t); ev.Params["disable_automount"] != true || ev.Params["name"] != "laptops" {
		t.Fatalf("removed event %+v", ev.Params)
	}
	if _, err := policies.GroupPolicy(ctx(auditor), group); !errors.Is(err, problem.NotFound) {
		t.Fatalf("get after delete = %v", err)
	}
}

// TestDesktopWritesQueueRecompile (PDK-1189): a settings write queues a state change for the organization, a group
// override write and its removal queue one for the group, and a refused write queues none.
func TestDesktopWritesQueueRecompile(t *testing.T) {
	h := newPrivilegesHarness(t)
	policies := newDesktopPolicies(t, h)
	ctx := principal.With(context.Background(), h.account(t, principal.RoleOrgOperator, false))
	group := uuid.Must(uuid.NewV7())
	if _, err := h.super.Exec(context.Background(), `INSERT INTO device_group (id, organization_id, name) VALUES ($1, $2, 'queue')`, group, h.org); err != nil {
		t.Fatal(err)
	}
	valid := desktop.Settings{Enabled: true, IdleLockMinutes: idleMinutes(10)}
	invalid := valid
	invalid.IdleLockMinutes = idleMinutes(61)

	orgBefore := recompiles(t, h, statechange.ScopeOrg, h.org)
	if _, err := policies.UpdateSettings(ctx, invalid); err == nil {
		t.Fatal("invalid settings accepted")
	}
	if _, err := policies.SetGroupPolicy(ctx, group, invalid); err == nil {
		t.Fatal("invalid override accepted")
	}
	if n := recompiles(t, h, statechange.ScopeOrg, h.org) - orgBefore; n != 0 || recompiles(t, h, statechange.ScopeDeviceGroup, group) != 0 {
		t.Fatalf("refused writes queued recompiles (%d for the organization)", n)
	}
	if _, err := policies.UpdateSettings(ctx, valid); err != nil {
		t.Fatal(err)
	}
	if n := recompiles(t, h, statechange.ScopeOrg, h.org) - orgBefore; n != 1 {
		t.Fatalf("settings write queued %d organization recompiles, want 1", n)
	}
	if _, err := policies.SetGroupPolicy(ctx, group, valid); err != nil {
		t.Fatal(err)
	}
	if n := recompiles(t, h, statechange.ScopeDeviceGroup, group); n != 1 {
		t.Fatalf("override write queued %d group recompiles, want 1", n)
	}
	if err := policies.DeleteGroupPolicy(ctx, group); err != nil {
		t.Fatal(err)
	}
	if n := recompiles(t, h, statechange.ScopeDeviceGroup, group); n != 2 {
		t.Fatalf("override removal: %d group recompiles in total, want 2", n)
	}
}
