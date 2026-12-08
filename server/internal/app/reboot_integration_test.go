package app_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/reboot"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

func rebootInvalidCases(valid reboot.Settings) []reboot.Settings {
	mutate := func(f func(*reboot.Settings)) reboot.Settings {
		s := valid
		f(&s)
		return s
	}
	return []reboot.Settings{
		mutate(func(s *reboot.Settings) { s.Mode = "force" }),
		mutate(func(s *reboot.Settings) { s.DeadlineDays = s.NotifyAfterDays }),
		mutate(func(s *reboot.Settings) { s.DeadlineDays = 61 }),
		mutate(func(s *reboot.Settings) { s.NotifyAfterDays = 31 }),
		mutate(func(s *reboot.Settings) { s.MaxDeferrals = 11 }),
		mutate(func(s *reboot.Settings) { s.DeferralHours = 0 }),
	}
}

// TestRebootSettings (PDK-1165, ADR 0058): operators set the organization's reboot policy with one audit event per
// attempt carrying the new and the old values, the ranges are checked with 422 invalid_request, an auditor reads but
// does not write, and without a row the mode is off.
func TestRebootSettings(t *testing.T) {
	h := newPrivilegesHarness(t)
	pool, err := db.NewOrgPool(context.Background(), pgtest.SharedPaddock(t).API, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	policies := app.NewRebootPolicies(h.runner, pool)
	operator := h.account(t, principal.RoleOrgOperator, false)
	auditor := h.account(t, principal.RoleOrgAuditor, false)
	ctx := func(p principal.Principal) context.Context { return principal.With(context.Background(), p) }

	if s, err := policies.GetSettings(ctx(auditor)); err != nil || s.Mode != reboot.ModeOff || s.UpdatedAt != nil {
		t.Fatalf("default settings = %+v, %v", s, err)
	}
	enforce := reboot.Settings{Mode: reboot.ModeEnforce, NotifyAfterDays: 1, DeadlineDays: 7, MaxDeferrals: 3, DeferralHours: 24}
	invalid := rebootInvalidCases(enforce)
	got := h.during(t, func() {
		if _, err := policies.UpdateSettings(ctx(auditor), enforce); !errors.Is(err, problem.Forbidden) {
			t.Errorf("auditor update = %v", err)
		}
		for _, bad := range invalid {
			if _, err := policies.UpdateSettings(ctx(operator), bad); !errors.Is(err, problem.InvalidRequestUnprocessed) {
				t.Errorf("update %+v = %v", bad, err)
			}
		}
	})
	want := []string{"settings.reboot_changed:denied:forbidden"}
	for range invalid {
		want = append(want, "settings.reboot_changed:failure:invalid_request")
	}
	if !slices.Equal(got, want) {
		t.Fatalf("actions %v", got)
	}
	if s, err := policies.GetSettings(ctx(auditor)); err != nil || s.Mode != reboot.ModeOff {
		t.Fatalf("settings after refused writes = %+v, %v", s, err)
	}

	s, err := policies.UpdateSettings(ctx(operator), enforce)
	if err != nil || s.Settings != enforce || s.UpdatedAt == nil {
		t.Fatalf("update = %+v, %v", s, err)
	}
	ev := h.lastEvent(t)
	if ev.Params["mode"] != "enforce" || ev.Params["deadline_days"] != float64(7) ||
		ev.Params["old_mode"] != "off" || ev.Params["old_deadline_days"] != float64(7) {
		t.Fatalf("changed event %+v", ev.Params)
	}
	notify := reboot.Settings{Mode: reboot.ModeNotify, NotifyAfterDays: 2, DeadlineDays: 14, MaxDeferrals: 0, DeferralHours: 1}
	if _, err := policies.UpdateSettings(ctx(operator), notify); err != nil {
		t.Fatalf("replace = %v", err)
	}
	if ev := h.lastEvent(t); ev.Params["mode"] != "notify" || ev.Params["old_mode"] != "enforce" || ev.Params["old_max_deferrals"] != float64(3) {
		t.Fatalf("replaced event %+v", ev.Params)
	}
	if s, err := policies.GetSettings(ctx(auditor)); err != nil || s.Settings != notify {
		t.Fatalf("get = %+v, %v", s, err)
	}
}

// TestRebootGroupPolicy (PDK-1165, ADR 0058): write roles set and remove a device group's override with one audit
// event per attempt, the ranges are checked, a group without an override and another organization's group are not
// found.
func TestRebootGroupPolicy(t *testing.T) {
	h := newPrivilegesHarness(t)
	pool, err := db.NewOrgPool(context.Background(), pgtest.SharedPaddock(t).API, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	policies := app.NewRebootPolicies(h.runner, pool)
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
	notify := reboot.Settings{Mode: reboot.ModeNotify, NotifyAfterDays: 1, DeadlineDays: 14, MaxDeferrals: 3, DeferralHours: 24}

	got := h.during(t, func() {
		if _, err := policies.SetGroupPolicy(ctx(auditor), group, notify); !errors.Is(err, problem.Forbidden) {
			t.Errorf("auditor set = %v", err)
		}
		bad := notify
		bad.DeadlineDays = bad.NotifyAfterDays
		if _, err := policies.SetGroupPolicy(ctx(operator), group, bad); !errors.Is(err, problem.InvalidRequestUnprocessed) {
			t.Errorf("deadline not after notify = %v", err)
		}
		if err := policies.DeleteGroupPolicy(ctx(operator), group); !errors.Is(err, problem.NotFound) {
			t.Errorf("delete without a policy = %v", err)
		}
		if _, err := policies.GroupPolicy(ctx(auditor), group); !errors.Is(err, problem.NotFound) {
			t.Errorf("get without a policy = %v", err)
		}
	})
	want := []string{"device_group.reboot_policy_changed:denied:forbidden", "device_group.reboot_policy_changed:failure:invalid_request",
		"device_group.reboot_policy_removed:failure:not_found"}
	if !slices.Equal(got, want) {
		t.Fatalf("actions %v", got)
	}

	row, err := policies.SetGroupPolicy(ctx(operator), group, notify)
	if err != nil || app.RebootOf(row) != notify {
		t.Fatalf("set = %+v, %v", row, err)
	}
	if ev := h.lastEvent(t); ev.Params["name"] != "laptops" || ev.Params["mode"] != "notify" || ev.Params["old_mode"] != nil {
		t.Fatalf("changed event %+v", ev.Params)
	}
	enforce := reboot.Settings{Mode: reboot.ModeEnforce, NotifyAfterDays: 0, DeadlineDays: 3, MaxDeferrals: 1, DeferralHours: 12}
	if _, err := policies.SetGroupPolicy(ctx(operator), group, enforce); err != nil {
		t.Fatalf("replace = %v", err)
	}
	if ev := h.lastEvent(t); ev.Params["mode"] != "enforce" || ev.Params["old_mode"] != "notify" || ev.Params["old_deadline_days"] != float64(14) {
		t.Fatalf("replaced event %+v", ev.Params)
	}
	if row, err := policies.GroupPolicy(ctx(auditor), group); err != nil || app.RebootOf(row) != enforce {
		t.Fatalf("get = %+v, %v", row, err)
	}

	other := uuid.Must(uuid.NewV7())
	otherGroup := uuid.Must(uuid.NewV7())
	exec("INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'O', 'active')", other, "o"+other.String()[24:])
	exec("INSERT INTO device_group (id, organization_id, name) VALUES ($1, $2, 'foreign')", otherGroup, other)
	exec(`INSERT INTO device_group_reboot_policy (organization_id, device_group_id, mode, notify_after_days, deadline_days,
		max_deferrals, deferral_hours) VALUES ($1, $2, 'enforce', 1, 7, 3, 24)`, other, otherGroup)
	if _, err := policies.GroupPolicy(ctx(auditor), otherGroup); !errors.Is(err, problem.NotFound) {
		t.Fatalf("foreign get = %v", err)
	}
	if _, err := policies.SetGroupPolicy(ctx(operator), otherGroup, notify); !errors.Is(err, problem.NotFound) {
		t.Fatalf("foreign set = %v", err)
	}
	if err := policies.DeleteGroupPolicy(ctx(operator), otherGroup); !errors.Is(err, problem.NotFound) {
		t.Fatalf("foreign delete = %v", err)
	}

	if err := policies.DeleteGroupPolicy(ctx(operator), group); err != nil {
		t.Fatalf("delete = %v", err)
	}
	if ev := h.lastEvent(t); ev.Params["mode"] != "enforce" || ev.Params["name"] != "laptops" {
		t.Fatalf("removed event %+v", ev.Params)
	}
	if _, err := policies.GroupPolicy(ctx(auditor), group); !errors.Is(err, problem.NotFound) {
		t.Fatalf("get after delete = %v", err)
	}
}

// recompiles counts the state changes queued for the compiler in scope for id.
func recompiles(t *testing.T, h privilegesHarness, scope string, id uuid.UUID) int {
	t.Helper()
	var n int
	if err := h.super.QueryRow(context.Background(), "SELECT count(*) FROM outbox WHERE payload->>'scope' = $1 AND payload->>'id' = $2",
		scope, id.String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestRebootWritesQueueRecompile (PDK-1165): a settings write queues a state change for the organization, a group
// override write and its removal queue one for the group, and a refused write queues none.
func TestRebootWritesQueueRecompile(t *testing.T) {
	h := newPrivilegesHarness(t)
	pool, err := db.NewOrgPool(context.Background(), pgtest.SharedPaddock(t).API, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	policies := app.NewRebootPolicies(h.runner, pool)
	ctx := principal.With(context.Background(), h.account(t, principal.RoleOrgOperator, false))
	group := uuid.Must(uuid.NewV7())
	if _, err := h.super.Exec(context.Background(), `INSERT INTO device_group (id, organization_id, name) VALUES ($1, $2, 'queue')`, group, h.org); err != nil {
		t.Fatal(err)
	}
	valid := reboot.Settings{Mode: reboot.ModeNotify, NotifyAfterDays: 1, DeadlineDays: 7, MaxDeferrals: 3, DeferralHours: 24}
	invalid := valid
	invalid.DeadlineDays = invalid.NotifyAfterDays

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
