package app_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/platform/httpx"
	"github.com/phischl/paddock-mdm/server/internal/ports"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// baselineKeys lists the policy keys stored for the device, sorted.
func (h inventoryHarness) baselineKeys(t *testing.T, dev uuid.UUID) []string {
	t.Helper()
	rows, err := h.super.Query(context.Background(),
		"SELECT policy_key FROM inventory_policy_result WHERE device_id = $1 ORDER BY policy_key", dev)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	return keys
}

func (h inventoryHarness) selectBaseline(t *testing.T, org uuid.UUID, enabled bool, excepted ...string) {
	t.Helper()
	ctx := context.Background()
	for _, q := range []string{"DELETE FROM organization_baseline_exception WHERE organization_id = $1",
		"DELETE FROM organization_baseline WHERE organization_id = $1"} {
		if _, err := h.super.Exec(ctx, q, org); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.super.Exec(ctx, "INSERT INTO organization_baseline (organization_id, enabled) VALUES ($1, $2)", org, enabled); err != nil {
		t.Fatal(err)
	}
	for _, key := range excepted {
		if _, err := h.super.Exec(ctx, "INSERT INTO organization_baseline_exception (organization_id, check_key, reason) VALUES ($1, $2, 'VMs')",
			org, key); err != nil {
			t.Fatal(err)
		}
	}
}

type baselineEvent struct {
	Outcome string
	Params  map[string]any
}

// eventsOf returns the audit events of the code in the organization, oldest first.
func (h inventoryHarness) eventsOf(t *testing.T, org uuid.UUID, code audit.Code) []baselineEvent {
	t.Helper()
	rows, err := h.super.Query(context.Background(),
		"SELECT outcome, params FROM action WHERE organization_id = $1 AND code = $2 ORDER BY started_at", org, string(code))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []baselineEvent
	for rows.Next() {
		var e baselineEvent
		if err := rows.Scan(&e.Outcome, &e.Params); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

// TestStoreHostBaselineSelection (plan M21 decision 8): the worker keeps a bl_* result only while the organization has
// the baseline on and the check has no exception, deletes the stored one that no longer qualifies in the same store,
// and stores disk_encrypted and the agent policies as before.
func TestStoreHostBaselineSelection(t *testing.T) {
	h := newInventoryHarness(t)
	org, dev := h.device(t, uuid.Nil, uuid.NewString(), "active")
	other, otherDev := h.device(t, uuid.Nil, uuid.NewString(), "active")
	inv := ports.HostInventory{Policies: []ports.PolicyResult{
		{Key: "bl_secure_boot_enabled", Passing: false}, {Key: "bl_aslr_enabled", Passing: true},
		{Key: "disk_encrypted", Passing: true}, {Key: "paddock_agent_running", Passing: true}}}
	store := func(org, dev uuid.UUID) string {
		t.Helper()
		if err := h.sync.StoreHost(systemCtx(org), dev, "1", inv); err != nil {
			t.Fatal(err)
		}
		return strings.Join(h.baselineKeys(t, dev), " ")
	}
	const plain = "disk_encrypted paddock_agent_running"
	if got := store(org, dev); got != plain {
		t.Fatalf("no selection: stored %q", got)
	}
	h.selectBaseline(t, org, true)
	if got := store(org, dev); got != "bl_aslr_enabled bl_secure_boot_enabled "+plain {
		t.Fatalf("baseline on: stored %q", got)
	}
	h.selectBaseline(t, org, true, "bl_secure_boot_enabled")
	if got := store(org, dev); got != "bl_aslr_enabled "+plain {
		t.Fatalf("exception: stored %q", got)
	}
	h.selectBaseline(t, org, false)
	if got := store(org, dev); got != plain {
		t.Fatalf("baseline off again: stored %q", got)
	}
	h.selectBaseline(t, org, true)
	if got := store(other, otherDev); got != plain {
		t.Fatalf("another organization's choice leaks: stored %q", got)
	}
}

// TestPurgeBaselineResults (plan M21 decision 8): rows of a host the round does not read again are deleted once per
// change of the selection; disk_encrypted stays; the same selection costs no delete.
func TestPurgeBaselineResults(t *testing.T) {
	h := newInventoryHarness(t)
	org, dev := h.device(t, uuid.Nil, uuid.NewString(), "active")
	seed := func() {
		t.Helper()
		for _, key := range []string{"bl_secure_boot_enabled", "bl_aslr_enabled", "disk_encrypted"} {
			if _, err := h.super.Exec(context.Background(), `INSERT INTO inventory_policy_result
				(device_id, organization_id, policy_key, passing, updated_at) VALUES ($1, $2, $3, true, now())
				ON CONFLICT DO NOTHING`, dev, org, key); err != nil {
				t.Fatal(err)
			}
		}
	}
	purge := func(known string) (string, string) {
		t.Helper()
		fp, err := h.sync.PurgeBaselineResults(systemCtx(org), known)
		if err != nil {
			t.Fatal(err)
		}
		return fp, strings.Join(h.baselineKeys(t, dev), " ")
	}
	seed()
	h.selectBaseline(t, org, true)
	fp, got := purge("")
	if got != "bl_aslr_enabled bl_secure_boot_enabled disk_encrypted" {
		t.Fatalf("baseline on: %q", got)
	}
	h.selectBaseline(t, org, true, "bl_secure_boot_enabled")
	fp, got = purge(fp)
	if got != "bl_aslr_enabled disk_encrypted" {
		t.Fatalf("exception: %q", got)
	}
	seed()
	if _, got = purge(fp); got != "bl_aslr_enabled bl_secure_boot_enabled disk_encrypted" {
		t.Fatalf("an unchanged selection must not delete: %q", got)
	}
	h.selectBaseline(t, org, false)
	if _, got = purge(fp); got != "disk_encrypted" {
		t.Fatalf("baseline off: %q", got)
	}
}

// TestBaselineFailedAttention (plan M21 decision 10): a device with a stored baseline result failing for more than 24
// hours has the attention condition baseline_failed with the number of such results; a recent failure, a passing
// result and another organization's device have none.
func TestBaselineFailedAttention(t *testing.T) {
	h := newInventoryHarness(t)
	org, old := h.device(t, uuid.Nil, uuid.NewString(), "active")
	_, fresh := h.device(t, org, uuid.NewString(), "active")
	_, passing := h.device(t, org, uuid.NewString(), "active")
	other, foreign := h.device(t, uuid.Nil, uuid.NewString(), "active")
	insert := func(org, dev uuid.UUID, key string, pass bool, age time.Duration) {
		t.Helper()
		var since *time.Time
		if !pass {
			v := time.Now().Add(-age)
			since = &v
		}
		if _, err := h.super.Exec(context.Background(), `INSERT INTO inventory_policy_result
			(device_id, organization_id, policy_key, passing, updated_at, failing_since) VALUES ($1, $2, $3, $4, now(), $5)`,
			dev, org, key, pass, since); err != nil {
			t.Fatal(err)
		}
	}
	insert(org, old, "bl_secure_boot_enabled", false, 30*time.Hour)
	insert(org, old, "bl_aslr_enabled", false, 25*time.Hour)
	insert(org, old, "bl_ptrace_restricted", false, time.Hour)
	insert(org, old, "disk_encrypted", false, 100*time.Hour)
	insert(org, fresh, "bl_secure_boot_enabled", false, 2*time.Hour)
	insert(org, passing, "bl_secure_boot_enabled", true, 0)
	insert(other, foreign, "bl_secure_boot_enabled", false, 48*time.Hour)

	pool, err := db.NewOrgPool(context.Background(), pgtest.SharedPaddock(t).API, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	res, err := app.NewAttention(pool).List(roleCtx(org, principal.RoleOrgAuditor), app.AttentionQuery{
		Page: app.ListPage{Sort: "kind", Limit: 10}, Kinds: []string{"baseline_failed"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Count != 1 || res.Items[0].DeviceID != old || res.Items[0].Detail != "2" {
		t.Fatalf("attention %+v", res)
	}
	if want := time.Now().Add(-6 * time.Hour); res.Items[0].Since.Sub(want).Abs() > time.Minute {
		t.Errorf("since %s, want about %s", res.Items[0].Since, want)
	}
}

// TestBaselineSettingsUpdate (plan M21 decision 7): the audit event names enabled and the added and removed
// exceptions with their reasons; a changed reason counts as added; a bad write records a failure and changes nothing;
// operators and auditors read but are denied the write.
func TestBaselineSettingsUpdate(t *testing.T) {
	h := newInventoryHarness(t)
	org, _ := h.device(t, uuid.Nil, uuid.NewString(), "active")
	env := pgtest.SharedPaddock(t)
	ctx := context.Background()
	apiPool, err := db.NewOrgPool(ctx, env.API, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(apiPool.Close)
	platform, err := db.NewPlatformPool(ctx, env.Platform, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(platform.Close)
	baseline := app.NewBaseline(app.NewActionRunner(apiPool, platform, httpx.RequestID), apiPool)
	admin := roleCtx(org, principal.RoleOrgAdmin)

	first := []app.BaselineExceptionInput{{CheckKey: "bl_secure_boot_enabled", Reason: "VMs"}, {CheckKey: "bl_aslr_enabled", Reason: "Legacy"}}
	if _, err := baseline.Update(admin, true, first); err != nil {
		t.Fatal(err)
	}
	second := []app.BaselineExceptionInput{{CheckKey: "bl_secure_boot_enabled", Reason: "Virtual machines"}}
	got, err := baseline.Update(admin, true, second)
	if err != nil || len(got.Exceptions) != 1 || got.Exceptions[0].Reason != "Virtual machines" {
		t.Fatalf("second update %+v %v", got, err)
	}
	events := h.eventsOf(t, org, audit.CodeSettingsBaselineChanged)
	if len(events) != 2 {
		t.Fatalf("%d events", len(events))
	}
	last := events[1]
	added, _ := last.Params["exceptions_added"].([]any)
	removed, _ := last.Params["exceptions_removed"].([]any)
	if last.Outcome != string(audit.OutcomeSuccess) || last.Params["enabled"] != true || len(added) != 1 || len(removed) != 1 ||
		added[0].(map[string]any)["reason"] != "Virtual machines" || removed[0].(map[string]any)["check_key"] != "bl_aslr_enabled" {
		t.Fatalf("event %+v", last)
	}

	for name, in := range map[string][]app.BaselineExceptionInput{
		"unknown key":  {{CheckKey: "bl_nope", Reason: "VMs"}},
		"short reason": {{CheckKey: "bl_aslr_enabled", Reason: " x "}},
		"long reason":  {{CheckKey: "bl_aslr_enabled", Reason: strings.Repeat("x", 501)}},
	} {
		if _, err := baseline.Update(admin, false, in); !errors.Is(err, problem.InvalidRequestUnprocessed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if kept, err := baseline.Get(admin); err != nil || !kept.Enabled || len(kept.Exceptions) != 1 {
		t.Fatalf("refused writes changed the selection: %+v %v", kept, err)
	}
	for _, role := range []principal.Role{principal.RoleOrgOperator, principal.RoleOrgAuditor} {
		if _, err := baseline.Update(roleCtx(org, role), false, nil); !errors.Is(err, problem.Forbidden) {
			t.Errorf("%s write: %v", role, err)
		}
		if _, err := baseline.Get(roleCtx(org, role)); err != nil {
			t.Errorf("%s read: %v", role, err)
		}
	}
}
