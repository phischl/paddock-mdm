package app_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/inventory"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// TestAttentionAgentBinaryChanged (PDK-1122e, plan M5a amendment 2026-12-09 i): a failing, reported
// paddock_agent_binary_known policy (inventory_policy_result.alerted_at, as the worker writes it with
// device.tamper_agent_binary_changed) is the attention kind agent_binary_changed of an active device, for its own
// organization only. It is not listed before the failure is reported, it stays apart from agent_not_running of the same
// device, and it is gone once the policy passes again. Everything runs in one transaction that is rolled back; the
// reads run as paddock_api.
func TestAttentionAgentBinaryChanged(t *testing.T) {
	env := pgtest.SharedPaddock(t)
	ctx := context.Background()
	super, err := pgx.Connect(ctx, env.Super)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = super.Close(ctx) })
	tx, err := super.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	org := func() uuid.UUID {
		id := uuid.Must(uuid.NewV7())
		exec("INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'O', 'active')", id, "o"+id.String()[24:])
		return id
	}
	device := func(org uuid.UUID, hostname string) uuid.UUID {
		id := uuid.Must(uuid.NewV7())
		exec("INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, $3, 'active')", id, org, hostname)
		return id
	}
	q := pgstore.New(tx)
	result := func(dev, org uuid.UUID, policy string, passing bool) {
		t.Helper()
		now := time.Now()
		if err := q.UpsertPolicyResult(ctx, pgstore.UpsertPolicyResultParams{
			DeviceID: dev, OrganizationID: org, PolicyKey: policy, Passing: passing, EvaluatedAt: &now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	reported := func(dev uuid.UUID, policy string) {
		t.Helper()
		if err := q.MarkAgentNotRunningReported(ctx, pgstore.MarkAgentNotRunningReportedParams{DeviceID: dev, PolicyKey: policy}); err != nil {
			t.Fatal(err)
		}
	}
	listed := func(asking uuid.UUID) []pgstore.ListAttentionRow {
		t.Helper()
		sp, err := tx.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sp.Rollback(ctx) }()
		if _, err := sp.Exec(ctx, "SET LOCAL ROLE paddock_api"); err != nil {
			t.Fatal(err)
		}
		if _, err := sp.Exec(ctx, "SELECT set_config('paddock.org_id', $1, true)", asking.String()); err != nil {
			t.Fatal(err)
		}
		rows, err := pgstore.New(sp).ListAttention(ctx, pgstore.ListAttentionParams{
			Kinds: []string{"agent_binary_changed", "agent_not_running"}, Sort: "hostname", MaxRows: 100,
		})
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	kinds := func(rows []pgstore.ListAttentionRow) map[string]string {
		out := map[string]string{}
		for _, r := range rows {
			out[r.Kind] = r.Hostname
		}
		return out
	}

	acme, globex := org(), org()
	replaced := device(acme, "replaced")
	other := device(globex, "other")
	result(replaced, acme, inventory.PolicyAgentBinaryKnown, false)
	result(other, globex, inventory.PolicyAgentBinaryKnown, false)

	if got := listed(acme); len(got) != 0 {
		t.Fatalf("acme lists %+v before the failure is reported, want nothing", got)
	}

	reported(replaced, inventory.PolicyAgentBinaryKnown)
	var alertedAt time.Time
	if err := tx.QueryRow(ctx, "SELECT alerted_at FROM inventory_policy_result WHERE device_id = $1 AND policy_key = $2",
		replaced, inventory.PolicyAgentBinaryKnown).Scan(&alertedAt); err != nil {
		t.Fatal(err)
	}
	rows := listed(acme)
	if len(rows) != 1 {
		t.Fatalf("acme lists %+v, want one agent_binary_changed row", rows)
	}
	if r := rows[0]; r.Kind != "agent_binary_changed" || r.DeviceID != replaced || r.ID != "agent_binary_changed:"+replaced.String() ||
		r.Detail != "" || !r.Since.Equal(alertedAt) {
		t.Fatalf("row %+v, want agent_binary_changed of %v since %v with an empty detail", r, replaced, alertedAt)
	}
	if got := listed(globex); len(got) != 0 {
		t.Fatalf("globex lists %+v, want nothing: the reported device belongs to acme", got)
	}

	result(replaced, acme, inventory.PolicyAgentRunning, false)
	reported(replaced, inventory.PolicyAgentRunning)
	rows = listed(acme)
	if got := kinds(rows); len(rows) != 2 || got["agent_binary_changed"] != "replaced" || got["agent_not_running"] != "replaced" {
		t.Fatalf("acme lists %+v, want one agent_binary_changed and one agent_not_running row", rows)
	}
	for _, r := range rows {
		if r.ID != r.Kind+":"+replaced.String() {
			t.Errorf("row %+v: id does not match its kind", r)
		}
	}

	result(replaced, acme, inventory.PolicyAgentBinaryKnown, true)
	rows = listed(acme)
	if len(rows) != 1 || rows[0].Kind != "agent_not_running" {
		t.Fatalf("acme lists %+v after the binary policy passed, want only agent_not_running", rows)
	}
}
