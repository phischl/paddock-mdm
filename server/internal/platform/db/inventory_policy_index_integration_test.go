package db_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// TestInventoryPolicyResultOrganizationIndex (PDK-1122e, plan M5a amendment 2026-12-09 j, J-2.1): the organization
// index of inventory_policy_result is (organization_id, passing), the index of 00149 is gone, and the deletion's
// lookups by organization (plan M17 amendment q: the EXISTS of paddock_offboard_finalize and
// paddock_offboard_delete_batch_from, and that function's batch delete) are still index scans on its first column for
// an organization next to a large one. Everything runs in one transaction that is rolled back.
func TestInventoryPolicyResultOrganizationIndex(t *testing.T) {
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, sharedPaddock(t).Super)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var old bool
	if err := tx.QueryRow(ctx, "SELECT to_regclass('public.inventory_policy_result_org_idx') IS NOT NULL").Scan(&old); err != nil {
		t.Fatal(err)
	}
	if old {
		t.Fatal("inventory_policy_result_org_idx still exists next to inventory_policy_result_org_passing_idx")
	}

	small, large := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{"INSERT INTO organization (id, slug, name, status) VALUES ($1, $3, $3, 'active'), ($2, $4, $4, 'active')",
			[]any{small, large, "ipr-s-" + small.String()[24:], "ipr-l-" + large.String()[24:]}},
		{"INSERT INTO device (id, organization_id, hostname, state) SELECT gen_random_uuid(), $1, 'ipr-' || i, 'active' " +
			"FROM generate_series(1, $2::int) i", []any{small, 10}},
		{"INSERT INTO device (id, organization_id, hostname, state) SELECT gen_random_uuid(), $1, 'ipr-' || i, 'active' " +
			"FROM generate_series(1, $2::int) i", []any{large, 5000}},
		{"INSERT INTO inventory_policy_result (device_id, organization_id, policy_key, passing, updated_at) " +
			"SELECT d.id, d.organization_id, 'p' || k, k % 3 <> 0, now() FROM device d, generate_series(1, 4) k " +
			"WHERE d.organization_id = ANY($1)", []any{[]uuid.UUID{small, large}}},
		// ANALYZE counts the rows this transaction inserted, so the plans below see both organizations.
		{"ANALYZE inventory_policy_result", nil},
	} {
		if _, err := tx.Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatalf("%s: %v", stmt.sql, err)
		}
	}

	// The statements of paddock_offboard_finalize and paddock_offboard_delete_batch_from (migrations 00132, 00138) for
	// this table, which has no self-referencing foreign key and so no guard; EXECUTE plans them with the values.
	for name, query := range map[string]string{
		"exists": "SELECT EXISTS (SELECT 1 FROM public.inventory_policy_result WHERE organization_id = $1)",
		"delete batch": "WITH d AS (DELETE FROM public.inventory_policy_result x WHERE x.ctid = ANY (ARRAY(SELECT y.ctid " +
			"FROM public.inventory_policy_result y WHERE y.organization_id = $1 LIMIT $2)) AND x.organization_id = $1 " +
			"RETURNING 1) SELECT count(*) FROM d",
	} {
		args := []any{small}
		if strings.Contains(query, "$2") {
			args = append(args, 1000)
		}
		rows, err := tx.Query(ctx, "EXPLAIN (COSTS OFF) "+query, args...)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var plan []string
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, line)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		text := strings.Join(plan, "\n")
		if !strings.Contains(text, "inventory_policy_result_org_passing_idx") {
			t.Errorf("%s does not use inventory_policy_result_org_passing_idx:\n%s", name, text)
		}
		if strings.Contains(text, "Seq Scan on inventory_policy_result") {
			t.Errorf("%s scans inventory_policy_result:\n%s", name, text)
		}
		if !strings.Contains(text, "Index Cond: (organization_id = ") {
			t.Errorf("%s has no index condition on organization_id:\n%s", name, text)
		}
		t.Logf("%s:\n%s", name, text)
	}
}
