package app_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// TestAttentionBundleTooLarge (plan M22 decision 68): a bundle_too_large compile warning is the attention kind
// bundle_too_large of an active device, with the warning's created_at as since and its bytes as detail, for its own
// organization only and for both roles that read the attention function (the API for the page, the worker for
// findings); a device that is not active is not listed, and the row is gone once the compiler replaced the warning.
// Everything runs in one transaction that is rolled back.
func TestAttentionBundleTooLarge(t *testing.T) {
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
	refused := func(org uuid.UUID, hostname, state string) uuid.UUID {
		id := uuid.Must(uuid.NewV7())
		exec("INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, $3, $4)", id, org, hostname, state)
		exec(`INSERT INTO compile_warning (organization_id, device_id, code, params, created_at)
			VALUES ($1, $2, 'bundle_too_large', '{"bytes": 13000000, "limit": 12582912}', now() - interval '2 hours')`, org, id)
		exec("INSERT INTO compile_warning (organization_id, device_id, code) VALUES ($1, $2, 'audience_truncated')", org, id)
		return id
	}
	listed := func(role string, asking uuid.UUID) []pgstore.ListAttentionRow {
		t.Helper()
		sp, err := tx.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sp.Rollback(ctx) }()
		if _, err := sp.Exec(ctx, "SET LOCAL ROLE "+role); err != nil {
			t.Fatal(err)
		}
		if _, err := sp.Exec(ctx, "SELECT set_config('paddock.org_id', $1, true)", asking.String()); err != nil {
			t.Fatal(err)
		}
		rows, err := pgstore.New(sp).ListAttention(ctx, pgstore.ListAttentionParams{Kinds: []string{"bundle_too_large"}, Sort: "hostname", MaxRows: 100})
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		return rows
	}

	acme, globex := org(), org()
	big := refused(acme, "big", "active")
	refused(acme, "retired", "retired")
	other := refused(globex, "other", "active")
	var created time.Time
	if err := tx.QueryRow(ctx, "SELECT created_at FROM compile_warning WHERE device_id = $1 AND code = 'bundle_too_large'", big).Scan(&created); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"paddock_api", "paddock_worker"} {
		rows := listed(role, acme)
		if len(rows) != 1 || rows[0].DeviceID != big || rows[0].ID != "bundle_too_large:"+big.String() || rows[0].Detail != "13000000" ||
			!rows[0].Since.Equal(created) {
			t.Fatalf("%s: acme bundle_too_large %+v, want only big since %v", role, rows, created)
		}
		if rows := listed(role, globex); len(rows) != 1 || rows[0].DeviceID != other {
			t.Fatalf("%s: globex bundle_too_large %+v, want only other", role, rows)
		}
	}

	exec("DELETE FROM compile_warning WHERE device_id = $1", big)
	if rows := listed("paddock_api", acme); len(rows) != 0 {
		t.Fatalf("bundle_too_large %+v after the compiler replaced the warning", rows)
	}
}
