package app_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// attentionTx opens a transaction as the superuser that the test rolls back, with helpers to insert rows and to list
// one attention kind as a role in an organization (a savepoint each, so the role and the organization stay local).
func attentionTx(t *testing.T, kind string) (tx pgx.Tx, exec func(string, ...any), org func() uuid.UUID,
	listed func(role string, asking uuid.UUID) []pgstore.ListAttentionRow) {
	t.Helper()
	env := pgtest.SharedPaddock(t)
	ctx := context.Background()
	super, err := pgx.Connect(ctx, env.Super)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = super.Close(ctx) })
	tx, err = super.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(ctx) })
	exec = func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	org = func() uuid.UUID {
		id := uuid.Must(uuid.NewV7())
		exec("INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'O', 'active')", id, "o"+id.String()[24:])
		return id
	}
	listed = func(role string, asking uuid.UUID) []pgstore.ListAttentionRow {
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
		rows, err := pgstore.New(sp).ListAttention(ctx, pgstore.ListAttentionParams{Kinds: []string{kind}, Sort: "hostname", MaxRows: 100})
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		return rows
	}
	return tx, exec, org, listed
}

// TestAttentionTriggerFailed (plan M22 decision 78): an active device with resource rows failed by a change trigger
// (message "trigger_failed: ...") is listed once with kind trigger_failed, detail the number of such rows and since
// the oldest occurred_at among them, for its own organization only and for both roles that read the attention
// function. A failed row with another message, an applied row and a device that is not active are not listed. The
// device leaves the list when a report upserts the row drift_corrected, and when a newer report no longer names it.
// Everything runs in one transaction that is rolled back.
func TestAttentionTriggerFailed(t *testing.T) {
	ctx := context.Background()
	tx, exec, org, listed := attentionTx(t, "trigger_failed")
	reported := time.Now().Add(-2 * time.Hour).Truncate(time.Microsecond)
	device := func(org uuid.UUID, hostname, state string) uuid.UUID {
		id := uuid.Must(uuid.NewV7())
		exec("INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, $3, $4)", id, org, hostname, state)
		return id
	}
	status := func(org, dev uuid.UUID, resource, state, message string, at time.Time) {
		exec(`INSERT INTO device_resource_status (device_id, organization_id, resource_id, status, message, bundle_version, occurred_at)
			VALUES ($1, $2, $3, $4, $5, 1, $6)`, dev, org, resource, state, message, at)
	}
	failing := func(org, dev uuid.UUID) {
		status(org, dev, "file:/etc/a.conf", "failed", "trigger_failed: restart_unit:a.service: exit status 1", reported)
		status(org, dev, "file:/usr/local/share/ca-certificates/x.crt", "failed", "trigger_failed: update_ca_certificates: exit status 1",
			reported.Add(time.Minute))
	}

	acme, globex := org(), org()
	broken := device(acme, "broken", "active")
	failing(acme, broken)
	status(acme, broken, "file:/etc/b.conf", "applied", "", reported)
	other := device(acme, "other-failure", "active")
	status(acme, other, "file:/etc/c.conf", "failed", "write /etc/c.conf: permission denied", reported)
	status(acme, other, "file:/etc/d.conf", "applied", "trigger_failed: not a failure", reported)
	failing(acme, device(acme, "retired", "retired"))
	foreign := device(globex, "foreign", "active")
	failing(globex, foreign)

	for _, role := range []string{"paddock_api", "paddock_worker"} {
		rows := listed(role, acme)
		if len(rows) != 1 || rows[0].DeviceID != broken || rows[0].ID != "trigger_failed:"+broken.String() || rows[0].Detail != "2" ||
			!rows[0].Since.Equal(reported) {
			t.Fatalf("%s: acme trigger_failed %+v, want only broken with detail 2 since %v", role, rows, reported)
		}
		if rows := listed(role, globex); len(rows) != 1 || rows[0].DeviceID != foreign {
			t.Fatalf("%s: globex trigger_failed %+v, want only foreign", role, rows)
		}
	}

	q := pgstore.New(tx)
	upsert, err := json.Marshal([]map[string]any{
		{"id": "file:/etc/a.conf", "status": "drift_corrected", "message": "", "changes": []string{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := q.UpsertDeviceResourceStatuses(ctx, pgstore.UpsertDeviceResourceStatusesParams{
		DeviceID: broken, OrganizationID: acme, BundleVersion: 1, OccurredAt: time.Now(), Rows: upsert,
	}); err != nil {
		t.Fatal(err)
	}
	if rows := listed("paddock_api", acme); len(rows) != 1 || rows[0].Detail != "1" {
		t.Fatalf("trigger_failed %+v after a drift_corrected upsert of one row, want broken with detail 1", rows)
	}
	if err := q.DeleteDeviceResourceStatusNotIn(ctx, pgstore.DeleteDeviceResourceStatusNotInParams{
		DeviceID: broken, ResourceIds: []string{"file:/etc/a.conf", "file:/etc/b.conf"}, BundleVersion: 2, OccurredAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	if rows := listed("paddock_api", acme); len(rows) != 0 {
		t.Fatalf("trigger_failed %+v after a newer report without the failing resource", rows)
	}

	failing(acme, device(acme, "drift", "active"))
	exec("UPDATE device_resource_status SET status = 'drift_corrected', message = '' WHERE organization_id = $1", acme)
	if rows := listed("paddock_api", acme); len(rows) != 0 {
		t.Fatalf("trigger_failed %+v after every failing row was drift_corrected", rows)
	}
}

// TestAttentionSecretsCarried (plan M22 decisions 85 and 91): an active device with two secrets_carried compile
// warnings is listed once with kind secrets_carried, detail 2 and since the older created_at, for its own organization
// only and for both roles that read the attention function; other warnings and a device that is not active are not
// listed, and the device leaves the list once its rows are gone. Everything runs in one transaction that is rolled
// back.
func TestAttentionSecretsCarried(t *testing.T) {
	_, exec, org, listed := attentionTx(t, "secrets_carried")
	first := time.Now().Add(-3 * time.Hour).Truncate(time.Microsecond)
	carrying := func(org uuid.UUID, hostname, state string) uuid.UUID {
		id := uuid.Must(uuid.NewV7())
		exec("INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, $3, $4)", id, org, hostname, state)
		exec(`INSERT INTO compile_warning (organization_id, device_id, code, params, created_at)
			VALUES ($1, $2, 'secrets_carried', '{"resource_id": "network:wifi-a"}', $3),
			       ($1, $2, 'secrets_carried', '{"resource_id": "network:wg-b"}', $3::timestamptz + interval '1 hour')`, org, id, first)
		exec("INSERT INTO compile_warning (organization_id, device_id, code) VALUES ($1, $2, 'audience_truncated')", org, id)
		return id
	}

	acme, globex := org(), org()
	laptop := carrying(acme, "laptop", "active")
	carrying(acme, "retired", "retired")
	plain := uuid.Must(uuid.NewV7())
	exec("INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, 'plain', 'active')", plain, acme)
	exec("INSERT INTO compile_warning (organization_id, device_id, code) VALUES ($1, $2, 'bundle_too_large')", acme, plain)
	foreign := carrying(globex, "foreign", "active")

	for _, role := range []string{"paddock_api", "paddock_worker"} {
		rows := listed(role, acme)
		if len(rows) != 1 || rows[0].DeviceID != laptop || rows[0].ID != "secrets_carried:"+laptop.String() || rows[0].Detail != "2" ||
			!rows[0].Since.Equal(first) {
			t.Fatalf("%s: acme secrets_carried %+v, want only laptop with detail 2 since %v", role, rows, first)
		}
		if rows := listed(role, globex); len(rows) != 1 || rows[0].DeviceID != foreign {
			t.Fatalf("%s: globex secrets_carried %+v, want only foreign", role, rows)
		}
	}

	exec("DELETE FROM compile_warning WHERE device_id = $1 AND code = 'secrets_carried'", laptop)
	if rows := listed("paddock_api", acme); len(rows) != 0 {
		t.Fatalf("secrets_carried %+v after the device's rows are gone", rows)
	}
}
