package db_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// orgKeyParents are the ten parents with a key table (ADR 0055 amendment 2026-11-16 (4) decision 14).
var orgKeyParents = []string{"device", "device_group", "app_user", "software_catalog_entry", "notification_destination",
	"user_group", "permission_profile", "config_rollout", "software_source", "notification_delivery"}

type execQuerier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// expectKeysMatchParents asserts that every key table holds exactly one key per row of its parent and no key without
// a parent.
func expectKeysMatchParents(ctx context.Context, t *testing.T, q execQuerier) {
	t.Helper()
	for _, p := range orgKeyParents {
		var missing, orphans int
		if err := q.QueryRow(ctx, fmt.Sprintf(`SELECT
			(SELECT count(*) FROM %[1]s p WHERE NOT EXISTS (SELECT 1 FROM %[1]s_org_key k
			  WHERE k.organization_id = p.organization_id AND k.id = p.id)),
			(SELECT count(*) FROM %[1]s_org_key k WHERE NOT EXISTS (SELECT 1 FROM %[1]s p
			  WHERE p.organization_id = k.organization_id AND p.id = k.id))`, p)).Scan(&missing, &orphans); err != nil {
			t.Fatal(err)
		}
		if missing != 0 || orphans != 0 {
			t.Errorf("%s: %d rows without a key, %d keys without a row", p, missing, orphans)
		}
	}
}

func expectSQLState(t *testing.T, err error, state, what string) {
	t.Helper()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != state {
		t.Fatalf("%s: got %v, want SQLSTATE %s", what, err, state)
	}
}

// orgKeyOrgs inserts two organizations as the superuser and removes them and the rows the test leaves at the end.
func orgKeyOrgs(t *testing.T, super *pgx.Conn) (a, b uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	a, b = uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	orgs := []uuid.UUID{a, b}
	t.Cleanup(func() {
		// The settings rows come from the organization insert triggers (migrations 00007, 00074, 00130).
		for _, table := range []string{"compile_warning", "device", "software_source_org_key",
			"notification_delivery_org_key", "organization_login_settings", "organization_privacy_settings",
			"organization_patch_sla"} {
			if _, err := super.Exec(ctx, "DELETE FROM "+table+" WHERE organization_id = ANY($1)", orgs); err != nil {
				t.Errorf("remove the %s rows: %v", table, err)
			}
		}
		if _, err := super.Exec(ctx, "DELETE FROM organization WHERE id = ANY($1)", orgs); err != nil {
			t.Errorf("remove the organizations: %v", err)
		}
	})
	if _, err := super.Exec(ctx, "INSERT INTO organization (id, slug, name, status) VALUES ($1, $3, $3, 'active'), "+
		"($2, $4, $4, 'active')", a, b, "okey-a-"+a.String()[24:], "okey-b-"+b.String()[24:]); err != nil {
		t.Fatal(err)
	}
	return a, b
}

// TestOrganizationKeyTriggers covers the key tables' triggers and foreign keys (ADR 0055 amendment 2026-11-16 (4)
// decision 14, PDK-1095 step 5): keys follow inserts and deletes of their parents, an upsert that updates creates no
// key, and the composite key keeps a child and its parent in one organization.
func TestOrganizationKeyTriggers(t *testing.T) {
	ctx := context.Background()
	super, err := pgx.Connect(ctx, sharedPaddock(t).Super)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = super.Close(ctx) })
	a, b := orgKeyOrgs(t, super)
	devA, devB := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	if _, err := super.Exec(ctx, "INSERT INTO device (id, organization_id, hostname, state) VALUES "+
		"($1, $2, 'okey-a', 'active'), ($3, $4, 'okey-b', 'active')", devA, a, devB, b); err != nil {
		t.Fatal(err)
	}
	keys := func(q execQuerier, id uuid.UUID) int {
		t.Helper()
		var n int
		if err := q.QueryRow(ctx, "SELECT count(*) FROM device_org_key WHERE id = $1", id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	t.Run("an insert creates the key", func(t *testing.T) {
		var org uuid.UUID
		if err := super.QueryRow(ctx, "SELECT organization_id FROM device_org_key WHERE id = $1", devA).Scan(&org); err != nil {
			t.Fatal(err)
		}
		if org != a {
			t.Fatalf("key of device A in organization %s, want %s", org, a)
		}
		expectKeysMatchParents(ctx, t, super)
	})

	t.Run("an upsert that updates creates no key", func(t *testing.T) {
		tx, err := super.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		// The parent's foreign key to its key is deferred, so the key can be missing until the commit.
		if _, err := tx.Exec(ctx, "DELETE FROM device_org_key WHERE id = $1", devA); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, 'okey-a', "+
			"'active') ON CONFLICT (id) DO UPDATE SET hostname = 'okey-a2'", devA, a); err != nil {
			t.Fatal(err)
		}
		if n := keys(tx, devA); n != 0 {
			t.Fatalf("the update path created %d keys", n)
		}
	})

	t.Run("a delete removes the keys and cascades", func(t *testing.T) {
		tx, err := super.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, "INSERT INTO compile_warning (organization_id, device_id, code) VALUES ($1, $2, 'okey')",
			a, devA); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, "DELETE FROM device WHERE id = ANY($1)", []uuid.UUID{devA, devB}); err != nil {
			t.Fatal(err)
		}
		if n := keys(tx, devA) + keys(tx, devB); n != 0 {
			t.Fatalf("%d keys left after deleting their devices", n)
		}
		var warnings int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM compile_warning WHERE device_id = $1", devA).Scan(&warnings); err != nil {
			t.Fatal(err)
		}
		if warnings != 0 {
			t.Fatalf("%d compile warnings left after deleting their device", warnings)
		}
		expectKeysMatchParents(ctx, t, tx)
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit: %v", err)
		}
		if _, err := super.Exec(ctx, "INSERT INTO device (id, organization_id, hostname, state) VALUES "+
			"($1, $2, 'okey-a', 'active'), ($3, $4, 'okey-b', 'active')", devA, a, devB, b); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("a child cannot reference a device of another organization", func(t *testing.T) {
		_, err := super.Exec(ctx, "INSERT INTO compile_warning (organization_id, device_id, code) VALUES ($1, $2, 'okey')",
			a, devB)
		expectSQLState(t, err, "23503", "compile warning of organization A for the device of organization B")
		expectKeysMatchParents(ctx, t, super)
	})

	t.Run("moving a device to another organization fails at commit", func(t *testing.T) {
		tx, err := super.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, "UPDATE device SET organization_id = $1 WHERE id = $2", b, devA); err != nil {
			t.Fatalf("the update failed before the commit: %v", err)
		}
		expectSQLState(t, tx.Commit(ctx), "23503", "commit of the moved device")
		expectKeysMatchParents(ctx, t, super)
	})

	t.Run("deleting the key of a device fails at commit", func(t *testing.T) {
		tx, err := super.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, "DELETE FROM device_org_key WHERE id = $1", devA); err != nil {
			t.Fatalf("the delete failed before the commit: %v", err)
		}
		expectSQLState(t, tx.Commit(ctx), "23503", "commit of the deleted key")
		expectKeysMatchParents(ctx, t, super)
	})
}

// roleTx begins a transaction on a new connection of dsn; with org set it sets paddock.org_id for the transaction.
func roleTx(t *testing.T, dsn string, org *uuid.UUID) pgx.Tx {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(ctx) })
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(ctx) })
	if org != nil {
		if _, err := tx.Exec(ctx, "SELECT set_config('paddock.org_id', $1, true)", org.String()); err != nil {
			t.Fatal(err)
		}
	}
	return tx
}

func visibleKeys(t *testing.T, tx pgx.Tx, table string, org uuid.UUID) (int, error) {
	t.Helper()
	var n int
	err := tx.QueryRow(context.Background(), "SELECT count(*) FROM "+table+" WHERE organization_id = $1", org).Scan(&n)
	return n, err
}

// TestOrganizationKeyTablePolicies covers the three key-table policies that ADR 0055 amendment 2026-12-08 (5) decision
// 19 reduces to their organization_id conjunct (PDK-1095 step 5, main's merge condition of decisions-alpha12 §3): as
// the policy's role, another organization's keys can be neither inserted nor seen, a missing organization context
// fails closed, and the role's own organization works. paddock_api and paddock_platform insert into the key table
// with the column grant they hold on notification_delivery's organization_id and id.
func TestOrganizationKeyTablePolicies(t *testing.T) {
	ctx := context.Background()
	env := sharedPaddock(t)
	super, err := pgx.Connect(ctx, env.Super)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = super.Close(ctx) })
	a, b := orgKeyOrgs(t, super)
	platformOrg := uuid.Nil
	seeded := map[string][]uuid.UUID{
		"software_source_org_key":       {a, b},
		"notification_delivery_org_key": {a, b, platformOrg},
	}
	for table, orgs := range seeded {
		for _, org := range orgs {
			if _, err := super.Exec(ctx, "INSERT INTO "+table+" VALUES ($1, $2)", org, uuid.Must(uuid.NewV7())); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Cleanup(func() {
		if _, err := super.Exec(ctx, "DELETE FROM notification_delivery_org_key WHERE organization_id = $1", platformOrg); err != nil {
			t.Errorf("remove the platform key: %v", err)
		}
	})

	t.Run("pg_policies hold the reduced policies", func(t *testing.T) {
		const tenant = "(organization_id = (current_setting('paddock.org_id'::text))::uuid)"
		want := map[string]string{
			"notification_delivery_org_key.platform_test": "PERMISSIVE {paddock_platform} INSERT  " +
				"(organization_id = '00000000-0000-0000-0000-000000000000'::uuid)",
			"notification_delivery_org_key.tenant_test":     "PERMISSIVE {paddock_api} INSERT  " + tenant,
			"software_source_org_key.worker_paddock_source": "PERMISSIVE {paddock_worker} ALL " + tenant + " " + tenant,
		}
		for key, w := range want {
			table, name, _ := strings.Cut(key, ".")
			var got string
			if err := super.QueryRow(ctx, `SELECT permissive || ' ' || roles::text || ' ' || cmd || ' ' ||
				coalesce(qual, '') || ' ' || coalesce(with_check, '') FROM pg_policies
				WHERE schemaname = 'public' AND tablename = $1 AND policyname = $2`, table, name).Scan(&got); err != nil {
				t.Fatalf("%s: %v", key, err)
			}
			if got != w {
				t.Errorf("%s: got %q, want %q", key, got, w)
			}
		}
	})

	t.Run("paddock_worker on software_source_org_key", func(t *testing.T) {
		t.Run("another organization's key is rejected and invisible", func(t *testing.T) {
			tx := roleTx(t, env.Worker, &a)
			if _, err := tx.Exec(ctx, "SAVEPOINT s"); err != nil {
				t.Fatal(err)
			}
			_, err := tx.Exec(ctx, "INSERT INTO software_source_org_key VALUES ($1, $2)", b, uuid.Must(uuid.NewV7()))
			expectSQLState(t, err, "42501", "insert of organization B's key in organization A")
			if !strings.Contains(err.Error(), "row-level security") {
				t.Fatalf("rejected for another reason than row-level security: %v", err)
			}
			if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT s"); err != nil {
				t.Fatal(err)
			}
			if n, err := visibleKeys(t, tx, "software_source_org_key", b); err != nil || n != 0 {
				t.Fatalf("organization A sees %d keys of organization B (%v)", n, err)
			}
		})
		t.Run("a missing organization context fails closed", func(t *testing.T) {
			tx := roleTx(t, env.Worker, nil)
			if _, err := tx.Exec(ctx, "SAVEPOINT s"); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, "INSERT INTO software_source_org_key VALUES ($1, $2)", a, uuid.Must(uuid.NewV7())); err == nil {
				t.Fatal("insert without organization context succeeded")
			}
			if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT s"); err != nil {
				t.Fatal(err)
			}
			if n, err := visibleKeys(t, tx, "software_source_org_key", a); err == nil {
				t.Fatalf("select without organization context saw %d keys", n)
			}
		})
		t.Run("the own organization works", func(t *testing.T) {
			tx := roleTx(t, env.Worker, &a)
			if _, err := tx.Exec(ctx, "INSERT INTO software_source_org_key VALUES ($1, $2)", a, uuid.Must(uuid.NewV7())); err != nil {
				t.Fatalf("insert of an own key: %v", err)
			}
			if n, err := visibleKeys(t, tx, "software_source_org_key", a); err != nil || n != 2 {
				t.Fatalf("organization A sees %d of its 2 keys (%v)", n, err)
			}
		})
	})

	for _, c := range []struct {
		role, dsn  string
		own, other uuid.UUID
		// context is the organization context the role runs with; the platform policies use none.
		context *uuid.UUID
	}{
		{role: "paddock_api", dsn: env.API, own: a, other: b, context: &a},
		{role: "paddock_platform", dsn: env.Platform, own: platformOrg, other: a},
	} {
		t.Run(c.role+" on notification_delivery_org_key", func(t *testing.T) {
			insert := func(tx pgx.Tx, org uuid.UUID) error {
				_, err := tx.Exec(ctx, "INSERT INTO notification_delivery_org_key VALUES ($1, $2)", org, uuid.Must(uuid.NewV7()))
				return err
			}
			t.Run("another organization's key is rejected and invisible", func(t *testing.T) {
				tx := roleTx(t, c.dsn, c.context)
				if _, err := tx.Exec(ctx, "SAVEPOINT s"); err != nil {
					t.Fatal(err)
				}
				err := insert(tx, c.other)
				expectSQLState(t, err, "42501", "insert of another organization's key")
				if !strings.Contains(err.Error(), "row-level security") {
					t.Fatalf("rejected for another reason than row-level security: %v", err)
				}
				if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT s"); err != nil {
					t.Fatal(err)
				}
				if n, err := visibleKeys(t, tx, "notification_delivery_org_key", c.other); err != nil || n != 0 {
					t.Fatalf("%s sees %d keys of another organization (%v)", c.role, n, err)
				}
			})
			t.Run("a missing organization context fails closed", func(t *testing.T) {
				tx := roleTx(t, c.dsn, nil)
				if _, err := tx.Exec(ctx, "SAVEPOINT s"); err != nil {
					t.Fatal(err)
				}
				// Without a context the API role fails on current_setting; the platform policies use no context and
				// admit only the platform organization.
				target := c.other
				if c.context != nil {
					target = c.own
				}
				if err := insert(tx, target); err == nil {
					t.Fatal("insert without organization context succeeded")
				}
				if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT s"); err != nil {
					t.Fatal(err)
				}
				if n, err := visibleKeys(t, tx, "notification_delivery_org_key", target); err == nil && n != 0 {
					t.Fatalf("select without organization context saw %d keys", n)
				}
			})
			t.Run("the own organization works", func(t *testing.T) {
				tx := roleTx(t, c.dsn, c.context)
				if err := insert(tx, c.own); err != nil {
					t.Fatalf("insert of an own key: %v", err)
				}
				if n, err := visibleKeys(t, tx, "notification_delivery_org_key", c.own); err != nil || n != 2 {
					t.Fatalf("%s sees %d of its 2 keys (%v)", c.role, n, err)
				}
			})
		})
	}
}

// explainBuffers returns the shared buffers that the check query of a foreign key into device_org_key reads for org
// and id under plan_cache_mode mode.
func explainBuffers(ctx context.Context, t *testing.T, conn *pgx.Conn, table, mode string, org, id uuid.UUID) int {
	t.Helper()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	name := "okey_" + table + "_" + mode
	for _, stmt := range []string{
		"SET LOCAL plan_cache_mode = " + mode,
		"PREPARE " + name + " (uuid, uuid) AS SELECT 1 FROM ONLY " + table +
			" x WHERE organization_id = $1 AND id = $2 FOR KEY SHARE OF x",
	} {
		if _, err := tx.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { _, _ = conn.Exec(ctx, "DEALLOCATE "+name) }()
	var out []byte
	// EXPLAIN is a utility statement and takes no bind parameters; uuid.UUID formats only hex digits and dashes.
	if err := tx.QueryRow(ctx, fmt.Sprintf("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) EXECUTE %s('%s', '%s')", name, org,
		id)).Scan(&out); err != nil {
		t.Fatal(err)
	}
	var plans []struct {
		Plan struct {
			Hit  int `json:"Shared Hit Blocks"`
			Read int `json:"Shared Read Blocks"`
		} `json:"Plan"`
	}
	if err := json.Unmarshal(out, &plans); err != nil || len(plans) != 1 {
		t.Fatalf("explain output %s: %v", out, err)
	}
	return plans[0].Plan.Hit + plans[0].Plan.Read
}

// deviceBlocks returns the blocks of table device and of each of its indexes that all sessions read so far.
func deviceBlocks(ctx context.Context, t *testing.T, conn *pgx.Conn) map[string]int64 {
	t.Helper()
	if _, err := conn.Exec(ctx, "SELECT pg_stat_clear_snapshot()"); err != nil {
		t.Fatal(err)
	}
	rows, err := conn.Query(ctx, `SELECT 'heap', coalesce(heap_blks_read, 0) + coalesce(heap_blks_hit, 0)
		FROM pg_statio_user_tables WHERE relid = 'device'::regclass
		UNION ALL SELECT indexrelname, idx_blks_read + idx_blks_hit FROM pg_statio_user_indexes
		WHERE relid IN ('device'::regclass, 'device_org_key'::regclass)`)
	if err != nil {
		t.Fatal(err)
	}
	blocks := map[string]int64{}
	for rows.Next() {
		var name string
		var n int64
		if err := rows.Scan(&name, &n); err != nil {
			t.Fatal(err)
		}
		blocks[name] = n
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return blocks
}

// TestOrganizationKeyCheckUnderStaleStatistics reproduces PDK-1091 against the key table (ADR 0055 amendment
// 2026-11-16 (4) decision 16, PDK-1095 step 4): 20 000 one-device organizations are analyzed, then one organization
// of 10 000 devices is added without ANALYZE. The foreign-key check of a child of its last device reads at most 10
// shared buffers in the custom and in the generic plan, and 2 000 device_command inserts read no index of device led
// by organization_id. The single-column foreign key device_command (device_id) → device (id) still reads device_pkey
// and the device row, a bounded number of blocks per insert.
func TestOrganizationKeyCheckUnderStaleStatistics(t *testing.T) {
	if testing.Short() {
		t.Skip("seeds 30 000 devices in an own database")
	}
	ctx := context.Background()
	// An own database: the statistics must know only the one-device organizations, and the block counters of device
	// must see only this test's inserts.
	env := pgtest.StartPaddock(t)
	super, err := pgx.Connect(ctx, env.Super)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = super.Close(ctx) })
	large := uuid.Must(uuid.NewV7())
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		// Autoanalyze would record the large organization within a minute (decision 17) and hide the state under test.
		{sql: "ALTER TABLE device SET (autovacuum_enabled = false)"},
		{sql: "ALTER TABLE device_org_key SET (autovacuum_enabled = false)"},
		{sql: "INSERT INTO organization (id, slug, name, status) SELECT uuidv7(), 'kst-' || g, 'kst-' || g, 'active' " +
			"FROM generate_series(1, 20000) g"},
		{sql: "INSERT INTO device (id, organization_id, hostname, state) SELECT uuidv7(), id, 'one', 'active' " +
			"FROM organization WHERE slug LIKE 'kst-%'"},
		{sql: "ANALYZE device, device_org_key"},
		{sql: "INSERT INTO organization (id, slug, name, status) VALUES ($1, 'kst-large', 'kst-large', 'active')",
			args: []any{large}},
		{sql: "INSERT INTO device (id, organization_id, hostname, state) SELECT uuidv7(), $1, 'big-' || g, 'active' " +
			"FROM generate_series(1, 10000) g", args: []any{large}},
	} {
		if _, err := super.Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatalf("seed: %s: %v", stmt.sql, err)
		}
	}
	rows, err := super.Query(ctx, "SELECT id FROM device WHERE organization_id = $1 ORDER BY id DESC LIMIT 2000", large)
	if err != nil {
		t.Fatal(err)
	}
	devices, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil || len(devices) != 2000 {
		t.Fatalf("devices of the large organization: %d (%v)", len(devices), err)
	}
	last := devices[0]

	staleParent := 0
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		keyBuffers := explainBuffers(ctx, t, super, "device_org_key", mode, large, last)
		parentBuffers := explainBuffers(ctx, t, super, "device", mode, large, last)
		t.Logf("%s: check on device_org_key %d shared buffers, the same check on device %d", mode, keyBuffers,
			parentBuffers)
		staleParent = max(staleParent, parentBuffers)
		if keyBuffers > 10 {
			t.Errorf("%s: the check on device_org_key read %d shared buffers, want at most 10", mode, keyBuffers)
		}
	}
	// Without a slow check on device the seed no longer reproduces the stale statistics, and the bound above proves
	// nothing.
	if staleParent <= 10 {
		t.Errorf("the check on device read at most %d shared buffers in both plan modes; the stale-statistics seed "+
			"no longer reproduces the organization scan", staleParent)
	}

	inserter, err := pgx.Connect(ctx, env.Super)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inserter.Close(ctx) })
	insert := func(ids []uuid.UUID, commit bool) {
		t.Helper()
		batch := &pgx.Batch{}
		for _, id := range ids {
			batch.Queue("INSERT INTO device_command (id, organization_id, device_id, type, status, expires_at) "+
				"VALUES (uuidv7(), $1, $2, 'okey', 'pending', now() + interval '1 day')", large, id)
		}
		tx, err := inserter.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err := tx.SendBatch(ctx, batch).Close(); err != nil {
			t.Fatal(err)
		}
		if commit {
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The session's first foreign-key checks read the metapage of every index of device once to plan them; a session
	// of the pool has done so long before.
	insert(devices[:10], false)
	// The statistics of a session reach the shared counters only when it is idle; forced, so that the reads see them.
	for _, c := range []*pgx.Conn{super, inserter} {
		if _, err := c.Exec(ctx, "SELECT pg_stat_force_next_flush()"); err != nil {
			t.Fatal(err)
		}
	}
	before := deviceBlocks(ctx, t, super)
	start := time.Now()
	insert(devices, true)
	elapsed := time.Since(start)
	if _, err := inserter.Exec(ctx, "SELECT pg_stat_force_next_flush()"); err != nil {
		t.Fatal(err)
	}
	after := deviceBlocks(ctx, t, super)
	t.Logf("2 000 device_command inserts in %s; blocks before %v, after %v", elapsed, before, after)

	if after["device_org_key_pkey"]+after["device_org_key_id_key"] <=
		before["device_org_key_pkey"]+before["device_org_key_id_key"] {
		t.Fatal("the inserts read no block of device_org_key: the counters did not reach this session")
	}
	for name, n := range after {
		switch {
		case strings.HasPrefix(name, "device_org_key"):
		case name == "heap" || name == "device_pkey":
			// device_command (device_id) → device (id): one lookup in device_pkey and one heap block per insert.
			if read := n - before[name]; read > 4*int64(len(devices)) {
				t.Errorf("%s of device: %d blocks read by %d inserts, want at most 4 per insert", name, read, len(devices))
			}
		case n != before[name]:
			t.Errorf("index %s of device: %d blocks read by the inserts, want none", name, n-before[name])
		}
	}
}
