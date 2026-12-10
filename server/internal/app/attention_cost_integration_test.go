package app_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// TestAttentionCurrentKeyOnce (PDK-027, migration 00042): the attention list, its counts and the overview evaluate
// the current release (paddock_current_agent_version, a SECURITY DEFINER lookup) a fixed number of times per query,
// not once per active device; at 10 000 devices the per-device lookup cost about 0.5 s per query
// (docs/operations/capacity.md). Since migration 00044 (PDK-090, ADR 0028) the same holds for the version key
// (paddock_version_key): the devices' keys are the stored column device_status.agent_version_key, computed at insert,
// so a query only computes the current release's key. The calls are counted with the transaction's function
// statistics, so the test pins the behaviour, not a plan's text. Everything runs in one transaction that is rolled
// back.
func TestAttentionCurrentKeyOnce(t *testing.T) {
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
	exec("SET LOCAL track_functions = 'all'")
	org := uuid.Must(uuid.NewV7())
	exec("INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'O', 'active')", org, "o"+org.String()[24:])
	versions := []string{"500.0.0", "499.9.9", "500.2.0", "not-a-version"}
	devices := 0
	addDevices := func(n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			id := uuid.Must(uuid.NewV7())
			exec("INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, 'h', 'active')", id, org)
			exec("INSERT INTO device_status (device_id, organization_id, agent_version) VALUES ($1, $2, $3)", id, org, versions[devices%len(versions)])
			devices++
		}
	}
	exec("INSERT INTO agent_release (version, status, created_by, published_at) VALUES ('500.0.0', 'published', 't', now()) ON CONFLICT (version) DO UPDATE SET status = 'published'")
	exec(`INSERT INTO agent_rollout (version, status, started_by, updated_at) VALUES ('500.0.0', 'completed', 't', '2300-01-01T00:00:00Z')
		ON CONFLICT (version) DO UPDATE SET status = 'completed', updated_at = EXCLUDED.updated_at`)

	outdated := []string{"agent_outdated"}
	queries := map[string]func(q *pgstore.Queries) (int64, error){
		"ListAttention": func(q *pgstore.Queries) (int64, error) {
			rows, err := q.ListAttention(ctx, pgstore.ListAttentionParams{Sort: "-since", MaxRows: 100})
			return int64(len(rows)), err
		},
		"ListAttention agent_outdated": func(q *pgstore.Queries) (int64, error) {
			rows, err := q.ListAttention(ctx, pgstore.ListAttentionParams{Kinds: outdated, Sort: "-since", MaxRows: 100})
			return int64(len(rows)), err
		},
		"CountAttention": func(q *pgstore.Queries) (int64, error) {
			return q.CountAttention(ctx, pgstore.CountAttentionParams{CountLimit: 10001})
		},
		"ListAttentionDevices": func(q *pgstore.Queries) (int64, error) {
			rows, err := q.ListAttentionDevices(ctx, pgstore.ListAttentionDevicesParams{Sort: "-severity", MaxRows: 100})
			return int64(len(rows)), err
		},
		"ListAttentionDevices agent_outdated": func(q *pgstore.Queries) (int64, error) {
			rows, err := q.ListAttentionDevices(ctx, pgstore.ListAttentionDevicesParams{Kinds: outdated, Sort: "-severity", MaxRows: 100})
			return int64(len(rows)), err
		},
		"CountAttentionDevices": func(q *pgstore.Queries) (int64, error) {
			return q.CountAttentionDevices(ctx, pgstore.CountAttentionDevicesParams{CountLimit: 10001})
		},
		"OverviewAttention": func(q *pgstore.Queries) (int64, error) {
			r, err := q.OverviewAttention(ctx)
			return int64(r.Conditions), err
		},
		"OverviewUpdates": func(q *pgstore.Queries) (int64, error) {
			r, err := q.OverviewUpdates(ctx)
			return int64(r.AgentOutdated), err
		},
	}
	functions := []string{"paddock_current_agent_version()", "paddock_version_key(text)"}
	calls := func() [2]int64 {
		t.Helper()
		var n [2]int64
		for i, fn := range functions {
			if err := tx.QueryRow(ctx, "SELECT coalesce(pg_stat_get_xact_function_calls($1::text::regprocedure), 0)", fn).Scan(&n[i]); err != nil {
				t.Fatal(err)
			}
		}
		return n
	}
	// measure runs every query as the API role and returns how often each called the functions.
	measure := func() map[string][2]int64 {
		t.Helper()
		out := map[string][2]int64{}
		for name, run := range queries {
			before := calls()
			sp, err := tx.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := sp.Exec(ctx, "SET LOCAL ROLE paddock_api"); err != nil {
				t.Fatal(err)
			}
			if _, err := sp.Exec(ctx, "SELECT set_config('paddock.org_id', $1, true)", org.String()); err != nil {
				t.Fatal(err)
			}
			n, err := run(pgstore.New(sp))
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			_ = sp.Rollback(ctx)
			// Half of the devices are outdated (older or no semantic version); every query sees at least those.
			if n < int64(devices/2) {
				t.Errorf("%s: %d rows or conditions, want at least %d", name, n, devices/2)
			}
			after := calls()
			out[name] = [2]int64{after[0] - before[0], after[1] - before[1]}
		}
		return out
	}
	// A query may name the current key more than once (each a single evaluation), so the test pins that the number
	// of calls does not grow with the fleet rather than an exact count.
	addDevices(8)
	small := measure()
	addDevices(32)
	for name, got := range measure() {
		for i, fn := range functions {
			if small[name][i] < 1 || got[i] != small[name][i] || got[i] >= 8 {
				t.Errorf("%s: %s called %d times for 8 devices, %d times for %d devices; want a constant from 1 to 7",
					name, fn, small[name][i], got[i], devices)
			}
		}
	}
}

// TestAttentionDevicesGenericPlan (PDK-094, restated by PDK-1283 as ADR 0055 amendment 2026-12-09 (8) condition 6
// requires): the device view of the attention list and its count read the view attention_condition once and keep
// their optional filters (q, kinds, device_id) out of it. pgx reuses prepared statements, so after five executions
// PostgreSQL may run a generic plan; with a filter such as "$1 IS NULL OR hostname ILIKE $1" pushed into the view's
// branches, that plan expects almost no rows and probes the view's tables once per device (list and count about
// 300 ms at 10 000 stale devices, capacity.md). Behind the function paddock_attention_conditions no table node of the
// view is visible, so the test pins what the property guarded: each of the two queries, run seven times (the sixth
// and seventh with pgx's generic plan eligible) for a small organization next to one with many more devices, reads a
// number of tuples that depends on the small organization only (it never reads the large one's rows) and returns only
// the small organization's devices.
func TestAttentionDevicesGenericPlan(t *testing.T) {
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
	const ownDevices, foreignDevices = 30, 3000
	orgs := [2]uuid.UUID{uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())}
	for _, org := range orgs {
		if _, err := tx.Exec(ctx, "INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'O', 'active')", org, "o"+org.String()[24:]); err != nil {
			t.Fatal(err)
		}
	}
	for i, org := range orgs {
		n := ownDevices
		if i == 1 {
			n = foreignDevices
		}
		for _, stmt := range []string{
			"INSERT INTO device (id, organization_id, hostname, state) SELECT gen_random_uuid(), $1, 'h' || g, 'active' FROM generate_series(1, $2::int) g",
			"INSERT INTO device_status (device_id, organization_id, agent_version) SELECT id, organization_id, '1.0.0' FROM device WHERE organization_id = $1",
			"INSERT INTO device_alert (id, organization_id, device_id, kind, raised_at) SELECT gen_random_uuid(), organization_id, id, 'stale_warning', now() FROM device WHERE organization_id = $1",
		} {
			args := []any{org}
			if strings.Contains(stmt, "$2") {
				args = append(args, n)
			}
			if _, err := tx.Exec(ctx, stmt, args...); err != nil {
				t.Fatalf("%s: %v", stmt, err)
			}
		}
	}
	// Without statistics the planner prefers a sequential scan of a table this small, which passes the other
	// organization's rows before the row-level security filter drops them.
	for _, table := range []string{"device", "device_status", "device_alert"} {
		if _, err := tx.Exec(ctx, "ANALYZE "+table); err != nil {
			t.Fatal(err)
		}
	}
	ownIDs := map[string]bool{}
	rows, err := tx.Query(ctx, "SELECT id::text FROM device WHERE organization_id = $1", orgs[0])
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ownIDs[id] = true
	}
	rows.Close()
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE paddock_api"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "SELECT set_config('paddock.org_id', $1, true)", orgs[0].String()); err != nil {
		t.Fatal(err)
	}
	read := func() int64 {
		t.Helper()
		var n int64
		err := tx.QueryRow(ctx, `SELECT
		  (SELECT coalesce(sum(seq_tup_read + coalesce(idx_tup_fetch, 0)), 0) FROM pg_stat_xact_user_tables) +
		  (SELECT coalesce(sum(pg_stat_get_xact_tuples_returned(indexrelid)), 0) FROM pg_stat_user_indexes)`).Scan(&n)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	q := pgstore.New(tx)
	// A device row is read a handful of times (conditions, joins), so the budget is linear in the small organization
	// and far below the foreign organization's rows, which one sequential scan would already exceed.
	const budget = 20 * ownDevices
	for run := 1; run <= 7; run++ {
		before := read()
		list, err := q.ListAttentionDevices(ctx, pgstore.ListAttentionDevicesParams{Kinds: []string{"stale_warning"}, Sort: "-severity", MaxRows: 25})
		if err != nil {
			t.Fatal(err)
		}
		count, err := q.CountAttentionDevices(ctx, pgstore.CountAttentionDevicesParams{CountLimit: 10001})
		if err != nil {
			t.Fatal(err)
		}
		if used := read() - before; used > budget {
			t.Errorf("run %d: the two queries read %d tuples in an organization of %d devices next to one of %d, want at most %d",
				run, used, ownDevices, foreignDevices, budget)
		}
		if count != ownDevices || len(list) != 25 {
			t.Errorf("run %d: count %d and %d listed devices, want %d and 25", run, count, len(list), ownDevices)
		}
		for _, d := range list {
			if !ownIDs[d.DeviceID.String()] {
				t.Errorf("run %d: the list holds the device %s of another organization", run, d.DeviceID)
			}
		}
	}
}

// sqlRecorder is a pgstore.DBTX that records the statements of the queries it runs.
type sqlRecorder struct {
	pgx.Tx
	sql []string
}

func (r *sqlRecorder) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	r.sql = append(r.sql, sql)
	return r.Tx.Query(ctx, sql, args...)
}

func (r *sqlRecorder) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	r.sql = append(r.sql, sql)
	return r.Tx.QueryRow(ctx, sql, args...)
}
