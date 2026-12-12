package db_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
)

// TestAttentionPlansBoundedInEveryStatisticsState: the six queries that read the attention view run once each in the
// organization of planLargeDevices devices and read at most 10 x planLargeDevices tuples, whatever PostgreSQL knows of
// the organization (ADR 0055 amendment 2026-12-09 (8), decisions 25, 26 and 28): in a database whose statistics predate
// the organization (stale), with no statistics at all (none, a bulk load into a database nobody analyzed) and with
// current ones. Their results equal the current state's. The seed is planOrgs' plus uninstall_pending and
// patch_sla_breached rows (condition 7). Autovacuum is off on the seeded tables while the test runs, so a background
// ANALYZE cannot turn a state into another.
func TestAttentionPlansBoundedInEveryStatisticsState(t *testing.T) {
	if testing.Short() {
		t.Skip("seeds 70 000 devices")
	}
	ctx := context.Background()
	super, small, large := planSeedOrgs(t)
	for _, table := range planSeeded {
		if _, err := super.Exec(ctx, "ALTER TABLE "+table+" SET (autovacuum_enabled = false)"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := super.Exec(ctx, "ALTER TABLE "+table+" RESET (autovacuum_enabled)"); err != nil {
				t.Errorf("re-enable autovacuum on %s: %v", table, err)
			}
		})
	}
	planSeedOrg(t, super, small, planSmallDevices, false)
	for _, table := range planSeeded {
		if _, err := super.Exec(ctx, "ANALYZE "+table); err != nil {
			t.Fatal(err)
		}
	}
	planSeedOrg(t, super, large, planLargeDevices, true)
	vacuum := func() {
		t.Helper()
		for _, table := range planSeeded {
			if _, err := super.Exec(ctx, "VACUUM "+table); err != nil {
				t.Fatalf("vacuum %s: %v", table, err)
			}
		}
	}
	vacuum()

	apiPool, err := db.NewOrgPool(ctx, sharedPaddock(t).API, db.Options{ApplicationName: "paddock-test-attention", MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(apiPool.Close)
	workerPool, err := db.NewOrgPool(ctx, sharedPaddock(t).Worker, db.Options{ApplicationName: "paddock-test-attention", MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(workerPool.Close)
	for _, p := range []*db.OrgPool{apiPool, workerPool} {
		if err := p.RefreshOrganizationStatus(ctx); err != nil {
			t.Fatal(err)
		}
	}

	queries := []struct {
		name string
		pool *db.OrgPool
		run  func(ctx context.Context, q *pgstore.Queries) (any, error)
	}{
		{"ListAttention", apiPool, func(ctx context.Context, q *pgstore.Queries) (any, error) {
			return q.ListAttention(ctx, pgstore.ListAttentionParams{Sort: "since", MaxRows: 50})
		}},
		{"CountAttention", apiPool, func(ctx context.Context, q *pgstore.Queries) (any, error) {
			return q.CountAttention(ctx, pgstore.CountAttentionParams{CountLimit: 10001})
		}},
		{"ListAttentionDevices", apiPool, func(ctx context.Context, q *pgstore.Queries) (any, error) {
			return q.ListAttentionDevices(ctx, pgstore.ListAttentionDevicesParams{Sort: "-severity", MaxRows: 50})
		}},
		{"CountAttentionDevices", apiPool, func(ctx context.Context, q *pgstore.Queries) (any, error) {
			return q.CountAttentionDevices(ctx, pgstore.CountAttentionDevicesParams{CountLimit: 10001})
		}},
		{"ListAttentionConditionKeys", workerPool, func(ctx context.Context, q *pgstore.Queries) (any, error) {
			rows, err := q.ListAttentionConditionKeys(ctx)
			slices.SortFunc(rows, func(a, b pgstore.ListAttentionConditionKeysRow) int {
				return compareStrings(fmt.Sprint(a), fmt.Sprint(b))
			})
			return rows, err
		}},
		{"OverviewAttention", apiPool, func(ctx context.Context, q *pgstore.Queries) (any, error) {
			return q.OverviewAttention(ctx)
		}},
	}
	const budget = 10 * planLargeDevices
	results := map[string]map[string]any{}
	measure := func(state string) {
		t.Helper()
		results[state] = map[string]any{}
		for _, query := range queries {
			runCtx, cancel := context.WithTimeout(orgCtx(large), planDeadline)
			var read tupleCount
			var got any
			start := time.Now()
			err := db.InOrgTx(query.pool, runCtx, func(tx pgx.Tx) error {
				if _, err := tx.Exec(runCtx, "SET LOCAL max_parallel_workers = 0"); err != nil {
					return err
				}
				before, err := tuplesRead(runCtx, tx)
				if err != nil {
					return err
				}
				if got, err = query.run(runCtx, pgstore.New(tx)); err != nil {
					return err
				}
				after, err := tuplesRead(runCtx, tx)
				read = after.minus(before)
				return err
			})
			cancel()
			if err != nil {
				t.Errorf("%s in state %s after %s: %v", query.name, state, time.Since(start), err)
				continue
			}
			if read.total() > budget {
				t.Errorf("%s in state %s read %d heap tuples and %d index entries, want at most %d in total",
					query.name, state, read.Heap, read.Index, budget)
			}
			t.Logf("%s in state %s: %d heap tuples, %d index entries, %s", query.name, state, read.Heap, read.Index, time.Since(start))
			if v := reflect.ValueOf(got); (v.Kind() == reflect.Slice && v.Len() == 0) || (v.Kind() != reflect.Slice && v.IsZero()) {
				t.Errorf("%s in state %s returned an empty result in an organization with attention conditions", query.name, state)
			}
			results[state][query.name] = got
		}
	}

	measure("stale")
	clearStats(t, super)
	vacuum()
	measure("none")
	for _, table := range planSeeded {
		if _, err := super.Exec(ctx, "VACUUM ANALYZE "+table); err != nil {
			t.Fatal(err)
		}
	}
	measure("current")

	for _, state := range []string{"stale", "none"} {
		for _, query := range queries {
			if want, got := results["current"][query.name], results[state][query.name]; !reflect.DeepEqual(want, got) {
				t.Errorf("%s: the result in state %s differs from the result in state current:\n%s\n%s", query.name, state,
					truncate(fmt.Sprint(got)), truncate(fmt.Sprint(want)))
			}
		}
	}
}

// clearStats removes the planner statistics of every column and of every table the seed fills (PostgreSQL 18).
func clearStats(t *testing.T, super *pgx.Conn) {
	t.Helper()
	ctx := context.Background()
	for _, table := range planSeeded {
		rows, err := super.Query(ctx, "SELECT attname::text FROM pg_attribute WHERE attrelid = $1::regclass AND attnum > 0 AND NOT attisdropped", "public."+table)
		if err != nil {
			t.Fatal(err)
		}
		columns, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		for _, column := range columns {
			if _, err := super.Exec(ctx, "SELECT pg_clear_attribute_stats('public', $1, $2, false)", table, column); err != nil {
				t.Fatalf("clear the statistics of %s.%s: %v", table, column, err)
			}
		}
		if _, err := super.Exec(ctx, "SELECT pg_clear_relation_stats('public', $1)", table); err != nil {
			t.Fatalf("clear the statistics of %s: %v", table, err)
		}
	}
}

func compareStrings(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func truncate(s string) string {
	if len(s) > 600 {
		return s[:600] + "..."
	}
	return s
}

// TestAttentionFunctionPrivileges: paddock_attention_conditions runs with the caller's rights and settings only the
// attention reads can use (ADR 0055 amendment 2026-12-09 (8), conditions 1, 3 and 5): not SECURITY DEFINER, owned by
// paddock_owner, exactly the two function-local settings, no EXECUTE for PUBLIC, EXECUTE for the API and the worker,
// and a role that does not read the view (the platform's) is refused.
func TestAttentionFunctionPrivileges(t *testing.T) {
	ctx := context.Background()
	super, err := pgx.Connect(ctx, sharedPaddock(t).Super)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = super.Close(ctx) })
	var definer bool
	var owner string
	var config []string
	var public bool
	err = super.QueryRow(ctx, `SELECT p.prosecdef, pg_get_userbyid(p.proowner), coalesce(p.proconfig, '{}'),
  EXISTS (SELECT 1 FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE')
FROM pg_proc p WHERE p.oid = 'public.paddock_attention_conditions()'::regprocedure`).Scan(&definer, &owner, &config, &public)
	if err != nil {
		t.Fatal(err)
	}
	if definer {
		t.Error("paddock_attention_conditions is SECURITY DEFINER")
	}
	if owner != "paddock_owner" {
		t.Errorf("owner %q, want paddock_owner", owner)
	}
	slices.Sort(config)
	if want := []string{"enable_nestloop=off", "search_path=pg_catalog, public, pg_temp"}; !slices.Equal(config, want) {
		t.Errorf("proconfig %q, want exactly %q", config, want)
	}
	if public {
		t.Error("PUBLIC may execute paddock_attention_conditions")
	}
	for _, role := range []string{"paddock_api", "paddock_worker"} {
		var ok bool
		if err := super.QueryRow(ctx, "SELECT has_function_privilege($1, 'public.paddock_attention_conditions()', 'EXECUTE')", role).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		if !ok {
			t.Errorf("%s may not execute paddock_attention_conditions", role)
		}
	}

	platform, err := pgx.Connect(ctx, sharedPaddock(t).Platform)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = platform.Close(ctx) })
	_, err = platform.Exec(ctx, "SELECT * FROM paddock_attention_conditions()")
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Errorf("paddock_platform calling the function: %v, want SQLSTATE 42501", err)
	}
}
