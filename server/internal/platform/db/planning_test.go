package db_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
)

// TestPoolQueryExecModes: the pools that open organization transactions plan every execution
// (pgx.QueryExecModeCacheDescribe) and run without JIT; every other pool, and the health and lock pools, keep pgx's
// statement cache and the server's JIT setting (ADR 0055 decisions 1, 2 and 6). A statement-cache view of an
// organization pool runs a listed statement as a named, cached one, still without JIT, while its parent keeps running
// it unnamed; Close of the view leaves the parent open (ADR 0055 amendment 2 decisions 8 and 12). The test covers the pool types of
// this package as of PDK-1079 (org, notifier, platform, relay, unsealer, backup, audit reader and writer); a new type
// needs an entry here and in connPools (export_test.go), which panics on a type it does not know.
func TestPoolQueryExecModes(t *testing.T) {
	env, audit := sharedPaddock(t), sharedAudit(t)
	f := newFixture(t)
	ctx := context.Background()
	opts := db.Options{MaxConns: 1, HealthConn: true, LockConns: 1}
	open := map[string]func() (any, error){
		"org":      func() (any, error) { return db.NewOrgPool(ctx, env.API, opts) },
		"notifier": func() (any, error) { return db.NewNotifierPool(ctx, env.Notifier, opts) },
		"platform": func() (any, error) { return db.NewPlatformPool(ctx, env.Platform, opts) },
		"relay":    func() (any, error) { return db.NewRelayPool(ctx, env.Relay, opts) },
		// pgtest has no unsealer role; the pool connects lazily and runs no statement here.
		"unsealer":     func() (any, error) { return db.NewUnsealerPool(ctx, env.Platform, opts) },
		"backup":       func() (any, error) { return db.NewBackupPool(ctx, env.Backup, opts) },
		"audit reader": func() (any, error) { return db.NewAuditReader(ctx, audit.Reader, opts) },
		"audit writer": func() (any, error) { return db.NewAuditWriterPool(ctx, audit.Writer, opts) },
	}
	for name, openPool := range open {
		p, err := openPool()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		t.Cleanup(p.(interface{ Close() }).Close)
		want := pgx.QueryExecModeCacheStatement
		if name == "org" || name == "notifier" {
			want = pgx.QueryExecModeCacheDescribe
		}
		modes := db.QueryExecModes(p)
		if modes["query"] != want {
			t.Errorf("%s pool: query mode %s, want %s", name, modes["query"], want)
		}
		if modes["health"] != pgx.QueryExecModeCacheStatement {
			t.Errorf("%s pool: health mode %s, want %s", name, modes["health"], pgx.QueryExecModeCacheStatement)
		}
		if name == "platform" && modes["locks"] != pgx.QueryExecModeCacheStatement {
			t.Errorf("platform pool: lock mode %s, want %s", modes["locks"], pgx.QueryExecModeCacheStatement)
		}
		for pool, jit := range db.RuntimeParams(p, "jit") {
			wantJIT := ""
			if pool == "query" && (name == "org" || name == "notifier") {
				wantJIT = "off"
			}
			if jit != wantJIT {
				t.Errorf("%s pool, %s connections: jit %q, want %q (empty: the server's default)", name, pool, jit, wantJIT)
			}
		}
		var org *db.OrgPool
		switch v := p.(type) {
		case *db.OrgPool:
			org = v
		case *db.NotifierPool:
			org = &v.OrgPool
		}
		if org != nil {
			var jit string
			if err := db.InOrgTx(org, orgCtx(f.orgA), func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, "SHOW jit").Scan(&jit)
			}); err != nil {
				t.Fatal(err)
			}
			if jit != "off" {
				t.Errorf("SHOW jit on a %s pool connection: %s, want off", name, jit)
			}
		}
	}

	t.Run("statement-cache view", func(t *testing.T) {
		parent, err := db.NewOrgPool(ctx, env.Worker, db.Options{MaxConns: 1})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(parent.Close)
		view := parent.WithStatementCache()
		if mode := db.QueryExecModes(view)["query"]; mode != pgx.QueryExecModeCacheDescribe {
			t.Errorf("view: pool mode %s, want %s (only the listed statements run cached)", mode, pgx.QueryExecModeCacheDescribe)
		}
		// DeleteDeviceEventDropped is listed and deletes nothing for a random device; GetDevice is not listed.
		probe := func(p *db.OrgPool) {
			t.Helper()
			err := p.InOrg(orgCtx(f.orgA), func(ctx context.Context, q *pgstore.Queries) error {
				if err := q.DeleteDeviceEventDropped(ctx, uuid.New()); err != nil {
					return err
				}
				if _, err := q.GetDevice(ctx, uuid.New()); !db.IsNoRows(err) {
					return err
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		probe(parent)
		if got := preparedStatements(t, parent, f.orgA, "-- name: DeleteDeviceEventDropped %"); len(got) != 0 {
			t.Errorf("parent pool: DeleteDeviceEventDropped prepared as %v, want unnamed (CacheDescribe)", got)
		}
		probe(view)
		if got := preparedStatements(t, parent, f.orgA, "-- name: DeleteDeviceEventDropped %"); len(got) != 1 {
			t.Errorf("view: DeleteDeviceEventDropped prepared as %v, want one named, cached statement", got)
		}
		if got := preparedStatements(t, parent, f.orgA, "-- name: GetDevice %"); len(got) != 0 {
			t.Errorf("view: unlisted GetDevice prepared as %v, want unnamed (planned per execution)", got)
		}
		var jit string
		if err := db.InOrgTx(view, orgCtx(f.orgA), func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SHOW jit").Scan(&jit)
		}); err != nil {
			t.Fatal(err)
		}
		if jit != "off" {
			t.Errorf("SHOW jit on a view connection: %s, want off", jit)
		}
		view.Close()
		probe(parent)
	})
}

// preparedStatements returns the names of the prepared statements of p's connection whose SQL text is LIKE pattern.
func preparedStatements(t *testing.T, p *db.OrgPool, org uuid.UUID, pattern string) []string {
	t.Helper()
	var names []string
	err := db.InOrgTx(p, orgCtx(org), func(tx pgx.Tx) error {
		rows, err := tx.Query(context.Background(), "SELECT name FROM pg_prepared_statements WHERE statement LIKE $1", pattern)
		if err != nil {
			return err
		}
		names, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return names
}

const (
	planSmallDevices  = 5
	planLargeDevices  = 70000
	planEventsPerDev  = 10
	planMarkedDevices = 3
	// planDeadline ends one execution early: a plan built for the small organization ran for minutes in the large one.
	planDeadline = 30 * time.Second
)

// planSeeded lists the tables planOrgs and planStatsOrgs fill, in the order that removes their rows (foreign keys).
var planSeeded = []string{"device_resource_status", "compile_warning", "device_event_seen", "bundle", "inventory_policy_result", "device_inventory_ref",
	"device_command", "vulnerability_finding", "device_status", "device"}

// planOrgs seeds a small organization and one of planLargeDevices devices, each device with status, a bundle,
// planEventsPerDev seen events, an inventory reference, the passing results of the agent's two inventory policies and
// an applied resource status, set-based like the devstack's; it returns both organizations and a device of each. In
// the large organization planMarkedDevices devices have a reported fleetd silence, planMarkedDevices an alerted unknown
// agent binary, planMarkedDevices a bundle_too_large compile warning, planMarkedDevices a resource failing with its
// change trigger, planMarkedDevices two secrets_carried compile warnings each and planMarkedDevices a
// network.profile_disabled network state, so the attention branches fleetd_silent, agent_binary_changed (plan M5a
// amendment 2026-12-09 i, I-5), bundle_too_large (plan M22 decision 68), trigger_failed (decision 78), secrets_carried
// (decision 85) and network_profile_disabled (decision 63) have rows.
// The rows are removed again in Cleanup: the package's tests share one database.
func planOrgs(t *testing.T) (small, large, smallDevice, largeDevice uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	super, small, large := planSeedOrgs(t)
	planSeedOrg(t, super, small, planSmallDevices, false)
	planSeedOrg(t, super, large, planLargeDevices, false)
	// VACUUM, not only ANALYZE: the first read of freshly inserted rows sets their hint bits and took seconds, which
	// a long-lived organization's rows do not cost.
	for _, table := range planSeeded {
		if _, err := super.Exec(ctx, "VACUUM ANALYZE "+table); err != nil {
			t.Fatalf("vacuum %s: %v", table, err)
		}
	}
	return small, large, planFirstDevice(t, super, small), planFirstDevice(t, super, large)
}

// planSeedOrgs inserts the two organizations of planOrgs and registers the removal of everything the seed adds.
func planSeedOrgs(t *testing.T) (super *pgx.Conn, small, large uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	super, err := pgx.Connect(ctx, sharedPaddock(t).Super)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = super.Close(ctx) })
	small, large = uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	orgs := []uuid.UUID{small, large}
	t.Cleanup(func() {
		// The settings rows come from the organization insert triggers (migrations 00007, 00074, 00130).
		for _, table := range append(append([]string{}, planSeeded...),
			"organization_login_settings", "organization_privacy_settings", "organization_patch_sla") {
			if _, err := super.Exec(ctx, "DELETE FROM "+table+" WHERE organization_id = ANY($1)", orgs); err != nil {
				t.Errorf("remove the seeded %s rows: %v", table, err)
			}
		}
		if _, err := super.Exec(ctx, "DELETE FROM organization WHERE id = ANY($1)", orgs); err != nil {
			t.Errorf("remove the seeded organizations: %v", err)
		}
		for _, table := range planSeeded {
			if _, err := super.Exec(ctx, "ANALYZE "+table); err != nil {
				t.Errorf("analyze %s after removing the seed: %v", table, err)
			}
		}
	})
	if _, err := super.Exec(ctx, "INSERT INTO organization (id, slug, name, status) VALUES ($1, $3, $3, 'active'), ($2, $4, $4, 'active')",
		small, large, "plan-s-"+small.String()[24:], "plan-l-"+large.String()[24:]); err != nil {
		t.Fatal(err)
	}
	return super, small, large
}

// planSeedOrg fills one organization with n devices as planOrgs describes. The large organization (marked) also gets
// the rare rows of the attention branches planMarkedDevices at a time: fleetd_silent, agent_binary_changed,
// bundle_too_large, trigger_failed, secrets_carried, network_profile_disabled and, when rare is set, uninstall_pending (a device_command row each) and patch_sla_breached (a
// vulnerability_finding row each, past the organization's default critical SLA); ADR 0055 amendment 2026-12-09 (8),
// condition 7.
func planSeedOrg(t *testing.T, super *pgx.Conn, org uuid.UUID, n int, rare bool) {
	t.Helper()
	stmts := []struct {
		sql  string
		args []any
	}{
		{"INSERT INTO device (id, organization_id, hostname, state, bundle_seq) SELECT gen_random_uuid(), $1, 'plan-' || i, 'active', 1 " +
			"FROM generate_series(1, $2::int) i", []any{org, n}},
		{"INSERT INTO device_status (device_id, organization_id, schema_versions, agent_version, last_contact_at, applied_bundle_version) " +
			"SELECT id, organization_id, '{1,2}', '1.0.0', now(), 1 FROM device WHERE organization_id = $1", []any{org}},
		{"INSERT INTO bundle (device_id, version, organization_id, content_sha256, envelope_sha256, object_key, schema_version, created_at) " +
			"SELECT id, 1, organization_id, sha256(id::text::bytea), sha256(id::text::bytea), 'k', 2, now() - interval '2 hours' " +
			"FROM device WHERE organization_id = $1", []any{org}},
		{"INSERT INTO device_event_seen (device_id, event_seq, organization_id, received_at) " +
			"SELECT d.id, s, d.organization_id, now() - interval '1 day' FROM device d, generate_series(1, $2::int) s " +
			"WHERE d.organization_id = $1", []any{org, planEventsPerDev}},
		{"INSERT INTO device_inventory_ref (device_id, organization_id, external_id) " +
			"SELECT id, organization_id, 'plan-' || id FROM device WHERE organization_id = $1", []any{org}},
		{"INSERT INTO inventory_policy_result (device_id, organization_id, policy_key, passing, updated_at) " +
			"SELECT d.id, d.organization_id, k, true, now() FROM device d, " +
			"unnest(ARRAY['paddock_agent_running', 'paddock_agent_binary_known']) k WHERE d.organization_id = $1", []any{org}},
		{"INSERT INTO device_resource_status (device_id, organization_id, resource_id, status, bundle_version, occurred_at) " +
			"SELECT id, organization_id, 'file:/etc/plan', 'applied', 1, now() FROM device WHERE organization_id = $1", []any{org}},
	}
	if n == planLargeDevices {
		stmts = append(stmts, []struct {
			sql  string
			args []any
		}{
			{"UPDATE device_inventory_ref SET fleet_silent_reported_at = now() " +
				"WHERE device_id IN (SELECT id FROM device WHERE organization_id = $1 ORDER BY id LIMIT $2)", []any{org, planMarkedDevices}},
			{"UPDATE inventory_policy_result SET passing = false, failing_since = now(), alerted_at = now() " +
				"WHERE policy_key = 'paddock_agent_binary_known' " +
				"AND device_id IN (SELECT id FROM device WHERE organization_id = $1 ORDER BY id DESC LIMIT $2)", []any{org, planMarkedDevices}},
			{"INSERT INTO compile_warning (organization_id, device_id, code, params) " +
				"SELECT organization_id, id, 'bundle_too_large', '{\"bytes\": 13000000, \"limit\": 12582912}' " +
				"FROM device WHERE organization_id = $1 ORDER BY id OFFSET $2 * 3 LIMIT $2", []any{org, planMarkedDevices}},
			{"UPDATE device_resource_status SET status = 'failed', message = 'trigger_failed: restart_unit:plan.service' " +
				"WHERE device_id IN (SELECT id FROM device WHERE organization_id = $1 ORDER BY id OFFSET $2 * 4 LIMIT $2)", []any{org, planMarkedDevices}},
			{"INSERT INTO compile_warning (organization_id, device_id, code, params) " +
				"SELECT d.organization_id, d.id, 'secrets_carried', jsonb_build_object('resource_id', 'network:' || n) " +
				"FROM (SELECT organization_id, id FROM device WHERE organization_id = $1 ORDER BY id OFFSET $2 * 5 LIMIT $2) d, " +
				"generate_series(1, 2) n", []any{org, planMarkedDevices}},
			{"UPDATE device_status SET network_state = jsonb_build_object(gen_random_uuid()::text, jsonb_build_object(" +
				"'type', 'network.profile_disabled', 'occurred_at', now(), 'params', '{}'::jsonb)) " +
				"WHERE device_id IN (SELECT id FROM device WHERE organization_id = $1 ORDER BY id OFFSET $2 * 6 LIMIT $2)", []any{org, planMarkedDevices}},
		}...)
	}
	if rare {
		stmts = append(stmts, []struct {
			sql  string
			args []any
		}{
			{"WITH t AS (SELECT id, organization_id FROM device WHERE organization_id = $1 ORDER BY id OFFSET $2 LIMIT $2), " +
				"c AS (INSERT INTO device_command (id, organization_id, device_id, type, status, expires_at) " +
				"SELECT gen_random_uuid(), organization_id, id, 'uninstall', 'pending', now() + interval '1 day' FROM t RETURNING id, device_id) " +
				"UPDATE device SET uninstall_requested_at = now(), uninstall_mode = 'leave', uninstall_command_id = c.id " +
				"FROM c WHERE device.id = c.device_id", []any{org, planMarkedDevices}},
			{"INSERT INTO vulnerability_finding (device_id, organization_id, cve, software_name, software_version, cvss_score, severity, " +
				"fixed_version, first_seen_at) SELECT id, organization_id, 'CVE-2000-0001', 'plan', '1', 9.8, 'critical', '2', " +
				"now() - interval '400 days' FROM device WHERE organization_id = $1 ORDER BY id OFFSET $2 * 2 LIMIT $2", []any{org, planMarkedDevices}},
		}...)
	}
	for _, stmt := range stmts {
		if _, err := super.Exec(context.Background(), stmt.sql, stmt.args...); err != nil {
			t.Fatalf("seed: %s: %v", stmt.sql, err)
		}
	}
}

func planFirstDevice(t *testing.T, super *pgx.Conn, org uuid.UUID) (device uuid.UUID) {
	t.Helper()
	if err := super.QueryRow(context.Background(), "SELECT id FROM device WHERE organization_id = $1 LIMIT 1", org).Scan(&device); err != nil {
		t.Fatal(err)
	}
	return device
}

// TestOrganizationPoolPlansPerExecution is the regression test of PDK-1079 (ADR 0055 decision 5): on one pooled
// connection, each query that was catastrophic with a plan built for a small organization runs six times in a small
// organization and then once in an organization of 70 000 devices, and that run reads at most its budget of tuples.
// The budget stands in for the 1 s bound of decision 5: a wall-clock bound failed on a loaded host without a
// regression (PDK-1243), while the tuples a plan reads depend only on the plan and the data. Afterwards no
// statement of the connection holds a generic plan, and a parameterless statement run six times in the small
// organization is planned for the large one when it runs there. Every device has a status row, so the attention
// view's plan in the large organization costs more than PostgreSQL's JIT thresholds, and the test asserts that the
// organization pool does not JIT-compile it (ADR 0055 decision 7).
func TestOrganizationPoolPlansPerExecution(t *testing.T) {
	if testing.Short() {
		t.Skip("seeds 70 000 devices")
	}
	small, large, smallDevice, largeDevice := planOrgs(t)
	ctx := context.Background()
	pool, err := db.NewOrgPool(ctx, sharedPaddock(t).Worker, db.Options{ApplicationName: "paddock-test-plan", MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := pool.RefreshOrganizationStatus(ctx); err != nil {
		t.Fatal(err)
	}
	// ListDevicesWithOutdatedSchema is the compiler's; the worker role has no right on bundle.
	compilerPool, err := db.NewOrgPool(ctx, sharedPaddock(t).Compiler, db.Options{ApplicationName: "paddock-test-plan", MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(compilerPool.Close)
	if err := compilerPool.RefreshOrganizationStatus(ctx); err != nil {
		t.Fatal(err)
	}
	device := map[uuid.UUID]uuid.UUID{small: smallDevice, large: largeDevice}
	// The per-execution plans read a few tuples per device of the large organization: the attention view about 8,
	// the device lists about 4, including the other organizations' rows a sequential scan passes. The plans built in
	// the small organization read 14 to 20 per device or ran into the deadline (PDK-1243, with the pool forced to
	// pgx's statement cache). The event queries read one event of one device; the generic plan reads all of the
	// device's events.
	const (
		attentionBudget = 10 * planLargeDevices
		deviceBudget    = 5 * planLargeDevices
		eventBudget     = planEventsPerDev / 2
	)
	queries := []struct {
		name string
		pool *db.OrgPool
		// budget is the most tuples one execution in the large organization may read (tupleCount.total).
		budget int64
		run    func(ctx context.Context, q *pgstore.Queries, device uuid.UUID) error
	}{
		{"CountAttention", pool, attentionBudget, func(ctx context.Context, q *pgstore.Queries, _ uuid.UUID) error {
			_, err := q.CountAttention(ctx, pgstore.CountAttentionParams{CountLimit: 10001})
			return err
		}},
		{"ListAttention", pool, attentionBudget, func(ctx context.Context, q *pgstore.Queries, _ uuid.UUID) error {
			_, err := q.ListAttention(ctx, pgstore.ListAttentionParams{Sort: "since", MaxRows: 50})
			return err
		}},
		{"ListAttentionConditionKeys", pool, attentionBudget, func(ctx context.Context, q *pgstore.Queries, _ uuid.UUID) error {
			_, err := q.ListAttentionConditionKeys(ctx)
			return err
		}},
		{"ListDevicesWithOutdatedSchema", compilerPool, deviceBudget, func(ctx context.Context, q *pgstore.Queries, _ uuid.UUID) error {
			_, err := q.ListDevicesWithOutdatedSchema(ctx)
			return err
		}},
		{"ListConfigRolloutDevices", pool, deviceBudget, func(ctx context.Context, q *pgstore.Queries, _ uuid.UUID) error {
			_, err := q.ListConfigRolloutDevices(ctx, nil)
			return err
		}},
		{"MaxDeviceEventSeenBefore", pool, eventBudget, func(ctx context.Context, q *pgstore.Queries, d uuid.UUID) error {
			_, err := q.MaxDeviceEventSeenBefore(ctx, pgstore.MaxDeviceEventSeenBeforeParams{DeviceID: d, Before: time.Now()})
			return err
		}},
		{"ListDeviceEventSeenAbove", pool, eventBudget, func(ctx context.Context, q *pgstore.Queries, d uuid.UUID) error {
			_, err := q.ListDeviceEventSeenAbove(ctx, pgstore.ListDeviceEventSeenAboveParams{DeviceID: d, Above: planEventsPerDev - 1})
			return err
		}},
	}
	for _, query := range queries {
		t.Run(query.name, func(t *testing.T) {
			measured := func(org uuid.UUID) (time.Duration, tupleCount) {
				runCtx, cancel := context.WithTimeout(orgCtx(org), planDeadline)
				defer cancel()
				var elapsed time.Duration
				var read tupleCount
				err := db.InOrgTx(query.pool, runCtx, func(tx pgx.Tx) error {
					// pg_stat_xact_* counts only this backend's reads; with no workers launched a parallel plan keeps
					// its shape but the leader reads every tuple itself, so the budget sees all of them.
					if _, err := tx.Exec(runCtx, "SET LOCAL max_parallel_workers = 0"); err != nil {
						return err
					}
					before, err := tuplesRead(runCtx, tx)
					if err != nil {
						return err
					}
					start := time.Now()
					err = query.run(runCtx, pgstore.New(tx), device[org])
					elapsed = time.Since(start)
					if err != nil {
						return err
					}
					after, err := tuplesRead(runCtx, tx)
					read = after.minus(before)
					return err
				})
				if err != nil {
					t.Fatalf("%s after %s: %v", query.name, elapsed, err)
				}
				return elapsed, read
			}
			for range 6 {
				measured(small)
			}
			elapsed, read := measured(large)
			if read.total() > query.budget {
				t.Fatalf("%s in the large organization after six runs in the small one read %d heap tuples and %d index "+
					"entries, want at most %d in total", query.name, read.Heap, read.Index, query.budget)
			}
			t.Logf("%s in the large organization: %d heap tuples, %d index entries, %s", query.name, read.Heap, read.Index, elapsed)
		})
	}

	t.Run("attention view not JIT-compiled", func(t *testing.T) {
		// The view is a Function Scan, so JIT would act on the statement the function executes (ADR 0055 amendment
		// 2026-12-10 (8c)): the test plans that statement, read from the function's source, with the function's own
		// setting.
		const open, closing = "EXECUTE $q$", "$q$"
		statement := func(tx pgx.Tx) string {
			var source string
			if err := tx.QueryRow(ctx, "SELECT prosrc FROM pg_proc WHERE proname = 'paddock_attention_conditions'").Scan(&source); err != nil {
				t.Fatalf("read the attention function: %v", err)
			}
			start := strings.Index(source, open)
			end := strings.LastIndex(source, closing)
			if start < 0 || end <= start+len(open) {
				t.Fatalf("the attention function has no constant EXECUTE $q$ ... $q$ statement:\n%s", source)
			}
			return source[start+len(open) : end]
		}
		jitted := func(tx pgx.Tx) bool {
			for _, setting := range []string{"enable_nestloop = off", "jit_above_cost = 0"} {
				if _, err := tx.Exec(ctx, "SET LOCAL "+setting); err != nil {
					t.Fatalf("set %s: %v", setting, err)
				}
			}
			var raw []byte
			if err := tx.QueryRow(ctx, "EXPLAIN (FORMAT JSON) "+statement(tx)).Scan(&raw); err != nil {
				t.Fatalf("EXPLAIN the attention function's statement: %v", err)
			}
			var plan []map[string]json.RawMessage
			if err := json.Unmarshal(raw, &plan); err != nil || len(plan) != 1 {
				t.Fatalf("EXPLAIN the attention function's statement: %s %v", raw, err)
			}
			_, ok := plan[0]["JIT"]
			return ok
		}
		err := db.InOrgTx(pool, orgCtx(large), func(tx pgx.Tx) error {
			if jitted(tx) {
				t.Errorf("the organization pool JIT-compiles the attention function's statement in the large organization")
			}
			// The thresholds are 0 above, so every plan qualifies; without this the check would also pass if the plan could
			// not be JIT-compiled at all, which proves nothing.
			if _, err := tx.Exec(ctx, "SET LOCAL jit = on"); err != nil {
				return err
			}
			if !jitted(tx) {
				t.Errorf("with jit = on and jit_above_cost = 0 the attention function's statement is not JIT-compiled: the check cannot see JIT")
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})

	t.Run("no generic plan cached", func(t *testing.T) {
		for _, p := range []*db.OrgPool{pool, compilerPool} {
			noGenericPlan(t, p, large)
		}
	})

	t.Run("parameterless statement re-planned", func(t *testing.T) {
		const query = "SELECT id FROM device WHERE state = 'active'"
		estimate := func(tx pgx.Tx, stmt string) float64 {
			var plan []struct {
				Plan struct {
					Rows float64 `json:"Plan Rows"`
				} `json:"Plan"`
			}
			var raw []byte
			if err := tx.QueryRow(ctx, "EXPLAIN (FORMAT JSON) "+stmt).Scan(&raw); err != nil {
				t.Fatalf("EXPLAIN %s: %v", stmt, err)
			}
			if err := json.Unmarshal(raw, &plan); err != nil || len(plan) != 1 {
				t.Fatalf("EXPLAIN %s: %s %v", stmt, raw, err)
			}
			return plan[0].Plan.Rows
		}
		// Query, not Exec: pgx sends an Exec without arguments over the simple protocol, which prepares nothing.
		run := func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, query)
			if err != nil {
				return err
			}
			rows.Close()
			return rows.Err()
		}
		var smallRows float64
		for range 6 {
			if err := db.InOrgTx(pool, orgCtx(small), func(tx pgx.Tx) error {
				smallRows = estimate(tx, query)
				return run(tx)
			}); err != nil {
				t.Fatal(err)
			}
		}
		err := db.InOrgTx(pool, orgCtx(large), func(tx pgx.Tx) error {
			if err := run(tx); err != nil {
				return err
			}
			largeRows := estimate(tx, query)
			if largeRows < 100*smallRows {
				t.Fatalf("the plan does not depend on the organization: %.0f rows estimated in the large one, %.0f in the small one",
					largeRows, smallRows)
			}
			rows, err := tx.Query(ctx, "SELECT name FROM pg_prepared_statements WHERE statement = $1", query)
			if err != nil {
				return err
			}
			names, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return err
			}
			for _, name := range names {
				if cached := estimate(tx, "EXECUTE "+pgx.Identifier{name}.Sanitize()); cached != largeRows {
					t.Errorf("after six runs in the small organization the statement runs a plan estimated for %.0f rows "+
						"in the large organization, planned afresh %.0f", cached, largeRows)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
}

// noGenericPlan fails t if p's connection holds a generic plan for a pgstore statement.
func noGenericPlan(t *testing.T, p *db.OrgPool, org uuid.UUID) {
	t.Helper()
	err := db.InOrgTx(p, orgCtx(org), func(tx pgx.Tx) error {
		rows, err := tx.Query(context.Background(),
			"SELECT statement FROM pg_prepared_statements WHERE generic_plans > 0 AND statement LIKE '-- name: %'")
		if err != nil {
			return err
		}
		statements, err := pgx.CollectRows(rows, pgx.RowTo[string])
		for _, s := range statements {
			t.Errorf("the connection holds a generic plan for %s", strings.SplitN(s, "\n", 2)[0])
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// tupleCount is what the executor read in a transaction: heap tuples read by sequential scans or fetched by index
// scans (Heap), and index entries returned by index scans, index-only ones included (Index).
type tupleCount struct{ Heap, Index int64 }

func (c tupleCount) minus(o tupleCount) tupleCount {
	return tupleCount{c.Heap - o.Heap, c.Index - o.Index}
}

func (c tupleCount) total() int64 { return c.Heap + c.Index }

// tuplesRead returns the tuples the user tables and indexes have served tx so far (pg_stat_xact_*: the counts of the
// transaction's own backend, not yet flushed, so other sessions do not add to them).
func tuplesRead(ctx context.Context, tx pgx.Tx) (tupleCount, error) {
	var c tupleCount
	err := tx.QueryRow(ctx, `SELECT
  (SELECT coalesce(sum(seq_tup_read + coalesce(idx_tup_fetch, 0)), 0) FROM pg_stat_xact_user_tables),
  (SELECT coalesce(sum(pg_stat_get_xact_tuples_returned(indexrelid)), 0) FROM pg_stat_user_indexes)`).Scan(&c.Heap, &c.Index)
	return c, err
}
