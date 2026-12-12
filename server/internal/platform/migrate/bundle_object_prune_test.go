package migrate_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
	"github.com/phischl/paddock-mdm/server/migrations"
)

const bundleObjectPruneVersion = 184

type bundleKey struct {
	device  uuid.UUID
	version int64
}

// TestMigration00184MarksTheBacklog (plan M17 amendment w point 4, PDK-1100b): the migration marks exactly the versions
// beyond each device's newest two as due at migration time + 10 minutes, counting rows rather than version numbers; a
// second application of its statements changes nothing; paddock_compiler may update object_prune_due_at of its own
// organization's rows only, and no other bundle column.
func TestMigration00184MarksTheBacklog(t *testing.T) {
	ctx := context.Background()
	env := pgtest.SharedPaddock(t)
	super, err := pgx.Connect(ctx, env.Super)
	if err != nil {
		t.Fatal(err)
	}
	name := "paddock_prune_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := super.Exec(ctx, "CREATE DATABASE "+name+" OWNER paddock_owner"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = super.Exec(context.Background(), "DROP DATABASE "+name+" WITH (FORCE)")
		_ = super.Close(context.Background())
	})
	provider := paddockProvider(t, withDatabase(t, env.Owner, name))
	if _, err := provider.UpTo(ctx, bundleObjectPruneVersion-1); err != nil {
		t.Fatal(err)
	}
	db, err := pgx.Connect(ctx, withDatabase(t, env.Super, name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(ctx) }()

	orgA, orgB := uuid.New(), uuid.New()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec("INSERT INTO organization (id, slug, name, status) VALUES ($1, 'prune-a', 'A', 'active'), ($2, 'prune-b', 'B', 'active')", orgA, orgB)
	versions := map[uuid.UUID][]int64{}
	devOrg := map[uuid.UUID]uuid.UUID{}
	addDevice := func(org uuid.UUID, vs ...int64) uuid.UUID {
		d := uuid.New()
		devOrg[d] = org
		versions[d] = vs
		exec("INSERT INTO device (id, organization_id, hostname, state, bundle_seq) VALUES ($1, $2, 'h', 'active', $3)", d, org, vs[len(vs)-1])
		for _, v := range vs {
			exec(`INSERT INTO bundle (device_id, version, organization_id, content_sha256, envelope_sha256, object_key)
				VALUES ($1, $2, $3, '\x00', '\x00', $4)`, d, v, org, fmt.Sprintf("org/%s/devices/%s/bundles/%d.dsse", org, d, v))
		}
		return d
	}
	want := map[bundleKey]bool{}
	for _, org := range []uuid.UUID{orgA, orgB} {
		for _, n := range []int64{1, 2, 3, 6} {
			vs := make([]int64, n)
			for i := range vs {
				vs[i] = int64(i + 1)
			}
			d := addDevice(org, vs...)
			for v := int64(1); v <= n-2; v++ {
				want[bundleKey{d, v}] = true
			}
		}
	}
	gap := addDevice(orgB, 1, 2, 50, 51)
	want[bundleKey{gap, 1}], want[bundleKey{gap, 2}] = true, true

	var before time.Time
	if err := db.QueryRow(ctx, "SELECT now()").Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpTo(ctx, bundleObjectPruneVersion); err != nil {
		t.Fatal(err)
	}
	var after time.Time
	if err := db.QueryRow(ctx, "SELECT now()").Scan(&after); err != nil {
		t.Fatal(err)
	}
	marks := readMarks(ctx, t, db)
	if len(marks) != len(want) {
		t.Fatalf("%d versions due, want %d: %v", len(marks), len(want), marks)
	}
	for k, at := range marks {
		if !want[k] {
			t.Errorf("version %d of %s is due, but is one of its device's newest two", k.version, k.device)
		}
		if at.Before(before.Add(10*time.Minute)) || at.After(after.Add(10*time.Minute)) {
			t.Errorf("version %d of %s due at %v, want migration time + 10 minutes (%v..%v)", k.version, k.device, at,
				before.Add(10*time.Minute), after.Add(10*time.Minute))
		}
	}
	var valid bool
	if err := db.QueryRow(ctx, `SELECT i.indisvalid FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
		WHERE c.relname = 'bundle_prune_due_idx'`).Scan(&valid); err != nil || !valid {
		t.Fatalf("bundle_prune_due_idx valid = %v, %v", valid, err)
	}

	for _, stmt := range migrationStatements(t, bundleObjectPruneVersion) {
		exec(stmt)
	}
	if again := readMarks(ctx, t, db); !maps.EqualFunc(again, marks, time.Time.Equal) {
		t.Fatalf("a second application changed the marks: %v, before %v", again, marks)
	}

	compiler, err := pgx.Connect(ctx, withDatabase(t, env.Compiler, name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = compiler.Close(ctx) }()
	asCompiler := func(org uuid.UUID, sql string, args ...any) (int64, error) {
		tx, err := compiler.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, "SELECT set_config('paddock.org_id', $1, true)", org.String()); err != nil {
			t.Fatal(err)
		}
		tag, err := tx.Exec(ctx, sql, args...)
		return tag.RowsAffected(), err
	}
	var own uuid.UUID
	for d, org := range devOrg {
		if org == orgA {
			own = d
			break
		}
	}
	if n, err := asCompiler(orgA, "UPDATE bundle SET object_prune_due_at = now() WHERE device_id = $1", own); err != nil || n == 0 {
		t.Fatalf("paddock_compiler UPDATE object_prune_due_at of its own organization: %d rows, %v", n, err)
	}
	if n, err := asCompiler(orgA, "UPDATE bundle SET object_prune_due_at = now() WHERE device_id = $1", gap); err != nil || n != 0 {
		t.Fatalf("paddock_compiler UPDATE object_prune_due_at of another organization: %d rows, %v; want 0", n, err)
	}
	for _, col := range []string{"object_key = 'x'", "version = version", "content_sha256 = '\\x01'", "organization_id = organization_id",
		"created_at = now()", "schema_version = 2", "icons = '{}'", "config_rollout_id = NULL", "envelope_sha256 = '\\x01'",
		"device_id = device_id"} {
		_, err := asCompiler(orgA, "UPDATE bundle SET "+col+" WHERE device_id = $1", own)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "42501" {
			t.Errorf("paddock_compiler UPDATE bundle SET %s: %v, want permission denied", col, err)
		}
	}
}

func readMarks(ctx context.Context, t *testing.T, db *pgx.Conn) map[bundleKey]time.Time {
	t.Helper()
	rows, err := db.Query(ctx, "SELECT device_id, version, object_prune_due_at FROM bundle WHERE object_prune_due_at IS NOT NULL")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[bundleKey]time.Time{}
	for rows.Next() {
		var k bundleKey
		var at time.Time
		if err := rows.Scan(&k.device, &k.version, &at); err != nil {
			t.Fatal(err)
		}
		out[k] = at
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// migrationStatements returns the Up statements of a NO TRANSACTION migration, one per element: goose runs them one by
// one, and CREATE INDEX CONCURRENTLY cannot run in the implicit transaction of a multi-statement query.
func migrationStatements(t *testing.T, version int) []string {
	t.Helper()
	matches, err := fs.Glob(migrations.Paddock, fmt.Sprintf("paddock/%05d_*.sql", version))
	if err != nil || len(matches) != 1 {
		t.Fatalf("migration %d: %v, %v", version, matches, err)
	}
	body, err := fs.ReadFile(migrations.Paddock, matches[0])
	if err != nil {
		t.Fatal(err)
	}
	up, _, _ := strings.Cut(string(body), "-- +goose Down")
	var stmts []string
	var cur strings.Builder
	for line := range strings.SplitSeq(up, "\n") {
		if strings.HasPrefix(line, "--") || strings.TrimSpace(line) == "" {
			continue
		}
		cur.WriteString(line + "\n")
		if strings.HasSuffix(strings.TrimSpace(line), ";") {
			stmts = append(stmts, cur.String())
			cur.Reset()
		}
	}
	return stmts
}
