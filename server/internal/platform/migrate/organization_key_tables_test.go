package migrate_test

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// orgKeyRuleQuery returns per foreign key in schema public whose columns include organization_id the indexes of the
// referenced table that break ADR 0055 decision 20, and whether that table has an expression index.
const orgKeyRuleQuery = `
SELECT con.conname, con.confrelid::regclass::text,
       EXISTS (SELECT 1 FROM pg_index i WHERE i.indrelid = con.confrelid AND i.indexprs IS NOT NULL),
       coalesce((SELECT array_agg(ic.relname::text ORDER BY ic.relname) FROM pg_index i
                 JOIN pg_class ic ON ic.oid = i.indexrelid
                 WHERE i.indrelid = con.confrelid
                   AND EXISTS (SELECT 1 FROM unnest(i.indkey::int2[]) c WHERE c = ANY (con.confkey))
                   AND (NOT i.indisunique OR i.indpred IS NOT NULL OR i.indexprs IS NOT NULL
                        OR EXISTS (SELECT 1 FROM unnest((i.indkey::int2[])[0:i.indnkeyatts - 1]) c
                                   WHERE c <> ALL (con.confkey)))), '{}')
FROM pg_constraint con
WHERE con.contype = 'f' AND con.connamespace = 'public'::regnamespace
  AND EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = con.conrelid AND a.attnum = ANY (con.conkey)
              AND a.attname = 'organization_id')
ORDER BY con.conname`

// orgKeyRuleProblems checks ADR 0055 decision 20 on the schema q sees and returns how many foreign keys it checked.
func orgKeyRuleProblems(ctx context.Context, t *testing.T, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}) (int, []string) {
	t.Helper()
	rows, err := q.Query(ctx, orgKeyRuleQuery)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	checked := 0
	var problems []string
	for rows.Next() {
		var name, table string
		var expression bool
		var bad []string
		if err := rows.Scan(&name, &table, &expression, &bad); err != nil {
			t.Fatal(err)
		}
		checked++
		if expression {
			problems = append(problems, name+": referenced table "+table+" has an expression index")
		}
		if len(bad) > 0 {
			problems = append(problems, name+": referenced table "+table+" has indexes that are not unique, "+
				"partial, with expressions or keyed on other columns: "+strings.Join(bad, ", "))
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return checked, problems
}

// TestOrganizationForeignKeysReferenceKeyTables enforces ADR 0055 amendment 2026-12-08 (5) decision 20 (PDK-1095):
// every foreign key whose columns include organization_id references a table whose indexes on the referenced columns
// are unique, non-partial, expression-free and keyed only on those columns, so PostgreSQL's check reads one row
// whatever the statistics are. 68 foreign keys to the key tables (58 of ADR 0055 decision 18, two of plan M20, one of
// PDK-1189, two of PDK-1186: device_sealed_secret and device_published_secret_use, four of PDK-1187: the three network
// profiles' device groups and network_wireguard_peer's device, one of PDK-1345: device_vpn_clearance's device), the 10
// of the parents to their key tables and 43 to
// organization (id) exist; at least 96 must be checked so that an empty result cannot pass.
func TestOrganizationForeignKeysReferenceKeyTables(t *testing.T) {
	ctx := context.Background()
	env := pgtest.SharedPaddock(t)
	db, err := pgx.Connect(ctx, env.Super)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(ctx) }()

	checked, problems := orgKeyRuleProblems(ctx, t, db)
	t.Logf("checked %d foreign keys", checked)
	if checked < 96 {
		t.Fatalf("checked %d foreign keys, want at least 96", checked)
	}
	if len(problems) > 0 {
		t.Fatalf("foreign keys on organization_id:\n  %s", strings.Join(problems, "\n  "))
	}

	var toKeyTables int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM pg_constraint WHERE contype = 'f'
		AND connamespace = 'public'::regnamespace AND confrelid::regclass::text LIKE '%\_org\_key'
		AND conrelid::regclass::text || '_org_key' <> confrelid::regclass::text`).Scan(&toKeyTables); err != nil {
		t.Fatal(err)
	}
	if toKeyTables != 68 {
		t.Errorf("%d child foreign keys reference a key table, want the 68: the 58 of ADR 0055 decision 18, "+
			"device_group_reboot_policy (PDK-1165), device_handover (PDK-1171), device_group_desktop_policy (PDK-1189), "+
			"device_sealed_secret and device_published_secret_use (PDK-1186) and the network profiles and WireGuard "+
			"peers (PDK-1187) and device_vpn_clearance (PDK-1345)", toKeyTables)
	}

	for _, mutation := range []struct {
		name, want string
		stmts      []string
	}{
		{
			name: "a foreign key re-pointed to device",
			want: "compile_warning_organization_id_device_id_fkey_k: referenced table device has indexes",
			stmts: []string{
				"ALTER TABLE compile_warning DROP CONSTRAINT compile_warning_organization_id_device_id_fkey_k",
				`ALTER TABLE compile_warning ADD CONSTRAINT compile_warning_organization_id_device_id_fkey_k
				 FOREIGN KEY (organization_id, device_id) REFERENCES device (organization_id, id) ON DELETE CASCADE NOT VALID`,
			},
		},
		{
			name: "a second index on device_org_key",
			want: "referenced table device_org_key has indexes that are not unique, partial, with expressions or keyed " +
				"on other columns: zz_device_org_key_created",
			stmts: []string{
				"ALTER TABLE device_org_key ADD COLUMN created_at timestamptz",
				"CREATE INDEX zz_device_org_key_created ON device_org_key (organization_id, created_at)",
			},
		},
		{
			name:  "an expression index on device_org_key",
			want:  "referenced table device_org_key has an expression index",
			stmts: []string{"CREATE UNIQUE INDEX zz_device_org_key_text ON device_org_key ((id::text))"},
		},
	} {
		t.Run("detects "+mutation.name, func(t *testing.T) {
			tx, err := db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			for _, stmt := range mutation.stmts {
				if _, err := tx.Exec(ctx, stmt); err != nil {
					t.Fatalf("%s: %v", stmt, err)
				}
			}
			_, problems := orgKeyRuleProblems(ctx, t, tx)
			got := strings.Join(problems, "\n")
			if !strings.Contains(got, mutation.want) {
				t.Errorf("problems %q lack %q", got, mutation.want)
			}
		})
	}
}
