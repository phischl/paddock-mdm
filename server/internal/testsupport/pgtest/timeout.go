package pgtest

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// TimeOutOn makes the one transaction that inserts or updates a row of table matching when (a WHEN condition over
// NEW) exceed transaction_timeout, and returns the function that drops the trigger again (also run at cleanup). The trigger lowers the transaction's own
// transaction_timeout (set_config with is_local, as SET LOCAL) and then sleeps until PostgreSQL ends the session.
// The cap is set inside that transaction instead of on the pool (PDK-1273): a pool cap also bounds every other
// transaction on it, such as the audit failure record, which on a loaded host outlasted the cap so the event was lost.
func TimeOutOn(t *testing.T, super *pgx.Conn, table, when string) (lift func()) {
	t.Helper()
	ctx := context.Background()
	name := "timeout_" + strings.ReplaceAll(strings.ToLower(t.Name()), "/", "_")
	for _, q := range []string{
		`CREATE FUNCTION ` + name + `() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				PERFORM set_config('transaction_timeout', '1', true);
				PERFORM pg_sleep(60);
				RETURN NEW;
			END $$`,
		`CREATE TRIGGER ` + name + ` BEFORE INSERT OR UPDATE ON ` + table + ` FOR EACH ROW WHEN (` + when + `) EXECUTE FUNCTION ` + name + `()`,
	} {
		if _, err := super.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	lifted := false
	lift = func() {
		if lifted {
			return
		}
		lifted = true
		_, _ = super.Exec(ctx, `DROP TRIGGER `+name+` ON `+table)
		_, _ = super.Exec(ctx, `DROP FUNCTION `+name+`()`)
	}
	t.Cleanup(lift)
	return lift
}
