package app_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/app"
)

// TestDeviceCommandsExpireBatches (PDK-1393): the expiry marks the open commands whose lifetime ended in batches of
// their own transaction, and the result is the same at every batch boundary: each expired command is returned exactly
// once, a command still within its lifetime and a finished one keep their status, a collect_status request expires
// with its command in a later batch, and another organization's commands stay open.
func TestDeviceCommandsExpireBatches(t *testing.T) {
	const batch = 2
	for _, n := range []int{0, 1, batch, batch + 1, 2 * batch, 2*batch + 1} {
		t.Run(fmt.Sprintf("%d expired", n), func(t *testing.T) {
			w := newDiagnosticsWorld(t)
			w.commands.SetExpireBatch(batch)
			ctx := context.Background()
			now := time.Now()
			insert := func(org, device uuid.UUID, status string, expires time.Time) uuid.UUID {
				t.Helper()
				id := uuid.Must(uuid.NewV7())
				if _, err := w.super.Exec(ctx, `INSERT INTO device_command
					(id, organization_id, device_id, type, status, issued_at, expires_at) VALUES ($1, $2, $3, 'reboot', $4, $5, $6)`,
					id, org, device, status, expires.Add(-time.Hour), expires); err != nil {
					t.Fatal(err)
				}
				return id
			}
			status := func(id uuid.UUID) string {
				t.Helper()
				var s string
				if err := w.super.QueryRow(ctx, "SELECT status FROM device_command WHERE id = $1", id).Scan(&s); err != nil {
					t.Fatal(err)
				}
				return s
			}
			var want []uuid.UUID
			for i := range n {
				st := "pending"
				if i%2 == 1 {
					st = "delivered"
				}
				want = append(want, insert(w.org, w.device, st, now.Add(-time.Duration(n-i)*time.Minute)))
			}
			open := insert(w.org, w.device, "pending", now.Add(time.Hour))
			finished := insert(w.org, w.device, "succeeded", now.Add(-time.Hour))
			other := newDiagnosticsWorld(t)
			foreign := insert(other.org, other.device, "pending", now.Add(-time.Hour))
			var diagnostics uuid.UUID
			if n > 0 {
				diagnostics = want[n-1]
				if _, err := w.super.Exec(ctx, `INSERT INTO device_diagnostics (id, organization_id, device_id, requested_by, reason, state)
					VALUES ($1, $2, $3, 'admin', 'slow logins', 'requested')`, diagnostics, w.org, w.device); err != nil {
					t.Fatal(err)
				}
			}

			got, err := w.commands.Expire(systemCtx(w.org), now)
			if err != nil {
				t.Fatal(err)
			}
			ids := make([]uuid.UUID, len(got))
			for i, e := range got {
				ids[i] = e.ID
				if e.DeviceID != w.device {
					t.Fatalf("command %s returned with device %s", e.ID, e.DeviceID)
				}
			}
			slices.SortFunc(ids, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
			if !slices.Equal(ids, want) {
				t.Fatalf("returned %v, want %v", ids, want)
			}
			for _, id := range want {
				if s := status(id); s != "expired" {
					t.Fatalf("command %s: %s, want expired", id, s)
				}
			}
			var transactions int
			if err := w.super.QueryRow(ctx, "SELECT count(DISTINCT xmin::text) FROM device_command WHERE id = ANY($1)",
				want).Scan(&transactions); err != nil {
				t.Fatal(err)
			}
			if wantTx := (n + batch - 1) / batch; transactions != wantTx {
				t.Fatalf("%d commands expired in %d transactions, want %d", n, transactions, wantTx)
			}
			if s := status(open); s != "pending" {
				t.Fatalf("command within its lifetime: %s", s)
			}
			if s := status(finished); s != "succeeded" {
				t.Fatalf("finished command: %s", s)
			}
			if s := status(foreign); s != "pending" {
				t.Fatalf("another organization's command: %s", s)
			}
			if n > 0 {
				if state, _ := w.state(t, diagnostics); state != app.DiagnosticsExpired {
					t.Fatalf("diagnostics of the last batch: %s", state)
				}
			}
			again, err := w.commands.Expire(systemCtx(w.org), now)
			if err != nil {
				t.Fatal(err)
			}
			if len(again) != 0 {
				t.Fatalf("second pass returned %d commands", len(again))
			}
		})
	}
}

// TestDeviceCommandsExpireFailedBatch (PDK-1393): when a later batch fails, the batches that already committed stay
// expired and are returned together with the error, so the worker still removes them from Valkey; a second pass
// returns exactly the commands left open, none twice and none missed. The failure is injected by statement count
// (the second batch's diagnostics update), because the selection order within a batch is not defined.
func TestDeviceCommandsExpireFailedBatch(t *testing.T) {
	w := newDiagnosticsWorld(t)
	w.commands.SetExpireBatch(2)
	ctx := context.Background()
	now := time.Now()
	name := "expire_fail_" + strings.ReplaceAll(w.org.String(), "-", "")
	for _, stmt := range []string{
		"CREATE SEQUENCE " + name,
		"GRANT USAGE ON SEQUENCE " + name + " TO PUBLIC",
		// Scoped to this organization: the database is shared with tests that run in parallel.
		"CREATE FUNCTION " + name + "() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN " +
			"IF current_setting('paddock.org_id', true) = '" + w.org.String() + "' AND nextval('" + name + "') > 1 THEN " +
			"RAISE EXCEPTION 'injected batch failure'; END IF; RETURN NULL; END $$",
		"CREATE TRIGGER " + name + " AFTER UPDATE ON device_diagnostics FOR EACH STATEMENT EXECUTE FUNCTION " + name + "()",
	} {
		if _, err := w.super.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	dropped := false
	drop := func() {
		if dropped {
			return
		}
		dropped = true
		for _, stmt := range []string{
			"DROP TRIGGER " + name + " ON device_diagnostics", "DROP FUNCTION " + name + "()", "DROP SEQUENCE " + name,
		} {
			if _, err := w.super.Exec(ctx, stmt); err != nil {
				t.Error(err)
			}
		}
	}
	t.Cleanup(drop)

	var all []uuid.UUID
	for i := range 5 {
		id := uuid.Must(uuid.NewV7())
		expires := now.Add(-time.Duration(5-i) * time.Minute)
		if _, err := w.super.Exec(ctx, `INSERT INTO device_command
			(id, organization_id, device_id, type, status, issued_at, expires_at) VALUES ($1, $2, $3, 'reboot', 'pending', $4, $5)`,
			id, w.org, w.device, expires.Add(-time.Hour), expires); err != nil {
			t.Fatal(err)
		}
		all = append(all, id)
	}

	first, err := w.commands.Expire(systemCtx(w.org), now)
	if err == nil {
		t.Fatal("Expire succeeded although the second batch failed")
	}
	if len(first) != 2 {
		t.Fatalf("returned %d commands with the error %v, want the 2 of the committed batch", len(first), err)
	}
	expired := map[uuid.UUID]bool{}
	for _, e := range first {
		expired[e.ID] = true
	}
	for _, id := range all {
		var s string
		if err := w.super.QueryRow(ctx, "SELECT status FROM device_command WHERE id = $1", id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		if want := map[bool]string{true: "expired", false: "pending"}[expired[id]]; s != want {
			t.Fatalf("command %s: %s, want %s", id, s, want)
		}
	}

	drop()
	rest, err := w.commands.Expire(systemCtx(w.org), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(rest) != 3 {
		t.Fatalf("second pass returned %d commands, want the 3 left open", len(rest))
	}
	for _, e := range rest {
		if expired[e.ID] {
			t.Fatalf("command %s returned twice", e.ID)
		}
		expired[e.ID] = true
	}
	if len(expired) != len(all) {
		t.Fatalf("%d of %d commands returned", len(expired), len(all))
	}
}
