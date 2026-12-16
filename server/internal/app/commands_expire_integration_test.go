package app_test

import (
	"context"
	"fmt"
	"slices"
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
