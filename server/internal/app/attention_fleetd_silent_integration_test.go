package app_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// TestAttentionFleetdSilent (PDK-1122e, plan M5a amendment 2026-12-09 i): a reported silence of fleetd
// (device_inventory_ref.fleet_silent_reported_at, as the worker writes it with device.tamper_fleetd_silent) is the
// attention kind fleetd_silent of an active device, for its own organization only; it is not listed before the
// silence is reported or for a device that is not active (retired, quarantined). Its since is the first report and
// stays when the silence is reported again or reset because the device stopped checking in; it is gone once the
// watch clears the silence.
// Everything runs in one transaction that is rolled back; the reads run as paddock_api.
func TestAttentionFleetdSilent(t *testing.T) {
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
	org := func() uuid.UUID {
		id := uuid.Must(uuid.NewV7())
		exec("INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'O', 'active')", id, "o"+id.String()[24:])
		return id
	}
	device := func(org uuid.UUID, hostname, state string) uuid.UUID {
		id := uuid.Must(uuid.NewV7())
		exec("INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, $3, $4)", id, org, hostname, state)
		exec("INSERT INTO device_inventory_ref (device_id, organization_id, external_id) VALUES ($1, $2, $3)", id, org, "ext-"+id.String())
		return id
	}
	q := pgstore.New(tx)
	reportedAt := time.Now().UTC().Truncate(time.Microsecond)
	report := func(dev uuid.UUID, at time.Time) int64 {
		t.Helper()
		n, err := q.MarkFleetSilentReported(ctx, pgstore.MarkFleetSilentReportedParams{DeviceID: dev, At: at})
		if err != nil {
			t.Fatalf("report %v: %v", dev, err)
		}
		return n
	}
	reported := func(dev uuid.UUID) {
		t.Helper()
		if n := report(dev, reportedAt); n != 1 {
			t.Fatalf("report %v: %d rows, want 1", dev, n)
		}
	}
	var since map[string]time.Time
	listed := func(asking uuid.UUID) []string {
		t.Helper()
		sp, err := tx.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sp.Rollback(ctx) }()
		if _, err := sp.Exec(ctx, "SET LOCAL ROLE paddock_api"); err != nil {
			t.Fatal(err)
		}
		if _, err := sp.Exec(ctx, "SELECT set_config('paddock.org_id', $1, true)", asking.String()); err != nil {
			t.Fatal(err)
		}
		rows, err := pgstore.New(sp).ListAttention(ctx, pgstore.ListAttentionParams{Kinds: []string{"fleetd_silent"}, Sort: "hostname", MaxRows: 100})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		since = map[string]time.Time{}
		for _, r := range rows {
			since[r.Hostname] = r.Since
			if r.ID != "fleetd_silent:"+r.DeviceID.String() || r.Detail != "" {
				t.Errorf("row %+v", r)
			}
			out = append(out, r.Hostname)
		}
		return out
	}

	acme, globex := org(), org()
	silent := device(acme, "silent", "active")
	device(acme, "unreported", "active")
	retired := device(acme, "retired", "retired")
	quarantined := device(acme, "quarantined", "quarantined")
	other := device(globex, "other", "active")
	reported(silent)
	reported(retired)
	reported(quarantined)
	reported(other)

	if got := listed(acme); len(got) != 1 || got[0] != "silent" {
		t.Fatalf("acme fleetd_silent %v, want [silent] (reported, active, own organization)", got)
	}
	if !since["silent"].Equal(reportedAt) {
		t.Fatalf("since %v, want the first report %v", since["silent"], reportedAt)
	}
	if got := listed(globex); len(got) != 1 || got[0] != "other" {
		t.Fatalf("globex fleetd_silent %v, want [other]", got)
	}

	if n := report(silent, reportedAt.Add(time.Hour)); n != 0 {
		t.Fatalf("a second report of the same silence wrote %d rows, want 0", n)
	}
	if got := listed(acme); len(got) != 1 || !since["silent"].Equal(reportedAt) {
		t.Fatalf("after a second report: %v since %v, want [silent] since %v", got, since["silent"], reportedAt)
	}
	if err := q.ResetFleetSilence(ctx, []uuid.UUID{silent}); err != nil {
		t.Fatal(err)
	}
	if got := listed(acme); len(got) != 1 || !since["silent"].Equal(reportedAt) {
		t.Fatalf("after the device stopped checking in: %v since %v, want [silent] since %v", got, since["silent"], reportedAt)
	}

	if err := q.ClearFleetSilence(ctx, []uuid.UUID{silent}); err != nil {
		t.Fatal(err)
	}
	if got := listed(acme); len(got) != 0 {
		t.Fatalf("fleetd_silent %v after the watch cleared the silence", got)
	}
}
