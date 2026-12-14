package worker

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/platform/httpx"
	"github.com/phischl/paddock-mdm/server/internal/ports"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// TestInventoryRoundBaselineSelection (plan M21 decision 8): a round stores bl_* results only for an organization with
// the baseline on and without an exception for the check, and deletes the rows that no longer qualify, also those of a
// host the round does not read again; disk_encrypted is stored as before.
func TestInventoryRoundBaselineSelection(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	platform, err := db.NewPlatformPool(ctx, pgtest.SharedPaddock(t).Platform, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(platform.Close)
	hw := uuid.NewString()
	dev := uuid.Must(uuid.NewV7())
	if _, err := f.super.Exec(ctx, "INSERT INTO device (id, organization_id, hostname, state, hardware_uuid) VALUES ($1, $2, 'lt-bl', 'active', $3)",
		dev, f.org, hw); err != nil {
		t.Fatal(err)
	}
	host := uniqueRef()
	src := &fakeSource{hosts: []ports.InventoryHost{{Ref: host, HardwareUUID: hw}}, results: []ports.PolicyResult{
		{Key: "bl_secure_boot_enabled", Passing: false}, {Key: "bl_aslr_enabled", Passing: true}, {Key: "disk_encrypted", Passing: true}}}
	runner := app.NewActionRunner(f.pool, platform, httpx.RequestID)
	i := NewInventory(nil, src, app.NewInventorySync(runner, f.pool, platform), app.NewVulnerabilitySummary(runner), f.pool, platform, time.Minute)
	sys := principal.With(ctx, principal.Principal{Kind: principal.KindSystem, Display: "worker"})
	stored := func() string {
		t.Helper()
		rows, err := f.super.Query(ctx, "SELECT policy_key FROM inventory_policy_result WHERE device_id = $1 ORDER BY policy_key", dev)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var keys []string
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				t.Fatal(err)
			}
			keys = append(keys, k)
		}
		return strings.Join(keys, " ")
	}
	round := func(want string) {
		t.Helper()
		if err := i.Round(sys); err != nil {
			t.Fatal(err)
		}
		if got := stored(); got != want {
			t.Fatalf("stored %q, want %q", got, want)
		}
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.super.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}

	round("disk_encrypted")
	exec("INSERT INTO organization_baseline (organization_id, enabled) VALUES ($1, true)", f.org)
	i.rounds = 0 // a full round reads the host again
	round("bl_aslr_enabled bl_secure_boot_enabled disk_encrypted")

	src.hosts = []ports.InventoryHost{{Ref: uniqueRef(), HardwareUUID: uuid.NewString()}} // an unmapped host: the next rounds do not read ours
	exec("INSERT INTO organization_baseline_exception (organization_id, check_key, reason) VALUES ($1, 'bl_secure_boot_enabled', 'VMs')", f.org)
	round("bl_aslr_enabled disk_encrypted")
	exec("UPDATE organization_baseline SET enabled = false WHERE organization_id = $1", f.org)
	round("disk_encrypted")
}
