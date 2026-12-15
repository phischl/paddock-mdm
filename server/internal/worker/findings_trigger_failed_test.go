package worker

import (
	"context"
	"testing"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/platform/httpx"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// TestFindingsTriggerFailedAndSecretsCarried (plan M22 decisions 78 and 85): the worker reads device_resource_status
// and compile_warning through the attention function, so a device whose change trigger fails and a device that
// carries an older network profile each get a live attention finding, which the round after the rows are gone clears.
func TestFindingsTriggerFailedAndSecretsCarried(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	platform, err := db.NewPlatformPool(ctx, pgtest.SharedPaddock(t).Platform, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(platform.Close)
	findings := NewFindings(app.NewFindings(app.NewActionRunner(f.pool, platform, httpx.RequestID), f.pool), f.pool, platform)
	failing, carrying := f.device(t, "active"), f.device(t, "active")
	if _, err := f.super.Exec(ctx, `INSERT INTO device_resource_status (device_id, organization_id, resource_id, status, message, bundle_version, occurred_at)
		VALUES ($1, $2, 'file:/etc/a.conf', 'failed', 'trigger_failed: restart_unit:a.service: exit status 1', 1, now())`, failing, f.org); err != nil {
		t.Fatal(err)
	}
	if _, err := f.super.Exec(ctx, `INSERT INTO compile_warning (organization_id, device_id, code, params)
		VALUES ($1, $2, 'secrets_carried', '{"resource_id": "network:wifi-a"}')`, f.org, carrying); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ code, clear, device string }{
		{"trigger_failed", "DELETE FROM device_resource_status WHERE device_id = $1", failing.String()},
		{"secrets_carried", "DELETE FROM compile_warning WHERE device_id = $1", carrying.String()},
	}
	live := "SELECT count(*) FROM finding WHERE device_id = $1 AND kind = 'attention' AND code = $2 AND cleared_at IS NULL"
	cleared := "SELECT count(*) FROM finding WHERE device_id = $1 AND kind = 'attention' AND code = $2 AND cleared_at IS NOT NULL"
	if err := findings.Round(ctx); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		if n := f.count(t, live, c.device, c.code); n != 1 {
			t.Fatalf("%d live %s findings, want 1", n, c.code)
		}
		if _, err := f.super.Exec(ctx, c.clear, c.device); err != nil {
			t.Fatal(err)
		}
	}
	if err := findings.Round(ctx); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		if live, cleared := f.count(t, live, c.device, c.code), f.count(t, cleared, c.device, c.code); live != 0 || cleared != 1 {
			t.Fatalf("%s after the rows are gone: %d live, %d cleared findings; want 0 and 1", c.code, live, cleared)
		}
	}
}
