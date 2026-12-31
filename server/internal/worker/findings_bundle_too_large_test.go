package worker

import (
	"context"
	"testing"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/platform/httpx"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// TestFindingsBundleTooLarge (plan M22 decision 68): the worker reads compile_warning through the attention function,
// so a device whose bundle the compiler refused as too large gets a live attention finding, which the round after the
// compiler replaced the warning clears.
func TestFindingsBundleTooLarge(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	platform, err := db.NewPlatformPool(ctx, pgtest.SharedPaddock(t).Platform, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(platform.Close)
	findings := NewFindings(app.NewFindings(app.NewActionRunner(f.pool, platform, httpx.RequestID), f.pool), f.pool, platform)
	dev := f.device(t, "active")
	if _, err := f.super.Exec(ctx, `INSERT INTO compile_warning (organization_id, device_id, code, params)
		VALUES ($1, $2, 'bundle_too_large', '{"bytes": 13000000, "limit": 12582912}')`, f.org, dev); err != nil {
		t.Fatal(err)
	}
	live := "SELECT count(*) FROM finding WHERE device_id = $1 AND kind = 'attention' AND code = 'bundle_too_large' AND cleared_at IS NULL"
	cleared := "SELECT count(*) FROM finding WHERE device_id = $1 AND kind = 'attention' AND code = 'bundle_too_large' AND cleared_at IS NOT NULL"
	if err := findings.Round(ctx); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, live, dev); n != 1 {
		t.Fatalf("%d live bundle_too_large findings, want 1", n)
	}
	if _, err := f.super.Exec(ctx, "DELETE FROM compile_warning WHERE device_id = $1", dev); err != nil {
		t.Fatal(err)
	}
	if err := findings.Round(ctx); err != nil {
		t.Fatal(err)
	}
	if live, cleared := f.count(t, live, dev), f.count(t, cleared, dev); live != 0 || cleared != 1 {
		t.Fatalf("after the publish: %d live, %d cleared findings; want 0 and 1", live, cleared)
	}
}
