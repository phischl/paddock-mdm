package worker

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/platform/httpx"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// complianceReplica is one worker replica's compliance round with pools of its own.
func complianceReplica(t *testing.T) *Compliance {
	t.Helper()
	env := pgtest.SharedPaddock(t)
	ctx := context.Background()
	pool, err := db.NewOrgPool(ctx, env.Worker, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	platform, err := db.NewPlatformPool(ctx, env.Platform, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(platform.Close)
	return NewCompliance(app.NewComplianceSnapshots(app.NewActionRunner(pool, platform, httpx.RequestID)), pool, platform, time.Hour)
}

// TestComplianceRound (plan M21 decision 14): after one round every active organization has exactly one snapshot of
// the current UTC day and one compliance.snapshot_recorded event; two replicas running their rounds at once and a
// further round add none.
func TestComplianceRound(t *testing.T) {
	ctx := context.Background()
	super, err := pgx.Connect(ctx, pgtest.SharedPaddock(t).Super)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = super.Close(ctx) })
	var orgs []uuid.UUID
	for range 2 {
		org := uuid.Must(uuid.NewV7())
		if _, err := super.Exec(ctx, "INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'K', 'active')",
			org, "k"+org.String()[24:]); err != nil {
			t.Fatal(err)
		}
		orgs = append(orgs, org)
	}
	a, b := complianceReplica(t), complianceReplica(t)

	var wg sync.WaitGroup
	for _, r := range []*Compliance{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := r.Round(ctx); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if err := a.Round(ctx); err != nil {
		t.Fatal(err)
	}

	today := time.Now().UTC().Truncate(24 * time.Hour)
	for _, org := range orgs {
		var rows, events int
		if err := super.QueryRow(ctx, "SELECT count(*) FROM compliance_snapshot WHERE organization_id = $1 AND day = $2",
			org, today).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if err := super.QueryRow(ctx, "SELECT count(*) FROM action WHERE organization_id = $1 AND code = 'compliance.snapshot_recorded'",
			org).Scan(&events); err != nil {
			t.Fatal(err)
		}
		if rows != 1 || events != 1 {
			t.Fatalf("organization %s: %d snapshots of today and %d events, want 1 and 1", org, rows, events)
		}
	}
}
