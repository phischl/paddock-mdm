package worker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
)

// ComplianceInterval is the period of the compliance round (plan M21 decision 14): a day's snapshot is taken within
// it after midnight UTC, or after the worker comes back.
const ComplianceInterval = 15 * time.Minute

// complianceLockKey is the advisory lock of the round ("padd cmp").
const complianceLockKey = 0x7061646420636d70

// Compliance takes the daily compliance snapshot of every organization (plan M21 decision 14). The lock keeps the
// replicas from computing the same day twice; the snapshot's primary key keeps one row per day even without it.
type Compliance struct {
	snapshots *app.ComplianceSnapshots
	pool      *db.OrgPool
	platform  *db.PlatformPool
	interval  time.Duration
	now       func() time.Time
}

// NewCompliance creates the round.
func NewCompliance(snapshots *app.ComplianceSnapshots, pool *db.OrgPool, platform *db.PlatformPool, interval time.Duration) *Compliance {
	return &Compliance{snapshots: snapshots, pool: pool, platform: platform, interval: interval, now: time.Now}
}

// Run runs the round at start and then every interval until ctx ends; only the replica holding the lock acts.
func (c *Compliance) Run(ctx context.Context) error {
	tick := time.NewTicker(c.interval)
	defer tick.Stop()
	for {
		if err := c.Round(ctx); err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "compliance round failed; retrying next round", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

// Round takes the snapshot of the current UTC day of every organization that has none; a failing organization does
// not stop the others.
func (c *Compliance) Round(ctx context.Context) error {
	sys := principal.With(ctx, principal.Principal{Kind: principal.KindSystem, Display: "worker"})
	_, err := c.platform.WithLeaderLock(sys, complianceLockKey, func(ctx context.Context) error {
		orgs, err := c.pool.OrganizationIDs(ctx)
		if err != nil {
			return err
		}
		var errs []error
		for _, org := range orgs {
			if _, err := c.snapshots.Record(systemContext(ctx, org, "compliance-round"), c.now()); err != nil {
				errs = append(errs, fmt.Errorf("organization %s: %w", org, err))
			}
		}
		return errors.Join(errs...)
	})
	return err
}
