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

// ChangeRequestInterval is the period of the change request round; a request expires at most this late after its 7
// days (plan M21 decision 29).
const ChangeRequestInterval = 10 * time.Minute

// changeRequestLockKey is the advisory lock of the round ("padd chr").
const changeRequestLockKey = 0x7061646420636872

// ChangeRequests expires the four-eyes change requests of every organization that waited 7 days without a decision.
// Like the software request round it is a round of its own: an expiry is a state transition with an event of its own,
// not a retention purge.
type ChangeRequests struct {
	requests *app.ChangeRequests
	pool     *db.OrgPool
	platform *db.PlatformPool
	interval time.Duration
	now      func() time.Time
}

// NewChangeRequests creates the round.
func NewChangeRequests(requests *app.ChangeRequests, pool *db.OrgPool, platform *db.PlatformPool, interval time.Duration) *ChangeRequests {
	return &ChangeRequests{requests: requests, pool: pool, platform: platform, interval: interval, now: time.Now}
}

// Run runs the round at start and then every interval until ctx ends; only the replica holding the lock acts.
func (c *ChangeRequests) Run(ctx context.Context) error {
	tick := time.NewTicker(c.interval)
	defer tick.Stop()
	for {
		if err := c.Round(ctx); err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "change request round failed; retrying next round", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

// Round expires the due requests of every organization; a failing organization does not stop the others.
func (c *ChangeRequests) Round(ctx context.Context) error {
	sys := principal.With(ctx, principal.Principal{Kind: principal.KindSystem, Display: "worker"})
	_, err := c.platform.WithLeaderLock(sys, changeRequestLockKey, func(ctx context.Context) error {
		orgs, err := c.pool.OrganizationIDs(ctx)
		if err != nil {
			return err
		}
		var errs []error
		for _, org := range orgs {
			if _, err := c.requests.Expire(systemContext(ctx, org, "change-request-round"), c.now()); err != nil {
				errs = append(errs, fmt.Errorf("organization %s: %w", org, err))
			}
		}
		return errors.Join(errs...)
	})
	return err
}
