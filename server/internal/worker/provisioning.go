package worker

import (
	"context"
	"log/slog"
	"time"
)

// ProvisioningSweepInterval is the period of the abandoned provisioning sweep (PDK-1340): an organization whose create
// stopped between its transactions is provisioning_failed at most this late after app.StaleProvisioningAfter.
const ProvisioningSweepInterval = 60 * time.Second

// provisioningAbandoner is the use case of the sweep (app.Organizations).
type provisioningAbandoner interface {
	AbandonStaleProvisioning(ctx context.Context) (int, error)
}

// ProvisioningSweep moves the organizations stuck in status provisioning to provisioning_failed. It holds no leader
// lock: every replica may sweep, the use case's row lock and status guard record each organization once.
type ProvisioningSweep struct {
	orgs     provisioningAbandoner
	interval time.Duration
}

// NewProvisioningSweep creates the sweep.
func NewProvisioningSweep(orgs provisioningAbandoner, interval time.Duration) *ProvisioningSweep {
	return &ProvisioningSweep{orgs: orgs, interval: interval}
}

// Run sweeps at start and then every interval until ctx ends.
func (s *ProvisioningSweep) Run(ctx context.Context) error {
	tick := time.NewTicker(s.interval)
	defer tick.Stop()
	for {
		if _, err := s.orgs.AbandonStaleProvisioning(ctx); err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "abandoned provisioning sweep failed; retrying next round", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}
