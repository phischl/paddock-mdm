package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/organization"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
)

// StaleProvisioningAfter is the age after which an organization still in status provisioning counts as abandoned
// (PDK-1340): a live create ends within ProvisioningBudget plus the 30 s of its finalizing transaction, so 5 minutes
// leave a wide margin and never overtake a create that is still running.
const StaleProvisioningAfter = 5 * time.Minute

// SpecOrganizationProvisioningAbandoned is the worker's move of an abandoned provisioning to provisioning_failed,
// recorded in the platform pseudo-organization.
var SpecOrganizationProvisioningAbandoned = ActionSpec{Code: audit.CodeOrganizationProvisioningAbandoned}

// AbandonStaleProvisioning moves every organization that has been in status provisioning for longer than
// StaleProvisioningAfter to provisioning_failed and records one organization.provisioning_abandoned per moved
// organization (PDK-1340). Such an organization lost its create between the create's transactions; afterwards it can
// be created again with the same slug or deleted. Every replica may sweep at the same time: the row lock and the status
// guard let exactly one of them move an organization and record it. It returns the number it moved; a failing
// organization does not stop the others.
func (o *Organizations) AbandonStaleProvisioning(ctx context.Context) (int, error) {
	ctx = provisioningSystem(ctx)
	staleBefore := time.Now().Add(-StaleProvisioningAfter)
	var stale []uuid.UUID
	err := o.platform.InPlatform(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		stale, err = q.ListStaleProvisioningOrganizations(ctx, staleBefore)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("list the organizations stuck in provisioning: %w", err)
	}
	moved := 0
	var errs []error
	for _, id := range stale {
		recorded, err := o.abandonProvisioning(ctx, id, staleBefore)
		if err != nil {
			errs = append(errs, fmt.Errorf("abandon the provisioning of organization %s: %w", id, err))
			continue
		}
		if recorded {
			moved++
			slog.WarnContext(ctx, "organization stuck in provisioning moved to provisioning_failed", "organization", id)
		}
	}
	return moved, errors.Join(errs...)
}

// abandonProvisioning moves one organization under its row lock; an organization that another replica or a late
// create moved meanwhile, or whose provisioning started again, records nothing.
func (o *Organizations) abandonProvisioning(ctx context.Context, id uuid.UUID, staleBefore time.Time) (bool, error) {
	return o.runner.RecordOnceInScope(ctx, ScopePlatform, SpecOrganizationProvisioningAbandoned,
		func(ctx context.Context, q *pgstore.Queries, rec Recorder) (bool, error) {
			cur, err := q.LockOrganization(ctx, id)
			if db.IsNoRows(err) {
				return false, nil
			}
			if err != nil {
				return false, err
			}
			if cur.Status != organization.StatusProvisioning || !cur.UpdatedAt.Before(staleBefore) {
				return false, nil
			}
			org, err := q.AbandonOrganizationProvisioning(ctx, pgstore.AbandonOrganizationProvisioningParams{
				ID: id, StaleBefore: staleBefore})
			if db.IsNoRows(err) {
				return false, nil
			}
			if err != nil {
				return false, err
			}
			rec.SetTarget(audit.Target{Type: "organization", ID: org.ID.String(), Display: org.Slug})
			rec.SetParam("slug", org.Slug)
			rec.SetParam("age_seconds", int64(time.Since(cur.UpdatedAt)/time.Second))
			return true, nil
		})
}

// provisioningSystem is the system principal of the abandoned provisioning sweep.
func provisioningSystem(ctx context.Context) context.Context {
	return principal.With(ctx, principal.Principal{Kind: principal.KindSystem, Display: "organization-provisioning"})
}
