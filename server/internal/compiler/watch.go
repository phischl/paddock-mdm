package compiler

import (
	"context"
	"strings"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/policy"
	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
)

// loadWatchedUnits returns the presence policy of the context's organization for v2 bundles (plan M9 decision 39);
// without watched units there is no section, so a bundle of an organization that never used it is unchanged.
// refused are the stored units the agent would refuse, in stored order: one of them would make the agent reject the
// whole watch spec, so they are left out (plan M22 decision 124). The check is the agent's, never
// policy.ValidateManagedUnit: watching a critical unit is valid (decision 121). spec is nil when no unit is kept.
func loadWatchedUnits(ctx context.Context, q *pgstore.Queries) (spec *bundle.WatchSpec, refused []string, err error) {
	rows, err := q.ListWatchedUnits(ctx)
	if err != nil {
		return nil, nil, err
	}
	var units []string
	for _, r := range rows {
		if policy.ValidateUnit(r.Unit) != nil || !strings.HasSuffix(r.Unit, ".service") {
			refused = append(refused, r.Unit)
			continue
		}
		units = append(units, r.Unit)
	}
	if len(units) == 0 {
		return nil, refused, nil
	}
	return &bundle.WatchSpec{Units: units}, refused, nil
}
