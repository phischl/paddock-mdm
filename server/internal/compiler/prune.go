package compiler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/principal"
)

// The drain of superseded bundle versions (plan M17 amendment 2026-12-08 w points 1 and 3).
const (
	// PruneGrace is how long a superseded version's object stays after the publish that made it the third-newest: it
	// covers several BundleURLTTL periods, so a download of a version superseded twice within 120 s is not cut off.
	PruneGrace = 10 * time.Minute
	// PruneInterval is the pause between two prune rounds.
	PruneInterval = 60 * time.Second
	// PruneRetryAfter defers a version whose deletion the store refused individually.
	PruneRetryAfter = time.Hour
	// PrunePagesPerOrg bounds the DeleteObjects requests per organization and round (5 000 deletions per minute).
	PrunePagesPerOrg = 5
	// PruneRoundBudget is the wall time after which a round ends with the page that crossed it.
	PruneRoundBudget = 20 * time.Second
)

var metricPruned = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "paddock_compiler_bundle_objects_pruned_total",
	Help: "Objects of superseded bundle versions the compiler deleted or failed to delete, by result (deleted, failed).",
}, []string{"result"})

// errPruneStopped ends a round without deferring anything: the store refused the request, or every key of a page with
// one code (a missing grant answers AccessDenied per key). The next round retries.
var errPruneStopped = errors.New("bundle version prune stopped")

// PruneResult is the outcome of one prune round: the objects deleted and failed, and the organizations with work.
type PruneResult struct{ Deleted, Failed, Organizations int }

// RunPrune runs a prune round every PruneInterval until ctx ends.
func (c *Compiler) RunPrune(ctx context.Context) {
	for {
		if _, err := c.Prune(ctx); err != nil && ctx.Err() == nil && !errors.Is(err, errPruneStopped) {
			slog.WarnContext(ctx, "bundle version prune round failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(PruneInterval):
		}
	}
}

// Prune runs one round: it deletes the objects of the due bundle versions of every organization, starting at the
// organization after the one the previous round ended with, so a large backlog in one organization cannot starve the
// others. An organization whose transaction fails is logged and skipped. A stop (errPruneStopped) ends the round.
func (c *Compiler) Prune(ctx context.Context) (PruneResult, error) {
	var res PruneResult
	orgs, err := c.pool.OrganizationIDs(principal.With(ctx, principal.Principal{Kind: principal.KindSystem}))
	if err != nil || len(orgs) == 0 {
		return res, err
	}
	// The organizations come ordered by ID; the round starts after the last one the previous round processed.
	first := 0
	for i, org := range orgs {
		if org.String() > c.pruneLast.String() {
			first = i
			break
		}
	}
	start := time.Now()
	for i := range orgs {
		org := orgs[(first+i)%len(orgs)]
		c.pruneLast = org
		began := time.Now()
		o, over, err := c.pruneOrg(ctx, org, start)
		res.Deleted += o.deleted
		res.Failed += o.failed
		if o.deleted+o.failed > 0 {
			res.Organizations++
			c.logPruned(ctx, org, o, began)
		}
		if err != nil {
			return res, err
		}
		if over {
			break
		}
	}
	return res, nil
}

// orgPrune counts what a round did in one organization.
type orgPrune struct{ deleted, failed int }

// pruneOrg deletes up to prunePages pages of org's due versions. over reports that the page it ended with crossed the
// round's budget; err is a stop of the round.
func (c *Compiler) pruneOrg(ctx context.Context, org uuid.UUID, roundStart time.Time) (o orgPrune, over bool, err error) {
	ctx = systemContext(ctx, org)
	now := c.now()
	for range c.prunePages {
		var due []pgstore.ListDueBundleObjectsRow
		if err := c.pool.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
			var err error
			due, err = q.ListDueBundleObjects(ctx, pgstore.ListDueBundleObjectsParams{Now: now, RowLimit: int32(c.pruneBatch)}) //nolint:gosec // at most objectstore.PurgeBatch
			return err
		}); err != nil {
			slog.WarnContext(ctx, "bundle version prune skipped an organization", "organization", org, "error", err)
			return o, time.Since(roundStart) >= c.pruneBudget, nil
		}
		if len(due) > 0 {
			stop, err := c.prunePage(ctx, org, due, now, &o)
			if stop != nil {
				return o, false, stop
			}
			if err != nil {
				slog.WarnContext(ctx, "bundle version prune skipped an organization", "organization", org, "error", err)
				return o, time.Since(roundStart) >= c.pruneBudget, nil
			}
		}
		if time.Since(roundStart) >= c.pruneBudget {
			return o, true, nil
		}
		if len(due) < c.pruneBatch {
			break
		}
	}
	return o, false, nil
}

// prunePage deletes the objects of one page of due versions and clears or defers their rows. stop ends the round
// without deferring anything; err is a failed transaction that skips the organization.
func (c *Compiler) prunePage(ctx context.Context, org uuid.UUID, due []pgstore.ListDueBundleObjectsRow, now time.Time,
	o *orgPrune) (stop, err error) {
	keys := make([]string, len(due))
	for i, d := range due {
		// Computed, never read from object_key: the key contract decides what the compiler may delete.
		keys[i] = ObjectKey(org, d.DeviceID, d.Version)
	}
	failed, err := c.store.DeleteObjects(ctx, keys)
	if err != nil {
		o.failed += len(keys)
		metricPruned.WithLabelValues("failed").Add(float64(len(keys)))
		slog.WarnContext(ctx, "deleting superseded bundle versions failed", "organization", org, "count", len(keys), "error", err)
		return fmt.Errorf("%w: organization %s: %w", errPruneStopped, org, err), nil
	}
	if len(failed) > 0 {
		code := failed[keys[firstFailed(keys, failed)]]
		slog.WarnContext(ctx, "deleting superseded bundle versions failed", "organization", org, "count", len(failed),
			"code", code)
		if len(failed) == len(keys) && oneCode(failed) {
			o.failed += len(keys)
			metricPruned.WithLabelValues("failed").Add(float64(len(keys)))
			return fmt.Errorf("%w: organization %s: every key refused with %s", errPruneStopped, org, code), nil
		}
	}
	var clear, deferred pgstore.ClearBundleObjectsPrunedParams
	for i, d := range due {
		if _, ok := failed[keys[i]]; ok {
			deferred.DeviceIds, deferred.Versions = append(deferred.DeviceIds, d.DeviceID), append(deferred.Versions, d.Version)
			continue
		}
		clear.DeviceIds, clear.Versions = append(clear.DeviceIds, d.DeviceID), append(clear.Versions, d.Version)
	}
	// The objects are gone whatever the transaction does: a version left due is deleted again as NoSuchKey.
	o.deleted += len(clear.DeviceIds)
	o.failed += len(deferred.DeviceIds)
	metricPruned.WithLabelValues("deleted").Add(float64(len(clear.DeviceIds)))
	metricPruned.WithLabelValues("failed").Add(float64(len(deferred.DeviceIds)))
	return nil, c.pool.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		if len(clear.DeviceIds) > 0 {
			if _, err := q.ClearBundleObjectsPruned(ctx, clear); err != nil {
				return err
			}
		}
		if len(deferred.DeviceIds) > 0 {
			if _, err := q.DeferBundleObjectsPrune(ctx, pgstore.DeferBundleObjectsPruneParams{
				DueAt: now.Add(PruneRetryAfter), DeviceIds: deferred.DeviceIds, Versions: deferred.Versions,
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// logPruned writes the round's one line for an organization with work (main §4.2: the record the automatic deletions
// have instead of audit events). backlog is the organization's versions still due, -1 when it cannot be counted.
func (c *Compiler) logPruned(ctx context.Context, org uuid.UUID, o orgPrune, began time.Time) {
	backlog := int64(-1)
	octx := systemContext(ctx, org)
	if err := c.pool.InOrg(octx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		backlog, err = q.CountDueBundleObjects(ctx, c.now())
		return err
	}); err != nil {
		backlog = -1
	}
	slog.InfoContext(octx, "bundle versions pruned", "organization", org, "deleted", o.deleted, "failed", o.failed,
		"backlog", backlog, "duration", time.Since(began))
}

// firstFailed is the index of the first key of the page that failed.
func firstFailed(keys []string, failed map[string]string) int {
	for i, k := range keys {
		if _, ok := failed[k]; ok {
			return i
		}
	}
	return 0
}

// oneCode reports whether every failure has the same error code.
func oneCode(failed map[string]string) bool {
	var first string
	seen := false
	for _, code := range failed {
		if seen && code != first {
			return false
		}
		first, seen = code, true
	}
	return true
}
