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
	// PrunePagesPerOrg bounds the DeleteObjects requests per organization and round (2 000 deletions per round).
	PrunePagesPerOrg = 2
	// PruneRoundBudget: a page after the round's first starts only while elapsed + the round's longest page < budget.
	PruneRoundBudget = 20 * time.Second
	// PruneRoundLimit is the deadline of every call of a round; it keeps a round under the 25 s bound (amendment ab).
	PruneRoundLimit = 23 * time.Second
)

// PruneEnd is why a round ended.
type PruneEnd string

// The ends of a prune round.
const (
	PruneEndDone    PruneEnd = "done"    // every organization was visited
	PruneEndBudget  PruneEnd = "budget"  // the start gate refused the next page
	PruneEndStopped PruneEnd = "stopped" // errPruneStopped (refused request or page) or the caller's context ended
	PruneEndLimit   PruneEnd = "limit"   // PruneRoundLimit expired
)

var metricPruned = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "paddock_compiler_bundle_objects_pruned_total",
	Help: "Objects of superseded bundle versions the compiler deleted or failed to delete, by result (deleted, failed).",
}, []string{"result"})

// errPruneStopped ends a round without deferring anything: the store refused the request, or every key of a page with
// one code (a missing grant answers AccessDenied per key). The next round retries.
var errPruneStopped = errors.New("bundle version prune stopped")

// PruneResult is the outcome of one prune round: the objects deleted and failed, the organizations with work, the
// DeleteObjects requests (pages) and the longest page time, and why the round ended.
type PruneResult struct {
	Deleted, Failed, Organizations, Pages int
	MaxPage                               time.Duration
	Ended                                 PruneEnd
}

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
// others. An organization whose transaction fails is logged and skipped. A stop (errPruneStopped), the start gate
// (PruneRoundBudget) and the expiry of PruneRoundLimit end the round; an expired limit returns no error.
func (c *Compiler) Prune(ctx context.Context) (PruneResult, error) {
	res := PruneResult{Ended: PruneEndDone}
	// The organization listing runs under the round's limit too, so a stalled listing cannot stretch a round past it.
	start := c.pruneClock()
	rctx, cancel := context.WithTimeout(ctx, c.pruneLimit)
	defer cancel()
	orgs, err := c.pool.OrganizationIDs(principal.With(rctx, principal.Principal{Kind: principal.KindSystem}))
	if err != nil && ctx.Err() == nil && rctx.Err() != nil {
		res.Ended = PruneEndLimit
		return res, nil
	}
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
	for i := range orgs {
		org := orgs[(first+i)%len(orgs)]
		began := c.pruneClock()
		o, end, err := c.pruneOrg(rctx, org, start, res)
		if o.started {
			c.pruneLast = org
		}
		res.Deleted += o.deleted
		res.Failed += o.failed
		res.Pages += o.pages
		res.MaxPage = max(res.MaxPage, o.maxPage)
		if o.deleted+o.failed > 0 {
			res.Organizations++
			c.logPruned(rctx, org, o, began)
		}
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		switch {
		case err != nil:
			res.Ended = PruneEndStopped
		case rctx.Err() != nil:
			res.Ended = PruneEndLimit
		case end != "":
			res.Ended = end
		default:
			continue
		}
		c.logRound(ctx, res, start)
		return res, err
	}
	c.logRound(ctx, res, start)
	return res, nil
}

// orgPrune counts what a round did in one organization; started reports that the start gate let it begin.
type orgPrune struct {
	deleted, failed, pages int
	maxPage                time.Duration
	started                bool
}

// pruneOrg deletes up to prunePages pages of org's due versions. Before every page but the round's first it applies
// the start gate with round, the totals of the organizations before org; end is PruneEndBudget when the gate refused
// a page. err is a stop of the round. ctx is the round's context: an expired one ends pruneOrg without a warning.
func (c *Compiler) pruneOrg(ctx context.Context, org uuid.UUID, roundStart time.Time, round PruneResult) (o orgPrune,
	end PruneEnd, err error) {
	ctx = systemContext(ctx, org)
	now := c.now()
	for range c.prunePages {
		if round.Pages+o.pages > 0 && c.pruneClock().Sub(roundStart)+max(round.MaxPage, o.maxPage) >= c.pruneBudget {
			return o, PruneEndBudget, nil
		}
		o.started = true
		began := c.pruneClock()
		var due []pgstore.ListDueBundleObjectsRow
		if err := c.pool.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
			var err error
			due, err = q.ListDueBundleObjects(ctx, pgstore.ListDueBundleObjectsParams{Now: now, RowLimit: int32(c.pruneBatch)}) //nolint:gosec // at most objectstore.PurgeBatch
			return err
		}); err != nil {
			if ctx.Err() == nil {
				slog.WarnContext(ctx, "bundle version prune skipped an organization", "organization", org, "error", err)
			}
			return o, "", nil
		}
		if len(due) == 0 {
			break
		}
		stop, err := c.prunePage(ctx, org, due, now, &o)
		o.pages++
		o.maxPage = max(o.maxPage, c.pruneClock().Sub(began))
		if ctx.Err() != nil {
			return o, "", nil
		}
		if stop != nil {
			return o, "", stop
		}
		if err != nil {
			slog.WarnContext(ctx, "bundle version prune skipped an organization", "organization", org, "error", err)
			return o, "", nil
		}
		if len(due) < c.pruneBatch {
			break
		}
	}
	return o, "", nil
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
		"backlog", backlog, "duration", c.pruneClock().Sub(began), "pages", o.pages, "max_page", o.maxPage)
}

// logRound writes the round's summary line (amendment ab point 5) for a round that sent a page or reached the limit;
// a round that reached the limit is a failure, so its line is a warning.
func (c *Compiler) logRound(ctx context.Context, res PruneResult, start time.Time) {
	if res.Pages == 0 && res.Ended != PruneEndLimit {
		return
	}
	level := slog.LevelInfo
	if res.Ended == PruneEndLimit {
		level = slog.LevelWarn
	}
	slog.Log(ctx, level, "bundle prune round", "organizations", res.Organizations, "pages", res.Pages,
		"deleted", res.Deleted, "failed", res.Failed, "duration", c.pruneClock().Sub(start), "max_page", res.MaxPage,
		"ended", string(res.Ended))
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
