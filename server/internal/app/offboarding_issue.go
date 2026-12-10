package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/offboarding"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// Issuing lists the pending deletions whose uninstalls the worker still issues, oldest request first (plan M17
// amendment x-2).
func (o *Offboarding) Issuing(ctx context.Context) ([]pgstore.ListIssuingOrganizationDeletionsRow, error) {
	var rows []pgstore.ListIssuingOrganizationDeletionsRow
	err := o.deps.Platform.InPlatform(offboardingSystem(ctx), func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		rows, err = q.ListIssuingOrganizationDeletions(ctx)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("list the deletions issuing their uninstalls: %w", err)
	}
	return rows, nil
}

// IssueUninstalls issues the pending deletions' uninstalls page by page (plan M17 amendment x) and returns the
// organizations whose issue phase it completed. until bounds the call like AdvanceWithin; zero means no bound. Each
// page is one organization transaction of paddock_offboard_issue_uninstalls with offboardingBatch devices; the pages of
// one organization continue until the last one, until, or OffboardingStepSlice from that organization's first page,
// whichever comes first, and the next call resumes at the stored cursor. A failed page is retried at the next call and
// does not stop the other organizations: err joins one error per failed organization.
func (o *Offboarding) IssueUninstalls(ctx context.Context, until time.Time) (completed []uuid.UUID, err error) {
	issuing, err := o.Issuing(ctx)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, row := range issuing {
		if ctx.Err() != nil || o.yieldDue(until) {
			break
		}
		done, err := o.issueOrganization(ctx, row, until)
		if err != nil {
			errs = append(errs, fmt.Errorf("issue the uninstalls of organization %s: %w", row.ID, err))
			continue
		}
		if done {
			completed = append(completed, row.ID)
		}
	}
	return completed, errors.Join(errs...)
}

// issueOrganization issues the pages of one organization within its slice and reports whether it recorded the end of
// the issue phase.
func (o *Offboarding) issueOrganization(ctx context.Context, row pgstore.ListIssuingOrganizationDeletionsRow,
	until time.Time) (bool, error) {
	slice := until
	if !until.IsZero() {
		if s := o.now().Add(OffboardingStepSlice); s.Before(until) {
			slice = s
		}
	}
	for {
		var page pgstore.OffboardIssueUninstallsRow
		// InOrg, not InOrgOffboarding: the organization is still active, so the gate lets it in, and a deletion that
		// started meanwhile is refused instead of written to.
		err := o.deps.Worker.InOrg(offboardingContext(ctx, row.ID), func(ctx context.Context, q *pgstore.Queries) error {
			var err error
			page, err = q.OffboardIssueUninstalls(ctx, pgstore.OffboardIssueUninstallsParams{Org: row.ID, MaxDevices: offboardingBatch})
			return err
		})
		if err != nil {
			if ctx.Err() != nil {
				return false, err
			}
			return false, o.issueFailed(ctx, row, err)
		}
		if !page.More {
			return o.completeIssue(ctx, row)
		}
		if ctx.Err() != nil || o.yieldDue(slice) {
			return false, nil
		}
	}
}

// completeIssue ends the issue phase and starts the grace period together with the one
// organization.deletion_uninstalls_issued of the request (amendment x-3.4, x-3.5). A cancelled, already completed or
// replaced request records nothing.
func (o *Offboarding) completeIssue(ctx context.Context, row pgstore.ListIssuingOrganizationDeletionsRow) (bool, error) {
	spec := ActionSpec{Code: audit.CodeOrganizationDeletionUninstallsIssued,
		Target: &audit.Target{Type: "organization", ID: row.ID.String(), Display: row.Slug},
		Params: map[string]any{"slug": row.Slug}}
	recorded, err := o.deps.Runner.RecordOnceInScope(offboardingSystem(ctx), ScopePlatform, spec,
		func(ctx context.Context, q *pgstore.Queries, rec Recorder) (bool, error) {
			done, err := q.CompleteOrganizationDeletionUninstalls(ctx, pgstore.CompleteOrganizationDeletionUninstallsParams{
				ID: row.ID, RequestedAt: row.DeletionRequestedAt})
			if db.IsNoRows(err) {
				return false, nil
			}
			if err != nil {
				return false, err
			}
			rec.SetParam("uninstalls_issued", deref(done.DeletionUninstallsIssued, 0))
			rec.SetParam("uninstalls_skipped", deref(done.DeletionUninstallsSkipped, 0))
			rec.SetParam("delete_after", done.DeleteAfter.UTC().Format(time.RFC3339))
			return true, nil
		})
	if err != nil {
		return false, fmt.Errorf("record the issued uninstalls: %w", err)
	}
	if recorded {
		slog.InfoContext(ctx, "organization deletion: uninstalls issued, grace period started", "organization", row.ID)
	}
	return recorded, nil
}

// issueFailed logs a failed page and records organization.deletion_step_failed with step uninstalls once per error
// code and deletion (amendment x-3.7, the rule of fail); offboarding_error_code stays unwritten while the deletion is
// pending. The failed page changed nothing. It returns the page's error.
func (o *Offboarding) issueFailed(ctx context.Context, row pgstore.ListIssuingOrganizationDeletionsRow, pageErr error) error {
	code := codeOf(pageErr)
	slog.WarnContext(ctx, "issuing the uninstalls of a pending organization deletion failed; retried next round",
		"organization", row.ID, "error_code", code, "error", pageErr)
	cur, err := o.organization(ctx, row.ID)
	if err != nil {
		return errors.Join(pageErr, err)
	}
	if slices.Contains(cur.OffboardingFailuresRecorded, code) {
		return pageErr
	}
	spec := ActionSpec{Code: audit.CodeOrganizationDeletionStepFailed, Target: orgTarget(cur),
		Params: map[string]any{"slug": cur.Slug, "step": offboarding.StepUninstalls, "error_code": code}}
	refusal := &problem.Error{Code: code, Status: http.StatusServiceUnavailable}
	err = o.deps.Runner.RunTxRefusal(offboardingSystem(ctx), ScopePlatform, spec, refusal,
		func(ctx context.Context, q *pgstore.Queries, _ Recorder) error {
			_, err := q.MarkOrganizationOffboardingFailureRecorded(ctx, pgstore.MarkOrganizationOffboardingFailureRecordedParams{
				ID: row.ID, Code: code})
			return err
		})
	if err != nil && !errors.Is(err, refusal) {
		return errors.Join(pageErr, fmt.Errorf("record the failed page: %w", err))
	}
	return pageErr
}
