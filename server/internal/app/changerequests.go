package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/changerequest"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// Specs of the change-request actions (plan M21 decision 27).
var (
	SpecChangeRequestCreate  = ActionSpec{Code: audit.CodeChangeRequestRequested, AllowedRoles: RolesAdmin, RequiresStepUp: true}
	SpecChangeRequestApprove = ActionSpec{Code: audit.CodeChangeRequestApproved, AllowedRoles: RolesAdmin, RequiresStepUp: true}
	SpecChangeRequestReject  = ActionSpec{Code: audit.CodeChangeRequestRejected, AllowedRoles: RolesAdmin}
	SpecChangeRequestCancel  = ActionSpec{Code: audit.CodeChangeRequestCancelled, AllowedRoles: RolesAdmin}
	// SpecChangeRequestOutcomeUnknown ends a marked request whose execution was not recorded (system principal only,
	// plan M21 amendment 2026-12-15 a, P5).
	SpecChangeRequestOutcomeUnknown = ActionSpec{Code: audit.CodeChangeRequestOutcomeUnknown}
)

// ChangeOperation is one stored operation bound to its decoded input, from the registry of the admin API
// (transport/http/admin/changerequests.go, plan M21 decision 33).
type ChangeOperation interface {
	// Fingerprint is the state of the operation's target ("" for a create); a different value at approval means the
	// target changed since the request. It must read committed state through its own transaction (the use case's read
	// method), never the executing transaction: the gate calls it again during the execution, after the use case
	// locked the target and possibly already wrote it, and it must see the state before that write.
	Fingerprint(ctx context.Context) (string, error)
	// Execute calls the same use-case method as the operation's HTTP handler.
	Execute(ctx context.Context) error
}

// ChangeOperationResolver decodes a stored operation strictly; an unknown operation or a body the operation's decoder
// refuses is problem.InvalidRequestUnprocessed.
type ChangeOperationResolver func(operation string, pathParams map[string]string, body json.RawMessage) (ChangeOperation, error)

// ChangeRequestInput is POST /api/v1/change-requests.
type ChangeRequestInput struct {
	Operation  string
	PathParams map[string]string
	Body       json.RawMessage
	Reason     string
	ChangeRef  *string
}

// ChangeRequestQuery is one page of GET /api/v1/change-requests.
type ChangeRequestQuery struct {
	Page       ListPage
	States     []string
	Operations []string
	// RequestedBy limits the page to the requests of one administrator.
	RequestedBy uuid.NullUUID
	// WaitingForMe limits the page to the requests the caller can approve now (true) or to the others (false).
	WaitingForMe *bool
}

// ChangeRequests are the four-eyes change requests (ADR 0061 decision 3).
type ChangeRequests struct {
	runner *ActionRunner
	org    *db.OrgPool
	now    func() time.Time
}

// NewChangeRequests creates the use cases.
func NewChangeRequests(runner *ActionRunner, org *db.OrgPool) *ChangeRequests {
	return &ChangeRequests{runner: runner, org: org, now: time.Now}
}

// changeRequestParams are the audit params naming a request: never its body, only the body's hash (plan M21 §6.5).
func changeRequestParams(rec Recorder, r pgstore.ChangeRequest) {
	rec.SetTarget(audit.Target{Type: "change_request", ID: r.ID.String(), Display: r.Operation})
	rec.SetParam("change_request_id", r.ID.String())
	rec.SetParam("operation", r.Operation)
	rec.SetParam("reason", r.Reason)
	if r.ChangeRef != nil {
		rec.SetParam("change_ref", *r.ChangeRef)
	}
	if sum, err := changerequest.BodySHA256(r.Body); err == nil {
		rec.SetParam("body_sha256", sum)
	}
}

// Create stores a refused operation for a second administrator's approval (org_admin with a step-up; audited:
// change_request.requested). 409 invalid_state while four-eyes is off; 422 invalid_request for an unknown operation,
// a body its decoder refuses, a reason outside 2 to 500 or a change_ref above 200 characters.
func (c *ChangeRequests) Create(ctx context.Context, in ChangeRequestInput, resolve ChangeOperationResolver) (pgstore.ChangeRequest, error) {
	spec := SpecChangeRequestCreate
	spec.Params = map[string]any{"operation": in.Operation, "reason": in.Reason}
	if in.ChangeRef != nil {
		spec.Params["change_ref"] = *in.ChangeRef
	}
	if sum, err := changerequest.BodySHA256(in.Body); err == nil {
		spec.Params["body_sha256"] = sum
	}
	if in.PathParams == nil {
		in.PathParams = map[string]string{}
	}
	if len(in.Body) == 0 {
		in.Body = json.RawMessage("{}")
	}
	// The target is read before the transaction, through the operation's own use case; a failure is recorded below.
	var fingerprint string
	op, prepErr := resolve(in.Operation, in.PathParams, in.Body)
	if prepErr == nil {
		fingerprint, prepErr = op.Fingerprint(ctx)
	}
	var out pgstore.ChangeRequest
	err := c.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		if !changerequest.ValidReason(in.Reason) {
			return problem.InvalidRequestUnprocessed.WithDetail("reason must have 2 to 500 characters")
		}
		if in.ChangeRef != nil && !changerequest.ValidChangeRef(*in.ChangeRef) {
			return problem.InvalidRequestUnprocessed.WithDetail("change_ref must have at most 200 characters")
		}
		on, err := q.GetFourEyesEnabled(ctx)
		if err != nil {
			return err
		}
		if !on {
			return problem.InvalidState.WithDetail("four-eyes approval is off: make the change directly")
		}
		if prepErr != nil {
			return prepErr
		}
		pathParams, err := json.Marshal(in.PathParams)
		if err != nil {
			return err
		}
		p, _ := principal.From(ctx)
		out, err = q.InsertChangeRequest(ctx, pgstore.InsertChangeRequestParams{
			ID: uuid.Must(uuid.NewV7()), OrganizationID: p.OrganizationID, Operation: in.Operation, PathParams: pathParams,
			Body: in.Body, Fingerprint: fingerprint, Reason: in.Reason, ChangeRef: in.ChangeRef, RequestedBy: p.ID,
			RequestedByName: p.Display, ExpiresAt: c.now().Add(changerequest.Validity),
		})
		if err != nil {
			return err
		}
		changeRequestParams(rec, out)
		return nil
	})
	return out, err
}

// List returns one page of the organization's change requests (org_admin, org_auditor).
func (c *ChangeRequests) List(ctx context.Context, query ChangeRequestQuery) (Listed[pgstore.ChangeRequest], error) {
	var out Listed[pgstore.ChangeRequest]
	p, err := RequireOrg(ctx, RolesAudit)
	if err != nil {
		return out, err
	}
	now, canApprove := c.now(), p.Role == principal.RoleOrgAdmin
	err = c.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		states, operations := nilIfEmpty(query.States), nilIfEmpty(query.Operations)
		n, err := q.CountChangeRequests(ctx, pgstore.CountChangeRequestsParams{
			QPattern: query.Page.QPattern, States: states, Operations: operations, CountLimit: countLimit,
			RequestedBy: query.RequestedBy, WaitingForMe: query.WaitingForMe, CallerCanApprove: canApprove, Now: now, Caller: p.ID,
		})
		if err != nil {
			return fmt.Errorf("count change requests: %w", err)
		}
		out.Count = int(n)
		out.Items, err = q.ListChangeRequests(ctx, pgstore.ListChangeRequestsParams{
			QPattern: query.Page.QPattern, States: states, Operations: operations,
			RequestedBy: query.RequestedBy, WaitingForMe: query.WaitingForMe, CallerCanApprove: canApprove, Now: now, Caller: p.ID,
			Sort: query.Page.Sort, SkipRows: query.Page.Offset, MaxRows: query.Page.Limit,
		})
		if err != nil {
			return fmt.Errorf("list change requests: %w", err)
		}
		return nil
	})
	return out, err
}

// Get returns one change request (org_admin, org_auditor); another organization's is 404.
func (c *ChangeRequests) Get(ctx context.Context, id uuid.UUID) (pgstore.ChangeRequest, error) {
	var out pgstore.ChangeRequest
	if _, err := RequireOrg(ctx, RolesAudit); err != nil {
		return out, err
	}
	err := c.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		out, err = q.GetChangeRequest(ctx, id)
		return notFound(err)
	})
	return out, err
}

// openRequest locks the request id, names it in rec and checks that it waits for a decision.
func (c *ChangeRequests) openRequest(ctx context.Context, q *pgstore.Queries, rec Recorder, id uuid.UUID) (pgstore.ChangeRequest, error) {
	r, err := q.GetChangeRequestForUpdate(ctx, id)
	if err != nil {
		return r, notFound(err)
	}
	changeRequestParams(rec, r)
	return r, nil
}

func requireOpen(r pgstore.ChangeRequest, now time.Time) error {
	if r.State != changerequest.StateRequested || r.DecidedBy.Valid {
		return problem.InvalidState.WithDetail("the change request is not open")
	}
	if !now.Before(r.ExpiresAt) {
		return problem.InvalidState.WithDetail("the change request expired")
	}
	return nil
}

// changeRequestBookkeepingTimeout bounds the bookkeeping that ends an approved request after its execution.
const changeRequestBookkeepingTimeout = 30 * time.Second

// Approve approves an open request (org_admin other than the requester, with a step-up; audited:
// change_request.approved) and executes it at once in this order (plan M21 decision 28): the approval is recorded,
// the stored fingerprint is compared with the target's current one (different: failed with stale_request), the
// operation runs with the approver's context marked by WithChangeRequest, and the request ends executed (with the
// executed action's event ID) or failed (with the problem code, or with outcome_unknown when the change of an operation
// with an identity provider step committed but its end could not be recorded). Every outcome returns the request
// without an error.
func (c *ChangeRequests) Approve(ctx context.Context, id uuid.UUID, resolve ChangeOperationResolver) (pgstore.ChangeRequest, error) {
	spec := SpecChangeRequestApprove
	spec.Target = &audit.Target{Type: "change_request", ID: id.String()}
	spec.Params = map[string]any{"change_request_id": id.String()}
	var claimed pgstore.ChangeRequest
	err := c.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		r, err := c.openRequest(ctx, q, rec, id)
		if err != nil {
			return err
		}
		rec.SetParam("requested_by", r.RequestedByName)
		p, _ := principal.From(ctx)
		if r.RequestedBy == p.ID {
			return problem.SelfApproval.WithDetail("a second organization administrator must approve the change request")
		}
		now := c.now()
		if err := requireOpen(r, now); err != nil {
			return err
		}
		claimed, err = q.ClaimChangeRequestApproval(ctx, pgstore.ClaimChangeRequestApprovalParams{
			ID: id, DecidedBy: uuid.NullUUID{UUID: p.ID, Valid: true}, DecidedByName: &p.Display, DecidedAt: &now,
		})
		if db.IsNoRows(err) {
			return problem.InvalidState.WithDetail("the change request is not open")
		}
		return err
	})
	if err != nil {
		return pgstore.ChangeRequest{}, err
	}
	m, execErr := c.execute(ctx, claimed, resolve)
	var out pgstore.ChangeRequest
	// A client that disconnects after the execution must not leave the request claimed until the interruption sweep.
	bookCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), changeRequestBookkeepingTimeout)
	defer cancel()
	if m.outcomeUnknown {
		return c.approvedOutcomeUnknown(bookCtx, claimed)
	}
	err = c.org.InOrg(bookCtx, func(ctx context.Context, q *pgstore.Queries) error {
		if m.finished && execErr == nil {
			r, err := q.GetChangeRequest(ctx, id)
			out = r
			return err
		}
		state, code, executed := changerequest.StateExecuted, (*string)(nil), uuid.NullUUID{}
		switch {
		case m.stale:
			stale := changerequest.ResultStale
			state, code = changerequest.StateFailed, &stale
		case execErr != nil:
			failed := problem.From(execErr).Code
			state, code = changerequest.StateFailed, &failed
		default:
			// The change never reached the gate, so the first recorder created for the execution (nameChangeRequest) is the executed event (PDK-1339).
			executed = uuid.NullUUID{UUID: m.executed, Valid: m.executed != uuid.Nil}
		}
		var ferr error
		out, ferr = q.FinishChangeRequest(ctx, pgstore.FinishChangeRequestParams{
			ID: id, State: state, ResultCode: code, ExecutedEventID: executed,
		})
		return ferr
	})
	if err != nil {
		return out, fmt.Errorf("finish change request %s: %w", id, err)
	}
	return out, nil
}

// approvedOutcomeUnknown ends the approved request r whose change committed with its marker while the transaction that
// records its execution failed (plan M21 amendment 2026-12-15 a, P3). When the round ended it first, the request is
// read as the round left it. An error leaves the request to the round.
func (c *ChangeRequests) approvedOutcomeUnknown(ctx context.Context, r pgstore.ChangeRequest) (pgstore.ChangeRequest, error) {
	p, _ := principal.From(ctx)
	sys := principal.With(ctx, principal.Principal{Kind: principal.KindSystem, Display: "api", OrganizationID: p.OrganizationID})
	out, ended, err := c.endOutcomeUnknown(sys, r, nil)
	if err != nil {
		return out, fmt.Errorf("finish change request %s: %w", r.ID, err)
	}
	if ended {
		return out, nil
	}
	err = c.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		out, err = q.GetChangeRequest(ctx, r.ID)
		return err
	})
	if err != nil {
		return out, fmt.Errorf("read change request %s: %w", r.ID, err)
	}
	return out, nil
}

// endOutcomeUnknown ends the marked request r failed with result_code outcome_unknown and records
// change_request.outcome_unknown exactly once, in the same transaction (plan M21 amendment 2026-12-15 a, P5). ctx
// carries a system principal of the request's organization. claimedBefore is nil on the approval's path and bounds the
// claim's age in the round. ended is false when the request was not in the guarded state (another path ended it).
func (c *ChangeRequests) endOutcomeUnknown(ctx context.Context, r pgstore.ChangeRequest,
	claimedBefore *time.Time) (out pgstore.ChangeRequest, ended bool, err error) {
	code := changerequest.ResultOutcomeUnknown
	ended, err = c.runner.RecordOnceInScope(ctx, ScopeOrg, SpecChangeRequestOutcomeUnknown,
		func(ctx context.Context, q *pgstore.Queries, rec Recorder) (bool, error) {
			row, err := q.EndChangeRequestOutcomeUnknown(ctx, pgstore.EndChangeRequestOutcomeUnknownParams{
				ID: r.ID, ResultCode: &code, ClaimedBefore: claimedBefore})
			if db.IsNoRows(err) {
				return false, nil
			}
			if err != nil {
				return false, err
			}
			changeRequestParams(rec, row)
			rec.SetParam("requested_by", row.RequestedByName)
			if row.DecidedByName != nil {
				rec.SetParam("approved_by", *row.DecidedByName)
			}
			rec.SetParam("attempt_event_id", row.AttemptActionID.UUID.String())
			out = row
			return true, nil
		})
	if err != nil {
		return pgstore.ChangeRequest{}, false, err
	}
	return out, ended, nil
}

// execute runs a claimed request. The marker it returns tells how the execution ended: stale (the target changed),
// finished (executed, and the request ended in the executing transaction) or neither; the error is the execution's.
// An operation that ran without reaching the gate (a change that needs no approval) ends the request afterwards.
func (c *ChangeRequests) execute(ctx context.Context, r pgstore.ChangeRequest, resolve ChangeOperationResolver) (*changeRequestMarker, error) {
	m := &changeRequestMarker{id: r.ID, requestedBy: r.RequestedByName, want: r.Fingerprint, finish: true}
	var pathParams map[string]string
	if err := json.Unmarshal(r.PathParams, &pathParams); err != nil {
		return m, problem.InvalidRequestUnprocessed
	}
	op, err := resolve(r.Operation, pathParams, r.Body)
	if err != nil {
		return m, err
	}
	current, err := op.Fingerprint(ctx)
	if err != nil {
		return m, err
	}
	if current != r.Fingerprint {
		m.stale = true
		return m, nil
	}
	m.fingerprint = op.Fingerprint
	err = op.Execute(context.WithValue(ctx, changeRequestKey{}, m))
	if err != nil {
		m.finished = false
	}
	return m, err
}

// Reject ends an open request with a reason of 2 to 500 characters (org_admin other than the requester, who cancels
// instead; audited: change_request.rejected).
func (c *ChangeRequests) Reject(ctx context.Context, id uuid.UUID, reason string) (pgstore.ChangeRequest, error) {
	spec := SpecChangeRequestReject
	spec.Target = &audit.Target{Type: "change_request", ID: id.String()}
	spec.Params = map[string]any{"change_request_id": id.String(), "decision_reason": reason}
	return c.close(ctx, spec, id, changerequest.StateRejected, func(p principal.Principal, r pgstore.ChangeRequest) error {
		if r.RequestedBy == p.ID {
			return problem.Forbidden.WithDetail("the requester cancels the own change request instead")
		}
		if !changerequest.ValidReason(reason) {
			return problem.InvalidRequestUnprocessed.WithDetail("reason must have 2 to 500 characters")
		}
		return nil
	}, &reason)
}

// Cancel ends the caller's own open request (audited: change_request.cancelled).
func (c *ChangeRequests) Cancel(ctx context.Context, id uuid.UUID) (pgstore.ChangeRequest, error) {
	spec := SpecChangeRequestCancel
	spec.Target = &audit.Target{Type: "change_request", ID: id.String()}
	spec.Params = map[string]any{"change_request_id": id.String()}
	return c.close(ctx, spec, id, changerequest.StateCancelled, func(p principal.Principal, r pgstore.ChangeRequest) error {
		if r.RequestedBy != p.ID {
			return problem.Forbidden.WithDetail("only the requester cancels a change request")
		}
		return nil
	}, nil)
}

func (c *ChangeRequests) close(ctx context.Context, spec ActionSpec, id uuid.UUID, state string,
	allowed func(p principal.Principal, r pgstore.ChangeRequest) error, reason *string) (pgstore.ChangeRequest, error) {
	var out pgstore.ChangeRequest
	err := c.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		r, err := c.openRequest(ctx, q, rec, id)
		if err != nil {
			return err
		}
		if state == changerequest.StateRejected {
			rec.SetParam("requested_by", r.RequestedByName)
		}
		p, _ := principal.From(ctx)
		if err := allowed(p, r); err != nil {
			return err
		}
		now := c.now()
		if err := requireOpen(r, now); err != nil {
			return err
		}
		out, err = q.CloseChangeRequest(ctx, pgstore.CloseChangeRequestParams{
			ID: id, State: state, DecidedBy: uuid.NullUUID{UUID: p.ID, Valid: true}, DecidedByName: &p.Display,
			DecidedAt: &now, DecisionReason: reason,
		})
		if db.IsNoRows(err) {
			return problem.InvalidState.WithDetail("the change request is not open")
		}
		return err
	})
	return out, err
}

// Expire ends the context organization's open requests past their expiry (system principal, plan M21 decision 29;
// audited: change_request.expired per request, change_request.outcome_unknown for a marked one) and returns how many
// it ended.
func (c *ChangeRequests) Expire(ctx context.Context, now time.Time) (int, error) {
	if p, ok := principal.From(ctx); !ok || p.Kind != principal.KindSystem {
		return 0, problem.Unauthenticated
	}
	// A claimed request whose execution did not finish within an hour was interrupted (the server stopped); the next
	// round after that hour ends it failed with result_code interrupted, regardless of its expires_at
	// (ExpireChangeRequest); one whose change committed with its marker ends with outcome_unknown instead (plan M21
	// amendment 2026-12-15 a, P4).
	claimedBefore := now.Add(-time.Hour)
	var due []pgstore.ChangeRequest
	if err := c.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		due, err = q.ListChangeRequestsToExpire(ctx, pgstore.ListChangeRequestsToExpireParams{
			Now: now, ClaimedBefore: claimedBefore, MaxRows: expireBatch})
		return err
	}); err != nil {
		return 0, fmt.Errorf("list change requests to expire: %w", err)
	}
	expired := 0
	var errs []error
	for _, r := range due {
		if r.DecidedBy.Valid && r.AttemptActionID.Valid {
			_, done, err := c.endOutcomeUnknown(ctx, r, &claimedBefore)
			if err != nil {
				errs = append(errs, fmt.Errorf("end change request %s: %w", r.ID, err))
				continue
			}
			if done {
				expired++
			}
			continue
		}
		spec := ActionSpec{Code: audit.CodeChangeRequestExpired, Params: map[string]any{"requested_by": r.RequestedByName}}
		done, err := c.runner.RecordOnceInScope(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) (bool, error) {
			changeRequestParams(rec, r)
			ended, err := q.ExpireChangeRequest(ctx, pgstore.ExpireChangeRequestParams{ID: r.ID, Now: now, ClaimedBefore: claimedBefore,
				Interrupted: changerequest.ResultInterrupted})
			if db.IsNoRows(err) {
				return false, nil
			}
			if err != nil {
				return false, err
			}
			rec.SetParam("interrupted", ended.State == changerequest.StateFailed)
			return true, nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("expire change request %s: %w", r.ID, err))
			continue
		}
		if done {
			expired++
		}
	}
	return expired, errors.Join(errs...)
}
