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
	"github.com/phischl/paddock-mdm/server/internal/domain/changerequest"
	"github.com/phischl/paddock-mdm/server/internal/domain/organization"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/ports"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// Specs of the four-eyes setting (plan M21 decisions 25 and 26).
var (
	SpecApprovalSettings = ActionSpec{Code: audit.CodeSettingsApprovalsChanged, AllowedRoles: RolesAdmin, RequiresStepUp: true}
	// SpecFourEyesDisabledByPlatform is paddock-server admin four-eyes disable, recorded in the organization's log.
	SpecFourEyesDisabledByPlatform = ActionSpec{Code: audit.CodeOrganizationFourEyesDisabledByPlatform, Actor: &adminActor}
)

// minFourEyesAdmins is the number of active organization administrators four-eyes needs: a requester and an approver.
const minFourEyesAdmins = 2

// ErrUnknownOrganization is returned by DisableByPlatform for a slug no organization has.
var ErrUnknownOrganization = errors.New("no organization has this slug")

// ApprovalSettings is the organization's four-eyes setting; off until switched on.
type ApprovalSettings struct {
	FourEyesEnabled bool
	UpdatedAt       *time.Time
}

// Approvals is the four-eyes setting and its gate (ADR 0061 decisions 1 and 2).
type Approvals struct {
	runner   *ActionRunner
	org      *db.OrgPool
	platform *db.PlatformPool
	dir      ports.UserDirectory
}

// NewApprovals creates the use cases; platform is needed by DisableByPlatform only, dir by Update only.
func NewApprovals(runner *ActionRunner, org *db.OrgPool, platform *db.PlatformPool, dir ports.UserDirectory) *Approvals {
	return &Approvals{runner: runner, org: org, platform: platform, dir: dir}
}

// changeRequestMarker is carried by the context of an approved change request's execution (WithChangeRequest).
type changeRequestMarker struct {
	id          uuid.UUID
	requestedBy string
	// fingerprint, when set, is compared with want during the executing transaction, after the use case locked its
	// target: a change in between fails the execution as stale (plan M21 decision 28).
	fingerprint func(context.Context) (string, error)
	want        string
	// finish: the gate ends the request executed in the executing transaction, so the change and the request's end
	// commit together (Approve).
	finish bool
	// Set by the gate: the executed action's ID, whether the target was stale, whether it finished the request.
	executed uuid.UUID
	stale    bool
	finished bool
	// deferred: the gate passed in the prepare transaction of RunExternal, so the request ends with the transaction that
	// records the external call's outcome (finishDeferredChangeRequest), never before the external side succeeded.
	deferred bool
	// outcomeUnknown: the prepare transaction committed the change with the request's marker, but the transaction that
	// records the external call's outcome failed, so the change may be in effect (plan M21 amendment 2026-12-15 a, P3).
	outcomeUnknown bool
}

type changeRequestKey struct{}

// gateOperationKey carries the admin API operation of a request for the gate (WithGateOperation).
type gateOperationKey struct{}

type gateOperation struct {
	id         string
	registered bool
}

// WithGateOperation names the admin API operation of ctx for the four-eyes gate and whether the change request
// registry knows it: an operation the registry can carry, one it refuses with a reason, or one that answers
// approval_required by design (plan M21 decisions 30 and 35, amendment 2026-12-09 b). The gate refuses any other
// operation that reaches it with approval_unavailable, so an operation that a refactoring or a new call path leads to
// the gate never answers approval_required without a way to request it (PDK-1180).
func WithGateOperation(ctx context.Context, id string, registered bool) context.Context {
	return context.WithValue(ctx, gateOperationKey{}, gateOperation{id: id, registered: registered})
}

// externalPrepareKey marks the context of RunExternal's prepare transaction.
type externalPrepareKey struct{}

// finishDeferredChangeRequest ends the change request whose gate passed in RunExternal's prepare transaction as
// executed, in the transaction that records the external call's success; a no-op for any other context.
func finishDeferredChangeRequest(ctx context.Context, q *pgstore.Queries) error {
	m, ok := ctx.Value(changeRequestKey{}).(*changeRequestMarker)
	if !ok || !m.deferred || m.finished {
		return nil
	}
	if _, err := q.FinishChangeRequest(ctx, pgstore.FinishChangeRequestParams{ID: m.id, State: changerequest.StateExecuted,
		ExecutedEventID: uuid.NullUUID{UUID: m.executed, Valid: true}}); err != nil {
		return fmt.Errorf("finish change request %s: %w", m.id, err)
	}
	m.finished = true
	return nil
}

// markDeferredOutcomeUnknown records that the second transaction of RunExternal failed for a change request whose gate
// passed in the prepare transaction, whose commit carried the request's marker; a no-op for any other context.
func markDeferredOutcomeUnknown(ctx context.Context) {
	if m, ok := ctx.Value(changeRequestKey{}).(*changeRequestMarker); ok && m.deferred {
		// finishDeferredChangeRequest may have run in the failed transaction: its end of the request rolled back with it.
		m.finished = false
		m.outcomeUnknown = true
	}
}

// WithChangeRequest marks ctx as the execution of the approved change request id, requested by requestedBy: Gate lets
// it pass and names the request in the executed action's audit event (ADR 0061 decision 4).
func WithChangeRequest(ctx context.Context, id uuid.UUID, requestedBy string) context.Context {
	return context.WithValue(ctx, changeRequestKey{}, &changeRequestMarker{id: id, requestedBy: requestedBy})
}

// nameChangeRequest names the approved request in the event of a change executed for it, also when the change never
// reaches the gate (nothing needed approval), and remembers the ID of the first recorder created for the execution as
// the request's executed event; the gate, when reached, overrides both with the same values (PDK-1339).
func nameChangeRequest(ctx context.Context, rec *recorder) {
	m, ok := ctx.Value(changeRequestKey{}).(*changeRequestMarker)
	if !ok {
		return
	}
	rec.SetParam("change_request_id", m.id.String())
	rec.SetParam("requested_by", m.requestedBy)
	if m.executed == uuid.Nil {
		m.executed = rec.ActionID()
	}
}

// Gate is the four-eyes rule of ADR 0061 decision 2, called after the role and step-up checks of a change that grants
// root in effect or writes a sensitive path: nil while the organization has four-eyes off, for a system principal, and
// for the execution of an approved change request (whose request it names in rec); problem.ApprovalRequired otherwise.
func (a *Approvals) Gate(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
	return approvalGate(ctx, q, rec)
}

// approvalGate is Gate for the gate functions of the use cases, which have no Approvals at hand. rec may be nil where
// no change request can be executed (the declarative document).
func approvalGate(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
	if m, ok := ctx.Value(changeRequestKey{}).(*changeRequestMarker); ok {
		return passApproved(ctx, q, rec, m)
	}
	if p, ok := principal.From(ctx); ok && p.Kind == principal.KindSystem {
		return nil
	}
	on, err := q.GetFourEyesEnabled(ctx)
	if err != nil {
		return fmt.Errorf("read four-eyes setting: %w", err)
	}
	if !on {
		return nil
	}
	if g, ok := ctx.Value(gateOperationKey{}).(gateOperation); ok && !g.registered {
		slog.ErrorContext(ctx, "four-eyes: an operation outside the change request registry reached the gate", "operation", g.id)
		return problem.ApprovalUnavailable.WithDetail("four-eyes approval is on and operation " + g.id +
			" cannot be requested for a second administrator's approval")
	}
	return problem.ApprovalRequired.WithDetail("four-eyes approval is on: request this change for a second administrator's approval")
}

// passApproved lets the execution of an approved change request pass the gate: it re-checks the target's fingerprint
// (the use case holds the target's lock), names the request in the executed action's event and ends the request in
// the same transaction.
func passApproved(ctx context.Context, q *pgstore.Queries, rec Recorder, m *changeRequestMarker) error {
	if rec == nil {
		return nil
	}
	if m.fingerprint != nil {
		// The fingerprint is read on a second pool connection, not through q: it must see the committed state, because a
		// guard can reach the gate after the use case wrote the target in q. The executing transaction holds the
		// target's lock, so no other change can commit in between; the second connection is held only for that read.
		current, err := m.fingerprint(ctx)
		if err != nil {
			return err
		}
		if current != m.want {
			m.stale = true
			return problem.InvalidState.WithDetail("the target changed since the change request was made")
		}
	}
	rec.SetParam("change_request_id", m.id.String())
	rec.SetParam("requested_by", m.requestedBy)
	m.executed = rec.ActionID()
	if !m.finish || m.finished {
		return nil
	}
	if ctx.Value(externalPrepareKey{}) != nil {
		// The marker commits exactly when the prepare transaction's change does, so a request that does not end with the
		// second transaction is told apart from one whose change never committed (plan M21 amendment 2026-12-15 a, P1).
		n, err := q.MarkChangeRequestAttempt(ctx, pgstore.MarkChangeRequestAttemptParams{ID: m.id,
			AttemptActionID: uuid.NullUUID{UUID: m.executed, Valid: true}})
		if err != nil {
			return fmt.Errorf("mark change request %s: %w", m.id, err)
		}
		if n != 1 {
			return fmt.Errorf("mark change request %s: %d rows, want 1", m.id, n)
		}
		m.deferred = true
		return nil
	}
	if _, err := q.FinishChangeRequest(ctx, pgstore.FinishChangeRequestParams{ID: m.id, State: changerequest.StateExecuted,
		ExecutedEventID: uuid.NullUUID{UUID: m.executed, Valid: true}}); err != nil {
		return fmt.Errorf("finish change request %s: %w", m.id, err)
	}
	m.finished = true
	return nil
}

// Get returns the setting (every organization role).
func (a *Approvals) Get(ctx context.Context) (ApprovalSettings, error) {
	var out ApprovalSettings
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return out, err
	}
	err := a.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		out, err = loadApprovalSettings(ctx, q)
		return err
	})
	return out, err
}

func loadApprovalSettings(ctx context.Context, q *pgstore.Queries) (ApprovalSettings, error) {
	row, err := q.GetApprovalSettings(ctx)
	if db.IsNoRows(err) {
		return ApprovalSettings{}, nil
	}
	if err != nil {
		return ApprovalSettings{}, err
	}
	return ApprovalSettings{FourEyesEnabled: row.FourEyesEnabled, UpdatedAt: &row.UpdatedAt}, nil
}

// Update switches four-eyes on or off (org_admin with a step-up; audited: settings.approvals_changed). Switching on
// needs at least two active members of the organization's administrators group in the identity provider (409
// second_admin_required; a failing listing is 502 upstream_unavailable). Switching off passes Gate.
func (a *Approvals) Update(ctx context.Context, enabled bool) (ApprovalSettings, error) {
	spec := SpecApprovalSettings
	if org, err := orgOf(ctx); err == nil {
		spec.Target = &audit.Target{Type: "organization", ID: org.String()}
	}
	spec.Params = map[string]any{"four_eyes_enabled": enabled}
	var out ApprovalSettings
	err := a.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		if err := q.LockSettings(ctx, "approvals"); err != nil {
			return fmt.Errorf("lock approval settings: %w", err)
		}
		if enabled {
			if err := a.requireSecondAdmin(ctx, q, rec); err != nil {
				return err
			}
		} else if err := approvalGate(ctx, q, rec); err != nil {
			// Also when four-eyes is already off: the gate passes then, but an approved request still re-checks its
			// fingerprint, so a second approval of the same switch fails as stale (plan M21 decision 28).
			return err
		}
		p, _ := principal.From(ctx)
		row, err := q.UpsertApprovalSettings(ctx, pgstore.UpsertApprovalSettingsParams{
			OrganizationID: p.OrganizationID, FourEyesEnabled: enabled,
			UpdatedBy: uuid.NullUUID{UUID: p.ID, Valid: p.ID != uuid.Nil},
		})
		if err != nil {
			return err
		}
		out = ApprovalSettings{FourEyesEnabled: row.FourEyesEnabled, UpdatedAt: &row.UpdatedAt}
		return nil
	})
	return out, err
}

// requireSecondAdmin counts the active members of paddock.<slug>.admins as the identity provider lists them at the
// request; the worker's role snapshot has no active flag and is not used (plan M21 decision 25).
func (a *Approvals) requireSecondAdmin(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
	p, _ := principal.From(ctx)
	o, err := q.GetOrganization(ctx, p.OrganizationID)
	if err != nil {
		return fmt.Errorf("read organization: %w", err)
	}
	group := organization.RoleGroup(o.Slug, organization.GroupAdmins)
	members, err := a.dir.RoleGroupsMembers(ctx, []string{group})
	if err != nil {
		return problem.UpstreamUnavailable.WithDetail("the identity provider did not list the organization's administrators")
	}
	active := 0
	for _, u := range members[group] {
		if u.Active {
			active++
		}
	}
	rec.SetParam("active_admins", active)
	if active < minFourEyesAdmins {
		return problem.SecondAdminRequired.WithDetail("four-eyes approval needs at least two active organization administrators")
	}
	return nil
}

// DisableByPlatform is paddock-server admin four-eyes disable (plan M21 decision 26): it switches four-eyes off for
// the organization slug and records organization.four_eyes_disabled_by_platform in the organization's log. reason has
// 2 to 500 characters.
func (a *Approvals) DisableByPlatform(ctx context.Context, slug, reason string) error {
	if !changerequest.ValidReason(reason) {
		return fmt.Errorf("--reason must have %d to %d characters", changerequest.ReasonMin, changerequest.ReasonMax)
	}
	var org uuid.UUID
	err := a.platform.InPlatform(system(ctx, uuid.Nil), func(ctx context.Context, q *pgstore.Queries) error {
		o, err := q.GetOrganizationBySlug(ctx, slug)
		if db.IsNoRows(err) {
			return ErrUnknownOrganization
		}
		org = o.ID
		return err
	})
	if err != nil {
		return err
	}
	spec := SpecFourEyesDisabledByPlatform
	spec.Target = &audit.Target{Type: "organization", ID: org.String(), Display: slug}
	spec.Params = map[string]any{"reason": reason}
	return a.runner.RunTx(system(ctx, org), ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		cur, err := loadApprovalSettings(ctx, q)
		if err != nil {
			return err
		}
		rec.SetParam("was_enabled", cur.FourEyesEnabled)
		_, err = q.UpsertApprovalSettings(ctx, pgstore.UpsertApprovalSettingsParams{OrganizationID: org})
		return err
	})
}
