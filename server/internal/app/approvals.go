package app

import (
	"context"
	"errors"
	"fmt"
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
	// executed receives the action ID of the action whose gate the execution passed, the executed change's event.
	executed *uuid.UUID
}

type changeRequestKey struct{}

// WithChangeRequest marks ctx as the execution of the approved change request id, requested by requestedBy: Gate lets
// it pass and names the request in the executed action's audit event (ADR 0061 decision 4).
func WithChangeRequest(ctx context.Context, id uuid.UUID, requestedBy string) context.Context {
	ctx, _ = withChangeRequest(ctx, id, requestedBy)
	return ctx
}

func withChangeRequest(ctx context.Context, id uuid.UUID, requestedBy string) (context.Context, *uuid.UUID) {
	executed := new(uuid.UUID)
	return context.WithValue(ctx, changeRequestKey{}, changeRequestMarker{id: id, requestedBy: requestedBy, executed: executed}), executed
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
	if m, ok := ctx.Value(changeRequestKey{}).(changeRequestMarker); ok {
		if rec != nil {
			rec.SetParam("change_request_id", m.id.String())
			rec.SetParam("requested_by", m.requestedBy)
			*m.executed = rec.ActionID()
		}
		return nil
	}
	if p, ok := principal.From(ctx); ok && p.Kind == principal.KindSystem {
		return nil
	}
	on, err := q.GetFourEyesEnabled(ctx)
	if err != nil {
		return fmt.Errorf("read four-eyes setting: %w", err)
	}
	if on {
		return problem.ApprovalRequired.WithDetail("four-eyes approval is on: request this change for a second administrator's approval")
	}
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
// second_admin_required; a failing listing is 502 upstream_unavailable). Switching off while it is on passes Gate.
func (a *Approvals) Update(ctx context.Context, enabled bool) (ApprovalSettings, error) {
	spec := SpecApprovalSettings
	if org, err := orgOf(ctx); err == nil {
		spec.Target = &audit.Target{Type: "organization", ID: org.String()}
	}
	spec.Params = map[string]any{"four_eyes_enabled": enabled}
	var out ApprovalSettings
	err := a.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		cur, err := loadApprovalSettings(ctx, q)
		if err != nil {
			return err
		}
		if enabled {
			if err := a.requireSecondAdmin(ctx, q, rec); err != nil {
				return err
			}
		} else if cur.FourEyesEnabled {
			if err := approvalGate(ctx, q, rec); err != nil {
				return err
			}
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
