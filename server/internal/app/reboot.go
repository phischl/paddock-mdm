package app

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/reboot"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// Specs of the reboot policy actions (PDK-1165, ADR 0058).
var (
	SpecRebootSettings     = ActionSpec{Code: audit.CodeSettingsRebootChanged, AllowedRoles: RolesWrite}
	SpecRebootPolicySet    = ActionSpec{Code: audit.CodeDeviceGroupRebootPolicyChanged, AllowedRoles: RolesWrite}
	SpecRebootPolicyDelete = ActionSpec{Code: audit.CodeDeviceGroupRebootPolicyRemoved, AllowedRoles: RolesWrite}
)

// RebootPolicies are the use cases of the reboot policy: the organization's settings and the override of a device
// group (ADR 0058 decision 1).
type RebootPolicies struct {
	runner *ActionRunner
	org    *db.OrgPool
}

// NewRebootPolicies creates the use cases.
func NewRebootPolicies(runner *ActionRunner, org *db.OrgPool) *RebootPolicies {
	return &RebootPolicies{runner: runner, org: org}
}

// RebootSettings are the reboot settings of an organization; UpdatedAt is nil until they were changed.
type RebootSettings struct {
	reboot.Settings
	UpdatedAt *time.Time
}

// GroupRebootPolicy is the stored reboot policy override of a device group.
type GroupRebootPolicy = pgstore.DeviceGroupRebootPolicy

// RebootOf returns the settings of a stored group override.
func RebootOf(row GroupRebootPolicy) reboot.Settings {
	return reboot.Settings{Mode: row.Mode, NotifyAfterDays: int(row.NotifyAfterDays), DeadlineDays: int(row.DeadlineDays),
		MaxDeferrals: int(row.MaxDeferrals), DeferralHours: int(row.DeferralHours)}
}

// LoadRebootSettings returns the organization's reboot settings, the defaults (mode off) without a row (compiler).
func LoadRebootSettings(ctx context.Context, q *pgstore.Queries) (RebootSettings, error) {
	s, err := q.GetRebootSettings(ctx)
	if db.IsNoRows(err) {
		return RebootSettings{Settings: reboot.Defaults()}, nil
	}
	if err != nil {
		return RebootSettings{}, err
	}
	return RebootSettings{
		Settings: reboot.Settings{Mode: s.Mode, NotifyAfterDays: int(s.NotifyAfterDays), DeadlineDays: int(s.DeadlineDays),
			MaxDeferrals: int(s.MaxDeferrals), DeferralHours: int(s.DeferralHours)},
		UpdatedAt: &s.UpdatedAt,
	}, nil
}

// recordReboot sets the params of a reboot policy, with prefix "" or "old_"; a nil policy sets them null.
func recordReboot(rec Recorder, prefix string, s *reboot.Settings) {
	var mode, notify, deadline, deferrals, hours any
	if s != nil {
		mode, notify, deadline, deferrals, hours = s.Mode, s.NotifyAfterDays, s.DeadlineDays, s.MaxDeferrals, s.DeferralHours
	}
	rec.SetParam(prefix+"mode", mode)
	rec.SetParam(prefix+"notify_after_days", notify)
	rec.SetParam(prefix+"deadline_days", deadline)
	rec.SetParam(prefix+"max_deferrals", deferrals)
	rec.SetParam(prefix+"deferral_hours", hours)
}

// GetSettings returns the organization's reboot settings.
func (r *RebootPolicies) GetSettings(ctx context.Context) (RebootSettings, error) {
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return RebootSettings{}, err
	}
	var out RebootSettings
	err := r.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		out, err = LoadRebootSettings(ctx, q)
		return err
	})
	return out, err
}

// UpdateSettings replaces the organization's reboot settings (audited: settings.reboot_changed with the new and the
// old values); every device is recompiled. A value out of range, or a deadline that is not greater than
// notify_after_days, is invalid_request (422).
func (r *RebootPolicies) UpdateSettings(ctx context.Context, in reboot.Settings) (RebootSettings, error) {
	spec := SpecRebootSettings
	if org, err := orgOf(ctx); err == nil {
		spec.Target = &audit.Target{Type: "organization", ID: org.String()}
	}
	var out RebootSettings
	err := r.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		recordReboot(rec, "", &in)
		old, err := LoadRebootSettings(ctx, q)
		if err != nil {
			return err
		}
		recordReboot(rec, "old_", &old.Settings)
		if err := in.Validate(); err != nil {
			return problem.InvalidRequestUnprocessed.WithDetail(err.Error())
		}
		p, _ := principal.From(ctx)
		if _, err := q.UpsertRebootSettings(ctx, pgstore.UpsertRebootSettingsParams{
			OrganizationID: p.OrganizationID, Mode: in.Mode,
			NotifyAfterDays: int32(in.NotifyAfterDays), DeadlineDays: int32(in.DeadlineDays), //nolint:gosec // validated
			MaxDeferrals: int32(in.MaxDeferrals), DeferralHours: int32(in.DeferralHours), //nolint:gosec // validated
			UpdatedBy: uuid.NullUUID{UUID: p.ID, Valid: p.ID != uuid.Nil},
		}); err != nil {
			return err
		}
		if out, err = LoadRebootSettings(ctx, q); err != nil {
			return err
		}
		rec.StateChanged(statechange.ScopeOrg, p.OrganizationID)
		return nil
	})
	return out, err
}

// GroupPolicy returns the reboot policy of a device group; a group without one, a missing group and another
// organization's are all not_found.
func (r *RebootPolicies) GroupPolicy(ctx context.Context, group uuid.UUID) (GroupRebootPolicy, error) {
	var out GroupRebootPolicy
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return out, err
	}
	err := r.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		out, err = q.GetDeviceGroupRebootPolicy(ctx, group)
		return notFound(err)
	})
	return out, err
}

// SetGroupPolicy sets or replaces the reboot policy of a device group (audited: device_group.reboot_policy_changed
// with the new and the old values) and recompiles the group's members.
func (r *RebootPolicies) SetGroupPolicy(ctx context.Context, group uuid.UUID, in reboot.Settings) (GroupRebootPolicy, error) {
	var out GroupRebootPolicy
	spec := SpecRebootPolicySet
	spec.Target = &audit.Target{Type: "device_group", ID: group.String()}
	err := r.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		g, err := q.GetDeviceGroup(ctx, group)
		if err != nil {
			return notFound(err)
		}
		rec.SetTarget(audit.Target{Type: "device_group", ID: group.String(), Display: g.Name})
		rec.SetParam("name", g.Name)
		recordReboot(rec, "", &in)
		var old *reboot.Settings
		switch row, err := q.GetDeviceGroupRebootPolicy(ctx, group); {
		case err == nil:
			prev := RebootOf(row)
			old = &prev
		case !db.IsNoRows(err):
			return err
		}
		recordReboot(rec, "old_", old)
		if err := in.Validate(); err != nil {
			return problem.InvalidRequestUnprocessed.WithDetail(err.Error())
		}
		p, _ := principal.From(ctx)
		if out, err = q.UpsertDeviceGroupRebootPolicy(ctx, pgstore.UpsertDeviceGroupRebootPolicyParams{
			OrganizationID: g.OrganizationID, DeviceGroupID: group, Mode: in.Mode,
			NotifyAfterDays: int32(in.NotifyAfterDays), DeadlineDays: int32(in.DeadlineDays), //nolint:gosec // validated
			MaxDeferrals: int32(in.MaxDeferrals), DeferralHours: int32(in.DeferralHours), //nolint:gosec // validated
			UpdatedBy: uuid.NullUUID{UUID: p.ID, Valid: p.ID != uuid.Nil},
		}); err != nil {
			return err
		}
		rec.StateChanged(statechange.ScopeDeviceGroup, group)
		return nil
	})
	return out, err
}

// DeleteGroupPolicy removes the reboot policy of a device group (audited: device_group.reboot_policy_removed with the
// removed values); a group without one is not_found.
func (r *RebootPolicies) DeleteGroupPolicy(ctx context.Context, group uuid.UUID) error {
	spec := SpecRebootPolicyDelete
	spec.Target = &audit.Target{Type: "device_group", ID: group.String()}
	return r.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		g, err := q.GetDeviceGroup(ctx, group)
		if err != nil {
			return notFound(err)
		}
		rec.SetTarget(audit.Target{Type: "device_group", ID: group.String(), Display: g.Name})
		rec.SetParam("name", g.Name)
		row, err := q.GetDeviceGroupRebootPolicy(ctx, group)
		if err != nil {
			return notFound(err)
		}
		s := RebootOf(row)
		recordReboot(rec, "", &s)
		if _, err := q.DeleteDeviceGroupRebootPolicy(ctx, group); err != nil {
			return err
		}
		rec.StateChanged(statechange.ScopeDeviceGroup, group)
		return nil
	})
}
