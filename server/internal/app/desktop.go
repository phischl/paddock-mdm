package app

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/desktop"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// Specs of the desktop policy actions (PDK-1189, ADR 0062).
var (
	SpecDesktopSettings     = ActionSpec{Code: audit.CodeSettingsDesktopChanged, AllowedRoles: RolesWrite}
	SpecDesktopPolicySet    = ActionSpec{Code: audit.CodeDeviceGroupDesktopPolicyChanged, AllowedRoles: RolesWrite}
	SpecDesktopPolicyDelete = ActionSpec{Code: audit.CodeDeviceGroupDesktopPolicyRemoved, AllowedRoles: RolesWrite}
)

// DesktopPolicies are the use cases of the desktop policy: the organization's settings and the override of a device
// group (ADR 0062).
type DesktopPolicies struct {
	runner *ActionRunner
	org    *db.OrgPool
}

// NewDesktopPolicies creates the use cases.
func NewDesktopPolicies(runner *ActionRunner, org *db.OrgPool) *DesktopPolicies {
	return &DesktopPolicies{runner: runner, org: org}
}

// DesktopSettings are the desktop settings of an organization; UpdatedAt is nil until they were changed.
type DesktopSettings struct {
	desktop.Settings
	UpdatedAt *time.Time
}

// GroupDesktopPolicy is the stored desktop policy override of a device group.
type GroupDesktopPolicy = pgstore.DeviceGroupDesktopPolicy

func desktopSettings(enabled bool, idle *int32, lockOnSuspend, hideNotifications, automount, readOnly, location, telemetry, userList bool) desktop.Settings {
	s := desktop.Settings{Enabled: enabled, LockOnSuspend: lockOnSuspend, HideLockScreenNotifications: hideNotifications,
		DisableAutomount: automount, RemovableMediaReadOnly: readOnly, DisableLocation: location, DisableTelemetry: telemetry,
		HideUserList: userList}
	if idle != nil {
		m := int(*idle)
		s.IdleLockMinutes = &m
	}
	return s
}

// DesktopOf returns the settings of a stored group override.
func DesktopOf(r GroupDesktopPolicy) desktop.Settings {
	return desktopSettings(r.Enabled, r.IdleLockMinutes, r.LockOnSuspend, r.HideLockScreenNotifications,
		r.DisableAutomount, r.RemovableMediaReadOnly, r.DisableLocation, r.DisableTelemetry, r.HideUserList)
}

// LoadDesktopSettings returns the organization's desktop settings, the defaults (off) without a row (compiler).
func LoadDesktopSettings(ctx context.Context, q *pgstore.Queries) (DesktopSettings, error) {
	r, err := q.GetDesktopPolicy(ctx)
	if db.IsNoRows(err) {
		return DesktopSettings{Settings: desktop.Defaults()}, nil
	}
	if err != nil {
		return DesktopSettings{}, err
	}
	return DesktopSettings{
		Settings: desktopSettings(r.Enabled, r.IdleLockMinutes, r.LockOnSuspend, r.HideLockScreenNotifications,
			r.DisableAutomount, r.RemovableMediaReadOnly, r.DisableLocation, r.DisableTelemetry, r.HideUserList),
		UpdatedAt: &r.UpdatedAt,
	}, nil
}

// recordDesktop sets the params of a desktop policy, with prefix "" or "old_"; a nil policy sets them null.
func recordDesktop(rec Recorder, prefix string, s *desktop.Settings) {
	names := []string{"enabled", "idle_lock_minutes", "lock_on_suspend", "hide_lock_screen_notifications",
		"disable_automount", "removable_media_read_only", "disable_location", "disable_telemetry", "hide_user_list"}
	values := make([]any, len(names))
	if s != nil {
		var idle any
		if s.IdleLockMinutes != nil {
			idle = *s.IdleLockMinutes
		}
		values = []any{s.Enabled, idle, s.LockOnSuspend, s.HideLockScreenNotifications, s.DisableAutomount,
			s.RemovableMediaReadOnly, s.DisableLocation, s.DisableTelemetry, s.HideUserList}
	}
	for i, n := range names {
		rec.SetParam(prefix+n, values[i])
	}
}

func idleParam(s desktop.Settings) *int32 {
	if s.IdleLockMinutes == nil {
		return nil
	}
	m := int32(*s.IdleLockMinutes) //nolint:gosec // validated 1–60
	return &m
}

// GetSettings returns the organization's desktop settings.
func (d *DesktopPolicies) GetSettings(ctx context.Context) (DesktopSettings, error) {
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return DesktopSettings{}, err
	}
	var out DesktopSettings
	err := d.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		out, err = LoadDesktopSettings(ctx, q)
		return err
	})
	return out, err
}

// UpdateSettings replaces the organization's desktop settings (audited: settings.desktop_changed with the new and the
// old values); every device is recompiled. Switching the policy on without an idle lock sets the default of
// desktop.DefaultIdleLockMinutes (ADR 0062); an idle lock outside 1 to 60 minutes is invalid_request (422).
func (d *DesktopPolicies) UpdateSettings(ctx context.Context, in desktop.Settings) (DesktopSettings, error) {
	spec := SpecDesktopSettings
	if org, err := orgOf(ctx); err == nil {
		spec.Target = &audit.Target{Type: "organization", ID: org.String()}
	}
	var out DesktopSettings
	err := d.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		old, err := LoadDesktopSettings(ctx, q)
		if err != nil {
			return err
		}
		if in.Enabled && !old.Enabled && in.IdleLockMinutes == nil {
			m := desktop.DefaultIdleLockMinutes
			in.IdleLockMinutes = &m
		}
		recordDesktop(rec, "", &in)
		recordDesktop(rec, "old_", &old.Settings)
		if err := in.Validate(); err != nil {
			return problem.InvalidRequestUnprocessed.WithDetail(err.Error())
		}
		p, _ := principal.From(ctx)
		if _, err := q.UpsertDesktopPolicy(ctx, pgstore.UpsertDesktopPolicyParams{
			OrganizationID: p.OrganizationID, Enabled: in.Enabled, IdleLockMinutes: idleParam(in),
			LockOnSuspend: in.LockOnSuspend, HideLockScreenNotifications: in.HideLockScreenNotifications,
			DisableAutomount: in.DisableAutomount, RemovableMediaReadOnly: in.RemovableMediaReadOnly,
			DisableLocation: in.DisableLocation, DisableTelemetry: in.DisableTelemetry, HideUserList: in.HideUserList,
			UpdatedBy: uuid.NullUUID{UUID: p.ID, Valid: p.ID != uuid.Nil},
		}); err != nil {
			return err
		}
		if out, err = LoadDesktopSettings(ctx, q); err != nil {
			return err
		}
		rec.StateChanged(statechange.ScopeOrg, p.OrganizationID)
		return nil
	})
	return out, err
}

// GroupPolicy returns the desktop policy of a device group; a group without one, a missing group and another
// organization's are all not_found.
func (d *DesktopPolicies) GroupPolicy(ctx context.Context, group uuid.UUID) (GroupDesktopPolicy, error) {
	var out GroupDesktopPolicy
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return out, err
	}
	err := d.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		out, err = q.GetDeviceGroupDesktopPolicy(ctx, group)
		return notFound(err)
	})
	return out, err
}

// SetGroupPolicy sets or replaces the desktop policy of a device group (audited:
// device_group.desktop_policy_changed with the new and the old values) and recompiles the group's members.
func (d *DesktopPolicies) SetGroupPolicy(ctx context.Context, group uuid.UUID, in desktop.Settings) (GroupDesktopPolicy, error) {
	var out GroupDesktopPolicy
	spec := SpecDesktopPolicySet
	spec.Target = &audit.Target{Type: "device_group", ID: group.String()}
	err := d.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		g, err := q.GetDeviceGroup(ctx, group)
		if err != nil {
			return notFound(err)
		}
		rec.SetTarget(audit.Target{Type: "device_group", ID: group.String(), Display: g.Name})
		rec.SetParam("name", g.Name)
		recordDesktop(rec, "", &in)
		var old *desktop.Settings
		switch row, err := q.GetDeviceGroupDesktopPolicy(ctx, group); {
		case err == nil:
			prev := DesktopOf(row)
			old = &prev
		case !db.IsNoRows(err):
			return err
		}
		recordDesktop(rec, "old_", old)
		if err := in.Validate(); err != nil {
			return problem.InvalidRequestUnprocessed.WithDetail(err.Error())
		}
		p, _ := principal.From(ctx)
		if out, err = q.UpsertDeviceGroupDesktopPolicy(ctx, pgstore.UpsertDeviceGroupDesktopPolicyParams{
			OrganizationID: g.OrganizationID, DeviceGroupID: group, Enabled: in.Enabled, IdleLockMinutes: idleParam(in),
			LockOnSuspend: in.LockOnSuspend, HideLockScreenNotifications: in.HideLockScreenNotifications,
			DisableAutomount: in.DisableAutomount, RemovableMediaReadOnly: in.RemovableMediaReadOnly,
			DisableLocation: in.DisableLocation, DisableTelemetry: in.DisableTelemetry, HideUserList: in.HideUserList,
			UpdatedBy: uuid.NullUUID{UUID: p.ID, Valid: p.ID != uuid.Nil},
		}); err != nil {
			return err
		}
		rec.StateChanged(statechange.ScopeDeviceGroup, group)
		return nil
	})
	return out, err
}

// DeleteGroupPolicy removes the desktop policy of a device group (audited: device_group.desktop_policy_removed with
// the removed values); a group without one is not_found.
func (d *DesktopPolicies) DeleteGroupPolicy(ctx context.Context, group uuid.UUID) error {
	spec := SpecDesktopPolicyDelete
	spec.Target = &audit.Target{Type: "device_group", ID: group.String()}
	return d.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		g, err := q.GetDeviceGroup(ctx, group)
		if err != nil {
			return notFound(err)
		}
		rec.SetTarget(audit.Target{Type: "device_group", ID: group.String(), Display: g.Name})
		rec.SetParam("name", g.Name)
		row, err := q.GetDeviceGroupDesktopPolicy(ctx, group)
		if err != nil {
			return notFound(err)
		}
		s := DesktopOf(row)
		recordDesktop(rec, "", &s)
		if _, err := q.DeleteDeviceGroupDesktopPolicy(ctx, group); err != nil {
			return err
		}
		rec.StateChanged(statechange.ScopeDeviceGroup, group)
		return nil
	})
}
