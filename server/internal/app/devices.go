package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/policy"
	"github.com/phischl/paddock-mdm/pkg/protocol"
	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/configrollout"
	"github.com/phischl/paddock-mdm/server/internal/domain/device"
	"github.com/phischl/paddock-mdm/server/internal/domain/managedconfig"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// Devices are the device administration use cases (plan M2a §6.4).
type Devices struct {
	runner *ActionRunner
	org    *db.OrgPool
	cache  UninstallCache
}

// NewDevices creates the use cases; cache withdraws an undelivered encrypt_disk command a retirement cancels.
func NewDevices(runner *ActionRunner, org *db.OrgPool, cache UninstallCache) *Devices {
	return &Devices{runner: runner, org: org, cache: cache}
}

// Specs of the privileged device actions.
var (
	SpecDeviceApprove           = ActionSpec{Code: audit.CodeDeviceApproved, AllowedRoles: RolesWrite}
	SpecDeviceReject            = ActionSpec{Code: audit.CodeDeviceRejected, AllowedRoles: RolesAdmin}
	SpecDeviceReleaseQuarantine = ActionSpec{Code: audit.CodeDeviceQuarantineReleased, AllowedRoles: RolesWrite}
	SpecDeviceRetire            = ActionSpec{Code: audit.CodeDeviceRetired, AllowedRoles: RolesAdmin}
	SpecDeviceSetGroups         = ActionSpec{Code: audit.CodeDeviceGroupsChanged, AllowedRoles: RolesWrite}
	SpecDeviceSetOwners         = ActionSpec{Code: audit.CodeDeviceOwnersChanged, AllowedRoles: RolesWrite}
	SpecDeviceSetName           = ActionSpec{Code: audit.CodeDeviceNameChanged, AllowedRoles: RolesWrite}
	SpecDeviceEnforce           = ActionSpec{Code: audit.CodeDeviceEnforcementEnabled, AllowedRoles: RolesWrite}
)

// MaxDeviceOwners is the most owners a device can have (plan M8d decision 2).
const MaxDeviceOwners = 20

// DeviceQuery selects a page of devices.
type DeviceQuery struct {
	Page       ListPage
	States     []string
	GroupID    *uuid.UUID
	DiskStates []string   // disk encryption states of the last check-in (plan M4b decision 14)
	Contacts   []string   // contact states (plan M7c §12 open point 1)
	OwnerID    *uuid.UUID // devices owned by this user (plan M8d decision 3)
	// ComponentOutdated selects devices with (true) or without (false) an outdated component (plan M8d decision 55).
	ComponentOutdated *bool
	// SecurityOverdue selects devices without a successful security run within SecurityOverdueWindow.
	SecurityOverdue bool
	// EnrollmentMethods and ConfigModes select by how a device was enrolled and its configuration mode (plan M11
	// decision 43).
	EnrollmentMethods []string
	ConfigModes       []string
	// RebootPending selects the devices that wait for a restart (true) or do not (false), plan M20 decision 19.
	RebootPending *bool
	// ConfigSecretID selects the devices whose published bundle still names this configuration secret (plan M22
	// decision 89a).
	ConfigSecretID *uuid.UUID
	// CACertificateID selects the devices whose published bundle still carries this CA certificate with a Wi-Fi
	// profile (plan M22 decision 89).
	CACertificateID *uuid.UUID
}

// List returns one page of devices with their status.
func (d *Devices) List(ctx context.Context, query DeviceQuery) (Listed[pgstore.ListDevicesRow], error) {
	var out Listed[pgstore.ListDevicesRow]
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return out, err
	}
	err := d.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		return listDevices(ctx, q, query, &out)
	})
	return out, err
}

// ListGroupMembers returns one page of the members of a device group; a missing or foreign group is not_found.
func (d *Devices) ListGroupMembers(ctx context.Context, groupID uuid.UUID, query DeviceQuery) (Listed[pgstore.ListDevicesRow], error) {
	var out Listed[pgstore.ListDevicesRow]
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return out, err
	}
	query.GroupID = &groupID
	err := d.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		if _, err := q.GetDeviceGroup(ctx, groupID); err != nil {
			return notFound(err)
		}
		return listDevices(ctx, q, query, &out)
	})
	return out, err
}

func listDevices(ctx context.Context, q *pgstore.Queries, query DeviceQuery, out *Listed[pgstore.ListDevicesRow]) error {
	group := nullID(query.GroupID)
	var overdue pgtype.Interval
	if query.SecurityOverdue {
		overdue = securityOverdueInterval()
	}
	n, err := q.CountDevices(ctx, pgstore.CountDevicesParams{
		QPattern: query.Page.QPattern, States: query.States, DeviceGroupID: group, DiskStates: query.DiskStates, Contacts: query.Contacts,
		SecurityOverdueWindow: overdue, OwnerID: nullID(query.OwnerID), ComponentOutdated: query.ComponentOutdated, CountLimit: countLimit,
		EnrollmentMethods: query.EnrollmentMethods, ConfigModes: query.ConfigModes, RebootPending: query.RebootPending,
		ConfigSecretID: nullID(query.ConfigSecretID), CaCertificateID: nullID(query.CACertificateID),
	})
	if err != nil {
		return fmt.Errorf("count devices: %w", err)
	}
	out.Count = int(n)
	out.Items, err = q.ListDevices(ctx, pgstore.ListDevicesParams{
		QPattern: query.Page.QPattern, States: query.States, DeviceGroupID: group, DiskStates: query.DiskStates, Contacts: query.Contacts,
		SecurityOverdueWindow: overdue, OwnerID: nullID(query.OwnerID), ComponentOutdated: query.ComponentOutdated, Sort: query.Page.Sort, SkipRows: query.Page.Offset,
		MaxRows: query.Page.Limit, EnrollmentMethods: query.EnrollmentMethods, ConfigModes: query.ConfigModes,
		RebootPending:   query.RebootPending,
		ConfigSecretID:  nullID(query.ConfigSecretID),
		CaCertificateID: nullID(query.CACertificateID),
	})
	if err != nil {
		return fmt.Errorf("list devices: %w", err)
	}
	return nil
}

// DeviceDetail is a device with status, latest bundle, group memberships, identity keys and login assignment.
type DeviceDetail struct {
	Device pgstore.Device
	// Contact is the device's contact state (plan M7c §6.2), derived like the attention conditions.
	Contact      string
	Status       *pgstore.DeviceStatus
	LatestBundle *pgstore.Bundle
	Groups       []pgstore.ListDeviceGroupsOfDeviceRow
	IdentityKeys []pgstore.DeviceIdentityKey
	Login        LoginAssignment
	// Owners are the users responsible for the device, sorted by username (plan M8d decision 2).
	Owners []pgstore.AppUser
	// Hardware are the asset facts of the inventory (plan M8d decision 8); nil while no inventory row exists.
	Hardware *pgstore.GetDeviceHardwareRow
	// Uninstall is the device's uninstall with its command (plan M8d decision 42); nil without one.
	Uninstall *pgstore.GetDeviceUninstallRow
	// UninstallReportOverdue: the pending uninstall's removal report is overdue, so it can be cancelled or requested
	// again (UninstallReportTimeout).
	UninstallReportOverdue bool
	// DiskConversion is the device's latest in-place encryption (plan M8e decision 10); nil without one.
	DiskConversion *DiskConversion
	// ComponentTargets are the platform's component targets (plan M8d decision 55).
	ComponentTargets map[string]string
	// ConfigStatus counts the device's resources per apply status (plan M11 decision 14); zeros without rows.
	ConfigStatus pgstore.CountDeviceResourceStatusRow
	// VPNBlockingRevocationID is the newest Lock or Destroy request that blocks the device's VPN access in every
	// WireGuard profile (plan M22 decision 98 point 8); invalid when none does.
	VPNBlockingRevocationID uuid.NullUUID
}

// LoginManagement reports whether the device's agent supports bundle schema v2 (login and sudo, plan M3a decision
// 14a); older agents get v1 bundles without them.
func (d DeviceDetail) LoginManagement() bool {
	return d.Status != nil && slices.Contains(d.Status.SchemaVersions, int32(bundle.SchemaVersion2))
}

// Get returns one device; missing and foreign devices are both not_found.
func (d *Devices) Get(ctx context.Context, id uuid.UUID) (DeviceDetail, error) {
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return DeviceDetail{}, err
	}
	var out DeviceDetail
	err := d.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		out, err = loadDeviceDetail(ctx, q, id)
		return err
	})
	return out, err
}

func loadDeviceDetail(ctx context.Context, q *pgstore.Queries, id uuid.UUID) (DeviceDetail, error) {
	var out DeviceDetail
	var err error
	if out.Device, err = q.GetDevice(ctx, id); err != nil {
		return out, notFound(err)
	}
	status, err := q.GetDeviceStatus(ctx, id)
	switch {
	case err == nil:
		out.Status = &status
	case !db.IsNoRows(err):
		return out, err
	}
	if out.Contact, err = q.DeviceContact(ctx, id); err != nil {
		return out, err
	}
	latest, err := q.GetLatestBundle(ctx, id)
	switch {
	case err == nil:
		out.LatestBundle = &latest
	case !db.IsNoRows(err):
		return out, err
	}
	if out.Groups, err = q.ListDeviceGroupsOfDevice(ctx, id); err != nil {
		return out, err
	}
	if out.IdentityKeys, err = q.ListDeviceIdentityKeys(ctx, id); err != nil {
		return out, err
	}
	if out.Owners, err = listDeviceOwners(ctx, q, id); err != nil {
		return out, err
	}
	hw, err := q.GetDeviceHardware(ctx, id)
	switch {
	case err == nil:
		out.Hardware = &hw
	case !db.IsNoRows(err):
		return out, err
	}
	if out.ComponentTargets, err = ComponentTargets(ctx, q); err != nil {
		return out, err
	}
	if out.Device.UninstallRequestedAt != nil {
		u, err := q.GetDeviceUninstall(ctx, id)
		if err != nil {
			return out, err
		}
		out.Uninstall = &u
		out.UninstallReportOverdue = u.UninstalledAt == nil &&
			UninstallReportOverdue(u.CommandStatus, u.CommandFinishedAt, u.CommandDeliveredAt, time.Now())
	}
	var health *protocol.DiskHealth
	if out.Status != nil {
		health = diskHealth(out.Status.Health)
	}
	if out.DiskConversion, err = loadDiskConversion(ctx, q, id, health); err != nil {
		return out, err
	}
	if out.ConfigStatus, err = q.CountDeviceResourceStatus(ctx, id); err != nil {
		return out, err
	}
	blocking, err := q.GetDeviceVPNBlockingRevocation(ctx, id)
	switch {
	case err == nil:
		out.VPNBlockingRevocationID = uuid.NullUUID{UUID: blocking, Valid: true}
	case !db.IsNoRows(err):
		return out, err
	}
	out.Login, err = loadLoginAssignment(ctx, q, id)
	return out, err
}

func listDeviceOwners(ctx context.Context, q *pgstore.Queries, id uuid.UUID) ([]pgstore.AppUser, error) {
	rows, err := q.ListDeviceOwners(ctx, id)
	if err != nil {
		return nil, err
	}
	out := make([]pgstore.AppUser, len(rows))
	for i, r := range rows {
		out[i] = r.AppUser
	}
	return out, nil
}

// Approve activates a pending device (audited: device.approved).
func (d *Devices) Approve(ctx context.Context, id uuid.UUID) (pgstore.Device, error) {
	return d.transition(ctx, SpecDeviceApprove, device.ActionApprove, id)
}

// Reject rejects a pending device (audited: device.rejected).
func (d *Devices) Reject(ctx context.Context, id uuid.UUID) (pgstore.Device, error) {
	return d.transition(ctx, SpecDeviceReject, device.ActionReject, id)
}

// ReleaseQuarantine returns a quarantined device to active (audited: device.quarantine_released).
func (d *Devices) ReleaseQuarantine(ctx context.Context, id uuid.UUID) (pgstore.Device, error) {
	return d.transition(ctx, SpecDeviceReleaseQuarantine, device.ActionReleaseQuarantine, id)
}

// Retire retires a device and revokes its identity keys (audited: device.retired).
func (d *Devices) Retire(ctx context.Context, id uuid.UUID) (pgstore.Device, error) {
	spec := SpecDeviceRetire
	spec.Target = &audit.Target{Type: "device", ID: id.String()}
	var out pgstore.Device
	var withdrawn uuid.UUID
	claims := newResultClaims(d.cache, id)
	err := d.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		var err error
		if out, err = TransitionDevice(ctx, q, rec, device.ActionRetire, id); err != nil {
			return err
		}
		// A presumed-lost device stays retirable: a conversion never refuses it (plan M8e §14.5 decision 38).
		withdrawn, err = withdrawConversion(ctx, q, claims, rec, id, time.Now(), true)
		return err
	})
	claims.releaseOn(ctx, err)
	if err == nil {
		dropWithdrawnCommand(ctx, d.cache, id, withdrawn)
	}
	return out, err
}

func (d *Devices) transition(ctx context.Context, spec ActionSpec, action device.Action, id uuid.UUID) (pgstore.Device, error) {
	var out pgstore.Device
	spec.Target = &audit.Target{Type: "device", ID: id.String()}
	err := d.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		// A device that becomes active receives the grants of its device groups (plan M8s decision 7g-bis).
		activates := action == device.ActionApprove || action == device.ActionReleaseQuarantine
		var guard subjectGuard
		if activates {
			var err error
			if guard, err = beginSubjectGuard(ctx, q); err != nil {
				return err
			}
		}
		var err error
		out, err = TransitionDevice(ctx, q, rec, action, id)
		if err != nil || !activates {
			return err
		}
		// A device released from quarantine may have been copied: it returns to the VPN gateways only with new keys
		// (plan M22 decision 55).
		if action == device.ActionReleaseQuarantine {
			if _, err := RenewVPNKeys(ctx, q, id); err != nil {
				return err
			}
		}
		return guard.check(ctx, q, rec, id)
	})
	return out, err
}

// TransitionDevice applies a lifecycle action inside an action transaction: it locks the device, checks the
// transition, records hostname and previous state, revokes the keys of retired and rejected devices and queues a
// recompile. Shared by the administrator actions and the worker's quarantine.
func TransitionDevice(ctx context.Context, q *pgstore.Queries, rec Recorder, action device.Action, id uuid.UUID) (pgstore.Device, error) {
	cur, err := q.LockDevice(ctx, id)
	if err != nil {
		return pgstore.Device{}, notFound(err)
	}
	rec.SetTarget(audit.Target{Type: "device", ID: id.String(), Display: cur.Hostname})
	rec.SetParam("hostname", cur.Hostname)
	rec.SetParam("from_state", cur.State)
	to, err := device.Transition(action, cur.State)
	if errors.Is(err, device.ErrInvalidTransition) {
		return pgstore.Device{}, problem.InvalidState.WithDetail(fmt.Sprintf("%s is not possible for a %s device", action, cur.State))
	}
	out, err := q.SetDeviceState(ctx, pgstore.SetDeviceStateParams{ID: id, State: to, FromState: cur.State})
	if err != nil {
		return pgstore.Device{}, err
	}
	if to == device.StateRetired || to == device.StateRejected {
		if err := q.RevokeDeviceIdentityKeys(ctx, id); err != nil {
			return pgstore.Device{}, err
		}
	}
	// The retired device's host stays reserved for it until the inventory round removed it from Fleet (ADR 0057).
	if to == device.StateRetired {
		if err := q.RecordRetiredInventoryHost(ctx, id); err != nil {
			return pgstore.Device{}, err
		}
	}
	rec.StateChanged(statechange.ScopeDevice, id)
	return out, nil
}

// Enforce ends the report-only mode of an adopted device (audited: device.enforcement_enabled, plan M11 decision 42).
// hostname is the typed confirmation of ADR 0018 and must equal the device's hostname; only an active report-only
// device can be enforced. Its next bundle applies every managed resource.
func (d *Devices) Enforce(ctx context.Context, id uuid.UUID, hostname string) (pgstore.Device, error) {
	var out pgstore.Device
	spec := SpecDeviceEnforce
	spec.Target = &audit.Target{Type: "device", ID: id.String()}
	err := d.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		dev, err := q.LockDevice(ctx, id)
		if err != nil {
			return notFound(err)
		}
		rec.SetTarget(audit.Target{Type: "device", ID: id.String(), Display: dev.Hostname})
		rec.SetParam("hostname", dev.Hostname)
		rec.SetParam("enrollment_method", dev.EnrollmentMethod)
		if hostname != dev.Hostname {
			return problem.InvalidRequest.WithDetail("hostname does not match the device's hostname")
		}
		if dev.State != device.StateActive || dev.ConfigMode != device.ConfigModeReportOnly {
			return problem.InvalidState.WithDetail(fmt.Sprintf("only an active report-only device can be enforced; this device is %s and %s", dev.State, dev.ConfigMode))
		}
		since := dev.EnrolledAt
		if dev.ConfigModeChangedAt != nil {
			since = *dev.ConfigModeChangedAt
		}
		rec.SetParam("report_only_since", since.UTC().Format(time.RFC3339))
		if out, err = q.EnforceDevice(ctx, id); err != nil {
			return err
		}
		rec.StateChanged(statechange.ScopeDevice, id)
		return nil
	})
	return out, err
}

// SetGroups replaces the device group memberships of a device (audited: device.groups_changed).
func (d *Devices) SetGroups(ctx context.Context, id uuid.UUID, groupIDs []uuid.UUID) (DeviceDetail, error) {
	var out DeviceDetail
	spec := SpecDeviceSetGroups
	spec.Target = &audit.Target{Type: "device", ID: id.String()}
	err := d.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		guard, err := beginSubjectGuard(ctx, q)
		if err != nil {
			return err
		}
		dev, err := q.LockDevice(ctx, id)
		if err != nil {
			return notFound(err)
		}
		rec.SetTarget(audit.Target{Type: "device", ID: id.String(), Display: dev.Hostname})
		rec.SetParam("hostname", dev.Hostname)
		want := slices.Compact(slices.SortedFunc(slices.Values(groupIDs), compareIDs))
		if err := requireGroups(ctx, q, want); err != nil {
			return err
		}
		added, removed, err := replaceMemberships(ctx, q, dev, want)
		if err != nil {
			return err
		}
		rec.SetParam("added", added)
		rec.SetParam("removed", removed)
		// A device that joins the device group of a root grant extends it (plan M8s decision 7g).
		if err := guard.check(ctx, q, rec); err != nil {
			return err
		}
		rec.StateChanged(statechange.ScopeDevice, id)
		out, err = loadDeviceDetail(ctx, q, id)
		return err
	})
	return out, err
}

// SetOwners replaces the owners of a device (audited: device.owners_changed). Owners carry no login or sudo rights
// (ADR 0037 decision 5), but software assignments to users and user groups apply through them and the audience of an
// available package names them (plan M13b decision 8), so a change recompiles the device.
func (d *Devices) SetOwners(ctx context.Context, id uuid.UUID, userIDs []uuid.UUID) (DeviceDetail, error) {
	var out DeviceDetail
	spec := SpecDeviceSetOwners
	spec.Target = &audit.Target{Type: "device", ID: id.String()}
	err := d.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		dev, err := q.LockDevice(ctx, id)
		if err != nil {
			return notFound(err)
		}
		rec.SetTarget(audit.Target{Type: "device", ID: id.String(), Display: dev.Hostname})
		rec.SetParam("hostname", dev.Hostname)
		want := slices.Compact(slices.SortedFunc(slices.Values(userIDs), compareIDs))
		if len(want) > MaxDeviceOwners {
			return problem.InvalidRequest.WithDetail(fmt.Sprintf("a device has at most %d owners", MaxDeviceOwners))
		}
		names := map[uuid.UUID]string{}
		for _, u := range want {
			usr, err := q.GetAppUser(ctx, u)
			if db.IsNoRows(err) {
				return problem.InvalidRequest.WithDetail("unknown user " + u.String())
			} else if err != nil {
				return err
			}
			names[u] = usr.Username
		}
		have, err := listDeviceOwners(ctx, q, id)
		if err != nil {
			return err
		}
		var by uuid.NullUUID
		if p, ok := principal.From(ctx); ok && p.ID != uuid.Nil {
			by = uuid.NullUUID{UUID: p.ID, Valid: true}
		}
		added, removed, owners := []string{}, []string{}, []string{}
		for _, u := range want {
			owners = append(owners, names[u])
			if slices.ContainsFunc(have, func(o pgstore.AppUser) bool { return o.ID == u }) {
				continue
			}
			added = append(added, names[u])
			if err := q.InsertDeviceOwner(ctx, pgstore.InsertDeviceOwnerParams{
				OrganizationID: dev.OrganizationID, DeviceID: id, UserID: u, AssignedBy: by,
			}); err != nil {
				return err
			}
		}
		for _, o := range have {
			if slices.Contains(want, o.ID) {
				continue
			}
			removed = append(removed, o.Username)
			if err := q.DeleteDeviceOwner(ctx, pgstore.DeleteDeviceOwnerParams{DeviceID: id, UserID: o.ID}); err != nil {
				return err
			}
		}
		slices.Sort(added)
		slices.Sort(removed)
		slices.Sort(owners)
		if len(added) > 0 || len(removed) > 0 {
			rec.StateChanged(statechange.ScopeDevice, id)
		}
		rec.SetParam("added", added)
		rec.SetParam("removed", removed)
		rec.SetParam("owners", owners)
		out, err = loadDeviceDetail(ctx, q, id)
		return err
	})
	return out, err
}

// Name states of a device (plan M8h decision 6).
const (
	NameUnmanaged = "unmanaged"
	NamePending   = "pending"
	NameApplied   = "applied"
)

// NameState derives whether a device's managed name is unmanaged, pending or applied from the managed name and the
// hostname the device reported.
func NameState(name *string, hostname string) string {
	switch {
	case name == nil:
		return NameUnmanaged
	case *name == hostname:
		return NameApplied
	default:
		return NamePending
	}
}

// SetName sets or clears (nil) the managed name of a device; the device applies it as its hostname at its next
// check-in (audited: device.name_changed, ADR 0041).
func (d *Devices) SetName(ctx context.Context, id uuid.UUID, name *string) (DeviceDetail, error) {
	var out DeviceDetail
	spec := SpecDeviceSetName
	spec.Target = &audit.Target{Type: "device", ID: id.String()}
	err := d.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		dev, err := q.LockDevice(ctx, id)
		if err != nil {
			return notFound(err)
		}
		rec.SetTarget(audit.Target{Type: "device", ID: id.String(), Display: dev.Hostname})
		rec.SetParam("hostname", dev.Hostname)
		rec.SetParam("name", deref(name, ""))
		rec.SetParam("previous_name", deref(dev.Name, ""))
		if name != nil && !bundle.ValidHostname(*name) {
			return problem.InvalidRequest.WithDetail(`name must be a lowercase host name label of 1 to 63 characters (letters, digits, hyphens), not "localhost"`)
		}
		if dev.State == device.StateRetired {
			return problem.InvalidState.WithDetail("a retired device cannot be named")
		}
		_, err = q.SetDeviceName(ctx, pgstore.SetDeviceNameParams{ID: id, Name: name})
		if db.IsUniqueViolation(err, "device_org_name_key") {
			return problem.Conflict.WithDetail("name is used by another device of this organization")
		}
		if err != nil {
			return err
		}
		rec.StateChanged(statechange.ScopeDevice, id)
		out, err = loadDeviceDetail(ctx, q, id)
		return err
	})
	return out, err
}

// replaceMemberships makes want the device's groups and returns the added and removed group IDs.
func replaceMemberships(ctx context.Context, q *pgstore.Queries, dev pgstore.Device, want []uuid.UUID) (added, removed []string, err error) {
	have, err := q.ListDeviceGroupIDsOfDevice(ctx, dev.ID)
	if err != nil {
		return nil, nil, err
	}
	added, removed = []string{}, []string{}
	for _, g := range want {
		if slices.Contains(have, g) {
			continue
		}
		added = append(added, g.String())
		if err := q.InsertDeviceGroupMember(ctx, pgstore.InsertDeviceGroupMemberParams{
			OrganizationID: dev.OrganizationID, DeviceGroupID: g, DeviceID: dev.ID,
		}); err != nil {
			return nil, nil, err
		}
	}
	for _, g := range have {
		if slices.Contains(want, g) {
			continue
		}
		removed = append(removed, g.String())
		if err := q.DeleteDeviceGroupMember(ctx, pgstore.DeleteDeviceGroupMemberParams{DeviceGroupID: g, DeviceID: dev.ID}); err != nil {
			return nil, nil, err
		}
	}
	return added, removed, nil
}

func compareIDs(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) }

// EffectiveConfig is the managed configuration that applies to a device: the winning definitions, the conflicts
// between device groups and the bundle resources they render to.
type EffectiveConfig struct {
	Files     []pgstore.ManagedFile
	Units     []pgstore.ManagedUnit
	Conflicts []managedconfig.Conflict
	Resources []bundle.Resource
	Rollout   *DeviceRollout // the open configuration rollout; nil without one
}

// EffectiveConfig resolves the managed files and units of a device (plan M2a decision 7) as the compiler renders them
// (managedconfig.Deliverable): without the files its agent is too old for, the refused file triggers and the refused
// managed units.
func (d *Devices) EffectiveConfig(ctx context.Context, id uuid.UUID) (EffectiveConfig, error) {
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return EffectiveConfig{}, err
	}
	var out EffectiveConfig
	err := d.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		if _, err := q.GetDevice(ctx, id); err != nil {
			return notFound(err)
		}
		defs, err := LoadManagedDefinitions(ctx, q)
		if err != nil {
			return err
		}
		groups, err := q.ListDeviceGroupIDsOfDevice(ctx, id)
		if err != nil {
			return err
		}
		agent, err := q.GetDeviceAgentVersion(ctx, id)
		if err != nil {
			return fmt.Errorf("agent version: %w", err)
		}
		eff, _ := managedconfig.Deliverable(defs.Resolve(groups), agent)
		for _, f := range eff.Files {
			out.Files = append(out.Files, defs.fileRows[f.ID])
		}
		for _, u := range eff.Units {
			out.Units = append(out.Units, defs.unitRows[u.ID])
		}
		out.Conflicts = eff.Conflicts
		if out.Resources, err = managedconfig.Resources(eff); err != nil {
			return err
		}
		out.Rollout, err = deviceRollout(ctx, q, id, groups)
		return err
	})
	return out, err
}

// DeviceRollout is the organization's open configuration rollout as one device sees it (plan M11 decision 30).
type DeviceRollout struct {
	ID uuid.UUID
	// InWave: the device receives the staged change set; outside the wave it keeps the before-state of the staged keys.
	InWave bool
}

// deviceRollout returns the open rollout for device, a member of groups; nil without one.
func deviceRollout(ctx context.Context, q *pgstore.Queries, device uuid.UUID, groups []uuid.UUID) (*DeviceRollout, error) {
	open, err := q.GetOpenConfigRollout(ctx)
	if db.IsNoRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	waves := make([]int, len(open.Waves))
	for i, w := range open.Waves {
		waves[i] = int(w)
	}
	canary := open.CanaryDeviceGroupID.Valid && slices.Contains(groups, open.CanaryDeviceGroupID.UUID)
	percent := configrollout.Percent(open.Status, waves, int(open.CurrentWaveIndex))
	return &DeviceRollout{ID: open.ID, InWave: configrollout.Eligible(configrollout.Bucket(device, open.ID), percent, canary)}, nil
}

// ManagedDefinitions are all managed files and units of an organization. Files on denied paths are never shipped or
// shown as effective configuration; they are kept in Denied for the security review (ADR 0034 decision 2).
type ManagedDefinitions struct {
	Files  []managedconfig.File
	Units  []managedconfig.Unit
	Denied []pgstore.ManagedFile

	fileRows map[uuid.UUID]pgstore.ManagedFile
	unitRows map[uuid.UUID]pgstore.ManagedUnit
}

// Resolve returns the effective configuration of a member of groups.
func (m ManagedDefinitions) Resolve(groups []uuid.UUID) managedconfig.Effective {
	return managedconfig.Resolve(m.Files, m.Units, groups)
}

// LoadManagedDefinitions reads every managed file and unit of the organization of the transaction.
func LoadManagedDefinitions(ctx context.Context, q *pgstore.Queries) (ManagedDefinitions, error) {
	out := ManagedDefinitions{fileRows: map[uuid.UUID]pgstore.ManagedFile{}, unitRows: map[uuid.UUID]pgstore.ManagedUnit{}}
	files, err := q.ListAllManagedFiles(ctx)
	if err != nil {
		return out, fmt.Errorf("load managed files: %w", err)
	}
	for _, f := range files {
		if policy.ValidatePath(f.Path) != nil {
			out.Denied = append(out.Denied, f)
			continue
		}
		out.fileRows[f.ID] = f
		out.Files = append(out.Files, managedconfig.File{
			ID: f.ID, GroupID: groupPtr(f.DeviceGroupID), Path: f.Path, Mode: f.Mode, Owner: f.Owner, Group: f.Grp, Content: f.Content,
			ContentEncoding: f.ContentEncoding, Triggers: f.Triggers,
		})
	}
	units, err := q.ListAllManagedUnits(ctx)
	if err != nil {
		return out, fmt.Errorf("load managed units: %w", err)
	}
	for _, u := range units {
		out.unitRows[u.ID] = u
		out.Units = append(out.Units, managedconfig.Unit{
			ID: u.ID, GroupID: groupPtr(u.DeviceGroupID), Unit: u.Unit, Enabled: u.Enabled, Active: u.Active,
		})
	}
	return out, nil
}

func groupPtr(id uuid.NullUUID) *uuid.UUID {
	if !id.Valid {
		return nil
	}
	return &id.UUID
}
