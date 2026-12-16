package app

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/command"
	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/device"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/ports"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// Specs of the hand-over actions (PDK-1171, plan M20 decisions 30 and 31). Neither calls a root-grant guard: like
// Devices.SetOwners and Logins.SetAssignment a hand-over changes owners and login assignments, which the guards do
// not evaluate (loadGuardIdentity), so it needs no step-up and four-eyes does not apply.
var (
	SpecDeviceHandOver          = ActionSpec{Code: audit.CodeDeviceHandedOver, AllowedRoles: RolesWrite}
	SpecDeviceHandoverChecklist = ActionSpec{Code: audit.CodeDeviceHandoverChecklistChanged, AllowedRoles: RolesWrite}
)

// MaxHandOverOwners is the most new owners of one hand-over (plan M20 §6.4).
const MaxHandOverOwners = 10

// DeviceHandovers are the use cases of the device hand-over: owner, login right and local administrator password
// change together, and a checklist records what Paddock cannot do (ADR 0059 decision 2).
type DeviceHandovers struct {
	runner *ActionRunner
	org    *db.OrgPool
	dir    ports.GroupDirectory
	now    func() time.Time
}

// NewDeviceHandovers creates the use cases; dir keeps the per-device login group in step.
func NewDeviceHandovers(runner *ActionRunner, org *db.OrgPool, dir ports.GroupDirectory) *DeviceHandovers {
	return &DeviceHandovers{runner: runner, org: org, dir: dir, now: time.Now}
}

// HandoverUser is a previous or new owner as the hand-over record keeps it.
type HandoverUser struct {
	ID       uuid.UUID `json:"id"`
	Username string    `json:"username"`
}

// HandOverInput is a hand-over request.
type HandOverInput struct {
	NewOwnerIDs          []uuid.UUID
	Reason               string
	ConfirmHostname      string
	MoveLoginAssignments bool
	RotateLocalAdmin     bool
	// RotateVPNKeys gives every WireGuard profile of the device a new key (plan M22 decision 55).
	RotateVPNKeys bool
}

// Hand-over reasons are bounded like the uninstall reason.
const (
	minHandoverReason = 2
	maxHandoverReason = 500
)

// HandOver replaces the owners of an active device and, as asked, moves the direct login assignments of the previous
// owners to the new ones and requests a new local administrator password and new VPN keys (audited:
// device.handed_over). It deletes nothing on the device: the previous user's files stay on its disk (plan M20 decision
// 32).
func (h *DeviceHandovers) HandOver(ctx context.Context, deviceID uuid.UUID, in HandOverInput) (pgstore.DeviceHandover, error) {
	spec := SpecDeviceHandOver
	spec.Target = &audit.Target{Type: "device", ID: deviceID.String()}
	var out pgstore.DeviceHandover
	var slug string
	var direct []string // Authentik pks of the users assigned directly after the move
	err := h.runner.RunExternal(ctx, ScopeOrg, spec,
		func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
			dev, err := q.LockDevice(ctx, deviceID)
			if err != nil {
				return notFound(err)
			}
			rec.SetTarget(audit.Target{Type: "device", ID: deviceID.String(), Display: dev.Hostname})
			rec.SetParam("hostname", dev.Hostname)
			rec.SetParam("move_login_assignments", in.MoveLoginAssignments)
			rec.SetParam("rotate_local_admin", in.RotateLocalAdmin)
			rec.SetParam("rotated_vpn_keys", in.RotateVPNKeys)
			rec.SetParam("reason", in.Reason)
			if err := h.checkHandOver(ctx, q, dev, in); err != nil {
				return err
			}
			want := slices.Compact(slices.SortedFunc(slices.Values(in.NewOwnerIDs), compareIDs))
			if len(want) > MaxHandOverOwners {
				return problem.InvalidRequest.WithDetail(fmt.Sprintf("a hand-over has at most %d new owners", MaxHandOverOwners))
			}
			next := make([]pgstore.AppUser, 0, len(want))
			for _, u := range want {
				usr, err := q.GetAppUser(ctx, u)
				if db.IsNoRows(err) {
					return problem.InvalidRequest.WithDetail("unknown user " + u.String())
				} else if err != nil {
					return err
				}
				next = append(next, usr)
			}
			previous, err := listDeviceOwners(ctx, q, deviceID)
			if err != nil {
				return err
			}
			if err := replaceOwners(ctx, q, dev, previous, next); err != nil {
				return err
			}
			if in.MoveLoginAssignments {
				if direct, err = moveLoginAssignments(ctx, q, dev, previous, next); err != nil {
					return err
				}
				o, err := q.GetOrganization(ctx, dev.OrganizationID)
				if err != nil {
					return err
				}
				slug = o.Slug
			}
			if in.RotateLocalAdmin {
				if _, err := issueCommand(ctx, q, rec, deviceID, command.TypeRotateAdminPassword, nil, h.now(), nil); err != nil {
					return err
				}
			}
			if in.RotateVPNKeys {
				if _, err := RenewVPNKeys(ctx, q, deviceID); err != nil {
					return err
				}
			}
			prevRefs, nextRefs := handoverUsers(previous), handoverUsers(next)
			rec.SetParam("previous_owners", usernames(prevRefs))
			rec.SetParam("new_owners", usernames(nextRefs))
			out, err = insertHandover(ctx, q, dev, in, prevRefs, nextRefs)
			if err != nil {
				return err
			}
			rec.SetParam("handover_id", out.ID.String())
			rec.StateChanged(statechange.ScopeDevice, deviceID)
			return nil
		},
		func(ctx context.Context) error {
			if !in.MoveLoginAssignments {
				return nil
			}
			return SyncDeviceLoginGroup(ctx, h.dir, slug, deviceID, direct)
		},
		// The worker's reconcile repairs a failed directory sync, as for Logins.SetAssignment.
		func(context.Context, *pgstore.Queries, Recorder, error) error { return nil })
	return out, err
}

func (h *DeviceHandovers) checkHandOver(ctx context.Context, q *pgstore.Queries, dev pgstore.Device, in HandOverInput) error {
	if dev.State != device.StateActive {
		return problem.InvalidState.WithDetail("only active devices can be handed over")
	}
	if dev.UninstallRequestedAt != nil && dev.UninstalledAt == nil {
		return problem.InvalidState.WithDetail("an uninstall is requested for this device")
	}
	revoking, err := q.DeviceHasOpenRevocation(ctx, dev.ID)
	if err != nil {
		return err
	}
	if revoking {
		return problem.InvalidState.WithDetail("a lock or destroy is pending for this device")
	}
	if in.ConfirmHostname != dev.Hostname {
		return problem.InvalidRequestUnprocessed.WithDetail("confirm_hostname does not match")
	}
	if n := utf8.RuneCountInString(in.Reason); n < minHandoverReason || n > maxHandoverReason {
		return problem.InvalidRequestUnprocessed.WithDetail("reason must have 2 to 500 characters")
	}
	return nil
}

// replaceOwners makes next the owners of the device.
func replaceOwners(ctx context.Context, q *pgstore.Queries, dev pgstore.Device, previous, next []pgstore.AppUser) error {
	var by uuid.NullUUID
	if p, ok := principal.From(ctx); ok && p.ID != uuid.Nil {
		by = uuid.NullUUID{UUID: p.ID, Valid: true}
	}
	for _, u := range next {
		if slices.ContainsFunc(previous, func(o pgstore.AppUser) bool { return o.ID == u.ID }) {
			continue
		}
		if err := q.InsertDeviceOwner(ctx, pgstore.InsertDeviceOwnerParams{
			OrganizationID: dev.OrganizationID, DeviceID: dev.ID, UserID: u.ID, AssignedBy: by,
		}); err != nil {
			return err
		}
	}
	for _, o := range previous {
		if slices.ContainsFunc(next, func(u pgstore.AppUser) bool { return u.ID == o.ID }) {
			continue
		}
		if err := q.DeleteDeviceOwner(ctx, pgstore.DeleteDeviceOwnerParams{DeviceID: dev.ID, UserID: o.ID}); err != nil {
			return err
		}
	}
	return nil
}

// moveLoginAssignments removes the direct login assignments of the previous owners and assigns the new owners; group
// assignments stay. It returns the Authentik pks of the users assigned directly afterwards.
func moveLoginAssignments(ctx context.Context, q *pgstore.Queries, dev pgstore.Device, previous, next []pgstore.AppUser) ([]string, error) {
	ids := make([]uuid.UUID, 0, len(previous)+len(next))
	for _, u := range slices.Concat(previous, next) {
		ids = append(ids, u.ID)
	}
	if err := q.DeleteDeviceLoginAssignmentsOfUsers(ctx, pgstore.DeleteDeviceLoginAssignmentsOfUsersParams{DeviceID: dev.ID, UserIds: ids}); err != nil {
		return nil, err
	}
	for _, u := range next {
		if err := q.InsertDeviceLoginAssignment(ctx, pgstore.InsertDeviceLoginAssignmentParams{
			OrganizationID: dev.OrganizationID, DeviceID: dev.ID, SubjectType: SubjectUser, SubjectID: u.ID,
		}); err != nil {
			return nil, err
		}
	}
	login, err := loadLoginAssignment(ctx, q, dev.ID)
	if err != nil {
		return nil, err
	}
	direct := make([]string, 0, len(login.Users))
	for _, u := range login.Users {
		direct = append(direct, u.AuthentikPk)
	}
	return direct, nil
}

func handoverUsers(users []pgstore.AppUser) []HandoverUser {
	out := make([]HandoverUser, len(users))
	for i, u := range users {
		out[i] = HandoverUser{ID: u.ID, Username: u.Username}
	}
	return out
}

func usernames(users []HandoverUser) []string {
	out := make([]string, len(users))
	for i, u := range users {
		out[i] = u.Username
	}
	slices.Sort(out)
	return out
}

func insertHandover(ctx context.Context, q *pgstore.Queries, dev pgstore.Device, in HandOverInput, previous, next []HandoverUser) (pgstore.DeviceHandover, error) {
	prev, err := json.Marshal(previous)
	if err != nil {
		return pgstore.DeviceHandover{}, err
	}
	nextJSON, err := json.Marshal(next)
	if err != nil {
		return pgstore.DeviceHandover{}, err
	}
	p, _ := principal.From(ctx)
	return q.InsertDeviceHandover(ctx, pgstore.InsertDeviceHandoverParams{
		ID: uuid.Must(uuid.NewV7()), OrganizationID: dev.OrganizationID, DeviceID: dev.ID, PreviousOwners: prev, NewOwners: nextJSON,
		Reason: in.Reason, MovedLoginAssignments: in.MoveLoginAssignments, RotatedLocalAdmin: in.RotateLocalAdmin,
		RotatedVpnKeys: in.RotateVPNKeys, CreatedBy: p.ID, CreatedByName: p.Display,
	})
}

// HandoverChecklist is the manual part of a hand-over.
type HandoverChecklist struct {
	BootPinChanged          bool
	PreviousUserDataHandled bool
}

// SetChecklist records what was done by hand after a hand-over (audited: device.handover_checklist_changed); a
// hand-over of another device is not_found.
func (h *DeviceHandovers) SetChecklist(ctx context.Context, deviceID, handoverID uuid.UUID, c HandoverChecklist) (pgstore.DeviceHandover, error) {
	spec := SpecDeviceHandoverChecklist
	spec.Target = &audit.Target{Type: "device", ID: deviceID.String()}
	var out pgstore.DeviceHandover
	err := h.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		dev, err := q.GetDevice(ctx, deviceID)
		if err != nil {
			return notFound(err)
		}
		rec.SetTarget(audit.Target{Type: "device", ID: deviceID.String(), Display: dev.Hostname})
		rec.SetParam("hostname", dev.Hostname)
		rec.SetParam("handover_id", handoverID.String())
		if _, err := q.LockDeviceHandover(ctx, pgstore.LockDeviceHandoverParams{ID: handoverID, DeviceID: deviceID}); err != nil {
			return notFound(err)
		}
		rec.SetParam("boot_pin_changed", c.BootPinChanged)
		rec.SetParam("previous_user_data_handled", c.PreviousUserDataHandled)
		out, err = q.UpdateDeviceHandoverChecklist(ctx, pgstore.UpdateDeviceHandoverChecklistParams{
			ID: handoverID, DeviceID: deviceID, BootPinChanged: c.BootPinChanged, PreviousUserDataHandled: c.PreviousUserDataHandled,
		})
		return err
	})
	return out, err
}

// List returns one page of the hand-overs of a device; an unknown or foreign device is not_found.
func (h *DeviceHandovers) List(ctx context.Context, deviceID uuid.UUID, page ListPage) (Listed[pgstore.DeviceHandover], error) {
	var out Listed[pgstore.DeviceHandover]
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return out, err
	}
	err := h.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		if _, err := q.GetDevice(ctx, deviceID); err != nil {
			return notFound(err)
		}
		n, err := q.CountDeviceHandovers(ctx, pgstore.CountDeviceHandoversParams{DeviceID: deviceID, QPattern: page.QPattern, CountLimit: countLimit})
		if err != nil {
			return fmt.Errorf("count hand-overs: %w", err)
		}
		out.Count = int(n)
		out.Items, err = q.ListDeviceHandovers(ctx, pgstore.ListDeviceHandoversParams{
			DeviceID: deviceID, QPattern: page.QPattern, Sort: page.Sort, SkipRows: page.Offset, MaxRows: page.Limit,
		})
		if err != nil {
			return fmt.Errorf("list hand-overs: %w", err)
		}
		return nil
	})
	return out, err
}
