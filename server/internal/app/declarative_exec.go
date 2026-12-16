package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/policy"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/declarative"
	"github.com/phischl/paddock-mdm/server/internal/domain/devicegroup"
	"github.com/phischl/paddock-mdm/server/internal/domain/loginsettings"
	"github.com/phischl/paddock-mdm/server/internal/domain/managedconfig"
	"github.com/phischl/paddock-mdm/server/internal/domain/patchsla"
	"github.com/phischl/paddock-mdm/server/internal/domain/privilege"
	"github.com/phischl/paddock-mdm/server/internal/domain/software"
	"github.com/phischl/paddock-mdm/server/internal/domain/updates"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// configExec executes a plan in one transaction with the validation and the queries of the per-resource use cases;
// their rules apply unchanged, including the roles of the actions that only organization administrators may perform
// (device group deletion, both settings) and the step-ups of full profiles.
type configExec struct {
	q       *pgstore.Queries
	st      configState
	desired declarative.Document
	p       principal.Principal
	stepUp  func() error
	index   map[string]map[string]int
	// steppedUp: a change needed a step-up and it was fresh; the change set's actor records it like the event's.
	steppedUp bool
	// gated: a change passed the four-eyes gate (requireAdminApproval); a step-up for another reason (watched units, a
	// source deletion) does not, so the whole-document root grant check still runs.
	gated bool
	// planOnly: a dry run, rolled back; a change of software sources is named in the plan instead of refused.
	planOnly bool
	// endsRollout: the revert of the open rollout's change set, which deletes a catalog entry together with its
	// assignments (plan M13c amendment 2026-11-09, A10-13).
	endsRollout bool
}

// requireStepUp refuses the change unless the step-up is fresh (full profiles, plan M4a decision 7).
func (ex *configExec) requireStepUp() error {
	if err := ex.stepUp(); err != nil {
		return err
	}
	ex.steppedUp = true
	return nil
}

func (ex *configExec) run(ctx context.Context, plan declarative.Plan) error {
	ex.index = declarative.Index(ex.desired)
	if err := ex.guardGroupDeletions(plan); err != nil {
		return err
	}
	if err := ex.guardEntryDeletions(plan); err != nil {
		return err
	}
	// A document can complete a root grant across profiles and assignments (plan M8s decision 7g); the whole
	// document is compared before and after.
	grants := slices.ContainsFunc(plan.Changes, func(c declarative.Change) bool {
		return c.Section == declarative.SectionPermissionProfiles || c.Section == declarative.SectionProfileAssignments
	})
	var guard grantGuard
	if grants {
		var err error
		if guard, err = beginGrantGuard(ctx, ex.q); err != nil {
			return err
		}
	}
	// A source change needs the step-up for the whole apply (plan M13c decision 2), checked before anything is written.
	if len(plan.RequiresStepUp) > 0 {
		if err := ex.requireSourceStepUp(); err != nil {
			return atPath("/"+declarative.SectionSoftwareSources, err)
		}
	}
	// The per-resource use cases gate the create and update of a source, not its deletion (plan M21 decision 24).
	if !ex.planOnly && slices.ContainsFunc(plan.Changes, func(c declarative.Change) bool {
		return c.Section == declarative.SectionSoftwareSources && c.Action != declarative.ActionDelete
	}) {
		if err := approvalGate(ctx, ex.q, nil); err != nil {
			return atPath("/"+declarative.SectionSoftwareSources, err)
		}
	}
	for _, c := range plan.Changes {
		path := ex.path(c)
		if err := ex.change(ctx, c); err != nil {
			return atPath(path, err)
		}
	}
	if grants && !ex.gated {
		grows, err := guard.grows(ctx, ex.q)
		if err != nil {
			return err
		}
		if grows {
			return ex.requireAdminApproval(ctx, "may grant root")
		}
	}
	return nil
}

// path is where a change is in the document; a deleted item is not in it and is named by its key.
func (ex *configExec) path(c declarative.Change) string {
	if c.Action == declarative.ActionDelete {
		return "/" + c.Section + " (delete " + c.Key + ")"
	}
	return declarative.Path(c.Section, ex.index[c.Section][c.Key])
}

// atPath prefixes the detail of a problem with the document path it refers to.
func atPath(path string, err error) error {
	var p *problem.Error
	if !errors.As(err, &p) {
		return err
	}
	detail := p.Detail
	if detail == "" {
		detail = p.Code
	}
	return p.WithDetail(path + ": " + detail)
}

func (ex *configExec) requireAdmin(what string) error {
	if ex.p.Kind != principal.KindSystem && ex.p.Role != principal.RoleOrgAdmin {
		return problem.Forbidden.WithDetail("only organization administrators " + what)
	}
	return nil
}

// requireAdminStepUp is requireSensitiveFile and requireRootGrant of the per-resource use cases for the document's
// principal: an API token is refused with the step-up detail, any other role but org_admin is forbidden.
func (ex *configExec) requireAdminStepUp(what string) error {
	if ex.p.APITokenID != uuid.Nil {
		return ex.requireStepUp()
	}
	if err := ex.requireAdmin(what); err != nil {
		return err
	}
	return ex.requireStepUp()
}

// requireAdminApproval is requireAdminStepUp followed by the four-eyes gate of the per-resource use cases (ADR 0061
// decision 2, plan M21 decision 30): while four-eyes is on the document answers 409 approval_required and the apply
// transaction rolls back, because a document is never executed from a change request.
func (ex *configExec) requireAdminApproval(ctx context.Context, what string) error {
	if err := ex.requireAdminStepUp(what); err != nil {
		return err
	}
	if err := approvalGate(ctx, ex.q, nil); err != nil {
		return err
	}
	ex.gated = true
	return nil
}

func (ex *configExec) item(c declarative.Change) int { return ex.index[c.Section][c.Key] }

func (ex *configExec) id(c declarative.Change) uuid.UUID { return ex.st.ids[c.Section][c.Key] }

// group resolves a device group name of the document; nil is every device of the organization.
func (ex *configExec) group(name *string) (*uuid.UUID, error) {
	if name == nil {
		return nil, nil
	}
	id, ok := ex.st.groups[*name]
	if !ok {
		return nil, problem.InvalidRequest.WithDetail("device group " + strconv.Quote(*name) + " does not exist")
	}
	return &id, nil
}

func (ex *configExec) change(ctx context.Context, c declarative.Change) error {
	switch c.Section {
	case declarative.SectionDeviceGroups:
		return ex.deviceGroup(ctx, c)
	case declarative.SectionPermissionProfiles:
		return ex.profile(ctx, c)
	case declarative.SectionManagedFiles:
		return ex.file(ctx, c)
	case declarative.SectionManagedUnits:
		return ex.unit(ctx, c)
	case declarative.SectionPackageHolds:
		return ex.hold(ctx, c)
	case declarative.SectionProfileAssignments:
		return ex.assignment(ctx, c)
	case declarative.SectionSettingsUpdates:
		return ex.updateSettings(ctx)
	case declarative.SectionSoftwareSources:
		return ex.softwareSource(ctx, c)
	case declarative.SectionSoftwareCatalog:
		return ex.softwareEntry(ctx, c)
	case declarative.SectionSoftwareAssignments:
		return ex.softwareAssignment(ctx, c)
	case declarative.SectionSettingsLogin:
		return ex.loginSettings(ctx)
	case declarative.SectionSettingsManaged:
		return ex.managedFileSettings(ctx)
	case declarative.SectionSettingsWatched:
		return ex.watchedUnits(ctx)
	case declarative.SectionSettingsPrivacy:
		return ex.privacySettings(ctx)
	case declarative.SectionSettingsPatchSLA:
		return ex.patchSLA(ctx)
	}
	return problem.InvalidDocument.WithDetail("unknown section " + c.Section)
}

func (ex *configExec) deviceGroup(ctx context.Context, c declarative.Change) error {
	if c.Action == declarative.ActionDelete {
		if err := ex.requireAdmin("delete device groups"); err != nil {
			return err
		}
		// A cascading delete serializes with the changes the root-grant guards compare (plan M8s decision 7g-bis).
		if err := ex.q.LockOrganizationPrivileges(ctx); err != nil {
			return err
		}
		if err := ex.lockedGroupIsEmpty(ctx, c); err != nil {
			return err
		}
		n, err := ex.q.DeleteDeviceGroup(ctx, ex.id(c))
		if db.IsForeignKeyViolation(err) {
			return problem.InUse.WithDetail("an enrollment token still assigns devices to this group")
		}
		if err == nil && n == 0 {
			return problem.NotFound
		}
		delete(ex.st.groups, ex.st.names[c.Key])
		return err
	}
	g := (*ex.desired.DeviceGroups)[ex.item(c)]
	if err := validateGroup(g.Name, g.Description); err != nil {
		return err
	}
	if w := g.MaintenanceWindow; w != nil {
		if err := devicegroup.ValidateWindow(*w); err != nil {
			return problem.InvalidRequest.WithDetail("/device_groups: device group " + strconv.Quote(g.Name) + ": maintenance_window: " + err.Error())
		}
	}
	var err error
	var id uuid.UUID
	if c.Action == declarative.ActionCreate {
		var row pgstore.DeviceGroup
		row, err = ex.q.InsertDeviceGroup(ctx, pgstore.InsertDeviceGroupParams{
			ID: uuid.Must(uuid.NewV7()), OrganizationID: ex.p.OrganizationID, Name: g.Name, Description: g.Description,
		})
		ex.st.groups[g.Name], id = row.ID, row.ID
	} else {
		id = ex.id(c)
		_, err = ex.q.UpdateDeviceGroup(ctx, pgstore.UpdateDeviceGroupParams{ID: id, Name: g.Name, Description: g.Description})
	}
	if db.IsUniqueViolation(err, "device_group_organization_id_name_key") {
		return problem.NameTaken.WithDetail("a device group with this name exists")
	}
	if err != nil {
		return err
	}
	return ex.maintenanceWindow(ctx, id, g.MaintenanceWindow)
}

// maintenanceWindow stores the window of a device group the document creates or updates, or removes it when the item
// has none (plan M13c decision 4). The apply recompiles the organization, so the members get it.
func (ex *configExec) maintenanceWindow(ctx context.Context, group uuid.UUID, w *devicegroup.Window) error {
	if w == nil {
		_, err := ex.q.DeleteMaintenanceWindow(ctx, group)
		return err
	}
	_, err := storeWindow(ctx, ex.q, ex.p.OrganizationID, group, *w, uuid.NullUUID{UUID: ex.p.ID, Valid: ex.p.ID != uuid.Nil})
	return err
}

func (ex *configExec) profile(ctx context.Context, c declarative.Change) error {
	if c.Action == declarative.ActionDelete {
		_, err := ex.q.DeletePermissionProfile(ctx, ex.id(c))
		if db.IsForeignKeyViolation(err) {
			return problem.InUse.WithDetail("the profile is still assigned; remove its assignments first")
		}
		delete(ex.st.profiles, ex.st.names[c.Key])
		return err
	}
	d := (*ex.desired.PermissionProfiles)[ex.item(c)]
	in, err := validProfile(privilege.Profile{Name: d.Name, Class: privilege.Class(d.Class), Commands: d.Commands,
		RequirePassword: d.RequirePassword, TimestampTimeoutMin: d.TimestampTimeoutMin, Lecture: privilege.Lecture(d.Lecture)})
	if err != nil {
		return err
	}
	var row pgstore.PermissionProfile
	if c.Action == declarative.ActionCreate {
		if privilege.RequiresStepUp(in) {
			if err := ex.requireAdminApproval(ctx, "may grant root"); err != nil {
				return err
			}
		}
		at, by := confirmation(ctx, privilege.RequiresStepUp(in))
		row, err = ex.q.InsertPermissionProfile(ctx, pgstore.InsertPermissionProfileParams{
			ID: uuid.Must(uuid.NewV7()), OrganizationID: ex.p.OrganizationID, Name: in.Name, Class: string(in.Class),
			Commands: in.Commands, RequirePassword: in.RequirePassword,
			TimestampTimeoutMin: int32(in.TimestampTimeoutMin), //nolint:gosec // validated 0–60
			Lecture:             string(in.Lecture), RootGrantConfirmedAt: at, RootGrantConfirmedBy: by,
		})
	} else {
		// The state was read before the plan; the decision needs the row as it is now (plan M8s decision 7j).
		cur, lockErr := ex.q.GetPermissionProfileForUpdate(ctx, ex.id(c))
		if lockErr != nil {
			return lockErr
		}
		steppedUp := profileChangeNeedsStepUp(cur, in)
		if steppedUp {
			if err := ex.requireAdminApproval(ctx, "may grant root"); err != nil {
				return err
			}
		}
		params := pgstore.UpdatePermissionProfileParams{
			ID: ex.id(c), Name: in.Name, Class: string(in.Class), Commands: in.Commands, RequirePassword: in.RequirePassword,
			TimestampTimeoutMin: int32(in.TimestampTimeoutMin), Lecture: string(in.Lecture), //nolint:gosec // validated 0–60
		}
		params.SetRootGrant, params.RootGrantConfirmedAt, params.RootGrantConfirmedBy = rootGrantChange(ctx, in, steppedUp)
		row, err = ex.q.UpdatePermissionProfile(ctx, params)
	}
	if db.IsUniqueViolation(err, "permission_profile_organization_id_name_key") {
		return problem.NameTaken.WithDetail("a permission profile with this name exists")
	}
	if err != nil {
		return err
	}
	ex.st.profiles[row.Name] = row
	return nil
}

func (ex *configExec) file(ctx context.Context, c declarative.Change) error {
	if c.Action == declarative.ActionDelete {
		_, err := ex.q.DeleteManagedFile(ctx, ex.id(c))
		return err
	}
	f := (*ex.desired.ManagedFiles)[ex.item(c)]
	next := pgstore.ManagedFile{Path: f.Path, Mode: f.Mode, Owner: f.Owner, Grp: f.Group, Content: f.Content,
		ContentEncoding: cmp.Or(f.ContentEncoding, managedconfig.EncodingText), Triggers: nonNil(f.Triggers)}
	roots, err := operatorRoots(ctx, ex.q)
	if err != nil {
		return err
	}
	tier, err := validateFile(next, roots)
	if err != nil {
		return err
	}
	sensitive := tier == policy.TierSensitive
	current := uuid.Nil
	if c.Action == declarative.ActionUpdate {
		current = ex.id(c)
		// Changing a file that was sensitive needs the same rule (ADR 0034 decision 2).
		old, err := ex.q.GetManagedFile(ctx, current)
		if err != nil {
			return err
		}
		sensitive = sensitive || (ManagedFileTier(old, roots) == policy.TierSensitive && fileChanged(old, next))
	}
	if sensitive {
		if err := ex.requireAdminApproval(ctx, "may manage files on sensitive paths"); err != nil {
			return err
		}
	}
	if err := requireBase64Slot(ctx, ex.q, current, next); err != nil {
		return err
	}
	at, by := confirmation(ctx, tier == policy.TierSensitive)
	if c.Action == declarative.ActionCreate {
		group, gerr := ex.group(f.DeviceGroup)
		if gerr != nil {
			return gerr
		}
		_, err = ex.q.InsertManagedFile(ctx, pgstore.InsertManagedFileParams{
			ID: uuid.Must(uuid.NewV7()), OrganizationID: ex.p.OrganizationID, DeviceGroupID: nullID(group), Path: next.Path,
			Mode: next.Mode, Owner: next.Owner, Grp: next.Grp, Content: next.Content, ContentEncoding: next.ContentEncoding,
			Triggers: next.Triggers, SensitiveConfirmedAt: at, SensitiveConfirmedBy: by,
		})
	} else {
		_, err = ex.q.UpdateManagedFile(ctx, pgstore.UpdateManagedFileParams{
			ID: ex.id(c), Path: next.Path, Mode: next.Mode, Owner: next.Owner, Grp: next.Grp, Content: next.Content,
			ContentEncoding: next.ContentEncoding, Triggers: next.Triggers, SetSensitive: true, SensitiveConfirmedAt: at,
			SensitiveConfirmedBy: by,
		})
	}
	if db.IsUniqueViolation(err, "") {
		return problem.AlreadyExists.WithDetail("this path is already managed in this scope")
	}
	return err
}

func (ex *configExec) unit(ctx context.Context, c declarative.Change) error {
	if c.Action == declarative.ActionDelete {
		_, err := ex.q.DeleteManagedUnit(ctx, ex.id(c))
		return err
	}
	u := (*ex.desired.ManagedUnits)[ex.item(c)]
	if err := policy.ValidateManagedUnit(u.Unit); err != nil {
		return problem.UnitNotAllowed.WithDetail(err.Error())
	}
	var err error
	if c.Action == declarative.ActionCreate {
		group, gerr := ex.group(u.DeviceGroup)
		if gerr != nil {
			return gerr
		}
		_, err = ex.q.InsertManagedUnit(ctx, pgstore.InsertManagedUnitParams{
			ID: uuid.Must(uuid.NewV7()), OrganizationID: ex.p.OrganizationID, DeviceGroupID: nullID(group), Unit: u.Unit,
			Enabled: u.Enabled, Active: u.Active,
		})
	} else {
		_, err = ex.q.UpdateManagedUnit(ctx, pgstore.UpdateManagedUnitParams{ID: ex.id(c), Unit: u.Unit, Enabled: u.Enabled, Active: u.Active})
	}
	if db.IsUniqueViolation(err, "") {
		return problem.AlreadyExists.WithDetail("this unit is already managed in this scope")
	}
	return err
}

func (ex *configExec) hold(ctx context.Context, c declarative.Change) error {
	if c.Action == declarative.ActionDelete {
		_, err := ex.q.DeletePackageHold(ctx, ex.id(c))
		return err
	}
	h := (*ex.desired.PackageHolds)[ex.item(c)]
	if err := updates.ValidateHold(h.Package, h.Version, h.Reason); err != nil {
		return problem.InvalidRequest.WithDetail(err.Error())
	}
	if c.Action == declarative.ActionUpdate {
		_, err := ex.q.UpdatePackageHold(ctx, pgstore.UpdatePackageHoldParams{ID: ex.id(c), Version: h.Version, Reason: h.Reason})
		return err
	}
	group, err := ex.group(h.DeviceGroup)
	if err != nil {
		return err
	}
	_, err = ex.q.InsertPackageHold(ctx, pgstore.InsertPackageHoldParams{
		ID: uuid.Must(uuid.NewV7()), OrganizationID: ex.p.OrganizationID, DeviceGroupID: nullID(group), Package: h.Package,
		Version: h.Version, Reason: h.Reason, CreatedBy: uuid.NullUUID{UUID: ex.p.ID, Valid: ex.p.ID != uuid.Nil},
	})
	if db.IsUniqueViolation(err, "") {
		return problem.AlreadyExists.WithDetail("this package is already held in this scope")
	}
	return err
}

// assignment creates or deletes an assignment; every field is part of its key, so there are no updates.
func (ex *configExec) assignment(ctx context.Context, c declarative.Change) error {
	if c.Action == declarative.ActionDelete {
		_, err := ex.q.DeleteProfileAssignment(ctx, ex.id(c))
		return err
	}
	a := (*ex.desired.ProfileAssignments)[ex.item(c)]
	known, ok := ex.st.profiles[a.Profile]
	if !ok {
		return problem.InvalidRequest.WithDetail("unknown permission profile " + strconv.Quote(a.Profile))
	}
	profile, err := ex.q.GetPermissionProfileForShare(ctx, known.ID)
	if err != nil {
		return err
	}
	if privilege.RequiresStepUp(profileOf(profile)) {
		if err := ex.requireAdminApproval(ctx, "may grant root"); err != nil {
			return err
		}
	}
	var subject *uuid.UUID
	switch a.Subject.Type {
	case declarative.SubjectGroup:
		id, ok := ex.st.userGroups[a.Subject.Slug]
		if !ok {
			return problem.InvalidRequest.WithDetail("unknown group " + strconv.Quote(a.Subject.Slug))
		}
		subject = &id
	case declarative.SubjectUser:
		id, ok := ex.st.users[a.Subject.Username]
		if !ok {
			return problem.InvalidRequest.WithDetail("unknown user " + strconv.Quote(a.Subject.Username))
		}
		subject = &id
	}
	subjectID := uuid.Nil
	if subject != nil {
		subjectID = *subject
	}
	if err := privilege.ValidateAssignmentSubject(privilege.SubjectType(a.Subject.Type), subjectID); err != nil {
		return problem.InvalidRequest.WithDetail(err.Error())
	}
	group, err := ex.group(a.DeviceGroup)
	if err != nil {
		return err
	}
	_, err = ex.q.InsertProfileAssignment(ctx, pgstore.InsertProfileAssignmentParams{
		ID: uuid.Must(uuid.NewV7()), OrganizationID: ex.p.OrganizationID, ProfileID: profile.ID,
		SubjectType: a.Subject.Type, SubjectID: nullID(subject), DeviceGroupID: nullID(group),
	})
	if db.IsUniqueViolation(err, "") {
		return problem.AlreadyExists.WithDetail("the profile is already assigned to this subject and scope")
	}
	return err
}

func (ex *configExec) updateSettings(ctx context.Context) error {
	if err := ex.requireAdmin("change the update settings"); err != nil {
		return err
	}
	s := ex.desired.Settings.Updates
	in := updates.Settings{
		SecurityDailyAt: s.SecurityDailyAt, RegularSchedule: s.RegularSchedule, RegularUpdatesEnabled: s.RegularUpdatesEnabled,
		MaxRandomDelayMin: s.MaxRandomDelayMin, StalenessWarningH: s.StalenessWarningH, StalenessCriticalH: s.StalenessCriticalH,
		AgentUpdatePolicy: s.AgentUpdatePolicy,
	}
	if err := in.Validate(); errors.Is(err, updates.ErrSchedule) {
		return problem.InvalidSchedule.WithDetail(err.Error())
	} else if err != nil {
		return problem.InvalidRequest.WithDetail(err.Error())
	}
	_, err := ex.q.UpsertUpdateSettings(ctx, pgstore.UpsertUpdateSettingsParams{
		OrganizationID: ex.p.OrganizationID, SecurityDailyAt: in.SecurityDailyAt, RegularSchedule: in.RegularSchedule,
		RegularUpdatesEnabled: in.RegularUpdatesEnabled,
		MaxRandomDelayMin:     int32(in.MaxRandomDelayMin),  //nolint:gosec // validated
		StalenessWarningH:     int32(in.StalenessWarningH),  //nolint:gosec // validated
		StalenessCriticalH:    int32(in.StalenessCriticalH), //nolint:gosec // validated
		AgentUpdatePolicy:     in.AgentUpdatePolicy,
		UpdatedBy:             uuid.NullUUID{UUID: ex.p.ID, Valid: ex.p.ID != uuid.Nil},
	})
	return err
}

// privacySettings replaces the privacy settings with the rule of Privacy.Update: an organization administrator.
func (ex *configExec) privacySettings(ctx context.Context) error {
	if err := ex.requireAdmin("change the privacy settings"); err != nil {
		return err
	}
	s := ex.desired.Settings.Privacy
	_, err := upsertPrivacySettings(ctx, ex.q, ex.p, PrivacySettings{
		RetiredInventoryDays: s.RetiredInventoryDays, AuditSearchRecorded: s.AuditSearchRecorded,
		InventoryViewRecorded: s.InventoryViewRecorded,
	})
	return err
}

// patchSLA replaces the patch SLA with the rule of PatchSLA.Update: an organization administrator.
func (ex *configExec) patchSLA(ctx context.Context) error {
	if err := ex.requireAdmin("change the patch SLA"); err != nil {
		return err
	}
	s := ex.desired.Settings.PatchSLA
	_, err := upsertPatchSLA(ctx, ex.q, ex.p, patchsla.SLA{
		CriticalDays: s.CriticalDays, HighDays: s.HighDays, MediumDays: s.MediumDays, LowDays: s.LowDays,
	})
	return err
}

// managedFileSettings replaces the operator roots with the rule of SetOperatorRoots: an organization administrator
// with a step-up (ADR 0034 amendment 2026-10-16).
func (ex *configExec) managedFileSettings(ctx context.Context) error {
	if err := ex.requireAdminApproval(ctx, "may change the operator roots"); err != nil {
		return err
	}
	roots, err := normalizeOperatorRoots(ex.desired.Settings.ManagedFiles.OperatorRoots)
	if err != nil {
		return err
	}
	_, err = ex.q.UpsertManagedFileSettings(ctx, pgstore.UpsertManagedFileSettingsParams{
		OrganizationID: ex.p.OrganizationID, ManagedFileOperatorRoots: roots,
		UpdatedBy: uuid.NullUUID{UUID: ex.p.ID, Valid: ex.p.Kind == principal.KindAdmin && ex.p.ID != uuid.Nil},
	})
	return err
}

// watchedUnits replaces the presence policy with the rule of WatchedUnits.Set: an organization administrator with a
// step-up.
func (ex *configExec) watchedUnits(ctx context.Context) error {
	if err := ex.requireAdminStepUp("may change the watched units"); err != nil {
		return err
	}
	next := sortedUnits(*ex.desired.Settings.WatchedUnits)
	if err := validateWatchedUnits(next); err != nil {
		return err
	}
	_, err := storeWatchedUnits(ctx, ex.q, ex.p.OrganizationID, next)
	return err
}

func (ex *configExec) loginSettings(ctx context.Context) error {
	if err := ex.requireAdmin("change the login settings"); err != nil {
		return err
	}
	in := loginsettings.Normalize(loginSettingsOf(*ex.desired.Settings.Login))
	if err := loginsettings.Validate(in); err != nil {
		return problem.InvalidRequest.WithDetail(err.Error())
	}
	cur := ex.st.doc.Settings.Login
	// The document leaves out what it cannot express yet: the login history keeps its stored state, the unlock mode
	// when the document omits it.
	row, err := ex.q.GetLoginSettings(ctx)
	if err != nil {
		return err
	}
	unlockMode := row.DiskUnlockMode
	if in.DiskUnlockMode != nil {
		unlockMode = *in.DiskUnlockMode
	}
	if cur.LocalAdminUsername != in.LocalAdminUsername {
		locked, err := ex.q.OrganizationHasActiveLocalAdmin(ctx)
		if err != nil {
			return err
		}
		if locked {
			return problem.SettingLocked.WithDetail("local_admin_username cannot change: devices have an active password for " + cur.LocalAdminUsername)
		}
	}
	_, err = ex.q.UpdateLoginSettings(ctx, pgstore.UpdateLoginSettingsParams{
		HelloEnabled: in.HelloEnabled, HelloPinMinLength: int32(in.HelloPinMinLength), //nolint:gosec // validated 6–32
		UserLockSessionAction: in.UserLockSessionAction, BreakGlassAccounts: in.BreakGlassAccounts,
		SudoersDAllowlist: in.SudoersDAllowlist, SudoLectureText: in.SudoLectureText,
		LocalAdminUsername: in.LocalAdminUsername, LocalAdminRotationDays: int32(in.LocalAdminRotationDays), //nolint:gosec // validated 1–365
		RotateAfterRevealHours: int32Ptr(in.RotateAfterRevealHours), NoticeText: in.NoticeText,
		BootPinMinLength:    int32(in.BootPinMinLength), //nolint:gosec // validated 6–32
		LoginHistoryEnabled: row.LoginHistoryEnabled, LoginHistoryDays: row.LoginHistoryDays, DiskUnlockMode: unlockMode,
	})
	return err
}

// lockedGroupIsEmpty locks the device group a change deletes (FOR UPDATE: the portal's inserts of scoped rows and
// members take FOR KEY SHARE on it and wait) and refuses the deletion with in_use while the group still has member
// devices (PDK-014) or scoped rows. The planned deletions of its items ran before, so a scoped row here was added
// after the configuration was read, and the cascade would remove it outside the plan (review 3 of PDK-008).
func (ex *configExec) lockedGroupIsEmpty(ctx context.Context, c declarative.Change) error {
	id, name := ex.id(c), strconv.Quote(ex.st.names[c.Key])
	if _, err := ex.q.LockDeviceGroup(ctx, id); err != nil {
		return notFound(err)
	}
	members, err := ex.q.CountDeviceGroupMembers(ctx, id)
	if err != nil {
		return err
	}
	if members > 0 {
		return problem.InUse.WithDetail(fmt.Sprintf("device group %s still has %d member devices; move them to other groups in the portal first", name, members))
	}
	if err := networkProfilesOfGroup(ctx, ex.q, id, name); err != nil {
		return err
	}
	scoped, err := ex.q.CountDeviceGroupScopedRows(ctx, id)
	if err != nil {
		return err
	}
	if scoped > 0 {
		return problem.InUse.WithDetail(fmt.Sprintf("device group %s has %d managed files, units, package holds, profile or software assignments that "+
			"the plan does not delete (added after the configuration was read); review the plan again", name, scoped))
	}
	return nil
}

// scopedItem is an item of a group-scoped section: its device group and where it is.
type scopedItem struct {
	group *string
	what  string // the item as an error names it
	index int    // position in the document
}

// scopedItems returns whether the scoped section is present in d and its items.
func scopedItems(d declarative.Document, section string) (bool, []scopedItem) {
	var out []scopedItem
	switch section {
	case declarative.SectionManagedFiles:
		if d.ManagedFiles == nil {
			return false, nil
		}
		for i, f := range *d.ManagedFiles {
			out = append(out, scopedItem{f.DeviceGroup, "managed file " + strconv.Quote(f.Path), i})
		}
	case declarative.SectionManagedUnits:
		if d.ManagedUnits == nil {
			return false, nil
		}
		for i, u := range *d.ManagedUnits {
			out = append(out, scopedItem{u.DeviceGroup, "managed unit " + strconv.Quote(u.Unit), i})
		}
	case declarative.SectionPackageHolds:
		if d.PackageHolds == nil {
			return false, nil
		}
		for i, h := range *d.PackageHolds {
			out = append(out, scopedItem{h.DeviceGroup, "package hold " + strconv.Quote(h.Package), i})
		}
	case declarative.SectionProfileAssignments:
		if d.ProfileAssignments == nil {
			return false, nil
		}
		for i, a := range *d.ProfileAssignments {
			out = append(out, scopedItem{a.DeviceGroup, "assignment of profile " + strconv.Quote(a.Profile), i})
		}
	case declarative.SectionSoftwareAssignments:
		if d.SoftwareAssignments == nil {
			return false, nil
		}
		for i, a := range *d.SoftwareAssignments {
			if a.Target.Type == software.TargetDeviceGroup {
				name := a.Target.Name
				out = append(out, scopedItem{&name, "software assignment of " + strconv.Quote(a.Entry), i})
			}
		}
	}
	return true, out
}

// guardGroupDeletions makes every scoped row that the deletion of a device group removes (its files, units, holds and
// assignments go with it, ON DELETE CASCADE) appear as a deletion in the plan, or refuses the whole apply (review 2 of
// PDK-008): a section the document leaves out may not hold items of a deleted group (409 in_use), and a section it
// includes may not list one (422 invalid_document), because the cascade would remove the item outside the plan. It
// checks the configuration as read; lockedGroupIsEmpty checks again under the group's lock and refuses groups that
// still have member devices, which paddock.v1 does not hold (PDK-014).
func (ex *configExec) guardGroupDeletions(plan declarative.Plan) error {
	deleted := map[string]bool{}
	for _, c := range plan.Changes {
		if c.Section == declarative.SectionDeviceGroups && c.Action == declarative.ActionDelete {
			deleted[ex.st.names[c.Key]] = true
		}
	}
	if len(deleted) == 0 {
		return nil
	}
	for _, s := range []string{declarative.SectionManagedFiles, declarative.SectionManagedUnits, declarative.SectionPackageHolds,
		declarative.SectionProfileAssignments, declarative.SectionSoftwareAssignments} {
		present, listed := scopedItems(ex.desired, s)
		if present {
			for _, it := range listed {
				if it.group != nil && deleted[*it.group] {
					return problem.InvalidDocument.WithDetail(declarative.Path(s, it.index) + ": the " + it.what +
						" belongs to device group " + strconv.Quote(*it.group) + ", which this document deletes")
				}
			}
			continue
		}
		_, current := scopedItems(ex.st.doc, s)
		for _, it := range current {
			if it.group != nil && deleted[*it.group] {
				return problem.InUse.WithDetail("/device_groups: device group " + strconv.Quote(*it.group) + " still has the " +
					it.what + "; include the " + s + " section to delete it with the group, or keep the group")
			}
		}
	}
	return nil
}
