package app

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/policy"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/managedconfig"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// ManagedConfig are the use cases of managed files and systemd units (plan M2a decisions 7 and 8).
type ManagedConfig struct {
	runner *ActionRunner
	org    *db.OrgPool
}

// NewManagedConfig creates the use cases.
func NewManagedConfig(runner *ActionRunner, org *db.OrgPool) *ManagedConfig {
	return &ManagedConfig{runner: runner, org: org}
}

// Specs of the privileged managed configuration actions.
var (
	SpecManagedFileCreate = ActionSpec{Code: audit.CodeManagedFileCreated, AllowedRoles: RolesWrite}
	SpecManagedFileUpdate = ActionSpec{Code: audit.CodeManagedFileUpdated, AllowedRoles: RolesWrite}
	SpecManagedFileDelete = ActionSpec{Code: audit.CodeManagedFileDeleted, AllowedRoles: RolesWrite}
	// SpecManagedFileConfirmSensitive confirms a file on a sensitive path that predates the path tiers (ADR 0034
	// decision 7).
	SpecManagedFileConfirmSensitive = ActionSpec{Code: audit.CodeManagedFileSensitiveConfirmed, AllowedRoles: RolesAdmin, RequiresStepUp: true}
	SpecManagedUnitCreate           = ActionSpec{Code: audit.CodeManagedUnitCreated, AllowedRoles: RolesWrite}
	SpecManagedUnitUpdate           = ActionSpec{Code: audit.CodeManagedUnitUpdated, AllowedRoles: RolesWrite}
	SpecManagedUnitDelete           = ActionSpec{Code: audit.CodeManagedUnitDeleted, AllowedRoles: RolesWrite}
)

// ManagedQuery selects a page of managed files or units.
type ManagedQuery struct {
	Page    ListPage
	GroupID *uuid.UUID
}

// ListFiles returns one page of managed files.
func (m *ManagedConfig) ListFiles(ctx context.Context, query ManagedQuery) (Listed[pgstore.ManagedFile], error) {
	var out Listed[pgstore.ManagedFile]
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return out, err
	}
	err := m.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		group := nullID(query.GroupID)
		n, err := q.CountManagedFiles(ctx, pgstore.CountManagedFilesParams{QPattern: query.Page.QPattern, DeviceGroupID: group, CountLimit: countLimit})
		if err != nil {
			return fmt.Errorf("count managed files: %w", err)
		}
		out.Count = int(n)
		out.Items, err = q.ListManagedFiles(ctx, pgstore.ListManagedFilesParams{
			QPattern: query.Page.QPattern, DeviceGroupID: group, Sort: query.Page.Sort, SkipRows: query.Page.Offset, MaxRows: query.Page.Limit,
		})
		return err
	})
	return out, err
}

// GetFile returns one managed file.
func (m *ManagedConfig) GetFile(ctx context.Context, id uuid.UUID) (pgstore.ManagedFile, error) {
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return pgstore.ManagedFile{}, err
	}
	var f pgstore.ManagedFile
	err := m.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		f, err = q.GetManagedFile(ctx, id)
		return notFound(err)
	})
	return f, err
}

// FileInput are the fields of a managed file; nil keeps the current value on update (Path, Mode, Owner, Group,
// Content, ContentEncoding, Triggers) or means "organization-wide" on create (DeviceGroupID); on create a nil
// ContentEncoding is text and nil Triggers none.
type FileInput struct {
	DeviceGroupID   *uuid.UUID
	Path            *string
	Mode            *string
	Owner           *string
	Group           *string
	Content         *string
	ContentEncoding *string
	Triggers        *[]string
}

// CreateFile defines a managed file (audited: managed_file.created). A file on a sensitive path, with triggers or with
// base64 content needs an organization administrator with a step-up (ADR 0034 decision 2, ADR 0062 decision 3).
func (m *ManagedConfig) CreateFile(ctx context.Context, in FileInput, opts ...WriteOptions) (pgstore.ManagedFile, error) {
	var f pgstore.ManagedFile
	spec := SpecManagedFileCreate
	spec.Params = map[string]any{"path": deref(in.Path, ""), "device_group_id": idParam(in.DeviceGroupID)}
	err := m.runner.RunTx(ctx, ScopeOrg, spec, withStagedChangeSet(writeOptions(opts), func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		roots, err := operatorRoots(ctx, q)
		if err != nil {
			return err
		}
		next := pgstore.ManagedFile{
			Path: deref(in.Path, ""), Mode: deref(in.Mode, "0644"), Owner: deref(in.Owner, "root"),
			Grp: deref(in.Group, "root"), Content: deref(in.Content, ""),
			ContentEncoding: deref(in.ContentEncoding, managedconfig.EncodingText), Triggers: deref(in.Triggers, []string{}),
		}
		recordFile(rec, next, in.DeviceGroupID, roots)
		tier, err := validateFile(next, roots)
		if err != nil {
			return err
		}
		if tier == policy.TierSensitive {
			if err := requireSensitiveFile(ctx, q, rec); err != nil {
				return err
			}
		}
		if err := requireBase64Slot(ctx, q, uuid.Nil, next); err != nil {
			return err
		}
		if err := requireGroups(ctx, q, optionalID(in.DeviceGroupID)); err != nil {
			return err
		}
		org, err := orgOf(ctx)
		if err != nil {
			return err
		}
		at, by := confirmation(ctx, tier == policy.TierSensitive)
		f, err = q.InsertManagedFile(ctx, pgstore.InsertManagedFileParams{
			ID: uuid.Must(uuid.NewV7()), OrganizationID: org, DeviceGroupID: nullID(in.DeviceGroupID), Path: next.Path,
			Mode: next.Mode, Owner: next.Owner, Grp: next.Grp, Content: next.Content, ContentEncoding: next.ContentEncoding,
			Triggers: next.Triggers, SensitiveConfirmedAt: at, SensitiveConfirmedBy: by,
		})
		if db.IsUniqueViolation(err, "") {
			return problem.AlreadyExists.WithDetail("this path is already managed in this scope")
		}
		if err != nil {
			return err
		}
		rec.SetTarget(audit.Target{Type: "managed_file", ID: f.ID.String(), Display: f.Path})
		stateChangedFor(rec, f.OrganizationID, f.DeviceGroupID)
		return nil
	}))
	return f, err
}

// UpdateFile changes a managed file; its scope is fixed (audited: managed_file.updated). A file that is sensitive
// afterwards (path, triggers or base64 content), or a change of a file that was, needs an organization administrator
// with a step-up (ADR 0034 decision 2, ADR 0062 decision 3).
func (m *ManagedConfig) UpdateFile(ctx context.Context, id uuid.UUID, in FileInput, opts ...WriteOptions) (pgstore.ManagedFile, error) {
	var f pgstore.ManagedFile
	spec := SpecManagedFileUpdate
	spec.Target = &audit.Target{Type: "managed_file", ID: id.String()}
	err := m.runner.RunTx(ctx, ScopeOrg, spec, withStagedChangeSet(writeOptions(opts), func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		old, err := q.GetManagedFile(ctx, id)
		if err != nil {
			return notFound(err)
		}
		roots, err := operatorRoots(ctx, q)
		if err != nil {
			return err
		}
		next := old
		next.Path, next.Mode, next.Owner = deref(in.Path, old.Path), deref(in.Mode, old.Mode), deref(in.Owner, old.Owner)
		next.Grp, next.Content = deref(in.Group, old.Grp), deref(in.Content, old.Content)
		next.ContentEncoding, next.Triggers = deref(in.ContentEncoding, old.ContentEncoding), deref(in.Triggers, old.Triggers)
		rec.SetTarget(audit.Target{Type: "managed_file", ID: id.String(), Display: next.Path})
		recordFile(rec, next, groupPtr(old.DeviceGroupID), roots)
		rec.SetParam("content_changed", next.Content != old.Content)
		if next.Path != old.Path {
			rec.SetParam("old_path", old.Path)
		}
		tier, err := validateFile(next, roots)
		if err != nil {
			return err
		}
		oldTier := ManagedFileTier(old, roots)
		if tier == policy.TierSensitive || (oldTier == policy.TierSensitive && fileChanged(old, next)) {
			if err := requireSensitiveFile(ctx, q, rec); err != nil {
				return err
			}
		}
		if err := requireBase64Slot(ctx, q, id, next); err != nil {
			return err
		}
		at, by := confirmation(ctx, tier == policy.TierSensitive)
		f, err = q.UpdateManagedFile(ctx, pgstore.UpdateManagedFileParams{
			ID: id, Path: next.Path, Mode: next.Mode, Owner: next.Owner, Grp: next.Grp, Content: next.Content,
			ContentEncoding: next.ContentEncoding, Triggers: next.Triggers, SetSensitive: true, SensitiveConfirmedAt: at, SensitiveConfirmedBy: by,
		})
		if db.IsUniqueViolation(err, "") {
			return problem.AlreadyExists.WithDetail("this path is already managed in this scope")
		}
		if err != nil {
			return notFound(err)
		}
		stateChangedFor(rec, f.OrganizationID, f.DeviceGroupID)
		return nil
	}))
	return f, err
}

// DeleteFile deletes a managed file definition (audited: managed_file.deleted).
func (m *ManagedConfig) DeleteFile(ctx context.Context, id uuid.UUID, opts ...WriteOptions) error {
	spec := SpecManagedFileDelete
	spec.Target = &audit.Target{Type: "managed_file", ID: id.String()}
	return m.runner.RunTx(ctx, ScopeOrg, spec, withStagedChangeSet(writeOptions(opts), func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		old, err := q.GetManagedFile(ctx, id)
		if err != nil {
			return notFound(err)
		}
		rec.SetTarget(audit.Target{Type: "managed_file", ID: id.String(), Display: old.Path})
		rec.SetParam("path", old.Path)
		rec.SetParam("device_group_id", idParam(groupPtr(old.DeviceGroupID)))
		if _, err := q.DeleteManagedFile(ctx, id); err != nil {
			return err
		}
		stateChangedFor(rec, old.OrganizationID, old.DeviceGroupID)
		return nil
	}))
}

func recordFile(rec Recorder, f pgstore.ManagedFile, group *uuid.UUID, roots []string) {
	rec.SetParam("path", f.Path)
	rec.SetParam("device_group_id", idParam(group))
	rec.SetParam("mode", f.Mode)
	rec.SetParam("owner", f.Owner)
	rec.SetParam("group", f.Grp)
	rec.SetParam("content_encoding", f.ContentEncoding)
	rec.SetParam("triggers", f.Triggers)
	rec.SetParam("tier", string(ManagedFileTier(f, roots)))
}

// ManagedFileTier is the tier of a definition: the tier of its path under the organization's operator roots, raised to
// sensitive for a file with triggers or base64 content (ADR 0062 decision 3). A malformed path or mode is "".
func ManagedFileTier(f pgstore.ManagedFile, roots []string) policy.Tier {
	tier, err := policy.Classify(f.Path, f.Mode, roots)
	if err != nil {
		return ""
	}
	if tier == policy.TierOrdinary && (len(f.Triggers) > 0 || f.ContentEncoding == managedconfig.EncodingBase64) {
		return policy.TierSensitive
	}
	return tier
}

// requireBase64Slot refuses a definition with base64 content when the organization has MaxBase64Files others already,
// or when the decoded bytes of the others plus this one exceed MaxBase64BytesPerOrg (problem.LimitReached, plan M22
// decisions 5 and 65); id is the definition an update changes, uuid.Nil on create. Every write path that stores base64
// content calls it: create, update, declarative apply and change-set revert, and a change request through them.
func requireBase64Slot(ctx context.Context, q *pgstore.Queries, id uuid.UUID, f pgstore.ManagedFile) error {
	if f.ContentEncoding != managedconfig.EncodingBase64 {
		return nil
	}
	if err := q.LockBase64ManagedFiles(ctx); err != nil {
		return fmt.Errorf("lock base64 managed files: %w", err)
	}
	usage, err := q.Base64ManagedFileUsage(ctx, id)
	if err != nil {
		return fmt.Errorf("count base64 managed files: %w", err)
	}
	if usage.Files >= managedconfig.MaxBase64Files {
		return problem.LimitReached.WithDetail(fmt.Sprintf("an organization has at most %d managed files with base64 content", managedconfig.MaxBase64Files))
	}
	if usage.Bytes+managedconfig.Base64DecodedSize(f.Content) > managedconfig.MaxBase64BytesPerOrg {
		return problem.LimitReached.WithDetail("the managed files with base64 content of an organization decode to at most 4 MiB in total")
	}
	return nil
}

// validateFile checks a definition and returns its tier (fileTier); a denied path is problem.PathNotAllowed, invalid
// content, encoding, triggers or CA certificates problem.InvalidRequestUnprocessed (plan M22 decision 5).
func validateFile(f pgstore.ManagedFile, roots []string) (policy.Tier, error) {
	if err := policy.ValidatePath(f.Path); err != nil {
		return policy.TierDenied, problem.PathNotAllowed.WithDetail(err.Error())
	}
	// hostnamed owns these files and the device name sets them (ADR 0041 decision 6); refusing them here instead of
	// in pkg/policy keeps the release's upgrade order "server first" (ADR 0013 amendment 2026-10-16).
	if f.Path == "/etc/hostname" || f.Path == "/etc/machine-info" {
		return policy.TierDenied, problem.InvalidRequest.WithDetail("path is owned by the device name policy")
	}
	for _, err := range []error{
		policy.ValidateMode(f.Mode), policy.ValidateOwner(f.Owner), policy.ValidateOwner(f.Grp),
	} {
		if err != nil {
			return "", problem.InvalidRequest.WithDetail(err.Error())
		}
	}
	// Text content keeps its 400 of before; the rules of plan M22 decision 5 answer 422.
	if f.ContentEncoding == managedconfig.EncodingText {
		if err := managedconfig.ValidateContent(f.Content); err != nil {
			return "", problem.InvalidRequest.WithDetail(err.Error())
		}
	}
	data, err := managedconfig.ValidateEncodedContent(f.Content, f.ContentEncoding)
	if err != nil {
		return "", problem.InvalidRequestUnprocessed.WithDetail(err.Error())
	}
	if err := policy.ValidateTriggers(f.Triggers); err != nil {
		return "", problem.InvalidRequestUnprocessed.WithDetail(err.Error())
	}
	tier := ManagedFileTier(f, roots)
	if tier == "" || tier == policy.TierDenied {
		return policy.TierDenied, problem.PathNotAllowed.WithDetail(policy.ErrPathNotAllowed.Error())
	}
	if strings.HasPrefix(f.Path, policy.CARoot) {
		if err := policy.ValidateCAFile(f.Path, f.Mode, f.Owner, f.Grp); err != nil {
			return "", problem.InvalidRequestUnprocessed.WithDetail(err.Error())
		}
		if err := managedconfig.ValidateCACertificates(data); err != nil {
			return "", problem.InvalidRequestUnprocessed.WithDetail(err.Error())
		}
	}
	return tier, nil
}

// ConfirmSensitive confirms, with a step-up, a managed file on a sensitive path that existed before the path tiers
// (audited: managed_file.sensitive_confirmed); a file on another tier is 409 invalid_state.
func (m *ManagedConfig) ConfirmSensitive(ctx context.Context, id uuid.UUID) (pgstore.ManagedFile, error) {
	spec := SpecManagedFileConfirmSensitive
	spec.Target = &audit.Target{Type: "managed_file", ID: id.String()}
	var f pgstore.ManagedFile
	err := m.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		cur, err := q.GetManagedFile(ctx, id)
		if err != nil {
			return notFound(err)
		}
		roots, err := operatorRoots(ctx, q)
		if err != nil {
			return err
		}
		tier := ManagedFileTier(cur, roots)
		rec.SetTarget(audit.Target{Type: "managed_file", ID: id.String(), Display: cur.Path})
		rec.SetParam("path", cur.Path)
		rec.SetParam("device_group_id", idParam(groupPtr(cur.DeviceGroupID)))
		rec.SetParam("tier", string(tier))
		if tier != policy.TierSensitive {
			return problem.InvalidState.WithDetail("the file is not on a sensitive path")
		}
		_, by := confirmation(ctx, true)
		f, err = q.ConfirmManagedFileSensitive(ctx, pgstore.ConfirmManagedFileSensitiveParams{ID: id, ConfirmedBy: by})
		return err
	})
	return f, err
}

// fileChanged reports whether any field of a definition changes.
func fileChanged(old, next pgstore.ManagedFile) bool {
	return old.Path != next.Path || old.Mode != next.Mode || old.Owner != next.Owner || old.Grp != next.Grp ||
		old.Content != next.Content || old.ContentEncoding != next.ContentEncoding || !slices.Equal(old.Triggers, next.Triggers)
}

// requireSensitiveFile is the rule of ADR 0034 decision 2 for tier-S paths: an organization administrator with a
// fresh step-up. Any other role is problem.Forbidden (recorded as denied). An API token is refused with the step-up
// detail first, whatever its role: it can never complete the step-up (ADR 0034 decision 3), and the detail tells a
// pipeline what to do instead. After these checks the four-eyes gate applies (ADR 0061 decision 2).
func requireSensitiveFile(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
	p, ok := principal.From(ctx)
	if !ok {
		return problem.Unauthenticated
	}
	if p.APITokenID != uuid.Nil {
		return rec.RequireStepUp()
	}
	if p.Kind != principal.KindSystem && p.Role != principal.RoleOrgAdmin {
		return problem.Forbidden.WithDetail("files on sensitive paths need an organization administrator")
	}
	if err := rec.RequireStepUp(); err != nil {
		return err
	}
	return approvalGate(ctx, q, rec)
}

// ListUnits returns one page of managed units.
func (m *ManagedConfig) ListUnits(ctx context.Context, query ManagedQuery) (Listed[pgstore.ManagedUnit], error) {
	var out Listed[pgstore.ManagedUnit]
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return out, err
	}
	err := m.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		group := nullID(query.GroupID)
		n, err := q.CountManagedUnits(ctx, pgstore.CountManagedUnitsParams{QPattern: query.Page.QPattern, DeviceGroupID: group, CountLimit: countLimit})
		if err != nil {
			return fmt.Errorf("count managed units: %w", err)
		}
		out.Count = int(n)
		out.Items, err = q.ListManagedUnits(ctx, pgstore.ListManagedUnitsParams{
			QPattern: query.Page.QPattern, DeviceGroupID: group, Sort: query.Page.Sort, SkipRows: query.Page.Offset, MaxRows: query.Page.Limit,
		})
		return err
	})
	return out, err
}

// GetUnit returns one managed unit.
func (m *ManagedConfig) GetUnit(ctx context.Context, id uuid.UUID) (pgstore.ManagedUnit, error) {
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return pgstore.ManagedUnit{}, err
	}
	var u pgstore.ManagedUnit
	err := m.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		u, err = q.GetManagedUnit(ctx, id)
		return notFound(err)
	})
	return u, err
}

// UnitInput are the fields of a managed unit; nil keeps the current value on update.
type UnitInput struct {
	DeviceGroupID *uuid.UUID
	Unit          *string
	Enabled       *bool
	Active        *bool
}

// CreateUnit defines a managed systemd unit (audited: managed_unit.created).
func (m *ManagedConfig) CreateUnit(ctx context.Context, in UnitInput, opts ...WriteOptions) (pgstore.ManagedUnit, error) {
	var u pgstore.ManagedUnit
	spec := SpecManagedUnitCreate
	spec.Params = map[string]any{"unit": deref(in.Unit, ""), "device_group_id": idParam(in.DeviceGroupID)}
	err := m.runner.RunTx(ctx, ScopeOrg, spec, withStagedChangeSet(writeOptions(opts), func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		next := pgstore.ManagedUnit{Unit: deref(in.Unit, ""), Enabled: deref(in.Enabled, true), Active: deref(in.Active, true)}
		recordUnit(rec, next, in.DeviceGroupID)
		if err := policy.ValidateManagedUnit(next.Unit); err != nil {
			return problem.UnitNotAllowed.WithDetail(err.Error())
		}
		if err := requireGroups(ctx, q, optionalID(in.DeviceGroupID)); err != nil {
			return err
		}
		org, err := orgOf(ctx)
		if err != nil {
			return err
		}
		u, err = q.InsertManagedUnit(ctx, pgstore.InsertManagedUnitParams{
			ID: uuid.Must(uuid.NewV7()), OrganizationID: org, DeviceGroupID: nullID(in.DeviceGroupID), Unit: next.Unit,
			Enabled: next.Enabled, Active: next.Active,
		})
		if db.IsUniqueViolation(err, "") {
			return problem.AlreadyExists.WithDetail("this unit is already managed in this scope")
		}
		if err != nil {
			return err
		}
		rec.SetTarget(audit.Target{Type: "managed_unit", ID: u.ID.String(), Display: u.Unit})
		stateChangedFor(rec, u.OrganizationID, u.DeviceGroupID)
		return nil
	}))
	return u, err
}

// UpdateUnit changes a managed unit; its scope is fixed (audited: managed_unit.updated).
func (m *ManagedConfig) UpdateUnit(ctx context.Context, id uuid.UUID, in UnitInput, opts ...WriteOptions) (pgstore.ManagedUnit, error) {
	var u pgstore.ManagedUnit
	spec := SpecManagedUnitUpdate
	spec.Target = &audit.Target{Type: "managed_unit", ID: id.String()}
	err := m.runner.RunTx(ctx, ScopeOrg, spec, withStagedChangeSet(writeOptions(opts), func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		old, err := q.GetManagedUnit(ctx, id)
		if err != nil {
			return notFound(err)
		}
		next := pgstore.ManagedUnit{Unit: deref(in.Unit, old.Unit), Enabled: deref(in.Enabled, old.Enabled), Active: deref(in.Active, old.Active)}
		rec.SetTarget(audit.Target{Type: "managed_unit", ID: id.String(), Display: next.Unit})
		recordUnit(rec, next, groupPtr(old.DeviceGroupID))
		if next.Unit != old.Unit {
			rec.SetParam("old_unit", old.Unit)
		}
		if err := policy.ValidateManagedUnit(next.Unit); err != nil {
			return problem.UnitNotAllowed.WithDetail(err.Error())
		}
		u, err = q.UpdateManagedUnit(ctx, pgstore.UpdateManagedUnitParams{ID: id, Unit: next.Unit, Enabled: next.Enabled, Active: next.Active})
		if db.IsUniqueViolation(err, "") {
			return problem.AlreadyExists.WithDetail("this unit is already managed in this scope")
		}
		if err != nil {
			return notFound(err)
		}
		stateChangedFor(rec, u.OrganizationID, u.DeviceGroupID)
		return nil
	}))
	return u, err
}

// DeleteUnit deletes a managed unit definition (audited: managed_unit.deleted).
func (m *ManagedConfig) DeleteUnit(ctx context.Context, id uuid.UUID, opts ...WriteOptions) error {
	spec := SpecManagedUnitDelete
	spec.Target = &audit.Target{Type: "managed_unit", ID: id.String()}
	return m.runner.RunTx(ctx, ScopeOrg, spec, withStagedChangeSet(writeOptions(opts), func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		old, err := q.GetManagedUnit(ctx, id)
		if err != nil {
			return notFound(err)
		}
		rec.SetTarget(audit.Target{Type: "managed_unit", ID: id.String(), Display: old.Unit})
		rec.SetParam("unit", old.Unit)
		rec.SetParam("device_group_id", idParam(groupPtr(old.DeviceGroupID)))
		if _, err := q.DeleteManagedUnit(ctx, id); err != nil {
			return err
		}
		stateChangedFor(rec, old.OrganizationID, old.DeviceGroupID)
		return nil
	}))
}

func recordUnit(rec Recorder, u pgstore.ManagedUnit, group *uuid.UUID) {
	rec.SetParam("unit", u.Unit)
	rec.SetParam("device_group_id", idParam(group))
	rec.SetParam("enabled", u.Enabled)
	rec.SetParam("active", u.Active)
}

// stateChangedFor queues a recompile of the definition's scope: its device group or the whole organization.
func stateChangedFor(rec Recorder, org uuid.UUID, group uuid.NullUUID) {
	if group.Valid {
		rec.StateChanged(statechange.ScopeDeviceGroup, group.UUID)
		return
	}
	rec.StateChanged(statechange.ScopeOrg, org)
}

func deref[T any](v *T, def T) T {
	if v == nil {
		return def
	}
	return *v
}

// idParam is the audit form of an optional ID: the ID or nil (organization-wide).
func idParam(id *uuid.UUID) any {
	if id == nil {
		return nil
	}
	return id.String()
}
