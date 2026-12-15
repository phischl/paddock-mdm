package admin

import (
	"context"

	"github.com/phischl/paddock-mdm/pkg/policy"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/adminapi"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/listing"
)

func (h *handlers) ListManagedFiles(ctx context.Context, req adminapi.ListManagedFilesRequestObject) (adminapi.ListManagedFilesResponseObject, error) {
	params, err := listing.Parse(managedFileList, listing.Query{
		Page: req.Params.Page, PageSize: (*int)(req.Params.PageSize), Sort: (*string)(req.Params.Sort), Q: req.Params.Q,
	})
	if err != nil {
		return nil, err
	}
	res, err := h.managed.ListFiles(ctx, app.ManagedQuery{Page: params.ListPage(), GroupID: req.Params.DeviceGroupId})
	if err != nil {
		return nil, err
	}
	roots, err := h.operatorRoots(ctx)
	if err != nil {
		return nil, err
	}
	items := make([]adminapi.ManagedFile, len(res.Items))
	for i, f := range res.Items {
		items[i] = toManagedFile(f, roots)
	}
	return adminapi.ListManagedFiles200JSONResponse(listing.NewPage(items, params, res.Count)), nil
}

func (h *handlers) CreateManagedFile(ctx context.Context, req adminapi.CreateManagedFileRequestObject) (adminapi.CreateManagedFileResponseObject, error) {
	f, err := h.managed.CreateFile(ctx, newFileOf(*req.Body), rolloutOptions(req.Params.Urgent, req.Params.Reason))
	if err != nil {
		return nil, err
	}
	roots, err := h.operatorRoots(ctx)
	if err != nil {
		return nil, err
	}
	loc := "/api/v1/managed-files/" + f.ID.String()
	return adminapi.CreateManagedFile201JSONResponse{
		Body: toManagedFile(f, roots), Headers: adminapi.CreateManagedFile201ResponseHeaders{Location: &loc},
	}, nil
}

// newFileOf maps the body of createManagedFile to the use case's input, for the handler and the registry.
func newFileOf(b adminapi.ManagedFileCreate) app.FileInput {
	return app.FileInput{DeviceGroupID: b.DeviceGroupId, Path: &b.Path, Mode: b.Mode, Owner: b.Owner, Group: b.Group, Content: &b.Content,
		ContentEncoding: (*string)(b.ContentEncoding), Triggers: b.Triggers}
}

// fileUpdateOf maps the body of updateManagedFile to the use case's input, for the handler and the registry.
func fileUpdateOf(b adminapi.ManagedFileUpdate) app.FileInput {
	return app.FileInput{Path: b.Path, Mode: b.Mode, Owner: b.Owner, Group: b.Group, Content: b.Content,
		ContentEncoding: (*string)(b.ContentEncoding), Triggers: b.Triggers}
}

func (h *handlers) GetManagedFile(ctx context.Context, req adminapi.GetManagedFileRequestObject) (adminapi.GetManagedFileResponseObject, error) {
	f, err := h.managed.GetFile(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	roots, err := h.operatorRoots(ctx)
	if err != nil {
		return nil, err
	}
	return adminapi.GetManagedFile200JSONResponse(toManagedFile(f, roots)), nil
}

func (h *handlers) UpdateManagedFile(ctx context.Context, req adminapi.UpdateManagedFileRequestObject) (adminapi.UpdateManagedFileResponseObject, error) {
	f, err := h.managed.UpdateFile(ctx, req.Id, fileUpdateOf(*req.Body), rolloutOptions(req.Params.Urgent, req.Params.Reason))
	if err != nil {
		return nil, err
	}
	roots, err := h.operatorRoots(ctx)
	if err != nil {
		return nil, err
	}
	return adminapi.UpdateManagedFile200JSONResponse(toManagedFile(f, roots)), nil
}

func (h *handlers) DeleteManagedFile(ctx context.Context, req adminapi.DeleteManagedFileRequestObject) (adminapi.DeleteManagedFileResponseObject, error) {
	if err := h.managed.DeleteFile(ctx, req.Id, rolloutOptions(req.Params.Urgent, req.Params.Reason)); err != nil {
		return nil, err
	}
	return adminapi.DeleteManagedFile204Response{}, nil
}

// operatorRoots are the organization's operator roots, which the tier of every managed file of a response depends on.
func (h *handlers) operatorRoots(ctx context.Context) ([]string, error) {
	s, err := h.managed.GetManagedFileSettings(ctx)
	return s.OperatorRoots, err
}

func toManagedFile(f pgstore.ManagedFile, roots []string) adminapi.ManagedFile {
	return adminapi.ManagedFile{
		Id: f.ID, DeviceGroupId: idPtr(f.DeviceGroupID), Path: f.Path, Mode: f.Mode, Owner: f.Owner, Group: f.Grp,
		Content: f.Content, ContentEncoding: adminapi.ManagedFileContentEncoding(f.ContentEncoding), Triggers: nonNil(f.Triggers),
		Tier:                 adminapi.ManagedFileTier(fileTier(f, roots)),
		SensitiveConfirmedAt: utcPtr(f.SensitiveConfirmedAt), CreatedAt: f.CreatedAt.UTC(), UpdatedAt: f.UpdatedAt.UTC(),
	}
}

// fileTier is the tier of a stored definition (app.ManagedFileTier); a row the policy cannot classify counts as
// denied, as in the compiler.
func fileTier(f pgstore.ManagedFile, roots []string) policy.Tier {
	if tier := app.ManagedFileTier(f, roots); tier != "" {
		return tier
	}
	return policy.TierDenied
}

func (h *handlers) ListManagedUnits(ctx context.Context, req adminapi.ListManagedUnitsRequestObject) (adminapi.ListManagedUnitsResponseObject, error) {
	params, err := listing.Parse(managedUnitList, listing.Query{
		Page: req.Params.Page, PageSize: (*int)(req.Params.PageSize), Sort: (*string)(req.Params.Sort), Q: req.Params.Q,
	})
	if err != nil {
		return nil, err
	}
	res, err := h.managed.ListUnits(ctx, app.ManagedQuery{Page: params.ListPage(), GroupID: req.Params.DeviceGroupId})
	if err != nil {
		return nil, err
	}
	items := make([]adminapi.ManagedUnit, len(res.Items))
	for i, u := range res.Items {
		items[i] = toManagedUnit(u)
	}
	return adminapi.ListManagedUnits200JSONResponse(listing.NewPage(items, params, res.Count)), nil
}

func (h *handlers) CreateManagedUnit(ctx context.Context, req adminapi.CreateManagedUnitRequestObject) (adminapi.CreateManagedUnitResponseObject, error) {
	u, err := h.managed.CreateUnit(ctx, app.UnitInput{
		DeviceGroupID: req.Body.DeviceGroupId, Unit: &req.Body.Unit, Enabled: req.Body.Enabled, Active: req.Body.Active,
	}, rolloutOptions(req.Params.Urgent, req.Params.Reason))
	if err != nil {
		return nil, err
	}
	loc := "/api/v1/managed-units/" + u.ID.String()
	return adminapi.CreateManagedUnit201JSONResponse{
		Body: toManagedUnit(u), Headers: adminapi.CreateManagedUnit201ResponseHeaders{Location: &loc},
	}, nil
}

func (h *handlers) GetManagedUnit(ctx context.Context, req adminapi.GetManagedUnitRequestObject) (adminapi.GetManagedUnitResponseObject, error) {
	u, err := h.managed.GetUnit(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	return adminapi.GetManagedUnit200JSONResponse(toManagedUnit(u)), nil
}

func (h *handlers) UpdateManagedUnit(ctx context.Context, req adminapi.UpdateManagedUnitRequestObject) (adminapi.UpdateManagedUnitResponseObject, error) {
	u, err := h.managed.UpdateUnit(ctx, req.Id, app.UnitInput{Unit: req.Body.Unit, Enabled: req.Body.Enabled, Active: req.Body.Active},
		rolloutOptions(req.Params.Urgent, req.Params.Reason))
	if err != nil {
		return nil, err
	}
	return adminapi.UpdateManagedUnit200JSONResponse(toManagedUnit(u)), nil
}

func (h *handlers) DeleteManagedUnit(ctx context.Context, req adminapi.DeleteManagedUnitRequestObject) (adminapi.DeleteManagedUnitResponseObject, error) {
	if err := h.managed.DeleteUnit(ctx, req.Id, rolloutOptions(req.Params.Urgent, req.Params.Reason)); err != nil {
		return nil, err
	}
	return adminapi.DeleteManagedUnit204Response{}, nil
}

func toManagedUnit(u pgstore.ManagedUnit) adminapi.ManagedUnit {
	return adminapi.ManagedUnit{
		Id: u.ID, DeviceGroupId: idPtr(u.DeviceGroupID), Unit: u.Unit, Enabled: u.Enabled, Active: u.Active,
		CreatedAt: u.CreatedAt.UTC(), UpdatedAt: u.UpdatedAt.UTC(),
	}
}

// GetManagedFileSettings answers the operator roots of the managed files.
func (h *handlers) GetManagedFileSettings(ctx context.Context, _ adminapi.GetManagedFileSettingsRequestObject) (adminapi.GetManagedFileSettingsResponseObject, error) {
	s, err := h.managed.GetManagedFileSettings(ctx)
	if err != nil {
		return nil, err
	}
	return adminapi.GetManagedFileSettings200JSONResponse(toManagedFileSettings(s)), nil
}

// UpdateManagedFileSettings replaces the operator roots (org_admin with a step-up).
func (h *handlers) UpdateManagedFileSettings(ctx context.Context, req adminapi.UpdateManagedFileSettingsRequestObject) (adminapi.UpdateManagedFileSettingsResponseObject, error) {
	s, err := h.managed.SetOperatorRoots(ctx, req.Body.OperatorRoots)
	if err != nil {
		return nil, err
	}
	return adminapi.UpdateManagedFileSettings200JSONResponse(toManagedFileSettings(s)), nil
}

func toManagedFileSettings(s app.ManagedFileSettings) adminapi.ManagedFileSettings {
	return adminapi.ManagedFileSettings{OperatorRoots: s.OperatorRoots, UpdatedAt: utcPtr(s.UpdatedAt)}
}
