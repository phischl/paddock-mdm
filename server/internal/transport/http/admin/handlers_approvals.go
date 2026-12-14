package admin

import (
	"context"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/adminapi"
)

func (h *handlers) GetApprovalSettings(ctx context.Context, _ adminapi.GetApprovalSettingsRequestObject) (adminapi.GetApprovalSettingsResponseObject, error) {
	s, err := h.approvals.Get(ctx)
	if err != nil {
		return nil, err
	}
	return adminapi.GetApprovalSettings200JSONResponse(toApprovalSettings(s)), nil
}

func (h *handlers) UpdateApprovalSettings(ctx context.Context, req adminapi.UpdateApprovalSettingsRequestObject) (adminapi.UpdateApprovalSettingsResponseObject, error) {
	s, err := h.approvals.Update(ctx, req.Body.FourEyesEnabled)
	if err != nil {
		return nil, err
	}
	return adminapi.UpdateApprovalSettings200JSONResponse(toApprovalSettings(s)), nil
}

func toApprovalSettings(s app.ApprovalSettings) adminapi.ApprovalSettings {
	return adminapi.ApprovalSettings{FourEyesEnabled: s.FourEyesEnabled, UpdatedAt: utcPtr(s.UpdatedAt)}
}
