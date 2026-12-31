package admin

import (
	"context"
	"encoding/json"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/adminapi"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/listing"
)

// deviceHandoverList is the list definition of GET /api/v1/devices/{id}/handovers (plan M20 decision 31).
var deviceHandoverList = listing.Spec{Sort: []string{"created_at"}, DefaultSort: "-created_at"}

func (h *handlers) HandOverDevice(ctx context.Context, req adminapi.HandOverDeviceRequestObject) (adminapi.HandOverDeviceResponseObject, error) {
	b := req.Body
	in := app.HandOverInput{
		NewOwnerIDs: b.NewOwnerIds, Reason: b.Reason, ConfirmHostname: b.ConfirmHostname,
		MoveLoginAssignments: b.MoveLoginAssignments == nil || *b.MoveLoginAssignments,
		RotateLocalAdmin:     b.RotateLocalAdmin == nil || *b.RotateLocalAdmin,
		RotateVPNKeys:        b.RotateVpnKeys == nil || *b.RotateVpnKeys,
	}
	row, err := h.handovers.HandOver(ctx, req.Id, in)
	if err != nil {
		return nil, err
	}
	return adminapi.HandOverDevice200JSONResponse(toDeviceHandover(row)), nil
}

func (h *handlers) SetDeviceHandoverChecklist(ctx context.Context, req adminapi.SetDeviceHandoverChecklistRequestObject) (adminapi.SetDeviceHandoverChecklistResponseObject, error) {
	row, err := h.handovers.SetChecklist(ctx, req.Id, req.HandoverId, app.HandoverChecklist{
		BootPinChanged: req.Body.BootPinChanged, PreviousUserDataHandled: req.Body.PreviousUserDataHandled,
	})
	if err != nil {
		return nil, err
	}
	return adminapi.SetDeviceHandoverChecklist200JSONResponse(toDeviceHandover(row)), nil
}

func (h *handlers) ListDeviceHandovers(ctx context.Context, req adminapi.ListDeviceHandoversRequestObject) (adminapi.ListDeviceHandoversResponseObject, error) {
	params, err := listing.Parse(deviceHandoverList, listing.Query{
		Page: req.Params.Page, PageSize: (*int)(req.Params.PageSize), Sort: (*string)(req.Params.Sort), Q: req.Params.Q,
	})
	if err != nil {
		return nil, err
	}
	res, err := h.handovers.List(ctx, req.Id, params.ListPage())
	if err != nil {
		return nil, err
	}
	items := make([]adminapi.DeviceHandover, len(res.Items))
	for i, r := range res.Items {
		items[i] = toDeviceHandover(r)
	}
	return adminapi.ListDeviceHandovers200JSONResponse(listing.NewPage(items, params, res.Count)), nil
}

func toDeviceHandover(r pgstore.DeviceHandover) adminapi.DeviceHandover {
	return adminapi.DeviceHandover{
		Id: r.ID, DeviceId: r.DeviceID, PreviousOwners: toHandoverOwners(r.PreviousOwners), NewOwners: toHandoverOwners(r.NewOwners),
		Reason: r.Reason, MovedLoginAssignments: r.MovedLoginAssignments, RotatedLocalAdmin: r.RotatedLocalAdmin, RotatedVpnKeys: r.RotatedVpnKeys,
		BootPinChanged: r.BootPinChanged, PreviousUserDataHandled: r.PreviousUserDataHandled, CreatedByName: r.CreatedByName,
		CreatedAt: r.CreatedAt.UTC(),
	}
}

func toHandoverOwners(raw []byte) []adminapi.DeviceHandoverOwner {
	var users []app.HandoverUser
	_ = json.Unmarshal(raw, &users)
	out := make([]adminapi.DeviceHandoverOwner, len(users))
	for i, u := range users {
		out[i] = adminapi.DeviceHandoverOwner{Id: u.ID, Username: u.Username}
	}
	return out
}
