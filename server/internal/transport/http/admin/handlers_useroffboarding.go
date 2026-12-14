package admin

import (
	"context"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/usergroup"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/adminapi"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/listing"
)

// userOffboardingList is the list definition of GET /api/v1/user-offboardings (plan M20 decision 27).
var userOffboardingList = listing.Spec{Sort: []string{"created_at"}, DefaultSort: "-created_at"}

func (h *handlers) GetUserOffboardingPlan(ctx context.Context, req adminapi.GetUserOffboardingPlanRequestObject) (adminapi.GetUserOffboardingPlanResponseObject, error) {
	p, err := h.userOffboardings.Plan(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	out := adminapi.OffboardingPlan{
		User: adminapi.OffboardingPlanUser{
			Id: p.User.ID, Username: p.User.Username, Source: adminapi.IdentitySource(p.User.Source), Locked: p.User.Locked,
		},
		ApiTokensCount: p.APITokensCount, LoginAssignmentsCount: p.LoginAssignmentsCount, OwnedDevicesCount: p.OwnedDevicesCount,
		PortalRoles: p.PortalRoles, ProfileAssignmentsCount: p.ProfileAssignmentsCount, SeenDevicesCount: p.SeenDevicesCount,
		OwnedDevices:     make([]adminapi.OffboardingPlanDevice, len(p.OwnedDevices)),
		GroupMemberships: make([]adminapi.OffboardingPlanGroup, len(p.Groups)),
		Steps:            make([]adminapi.OffboardingPlanStep, len(p.Steps)),
	}
	for i, d := range p.OwnedDevices {
		out.OwnedDevices[i] = adminapi.OffboardingPlanDevice{Id: d.ID, Hostname: d.Hostname, Status: adminapi.DeviceState(d.State)}
	}
	for i, g := range p.Groups {
		out.GroupMemberships[i] = adminapi.OffboardingPlanGroup{Id: g.ID, Name: g.Name, OwnedUpstream: g.Source == usergroup.SourceSynced}
	}
	for i, s := range p.Steps {
		out.Steps[i] = adminapi.OffboardingPlanStep{Step: adminapi.OffboardingStep(s.Step), Available: s.Available}
		if s.Reason != "" {
			out.Steps[i].Reason = &s.Reason
		}
	}
	return adminapi.GetUserOffboardingPlan200JSONResponse(out), nil
}

func (h *handlers) OffboardUser(ctx context.Context, req adminapi.OffboardUserRequestObject) (adminapi.OffboardUserResponseObject, error) {
	steps := make([]string, len(req.Body.Steps))
	for i, s := range req.Body.Steps {
		steps[i] = string(s)
	}
	rec, err := h.userOffboardings.Offboard(ctx, req.Id, app.OffboardRequest{
		Steps: steps, Reason: req.Body.Reason, ConfirmUsername: req.Body.ConfirmUsername,
	})
	if err != nil {
		return nil, err
	}
	return adminapi.OffboardUser200JSONResponse(toUserOffboarding(rec)), nil
}

func (h *handlers) RetryUserOffboarding(ctx context.Context, req adminapi.RetryUserOffboardingRequestObject) (adminapi.RetryUserOffboardingResponseObject, error) {
	rec, err := h.userOffboardings.Retry(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	return adminapi.RetryUserOffboarding200JSONResponse(toUserOffboarding(rec)), nil
}

func (h *handlers) GetUserOffboarding(ctx context.Context, req adminapi.GetUserOffboardingRequestObject) (adminapi.GetUserOffboardingResponseObject, error) {
	rec, err := h.userOffboardings.Get(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	return adminapi.GetUserOffboarding200JSONResponse(toUserOffboarding(rec)), nil
}

func (h *handlers) ListUserOffboardings(ctx context.Context, req adminapi.ListUserOffboardingsRequestObject) (adminapi.ListUserOffboardingsResponseObject, error) {
	params, err := listing.Parse(userOffboardingList, listing.Query{
		Page: req.Params.Page, PageSize: (*int)(req.Params.PageSize), Sort: (*string)(req.Params.Sort), Q: req.Params.Q,
	})
	if err != nil {
		return nil, err
	}
	states, err := listing.Enum("state", req.Params.State)
	if err != nil {
		return nil, err
	}
	res, err := h.userOffboardings.List(ctx, app.OffboardingQuery{Page: params.ListPage(), States: states})
	if err != nil {
		return nil, err
	}
	items := make([]adminapi.UserOffboarding, len(res.Items))
	for i, r := range res.Items {
		items[i] = toUserOffboarding(r)
	}
	return adminapi.ListUserOffboardings200JSONResponse(listing.NewPage(items, params, res.Count)), nil
}

// toUserOffboarding maps a record; the devices a rotation retries stay internal.
func toUserOffboarding(r app.UserOffboarding) adminapi.UserOffboarding {
	out := adminapi.UserOffboarding{
		Id: r.ID, UserId: r.UserID, Username: r.Username, Reason: r.Reason, State: adminapi.UserOffboardingState(r.State),
		RequestedByName: r.RequestedByName, CorrelationId: r.CorrelationID, CreatedAt: r.CreatedAt.UTC(),
		FinishedAt: utcPtr(r.FinishedAt), Steps: make([]adminapi.UserOffboardingStepResult, len(r.Results)),
	}
	for i, s := range r.Results {
		step := adminapi.UserOffboardingStepResult{
			Step: adminapi.OffboardingStep(s.Step), Status: adminapi.UserOffboardingStepResultStatus(s.Status), Count: s.Count,
		}
		if s.Detail != "" {
			step.Detail = &s.Detail
		}
		if s.Skipped > 0 {
			step.Skipped = &s.Skipped
		}
		out.Steps[i] = step
	}
	return out
}
