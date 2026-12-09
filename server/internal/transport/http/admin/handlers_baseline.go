package admin

import (
	"context"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/problem"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/adminapi"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/listing"
)

// List definitions of the baseline endpoints (plan M21 decision 9); they match x-paddock-list.
var (
	baselineDeviceList = listing.Spec{Sort: []string{"hostname", "failing_since"}, DefaultSort: "hostname"}
	deviceBaselineList = listing.Spec{Sort: []string{"key", "severity", "failing_since"}, DefaultSort: "key"}
)

func (h *handlers) GetBaselineSettings(ctx context.Context, _ adminapi.GetBaselineSettingsRequestObject) (adminapi.GetBaselineSettingsResponseObject, error) {
	s, err := h.baseline.Get(ctx)
	if err != nil {
		return nil, err
	}
	return adminapi.GetBaselineSettings200JSONResponse(toBaselineSettings(s)), nil
}

func (h *handlers) UpdateBaselineSettings(ctx context.Context, req adminapi.UpdateBaselineSettingsRequestObject) (adminapi.UpdateBaselineSettingsResponseObject, error) {
	exceptions := make([]app.BaselineExceptionInput, len(req.Body.Exceptions))
	for i, e := range req.Body.Exceptions {
		exceptions[i] = app.BaselineExceptionInput{CheckKey: e.CheckKey, Reason: e.Reason}
	}
	s, err := h.baseline.Update(ctx, req.Body.Enabled, exceptions)
	if err != nil {
		return nil, err
	}
	return adminapi.UpdateBaselineSettings200JSONResponse(toBaselineSettings(s)), nil
}

func toBaselineSettings(s app.BaselineSettings) adminapi.BaselineSettings {
	out := adminapi.BaselineSettings{Enabled: s.Enabled, Exceptions: make([]adminapi.BaselineException, len(s.Exceptions))}
	for i, e := range s.Exceptions {
		created := e.CreatedAt.UTC()
		out.Exceptions[i] = adminapi.BaselineException{CheckKey: e.CheckKey, Reason: e.Reason, CreatedAt: &created}
	}
	if s.UpdatedAt != nil {
		updated := s.UpdatedAt.UTC()
		out.UpdatedAt = &updated
	}
	return out
}

func (h *handlers) GetBaseline(ctx context.Context, _ adminapi.GetBaselineRequestObject) (adminapi.GetBaselineResponseObject, error) {
	o, err := h.baseline.Overview(ctx)
	if err != nil {
		return nil, err
	}
	out := adminapi.Baseline{Enabled: o.Enabled, Checks: make([]adminapi.BaselineCheck, len(o.Checks))}
	for i, c := range o.Checks {
		out.Checks[i] = adminapi.BaselineCheck{Key: c.Key, Title: c.Title, Severity: adminapi.BaselineCheckSeverity(c.Severity),
			Iso: c.ISO, Cis: c.CIS, Bsi: c.BSI, Sets: c.Sets, Excepted: c.Excepted, ExceptionReason: c.ExceptionReason,
			Passing: c.Passing, Failing: c.Failing, Unanswered: c.Unanswered}
	}
	return adminapi.GetBaseline200JSONResponse(out), nil
}

func (h *handlers) ListBaselineCheckDevices(ctx context.Context, req adminapi.ListBaselineCheckDevicesRequestObject) (adminapi.ListBaselineCheckDevicesResponseObject, error) {
	params, err := listing.Parse(baselineDeviceList, listing.Query{
		Page: req.Params.Page, PageSize: (*int)(req.Params.PageSize), Sort: (*string)(req.Params.Sort), Q: req.Params.Q,
	})
	if err != nil {
		return nil, err
	}
	result := app.BaselineResultFailing
	if req.Params.Result != nil {
		if !req.Params.Result.Valid() {
			return nil, problem.InvalidRequest.WithDetail("unknown result " + string(*req.Params.Result))
		}
		result = string(*req.Params.Result)
	}
	res, err := h.baseline.CheckDevices(ctx, req.Key, result, params.ListPage())
	if err != nil {
		return nil, err
	}
	items := make([]adminapi.BaselineDevice, len(res.Items))
	for i, r := range res.Items {
		items[i] = adminapi.BaselineDevice{DeviceId: r.DeviceID, Hostname: r.Hostname, Result: adminapi.BaselineDeviceResult(result),
			FailingSince: utcPtr(r.FailingSince)}
	}
	return adminapi.ListBaselineCheckDevices200JSONResponse(listing.NewPage(items, params, res.Count)), nil
}

func (h *handlers) ListDeviceBaseline(ctx context.Context, req adminapi.ListDeviceBaselineRequestObject) (adminapi.ListDeviceBaselineResponseObject, error) {
	params, err := listing.Parse(deviceBaselineList, listing.Query{
		Page: req.Params.Page, PageSize: (*int)(req.Params.PageSize), Sort: (*string)(req.Params.Sort), Q: req.Params.Q,
	})
	if err != nil {
		return nil, err
	}
	res, err := h.baseline.DeviceResults(ctx, req.Id, params.ListPage())
	if err != nil {
		return nil, err
	}
	items := make([]adminapi.DeviceBaselineResult, len(res.Items))
	for i, r := range res.Items {
		items[i] = adminapi.DeviceBaselineResult{Key: r.Key, Title: r.Title, Severity: adminapi.DeviceBaselineResultSeverity(r.Severity),
			Result: adminapi.DeviceBaselineResultResult(r.Result), FailingSince: utcPtr(r.FailingSince)}
	}
	return adminapi.ListDeviceBaseline200JSONResponse(listing.NewPage(items, params, res.Count)), nil
}
