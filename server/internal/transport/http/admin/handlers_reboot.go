package admin

import (
	"context"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/reboot"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/adminapi"
)

func (h *handlers) GetRebootSettings(ctx context.Context, _ adminapi.GetRebootSettingsRequestObject) (adminapi.GetRebootSettingsResponseObject, error) {
	s, err := h.reboot.GetSettings(ctx)
	if err != nil {
		return nil, err
	}
	return adminapi.GetRebootSettings200JSONResponse(toRebootSettings(s)), nil
}

func (h *handlers) UpdateRebootSettings(ctx context.Context, req adminapi.UpdateRebootSettingsRequestObject) (adminapi.UpdateRebootSettingsResponseObject, error) {
	s, err := h.reboot.UpdateSettings(ctx, rebootInput(*req.Body))
	if err != nil {
		return nil, err
	}
	return adminapi.UpdateRebootSettings200JSONResponse(toRebootSettings(s)), nil
}

func (h *handlers) GetDeviceGroupRebootPolicy(ctx context.Context, req adminapi.GetDeviceGroupRebootPolicyRequestObject) (adminapi.GetDeviceGroupRebootPolicyResponseObject, error) {
	p, err := h.reboot.GroupPolicy(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	return adminapi.GetDeviceGroupRebootPolicy200JSONResponse(toGroupRebootPolicy(p)), nil
}

func (h *handlers) SetDeviceGroupRebootPolicy(ctx context.Context, req adminapi.SetDeviceGroupRebootPolicyRequestObject) (adminapi.SetDeviceGroupRebootPolicyResponseObject, error) {
	p, err := h.reboot.SetGroupPolicy(ctx, req.Id, rebootInput(*req.Body))
	if err != nil {
		return nil, err
	}
	return adminapi.SetDeviceGroupRebootPolicy200JSONResponse(toGroupRebootPolicy(p)), nil
}

func (h *handlers) DeleteDeviceGroupRebootPolicy(ctx context.Context, req adminapi.DeleteDeviceGroupRebootPolicyRequestObject) (adminapi.DeleteDeviceGroupRebootPolicyResponseObject, error) {
	if err := h.reboot.DeleteGroupPolicy(ctx, req.Id); err != nil {
		return nil, err
	}
	return adminapi.DeleteDeviceGroupRebootPolicy204Response{}, nil
}

func rebootInput(b adminapi.RebootSettingsInput) reboot.Settings {
	return reboot.Settings{Mode: string(b.Mode), NotifyAfterDays: b.NotifyAfterDays, DeadlineDays: b.DeadlineDays,
		MaxDeferrals: b.MaxDeferrals, DeferralHours: b.DeferralHours}
}

func toRebootSettings(s app.RebootSettings) adminapi.RebootSettings {
	return adminapi.RebootSettings{Mode: s.Mode, NotifyAfterDays: s.NotifyAfterDays, DeadlineDays: s.DeadlineDays,
		MaxDeferrals: s.MaxDeferrals, DeferralHours: s.DeferralHours, UpdatedAt: utcPtr(s.UpdatedAt)}
}

func toGroupRebootPolicy(row app.GroupRebootPolicy) adminapi.GroupRebootPolicy {
	s := app.RebootOf(row)
	return adminapi.GroupRebootPolicy{DeviceGroupId: row.DeviceGroupID, Mode: s.Mode, NotifyAfterDays: s.NotifyAfterDays,
		DeadlineDays: s.DeadlineDays, MaxDeferrals: s.MaxDeferrals, DeferralHours: s.DeferralHours, UpdatedAt: row.UpdatedAt.UTC()}
}
