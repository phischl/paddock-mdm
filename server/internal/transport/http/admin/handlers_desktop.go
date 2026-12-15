package admin

import (
	"context"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/desktop"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/adminapi"
)

func (h *handlers) GetDesktopSettings(ctx context.Context, _ adminapi.GetDesktopSettingsRequestObject) (adminapi.GetDesktopSettingsResponseObject, error) {
	s, err := h.desktop.GetSettings(ctx)
	if err != nil {
		return nil, err
	}
	return adminapi.GetDesktopSettings200JSONResponse(toDesktopSettings(s)), nil
}

func (h *handlers) UpdateDesktopSettings(ctx context.Context, req adminapi.UpdateDesktopSettingsRequestObject) (adminapi.UpdateDesktopSettingsResponseObject, error) {
	s, err := h.desktop.UpdateSettings(ctx, desktopInput(*req.Body))
	if err != nil {
		return nil, err
	}
	return adminapi.UpdateDesktopSettings200JSONResponse(toDesktopSettings(s)), nil
}

func (h *handlers) GetDeviceGroupDesktopPolicy(ctx context.Context, req adminapi.GetDeviceGroupDesktopPolicyRequestObject) (adminapi.GetDeviceGroupDesktopPolicyResponseObject, error) {
	p, err := h.desktop.GroupPolicy(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	return adminapi.GetDeviceGroupDesktopPolicy200JSONResponse(toGroupDesktopPolicy(p)), nil
}

func (h *handlers) SetDeviceGroupDesktopPolicy(ctx context.Context, req adminapi.SetDeviceGroupDesktopPolicyRequestObject) (adminapi.SetDeviceGroupDesktopPolicyResponseObject, error) {
	p, err := h.desktop.SetGroupPolicy(ctx, req.Id, desktopInput(*req.Body))
	if err != nil {
		return nil, err
	}
	return adminapi.SetDeviceGroupDesktopPolicy200JSONResponse(toGroupDesktopPolicy(p)), nil
}

func (h *handlers) DeleteDeviceGroupDesktopPolicy(ctx context.Context, req adminapi.DeleteDeviceGroupDesktopPolicyRequestObject) (adminapi.DeleteDeviceGroupDesktopPolicyResponseObject, error) {
	if err := h.desktop.DeleteGroupPolicy(ctx, req.Id); err != nil {
		return nil, err
	}
	return adminapi.DeleteDeviceGroupDesktopPolicy204Response{}, nil
}

func desktopInput(b adminapi.DesktopSettingsInput) desktop.Settings {
	return desktop.Settings{Enabled: b.Enabled, IdleLockMinutes: b.IdleLockMinutes,
		LockOnSuspend:               deref(b.LockOnSuspend, true),
		HideLockScreenNotifications: deref(b.HideLockScreenNotifications, false),
		DisableAutomount:            deref(b.DisableAutomount, false),
		RemovableMediaReadOnly:      deref(b.RemovableMediaReadOnly, false),
		DisableLocation:             deref(b.DisableLocation, false),
		DisableTelemetry:            deref(b.DisableTelemetry, false),
		HideUserList:                deref(b.HideUserList, false)}
}

func toDesktopSettings(s app.DesktopSettings) adminapi.DesktopSettings {
	return adminapi.DesktopSettings{Enabled: s.Enabled, IdleLockMinutes: s.IdleLockMinutes,
		LockOnSuspend: s.LockOnSuspend, HideLockScreenNotifications: s.HideLockScreenNotifications,
		DisableAutomount: s.DisableAutomount, RemovableMediaReadOnly: s.RemovableMediaReadOnly,
		DisableLocation: s.DisableLocation, DisableTelemetry: s.DisableTelemetry, HideUserList: s.HideUserList,
		UpdatedAt: utcPtr(s.UpdatedAt)}
}

func toGroupDesktopPolicy(row app.GroupDesktopPolicy) adminapi.GroupDesktopPolicy {
	s := app.DesktopOf(row)
	return adminapi.GroupDesktopPolicy{DeviceGroupId: row.DeviceGroupID, Enabled: s.Enabled,
		IdleLockMinutes: s.IdleLockMinutes, LockOnSuspend: s.LockOnSuspend,
		HideLockScreenNotifications: s.HideLockScreenNotifications, DisableAutomount: s.DisableAutomount,
		RemovableMediaReadOnly: s.RemovableMediaReadOnly, DisableLocation: s.DisableLocation,
		DisableTelemetry: s.DisableTelemetry, HideUserList: s.HideUserList, UpdatedAt: row.UpdatedAt.UTC()}
}
