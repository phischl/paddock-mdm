package audit

import "sort"

// MaxMsgIDLen is the length limit of the RFC 5424 MSGID header field (section 6).
const MaxMsgIDLen = 32

// msgIDAliases is the fixed MSGID of every registered code longer than MaxMsgIDLen (ADR 0031 amendment 2026-11-04,
// MSGID aliases). The table is add-only: an alias never changes and is never reused, because SIEM rules match on it.
var msgIDAliases = map[Code]string{ //nolint:gosec // audit code aliases, not credentials
	CodeDeviceDiskConversionCompletedAfterCancel: "device.conversion_after_cancel",
	CodeDeviceDiskConversionNeutralizeFailed:     "device.disk_neutralize_failed",
	CodeDeviceDiskConversionUnlockRestoreFailed:  "device.unlock_restore_failed",
	CodeDeviceTamperProtectedFileChanged:         "device.tamper_file_changed",
	CodeDeviceTamperLocalAdminChanged:            "device.tamper_admin_changed",
	CodeDeviceRevocationTrustPinnedTOFU:          "device.revoke_trust_tofu",
	CodePermissionProfileRootGrantConfirmed:      "permission_profile.root_grant_ok",
	CodeOrganizationSecurityReviewRequired:       "organization.sec_review_required",
	CodeNotificationDestinationSecretRotated:     "notification.dest_secret_rotated",
	CodeDeviceGroupMaintenanceWindowChanged:      "device_group.window_changed",
	CodeDeviceGroupMaintenanceWindowRemoved:      "device_group.window_removed",
	CodeDeviceGroupRebootPolicyChanged:           "device_group.reboot_changed",
	CodeDeviceGroupRebootPolicyRemoved:           "device_group.reboot_removed",
	CodeDeviceGroupDesktopPolicyChanged:          "device_group.desktop_changed",
	CodeDeviceGroupDesktopPolicyRemoved:          "device_group.desktop_removed",
	CodeSoftwareRepositoryCredentialRotated:      "software_repository.cred_rotated",
	CodeDeviceSoftwareRequestWithdrawn:           "device.sw_request_withdrawn",
	CodeOrganizationDeletionStepCompleted:        "organization.deletion_step_done",
	CodeOrganizationDeletionStepFailed:           "organization.deletion_step_fail",
	CodePlatformOffboardedDeviceUninstalled:      "platform.offboarded_uninstalled",
	CodePlatformDeletedOrganizationAuditRead:     "platform.deleted_org_audit_read",
	CodeOrganizationAuditRetirementRequested:     "organization.audit_retire_req",
	CodeDeviceHandoverChecklistChanged:           "device.handover_checklist_chg",
	CodeDeviceTamperAgentBinaryChanged:           "device.tamper_agent_bin_changed",
	CodeOrganizationDeletionUninstallsIssued:     "organization.deletion_uninstalls",
	CodeOrganizationFourEyesDisabledByPlatform:   "organization.four_eyes_disabled",
	CodeDeviceTamperHardwareUUIDShared:           "device.tamper_hw_uuid_shared",
	CodeOrganizationProvisioningAbandoned:        "organization.provision_abandoned",
	CodeNetworkProfileKeyRotationRequested:       "network_profile.key_rotation_req",
}

// MsgID returns the RFC 5424 MSGID of c: the code itself when it fits MaxMsgIDLen, its alias otherwise.
func (c Code) MsgID() string {
	if a, ok := msgIDAliases[c]; ok {
		return a
	}
	return string(c)
}

// MsgIDAlias is one row of the alias table.
type MsgIDAlias struct {
	Code  Code
	MsgID string
}

// MsgIDAliases returns the alias table sorted by code.
func MsgIDAliases() []MsgIDAlias {
	out := make([]MsgIDAlias, 0, len(msgIDAliases))
	for c, a := range msgIDAliases {
		out = append(out, MsgIDAlias{Code: c, MsgID: a})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Code < out[j].Code })
	return out
}
