package audit

import (
	"slices"
	"sort"
)

// Code is a stable, dotted English identifier from the closed registry below.
type Code string

const (
	CodeAdminLogin             Code = "admin.login"
	CodeOrganizationCreated    Code = "organization.created"
	CodeDeviceGroupCreated     Code = "device_group.created"
	CodeDeviceGroupUpdated     Code = "device_group.updated"
	CodeDeviceGroupDeleted     Code = "device_group.deleted"
	CodeActionFinalizedUnknown Code = "action.finalized_unknown"

	CodeDeviceGroupMaintenanceWindowChanged Code = "device_group.maintenance_window_changed"
	CodeDeviceGroupMaintenanceWindowRemoved Code = "device_group.maintenance_window_removed"

	// Reboot policy (PDK-1165, ADR 0058).
	CodeSettingsRebootChanged          Code = "settings.reboot_changed"
	CodeDeviceGroupRebootPolicyChanged Code = "device_group.reboot_policy_changed"
	CodeDeviceGroupRebootPolicyRemoved Code = "device_group.reboot_policy_removed"

	// Desktop policy (PDK-1189, ADR 0062).
	CodeSettingsDesktopChanged          Code = "settings.desktop_changed"
	CodeDeviceGroupDesktopPolicyChanged Code = "device_group.desktop_policy_changed"
	CodeDeviceGroupDesktopPolicyRemoved Code = "device_group.desktop_policy_removed"

	CodeEnrollmentTokenCreated   Code = "enrollment_token.created"
	CodeEnrollmentTokenRevoked   Code = "enrollment_token.revoked"
	CodeDeviceEnrolled           Code = "device.enrolled"
	CodeDeviceApproved           Code = "device.approved"
	CodeDeviceRejected           Code = "device.rejected"
	CodeDeviceQuarantineReleased Code = "device.quarantine_released"
	CodeDeviceRetired            Code = "device.retired"
	CodeDeviceGroupsChanged      Code = "device.groups_changed"
	CodeDeviceOwnersChanged      Code = "device.owners_changed"
	CodeDeviceNameChanged        Code = "device.name_changed"
	// Hand-over (PDK-1171, ADR 0059).
	CodeDeviceHandedOver               Code = "device.handed_over"
	CodeDeviceHandoverChecklistChanged Code = "device.handover_checklist_changed"
	// Adoption (plan M11 decision 42).
	CodeDeviceEnforcementEnabled Code = "device.enforcement_enabled"
	// Uninstall (plan M8d decisions 37, 38 and 41).
	CodeDeviceUninstallRequested Code = "device.uninstall_requested"
	CodeDeviceUninstallCancelled Code = "device.uninstall_cancelled"
	CodeDeviceUninstalled        Code = "device.uninstalled"
	CodeDeviceUninstallFailed    Code = "device.uninstall_failed"
	// Offline release (plan M20 decision 37, ADR 0059 decision 3).
	CodeDeviceReleaseFileDownloaded Code = "device.release_file_downloaded"
	CodeDeviceAgentUpdateRequested  Code = "device.agent_update_requested"
	CodeDeviceCloneSuspected        Code = "device.clone_suspected"
	CodeDeviceBundleApplied         Code = "device.bundle_applied"
	CodeDeviceBundleRejected        Code = "device.bundle_rejected"
	CodeDeviceConfigDriftCorrected  Code = "device.config_drift_corrected"
	CodeDeviceAgentUpdated          Code = "device.agent_updated"
	CodeDeviceAgentUpdateFailed     Code = "device.agent_update_failed"
	CodeDeviceAgentRolledBack       Code = "device.agent_rolled_back"
	CodeDeviceAgentRollbackFailed   Code = "device.agent_rollback_failed"
	CodeDeviceAgentEventsDropped    Code = "device.agent_events_dropped"

	// In-place encryption (plan M8e decisions 7–9).
	CodeDeviceEncryptRequested        Code = "device.encrypt_requested"
	CodeDeviceEncryptCancelled        Code = "device.encrypt_cancelled"
	CodeDeviceDiskConversionPrepared  Code = "device.disk_conversion_prepared"
	CodeDeviceDiskConversionStarted   Code = "device.disk_conversion_started"
	CodeDeviceDiskConversionCompleted Code = "device.disk_conversion_completed"
	CodeDeviceDiskConversionFailed    Code = "device.disk_conversion_failed"
	CodeDeviceDiskConversionAborted   Code = "device.disk_conversion_aborted"
	// A cancelled conversion that encrypted anyway, and an abort that could not neutralize the initrds (plan M8e
	// amendment 2026-10-30).
	CodeDeviceDiskConversionCompletedAfterCancel Code = "device.disk_conversion_completed_after_cancel"
	CodeDeviceDiskConversionNeutralizeFailed     Code = "device.disk_conversion_neutralize_failed"
	// The unlock path of a converted disk could not be reinstalled (plan M8e amendment 2026-10-30, PDK-482).
	CodeDeviceDiskConversionUnlockRestoreFailed Code = "device.disk_conversion_unlock_restore_failed"

	// Supervisor package updates (plan M8d decision 33).
	CodeDeviceSupervisorUpdated      Code = "device.supervisor_updated"
	CodeDeviceSupervisorUpdateFailed Code = "device.supervisor_update_failed"
	CodeManagedFileCreated           Code = "managed_file.created"
	CodeManagedFileUpdated           Code = "managed_file.updated"
	CodeManagedFileDeleted           Code = "managed_file.deleted"
	CodeManagedUnitCreated           Code = "managed_unit.created"
	CodeManagedUnitUpdated           Code = "managed_unit.updated"
	CodeManagedUnitDeleted           Code = "managed_unit.deleted"

	CodeAgentReleaseCreated          Code = "agent_release.created"
	CodeAgentReleaseArtifactUploaded Code = "agent_release.artifact_uploaded"
	CodeAgentReleasePublished        Code = "agent_release.published"
	CodeAgentReleaseImported         Code = "agent_release.imported" // from the configured release source (ADR 0043)
	CodeAgentRolloutStarted          Code = "agent_rollout.started"
	CodeAgentRolloutAdvanced         Code = "agent_rollout.advanced"
	CodeAgentRolloutHalted           Code = "agent_rollout.halted"
	CodeAgentRolloutResumed          Code = "agent_rollout.resumed"
	CodeAgentRolloutCompleted        Code = "agent_rollout.completed"

	CodeOrganizationDomainsChanged  Code = "organization.domains_changed"
	CodeUserCreated                 Code = "user.created"
	CodeUserUpdated                 Code = "user.updated"
	CodeUserDeleted                 Code = "user.deleted"
	CodeUserLocked                  Code = "user.locked"
	CodeUserUnlocked                Code = "user.unlocked"
	CodeUserSyncedAdded             Code = "user.synced_added"
	CodeUserSyncedRemoved           Code = "user.synced_removed"
	CodeUserGroupCreated            Code = "user_group.created"
	CodeUserGroupUpdated            Code = "user_group.updated"
	CodeUserGroupDeleted            Code = "user_group.deleted"
	CodeUserGroupMemberAdded        Code = "user_group.member_added"
	CodeUserGroupMemberRemoved      Code = "user_group.member_removed"
	CodeSettingsLoginChanged        Code = "settings.login_changed"
	CodeRetentionPurged             Code = "retention.purged"
	CodeDeviceInventoryPurged       Code = "device.inventory_purged"
	CodeDeviceInventoryHostKept     Code = "device.inventory_host_kept"
	CodeDeviceLoginAssignmentChange Code = "device.login_assignment_changed"
	CodeDeviceLoginsSuspended       Code = "device.logins_suspended"
	CodeDeviceLoginsResumed         Code = "device.logins_resumed"
	CodePermissionProfileCreated    Code = "permission_profile.created"
	CodePermissionProfileUpdated    Code = "permission_profile.updated"
	CodePermissionProfileDeleted    Code = "permission_profile.deleted"
	CodeProfileAssignmentCreated    Code = "profile_assignment.created"
	CodeProfileAssignmentUpdated    Code = "profile_assignment.updated"
	CodeProfileAssignmentDeleted    Code = "profile_assignment.deleted"
	CodeDeviceBundleRenderFailed    Code = "device.bundle_render_failed"
	CodeDeviceBundleEntryOmitted    Code = "device.bundle_entry_omitted"

	// Identity and privileges reported by devices (plan M3b decision 5).
	CodeDeviceLoginApplied               Code = "device.login_applied"
	CodeDeviceLoginApplyFailed           Code = "device.login_apply_failed"
	CodeDeviceLoginNSSShield             Code = "device.login_nss_shield"
	CodeDeviceUserLockApplied            Code = "device.user_lock_applied"
	CodeDeviceLoginsSuspensionApplied    Code = "device.logins_suspension_applied"
	CodeDeviceSudoApplyFailed            Code = "device.sudo_apply_failed"
	CodeDeviceSudoUserUnresolved         Code = "device.sudo_user_unresolved"
	CodeDeviceTamperSudoGroupMember      Code = "device.tamper_sudo_group_member"
	CodeDeviceTamperSudoersDFile         Code = "device.tamper_sudoers_d_file"
	CodeDeviceTamperSudoersChanged       Code = "device.tamper_sudoers_changed"
	CodeDeviceTamperProtectedFileChanged Code = "device.tamper_protected_file_changed"

	// Managed local administrator (plan M4a decisions 17 and 18).
	CodeLocalAdminRotationRequested   Code = "local_admin.rotation_requested"
	CodeLocalAdminRevealed            Code = "local_admin.revealed"
	CodeLocalAdminRotated             Code = "local_admin.rotated"
	CodeLocalAdminRotationFailed      Code = "local_admin.rotation_failed"
	CodeLocalAdminLogin               Code = "local_admin.login"
	CodeDeviceTamperLocalAdminChanged Code = "device.tamper_local_admin_changed"

	CodeAutoinstallGenerated       Code = "autoinstall.generated"
	CodeDeviceTamperKeyslotChanged Code = "device.tamper_keyslot_changed"
	CodeDeviceHeaderEscrowRefused  Code = "device.header_escrow_refused"
	CodeDiskRecoveryKeyRevealed    Code = "disk.recovery_key_revealed"
	CodeDiskHeaderDownloaded       Code = "disk.header_downloaded"

	// Diagnostics bundle (ADR 0048, plan M12 §6.4).
	CodeDeviceDiagnosticsRequested  Code = "device.diagnostics_requested"
	CodeDeviceDiagnosticsCollected  Code = "device.diagnostics_collected"
	CodeDeviceDiagnosticsDownloaded Code = "device.diagnostics_downloaded"
	CodeDeviceDiagnosticsPurged     Code = "device.diagnostics_purged"

	CodeDeviceRevocationTrustPinnedTOFU Code = "device.revocation_trust_pinned_tofu"
	CodeRevocationRequested             Code = "revocation.requested"
	CodeRevocationApproved              Code = "revocation.approved"
	CodeRevocationRejected              Code = "revocation.rejected"
	CodeRevocationCancelled             Code = "revocation.cancelled"
	CodeRevocationIssued                Code = "revocation.issued"
	CodeRevocationIssueRefused          Code = "revocation.issue_refused"
	CodeRevocationLimitExceeded         Code = "revocation.limit_exceeded"
	CodeDeviceEscrowDestroyed           Code = "device.escrow_destroyed"
	CodeDeviceEscrowRefusedDestroyed    Code = "device.escrow_refused_destroyed"
	CodeDeviceRevocationConfirmed       Code = "device.revocation_confirmed"
	CodeDeviceRevocationRefused         Code = "device.revocation_refused"
	CodeSettingsDMSChanged              Code = "settings.dms_changed"
	CodeDevicePresumedSelfLocked        Code = "device.presumed_self_locked"
	// Inventory (plan M5a decisions 5 and 8): the mutual watch of agent and fleetd.
	CodeDeviceTamperServiceStopped  Code = "device.tamper_service_stopped"
	CodeDeviceTamperAgentNotRunning Code = "device.tamper_agent_not_running"
	// Agent binary hash policy (plan M5a amendment 2026-11-16, ADR 0056 part A).
	CodeDeviceTamperAgentBinaryChanged Code = "device.tamper_agent_binary_changed"
	// CodeDeviceTamperFleetHostClaimed: another inventory host claims a device, or its host was enrolled again (ADR 0057).
	CodeDeviceTamperFleetHostClaimed Code = "device.tamper_fleet_host_claimed"
	// CodeDeviceTamperFleetdSilent: fleetd stopped working with the inventory system while the device kept checking in
	// (plan M5a amendments 2026-11-16 c and d, ADR 0056).
	CodeDeviceTamperFleetdSilent Code = "device.tamper_fleetd_silent"
	// CodeDeviceTamperHardwareUUIDShared: another enrolled device reports the same hardware UUID and this device has not
	// named its inventory host (plan M5a amendment 2026-12-08 g).
	CodeDeviceTamperHardwareUUIDShared Code = "device.tamper_hardware_uuid_shared"
	// CodeDeviceTamperInventoryRejected: the inventory round could not store a device's inventory (PDK-1122k).
	CodeDeviceTamperInventoryRejected Code = "device.tamper_inventory_rejected"
	// CodeDeviceInventoryHostRemoved: a host the device no longer speaks from was removed from the inventory system (ADR 0057).
	CodeDeviceInventoryHostRemoved Code = "device.inventory_host_removed"
	// Update management (plan M5b decisions 1–3 and 6).
	CodeSettingsUpdatesChanged    Code = "settings.updates_changed"
	CodePackageHoldCreated        Code = "package_hold.created"
	CodePackageHoldUpdated        Code = "package_hold.updated"
	CodePackageHoldDeleted        Code = "package_hold.deleted"
	CodeDeviceInstallNowRequested Code = "device.install_now_requested"
	CodeDeviceUpdatesRun          Code = "device.updates_run"
	// Critical CVE daily summary (plan M9 decision 37).
	CodeVulnerabilityCriticalSummary Code = "vulnerability.critical_summary"
	// Staleness (plan M5b decision 10).
	CodeDeviceStaleWarning  Code = "device.stale_warning"
	CodeDeviceStaleCritical Code = "device.stale_critical"
	CodeDeviceStaleCleared  Code = "device.stale_cleared"

	CodePlatformOSVStale    Code = "platform.osv_stale"
	CodePlatformOSVImported Code = "platform.osv_imported"

	// API tokens (plan M6c decisions 4, 5 and 9).
	CodeAPITokenCreated   Code = "api_token.created"
	CodeAPITokenRevoked   Code = "api_token.revoked"
	CodeAPITokenUseDenied Code = "api_token.use_denied" //nolint:gosec // an audit code, not a credential

	// Declarative configuration (plan M6c decision 16).
	CodeConfigApplied Code = "config.applied"
	// CodeConfigReverted is the revert of a change set (plan M11 decision 21).
	CodeConfigReverted Code = "config.reverted"

	// Restore commands of paddock-server admin (plan M6c decision 21).
	CodeOrganizationRecompileRequested Code = "organization.recompile_requested"
	CodePlatformBundleSeqBumped        Code = "platform.bundle_seq_bumped"
	CodePlatformBundleSeqRaised        Code = "platform.bundle_seq_raised"
	CodePlatformBundleVersionsPruned   Code = "platform.bundle_versions_pruned"
	CodePlatformCacheRebuilt           Code = "platform.cache_rebuilt"

	// IP allow list of the administrative surfaces (plan M7a decision 14).
	CodePlatformIPAllowlistChanged  Code = "platform.ip_allowlist_changed"
	CodePlatformIPAllowlistDenied   Code = "platform.ip_allowlist_denied"
	CodePlatformIPAllowlistDisabled Code = "platform.ip_allowlist_disabled"

	// Step-up on the effective class, path tiers, revocable sessions and the escrow size bound (plan M8s §6.4).
	CodeAdminSessionsRevoked                Code = "admin.sessions_revoked"
	CodePlatformSessionsEnded               Code = "platform.sessions_ended"
	CodePermissionProfileRootGrantConfirmed Code = "permission_profile.root_grant_confirmed"
	CodeManagedFileSensitiveConfirmed       Code = "managed_file.sensitive_confirmed"
	CodeOrganizationSecurityReviewRequired  Code = "organization.security_review_required"
	CodeDeviceHeaderObjectRejected          Code = "device.header_object_rejected"
	CodeSettingsManagedFilesChanged         Code = "settings.managed_files_changed"
	CodeSettingsWatchedUnitsChanged         Code = "settings.watched_units_changed"

	// Automatic unseal of OpenBao (ADR 0035, plan M8u §6.4).
	CodePlatformAutoUnsealEnabled   Code = "platform.auto_unseal_enabled"
	CodePlatformAutoUnsealDisabled  Code = "platform.auto_unseal_disabled"
	CodePlatformOpenBaoAutoUnsealed Code = "platform.openbao_auto_unsealed"

	// Evidence integrity: event gaps, counter resets, clock drift, chain verification and role grants (plan M8b
	// decision 9).
	CodeDeviceEventGap               Code = "device.event_gap"
	CodeDeviceEventGapFilled         Code = "device.event_gap_filled"
	CodeDeviceEventSeqReset          Code = "device.event_seq_reset"
	CodeDeviceClockDrift             Code = "device.clock_drift"
	CodeDeviceClockDriftCleared      Code = "device.clock_drift_cleared"
	CodeDeviceOSReleaseChanged       Code = "device.os_release_changed"
	CodeDeviceSecretsKeyChanged      Code = "device.secrets_key_changed"
	CodeDeviceWireGuardKeyChanged    Code = "device.wireguard_key_changed"
	CodeDeviceWireGuardKeyRejected   Code = "device.wireguard_key_rejected"
	CodeDeviceVPNReinstated          Code = "device.vpn_reinstated"
	CodeAuditChainVerified           Code = "audit.chain_verified"
	CodeAuditChainVerificationFailed Code = "audit.chain_verification_failed"
	CodeAdminRoleGranted             Code = "admin.role_granted"
	CodeAdminRoleRevoked             Code = "admin.role_revoked"

	// MCP policies per organization and platform and the per-user write opt-in (ADR 0044, plan M14 §6.3).
	CodeOrganizationMCPPolicyChanged Code = "organization.mcp_policy_changed"
	CodePlatformMCPPolicyChanged     Code = "platform.mcp_policy_changed"
	CodeAdminMCPWriteEnabled         Code = "admin.mcp_write_enabled"  //nolint:gosec // an audit code, not a credential
	CodeAdminMCPWriteDisabled        Code = "admin.mcp_write_disabled" //nolint:gosec // an audit code, not a credential

	// Findings: the reaction to tamper events and attention conditions (plan M9 decision 33).
	CodeFindingAcknowledged Code = "finding.acknowledged"
	CodeFindingAssigned     Code = "finding.assigned"
	CodeFindingClosed       Code = "finding.closed"
	CodeFindingReopened     Code = "finding.reopened"

	// Notification destinations of organizations and the platform (plan M9 decisions 14–18, §6.3).
	CodeNotificationDestinationCreated       Code = "notification.destination_created"
	CodeNotificationDestinationUpdated       Code = "notification.destination_updated"
	CodeNotificationDestinationDeleted       Code = "notification.destination_deleted"
	CodeNotificationDestinationSecretRotated Code = "notification.destination_secret_rotated" //nolint:gosec // an audit code, not a credential
	CodeNotificationTestRequested            Code = "notification.test_requested"
	CodeNotificationTestSent                 Code = "notification.test_sent"
	CodeNotificationPseudonymResolved        Code = "notification.pseudonym_resolved"
	// Replay of a push destination (plan M12 decision 21, §6.4).
	CodeNotificationReplayRequested Code = "notification.replay_requested"

	// Configuration secrets (plan M22 decision 20, ADR 0063 decision 2).
	CodeConfigSecretCreated Code = "config_secret.created" //nolint:gosec // an audit code, not a credential
	CodeConfigSecretRotated Code = "config_secret.rotated" //nolint:gosec // an audit code, not a credential
	CodeConfigSecretDeleted Code = "config_secret.deleted" //nolint:gosec // an audit code, not a credential

	// Network profiles (plan M22 decision 26, ADR 0063 decision 5).
	CodeNetworkProfileCreated Code = "network_profile.created"
	CodeNetworkProfileUpdated Code = "network_profile.updated"
	CodeNetworkProfileDeleted Code = "network_profile.deleted"
	// WireGuard peers (plan M22 §3.5a, ADR 0066, PDK-1345).
	CodeNetworkProfilePeersExported        Code = "network_profile.peers_exported"
	CodeNetworkProfilePeerAdded            Code = "network_profile.peer_added"
	CodeNetworkProfilePeerRevoked          Code = "network_profile.peer_revoked"
	CodeNetworkProfilePeerReinstated       Code = "network_profile.peer_reinstated"
	CodeNetworkProfileKeyRotationRequested Code = "network_profile.key_rotation_requested"

	// Privacy settings per organization (ADR 0032 §2, plan M10 §6.4).
	CodeSettingsPrivacyChanged Code = "settings.privacy_changed"

	// Rollout settings per organization (plan M11 decisions 23 and 24).
	CodeSettingsRolloutChanged Code = "settings.rollout_changed"

	// Staged configuration rollouts (plan M11 decisions 32 and 33). config_rollout.halted is a preset event of the
	// notification rules (plan M9 §6.9): the code is frozen.
	CodeConfigRolloutAdvanced  Code = "config_rollout.advanced"
	CodeConfigRolloutHalted    Code = "config_rollout.halted"
	CodeConfigRolloutResumed   Code = "config_rollout.resumed"
	CodeConfigRolloutCompleted Code = "config_rollout.completed"
	// CodeConfigRolloutStalled is the worker's warning that a wave made no progress (architect decision A10-16).
	CodeConfigRolloutStalled Code = "config_rollout.stalled"

	// Read-access recording, coalesced per actor and window (ADR 0032 §4, plan M10 §6.4).
	CodeAuditSearched         Code = "audit.searched"
	CodeDeviceInventoryViewed Code = "device.inventory_viewed"

	CodeVulnerabilityDevicesViewed Code = "vulnerability.devices_viewed"

	// Access review report (plan M12 decision 26): the view is a read recorded once per actor and UTC day, the export
	// is always recorded.
	CodeAccessReviewViewed           Code = "access_review.viewed"
	CodeAccessReviewExported         Code = "access_review.exported"
	CodePlatformAccessReviewViewed   Code = "platform.access_review_viewed"
	CodePlatformAccessReviewExported Code = "platform.access_review_exported"

	// Evidence export (ADR 0032 §5, plan M10 §6.4).
	CodeAuditExportRequested  Code = "audit.export_requested"
	CodeAuditExportCompleted  Code = "audit.export_completed"
	CodeAuditExportDownloaded Code = "audit.export_downloaded"
	// The notifier's deliveries (plan M9 decision 22).
	CodeNotificationDelivered          Code = "notification.delivered"
	CodeNotificationDestinationStalled Code = "notification.destination_stalled"
	CodeNotificationDestinationResumed Code = "notification.destination_resumed"
	// Checkpoints and replayed batches (plan M12 decisions 20 and 21, §6.4).
	CodeNotificationReplayed       Code = "notification.replayed"
	CodeNotificationCheckpointSent Code = "notification.checkpoint_sent"

	// Software sources (plan M13a §6.3).
	CodeSoftwareSourceCreated Code = "software_source.created"
	CodeSoftwareSourceUpdated Code = "software_source.updated"
	CodeSoftwareSourceDeleted Code = "software_source.deleted"

	// Packages stored in Paddock (plan M13c decision 12, ADR 0050).
	CodeSoftwarePackageUploaded             Code = "software_package.uploaded"
	CodeSoftwarePackageDeleted              Code = "software_package.deleted"
	CodeSoftwareRepositoryCredentialRotated Code = "software_repository.credential_rotated"
	// The worker's build and the signing key of the repository (plan M13c decision 13, ADR 0050 decision 3).
	CodeSoftwareRepositoryKeyRotated  Code = "software_repository.key_rotated"
	CodeSoftwareRepositoryBuilt       Code = "software_repository.built"
	CodeSoftwareRepositoryBuildFailed Code = "software_repository.build_failed"

	// Software catalog entries and assignments (plan M13a §6.3).
	CodeSoftwareCatalogEntryCreated Code = "software_catalog_entry.created"
	CodeSoftwareCatalogEntryUpdated Code = "software_catalog_entry.updated"
	CodeSoftwareCatalogEntryDeleted Code = "software_catalog_entry.deleted"
	CodeSoftwareAssignmentCreated   Code = "software_assignment.created"
	CodeSoftwareAssignmentUpdated   Code = "software_assignment.updated"
	CodeSoftwareAssignmentDeleted   Code = "software_assignment.deleted"
	// What devices did with their software assignments (plan M13a decision 24).
	CodeDeviceSoftwareInstalled   Code = "device.software_installed"
	CodeDeviceSoftwareReinstalled Code = "device.software_reinstalled"
	CodeDeviceSoftwareRemoved     Code = "device.software_removed"
	CodeDeviceSoftwareApplyFailed Code = "device.software_apply_failed"
	// A user's self-service operation on a device (plan M13b decision 18, ADR 0049 decision 7).
	CodeDeviceSoftwareSelfService Code = "device.software_self_service"
	// Approvals for available entries (plan M13c decisions 9 and 10): a user's request reported by the device, the
	// request the worker opened from it (a notification code), the administrator's decision and the worker's expiry.
	CodeDeviceSoftwareRequested Code = "device.software_requested"
	// The device reported that a user withdrew a pending request; closed says whether the worker closed one (PDK-811b,
	// plan M19 D8).
	CodeDeviceSoftwareRequestWithdrawn Code = "device.software_request_withdrawn"
	CodeSoftwareRequestOpened          Code = "software_request.opened"
	CodeSoftwareRequestApproved        Code = "software_request.approved"
	CodeSoftwareRequestDenied          Code = "software_request.denied"
	CodeSoftwareRequestExpired         Code = "software_request.expired"

	// Reboot management events reported by a device that has a reboot section in its bundle (PDK-1168, ADR 0058).
	CodeDeviceRebootDeferred  Code = "device.reboot_deferred"
	CodeDeviceRebootPerformed Code = "device.reboot_performed"
	CodeDeviceRebootFailed    Code = "device.reboot_failed"

	// The WireGuard guard of a device took a Paddock VPN connection down and ended that series (plan M22 decisions
	// 61 and 63, ADR 0066 decision 9).
	CodeDeviceNetworkProfileDisabled Code = "device.network_profile_disabled"
	CodeDeviceNetworkProfileEnabled  Code = "device.network_profile_enabled"

	// Patch SLA and the patch compliance report (plan M13c decisions 17 and 18): the settings, the report's view and
	// export, and the worker's daily summary of findings open longer than the SLA (a notification code).
	CodeSettingsPatchSLAChanged  Code = "settings.patch_sla_changed"
	CodePatchComplianceViewed    Code = "patch_compliance.viewed"
	CodePatchComplianceExported  Code = "patch_compliance.exported"
	CodeVulnerabilitySLABreached Code = "vulnerability.sla_breached"

	// Baseline per organization (plan M21 decisions 6 and 7).
	CodeSettingsBaselineChanged Code = "settings.baseline_changed"

	// Four-eyes approval (plan M21 §6.5, ADR 0061).
	CodeSettingsApprovalsChanged               Code = "settings.approvals_changed"
	CodeOrganizationFourEyesDisabledByPlatform Code = "organization.four_eyes_disabled_by_platform"
	CodeChangeRequestRequested                 Code = "change_request.requested"
	CodeChangeRequestApproved                  Code = "change_request.approved"
	CodeChangeRequestRejected                  Code = "change_request.rejected"
	CodeChangeRequestCancelled                 Code = "change_request.cancelled"
	CodeChangeRequestExpired                   Code = "change_request.expired"
	CodeChangeRequestOutcomeUnknown            Code = "change_request.outcome_unknown"
	// The daily compliance snapshot of an organization, sealed in the audit chain (plan M21 decision 14).
	CodeComplianceSnapshotRecorded Code = "compliance.snapshot_recorded"
	CodeComplianceExported         Code = "compliance.exported"

	// The backup key (plan M15 §6.4).
	CodePlatformBackupKeyGenerated Code = "platform.backup_key_generated"
	CodePlatformBackupKeyConfirmed Code = "platform.backup_key_confirmed"
	CodePlatformBackupKeyDiscarded Code = "platform.backup_key_discarded"
	// Backup targets, schedule and runs (plan M15 §6.4).
	CodePlatformBackupTargetCreated   Code = "platform.backup_target_created"
	CodePlatformBackupTargetUpdated   Code = "platform.backup_target_updated"
	CodePlatformBackupTargetDeleted   Code = "platform.backup_target_deleted"
	CodePlatformBackupTargetTested    Code = "platform.backup_target_tested"
	CodePlatformBackupScheduleChanged Code = "platform.backup_schedule_changed"
	CodePlatformBackupRunRequested    Code = "platform.backup_run_requested"
	// Runs of the backup role (plan M15 decision 16).
	CodePlatformBackupCompleted Code = "platform.backup_completed"
	CodePlatformBackupFailed    Code = "platform.backup_failed"
	// Restore plans: approved in the portal, executed and reported by the host (plan M15 decisions 23–26).
	CodePlatformRestorePlanned   Code = "platform.restore_planned"
	CodePlatformRestoreCancelled Code = "platform.restore_cancelled"
	CodePlatformRestoreStarted   Code = "platform.restore_started"
	CodePlatformRestoreCompleted Code = "platform.restore_completed"
	CodePlatformRestoreFailed    Code = "platform.restore_failed"
	CodePlatformRestoreAbandoned Code = "platform.restore_abandoned"
	// Organization offboarding (plan M17 decision 19, ADR 0052 decision 6): all in the platform pseudo-organization
	// except audit.chain_verified.
	CodeOrganizationDeletionRequested        Code = "organization.deletion_requested"
	CodeOrganizationDeletionCancelled        Code = "organization.deletion_cancelled"
	CodeOrganizationDeletionStepCompleted    Code = "organization.deletion_step_completed"
	CodeOrganizationDeletionStepFailed       Code = "organization.deletion_step_failed"
	CodeOrganizationDeletionUninstallsIssued Code = "organization.deletion_uninstalls_issued"
	CodeOrganizationDeleted                  Code = "organization.deleted"
	CodePlatformOffboardedDeviceUninstalled  Code = "platform.offboarded_device_uninstalled"
	CodePlatformDeletedOrganizationAuditRead Code = "platform.deleted_organization_audit_read"
	CodeAuditEventAfterRetirement            Code = "audit.event_after_retirement"
	// The encrypted recovery export during the grace period (plan M17 amendment b decision 25): in the organization's
	// own log.
	CodeOrganizationRecoveryExported Code = "organization.recovery_exported"
	// The worker's request to the audit writer to close a deleting organization's log (plan M17 amendment 2026-11-15 o
	// point 1).
	CodeOrganizationAuditRetirementRequested Code = "organization.audit_retirement_requested"

	// Second-factor enrolment at sign-in (ADR 0053 decision 4 and amendment d): the worker's marks of administrators who
	// may enrol a passkey at their next sign-in.
	CodePlatformMFAEnrolMarksSeeded  Code = "platform.mfa_enrol_marks_seeded"
	CodePlatformMFAEnrolMarksCleared Code = "platform.mfa_enrol_marks_cleared"
	// An action refused because its organization is deleting or deleted (plan M17 amendment 2026-11-14 f point 1).
	CodeOrganizationInactiveDenied Code = "organization.inactive_denied"

	// Sign-in setup links (ADR 0053 decision 1): one-time links with which an account sets its password if missing and
	// a passkey. The link itself is never part of an event.
	CodeUserEnrolmentLinkCreated     Code = "user.enrolment_link_created"
	CodePlatformEnrolmentLinkCreated Code = "platform.enrolment_link_created"

	// User offboarding (plan M20 decisions 24 and 27, ADR 0059 decision 1): the workflow's own events; each step is
	// recorded by its own use case under the correlation ID of the offboarding or of its retry.
	CodeUserOffboardingStarted   Code = "user.offboarding_started"
	CodeUserOffboardingCompleted Code = "user.offboarding_completed"
	CodeUserOffboardingRetried   Code = "user.offboarding_retried"

	// An organization whose create stopped between its transactions, moved on by the worker (PDK-1340).
	CodeOrganizationProvisioningAbandoned Code = "organization.provisioning_abandoned"
)

// Definition documents one code (rendered into docs/compliance/audit-codes.md by `make gen`).
type Definition struct {
	Code        Code
	Description string
	Params      []string
	Outcomes    []Outcome
	Emitted     bool // false for registry entries that are never emitted as events
	Note        string
}

// backupTargetParams are the params of the backup target events (plan M15 §6.4): never a credential.
var backupTargetParams = []string{"target_id", "name", "type", "enabled", "host_revision"}

// restorePlanParams are the params of a restore plan's portal events, restoreStartParams those of the host's start and
// restoreRunParams those of the host's final report (plan M15 §6.4); a completed run also counts the escrowed headers
// it kept out because their device's escrow was destroyed (decisions-alpha9 item 44).
var (
	restorePlanParams      = []string{"plan_id", "kind", "source", "source_target_id", "at", "components"}
	restoreStartParams     = []string{"plan_id", "source", "source_target_id", "components"}
	restoreRunParams       = []string{"plan_id", "source", "source_target_id", "at", "components", "duration_s", "detail"}
	restoreCompletedParams = []string{"plan_id", "source", "source_target_id", "at", "components", "duration_s", "detail",
		"escrow_skipped_destroyed"}
)

// backupRunParams are the params of the run events of the backup role (plan M15 §6.4); completed_at is the run's local
// completion, which the event follows after the round's mirror (decisions-alpha9 item 79).
var backupRunParams = []string{"run_id", "kind", "label", "bytes", "duration_s", "completed_at", "targets_ok",
	"targets_failed", "error_class"}

// adminOutcomes are the outcomes of database-only administrator actions.
var adminOutcomes = []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied}

// rebootParams are the settings of a reboot policy, with the old_ values when withOld.
func rebootParams(withOld bool) []string {
	params := []string{"mode", "notify_after_days", "deadline_days", "max_deferrals", "deferral_hours"}
	if withOld {
		for _, p := range slices.Clone(params) {
			params = append(params, "old_"+p)
		}
	}
	return params
}

// desktopParams are the settings of a desktop policy, with the old_ values when withOld.
func desktopParams(withOld bool) []string {
	params := []string{"enabled", "idle_lock_minutes", "lock_on_suspend", "hide_lock_screen_notifications",
		"disable_automount", "removable_media_read_only", "disable_location", "disable_telemetry", "hide_user_list"}
	if withOld {
		for _, p := range slices.Clone(params) {
			params = append(params, "old_"+p)
		}
	}
	return params
}

// withChangeSetParams appends the params of the audit events of configuration writes that record a change set (plan
// M11 decisions 19, 26 and 31): rollout is immediate, staged or urgent, rollout_id names the rollout a staged change
// set started, urgent_reason is the reason of the urgent opt-out.
func withChangeSetParams(params []string) []string {
	for _, p := range []string{"change_set_id", "rollout", "rollout_id", "urgent_reason"} {
		if !slices.Contains(params, p) {
			params = append(params, p)
		}
	}
	return params
}

// notificationDestinationParams are the parameters of notification.destination_created and the first of
// notification.destination_updated (plan M9 §6.3).
var notificationDestinationParams = []string{
	"name", "type", "url_display", "recipient_count", "filter_mode", "codes_count", "pseudonymize_users", "include_params",
	"heartbeat_interval_s", "email_min_interval_s", "enabled",
}

// mcpPolicyParams are the parameters of organization.mcp_policy_changed and platform.mcp_policy_changed.
var mcpPolicyParams = []string{"enabled", "write_enabled", "mode", "allowed_count"}

// deviceEventParams are the parameters of audit events reported by devices (plan M2a decision 14, M2b decisions 9,
// 11, 12 and 16, M3b decision 5); each event carries the subset its type defines.
var deviceEventParams = []string{
	"event_seq", "occurred_at", "bundle_version", "reason", "resource", "version", "changed", "errors", "resource_ids",
	"from_version", "outcome", "count", "from_seq", "to_seq", "stage", "message", "username", "sessions_locked",
	"sessions_terminated", "group", "removed", "file", "quarantined_as", "sha256_before", "sha256_after",
	"generation", "service", "at", "field", "before", "after", "unit",
	"kind", "started_at", "finished_at", "upgraded", "held_back", "reboot_required", "result", "error", "volume",
	"command_id", "mode", "local_admin", "tpm", "steps",
	"conversion_id", "layout", "data_bytes", "duration_s", "init_s", "init_result", "by", "state",
	"package", "intent", "catalog_entry_id", "source",
	"user", "entry_id", "flatpak_ref", "scope", "action",
	"deferrals_used", "max_deferrals", "pending_since",
}

var registry = map[Code]Definition{
	CodeAdminLogin: {
		Code: CodeAdminLogin, Emitted: true,
		Description: "An administrator signed in to the portal or opened an MCP session, or a sign-in was rejected.",
		Params:      []string{"role", "organization_slug", "reason", "denial_reason", "previous_role", "channel", "renewal", "fallback"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied},
		Note:        "Platform administrators and rejected sign-ins without a resolvable organization are recorded in the platform pseudo-organization. previous_role is the role of the session a role switch ended (ADR 0045); absent for a plain sign-in. channel is portal or mcp; renewal is true when an MCP session was renewed with a refreshed token (ADR 0044). fallback is organization_inactive when a plain sign-in of an identity with the platform role and an organization role entered the platform role because the organization is unknown or not active (ADR 0045 amendment 2026-10-29).",
	},
	CodeOrganizationCreated: {
		Code: CodeOrganizationCreated, Emitted: true,
		Description: "A platform administrator created (or re-provisioned) an organization and its Authentik groups.",
		Params:      []string{"slug", "name", "reprovisioned"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied, OutcomeUnknown},
	},
	CodeDeviceGroupCreated: {
		Code: CodeDeviceGroupCreated, Emitted: true,
		Description: "A device group was created.",
		Params:      withChangeSetParams([]string{"name", "staleness_warning_h", "staleness_critical_h", "agent_update_policy", "disk_unlock_mode"}),
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied},
	},
	CodeDeviceGroupUpdated: {
		Code: CodeDeviceGroupUpdated, Emitted: true,
		Description: "A device group was renamed or its description changed.",
		Params: withChangeSetParams([]string{"name", "old_name", "description_changed", "staleness_warning_h", "staleness_critical_h",
			"agent_update_policy", "disk_unlock_mode"}),
		Outcomes: []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied},
	},
	CodeDeviceGroupDeleted: {
		Code: CodeDeviceGroupDeleted, Emitted: true,
		Description: "A device group was deleted.",
		Params:      withChangeSetParams([]string{"name"}),
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied},
	},
	CodeDeviceGroupMaintenanceWindowChanged: {
		Code: CodeDeviceGroupMaintenanceWindowChanged, Emitted: true,
		Description: "The maintenance window of a device group was set or changed: its devices install and remove the software of their policy only inside the union of their groups' windows, except for urgent assignments.",
		Params:      withChangeSetParams([]string{"name", "days", "start_minute", "duration_minutes", "timezone", "old_days", "old_start_minute", "old_duration_minutes", "old_timezone"}),
		Outcomes:    adminOutcomes,
		Note:        "Days are ISO weekdays (1 = Monday); start_minute counts from local midnight in the timezone. The old_ params are null when the group had no window. Failure with invalid_request for a value out of range or an unknown timezone.",
	},
	CodeDeviceGroupMaintenanceWindowRemoved: {
		Code: CodeDeviceGroupMaintenanceWindowRemoved, Emitted: true,
		Description: "The maintenance window of a device group was removed: its devices apply their software policy at the next pass unless another group of the device has a window.",
		Params:      withChangeSetParams([]string{"name", "days", "start_minute", "duration_minutes", "timezone"}),
		Outcomes:    adminOutcomes,
		Note:        "The params are the removed window. Failure with not_found when the group has no window.",
	},
	CodeSettingsRebootChanged: {
		Code: CodeSettingsRebootChanged, Emitted: true,
		Description: "An organization administrator or operator changed the reboot policy of the organization: what devices do once a restart is pending (nothing, tell the user, or restart after a deadline).",
		Params:      rebootParams(true),
		Outcomes:    adminOutcomes,
		Note:        "Mode is off, notify or enforce; the old_ params are the settings before the change (the defaults without a stored row). Failure with invalid_request for a value out of range or a deadline that is not greater than notify_after_days.",
	},
	CodeDeviceGroupRebootPolicyChanged: {
		Code: CodeDeviceGroupRebootPolicyChanged, Emitted: true,
		Description: "The reboot policy of a device group was set or changed: it replaces the organization's policy for the group's devices; a device in several groups with a policy takes the least intrusive mode and the largest value of each number.",
		Params:      append([]string{"name"}, rebootParams(true)...),
		Outcomes:    adminOutcomes,
		Note:        "The old_ params are null when the group had no policy of its own. Failure with invalid_request for a value out of range or a deadline that is not greater than notify_after_days.",
	},
	CodeDeviceGroupRebootPolicyRemoved: {
		Code: CodeDeviceGroupRebootPolicyRemoved, Emitted: true,
		Description: "The reboot policy of a device group was removed: its devices follow the organization's policy again.",
		Params:      append([]string{"name"}, rebootParams(false)...),
		Outcomes:    adminOutcomes,
		Note:        "The params are the removed policy. Failure with not_found when the group has no policy.",
	},
	CodeSettingsDesktopChanged: {
		Code: CodeSettingsDesktopChanged, Emitted: true,
		Description: "An organization administrator or operator changed the GNOME desktop policy of the organization: screen lock after idle time, lock on suspend, lock-screen notifications, removable media, location, telemetry reports and the user list of the login screen.",
		Params:      desktopParams(true),
		Outcomes:    adminOutcomes,
		Note:        "idle_lock_minutes is null when the idle lock is not managed; the old_ params are the settings before the change (the defaults without a stored row). Failure with invalid_request for an idle lock outside 1 to 60 minutes.",
	},
	CodeDeviceGroupDesktopPolicyChanged: {
		Code: CodeDeviceGroupDesktopPolicyChanged, Emitted: true,
		Description: "The desktop policy of a device group was set or changed: a device takes the strictest value of the organization's policy and the policies of its groups (the smallest idle lock, and every restriction any of them sets).",
		Params:      append([]string{"name"}, desktopParams(true)...),
		Outcomes:    adminOutcomes,
		Note:        "The old_ params are null when the group had no policy of its own. Failure with invalid_request for an idle lock outside 1 to 60 minutes.",
	},
	CodeDeviceGroupDesktopPolicyRemoved: {
		Code: CodeDeviceGroupDesktopPolicyRemoved, Emitted: true,
		Description: "The desktop policy of a device group was removed: its devices follow the organization's policy and their other groups again.",
		Params:      append([]string{"name"}, desktopParams(false)...),
		Outcomes:    adminOutcomes,
		Note:        "The params are the removed policy. Failure with not_found when the group has no policy.",
	},
	CodeEnrollmentTokenCreated: {
		Code: CodeEnrollmentTokenCreated, Emitted: true,
		Description: "An enrollment token was created. The token secret is never recorded.",
		Params:      []string{"name", "expires_at", "max_uses", "auto_approve", "device_group_id"},
		Outcomes:    adminOutcomes,
		Note:        "Failure with approval_unavailable (409) while four-eyes approval is on and the token's device group would give an enrolled device root grants: such a token cannot be requested for approval (plan M21 amendment 2026-12-09 b).",
	},
	CodeEnrollmentTokenRevoked: {
		Code: CodeEnrollmentTokenRevoked, Emitted: true,
		Description: "An enrollment token was revoked.",
		Params:      []string{"name"},
		Outcomes:    adminOutcomes,
	},
	CodeDeviceEnrolled: {
		Code: CodeDeviceEnrolled, Emitted: true,
		Description: "A device enrolled with an enrollment token (actor: the device), or its enrollment was rejected.",
		Params:      []string{"hostname", "state", "key_protection", "enrolled_with", "auto_approve_withheld", "enrollment_method", "config_mode"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "enrollment_method is autoinstall, adopted or unknown (the agent sent none) as the device asserts it; config_mode is report_only for an adopted device and enforce otherwise (plan M11 decision 40). enrolled_with is the ID of the enrollment token. auto_approve_withheld is root_grant when an auto-approve token's device would have given someone root and the device was enrolled pending instead (plan M8s decision 7g-sexies). A failure carries the rejection reason as error_code: invalid_token, token_revoked, token_expired, token_exhausted or invalid_request.",
	},
	CodeDeviceApproved: {
		Code: CodeDeviceApproved, Emitted: true,
		Description: "An administrator approved a pending device.",
		Params:      []string{"hostname", "from_state"},
		Outcomes:    adminOutcomes,
	},
	CodeDeviceRejected: {
		Code: CodeDeviceRejected, Emitted: true,
		Description: "An administrator rejected a pending device.",
		Params:      []string{"hostname", "from_state"},
		Outcomes:    adminOutcomes,
	},
	CodeDeviceQuarantineReleased: {
		Code: CodeDeviceQuarantineReleased, Emitted: true,
		Description: "An administrator released a quarantined device back to active.",
		Params:      []string{"hostname", "from_state"},
		Outcomes:    adminOutcomes,
	},
	CodeDeviceRetired: {
		Code: CodeDeviceRetired, Emitted: true,
		Description: "An administrator retired a device; its identity keys are revoked.",
		Params:      []string{"hostname", "from_state", "reason", "conversion_cancelled", "conversion_id", "conversion_phase"},
		Outcomes:    adminOutcomes,
		Note:        "reason is uninstalled when the device retired itself by reporting its removal (actor: system). conversion_cancelled (before_delivery) and conversion_id when the retirement withdrew an undelivered encrypt_disk command; conversion_cancelled (after_delivery) and conversion_id when it closed a prepared conversion or one with an abort on its way as cancelled, withdrawing a pending encrypt_disk_abort; conversion_id and conversion_phase (requested, prepared or encrypting) when it left an open in-place encryption alone.",
	},
	CodeDeviceEnforcementEnabled: {
		Code: CodeDeviceEnforcementEnabled, Emitted: true,
		Description: "An administrator confirmed with the device's hostname that an adopted device leaves report-only mode; its next bundle applies every managed resource.",
		Params:      []string{"hostname", "enrollment_method", "report_only_since"},
		Outcomes:    adminOutcomes,
		Note:        "report_only_since is when the device entered report-only mode (its enrollment). A hostname that does not match fails with invalid_request, a device that is not active and report-only with invalid_state.",
	},
	CodeDeviceUninstallRequested: {
		Code: CodeDeviceUninstallRequested, Emitted: true,
		Description: "An organization administrator asked, with a step-up, to remove Paddock from a device; mode leave keeps everything else working, mode reset also removes Himmelblau, the managed files and the managed local administrator.",
		Params:      []string{"hostname", "mode", "clear_tpm", "keep_local_admin", "reason", "command_id", "report_overdue", "delivery"},
		Note:        "delivery is online or release_file; with release_file an organization administrator can also download the signed command as a release file (device.release_file_downloaded).",
		Outcomes:    adminOutcomes,
	},
	CodeDeviceReleaseFileDownloaded: {
		Code: CodeDeviceReleaseFileDownloaded, Emitted: true,
		Description: "An organization administrator downloaded, after a step-up, the release file of an uninstall requested with delivery release_file: the signed uninstall command that root runs with paddockd unenroll --release on a device that cannot reach the server.",
		Params:      []string{"hostname", "command_id", "expires_at"},
		Note:        "Every download is recorded; a downloaded file cannot be recalled before it expires (expires_at). Failure with invalid_state when no open uninstall with delivery release_file exists or the worker has not stored its envelope yet.",
		Outcomes:    adminOutcomes,
	},
	CodeDeviceUninstallCancelled: {
		Code: CodeDeviceUninstallCancelled, Emitted: true,
		Description: "An organization administrator cancelled an uninstall before the device received it, or withdrew one whose removal report is overdue (report_overdue). A Lock or Destroy request that cancels an uninstall records no event of this code: it is recorded on revocation.requested (uninstall_cancelled).",
		Params:      []string{"hostname", "mode", "command_id", "report_overdue"},
		Outcomes:    adminOutcomes,
	},
	CodeDeviceUninstalled: {
		Code: CodeDeviceUninstalled, Emitted: true,
		Description: "The device reported that it removed Paddock and the outcome of every step (actor: the device); only the report of the open request whose command succeeded retires the device, by the next event.",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "The param outcome is completed or partial (a step failed); steps maps every step to done, skipped or failed:<message>. helper_failed: the agent could not start the removal, nothing was removed, the request ends and the device is not retired.",
	},
	CodeDeviceUninstallFailed: {
		Code: CodeDeviceUninstallFailed, Emitted: true,
		Description: "The device refused the command uninstall for a reason that cannot clear up, so the request ended without a removal and the device stays active (actor: the device); an administrator can request it again.",
		Params:      []string{"hostname", "mode", "command_id", "reason"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "reason is invalid_params (PDK-403). A refusal with conversion_pending or revocation_pending records no event: the request stays open with the reason on the device until an administrator cancels it or requests it again.",
	},
	CodeDeviceEncryptRequested: {
		Code: CodeDeviceEncryptRequested, Emitted: true,
		Description: "An organization administrator asked, with a step-up and a backup acknowledgement, to encrypt the disk of an unencrypted device in place; the device prepares itself and converts at its next restart.",
		Params:      []string{"hostname", "reason", "backup_confirmed", "command_id", "conversion_id"},
		Outcomes:    adminOutcomes,
	},
	CodeDeviceEncryptCancelled: {
		Code: CodeDeviceEncryptCancelled, Emitted: true,
		Description: "An organization administrator cancelled an in-place encryption with a step-up: the undelivered command was withdrawn, or the device was sent a signed abort that it executes only before its restart.",
		Params:      []string{"hostname", "command_id", "conversion_id", "mode"},
		Outcomes:    adminOutcomes,
		Note:        "mode is command_cancelled (the encrypt_disk command was withdrawn, the conversion is cancelled) or abort_sent (command_id is then the encrypt_disk_abort command; the conversion keeps its phase until the device answers).",
	},
	CodeDeviceDiskConversionPrepared: {
		Code: CodeDeviceDiskConversionPrepared, Emitted: true,
		Description: "The device escrowed the conversion key and built the initrd for its in-place encryption; it waits for a restart (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Params conversion_id, layout (lvm or plain), volume (the LUKS UUID the header will have) and data_bytes.",
	},
	CodeDeviceDiskConversionStarted: {
		Code: CodeDeviceDiskConversionStarted, Emitted: true,
		Description: "The device initialised LUKS2 on its root partition at the restart and encrypts the remaining data in the background (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Params conversion_id, volume, init_s and init_result (ok, <stage>:<reason> or unknown). A conversion that was failed or cancelled is adopted as encrypting; when the device has another open conversion the event is recorded and changes no conversion.",
	},
	CodeDeviceDiskConversionCompleted: {
		Code: CodeDeviceDiskConversionCompleted, Emitted: true,
		Description: "The device finished encrypting its root partition; the recovery key, the TPM unlock and the header escrow follow as for a newly installed device (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Params conversion_id, volume, data_bytes and duration_s.",
	},
	CodeDeviceDiskConversionFailed: {
		Code: CodeDeviceDiskConversionFailed, Emitted: true,
		Description: "The in-place encryption of a device failed or was skipped at the named stage; stages preflight, prepare and init leave the device unencrypted, stage resume leaves it bootable with the encryption unfinished (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Params conversion_id, stage, reason and volume.",
	},
	CodeDeviceDiskConversionAborted: {
		Code: CodeDeviceDiskConversionAborted, Emitted: true,
		Description: "The device abandoned a prepared in-place encryption before its restart on an administrator's cancel from the portal or an operator's command at the device; the disk is unchanged and the device unencrypted (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Params conversion_id and by (admin or operator).",
	},
	CodeDeviceDiskConversionCompletedAfterCancel: {
		Code: CodeDeviceDiskConversionCompletedAfterCancel, Emitted: true,
		Description: "The device initialised LUKS2 on its root partition at a restart although its in-place encryption had been cancelled (the restart came before the cleanup); the conversion is adopted as encrypting, and the escrowed recovery key opens the disk (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Recorded instead of device.disk_conversion_started when the event carries after_cancel. Params conversion_id, volume, init_s and init_result.",
	},
	CodeDeviceDiskConversionNeutralizeFailed: {
		Code: CodeDeviceDiskConversionNeutralizeFailed, Emitted: true,
		Description: "The device cancelled its in-place encryption but could not make its prepared initrds boot unencrypted; until its cleanup has rebuilt them, a restart may still encrypt the disk (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Params conversion_id and reason (boot_space_low when /boot has no room for the copy, else the error).",
	},
	CodeDeviceDiskConversionUnlockRestoreFailed: {
		Code: CodeDeviceDiskConversionUnlockRestoreFailed, Emitted: true,
		Description: "The device could not reinstall the unlock path of its converted disk into its initrds; until it succeeds, a kernel whose initrd was disarmed when the in-place encryption was cancelled cannot open the disk, so only the other kernels boot (actor: the device). The device retries; the disk state names the blocking issue.",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Params conversion_id and reason (kernel_not_buildable, no_bootable_kernel, boot_space_low, else the error). Reported once per reason and agent start.",
	},
	CodeDeviceGroupsChanged: {
		Code: CodeDeviceGroupsChanged, Emitted: true,
		Description: "The device group memberships of a device were replaced.",
		Params:      []string{"hostname", "added", "removed"},
		Outcomes:    adminOutcomes,
	},
	CodeDeviceNameChanged: {
		Code: CodeDeviceNameChanged, Emitted: true,
		Description: "An administrator set or cleared the managed name of a device; the device applies it as its hostname at its next check-in.",
		Params:      []string{"hostname", "name", "previous_name"},
		Outcomes:    adminOutcomes,
	},
	CodeDeviceAgentUpdateRequested: {
		Code: CodeDeviceAgentUpdateRequested, Emitted: true,
		Description: "An administrator asked a device to install the offered agent release at its next check-in, outside its rollout wave and regardless of the organization's update policy.",
		Params:      []string{"hostname", "version", "from_version"},
		Outcomes:    adminOutcomes,
	},
	CodeDeviceOwnersChanged: {
		Code: CodeDeviceOwnersChanged, Emitted: true,
		Description: "An administrator changed the owners of a device.",
		Params:      []string{"hostname", "added", "removed", "owners"},
		Outcomes:    adminOutcomes,
	},
	CodeDeviceHandedOver: {
		Code: CodeDeviceHandedOver, Emitted: true,
		Description: "An administrator or operator handed a device over to other people: the owners were replaced, optionally the direct login assignments of the previous owners moved to the new owners, and optionally a rotation of the local administrator password requested. Nothing on the device is deleted: the previous user's files stay on its disk.",
		Params:      []string{"hostname", "handover_id", "previous_owners", "new_owners", "move_login_assignments", "rotate_local_admin", "rotated_vpn_keys", "reason", "command_id"},
		Outcomes:    adminOutcomes,
		Note:        "previous_owners and new_owners are user names. Failure with invalid_state unless the device is active and has no open uninstall or lock or destroy request; invalid_request when confirm_hostname does not match or a new owner is unknown.",
	},
	CodeDeviceHandoverChecklistChanged: {
		Code: CodeDeviceHandoverChecklistChanged, Emitted: true,
		Description: "An administrator or operator changed the checklist of a device hand-over: whether the boot PIN was changed and whether the previous user's data was handled, both done by hand.",
		Params:      []string{"hostname", "handover_id", "boot_pin_changed", "previous_user_data_handled"},
		Outcomes:    adminOutcomes,
	},
	CodeDeviceCloneSuspected: {
		Code: CodeDeviceCloneSuspected, Emitted: true,
		Description: "The sequence numbers of a device diverged (cloned identity); the device was quarantined.",
		Params:      []string{"hostname", "reported_seq", "issued_seq", "from_state"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
	},
	CodeDeviceBundleApplied: {
		Code: CodeDeviceBundleApplied, Emitted: true,
		Description: "A device reported that it applied a bundle, with its mode enforce or report_only; the per-resource outcomes are apply status, not audit params (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeDeviceBundleRejected: {
		Code: CodeDeviceBundleRejected, Emitted: true,
		Description: "A device reported that it rejected a bundle, e.g. a failed signature check (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeDeviceConfigDriftCorrected: {
		Code: CodeDeviceConfigDriftCorrected, Emitted: true,
		Description: "A device reported that it corrected a local change of a managed resource (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeDeviceAgentUpdated: {
		Code: CodeDeviceAgentUpdated, Emitted: true,
		Description: "A device's supervisor switched to a new agent version that passed self-test and probation (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeDeviceAgentUpdateFailed: {
		Code: CodeDeviceAgentUpdateFailed, Emitted: true,
		Description: "A device's supervisor refused an agent release before switching: invalid signature, not newer than the active version, or failed self-test (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "outcome is signature_invalid (also a signed comment that does not name the version and architecture), downgrade_refused or self_test_failed. The outcome rollback_failed is recorded as device.agent_rollback_failed instead (ADR 0024); servers older than that decision recorded it here.",
	},
	CodeDeviceAgentRolledBack: {
		Code: CodeDeviceAgentRolledBack, Emitted: true,
		Description: "A device's supervisor rolled a new agent version back because it crashed or did not report healthy within its probation (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeDeviceAgentRollbackFailed: {
		Code: CodeDeviceAgentRollbackFailed, Emitted: true,
		Description: "A new agent version failed its probation on a device and the supervisor's flip back to the previous version failed; the device keeps running the new version and retries the rollback until it succeeds (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Reported as agent.update_failed with outcome rollback_failed (ADR 0024); device.agent_rolled_back follows once the rollback succeeds.",
	},
	CodeDeviceSupervisorUpdated: {
		Code: CodeDeviceSupervisorUpdated, Emitted: true,
		Description: "The device installed the supervisor package of the current release and checked in with it (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "outcome is updated.",
	},
	CodeDeviceSupervisorUpdateFailed: {
		Code: CodeDeviceSupervisorUpdateFailed, Emitted: true,
		Description: "Installing the supervisor package failed, or the supervisor was restored from its backup because the agent did not check in within 10 minutes (actor: the device). It counts toward the failure threshold of the release's rollout like a failed agent update, except the outcome rolled_back_unreachable (the agent's check-ins did not reach the server).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Reported as agent.supervisor_updated (ADR 0024); outcome is install_failed, rolled_back, or rolled_back_unreachable (the server was unreachable; the device retries the version after 24 hours, at most 3 times).",
	},
	CodeDeviceAgentEventsDropped: {
		Code: CodeDeviceAgentEventsDropped, Emitted: true,
		Description: "A device's event spool overflowed while the server was unreachable; the events from_seq..to_seq were dropped (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeDeviceLoginApplied: {
		Code: CodeDeviceLoginApplied, Emitted: true,
		Description: "A device installed or reconfigured its login component (Himmelblau) or changed its local deny list (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "changed lists what changed: package, config, deny_list.",
	},
	CodeDeviceLoginApplyFailed: {
		Code: CodeDeviceLoginApplyFailed, Emitted: true,
		Description: "A device could not apply its login configuration; the previous state stays in effect (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "stage is apt, config, restart, deny_list, pam, sessions or notice; pam means the deny-list PAM profile is not in place (`dpkg-reconfigure paddock-agent` restores it); reason timeout marks an apt-get or dpkg run killed after 15 minutes.",
	},
	CodeDeviceLoginNSSShield: {
		Code: CodeDeviceLoginNSSShield, Emitted: true,
		Description: "A device held its login daemon (himmelblaud) stopped around one of the agent's package installations, so that packages can create local system users, and started it again; new logins and screen unlocks waited meanwhile (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "PDK-983: action is the package transaction (apt-get install, dpkg -i, …), duration_s how long the daemon was stopped, outcome restored, max_hold (started while the transaction still ran), recovered (the agent ended during the hold and finished it at its next start), restore_failed (a systemd timer retries) or hold_failed (the transaction ran with the daemon running); error says why.",
	},
	CodeDeviceUserLockApplied: {
		Code: CodeDeviceUserLockApplied, Emitted: true,
		Description: "A device blocked a newly locked user locally (login, offline login, screen unlock) and locked or terminated the user's sessions (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeDeviceLoginsSuspensionApplied: {
		Code: CodeDeviceLoginsSuspensionApplied, Emitted: true,
		Description: "A device applied a login suspension: directory logins are refused and directory users' sessions were terminated (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeDeviceSudoApplyFailed: {
		Code: CodeDeviceSudoApplyFailed, Emitted: true,
		Description: "A device could not apply a user's sudo rights, or its sudo configuration failed the check; the previous state was kept or restored (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "username is empty when the sudo configuration as a whole is affected, e.g. /etc/sudoers lost its includedir.",
	},
	CodeDeviceSudoUserUnresolved: {
		Code: CodeDeviceSudoUserUnresolved, Emitted: true,
		Description: "A user with sudo rights is not known on a device yet (never logged in there); the rights take effect after the first login (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeDeviceTamperSudoGroupMember: {
		Code: CodeDeviceTamperSudoGroupMember, Emitted: true,
		Description: "A device found a member of a privileged local group (sudo, admin, wheel) that is not a break-glass account and removed it, or kept it because no break-glass account is a member of that group (reason last_admin) (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeDeviceTamperSudoersDFile: {
		Code: CodeDeviceTamperSudoersDFile, Emitted: true,
		Description: "A device moved an unexpected file in /etc/sudoers.d to its quarantine directory (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeDeviceTamperSudoersChanged: {
		Code: CodeDeviceTamperSudoersChanged, Emitted: true,
		Description: "A device found /etc/sudoers changed since it last recorded it; the agent reports but does not rewrite it (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeDeviceTamperProtectedFileChanged: {
		Code: CodeDeviceTamperProtectedFileChanged, Emitted: true,
		Description: "A device found a protected file changed that the agent does not restore itself, e.g. its PAM configuration or one " +
			"of Paddock's own components (actor: the device). reason check_suspended: the agent could not check its own components " +
			"for longer than a fixed bound, and file names the path that blocks the check. reason baseline_reset: the agent's " +
			"baseline of its own components was corrupt or missing and was recorded anew, and file names the baseline file. " +
			"reason update_result_unstaged: an update result named no release the agent staged, the agent kept its baseline " +
			"of its slots, and file names the update result. reason key_file_insecure: a private key file of the device was a " +
			"symlink, belonged to another user or was readable by others, and file names it; the agent repaired a loose mode. " +
			"It does not use an encryption key that is a symlink or belongs to another user; the signing key is reported and stays in use.",
		Params:   deviceEventParams,
		Outcomes: []Outcome{OutcomeSuccess},
	},
	CodeManagedFileCreated: {
		Code: CodeManagedFileCreated, Emitted: true,
		Description: "A managed file was defined for the organization or a device group.",
		Params:      withChangeSetParams([]string{"path", "device_group_id", "mode", "owner", "group", "tier", "content_encoding", "triggers"}),
		Outcomes:    adminOutcomes,
	},
	CodeManagedFileUpdated: {
		Code: CodeManagedFileUpdated, Emitted: true,
		Description: "A managed file definition was changed.",
		Params:      withChangeSetParams([]string{"path", "device_group_id", "mode", "owner", "group", "tier", "content_changed", "old_path", "content_encoding", "triggers"}),
		Outcomes:    adminOutcomes,
	},
	CodeManagedFileDeleted: {
		Code: CodeManagedFileDeleted, Emitted: true,
		Description: "A managed file definition was deleted.",
		Params:      withChangeSetParams([]string{"path", "device_group_id"}),
		Outcomes:    adminOutcomes,
	},
	CodeManagedUnitCreated: {
		Code: CodeManagedUnitCreated, Emitted: true,
		Description: "A managed systemd unit was defined for the organization or a device group.",
		Params:      withChangeSetParams([]string{"unit", "device_group_id", "enabled", "active"}),
		Outcomes:    adminOutcomes,
	},
	CodeManagedUnitUpdated: {
		Code: CodeManagedUnitUpdated, Emitted: true,
		Description: "A managed systemd unit definition was changed.",
		Params:      withChangeSetParams([]string{"unit", "device_group_id", "enabled", "active", "old_unit"}),
		Outcomes:    adminOutcomes,
	},
	CodeManagedUnitDeleted: {
		Code: CodeManagedUnitDeleted, Emitted: true,
		Description: "A managed systemd unit definition was deleted.",
		Params:      withChangeSetParams([]string{"unit", "device_group_id"}),
		Outcomes:    adminOutcomes,
	},
	CodeAgentReleaseCreated: {
		Code: CodeAgentReleaseCreated, Emitted: true,
		Description: "A platform administrator created an agent release (draft).",
		Params:      []string{"version"},
		Outcomes:    adminOutcomes,
	},
	CodeAgentReleaseArtifactUploaded: {
		Code: CodeAgentReleaseArtifactUploaded, Emitted: true,
		Description: "A platform administrator uploaded the signed agent binary or a signed Debian package of a release for one architecture; the server verified its signature with the release public key.",
		Params:      []string{"version", "arch", "sha256", "size", "kind", "name", "package_version"},
		Outcomes:    adminOutcomes,
		Note:        "kind is binary (paddockd) or deb (a Debian package, with name paddock-agent, paddock-supervisor, paddock-revoke or fleet-osquery); package_version is the fleetd version of fleet-osquery; events before M4b have no kind.",
	},
	CodeAgentReleasePublished: {
		Code: CodeAgentReleasePublished, Emitted: true,
		Description: "A platform administrator published an agent release; it can now be rolled out.",
		Params:      []string{"version", "arches", "mismatched_objects"},
		Note:        "mismatched_objects lists the object keys of stored release files that do not match their recorded checksums; it is set on a failed publish refused for that reason (PDK-496).",
		Outcomes:    adminOutcomes,
	},
	CodeAgentReleaseImported: {
		Code: CodeAgentReleaseImported, Emitted: true,
		Description: "A platform administrator imported an agent release from the configured release source (GitHub); every file was verified with the release public key before anything was stored.",
		Params:      []string{"source", "source_url", "version", "newest_stored", "files"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with step_up_required without a fresh step-up, release_source_disabled while the source is off, forbidden for a non-platform principal. The created, uploaded and published events of the release are recorded as well, by the same actor. No token or credential is recorded. Platform pseudo-organization.",
	},
	CodeAgentRolloutStarted: {
		Code: CodeAgentRolloutStarted, Emitted: true,
		Description: "A platform administrator started the staged rollout of an agent release.",
		Params:      []string{"version", "waves", "min_wave_minutes", "failure_threshold_percent", "failure_threshold_min"},
		Outcomes:    adminOutcomes,
	},
	CodeAgentRolloutAdvanced: {
		Code: CodeAgentRolloutAdvanced, Emitted: true,
		Description: "The worker moved a rollout to its next wave (actor: system).",
		Params:      []string{"version", "wave", "percent", "eligible", "failed"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
	},
	CodeAgentRolloutHalted: {
		Code: CodeAgentRolloutHalted, Emitted: true,
		Description: "A rollout was halted: automatically by the worker when failed devices reached the threshold (actor: system), or by a platform administrator.",
		Params:      []string{"version", "reason", "wave", "eligible", "failed", "threshold"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied},
	},
	CodeAgentRolloutResumed: {
		Code: CodeAgentRolloutResumed, Emitted: true,
		Description: "A platform administrator resumed a halted rollout.",
		Params:      []string{"version", "wave"},
		Outcomes:    adminOutcomes,
	},
	CodeAgentRolloutCompleted: {
		Code: CodeAgentRolloutCompleted, Emitted: true,
		Description: "The worker completed a rollout after its last wave (actor: system).",
		Params:      []string{"version", "eligible", "failed"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
	},
	CodeOrganizationDomainsChanged: {
		Code: CodeOrganizationDomainsChanged, Emitted: true,
		Description: "A platform administrator changed the domains of an organization; the first domain is the primary domain of device logins.",
		Params:      []string{"slug", "target_organization_id", "domains", "old_domains"},
		Outcomes:    adminOutcomes,
		Note:        "A success is recorded in the organization whose domains changed; a failure that the use case returns (not_found, invalid_request, domain_taken, invalid_state for an organization that is deleting or deleted) is recorded in the platform pseudo-organization. Every attempt that reaches the use case, a denial by the role check included, names the requested organization in target_organization_id and the target. A domain of another organization is refused with error_code domain_taken.",
	},
	CodeUserCreated: {
		Code: CodeUserCreated, Emitted: true,
		Description: "A local user was created in Authentik (without password) and in Paddock; the one-time recovery link is shown once and never recorded.",
		Params:      []string{"username", "display_name", "previous_links_revoked"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied, OutcomeUnknown},
		Note:        "previous_links_revoked counts the account's older one-time links ended before the new link was issued (a new link ends every older one); absent when the attempt failed before that.",
	},
	CodeUserUpdated: {
		Code: CodeUserUpdated, Emitted: true,
		Description: "The display name or email of a local user was changed; attributes of synced users are refused with error_code attribute_owned_upstream.",
		Params:      []string{"username", "display_name_changed", "email_changed"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied, OutcomeUnknown},
	},
	CodeUserDeleted: {
		Code: CodeUserDeleted, Emitted: true,
		Description: "A local user was deleted in Authentik and Paddock, with their group memberships and assignments.",
		Params:      withChangeSetParams([]string{"username"}),
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied, OutcomeUnknown},
	},
	CodeUserLocked: {
		Code: CodeUserLocked, Emitted: true,
		Description: "An organization administrator locked a user: member of paddock.<slug>.locked, refresh tokens, access tokens and sessions deleted in Authentik; the affected devices get the lock in their next bundle.",
		Params:      []string{"username", "source"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied, OutcomeUnknown},
		Note:        "The device path does not wait for Authentik: Paddock marks the user locked and recompiles before the Authentik call, so a failure leaves the user locked on the devices.",
	},
	CodeUserUnlocked: {
		Code: CodeUserUnlocked, Emitted: true,
		Description: "An organization administrator unlocked a user (removed from paddock.<slug>.locked); the user signs in with the device code flow again.",
		Params:      []string{"username", "source"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied, OutcomeUnknown},
	},
	CodeUserSyncedAdded: {
		Code: CodeUserSyncedAdded, Emitted: true,
		Description: "The worker found a new synced user (member of paddock.<slug> put there by an upstream source) (actor: system).",
		Params:      []string{"username"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
	},
	CodeUserSyncedRemoved: {
		Code: CodeUserSyncedRemoved, Emitted: true,
		Description: "The worker removed a synced user that is no longer a member of paddock.<slug>, with their group memberships and assignments (actor: system).",
		Params:      []string{"username"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
	},
	CodeUserGroupCreated: {
		Code: CodeUserGroupCreated, Emitted: true,
		Description: "A local user group (paddock.<slug>.g.<group>) was created, or an upstream group was imported as mirror group paddock.<slug>.s.<group>.",
		Params:      []string{"slug", "name", "source", "upstream_group", "members"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied, OutcomeUnknown},
	},
	CodeUserGroupUpdated: {
		Code: CodeUserGroupUpdated, Emitted: true,
		Description: "A user group was renamed (the slug and the Authentik group name stay).",
		Params:      []string{"slug", "name", "old_name"},
		Outcomes:    adminOutcomes,
	},
	CodeUserGroupDeleted: {
		Code: CodeUserGroupDeleted, Emitted: true,
		Description: "A user group was deleted in Authentik and Paddock, with its login and profile assignments.",
		Params:      withChangeSetParams([]string{"slug", "name"}),
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied, OutcomeUnknown},
	},
	CodeUserGroupMemberAdded: {
		Code: CodeUserGroupMemberAdded, Emitted: true,
		Description: "A user became member of a user group: by an administrator (local groups) or by the worker's mirror of an imported group (actor: system). A privilege change: the params carry the user's highest effective class over all devices before and after.",
		Params:      []string{"user", "group", "effective_class_before", "effective_class_after"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied, OutcomeUnknown},
	},
	CodeUserGroupMemberRemoved: {
		Code: CodeUserGroupMemberRemoved, Emitted: true,
		Description: "A user left a user group (administrator or the worker's mirror). The params carry the user's highest effective class over all devices before and after.",
		Params:      []string{"user", "group", "effective_class_before", "effective_class_after"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied, OutcomeUnknown},
	},
	CodeSettingsLoginChanged: {
		Code: CodeSettingsLoginChanged, Emitted: true,
		Description: "The organization's login settings were changed (Hello PIN, session action of a lock, break-glass accounts, sudoers.d allow list, sudo lecture text).",
		Params:      withChangeSetParams([]string{"changed", "login_history_enabled", "login_history_days", "login_history_deleted"}),
		Outcomes:    adminOutcomes,
	},
	CodeRetentionPurged: {
		Code: CodeRetentionPurged, Emitted: true,
		Description: "A retention job deleted expired rows of one store (actor: system). store is device_login_event (recorded in the organization, only when rows were deleted), device_user_seen, read_audit_window (recorded in the organization, only when rows were deleted), device_command (finished commands no disk conversion or uninstall still references), device_alert (cleared alerts), device_event_gap (filled event gaps), device_diagnostics (with cutoff the round's time: stored diagnostics bundles whose 7-day retention ended, their objects deleted and their key material cleared, counted in deleted; with index_days: the rows of ended bundles), change_set_before (managed file contents before a change, cleared 90 days after the change was applied, except while its rollout is running or halted), change_request (decided change requests 400 days after their decision, recorded in the organization only when rows were deleted), user_offboarding (finished user offboarding records 400 days after they finished, recorded in the organization only when rows were deleted), compliance_snapshot (daily compliance snapshots 1095 days after their day, recorded in the organization only when rows were deleted), offboarded_device (platform pseudo-organization, once per round with expired records: the records of devices of deleted organizations older than 365 days, with the keys they kept in Valkey) or action (finished actions), each recorded in the organization only when rows were deleted (action also once per round in the platform pseudo-organization), with index_days the audit index retention their cutoff follows, audit_index (one event per dropped partition, platform pseudo-organization), audit_exports (one event per expired export, in its organization) or retired_inventory (only as failure, once per organization and round: upstream_unavailable when the round skipped the organization's retired devices because the Fleet step failed three times in a row with upstream_unavailable, or the error of loading the privacy settings or listing the first page of retired devices; their evidence is otherwise device.inventory_purged).",
		Params:      []string{"store", "deleted", "cutoff", "index_days", "partition", "export_id", "organization_id"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "Deletion evidence (ISO/IEC 27001 A.8.10); ADR 0032. store audit_exports of an organization whose log was closed for its deletion is recorded in the platform pseudo-organization with organization_id (plan M17 decision 16).",
	},
	CodeDeviceInventoryPurged: {
		Code: CodeDeviceInventoryPurged, Emitted: true,
		Description: "The retention job deleted the inventory of a retired device in Paddock and its host in Fleet, retired_inventory_days after retirement (actor: system). software, findings and policy_results are the deleted rows. fleet_host_in_use is the answer of the check across all organizations before the host is deleted: ref (another device of any organization references the host; the host stays, the device's Paddock rows go), hardware (an active, quarantined or pending device with the same hardware has no reference yet) or none; it is absent when the device had no Fleet host or the check did not run. On none, Fleet's last check-in of the host is read first: fleet_host_seen_at is that time when known, and a host seen after the device's retirement and within the last 7 days is still in use. fleet_host_kept names why the host stays with the device's host reference while its other rows go: hardware or seen_recently; the device is checked again next round, and an event is recorded only when that answer changes (device.inventory_host_kept after 30 unchanged rounds). fleet_host_deleted is true only when the host was deleted or Fleet no longer knew it. fleet_ref_invalid is true, and present only then, when the device's host reference cannot name a Fleet host (it is not Fleet's numeric host ID): Fleet is not asked, no host can exist under it, and the device's Paddock rows are deleted with fleet_host_deleted false. A failure keeps all Paddock rows (the counts are the rows kept) and the device is retried next round: upstream_unavailable when Fleet failed or could not be reached (also an answer from a proxy in front of Fleet or a redirect), invalid_state when Fleet refused this host with its own error body, another code when a check failed or the device changed after it was listed.",
		Params: []string{"hostname", "retired_at", "software", "findings", "policy_results", "fleet_host_deleted", "fleet_host_in_use",
			"fleet_host_kept", "fleet_host_seen_at", "fleet_ref_invalid"},
		Outcomes: []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:     "Deletion evidence (ISO/IEC 27001 A.8.10); ADR 0032.",
	},
	CodeDeviceInventoryHostKept: {
		Code: CodeDeviceInventoryHostKept, Emitted: true,
		Description: "The retention job has kept a retired device's Fleet host and host reference for rounds unchanged rounds with the same answer fleet_host_kept (hardware or seen_recently, see device.inventory_purged) and records it once (actor: system). Nothing is deleted; the device is still checked every round and records device.inventory_purged again when the answer changes. A failure means the notice could not be recorded; the next round retries it.",
		Params:      []string{"hostname", "retired_at", "fleet_host_kept", "rounds"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "Notice; ADR 0032.",
	},
	CodeDeviceLoginAssignmentChange: {
		Code: CodeDeviceLoginAssignmentChange, Emitted: true,
		Description: "The users and groups that may log in on a device were replaced; empty means every user of the organization.",
		Params:      []string{"hostname", "users", "groups"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied, OutcomeUnknown},
	},
	CodeDeviceLoginsSuspended: {
		Code: CodeDeviceLoginsSuspended, Emitted: true,
		Description: "Directory logins on a device were suspended (its bundle denies every directory user).",
		Params:      []string{"hostname"},
		Outcomes:    adminOutcomes,
	},
	CodeDeviceLoginsResumed: {
		Code: CodeDeviceLoginsResumed, Emitted: true,
		Description: "Directory logins on a device were resumed.",
		Params:      []string{"hostname"},
		Outcomes:    adminOutcomes,
	},
	CodePermissionProfileCreated: {
		Code: CodePermissionProfileCreated, Emitted: true,
		Description: "A permission profile was created.",
		Params:      withChangeSetParams([]string{"name", "class", "commands", "root_equivalent", "effective_class"}),
		Outcomes:    adminOutcomes,
		Note:        "root_equivalent is true when a command of the profile hands out root on its own or in combination (catalog version in the effective profile).",
	},
	CodePermissionProfileUpdated: {
		Code: CodePermissionProfileUpdated, Emitted: true,
		Description: "A permission profile was changed.",
		Params: withChangeSetParams([]string{"name", "class", "old_class", "commands", "root_equivalent", "effective_class",
			"change_request_id", "requested_by"}),
		Outcomes: adminOutcomes,
		Note:     "change_request_id and requested_by when a second administrator's approval of a change request executed the change while four-eyes is on (ADR 0061 decision 4); approval_required (409) when the change needs one.",
	},
	CodePermissionProfileDeleted: {
		Code: CodePermissionProfileDeleted, Emitted: true,
		Description: "A permission profile without assignments was deleted.",
		Params:      withChangeSetParams([]string{"name", "class"}),
		Outcomes:    adminOutcomes,
	},
	CodeProfileAssignmentCreated: {
		Code: CodeProfileAssignmentCreated, Emitted: true,
		Description: "A permission profile was assigned globally, to a group or to a user, optionally only on the devices of one device group.",
		Params:      withChangeSetParams([]string{"profile", "class", "root_equivalent", "effective_class", "subject_type", "subject_id", "device_group_id"}),
		Outcomes:    adminOutcomes,
	},
	CodeProfileAssignmentUpdated: {
		Code: CodeProfileAssignmentUpdated, Emitted: true,
		Description: "The device group scope of a profile assignment was changed.",
		Params:      withChangeSetParams([]string{"profile", "class", "root_equivalent", "effective_class", "subject_type", "subject_id", "device_group_id", "old_device_group_id"}),
		Outcomes:    adminOutcomes,
	},
	CodeProfileAssignmentDeleted: {
		Code: CodeProfileAssignmentDeleted, Emitted: true,
		Description: "A profile assignment was removed.",
		Params:      withChangeSetParams([]string{"profile", "class", "subject_type", "subject_id", "device_group_id"}),
		Outcomes:    adminOutcomes,
	},
	CodeDeviceBundleRenderFailed: {
		Code: CodeDeviceBundleRenderFailed, Emitted: true,
		Description: "The compiler blocked a device's new bundle because a rendered sudo entry failed the visudo check, or because the device is outside the wave of a configuration rollout whose before-state is missing; the device keeps its previous bundle (actor: system).",
		Params:      []string{"username", "reason"},
		Outcomes:    []Outcome{OutcomeFailure},
		Note:        "error_code is render_failed; reason is visudo's message or names the rollout (at most 500 characters); username is empty for a rollout.",
	},
	CodeDeviceBundleEntryOmitted: {
		Code: CodeDeviceBundleEntryOmitted, Emitted: true,
		Description: "The compiler published a device's bundle without a user's sudo entry because a permission profile holds a command that is no longer allowed (stored before the command check was tightened); the user has no sudo rights on the device until the profile is fixed (actor: system).",
		Params:      []string{"username", "reason"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Recorded at most once per user and bundle version; reason names the command, the profiles it comes from and the refused character (at most 500 characters).",
	},
	CodeLocalAdminRotationRequested: {
		Code: CodeLocalAdminRotationRequested, Emitted: true,
		Description: "An administrator or operator issued the command rotate_admin_password to a device.",
		Params:      []string{"hostname", "command_id"},
		Outcomes:    adminOutcomes,
	},
	CodeLocalAdminRevealed: {
		Code: CodeLocalAdminRevealed, Emitted: true,
		Description: "An organization administrator revealed the local administrator password of a device after a step-up; the passwords are never recorded.",
		Params:      []string{"hostname", "generations", "rotation_scheduled_at"},
		Outcomes:    adminOutcomes,
		Note:        "generations lists the revealed generations; rotation_scheduled_at is set when the organization rotates after a reveal.",
	},
	CodeLocalAdminRotated: {
		Code: CodeLocalAdminRotated, Emitted: true,
		Description: "A device set a new local administrator password after the server stored it; the generation is active, older ones are superseded (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeLocalAdminRotationFailed: {
		Code: CodeLocalAdminRotationFailed, Emitted: true,
		Description: "A device could not rotate its local administrator password; the previous password stays valid (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "reason is escrow_failed, escrow_timeout or apply_failed.",
	},
	CodeLocalAdminLogin: {
		Code: CodeLocalAdminLogin, Emitted: true,
		Description: "A session of the local administrator account was opened on a device (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "service is the PAM service, e.g. sshd or login; no terminal or remote host is recorded.",
	},
	CodeDeviceTamperLocalAdminChanged: {
		Code: CodeDeviceTamperLocalAdminChanged, Emitted: true,
		Description: "A device found its local administrator account changed outside Paddock; the agent repairs it and rotates the password (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "field is password, shell, group, locked or missing.",
	},
	CodeDeviceTamperKeyslotChanged: {
		Code: CodeDeviceTamperKeyslotChanged, Emitted: true,
		Description: "A device found the keyslots of one of its encrypted volumes changed outside Paddock; it escrows that volume's header again (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "volume is the LUKS UUID of the volume (absent for devices before PDK-009, which watch the root volume only); before and after list the kind of every keyslot (tpm2+pin, tpm2, recovery, password, or another token type).",
	},
	CodeDeviceHeaderEscrowRefused: {
		Code: CodeDeviceHeaderEscrowRefused, Emitted: true,
		Description: "The worker refused a LUKS header escrow of a device for a 33rd distinct volume: a revocation token carries at most 32 volumes (actor: the device).",
		Params:      []string{"volume", "generation", "volumes"},
		Outcomes:    []Outcome{OutcomeFailure},
		Note:        "error_code too_many_volumes; volume is the refused volume's LUKS UUID, volumes the number of volumes the device already escrows. The device reports the escrow as failed and retries later.",
	},
	CodeDiskRecoveryKeyRevealed: {
		Code: CodeDiskRecoveryKeyRevealed, Emitted: true,
		Description: "An organization administrator revealed the disk recovery key of a device after a step-up; the key is never recorded.",
		Params:      []string{"hostname", "generation"},
		Outcomes:    adminOutcomes,
	},
	CodeDiskHeaderDownloaded: {
		Code: CodeDiskHeaderDownloaded, Emitted: true,
		Description: "An organization administrator downloaded an escrowed LUKS header of a device after a step-up.",
		Params:      []string{"hostname", "volume", "generation"},
		Note:        "volume is the LUKS UUID of the header's volume; absent for a root volume header escrowed before PDK-009 whose UUID the device has not reported yet.",
		Outcomes:    adminOutcomes,
	},
	CodeDeviceDiagnosticsRequested: {
		Code: CodeDeviceDiagnosticsRequested, Emitted: true,
		Description: "An administrator or operator asked a device for a diagnostics bundle of Paddock's own logs and configuration (ADR 0048).",
		Params:      []string{"request_id", "reason", "command_id", "hostname"},
		Outcomes:    adminOutcomes,
		Note:        "reason is the administrator's text the device shows to the user; failure with invalid_state when the device is not active or a collection is pending.",
	},
	CodeDeviceDiagnosticsCollected: {
		Code: CodeDeviceDiagnosticsCollected, Emitted: true,
		Description: "A device uploaded a diagnostics bundle and the worker verified its size and SHA-256 (actor: the device).",
		Params:      []string{"request_id", "files", "bytes", "sha256", "truncated_entries", "notified_sessions", "reason"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "Only the hash of the sealed bundle is recorded, never its content. bytes is the size of the sealed object. failure when the bundle failed: reason is the device's refusal (invalid_params, upload_refused, upload_failed, collect_failed, too_large) or the worker's finding (size_mismatch, sha256_mismatch, missing).",
	},
	CodeDeviceDiagnosticsDownloaded: {
		Code: CodeDeviceDiagnosticsDownloaded, Emitted: true,
		Description: "An administrator or operator downloaded a device's diagnostics bundle after a step-up.",
		Params:      []string{"request_id", "sha256", "bytes", "files", "hostname"},
		Outcomes:    adminOutcomes,
	},
	CodeDeviceDiagnosticsPurged: {
		Code: CodeDeviceDiagnosticsPurged, Emitted: true,
		Description: "An organization administrator deleted a device's diagnostics bundle before its retention ended.",
		Params:      []string{"request_id", "hostname"},
		Outcomes:    adminOutcomes,
	},
	CodeDeviceRevocationTrustPinnedTOFU: {
		Code: CodeDeviceRevocationTrustPinnedTOFU, Emitted: true,
		Description: "A device enrolled before revocation existed pinned the revocation-signing keys of the first bundle that carried them (trust on first use); re-enrolling the device replaces them with the keys of its enrollment configuration (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeRevocationRequested: {
		Code: CodeRevocationRequested, Emitted: true,
		Description: "An organization administrator requested a Lock or Destroy of a device after a step-up, typing its hostname; a Lock is approved with the request, a Destroy waits for a second administrator.",
		Params: []string{"action", "hostname", "request_id", "uninstall_cancelled", "uninstall_command_id",
			"conversion_cancelled", "conversion_id", "conversion_phase"},
		Outcomes: adminOutcomes,
		Note:     "action is lock or destroy. uninstall_cancelled (before_delivery, or after_delivery when the device had received the uninstall command) and uninstall_command_id when the request cancelled an uninstall of the device in the same transaction; no separate device.uninstall_cancelled is recorded. conversion_cancelled (before_delivery) and conversion_id when the request withdrew an undelivered encrypt_disk command; conversion_id and conversion_phase (requested, prepared or encrypting) when it left an open in-place encryption alone. denied with revocation_disabled while PADDOCK_REVOCATION_ENABLED is off, revocation_frozen while the administrator is frozen after a limit was exceeded.",
	},
	CodeRevocationApproved: {
		Code: CodeRevocationApproved, Emitted: true,
		Description: "A second organization administrator, with another account and another identity than the requester, approved a Destroy after a step-up (two-person rule).",
		Params:      []string{"action", "hostname", "request_id"},
		Outcomes:    adminOutcomes,
	},
	CodeRevocationRejected: {
		Code: CodeRevocationRejected, Emitted: true,
		Description: "An organization administrator rejected a revocation request that waited for its second approval.",
		Params:      []string{"action", "hostname", "request_id"},
		Outcomes:    adminOutcomes,
	},
	CodeRevocationCancelled: {
		Code: CodeRevocationCancelled, Emitted: true,
		Description: "The requester cancelled a revocation request before it was issued.",
		Params:      []string{"action", "hostname", "request_id"},
		Outcomes:    adminOutcomes,
	},
	CodeRevocationIssued: {
		Code: CodeRevocationIssued, Emitted: true,
		Description: "The revocation-issuer verified the step-up proofs and the limits of a Lock or a self-lock and signed the device-bound revocation token (actor: system).",
		Params:      []string{"action", "hostname", "request_id", "requested_by", "expires_at", "volumes"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "volumes counts the volumes besides the root volume the token lets the device erase: those with a confirmed header escrow, so that the lock stays restorable (always 0 for a device whose paddock-revoke predates PDK-009).",
	},
	CodeDeviceEscrowDestroyed: {
		Code: CodeDeviceEscrowDestroyed, Emitted: true,
		Description: "The revocation-issuer verified a Destroy, deleted every escrowed LUKS header object (all versions) and every recovery key and header generation of the device, and signed the Destroy token in the same transaction; the device's data is unrecoverable once it erased its keyslots (actor: system).",
		Params:      []string{"action", "hostname", "request_id", "requested_by", "approved_by", "expires_at", "objects", "escrows"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeUnknown},
		Note:        "failure leaves the request approved; the issuer retries it.",
	},
	CodeDeviceEscrowRefusedDestroyed: {
		Code: CodeDeviceEscrowRefusedDestroyed, Emitted: true,
		Description: "The worker refused a LUKS recovery key or header escrow of a device with an issued, unexpired Destroy: the crypto-shredding was decided, so the key is not escrowed again (actor: the device).",
		Params:      []string{"kind", "generation", "volume"},
		Outcomes:    []Outcome{OutcomeFailure},
		Note:        "error_code invalid_state; recorded once per escrow ID. kind is luks_recovery_key or luks_header, volume the header's LUKS UUID (empty for the root volume of an older agent and for a recovery key). No key material is kept; the device sees the escrow as refused.",
	},
	CodeRevocationLimitExceeded: {
		Code: CodeRevocationLimitExceeded, Emitted: true,
		Description: "The revocation-issuer refused a revocation because it exceeded a limit of ADR 0014 (per administrator 3 per hour and 10 per 24 h, per organization 20 per 24 h); the request is rejected, an alert is raised and the requester's revocations are frozen for 24 h (actor: system).",
		Params:      []string{"action", "hostname", "request_id", "requested_by", "reason", "frozen_until"},
		Outcomes:    []Outcome{OutcomeDenied},
		Note:        "reason is limit_admin_hour, limit_admin_day or limit_organization_day.",
	},
	CodeRevocationIssueRefused: {
		Code: CodeRevocationIssueRefused, Emitted: true,
		Description: "The revocation-issuer refused to sign a revocation: a step-up proof failed its checks (signature, issuer, audience, subject, auth_time, MFA, reuse), the approvals were not two distinct administrators, the requester is frozen, or revocation is disabled; the request is rejected (actor: system).",
		Params:      []string{"action", "hostname", "request_id", "requested_by", "reason"},
		Outcomes:    []Outcome{OutcomeDenied},
		Note:        "reason is stepup_invalid, approvals_invalid, not_org_admin, admin_frozen, revocation_disabled or device_unavailable.",
	},
	CodeDeviceRevocationConfirmed: {
		Code: CodeDeviceRevocationConfirmed, Emitted: true,
		Description: "A device confirmed a revocation before its forced reboot: every key-bearing keyslot of every LUKS volume of the device is erased (actor: the device).",
		Params:      []string{"action", "request_id", "erased", "slots_before", "slots_after", "volumes", "unresolved", "skipped_not_escrowed", "shared_uuid", "status"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "status failed means the device reported that the erasure did not complete. erased is true only if every volume has no key-bearing keyslot left and no crypttab entry is unresolved; slots_before and slots_after are sums of key-bearing keyslots over the reported volumes (a key-less reencrypt keyslot of an unfinished reencryption is not counted; devices before PDK-400 count every keyslot), volumes counts the reported volumes (failed ones included) and unresolved the crypttab entries the device could not erase with certainty (both 0 for devices before M4c.1); skipped_not_escrowed counts the volumes a Lock left alone because their header escrow was not confirmed (PDK-009), shared_uuid the volumes whose LUKS UUID another volume or the root volume has (a Destroy erases them, a Lock skips them).",
	},
	CodeDeviceRevocationRefused: {
		Code: CodeDeviceRevocationRefused, Emitted: true,
		Description: "paddock-revoke on a device refused a revocation token; no session and no keyslot was touched (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "reason is disabled, trust_missing, signature, malformed, wrong_device, expired, not_yet_valid, already_executed, rate_limited, period_not_reached, test_target_present, not_encrypted, not_enrolled, not_installed, no_self_lock_token or internal_error. no_self_lock_token: the dead man's switch period ended but the device holds no self-lock token (disarmed while the applied bundle still enables the switch, or the token was lost); no revocation token existed and nothing was locked.",
	},
	CodeSettingsDMSChanged: {
		Code: CodeSettingsDMSChanged, Emitted: true,
		Description: "An organization administrator changed the dead man's switch: on or off, its period and its warning lead times; turning it on or changing it while on needs a step-up.",
		Params:      []string{"enabled", "period_days", "warn_days"},
		Outcomes:    adminOutcomes,
		Note:        "denied with revocation_disabled while PADDOCK_REVOCATION_ENABLED is off.",
	},
	CodeDevicePresumedSelfLocked: {
		Code: CodeDevicePresumedSelfLocked, Emitted: true,
		Description: "A device has not reached Paddock for longer than the dead man's switch period: it presumably locked itself (actor: system).",
		Params:      []string{"period_days", "last_contact_at"},
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeDeviceTamperServiceStopped: {
		Code: CodeDeviceTamperServiceStopped, Emitted: true,
		Description: "A device found a service stopped outside Paddock: a service Paddock keeps running, which it started again, the login daemon himmelblaud, or a watched third-party service, both of which it only reports (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "unit is orbit.service (fleetd, the mutual watch; started again by the agent), himmelblaud.service (the login daemon, stopped by someone other than Paddock's own package holds; reported only, never started again, state inactive or failed; PDK-983) or a watched third-party unit of the organization's presence policy (plan M9; reported only, state inactive, failed or missing). A device checks once per drift pass (every 5 minutes); a stop that ends before the next pass is still reported for himmelblaud and a watched unit, as a unit that runs again but was stopped and started since the last check, with a reason (PDK-1400): cycle outside package activity, cycle_during_package_activity during package activity the device could not attribute to it (SIEM rule 100917, level 7); state inactive for a stop and start, failed for a restart by systemd after it exited. Not reported: restarts by Paddock itself and its package holds, and restarts attributable to a package transaction (needrestart named the unit, or a changed package ships its binary or a library it maps).",
	},
	CodeVulnerabilityCriticalSummary: {
		Code: CodeVulnerabilityCriticalSummary, Emitted: true,
		Description: "New critical vulnerabilities were found on the organization's devices since the previous summary (actor: system; the worker's inventory round).",
		Params:      []string{"new_critical", "devices", "cves", "cves_truncated", "since", "until"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Recorded at most once per UTC day and only when there are new findings; the first summary covers 24 hours. cves lists at most 20 distinct CVE ids sorted, cves_truncated is true when there are more.",
	},
	CodeDeviceTamperAgentNotRunning: {
		Code: CodeDeviceTamperAgentNotRunning, Emitted: true,
		Description: "fleetd reports that the Paddock agent does not run on a device (actor: system; the inventory system's policy paddock_agent_running): either the device has not checked in for 15 minutes, or the policy failed in evaluations at least 15 minutes apart while the device may have kept checking in, or its query stopped answering on a host that evaluates its policies, so something other than the genuine agent may use the device's credentials. last_contact_at is the device's last check-in; failing_since is when the inventory system stored the first failing evaluation of this failure and evaluated_at its latest evaluation, both in the inventory system's clock; a last_contact_at later than failing_since means the device checked in while fleetd found no agent.",
		Params:      []string{"policy", "last_contact_at", "failing_since", "evaluated_at"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Recorded once per failure; the policy passing again ends it.",
	},
	CodeDeviceTamperAgentBinaryChanged: {
		Code: CodeDeviceTamperAgentBinaryChanged, Emitted: true,
		Description: "fleetd reports a running Paddock agent process whose executable matches no published agent release: the agent binary, the place it runs from, or the process the supervisor started was replaced or modified on the device (actor: system; the inventory system's policy paddock_agent_binary_known). evaluated_at is when the host last evaluated its policies; agent_version is the version the agent last reported, which a replaced agent may forge; known_hashes is the number of published hashes the policy accepts. A genuine older published release passes (RR-149).",
		Params:      []string{"policy", "evaluated_at", "agent_version", "known_hashes"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Recorded once per failure; the policy passing again ends it. No hash of the device's binary is recorded: the policy returns pass or fail only.",
	},
	CodeDeviceTamperFleetdSilent: {
		Code: CodeDeviceTamperFleetdSilent, Emitted: true,
		Description: "fleetd on a device stopped working with the inventory system for at least 15 minutes while the device kept checking in with Paddock, confirmed when the device checked in twice more and 15 more minutes passed (counted from 60 minutes after an announced enrollment reset of fleetd, a suspended host binding or a re-enrollment of its host), while most other devices reached the inventory system (actor: system). reason contact: the inventory system has not heard from the device's fleetd for 15 minutes longer than from the most recent host; reason policies: fleetd still talks to it, but osquery has stored no policy results for 30 minutes longer than the most recent host (osquery stopped, frozen or broken while orbit runs). fleetd was stopped, frozen, removed or cut off from the inventory system's address only, or something other than the genuine agent checks in for the device. fleetd_seen_at and policy_updated_at are the device's last contact and last stored policy results in the inventory system's clock (absent when unknown); last_contact_at is the device's last check-in; silent_since is when the worker first found the silence.",
		Params:      []string{"fleetd_seen_at", "policy_updated_at", "last_contact_at", "silent_since", "reason"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Recorded once per silence; fleetd working with the inventory system again ends it.",
	},
	CodeDeviceTamperInventoryRejected: {
		Code: CodeDeviceTamperInventoryRejected, Emitted: true,
		Description: "The inventory round could not store the inventory of a device and skipped it (actor: system). reason fetch_refused: Fleet no longer knows the host that speaks for the device, or refused it; reason store_refused: Paddock refused the host's inventory data. fleet_host is the inventory system's ID of the host that speaks for the device. Until the device's inventory is stored again, its software, vulnerabilities and the agent reports derived from the inventory system rest on its last stored inventory.",
		Params:      []string{"reason", "fleet_host"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Recorded once per episode; the episode ends when the device's inventory is stored again.",
	},
	CodeDeviceInventoryHostRemoved: {
		Code: CodeDeviceInventoryHostRemoved, Emitted: true,
		Description: "The inventory round removed from Fleet a host that the device no longer speaks from (actor: system). reason replaced: the host Paddock stores for the device changed and fleet_host was the previous one; reason relisted: Fleet lists fleet_host, the host stored for the device, with another hardware UUID; reason retired: the device was retired and fleet_host is the host Paddock stored for it. Until it is removed, the host is reserved for the device: no other device is bound to it or stores it. left_at is when it was left. fleet_host_deleted is true when Fleet deleted the host or no longer knew it. fleet_ref_invalid is true, and present only then, when fleet_host cannot name a Fleet host (it is not Fleet's numeric host ID): Fleet is not asked, the reservation ends and fleet_host_deleted stays false. A host that another device stores, is bound to or holds reserved is not removed and records no event. A failure keeps the reservation: upstream_unavailable when Fleet failed or could not be reached (retried next round), invalid_state when Fleet refused this host (retried after an hour). After a Fleet rebuild, the removed host can be another machine's record; that machine's fleetd enrolls again under a new ID.",
		Params:      []string{"hostname", "fleet_host", "reason", "left_at", "fleet_host_deleted", "fleet_ref_invalid"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "Deletion evidence (ISO/IEC 27001 A.8.10); ADR 0057.",
	},
	CodeDeviceTamperHardwareUUIDShared: {
		Code: CodeDeviceTamperHardwareUUIDShared, Emitted: true,
		Description: "Another enrolled device reports the same hardware UUID as this device, and this device has not named its inventory host yet (actor: system). The inventory system's data of this device is not stored until it is the only active device with this hardware UUID, or it runs an agent that names its host. shared_since is when the worker first saw the condition.",
		Params:      []string{"shared_since"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Recorded once per episode, after the condition has lasted 60 minutes; the episode ends when the device no longer shares its hardware UUID with another device or names its host.",
	},
	CodeDeviceTamperFleetHostClaimed: {
		Code: CodeDeviceTamperFleetHostClaimed, Emitted: true,
		Description: "An inventory host other than the one that speaks for a device claims it (actor: system). kind second_host: another host reported the device's hardware UUID and kept contacting the inventory system for 15 minutes; kind reenrolled: the host that speaks for the device was enrolled again, which also happens when fleetd's local state on the device is lost, or, for a device that has not named its host, another host took the place of the one stored for it. binding is device when the device named its inventory host over its device connection, first when it has not named one yet and the host already stored for it (else the one with the lowest ID) speaks for it. Only the speaking host's data is stored for the device; after a re-enrollment, agent reports derived from the inventory system wait 60 minutes. bound_host is the inventory system's ID of the speaking host, other_hosts the IDs of the other live claimants (at most 10, ascending, comma-separated; absent when none), hosts the number of live claimants including the speaking host, enrolled_at the inventory system's time of the latest enrollment of the speaking host (absent when unknown), claim_since when the worker first saw the claim.",
		Params:      []string{"kind", "binding", "bound_host", "other_hosts", "hosts", "enrolled_at", "claim_since"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Recorded once per claim episode; the episode ends when no other live host claims the device and no re-enrollment was seen for 60 minutes.",
	},
	CodeSettingsUpdatesChanged: {
		Code: CodeSettingsUpdatesChanged, Emitted: true,
		Description: "An organization administrator changed the update settings: the time of the daily security updates, the schedule of regular updates, the random delay and the staleness thresholds.",
		Params: withChangeSetParams([]string{"security_daily_at", "regular_schedule", "regular_updates_enabled", "max_random_delay_min",
			"staleness_warning_h", "staleness_critical_h", "agent_update_policy"}),
		Outcomes: adminOutcomes,
		Note:     "failure with invalid_schedule for a schedule outside the accepted subset.",
	},
	CodePackageHoldCreated: {
		Code: CodePackageHoldCreated, Emitted: true,
		Description: "A package was held for the organization or a device group, optionally pinned to a version.",
		Params:      withChangeSetParams([]string{"package", "version", "device_group_id", "reason"}),
		Outcomes:    adminOutcomes,
	},
	CodePackageHoldUpdated: {
		Code: CodePackageHoldUpdated, Emitted: true,
		Description: "The version or the reason of a package hold changed.",
		Params:      withChangeSetParams([]string{"package", "version", "device_group_id", "reason", "old_version"}),
		Outcomes:    adminOutcomes,
	},
	CodePackageHoldDeleted: {
		Code: CodePackageHoldDeleted, Emitted: true,
		Description: "A package hold was removed; devices may upgrade the package again.",
		Params:      withChangeSetParams([]string{"package", "version", "device_group_id"}),
		Outcomes:    adminOutcomes,
	},
	CodeDeviceInstallNowRequested: {
		Code: CodeDeviceInstallNowRequested, Emitted: true,
		Description: "An administrator or operator issued the command install_now to a device or to the active devices of a device group.",
		Params:      []string{"packages", "hostname", "command_id", "device_count"},
		Outcomes:    adminOutcomes,
		Note:        "failure with package_on_hold when a package is held for one of the devices; no command is issued then.",
	},
	CodeDeviceUpdatesRun: {
		Code: CodeDeviceUpdatesRun, Emitted: true,
		Description: "A device finished a run of regular updates (paddock-updates.timer) or of the daily security updates (unattended-upgrades) (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "result is ok, failed or timeout; reboot_required is reported; Paddock restarts the device only under a restart policy in enforce mode.",
	},
	CodeDeviceStaleWarning: {
		Code: CodeDeviceStaleWarning, Emitted: true,
		Description: "A device has not contacted Paddock for longer than the organization's staleness warning threshold (actor: system).",
		Params:      []string{"last_contact_at", "threshold_h", "source"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Recorded once per crossing; the device's next contact ends it with device.stale_cleared.",
	},
	CodeDeviceStaleCritical: {
		Code: CodeDeviceStaleCritical, Emitted: true,
		Description: "A device has not contacted Paddock for longer than the organization's critical staleness threshold: it is presumed lost and listed on the attention page (actor: system).",
		Params:      []string{"last_contact_at", "threshold_h", "source"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Recorded once per crossing; the device's next contact ends it with device.stale_cleared.",
	},
	CodeDeviceStaleCleared: {
		Code: CodeDeviceStaleCleared, Emitted: true,
		Description: "A device that was stale contacted Paddock again; its staleness alert and the presumed lost mark are cleared (actor: system).",
		Params:      []string{"last_contact_at", "previous"},
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodePlatformOSVStale: {
		Code: CodePlatformOSVStale, Emitted: true,
		Description: "Ubuntu's vulnerability data (OSV) has not been updated successfully for 3 days; findings keep the last data (actor: system, platform pseudo-organization).",
		Params:      []string{"last_success_at", "last_error"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Recorded once per stale period; the next successful download or import ends it. last_success_at is missing if no download ever succeeded.",
	},
	CodeAPITokenCreated: {
		Code: CodeAPITokenCreated, Emitted: true,
		Description: "An organization administrator or operator created an API token. The token secret is never recorded.",
		Params:      []string{"name", "role", "expires_at", "prefix"},
		Outcomes:    adminOutcomes,
		Note:        "Requires a fresh step-up: denied with step_up_required without one (an API token never has one, so a token cannot create tokens); denied with forbidden for a role above the creator's.",
	},
	CodeAPITokenRevoked: {
		Code: CodeAPITokenRevoked, Emitted: true,
		Description: "An API token was revoked; it is refused from its next request on.",
		Params:      []string{"name", "role", "created_by"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with forbidden for an operator revoking another administrator's token and for a request made with an API token.",
	},
	CodeAPITokenUseDenied: {
		Code: CodeAPITokenUseDenied, Emitted: true,
		Description: "A request authenticated with a revoked or expired API token, or a token whose creator was disabled or lost the required role, was refused (actor: anonymous, with the token's name).",
		Params:      []string{"name", "reason"},
		Outcomes:    []Outcome{OutcomeDenied},
		Note:        "reason is revoked, expired or creator_inactive; creator_inactive is recorded at most once per token and 15 minutes. Unknown or malformed secrets are not recorded.",
	},
	CodeOrganizationRecompileRequested: {
		Code: CodeOrganizationRecompileRequested, Emitted: true,
		Description: "An operator ran paddock-server admin recompile --all: every active device of the organization gets a new bundle version, also when its content is unchanged (actor: system).",
		Params:      []string{"organizations_total"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "One event per organization; part of the restore order of docs/operations/paddockctl.md.",
	},
	CodePlatformBundleSeqBumped: {
		Code: CodePlatformBundleSeqBumped, Emitted: true,
		Description: "An operator ran paddock-server admin bump-bundle-seq after a database restore: the bundle sequence of every device was raised (actor: system, platform pseudo-organization).",
		Params:      []string{"by", "devices"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
	},
	CodePlatformBundleSeqRaised: {
		Code: CodePlatformBundleSeqRaised, Emitted: true,
		Description: "An operator ran paddock-server admin raise-bundle-seq after a database restore: every device's bundle sequence was raised to at least at_least and by at least one (actor: system, platform pseudo-organization).",
		Params:      []string{"at_least", "devices"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "./paddock restore runs it with the highest sequence before the restore plus 1,000,000 (ADR 0046, amendment 2026-11-07).",
	},
	CodePlatformBundleVersionsPruned: {
		Code: CodePlatformBundleVersionsPruned, Emitted: true,
		Description: "An operator ran ./paddock bundles prune --yes on the control-plane host: superseded bundle versions were deleted from the bundles bucket, keeping the newest keep per device (actor: system, platform pseudo-organization).",
		Params:      []string{"keep", "listed", "devices", "selected", "deleted", "failed"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "failed is an upper bound: a failed or partly applied delete request may have removed some of its keys, so some failed keys can already be gone. A run stopped by a signal records failure with error_code internal and counts every key not confirmed deleted as failed (deleted + failed equals selected); a run that stops at a failed batch (store error, 503, transport failure) counts the keys of the batches never sent in neither number, they stay for the next run. A run killed by SIGKILL, the OOM killer or a host crash records nothing.",
	},
	CodePlatformCacheRebuilt: {
		Code: CodePlatformCacheRebuilt, Emitted: true,
		Description: "An operator ran paddock-server admin rebuild-cache: the enrollment tokens, device keys and sequence numbers of the gateway's cache were rewritten from PostgreSQL (actor: system, platform pseudo-organization).",
		Params:      []string{"organizations"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "Bundle pointers and time tickets are rewritten by the running compiler within 60 s.",
	},
	CodePlatformIPAllowlistChanged: {
		Code: CodePlatformIPAllowlistChanged, Emitted: true,
		Description: "A platform administrator added, updated or removed an entry of the IP allow list of the administrative surfaces, or an operator added one with paddock-server admin allowlist add (actor: system).",
		Params:      []string{"action", "cidr", "label", "previous_cidr", "previous_label", "entries", "consequence"},
		Outcomes:    adminOutcomes,
		Note:        "Target is the entry (type ip_allowlist_entry, display the CIDR); action is added, updated or removed; entries is the count after the change; consequence is none, lockout (the caller's own address is no longer covered) or disable (the last entry was removed). Denied with step_up_required without a fresh step-up, forbidden for a non-platform principal; failure with lockout_confirmation_required or disable_confirmation_required when the consequence was not confirmed, already_exists for a duplicate CIDR. Platform pseudo-organization.",
	},
	CodePlatformIPAllowlistDenied: {
		Code: CodePlatformIPAllowlistDenied, Emitted: true,
		Description: "A request to the admin surface was refused because the client address is outside the IP allow list (actor: anonymous with the address); aggregated per address and window.",
		Params:      []string{"ip", "count", "window_seconds", "first_at", "last_at", "aggregated", "distinct_ips", "distinct_ips_capped"},
		Outcomes:    []Outcome{OutcomeDenied},
		Note:        "Per api replica and window (10 minutes): the first denial of an address is recorded at once (count 1, aggregated false) for at most 20 addresses; at the window's end one summary per address with further denials (count, first_at, last_at, aggregated true) and one for every address beyond the 20 (ip empty, distinct_ips; distinct_ips_capped true when more than 10000 addresses made distinct_ips a lower bound). The immediate and summary events of one address and window share the correlation ID ipal-<window start>-<ip>. Edge denials are not audited; the exact count is the metric paddock_ip_allowlist_denied_total. Platform pseudo-organization.",
	},
	CodePlatformIPAllowlistDisabled: {
		Code: CodePlatformIPAllowlistDisabled, Emitted: true,
		Description: "The IP allow list of the administrative surfaces was switched off on the host (actor: system): paddock-server admin allowlist disable removed every entry, or the api started with PADDOCK_IP_ALLOWLIST_BYPASS.",
		Params:      []string{"method", "entries_removed", "removed"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "method is cli (removed lists the CIDRs) or env (recorded once per api start with entries_removed 0; the entries stay and apply again once the variable is removed). Platform pseudo-organization.",
	},
	CodeConfigApplied: {
		Code: CodeConfigApplied, Emitted: true,
		Description: "A declarative configuration (PUT /api/v1/config, paddockctl apply) was applied in one transaction; the change set lists every change.",
		Params:      withChangeSetParams([]string{"change_set_id", "created", "updated", "deleted", "sections"}),
		Outcomes:    adminOutcomes,
		Note:        "Target is the change set; an apply without changes records zeros and no change set. Dry runs are not recorded. A failure carries the problem code of the refusing resource, and nothing is applied. With rollouts enabled a change of a rollout-able section is staged (rollout staged, rollout_id) unless urgent (rollout urgent, urgent_reason); rollout_conflict and rollout_running refusals are failures.",
	},
	CodeConfigReverted: {
		Code: CodeConfigReverted, Emitted: true,
		Description: "A change set was reverted (POST /api/v1/change-sets/{id}/revert): the inverse of its changes was applied in one transaction and recorded as a new change set that references the original.",
		Params: []string{"change_set_id", "reverts_change_set_id", "plan_sha256", "created", "updated", "deleted", "sections",
			"rollout", "rollout_id", "rollout_status", "urgent_reason"},
		Outcomes: adminOutcomes,
		Note:     "Target is the new change set; an inverse plan without changes records zeros, no target and no change set, and the original stays unreverted. Dry runs are not recorded. A refusal (no before-state, already reverted, plan_changed, the refusal of a section) is a failure and nothing is applied. rollout_status reverted and rollout_id are set when the revert ends the running or halted configuration rollout of the change set it reverts; rollout_id alone when the revert itself is staged.",
	},
	CodePlatformOSVImported: {
		Code: CodePlatformOSVImported, Emitted: true,
		Description: "An operator imported Ubuntu's vulnerability data (OSV) from a file with paddock-server osv import (actor: system osv-import, platform pseudo-organization).",
		Params:      []string{"records", "entries", "data_version"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "The file path is not recorded. data_version is the version of the data after a successful import.",
	},
	CodeAutoinstallGenerated: {
		Code: CodeAutoinstallGenerated, Emitted: true,
		Description: "An administrator or operator generated a Paddock autoinstall for one device from an enrollment configuration; the disk passphrase and the token in it are never recorded.",
		Params:      []string{"release", "agent_version", "unlock_mode"},
		Outcomes:    adminOutcomes,
		Note:        "release is the Ubuntu release (24.04 or 26.04); agent_version is the release whose packages the device installs.",
	},
	CodeAdminSessionsRevoked: {
		Code: CodeAdminSessionsRevoked, Emitted: true,
		Description: "Every portal session of an administrator account was ended by the server because the account's role or state changed (actor: system).",
		Params:      []string{"reason", "sessions", "old_role", "new_role"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "reason is step_up_role_mismatch, role_changed, deactivated or removed; sessions is the number of sessions ended; old_role and new_role are empty when unchanged or none. Target is the administrator account (admin_account), or the platform administrator (platform_admin) in the platform pseudo-organization.",
	},
	CodePlatformSessionsEnded: {
		Code: CodePlatformSessionsEnded, Emitted: true,
		Description: "A platform administrator ended every portal session of the installation and every identity-provider browser session of every portal user.",
		Params:      []string{"generation", "identity_users", "identity_sessions_ended"},
		Outcomes:    adminOutcomes,
		Note:        "generation is the new session generation; every session of an older generation is invalid. identity_users is the number of portal users listed in the identity provider, identity_sessions_ended the number of their identity-provider sessions ended. Failure with upstream_unavailable when the identity provider failed; the portal sessions are ended already. Denied with step_up_required without a fresh step-up, forbidden for a non-platform principal. Platform pseudo-organization.",
	},
	CodePermissionProfileRootGrantConfirmed: {
		Code: CodePermissionProfileRootGrantConfirmed, Emitted: true,
		Description: "An organization administrator confirmed, with a step-up, a root-equivalent permission profile that existed before the step-up rule covered it.",
		Params:      []string{"name", "effective_class", "commands"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with step_up_required without a fresh step-up, forbidden for another role; failure with invalid_state when the profile is not effectively Full.",
	},
	CodeManagedFileSensitiveConfirmed: {
		Code: CodeManagedFileSensitiveConfirmed, Emitted: true,
		Description: "An organization administrator confirmed, with a step-up, a managed file on a sensitive path that existed before the path tiers.",
		Params:      []string{"path", "device_group_id", "tier"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with step_up_required without a fresh step-up, forbidden for another role; failure with invalid_state when the file is not on a sensitive path.",
	},
	CodeOrganizationSecurityReviewRequired: {
		Code: CodeOrganizationSecurityReviewRequired, Emitted: true,
		Description: "An operator ran paddock-server admin security-review: the organization has unconfirmed root-equivalent profiles, unconfirmed sensitive files or files on denied paths (actor: system).",
		Params:      []string{"root_grant_profiles", "sensitive_files", "denied_files"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Recorded once per run in every organization where at least one count is greater than zero.",
	},
	CodeDeviceHeaderObjectRejected: {
		Code: CodeDeviceHeaderObjectRejected, Emitted: true,
		Description: "The worker found an escrowed LUKS header object whose size differs from the announced size and marked the escrow failed without reading it; the object stays for the operator (actor: the device).",
		Params:      []string{"generation", "volume", "declared_size", "object_size"},
		Outcomes:    []Outcome{OutcomeFailure},
	},
	CodeSettingsManagedFilesChanged: {
		Code: CodeSettingsManagedFilesChanged, Emitted: true,
		Description: "An organization administrator changed, with a step-up, the operator roots of the managed files: the directories below which operators may manage files without a step-up.",
		Params:      withChangeSetParams([]string{"old_operator_roots", "operator_roots"}),
		Outcomes:    adminOutcomes,
		Note:        "Denied with step_up_required without a fresh step-up and for API tokens, forbidden for another role; failure with path_not_allowed for a root outside the rules of ADR 0034 (amendment 2026-10-16).",
	},
	CodeSettingsWatchedUnitsChanged: {
		Code: CodeSettingsWatchedUnitsChanged, Emitted: true,
		Description: "An organization administrator changed, with a step-up, the third-party systemd units of the presence policy: the units the agents report when they stop (plan M9 decision 38).",
		Params:      withChangeSetParams([]string{"added", "removed", "units"}),
		Outcomes:    adminOutcomes,
		Note:        "Denied with step_up_required without a fresh step-up and for API tokens, forbidden for another role; failure with unit_not_allowed for a reserved or non-service unit and invalid_request for more than 32 units or a duplicate.",
	},
	CodePlatformAutoUnsealEnabled: {
		Code: CodePlatformAutoUnsealEnabled, Emitted: true,
		Description: "A platform administrator acknowledged the automatic-unseal disclaimer with a step-up and enabled the setting.",
		Params:      []string{"disclaimer_version", "acknowledgement", "previous_state"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with step_up_required without a fresh step-up, forbidden for a non-platform principal; failure with disclaimer_outdated or invalid_request when the version or the sentence does not match. Platform pseudo-organization.",
	},
	CodePlatformAutoUnsealDisabled: {
		Code: CodePlatformAutoUnsealDisabled, Emitted: true,
		Description: "The automatic-unseal setting was disabled; the unsealer stops unsealing at once.",
		Params:      []string{"previous_state", "method"},
		Outcomes:    adminOutcomes,
		Note:        "method is portal or cli (paddock-server admin auto-unseal disable). Platform pseudo-organization.",
	},
	CodePlatformOpenBaoAutoUnsealed: {
		Code: CodePlatformOpenBaoAutoUnsealed, Emitted: true,
		Description: "The unsealer unsealed OpenBao with the shares on the host, or failed to; recorded by the worker from the unsealer's report.",
		Params:      []string{"unseals", "last_unseal_at", "failures", "last_failure_at", "last_failure_reason"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "One event per observed change of the counters, at most every 30 s; a failure carries error code auto_unseal_failed and last_failure_reason unreachable, invalid_share or still_sealed. Actor is the system actor paddock-unsealer. Platform pseudo-organization.",
	},
	CodeDeviceEventGap: {
		Code: CodeDeviceEventGap, Emitted: true,
		Description: "The worker found event sequence numbers from_seq..to_seq of a device missing after two further check-ins: the events never arrived and the agent did not report them as dropped (actor: system).",
		Params:      []string{"from_seq", "to_seq", "event_seq_high", "first_seen_at", "last_contact_at"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "event_seq_high is the highest number the device reported in its last check-in; to_seq may equal it when the device claims events it never delivered. A spool overflow the agent admits (device.agent_events_dropped) is not a gap. Recorded once per gap; device.event_gap_filled follows if the events arrive later.",
	},
	CodeDeviceEventGapFilled: {
		Code: CodeDeviceEventGapFilled, Emitted: true,
		Description: "Every event of a gap that was reported as device.event_gap arrived later (actor: system).",
		Params:      []string{"from_seq", "to_seq", "reported_at"},
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeDeviceEventSeqReset: {
		Code: CodeDeviceEventSeqReset, Emitted: true,
		Description: "A device reported a highest event sequence number below the numbers it had already delivered: its agent state was reset (re-installed or wiped). The worker forgets the delivered numbers so that the new numbering is recorded, and closes open gaps without an event (actor: system).",
		Params:      []string{"previous_high", "reported_high", "events_seen"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "events_seen is the number of forgotten sequence numbers. A state wipe also restarts the check-in sequence, which quarantines the device as a suspected clone (device.clone_suspected). The order of the device's software requests and withdrawals starts over too: a withdrawal reported after the reset closes a request opened before it.",
	},
	CodeDeviceClockDrift: {
		Code: CodeDeviceClockDrift, Emitted: true,
		Description: "The clock of a device differs from the server's by more than threshold_s seconds, measured from the signed timestamp of its check-in (actor: system). Recorded once per episode; device.clock_drift_cleared ends it.",
		Params:      []string{"offset_s", "threshold_s", "last_contact_at"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "offset_s is server time minus device time in seconds (positive: the device is behind). A device off by more than 300 s cannot authenticate and is silent instead (RR-76).",
	},
	CodeDeviceClockDriftCleared: {
		Code: CodeDeviceClockDriftCleared, Emitted: true,
		Description: "The clock of a device is back within 30 s of the server's (actor: system).",
		Params:      []string{"offset_s", "threshold_s", "since"},
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeDeviceOSReleaseChanged: {
		Code: CodeDeviceOSReleaseChanged, Emitted: true,
		Description: "A device reported another operating system release than the one stored for it, for example after a distribution upgrade (actor: system). The device record follows and the device is recompiled.",
		Params:      []string{"old_id", "old_version_id", "new_id", "new_version_id"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "The values are the ID and VERSION_ID of os-release; an old value is empty when the device enrolled without one.",
	},
	CodeDeviceSecretsKeyChanged: {
		Code: CodeDeviceSecretsKeyChanged, Emitted: true,
		Description: "A device reported another encryption key than the one stored for it, for example after its key file was deleted or replaced (actor: system). The new key replaces the stored one and the device is recompiled, so that its configuration secrets are sealed to the new key.",
		Params:      []string{"old_fingerprint", "new_fingerprint"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "A fingerprint is the first 8 hex characters of the SHA-256 of the 32-byte public key; no other key material is recorded. The first key a device reports is stored without an event; it recompiles the device too.",
	},
	CodeDeviceWireGuardKeyChanged: {
		Code: CodeDeviceWireGuardKeyChanged, Emitted: true,
		Description: "A device reported a new public WireGuard key for a profile and the server stored it (actor: the device). cause is rotation when the server asked for a new key or held none, unrequested when the device replaced its key on its own, for example after losing it. The previous key is retired and the device is recompiled; the list for the gateway carries the new key.",
		Params:      []string{"profile_id", "profile", "cause", "key_epoch", "key_fingerprint", "previous_fingerprint"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "A fingerprint is the first 8 hex characters of the SHA-256 of the 32 key bytes; no other key material is recorded. previous_fingerprint is absent when the row held no key. The private key never leaves the device.",
	},
	CodeDeviceWireGuardKeyRejected: {
		Code: CodeDeviceWireGuardKeyRejected, Emitted: true,
		Description: "A device reported a public WireGuard key the server did not store (actor: the device): wrong_epoch (the key was made for another key epoch than the server expects), retired_key (the device's own earlier key, retired by a rotation, revocation or hand-over) or key_in_use (another device of the profile holds it). Recorded once per distinct key.",
		Params:      []string{"profile_id", "profile", "reason", "key_fingerprint"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "A fingerprint is the first 8 hex characters of the SHA-256 of the 32 key bytes. A device outside the profile's audience, with a revoked peer or blocked by a Lock or Destroy request is ignored without an event.",
	},
	CodeDeviceVPNReinstated: {
		Code: CodeDeviceVPNReinstated, Emitted: true,
		Description: "An administrator reinstated a device's VPN access after a step-up, once for every WireGuard profile: the finished Lock and Destroy requests that blocked it are cleared (cleared: how many were newly cleared) and every peer row that is not revoked needs a new key of the next epoch (peers: how many rows).",
		Params:      []string{"cleared", "peers"},
		Outcomes:    adminOutcomes,
		Note:        "Failure with invalid_state while a Lock or Destroy of the device is under way, after a confirmed Destroy (the device returns only by a new enrollment) and when no Lock or Destroy blocks the device; not_found for an unknown device; denied with step_up_required without a fresh step-up. A Lock or Destroy recorded later blocks again.",
	},
	CodeAuditChainVerified: {
		Code: CodeAuditChainVerified, Emitted: true,
		Description: "The audit writer verified the organization's hash chain for from_day..to_day: every manifest exists, is signed by audit-chain, links to the previous day and lists exactly the indexed objects, and every object's SHA-256 matches (actor: system audit-writer).",
		Params:      []string{"run_id", "trigger", "from_day", "to_day", "days", "objects", "final"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "trigger is nightly (the last 7 sealed days), sample (one random older day), cli (paddock-server audit verify) or final. final is true, and trigger final, on the last verification before the organization is deleted (ADR 0052 decision 6): the days that may be sealed are sealed first, then from_day..to_day (the first through the newest sealed day) are verified as a chain and every object of the later, still open days against its index checksum (counted in objects). It is the last event of the organization's own log; its own object and the day it is filed under, sealed afterwards with the retired mark, are checked by paddockctl audit verify-export.",
	},
	CodeAuditChainVerificationFailed: {
		Code: CodeAuditChainVerificationFailed, Emitted: true,
		Description: "The audit writer found problems in the organization's hash chain for from_day..to_day (actor: system audit-writer).",
		Params:      []string{"run_id", "trigger", "from_day", "to_day", "days", "objects", "problem_count", "problems", "final"},
		Outcomes:    []Outcome{OutcomeFailure},
		Note:        "problems lists at most 50 findings of at most 500 characters each; problem_count is the full number. A nightly or sample run raises PaddockAuditChainBroken. final is true, and trigger final, on the last verification before the organization is deleted (ADR 0052 decision 6): it raises PaddockAuditFinalVerificationFailed instead, and it does not stop the deletion.",
	},
	CodeAdminRoleGranted: {
		Code: CodeAdminRoleGranted, Emitted: true,
		Description: "A user became member of a Paddock role group in Authentik, or an Authentik superuser, as seen by the worker's snapshot (actor: system).",
		Params:      []string{"role", "username", "authentik_pk", "group", "baseline"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "role is org_admin, org_operator, org_auditor, platform_admin or authentik_superuser; group is the Authentik group name, empty for authentik_superuser; baseline is true for every member found by the first successful comparison of the role in an organization (or on the platform). A role whose listing fails records nothing that round; when all role listings of an organization, or the superuser listing of the platform, come back empty while members are recorded, nothing is recorded in that scope; a member is revoked only when two consecutive listings miss it. failure only when the change could not be stored.",
	},
	CodeAdminRoleRevoked: {
		Code: CodeAdminRoleRevoked, Emitted: true,
		Description: "A user left a Paddock role group in Authentik, or lost Authentik superuser status, as seen by the worker's snapshot (actor: system).",
		Params:      []string{"role", "username", "authentik_pk", "group"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
	},
	CodeOrganizationMCPPolicyChanged: {
		Code: CodeOrganizationMCPPolicyChanged, Emitted: true,
		Description: "An organization administrator changed the organization's MCP policy after a step-up: whether the MCP is enabled, whether it may change data, and which tools are allowed.",
		Params:      mcpPolicyParams,
		Outcomes:    adminOutcomes,
		Note:        "Denied with step_up_required without a fresh step-up (API tokens and MCP sessions never have one) and with forbidden below org_admin.",
	},
	CodePlatformMCPPolicyChanged: {
		Code: CodePlatformMCPPolicyChanged, Emitted: true,
		Description: "A platform administrator changed the platform's MCP policy after a step-up (platform pseudo-organization).",
		Params:      mcpPolicyParams,
		Outcomes:    adminOutcomes,
		Note:        "Denied with step_up_required without a fresh step-up (API tokens and MCP sessions never have one) and with forbidden for a non-platform principal.",
	},
	CodeAdminMCPWriteEnabled: {
		Code: CodeAdminMCPWriteEnabled, Emitted: true,
		Description: "An administrator enabled MCP write access for their own account after a step-up; from now on their MCP sessions may change data where the scope policy allows it.",
		Params:      []string{"role"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with forbidden for auditors and for requests made with an API token or through the MCP.",
	},
	CodeAdminMCPWriteDisabled: {
		Code: CodeAdminMCPWriteDisabled, Emitted: true,
		Description: "An administrator disabled MCP write access for their own account; their MCP sessions are refused for changes from the next request on.",
		Params:      []string{"role"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with forbidden for auditors and for requests made with an API token or through the MCP.",
	},
	CodeFindingAcknowledged: {
		Code: CodeFindingAcknowledged, Emitted: true,
		Description: "An administrator or operator acknowledged an open finding (a tamper event or an attention condition of a device).",
		Params:      []string{"kind", "code", "hostname", "subject", "previous_status"},
		Outcomes:    adminOutcomes,
		Note:        "Failure with invalid_state unless the finding is open.",
	},
	CodeFindingAssigned: {
		Code: CodeFindingAssigned, Emitted: true,
		Description: "An administrator or operator assigned a finding to an administrator or operator of the organization, or removed its assignee; the finding is in progress.",
		Params:      []string{"kind", "code", "hostname", "subject", "previous_status", "assignee"},
		Outcomes:    adminOutcomes,
		Note:        "assignee is the username, empty when the assignee was removed. Failure with invalid_state for a closed finding, with not_found for an assignee that is not an administrator or operator of the organization.",
	},
	CodeFindingClosed: {
		Code: CodeFindingClosed, Emitted: true,
		Description: "An administrator or operator closed a finding as resolved, accepted risk or false positive, with a reason and an optional external reference.",
		Params:      []string{"kind", "code", "hostname", "subject", "previous_status", "resolution", "reason", "external_ref"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with forbidden when an operator closes as accepted_risk (administrators only). Failure with invalid_request without a reason, with invalid_state for a closed finding.",
	},
	CodeFindingReopened: {
		Code: CodeFindingReopened, Emitted: true,
		Description: "An administrator or operator reopened a closed finding with a reason; an attention finding only while its condition is still open.",
		Params:      []string{"kind", "code", "hostname", "subject", "previous_status", "reason"},
		Outcomes:    adminOutcomes,
		Note:        "Failure with invalid_request without a reason, with invalid_state for a finding that is not closed, an attention finding whose condition is gone, or a tamper finding whose subject has a newer open finding.",
	},
	CodeNotificationDestinationCreated: {
		Code: CodeNotificationDestinationCreated, Emitted: true,
		Description: "An organization administrator (or a platform administrator for the platform) created a notification destination after a step-up: a signed webhook or an e-mail address list. The webhook URL and its signing secret are stored encrypted and never recorded; url_display shows scheme, host and a masked path.",
		Params:      notificationDestinationParams,
		Outcomes:    adminOutcomes,
		Note:        "url_display only for a webhook, recipient_count only for e-mail. Failure with invalid_request naming the violated rule, unknown_code for a custom filter naming an unregistered code, already_exists for a duplicate name, email_not_configured while the api has no SMTP relay. Denied with step_up_required without a fresh step-up.",
	},
	CodeNotificationDestinationUpdated: {
		Code: CodeNotificationDestinationUpdated, Emitted: true,
		Description: "An administrator changed a notification destination after a step-up; changed lists the changed fields (url when a new URL was given).",
		Params:      append(slices.Clone(notificationDestinationParams), "changed", "cursor"),
		Outcomes:    adminOutcomes,
		Note:        "cursor is continue or skip when the change enabled a disabled destination (skip: delivery resumes at the newest event, the events in between are never delivered), empty otherwise. Failure with invalid_request when enabling without cursor or changing the type, not_found for a destination of another scope.",
	},
	CodeNotificationDestinationDeleted: {
		Code: CodeNotificationDestinationDeleted, Emitted: true,
		Description: "An administrator deleted a notification destination after a step-up, together with its delivery state and history.",
		Params:      []string{"name", "type"},
		Outcomes:    adminOutcomes,
	},
	CodeNotificationDestinationSecretRotated: {
		Code: CodeNotificationDestinationSecretRotated, Emitted: true,
		Description: "An administrator replaced the signing secret of a webhook destination after a step-up; the new secret was shown once and is never recorded.",
		Params:      []string{"name"},
		Outcomes:    adminOutcomes,
		Note:        "Failure with invalid_state for an e-mail destination (no signing secret).",
	},
	CodeNotificationTestRequested: {
		Code: CodeNotificationTestRequested, Emitted: true,
		Description: "An administrator requested a test delivery to a notification destination after a step-up; the notifier delivers it in its next round and records notification.test_sent with the result.",
		Params:      []string{"name", "type", "destination_id"},
		Outcomes:    adminOutcomes,
	},
	CodeNotificationTestSent: {
		Code: CodeNotificationTestSent, Emitted: true,
		Description: "The notifier delivered a requested test notification (one attempt) to a destination; requested_by names the administrator who asked for it.",
		Params:      []string{"name", "type", "destination_id", "requested_by", "error"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
	},
	CodeNotificationPseudonymResolved: {
		Code: CodeNotificationPseudonymResolved, Emitted: true,
		Description: "An organization administrator asked, after a step-up, which user name a pseudonym of the organization's notifications stands for; the notifier resolves it and the result is shown once.",
		Params:      []string{"pseudonym"},
		Outcomes:    adminOutcomes,
		Note:        "Target is the organization. Failure with invalid_request for a malformed pseudonym, invalid_state while the organization has no pseudonym key.",
	},
	CodeSettingsPrivacyChanged: {
		Code: CodeSettingsPrivacyChanged, Emitted: true,
		Description: "An organization administrator changed the privacy settings: the inventory retention of retired devices and whether audit searches and inventory views are recorded (ADR 0032).",
		Params:      withChangeSetParams([]string{"retired_inventory_days", "audit_search_recorded", "inventory_view_recorded"}),
		Outcomes:    adminOutcomes,
	},
	CodeSettingsRolloutChanged: {
		Code: CodeSettingsRolloutChanged, Emitted: true,
		Description: "An organization administrator changed the settings of staged configuration rollouts: whether they are on, the waves, the minimum wave duration, the failure threshold, the canary device group, the wave success threshold and the stall warning hours (A10-16). A running rollout keeps the values it started with.",
		Params: []string{"enabled", "waves", "min_wave_minutes", "failure_threshold_percent", "failure_threshold_min",
			"canary_device_group_id", "wave_success_threshold_percent", "stall_warning_hours"},
		Outcomes: adminOutcomes,
		Note:     "failure with invalid_request for invalid waves, a minimum wave duration below the minimum, a threshold out of range, a wave success threshold outside 1 to 100 or stall warning hours outside 1 to 720, and with not_found for an unknown or foreign canary device group.",
	},
	CodeConfigRolloutAdvanced: {
		Code: CodeConfigRolloutAdvanced, Emitted: true,
		Description: "A staged configuration rollout moved to its next wave: by the worker once the wave's minimum duration passed (actor: system, manual false), or by an administrator (manual true). The devices of the new wave receive the staged change at their next check-in.",
		Params:      []string{"rollout_id", "change_set_id", "wave", "percent", "manual"},
		Outcomes:    adminOutcomes,
		Note:        "wave is the index of the new wave, percent its share of the devices. failure with invalid_state when the rollout is not running or already in its last wave, not_found for an unknown rollout or one of another organization.",
	},
	CodeConfigRolloutHalted: {
		Code: CodeConfigRolloutHalted, Emitted: true,
		Description: "A staged configuration rollout was halted: by the worker when the failed devices of the waves reached so far reached the threshold (actor: system), or by an administrator with a reason. Devices keep the state of the wave the rollout reached.",
		Params:      []string{"rollout_id", "change_set_id", "reason", "wave", "eligible", "failed", "threshold"},
		Outcomes:    adminOutcomes,
		Note:        "eligible, failed and threshold are set when the worker halts. failure with invalid_request without a reason of 2 to 500 characters free of control characters (the refused reason is not recorded), invalid_state when the rollout is not running, not_found for an unknown rollout or one of another organization. A preset event of the notification rules.",
	},
	CodeConfigRolloutResumed: {
		Code: CodeConfigRolloutResumed, Emitted: true,
		Description: "An administrator resumed a halted configuration rollout in the wave where it stopped; failures reported before the resume no longer count and the wave's minimum duration starts again.",
		Params:      []string{"rollout_id", "change_set_id", "wave"},
		Outcomes:    adminOutcomes,
		Note:        "failure with invalid_state when the rollout is not halted, not_found for an unknown rollout or one of another organization.",
	},
	CodeConfigRolloutCompleted: {
		Code: CodeConfigRolloutCompleted, Emitted: true,
		Description: "A staged configuration rollout completed: by the worker after its last wave (actor: system, manual false), or by an administrator from running or halted (manual true). Every device receives the staged change at its next check-in.",
		Params:      []string{"rollout_id", "change_set_id", "wave", "manual"},
		Outcomes:    adminOutcomes,
		Note:        "failure with invalid_state when the rollout already completed or was reverted, not_found for an unknown rollout or one of another organization.",
	},
	CodeConfigRolloutStalled: {
		Code: CodeConfigRolloutStalled, Emitted: true,
		Description: "The current wave of a running staged configuration rollout cannot move on and made no progress for the rollout's stall_warning_hours (default 24): since stalled_since none of the devices that joined in the wave applied the change and no device it waits for (waiting for its maintenance window, or awaiting a successful retry after a resume) stopped waiting, typically because devices wait for their window, are offline or keep failing after a resume (actor: system). A wave without a successful apply never moves on by itself. It only informs: the wave keeps its rules, nothing is forced and nothing is applied outside a window. Recorded once per stall; a new apply, a device that stops waiting, the next wave or a resume starts a new one.",
		Params:      []string{"rollout_id", "change_set_id", "wave", "stalled_since", "stall_warning_hours", "wave_eligible", "wave_applied", "waiting", "awaiting_retry"},
		Outcomes:    adminOutcomes,
		Note:        "failure with invalid_state when an administrator changed the rollout between the worker's read and its warning; the next round decides again.",
	},
	CodeAuditSearched: {
		Code: CodeAuditSearched, Emitted: true,
		Description: "An administrator, auditor or API token searched the audit log; recorded once per actor, clock hour and set of filters (the search text is not part of the set) and only while the organization's audit_search_recorded setting is on. Filters are recorded, never results or the search text; codes outside this registry are only counted (codes_unknown); a target_id that is not a device of the organization is not recorded, only target_id_used.",
		Params:      []string{"from", "to", "codes", "codes_unknown", "outcomes", "actor_types", "target_id", "target_id_used", "q_used", "window_start"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with forbidden for operators whatever the setting. While the setting is on, failure with the reason of a refused search (invalid_request, page_out_of_range, range_too_large), canceled for a search the client gave up after the setting was read, or internal for a window that could not be claimed; the search is then refused. When the setting cannot be read, nothing is recorded and the search fails.",
	},
	CodeDeviceInventoryViewed: {
		Code: CodeDeviceInventoryViewed, Emitted: true,
		Description: "An organization member viewed the software or vulnerabilities of a device; recorded once per actor, device and UTC day and only while inventory_view_recorded is on. view is the first view of the day. The device is the target only when it is a device of the organization; otherwise only target_id_used is recorded.",
		Params:      []string{"hostname", "view", "target_id_used", "window_start"},
		Outcomes:    adminOutcomes,
		Note:        "While the setting is on, failure with the reason of a refused view (not_found for a missing or foreign device, invalid_request, page_out_of_range), canceled for a view the client gave up after the setting was read, or internal for a device lookup or window claim that failed; the view is then refused. When the setting cannot be read, nothing is recorded and the view fails.",
	},
	CodeVulnerabilityDevicesViewed: {
		Code: CodeVulnerabilityDevicesViewed, Emitted: true,
		Description: "An organization member listed the devices affected by a CVE; recorded once per actor, CVE and clock hour and only while inventory_view_recorded is on. device_count is the number of the organization's devices with a finding of the CVE when the window opened; the search text of the list is never recorded.",
		Params:      []string{"cve", "device_count", "window_start"},
		Outcomes:    adminOutcomes,
		Note:        "While the setting is on, failure with the reason of a refused view (not_found for a CVE without finding in the organization, invalid_request, page_out_of_range), canceled for a view the client gave up after the setting was read, or internal for a count or window claim that failed; the view is then refused. When the setting cannot be read, nothing is recorded and the view fails.",
	},
	CodeAccessReviewViewed: {
		Code: CodeAccessReviewViewed, Emitted: true,
		Description: "An administrator, auditor or API token opened the access review report of the organization; recorded once per actor and UTC day and only while audit_search_recorded is on. from and to are the effective period of the first view of the day.",
		Params:      []string{"from", "to", "window_start"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with forbidden for operators whatever the setting. While the setting is on, failure with the reason of a refused view (invalid_request for a period that is empty, reversed or longer than 400 days), or internal for a window that could not be claimed; the view is then refused. When the setting cannot be read, nothing is recorded and the view fails. Target is the organization.",
	},
	CodeAccessReviewExported: {
		Code: CodeAccessReviewExported, Emitted: true,
		Description: "An administrator, auditor or API token exported the access review report of the organization as JSON or CSV; every export is recorded, whatever the privacy settings.",
		Params:      []string{"from", "to", "format"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with forbidden for operators. failure with invalid_request for an unknown format or a period that is empty, reversed or longer than 400 days. Target is the organization.",
	},
	CodePlatformAccessReviewViewed: {
		Code: CodePlatformAccessReviewViewed, Emitted: true,
		Description: "A platform administrator opened the platform access review report; every view is recorded, because platform reads are not under an organization's privacy settings.",
		Params:      []string{"from", "to"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with forbidden for a principal that is not a platform administrator. failure with invalid_request for a period that is empty, reversed or longer than 400 days. Platform pseudo-organization.",
	},
	CodePlatformAccessReviewExported: {
		Code: CodePlatformAccessReviewExported, Emitted: true,
		Description: "A platform administrator exported the platform access review report as JSON or CSV.",
		Params:      []string{"from", "to", "format"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with forbidden for a principal that is not a platform administrator. failure with invalid_request for an unknown format or a period that is empty, reversed or longer than 400 days. Platform pseudo-organization.",
	},
	CodeAuditExportRequested: {
		Code: CodeAuditExportRequested, Emitted: true,
		Description: "An organization administrator or auditor requested a signed evidence package for a range of sealed recording days after a step-up; denied with step_up_required without one.",
		Params:      []string{"export_id", "from_day", "to_day", "purpose"},
		Outcomes:    adminOutcomes,
	},
	CodeAuditExportDownloaded: {
		Code: CodeAuditExportDownloaded, Emitted: true,
		Description: "An organization administrator or auditor downloaded an evidence package; every download is recorded before the first byte is sent. failure carries error_code export_not_ready for an export that is not ready (pending, running, failed or expired).",
		Params:      []string{"export_id", "from_day", "to_day", "size", "package_sha256"},
		Outcomes:    adminOutcomes,
	},
	CodeAuditExportCompleted: {
		Code: CodeAuditExportCompleted, Emitted: true,
		Description: "The audit writer finished building an evidence package (actor: system). verify_ok tells whether the chain of the range verified; a package with problems is still delivered so that the auditor sees them. failure carries the error and error_code export_failed; reason export_too_large marks a build whose events.jsonl or package exceeded PADDOCK_AUDIT_EXPORT_MAX_BYTES.",
		Params:      []string{"export_id", "from_day", "to_day", "days", "objects", "events", "size", "package_sha256", "verify_ok", "key_version", "error", "reason", "organization_id"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "An export of an organization whose log was closed for its deletion (a platform administrator's evidence export, ADR 0052 decision 7) is recorded in the platform pseudo-organization with organization_id, so the package's checksum stays in an audit log.",
	},
	CodeNotificationDelivered: {
		Code: CodeNotificationDelivered, Emitted: true,
		Description: "The notifier delivered a batch of audit events to a notification destination; forward_from and forward_to are the destination's contiguous forward sequence numbers of the batch, attempts counts the tries of this batch.",
		Params:      []string{"destination", "destination_id", "kind", "forward_from", "forward_to", "count", "attempts", "resumed"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Only for event batches: heartbeats and test deliveries are not recorded as delivered. resumed is true for the delivery that ended a stall.",
	},
	CodeNotificationDestinationStalled: {
		Code: CodeNotificationDestinationStalled, Emitted: true,
		Description: "Deliveries to a notification destination have failed for longer than the stall threshold (PADDOCK_NOTIFY_STALL_AFTER); the notifier keeps retrying the pending batch with backoff and nothing is lost.",
		Params:      []string{"destination", "destination_id", "since_s", "last_error", "forward_seq"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Recorded once per stall. last_error is the error class only (dns, dial, tls, timeout, http_<status>, redirect, denied_address, or internal when the destination cannot be served at all, e.g. its URL does not decrypt), never the URL; forward_seq is the first forward sequence number not yet delivered.",
	},
	CodeNotificationDestinationResumed: {
		Code: CodeNotificationDestinationResumed, Emitted: true,
		Description: "A stalled notification destination accepted a delivery again; stalled_for_s is how long it was stalled.",
		Params:      []string{"destination", "destination_id", "stalled_for_s", "forward_from", "forward_to"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Recorded once per stall. forward_from and forward_to name the batch that arrived (absent when a heartbeat ended the stall).",
	},
	CodeNotificationReplayRequested: {
		Code: CodeNotificationReplayRequested, Emitted: true,
		Description: "An administrator asked, after a step-up, that a push destination receive its stored batches again from a forward sequence number on; the notifier re-sends them with their original delivery IDs and numbers before it continues at the cursor.",
		Params:      []string{"destination", "destination_id", "from_forward_seq", "to_forward_seq"},
		Outcomes:    adminOutcomes,
		Note:        "to_forward_seq is the destination's last forward sequence number at the request. Denied with step_up_required without a fresh step-up (API tokens never have one); failure with invalid_request when from_forward_seq is below 1 or above to_forward_seq, invalid_state while a batch is being retried or a replay of the destination runs.",
	},
	CodeConfigSecretCreated: {
		Code: CodeConfigSecretCreated, Emitted: true,
		Description: "An administrator stored a new configuration secret (a Wi-Fi passphrase or a VPN preshared key) after a step-up. The value is kept only as Transit ciphertext of config-secrets and never shown again.",
		Params:      []string{"name", "version"},
		Outcomes:    adminOutcomes,
		Note:        "The value is never recorded, and neither is a name that fails validation (it could be a value pasted into the wrong field). Denied with step_up_required without a fresh step-up (API tokens never have one); failure with invalid_request for a name or value out of bounds, name_taken for a name the organization uses.",
	},
	CodeConfigSecretRotated: {
		Code: CodeConfigSecretRotated, Emitted: true,
		Description: "An administrator replaced the value of a configuration secret after a step-up; its version rose by one and every device that carries it gets it sealed anew.",
		Params:      []string{"name", "version"},
		Outcomes:    adminOutcomes,
		Note:        "version is the new version; the value is never recorded. Denied with step_up_required without a fresh step-up; failure with invalid_request for a value out of bounds, not_found for an unknown secret.",
	},
	CodeConfigSecretDeleted: {
		Code: CodeConfigSecretDeleted, Emitted: true,
		Description: "An administrator deleted a configuration secret after a step-up, together with the values sealed from it for devices.",
		Params:      []string{"name", "version"},
		Outcomes:    adminOutcomes,
		Note:        "Failure with in_use while a configuration references the secret, not_found for an unknown secret; denied with step_up_required without a fresh step-up.",
	},
	CodeNetworkProfileCreated: {
		Code: CodeNetworkProfileCreated, Emitted: true,
		Description: "An administrator defined a network profile after a step-up: a CA certificate, a Wi-Fi or a WireGuard profile (kind) for the organization or a device group. Its devices receive it with their next bundle.",
		Params:      []string{"kind", "name"},
		Outcomes:    adminOutcomes,
		Note:        "A profile names a configuration secret by ID; no secret value is ever recorded. Denied with step_up_required without a fresh step-up (API tokens never have one); failure with invalid_request for a profile that breaks the validation rules, name_taken for a name in use.",
	},
	CodeNetworkProfileUpdated: {
		Code: CodeNetworkProfileUpdated, Emitted: true,
		Description: "An administrator changed a network profile after a step-up (kind, name). The device group and the address pool of a WireGuard profile never change.",
		Params:      []string{"kind", "name"},
		Outcomes:    adminOutcomes,
		Note:        "Failure with invalid_request for a change that breaks the validation rules or changes the device group or address pool of a WireGuard profile, not_found for an unknown profile; denied with step_up_required without a fresh step-up.",
	},
	CodeNetworkProfileDeleted: {
		Code: CodeNetworkProfileDeleted, Emitted: true,
		Description: "An administrator deleted a network profile after a step-up (kind, name); its devices remove it with their next bundle. Deleting a WireGuard profile ends its peers; peers is their number.",
		Params:      []string{"kind", "name", "peers"},
		Outcomes:    adminOutcomes,
		Note:        "peers only for a WireGuard profile. Failure with in_use for a CA certificate a Wi-Fi profile names or that a device's published configuration still carries with a Wi-Fi profile kept in its earlier version (secrets_carried), not_found for an unknown profile; denied with step_up_required without a fresh step-up.",
	},
	CodeNetworkProfilePeersExported: {
		Code: CodeNetworkProfilePeersExported, Emitted: true,
		Description: "Someone fetched the list of a WireGuard profile's peers for the VPN gateway (name); the profile records it as exported. etag is the first 12 hex characters of the list's ETag, peers the number of peers in it. A fetch that already holds the current list (If-None-Match) is answered 304 without an event.",
		Params:      []string{"name", "etag", "peers"},
		Outcomes:    adminOutcomes,
		Note:        "Open to every organization role, API tokens included (a gateway fetches with an org_auditor token). The list holds hostnames, tunnel addresses and public keys; never a preshared key. Failure with not_found for an unknown profile.",
	},
	CodeNetworkProfilePeerAdded: {
		Code: CodeNetworkProfilePeerAdded, Emitted: true,
		Description: "A device reported its first public WireGuard key for a profile (actor: the device) and received a tunnel address from the profile's pool (name, device_id, address). The gateway lets it in from its next fetch of the list.",
		Params:      []string{"name", "device_id", "address", "key_fingerprint"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "key_fingerprint is the first 8 hex characters of the SHA-256 of the 32 key bytes. Recorded once per device and profile.",
	},
	CodeNetworkProfilePeerRevoked: {
		Code: CodeNetworkProfilePeerRevoked, Emitted: true,
		Description: "An administrator took a device out of a WireGuard profile's list for the gateway after a step-up (name, device_id, hostname, reason). Its key is retired; it returns only when reinstated, with a new key.",
		Params:      []string{"name", "device_id", "hostname", "reason", "key_fingerprint"},
		Outcomes:    adminOutcomes,
		Note:        "Failure with invalid_state for a revoked peer, not_found for an unknown profile or a device without a peer, invalid_request for a reason outside 1-500 characters; denied with step_up_required without a fresh step-up.",
	},
	CodeNetworkProfilePeerReinstated: {
		Code: CodeNetworkProfilePeerReinstated, Emitted: true,
		Description: "An administrator ended the revocation of a device's peer in a WireGuard profile after a step-up (name, device_id, hostname). The device must create a new key of the next epoch; its old key stays retired.",
		Params:      []string{"name", "device_id", "hostname"},
		Outcomes:    adminOutcomes,
		Note:        "Does not end a Lock or Destroy block: a peer reinstated while one blocks the device stays out of the list until device.vpn_reinstated. Failure with invalid_state for a peer that is not revoked; not_found for an unknown profile or a device without a peer; denied with step_up_required without a fresh step-up.",
	},
	CodeNetworkProfileKeyRotationRequested: {
		Code: CodeNetworkProfileKeyRotationRequested, Emitted: true,
		Description: "An administrator asked for new WireGuard keys after a step-up: of one device (scope peer, device_id, immediate) or of every device of the profile whose peer is not revoked (scope profile, peers). Without immediate the gateway keeps the old key until the new one arrives; with immediate the old key leaves the list at once.",
		Params:      []string{"name", "scope", "device_id", "hostname", "immediate", "peers"},
		Outcomes:    adminOutcomes,
		Note:        "Failure with invalid_state for a revoked peer, not_found for an unknown profile or a device without a peer; denied with step_up_required without a fresh step-up.",
	},
	CodeNotificationReplayed: {
		Code: CodeNotificationReplayed, Emitted: true,
		Description: "The notifier re-sent a stored batch or checkpoint of a push destination after a replay request, with its original delivery ID (original_delivery_id) and forward sequence numbers.",
		Params:      []string{"destination_id", "forward_from", "forward_to", "original_delivery_id", "missing"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "One event per replayed delivery. missing counts the events the index retention purged meanwhile, sent as {forward_seq, event_id, missing: true}. A failed attempt is retried with backoff like a batch and shows in notification.destination_stalled.",
	},
	CodeNotificationCheckpointSent: {
		Code: CodeNotificationCheckpointSent, Emitted: true,
		Description: "The notifier sent the daily checkpoint of a sealed recording day to a push destination: the day's event count and the SHA-256, signature and key version of its WORM manifest, numbered in the destination's forward sequence.",
		Params:      []string{"destination_id", "day", "event_count", "forward_seq"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Once per destination and sealed day, after the day's events were forwarded; days sealed before the destination was created are not sent. A failed attempt is retried with backoff under the same number and shows in notification.destination_stalled.",
	},
	CodeSoftwareSourceCreated: {
		Code: CodeSoftwareSourceCreated, Emitted: true,
		Description: "An organization administrator added a package source, an APT repository or a Flatpak remote (kind), with its signing key; the key's fingerprint is recorded. Adding a source is root-equivalent: every package it signs is installed as root.",
		Params:      []string{"kind", "name", "slug", "uris", "suites", "components", "fingerprint", "weak_key"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with step_up_required without a fresh step-up (API tokens never have one), forbidden for another role; failure with fingerprint_mismatch when the typed fingerprint differs from the key's, already_exists for a duplicate slug or name. weak_key is true for an accepted RSA key of 2048 to 3071 bits.",
	},
	CodeSoftwareSourceUpdated: {
		Code: CodeSoftwareSourceUpdated, Emitted: true,
		Description: "An organization administrator changed a package source: its name, URIs, suites, components, architectures or its signing key; a key change records the old and the new fingerprint. The kind cannot change.",
		Params:      []string{"kind", "name", "slug", "fields", "fingerprint", "old_fingerprint", "weak_key"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with step_up_required without a fresh step-up (API tokens never have one), forbidden for another role; failure with fingerprint_mismatch when the typed fingerprint differs from the key's, already_exists for a duplicate name.",
	},
	CodeSoftwareSourceDeleted: {
		Code: CodeSoftwareSourceDeleted, Emitted: true,
		Description: "An organization administrator removed a package source; devices remove its source file and keyring at their next check-in.",
		Params:      []string{"kind", "name", "slug", "fingerprint", "weak_key"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with step_up_required without a fresh step-up (API tokens never have one), forbidden for another role; failure with in_use while a catalog entry references the source.",
	},
	CodeSoftwarePackageUploaded: {
		Code: CodeSoftwarePackageUploaded, Emitted: true,
		Description: "An organization administrator uploaded a Debian package into the organization's Paddock repository; the SHA-256 and size of the file are recorded. Uploading a package is root-equivalent on every device it is assigned to: its maintainer scripts run as root, and Paddock scans nothing inside it (RR-114).",
		Params:      []string{"package", "version", "architecture", "sha256", "size"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with step_up_required without a fresh step-up (API tokens never have one), forbidden for another role, repository_not_ready while the repository's signing key is being generated; failure with invalid_request for a file that is no Debian package or whose control fields fail the rules or differ from the request, unsupported_compression for a control archive in xz or another compression than gzip or zstd, already_exists for a package with the same name, version and architecture.",
	},
	CodeSoftwarePackageDeleted: {
		Code: CodeSoftwarePackageDeleted, Emitted: true,
		Description: "An organization administrator deleted a package from the organization's Paddock repository; the repository is rebuilt without it.",
		Params:      []string{"package", "version", "architecture", "sha256"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with step_up_required without a fresh step-up (API tokens never have one), forbidden for another role; failure with in_use while a catalog entry of the Paddock source names the package, not_found for another organization's package.",
	},
	CodeSoftwareRepositoryCredentialRotated: {
		Code: CodeSoftwareRepositoryCredentialRotated, Emitted: true,
		Description: "An organization administrator replaced the read credential of the organization's Paddock repository; every device receives the new one with its next bundle, and the previous one stays valid until previous_valid_until (24 hours). The secret is shown once in the answer and never recorded.",
		Params:      []string{"previous_valid_until"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with step_up_required without a fresh step-up (API tokens never have one), forbidden for another role.",
	},
	CodeSoftwareRepositoryKeyRotated: {
		Code: CodeSoftwareRepositoryKeyRotated, Emitted: true,
		Description: "An organization administrator rotated the signing key of the organization's Paddock repository: the worker generates a new key at its next round (within a minute), signs the repository with it and only then gives it to the devices with their next bundle, so a device that received the new key always finds the repository signed with it. For 30 days the repository is signed with the previous key (previous_fingerprint) as well, so a device that has not received the new key yet keeps updating; the software_repository.built event names the new fingerprint.",
		Params:      []string{"previous_fingerprint"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with step_up_required without a fresh step-up (API tokens never have one), forbidden for another role, repository_not_ready while the first signing key is being generated.",
	},
	CodeSoftwareRepositoryBuilt: {
		Code: CodeSoftwareRepositoryBuilt, Emitted: true,
		Description: "The worker published a new build of the organization's Paddock repository (actor: system): the package lists, the Release file and its signatures (InRelease, Release.gpg) made with the signing key named by fingerprint and, for 30 days after a rotation, also with the previous key. key_generated is true when the build generated that key, the first one or one an administrator's rotation requested.",
		Params:      []string{"generation", "fingerprint", "package_count", "key_generated"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
	},
	CodeSoftwareRepositoryBuildFailed: {
		Code: CodeSoftwareRepositoryBuildFailed, Emitted: true,
		Description: "A build of the organization's Paddock repository failed (actor: system), e.g. because OpenBao is sealed or the object store is unreachable; the previous build stays published and devices keep using it. The worker retries every minute; the event is recorded when the error first occurs or changes, not for every retry. The error is also shown as last_error of the repository; an error of OpenBao or the object store is recorded as its step and class (error code, HTTP status or network error), the full message is in the worker's log.",
		Params:      []string{"error"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
	},
	CodeSoftwareCatalogEntryCreated: {
		Code: CodeSoftwareCatalogEntryCreated, Emitted: true,
		Description: "An application was added to the software catalog with its package names per distribution, release and architecture.",
		Params:      []string{"name", "category", "source_id", "source_slug", "package_count", "approval"},
		Outcomes:    adminOutcomes,
		Note:        "Failure with invalid_request for a refused name, description, category or package reference, already_exists for a duplicate name, not_found for a source of another organization. Request text is clipped before it is recorded.",
	},
	CodeSoftwareCatalogEntryUpdated: {
		Code: CodeSoftwareCatalogEntryUpdated, Emitted: true,
		Description: "A software catalog entry changed (name, description, category, source, package names or icon).",
		Params:      []string{"name", "fields"},
		Outcomes:    adminOutcomes,
		Note:        "fields lists what changed; an icon change names icon, a changed approval (none or required) names approval. Request text is clipped before it is recorded.",
	},
	CodeSoftwareCatalogEntryDeleted: {
		Code: CodeSoftwareCatalogEntryDeleted, Emitted: true,
		Description: "A software catalog entry without assignments was removed; no device changes.",
		Params:      []string{"name", "assignment_count"},
		Outcomes:    adminOutcomes,
		Note:        "An entry that still has assignments is refused (failure, in_use); assignment_count is their number.",
	},
	CodeSoftwareAssignmentCreated: {
		Code: CodeSoftwareAssignmentCreated, Emitted: true,
		Description: "An application was assigned to a target (target: the organization, a device group, a user or a user group) with an intent: required (installed and kept installed), uninstall (removed), hold (version kept), forbid (removed and blocked for apt) or available (offered for the users to install themselves).",
		Params:      []string{"app", "catalog_entry_id", "target", "device_group_id", "user_id", "user_group_id", "intent", "update_rule", "version", "reason", "urgent"},
		Outcomes:    adminOutcomes,
		Note:        "Failure with invalid_request when the intent and version rules are violated or more than one target is given, or when urgent is set without a reason of 2 to 500 characters; already_exists for a second assignment of the entry to the same target, not_found for an unknown entry, device group, user or user group. urgent (the devices apply it outside their maintenance windows) needs a fresh step-up: denied with step_up_required otherwise, always for API tokens. Request text is clipped before it is recorded.",
	},
	CodeSoftwareAssignmentUpdated: {
		Code: CodeSoftwareAssignmentUpdated, Emitted: true,
		Description: "The intent, update rule, version or reason of a software assignment changed.",
		Params:      []string{"app", "catalog_entry_id", "target", "device_group_id", "user_id", "user_group_id", "intent", "update_rule", "version", "old_intent", "old_version", "reason", "urgent", "old_urgent"},
		Outcomes:    adminOutcomes,
		Note:        "Failure with invalid_request when the intent and version rules are violated, or when urgent is set without a reason of 2 to 500 characters. urgent (the devices apply it outside their maintenance windows) needs a fresh step-up: denied with step_up_required otherwise, always for API tokens. Request text is clipped before it is recorded.",
	},
	CodeSoftwareAssignmentDeleted: {
		Code: CodeSoftwareAssignmentDeleted, Emitted: true,
		Description: "A software assignment was removed; devices stop enforcing it (installed software stays).",
		Params:      []string{"app", "catalog_entry_id", "target", "device_group_id", "user_id", "user_group_id", "intent"},
		Outcomes:    adminOutcomes,
	},
	CodeDeviceSoftwareInstalled: {
		Code: CodeDeviceSoftwareInstalled, Emitted: true,
		Description: "A device installed a required application from its software catalog assignment for the first time (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeDeviceSoftwareReinstalled: {
		Code: CodeDeviceSoftwareReinstalled, Emitted: true,
		Description: "A device found a required application removed locally and installed it again (actor: the device); nothing blocks the local administrator.",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeDeviceSoftwareRemoved: {
		Code: CodeDeviceSoftwareRemoved, Emitted: true,
		Description: "A device removed an application because its assignment says uninstall or forbid (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeDeviceSoftwareApplyFailed: {
		Code: CodeDeviceSoftwareApplyFailed, Emitted: true,
		Description: "A device could not apply a software assignment or source: the key fingerprint did not match, the operation would have removed other packages, the package has no candidate, or apt failed (actor: the device).",
		Params:      deviceEventParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "reason is fingerprint_mismatch, would_remove_dependents, protected_package_affected, no_candidate, source_unreachable, conflicting_source, dpkg_locked or apt_failed; dpkg_locked and deferred removals are reported in the status, not as this event.",
	},
	CodeDeviceSoftwareSelfService: {
		Code: CodeDeviceSoftwareSelfService, Emitted: true,
		Description: "A user installed, updated or removed an application through the self-service app of a device, or the device refused or failed that operation (actor: the device; user: the user name of the asking account).",
		Params:      []string{"event_seq", "occurred_at", "user", "entry_id", "package", "flatpak_ref", "scope", "action", "outcome", "reason", "version"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "action is install, update or remove; outcome is the device's: succeeded is recorded as success, failed (error_code self_service_failed) and refused (error_code self_service_refused) as failure. reason is a refusal (required_by_policy, not_in_audience) or a failure reason (interrupted, timeout, or one of device.software_apply_failed). package or flatpak_ref names the application; version is the installed version after a succeeded install or update.",
	},
	CodeDeviceSoftwareRequested: {
		Code: CodeDeviceSoftwareRequested, Emitted: true,
		Description: "A user asked through the self-service app of a device for an application whose catalog entry requires an administrator's approval (actor: the device; user: the user name of the asking account).",
		Params:      []string{"event_seq", "occurred_at", "user", "entry_id"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Recorded for every report; software_request.opened follows when it opened a request. A repeat while the request is open, a request within 24 hours of a denial, or one for an entry that does not exist or does not require approval opens none. The user's justification text is not recorded.",
	},
	CodeDeviceSoftwareRequestWithdrawn: {
		Code: CodeDeviceSoftwareRequestWithdrawn, Emitted: true,
		Description: "The device reported that a user withdrew a software request through its self-service app (actor: the device; user: the user name of the withdrawing account). closed is true when the worker closed the open request of that device, entry and user as withdrawn.",
		Params:      []string{"event_seq", "occurred_at", "user", "entry_id", "closed"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Recorded once per report; a redelivered report records nothing. closed is false when there was no open request the device reported before the withdrawal (an administrator decided it, it expired first, the user asked again afterwards, or the request has not been processed yet: it then never opens). Only an agent whose bundle carries the server's request_withdraw flag sends it; an older agent keeps the withdrawal on the device.",
	},
	CodeDeviceRebootDeferred: {
		Code: CodeDeviceRebootDeferred, Emitted: true,
		Description: "A user postponed the restart of a device that waits for one (actor: the device). deferrals_used is the number of postponements used so far, max_deferrals the number the policy allows.",
		Params:      []string{"event_seq", "occurred_at", "deferrals_used", "max_deferrals"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "The user's name is not recorded. Only an agent whose bundle carries a reboot section (policy mode enforce) sends it.",
	},
	CodeDeviceRebootPerformed: {
		Code: CodeDeviceRebootPerformed, Emitted: true,
		Description: "A device restarted because its reboot policy required it and found a new boot afterwards (actor: the device). pending_since is when the restart became pending, deferrals_used the postponements used.",
		Params:      []string{"event_seq", "occurred_at", "pending_since", "deferrals_used"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Only an agent whose bundle carries a reboot section sends it.",
	},
	CodeDeviceNetworkProfileDisabled: {
		Code: CodeDeviceNetworkProfileDisabled, Emitted: true,
		Description: "A device lost the server while a Paddock WireGuard connection was up, took the connection down, and reached the server without it (actor: the device). reason is server_unreachable; hold_seconds is how long the connection is kept from connecting by itself in the first round (0 for a profile without autoconnect). The device is listed under attention until the series ends.",
		Params:      []string{"event_seq", "occurred_at", "profile_id", "reason", "hold_seconds"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Recorded once per series; further rounds of the series (holds of 900 and 3600 seconds) are not reported. The device touches only Paddock's own WireGuard connections and keeps working.",
	},
	CodeDeviceNetworkProfileEnabled: {
		Code: CodeDeviceNetworkProfileEnabled, Emitted: true,
		Description: "The guard series of a Paddock WireGuard profile on a device ended (actor: the device): reason connected (a check-in succeeded while the connection was up), profile_changed (the profile the configuration asks for changed) or profile_removed (the profile left the device's configuration).",
		Params:      []string{"event_seq", "occurred_at", "profile_id", "reason"},
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeDeviceRebootFailed: {
		Code: CodeDeviceRebootFailed, Emitted: true,
		Description: "A device did not restart at its deadline (actor: the device): a session or a running operation held the restart back (reason inhibited) or the restart command failed (reason command_failed).",
		Params:      []string{"event_seq", "occurred_at", "reason"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "The device never restarts past an inhibitor; it tries again later. Only an agent whose bundle carries a reboot section sends it.",
	},
	CodeSoftwareRequestOpened: {
		Code: CodeSoftwareRequestOpened, Emitted: true,
		Description: "A software request is waiting for an administrator's decision (actor: system; the worker opened it from a device's report). Use it as a notification for administrators.",
		Params:      []string{"catalog_entry_id", "app", "device_id", "hostname", "user", "expires_at"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Target is the request (type software_request). Not part of the security preset; a destination with all or a custom list that names it receives it. The request expires at expires_at, 30 days after it was opened.",
	},
	CodeSoftwareRequestApproved: {
		Code: CodeSoftwareRequestApproved, Emitted: true,
		Description: "An organization administrator approved a user's software request; the user may install the application on that device once its next bundle arrives.",
		Params:      []string{"catalog_entry_id", "app", "device_id", "hostname", "user", "reason"},
		Outcomes:    adminOutcomes,
		Note:        "No step-up of its own: trusting the entry's source needed one (plan M13c Q15). Failure with invalid_state unless the request is open, invalid_request for a reason that is too long or contains control characters, not_found for another organization's request.",
	},
	CodeSoftwareRequestDenied: {
		Code: CodeSoftwareRequestDenied, Emitted: true,
		Description: "An organization administrator denied a user's software request with a reason; the user may ask again after 24 hours.",
		Params:      []string{"catalog_entry_id", "app", "device_id", "hostname", "user", "reason"},
		Outcomes:    adminOutcomes,
		Note:        "No step-up of its own (plan M13c Q15). Failure with invalid_request without a reason or with one that is too long or contains control characters, invalid_state unless the request is open, not_found for another organization's request.",
	},
	CodeSoftwareRequestExpired: {
		Code: CodeSoftwareRequestExpired, Emitted: true,
		Description: "A software request expired (actor: system; the worker's request round): an open one without a decision, or an open or approved one whose application is no longer offered.",
		Params:      []string{"catalog_entry_id", "device_id", "user", "cause"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "cause is validity_ended (30 days without a decision), approval_removed (the entry no longer requires approval, so the user may install without one) or assignment_removed (the entry has no available assignment left; an approval holds only while it exists).",
	},
	CodeSettingsPatchSLAChanged: {
		Code: CodeSettingsPatchSLAChanged, Emitted: true,
		Description: "An organization administrator changed the patch SLA: how many days a vulnerability with a fixed version may stay open per severity (0 = no SLA for that severity).",
		Params:      withChangeSetParams([]string{"critical_days", "high_days", "medium_days", "low_days"}),
		Outcomes:    adminOutcomes,
		Note:        "Failure with invalid_request for a value outside 0 to 365. Target is the organization.",
	},
	CodeSettingsBaselineChanged: {
		Code: CodeSettingsBaselineChanged, Emitted: true,
		Description: "An organization administrator changed the compliance baseline: switched it on or off, or changed the checks that do not apply to the organization. exceptions_added lists check_key and reason of every added exception (a changed reason counts as added), exceptions_removed those of every removed one.",
		Params:      []string{"enabled", "exceptions_added", "exceptions_removed"},
		Outcomes:    adminOutcomes,
		Note:        "Failure with invalid_request (422) for an unknown check_key, a reason outside 2 to 500 characters or a repeated check_key. Target is the organization. Results of a check that is off or excepted are deleted by the worker's next inventory round.",
	},
	CodeSettingsApprovalsChanged: {
		Code: CodeSettingsApprovalsChanged, Emitted: true,
		Description: "An organization administrator switched four-eyes approval on or off with a step-up. Switching it on needs at least two active organization administrators in the identity provider; switching it off is itself a change that needs a second administrator's approval while four-eyes is on.",
		Params:      []string{"four_eyes_enabled", "active_admins", "change_request_id", "requested_by"},
		Outcomes:    adminOutcomes,
		Note:        "active_admins is the number of active members of the organization's administrators group counted when switching on. Failure with second_admin_required (409) below two, upstream_unavailable (502) when the identity provider could not list them, approval_required (409) when switching off while four-eyes is on outside an approved change request. Target is the organization.",
	},
	CodeOrganizationFourEyesDisabledByPlatform: {
		Code: CodeOrganizationFourEyesDisabledByPlatform, Emitted: true,
		Description: "The platform operator switched four-eyes approval off for the organization with paddock-server admin four-eyes disable (actor: system), for example because the organization lost its second administrator.",
		Params:      []string{"reason", "was_enabled"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "Recorded in the organization's log. Open change requests stay; their approval no longer needs four-eyes but still runs the stored operation.",
	},
	CodeChangeRequestRequested: {
		Code: CodeChangeRequestRequested, Emitted: true,
		Description: "An organization administrator requested, with a step-up, a change that needs a second administrator's approval while four-eyes is on: the operation, its reason and optional change reference. The request expires after 7 days.",
		Params:      []string{"change_request_id", "operation", "reason", "change_ref", "body_sha256"},
		Outcomes:    adminOutcomes,
		Note:        "body_sha256 is the SHA-256 of the canonical request body; the body itself is never in the event. Failure with invalid_state (409) while four-eyes is off, invalid_request (422) for an unknown operation or a body the operation refuses. Target is the change request.",
	},
	CodeChangeRequestApproved: {
		Code: CodeChangeRequestApproved, Emitted: true,
		Description: "A second organization administrator approved a change request with a step-up; the server executes the stored operation at once under the approver's session, and that change records its own event with change_request_id and requested_by.",
		Params:      []string{"change_request_id", "operation", "reason", "change_ref", "body_sha256", "requested_by"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with self_approval (403) for the requester. Failure with invalid_state (409) unless the request is open. The request ends executed, or failed with stale_request when its target changed since the request, with the problem code of the executed operation, or with outcome_unknown when the change of an operation with an identity provider step committed but the end of its execution could not be recorded (then change_request.outcome_unknown is recorded).",
	},
	CodeChangeRequestRejected: {
		Code: CodeChangeRequestRejected, Emitted: true,
		Description: "An organization administrator other than the requester rejected an open change request with a reason.",
		Params:      []string{"change_request_id", "operation", "reason", "change_ref", "body_sha256", "requested_by", "decision_reason"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with forbidden (403) for the requester, who cancels instead. Failure with invalid_state (409) unless the request is open, invalid_request (422) for a reason outside 2 to 500 characters.",
	},
	CodeChangeRequestCancelled: {
		Code: CodeChangeRequestCancelled, Emitted: true,
		Description: "The requester cancelled the own open change request.",
		Params:      []string{"change_request_id", "operation", "reason", "change_ref", "body_sha256"},
		Outcomes:    adminOutcomes,
		Note:        "Denied with forbidden (403) for anyone but the requester. Failure with invalid_state (409) unless the request is open.",
	},
	CodeChangeRequestExpired: {
		Code: CodeChangeRequestExpired, Emitted: true,
		Description: "A change request expired 7 days after it was requested without a decision (actor: system; the worker's change request round). An approved request whose execution was interrupted before its change committed (the server stopped before it finished) is ended by the first round an hour after its approval as failed with result_code interrupted; interrupted is true then and false for an expiry. An interrupted request whose change may have committed records change_request.outcome_unknown instead.",
		Params:      []string{"change_request_id", "operation", "reason", "change_ref", "body_sha256", "requested_by", "interrupted"},
		Outcomes:    []Outcome{OutcomeSuccess},
	},
	CodeChangeRequestOutcomeUnknown: {
		Code: CodeChangeRequestOutcomeUnknown, Emitted: true,
		Description: "An approved change request ended failed with result_code outcome_unknown (actor: system): the change of an operation with an identity provider step (create a user, add a user group member) committed, but the end of its execution was not recorded, because the server stopped (ended by the first change request round an hour after the approval) or the recording failed. The change may be in effect: check the target before requesting it again. attempt_event_id is the event of the attempted change, which keeps its own outcome.",
		Params:      []string{"change_request_id", "operation", "reason", "change_ref", "body_sha256", "requested_by", "approved_by", "attempt_event_id"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Recorded exactly once per request, in the transaction that ends it. approved_by is the approver's name. Target is the change request.",
	},
	CodeComplianceSnapshotRecorded: {
		Code: CodeComplianceSnapshotRecorded, Emitted: true,
		Description: "The worker recorded the organization's compliance snapshot of a UTC day (actor: system): aggregate numbers only, no device or person. The event seals the snapshot: metrics_sha256 is the SHA-256 of the RFC 8785 canonical JSON of the stored metrics, so a later change of the row is detected by comparing both. day is the UTC date, schema the metrics schema (paddock.compliance.v1); the other params are the headline numbers of the snapshot.",
		Params: []string{"day", "schema", "metrics_sha256", "devices_active", "encryption_compliant", "agent_current",
			"contact_stale_critical", "updates_security_overdue", "vulnerabilities_devices_past_sla",
			"baseline_devices_all_passing", "findings_tamper_open"},
		Outcomes: []Outcome{OutcomeSuccess},
		Note:     "Recorded at most once per organization and UTC day, in the transaction that stores the snapshot; the snapshot row names this event as sealed_event_id. Target is the organization. Counts that come from a list's count stop at 10001 (more than 10000). Snapshots are kept 1095 days.",
	},
	CodeComplianceExported: {
		Code: CodeComplianceExported, Emitted: true,
		Description: "An administrator, operator, auditor or API token exported the stored daily compliance snapshots of the organization for a range of days as JSON or CSV. from and to are the first and last day, snapshots the number of days in the file; every export is recorded.",
		Params:      []string{"from", "to", "format", "snapshots"},
		Outcomes:    adminOutcomes,
		Note:        "Failure with invalid_request for an unknown format, a range that ends before it starts (400) or a range of more than 400 days (422). Target is the organization. The recorded event holds the range, not the numbers.",
	},
	CodePatchComplianceViewed: {
		Code: CodePatchComplianceViewed, Emitted: true,
		Description: "An administrator, operator, auditor or API token opened the patch compliance report of the organization (the state at the moment of the view); recorded once per actor and UTC day and only while inventory_view_recorded is on. device_group_id is the filter of the first view of the day, absent without one.",
		Params:      []string{"device_group_id", "window_start"},
		Outcomes:    adminOutcomes,
		Note:        "While the setting is on, failure with the reason of a refused view (not_found for an unknown or foreign device group), or internal for a window that could not be claimed; the view is then refused. When the setting cannot be read, nothing is recorded and the view fails. Target is the organization.",
	},
	CodePatchComplianceExported: {
		Code: CodePatchComplianceExported, Emitted: true,
		Description: "An administrator, operator, auditor or API token exported the patch compliance report of the organization (the state at the moment of the export) as JSON or CSV; every export is recorded, whatever the privacy settings.",
		Params:      []string{"format", "device_group_id"},
		Outcomes:    adminOutcomes,
		Note:        "Failure with invalid_request for an unknown format, not_found for an unknown or foreign device group. Target is the organization.",
	},
	CodeVulnerabilitySLABreached: {
		Code: CodeVulnerabilitySLABreached, Emitted: true,
		Description: "Vulnerabilities with a fixed version are open on the organization's devices longer than the organization's patch SLA (actor: system; the worker's inventory round). Use it as a notification for administrators.",
		Params:      []string{"critical", "high", "medium", "low", "devices"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Recorded at most once per UTC day and only while at least one finding breaches the SLA. critical to low count the breached findings per severity, devices the devices with at least one. Not part of the security preset; a destination with all or a custom list that names it receives it.",
	},
	CodePlatformBackupKeyGenerated: {
		Code: CodePlatformBackupKeyGenerated, Emitted: true,
		Description: "A platform administrator generated a new backup key after a step-up, or the api imported the host's key file of an older installation (legacy); the key is shown once and waits for its confirmation. The key text is never recorded.",
		Params:      []string{"key_id", "fingerprint", "rotation", "legacy"},
		Outcomes:    adminOutcomes,
		Note:        "Target is the backup key (type backup_key). rotation is true when a confirmed key existed. A legacy import is recorded with the system actor paddock-api. Failure with invalid_state while another key waits for its confirmation. Platform pseudo-organization.",
	},
	CodePlatformBackupKeyConfirmed: {
		Code: CodePlatformBackupKeyConfirmed, Emitted: true,
		Description: "A platform administrator confirmed a backup key after a step-up by typing back its characters at six positions the server chose; the key becomes active and a previously active key is retired.",
		Params:      []string{"key_id", "fingerprint", "rotated_from", "attempts"},
		Outcomes:    adminOutcomes,
		Note:        "rotated_from is the retired key's ID or null. attempts counts the failed confirmations. Failure with backup_key_mismatch for wrong characters (the third discards the key), invalid_request for an answer that is not six characters, invalid_state for a key that is not unconfirmed, not_found. The typed characters are never recorded. Platform pseudo-organization.",
	},
	CodePlatformBackupKeyDiscarded: {
		Code: CodePlatformBackupKeyDiscarded, Emitted: true,
		Description: "A platform administrator discarded a backup key that was not confirmed, after a step-up.",
		Params:      []string{"key_id", "attempts"},
		Outcomes:    adminOutcomes,
		Note:        "Failure with invalid_state for a key that is not unconfirmed, not_found. A key discarded by the third failed confirmation is recorded as that platform.backup_key_confirmed failure, not as this event. Platform pseudo-organization.",
	},
	CodePlatformBackupTargetCreated: {
		Code: CodePlatformBackupTargetCreated, Emitted: true,
		Description: "A platform administrator added a backup target (local directory, SMB or NFS share, S3 bucket) after a step-up; its credentials are stored encrypted and never recorded.",
		Params:      backupTargetParams,
		Outcomes:    adminOutcomes,
		Note:        "Target is the backup target (type backup_target, display the name). A local, SMB or NFS target waits for ./paddock backup-target apply on the host (host_revision 1). Failure with invalid_request naming the field, already_exists for a duplicate name. Platform pseudo-organization.",
	},
	CodePlatformBackupTargetUpdated: {
		Code: CodePlatformBackupTargetUpdated, Emitted: true,
		Description: "A platform administrator changed, enabled or disabled a backup target after a step-up.",
		Params:      append(slices.Clone(backupTargetParams), "change"),
		Outcomes:    adminOutcomes,
		Note:        "change is updated, enabled or disabled. A change of a local, SMB or NFS target's settings or credentials raises host_revision and needs the host step again. Failure with invalid_request naming the field, already_exists for a duplicate name, invalid_state when the target already is enabled or disabled, not_found. Platform pseudo-organization.",
	},
	CodePlatformBackupTargetDeleted: {
		Code: CodePlatformBackupTargetDeleted, Emitted: true,
		Description: "A platform administrator deleted a backup target after a step-up; a local, SMB or NFS target is removed from the host by the next ./paddock backup-target apply.",
		Params:      backupTargetParams,
		Outcomes:    adminOutcomes,
		Note:        "The backup sets already written to the target are not deleted. Platform pseudo-organization.",
	},
	CodePlatformBackupTargetTested: {
		Code: CodePlatformBackupTargetTested, Emitted: true,
		Description: "A platform administrator requested a connection test of a backup target after a step-up; the backup role runs it in its next round and stores the result on the target.",
		Params:      backupTargetParams,
		Outcomes:    adminOutcomes,
		Note:        "Success means requested, not that the test passed: the result is state of the target (last_test_ok, last_test_error), not an audit event. Platform pseudo-organization.",
	},
	CodePlatformBackupScheduleChanged: {
		Code: CodePlatformBackupScheduleChanged, Emitted: true,
		Description: "A platform administrator changed the backup schedule and retention after a step-up.",
		Params: []string{"full_interval_hours", "openbao_interval_hours", "fleet_interval_hours", "escrow_interval_hours",
			"retention_full", "openbao_keep_days", "fleet_keep_days"},
		Outcomes: adminOutcomes,
		Note:     "The params are the new values. Target is the setting backup_schedule. Failure with invalid_request naming the field out of range. Platform pseudo-organization.",
	},
	CodePlatformBackupRunRequested: {
		Code: CodePlatformBackupRunRequested, Emitted: true,
		Description: "A platform administrator requested a backup now after a step-up; the backup role runs the requested kinds in its next round.",
		Params:      []string{"kinds", "label"},
		Outcomes:    adminOutcomes,
		Note:        "kinds lists postgres, authentik, openbao, fleet and escrow, or the requested subset. Failure with invalid_state while no backup key is confirmed, invalid_request for an unknown kind or a label longer than 64 characters. Platform pseudo-organization.",
	},
	CodePlatformBackupCompleted: {
		Code: CodePlatformBackupCompleted, Emitted: true,
		Description: "The backup role finished one backup of one kind (a pgBackRest full backup, an OpenBao snapshot, a Fleet dump, an escrow mirror pass) and mirrored the backup set to the enabled targets.",
		Params:      backupRunParams,
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Actor is the system paddock-backup; target is the run (type backup_run, display the kind). targets_ok and targets_failed count the enabled targets the set reached or missed in the mirror that followed the run (a target that hit the round's copy budget counts as missed); a missed target does not fail the run. The event is recorded after that mirror, which can take hours on a large target; completed_at is when the backup itself finished, and the run is visible in the API from then on. Never a key, a credential or a path's content. Platform pseudo-organization.",
	},
	CodePlatformBackupFailed: {
		Code: CodePlatformBackupFailed, Emitted: true,
		Description: "One backup of one kind failed in the backup role, or a requested run got no result within an hour.",
		Params:      backupRunParams,
		Outcomes:    []Outcome{OutcomeFailure},
		Note:        "error_class names the cause without detail: openbao, fleet, escrow, pgbackrest, repo, timeout, or record (the backup was taken but its run could not be written). The log of paddock-backup or of the pgbackrest container has the detail. Platform pseudo-organization.",
	},
	CodePlatformRestorePlanned: {
		Code: CodePlatformRestorePlanned, Emitted: true,
		Description: "A platform administrator approved a restore plan after a step-up and the typed word restore; the host executes it within 24 hours with ./paddock restore --plan <id>.",
		Params:      restorePlanParams,
		Outcomes:    adminOutcomes,
		Note:        "kind is point_in_time or components; source is repo (the local backup repository) or target, with source_target_id; at is the point in time or empty for the newest backups; components lists postgres, openbao, fleet and escrow, or a subset. Failure with invalid_request without the typed word or for an invalid kind, component or point in time, invalid_state while another plan is approved or running or when the source has no successful backup of a chosen component at or before the point (the detail names the kind). Platform pseudo-organization.",
	},
	CodePlatformRestoreCancelled: {
		Code: CodePlatformRestoreCancelled, Emitted: true,
		Description: "A platform administrator cancelled an approved restore plan after a step-up; the plan is expired and the host refuses it.",
		Params:      restorePlanParams,
		Outcomes:    adminOutcomes,
		Note:        "Failure with not_found, or invalid_state for a plan that is not approved (running, finished or expired). Platform pseudo-organization.",
	},
	CodePlatformRestoreStarted: {
		Code: CodePlatformRestoreStarted, Emitted: true,
		Description: "The host started an approved restore plan (paddock-server backup restore-report --outcome running); from here it stops the stack and overwrites data (actor: the operator on the host).",
		Params:      restoreStartParams,
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "Recorded once per attempt, a refused one included. Actor is system with the operator's login name ($SUDO_USER or $USER) as display, or host when the name is not a login name. source, source_target_id and components are the stored plan's. Failure with invalid_request for a report without a plan or with invalid input, not_found for an unknown plan, invalid_state for a plan that is expired, cancelled, already running, finished or abandoned, or whose backup target was deleted. Platform pseudo-organization.",
	},
	CodePlatformRestoreCompleted: {
		Code: CodePlatformRestoreCompleted, Emitted: true,
		Description: "The host finished a restore (paddock-server backup restore-report): a planned restore, a fresh installation from a backup set, or the repository alone (actor: the operator on the host).",
		Params:      restoreCompletedParams,
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "Actor is system with the operator's login name ($SUDO_USER or $USER) as display. plan_id is empty for a restore without a plan, which is recorded as a plan of kind fresh_install; source is set, repo or target. A plan the restored database no longer holds is recorded again under its ID. Failure with invalid_state when the plan is already finished or a platform administrator abandoned it (platform.restore_abandoned). escrow_skipped_destroyed, set when the escrow step ran, counts the escrowed headers not put back because the audit trail holds a successful device.escrow_destroyed of their device; a count only, never a device ID. Never the backup key. Platform pseudo-organization.",
	},
	CodePlatformRestoreFailed: {
		Code: CodePlatformRestoreFailed, Emitted: true,
		Description: "A restore on the host stopped at a failed step (paddock-server backup restore-report); the step is named in detail (actor: the operator on the host).",
		Params:      restoreRunParams,
		Outcomes:    []Outcome{OutcomeFailure},
		Note:        "detail is <step>: <text> with the step stop, postgres, openbao, paddock, fleet, escrow or backup-repo; the terminal and the container logs have the cause. Platform pseudo-organization.",
	},
	CodePlatformRestoreAbandoned: {
		Code: CodePlatformRestoreAbandoned, Emitted: true,
		Description: "A platform administrator marked a running restore plan as abandoned after a step-up and the typed word abandon, because the host never reported its end; the slot for a new plan is free and the host's later report for the plan is refused.",
		Params:      restorePlanParams,
		Outcomes:    adminOutcomes,
		Note:        "The plan's state becomes abandoned and its outcome_detail reads abandoned by <administrator>. Failure with invalid_request without the typed word, not_found, or invalid_state for a plan that is not running (cancel an approved plan instead). Platform pseudo-organization.",
	},
	CodeOrganizationDeletionRequested: {
		Code: CodeOrganizationDeletionRequested, Emitted: true,
		Description: "A platform administrator requested the deletion of an organization after a step-up and the typed slug. The worker then issues the command uninstall (mode leave) to every active device (organization.deletion_uninstalls_issued); the grace period starts when that is done, and the organization is deleted after it unless the deletion is cancelled (ADR 0052).",
		Params:      []string{"slug", "reason", "grace_days", "delete_after", "uninstalls_issued", "uninstalls_skipped"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied, OutcomeUnknown},
		Note:        "Platform pseudo-organization; the devices' uninstalls record no device.uninstall_requested. grace_days is 7 to 90 (0 to 90 on a development stack); delete_after is the provisional date; it moves later when the uninstalls are issued. Events before 0.1.0-alpha.12 also carry uninstalls_issued and uninstalls_skipped. Failure with invalid_request for a wrong confirm_slug, a reason outside 2 to 500 characters or grace_days outside the bounds, not_found, or invalid_state when a deletion is already requested or the organization is not active or provisioning_failed.",
	},
	CodeOrganizationRecoveryExported: {
		Code: CodeOrganizationRecoveryExported, Emitted: true,
		Description: "An organization administrator or a platform administrator exported every LUKS recovery key and the newest local administrator password of every non-retired device of an organization whose deletion is pending, after a step-up, as one OpenPGP message encrypted to a public key or a passphrase they supplied (ADR 0052 amendment b).",
		Params:      []string{"recipient", "key_fingerprint", "devices", "secrets", "requester_scope"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied, OutcomeUnknown},
		Note:        "Recorded in the organization's own log, also for a platform administrator; an attempt for an unknown organization goes to the platform pseudo-organization. recipient is public_key or passphrase; key_fingerprint is the public key's fingerprint (public_key only); devices and secrets count the device lines and the decrypted secrets; requester_scope is organization or platform. Never a secret or the passphrase. Failure with invalid_request for an invalid recipient, not_found, invalid_state when no deletion is pending, export_limit after five successful exports in the grace period, or upstream_unavailable (also when the download broke off while streaming); denied with step_up_required.",
	},
	CodeOrganizationDeletionCancelled: {
		Code: CodeOrganizationDeletionCancelled, Emitted: true,
		Description: "A platform administrator cancelled the pending deletion of an organization; every offboarding uninstall the devices had not received was withdrawn, received ones run to completion.",
		Params:      []string{"slug", "uninstalls_cancelled"},
		Outcomes:    adminOutcomes,
		Note:        "Platform pseudo-organization. Failure with not_found, or invalid_state when no deletion is pending.",
	},
	CodeOrganizationDeletionStepCompleted: {
		Code: CodeOrganizationDeletionStepCompleted, Emitted: true,
		Description: "The worker completed one step of an organization's deletion (actor: system).",
		Params:      []string{"slug", "step", "count", "uninstalls_reissued", "disarms_issued", "fleet_refs_invalid"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Platform pseudo-organization. step is sessions, devices, outbox, authentik, fleet, objects, valkey, audit_final, database or tombstone; count is what the step removed or recorded over all its attempts; the database step stores it after each batch in a transaction of its own, the other steps per attempt, so a worker that stops between a database batch and its stored count, or inside one call to Authentik, the object store or Valkey, can undercount that batch or call (a lower bound, never too high). The fleet step stores each finished page of hosts together with its position, so its count names each host once, however often a page is retried. For step devices, count is the devices recorded as offboarded (each once, however often the step runs), uninstalls_reissued counts the devices that got a fresh uninstall because they had none they could still act on, or whose pending uninstall would have expired within the retention and was replaced with the same mode (plan M17 amendments e point 10 and m point 2), and disarms_issued counts the delete_self_lock commands that disarm the devices' dead man's switch (amendment n); both are totals over all attempts of the step. For step fleet, fleet_refs_invalid counts the inventory references that cannot name a Fleet host (anything but Fleet's numeric host ID) and were skipped, each once (plan M17 amendment 2026-12-15 ac).",
	},
	CodeOrganizationDeletionStepFailed: {
		Code: CodeOrganizationDeletionStepFailed, Emitted: true,
		Description: "A step of an organization's deletion failed and is retried in the next round (actor: system).",
		Params:      []string{"slug", "step", "error_code"},
		Outcomes:    []Outcome{OutcomeFailure},
		Note:        "Platform pseudo-organization; recorded once per step and error code until the step succeeds (the worker metric paddock_offboarding_step_failing shows a failure for as long as it lasts). error_code is authentik_unavailable, fleet_unavailable, fleet_host_refused (step fleet: Fleet refused to delete one host of the organization; the step does not skip it), object_store_unavailable, object_retained (Object Lock keeps objects of the organization), valkey_unavailable, outbox_pending (unpublished outbox rows of the organization), audit_writer_pending (step audit_final: the audit writer has not acknowledged the final verification more than one hour after the request), database_error, signing_unavailable (step devices: the uninstall commands could not be signed) or finalize_waiting (step devices or tombstone, after more than one hour waiting for organization transactions that were open when the deletion started). step uninstalls: the worker's issue of the deletion's uninstalls while the deletion is pending (plan M17 amendment x).",
	},
	CodeOrganizationDeletionUninstallsIssued: {
		Code: CodeOrganizationDeletionUninstallsIssued, Emitted: true,
		Description: "The worker issued the command uninstall (mode leave) to every active device of an organization whose deletion is pending (actor: system); the grace period starts now.",
		Params:      []string{"slug", "uninstalls_issued", "uninstalls_skipped", "delete_after"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Platform pseudo-organization; recorded once per deletion request; the devices' uninstalls record no device.uninstall_requested. uninstalls_skipped counts active devices with an open uninstall or an open Lock or Destroy.",
	},
	CodeOrganizationDeleted: {
		Code: CodeOrganizationDeleted, Emitted: true,
		Description: "The worker deleted an organization's data and left its tombstone in status deleted (actor: system).",
		Params:      []string{"slug", "devices_offboarded", "devices_pending_dropped", "rows_deleted", "objects_deleted", "authentik_objects_deleted", "fleet_hosts_deleted", "fleet_refs_invalid", "audit_final_outcome"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Platform pseudo-organization. The audit evidence of the organization is kept until its retention ends. The counts are the sums of the steps' counts (organization.deletion_step_completed), lower bounds when a worker stopped inside a step. audit_final_outcome is verified or failed, the outcome of the final verification of the organization's audit chain (ADR 0052 decision 6); failed does not stop the deletion and raises PaddockAuditFinalVerificationFailed. devices_pending_dropped counts the devices still pending approval that were deleted without an uninstall: they never received a bundle and cannot verify one (plan M17 amendment m point 1). fleet_refs_invalid counts the inventory references that cannot name a Fleet host and were skipped by the step fleet (plan M17 amendment 2026-12-15 ac).",
	},
	CodePlatformOffboardedDeviceUninstalled: {
		Code: CodePlatformOffboardedDeviceUninstalled, Emitted: true,
		Description: "A device of a deleted organization reported that it removed Paddock (actor: system).",
		Params:      []string{"device_id", "organization_id"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Platform pseudo-organization; the device's platform record and cache keys are deleted.",
	},
	CodePlatformDeletedOrganizationAuditRead: {
		Code: CodePlatformDeletedOrganizationAuditRead, Emitted: true,
		Description: "A platform administrator read the retained audit evidence of a deleted organization (ADR 0052 decision 7).",
		Params:      []string{"organization_id", "slug", "resource", "export_id", "from_day", "to_day", "purpose"},
		Outcomes:    adminOutcomes,
		Note:        "Platform pseudo-organization; recorded for every attempt. resource is audit_events (a page of the log), audit_exports (the list of evidence exports), audit_export_request (a new export, with from_day, to_day and purpose; step-up) or audit_export_download (with export_id). An organization that is not deleted, or a caller who is no platform administrator, is answered not_found.",
	},
	CodeAuditEventAfterRetirement: {
		Code: CodeAuditEventAfterRetirement, Emitted: true,
		Description: "The audit writer received an event of an organization whose log was closed for its deletion and recorded it here instead of dropping it (actor: system audit-writer).",
		Params:      []string{"organization_id", "original_code", "original_event_id"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Platform pseudo-organization. Written instead of an event of a retired organization (plan M17 decision 16): the event's own params are not kept; the audit writer's own records of an evidence export (audit.export_completed, retention.purged of store audit_exports) keep their code and params instead. The event ID is derived from original_event_id, so a redelivery is recorded once.",
	},
	CodeOrganizationAuditRetirementRequested: {
		Code: CodeOrganizationAuditRetirementRequested, Emitted: true,
		Description: "The organization deletion asked the audit writer for the final verification of the organization's audit chain and to close its log (actor: system).",
		Params:      []string{"organization_id", "slug"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Platform pseudo-organization; recorded once per deletion by step audit_final (plan M17 amendment 2026-11-15 o). The audit writer then records audit.chain_verified or audit.chain_verification_failed with final true in the organization's own log.",
	},
	CodePlatformMFAEnrolMarksSeeded: {
		Code: CodePlatformMFAEnrolMarksSeeded, Emitted: true,
		Description: "The worker's one-time seed after the upgrade marked the administrators without a passkey (paddock_mfa_enrol_at_login), so that they set one up at their next sign-in instead of being denied (ADR 0053 decision 4).",
		Params:      []string{"marked", "totp_only", "organizations"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "Recorded only when the seed marked at least one account. marked counts the accounts marked, totp_only those of them with only an authenticator app, organizations the organizations with a marked account (the platform group not counted). Failure when a mark failed after others were written: marked is the count written; the unmarked accounts need a sign-in setup link. No usernames; Authentik's event log holds the per-account changes. Actor is the system actor worker. Platform pseudo-organization.",
	},
	CodePlatformMFAEnrolMarksCleared: {
		Code: CodePlatformMFAEnrolMarksCleared, Emitted: true,
		Description: "The worker removed the enrolment mark of administrators who have set up a passkey (ADR 0053 decision 4).",
		Params:      []string{"cleared"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure},
		Note:        "Recorded only for a round that removed at least one mark; cleared counts them. Failure when a removal failed after others were written; the next round retries it. No usernames. Actor is the system actor worker. Platform pseudo-organization.",
	},
	CodeOrganizationInactiveDenied: {
		Code: CodeOrganizationInactiveDenied, Emitted: true,
		Description: "An action was refused because its organization is being deleted or was deleted (403 organization_inactive). Actor and target are those of the refused attempt.",
		Params:      []string{"organization_id", "attempted_code", "status"},
		Outcomes:    []Outcome{OutcomeDenied},
		Note:        "Platform pseudo-organization: nothing is written into an organization that is being deleted. organization_id names the refused organization, attempted_code the action's own code (not recorded in addition), status is deleting or deleted. The organization's unavailability wins over every other outcome: an attempt refused before the gate (missing step-up, role, MCP guard) or failing after it is recorded here as well, once, when the gate refuses its own record, and is answered with organization_inactive.",
	},
	CodeUserEnrolmentLinkCreated: {
		Code: CodeUserEnrolmentLinkCreated, Emitted: true,
		Description: "An organization administrator created a one-time sign-in setup link for a user of the organization (ADR 0053 decision 1): valid 24 hours; the account sets up a passkey if it has none, and a password only if Paddock created the account and it has none. A new link ends every older one.",
		Params:      []string{"username", "previous_links_revoked"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied, OutcomeUnknown},
		Note:        "The link is shown once to the administrator and never recorded. previous_links_revoked counts the account's older links ended before it was issued; when they cannot be ended no link is issued (failure upstream_unavailable, param absent). Denied with step_up_required without a fresh step-up, forbidden for another role. Failure with not_found, invalid_state (the user is locked, deactivated, not provisioned in the identity provider, or a direct member of paddock.platform.admins) or upstream_unavailable.",
	},
	CodePlatformEnrolmentLinkCreated: {
		Code: CodePlatformEnrolmentLinkCreated, Emitted: true,
		Description: "The operator created a one-time sign-in setup link for an administrator account with paddock-server admin enrolment-link (ADR 0053 decision 1, plan M12h-2 amendment f addendum b): a platform administrator or an organization account with a portal role (admins, operators or auditors) created by hand in the identity provider; valid 24 hours; the account sets up a passkey if it has none, and a password if it has none unless it is connected to an upstream identity source (SCIM included). A new link ends every older one.",
		Params:      []string{"username", "organization_id", "passkey_only", "previous_links_revoked"},
		Outcomes:    []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeUnknown},
		Note:        "The link is printed once on the host and never recorded. organization_id is the organization of the account's role group, absent for a platform administrator without an organization role and when the attempt failed before the account was found; the target type is user for an organization account, platform_admin otherwise. passkey_only is false when the command marked the account (attribute paddock_password_by_link) so that the link may set a password, true for an account connected to an upstream identity source (a source connection or a SCIM source user), whose link sets up only the passkey; absent when the attempt failed before that. previous_links_revoked counts the account's older links ended before it was issued; when they cannot be ended no link is issued (failure upstream_unavailable, param absent). Failure with invalid_state when the account holds no portal role (not a direct member of paddock.platform.admins or of an organization's admins, operators or auditors group, or the group's organization does not exist or was deleted), when the group's organization is being deleted (organization_id present), when its role assignment is ambiguous (role groups of several organizations, or several role groups of one organization, as the portal sign-in denies it too; the fix is to remove the extra group memberships in the identity provider), or when it is deactivated, upstream_unavailable when the identity provider failed. Actor is the system actor paddock-server admin. Platform pseudo-organization.",
	},
	CodeUserOffboardingStarted: {
		Code: CodeUserOffboardingStarted, Emitted: true,
		Description: "An organization administrator started the offboarding of a user (plan M20 decision 24): the chosen steps run in a fixed order, each through its own audited action under the correlation ID of this event.",
		Params:      []string{"offboarding_id", "username", "steps", "reason"},
		Outcomes:    adminOutcomes,
		Note:        "steps lists the chosen steps in the order they run (lock_user, remove_group_memberships, remove_login_assignments, remove_profile_assignments, remove_device_ownership, rotate_local_admin, revoke_api_tokens, delete_user). Offboarding never locks, retires or uninstalls a device and never changes portal role groups. Failure with invalid_request (confirm_username is not the user's name, the reason is not 2 to 500 characters long, or a step is unknown), invalid_state (an offboarding of the user is running) or not_found; denied with forbidden for another role. offboarding_id is absent when the attempt failed before the record existed.",
	},
	CodeUserOffboardingCompleted: {
		Code: CodeUserOffboardingCompleted, Emitted: true,
		Description: "The steps of a user offboarding, or of its retry, have run (plan M20 decision 24); the record is completed, or completed_with_errors when a step failed.",
		Params:      []string{"offboarding_id", "username", "state", "results", "interrupted"},
		Outcomes:    adminOutcomes,
		Note:        "results maps each step of the record to done, failed or skipped; the record itself names the reason of every failed or skipped step. Recorded under the correlation ID of the user.offboarding_started or user.offboarding_retried it concludes. A run still running 60 minutes after it started (a server restart) is closed by the worker's retention round: actor system, interrupted true, its unfinished steps failed with interrupted; the request that started the run then records nothing more.",
	},
	CodeUserOffboardingRetried: {
		Code: CodeUserOffboardingRetried, Emitted: true,
		Description: "An organization administrator ran the failed steps of a user offboarding again (plan M20 decision 27); the steps' own events and the user.offboarding_completed that follows share this event's correlation ID.",
		Params:      []string{"offboarding_id", "username", "steps"},
		Outcomes:    adminOutcomes,
		Note:        "steps lists the failed steps that run again. Failure with invalid_state (the offboarding is running or has no failed step) or not_found; denied with forbidden for another role.",
	},
	CodeOrganizationProvisioningAbandoned: {
		Code: CodeOrganizationProvisioningAbandoned, Emitted: true,
		Description: "The worker moved an organization that stayed in status provisioning for more than 5 minutes to provisioning_failed (actor: system): its create stopped between its transactions, for example on an API restart. The organization can now be created again with the same slug or deleted.",
		Params:      []string{"slug", "age_seconds"},
		Outcomes:    []Outcome{OutcomeSuccess},
		Note:        "Platform pseudo-organization; recorded once per abandoned provisioning. age_seconds is the time since the provisioning started. The create's own organization.created event keeps its outcome (usually unknown with error_code reaped) and is not rewritten.",
	},
	CodeActionFinalizedUnknown: {
		Code: CodeActionFinalizedUnknown, Emitted: false,
		Description: "Metric label of the reaper. The reaper finalizes a stuck action with outcome unknown under the original action code; this code is never emitted as an event.",
	},
}

// Lookup returns the definition of a registered code.
func Lookup(c Code) (Definition, bool) {
	d, ok := registry[c]
	return d, ok
}

// Registered reports whether c is part of the registry and may be emitted as an event.
func (c Code) Registered() bool {
	d, ok := registry[c]
	return ok && d.Emitted
}

// Definitions returns all registry entries sorted by code.
func Definitions() []Definition {
	out := make([]Definition, 0, len(registry))
	for _, d := range registry {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Code < out[j].Code })
	return out
}
