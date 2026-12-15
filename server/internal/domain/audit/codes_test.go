package audit

import (
	"slices"
	"strings"
	"testing"
)

// TestM8sCodes: the codes of plan M8s §6.4 are registered with their params in the documented order and their
// outcomes, and the existing privilege and managed-file codes carry the effective class and the path tier.
func TestM8sCodes(t *testing.T) {
	all := []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied}
	for _, tc := range []struct {
		code     Code
		params   []string
		outcomes []Outcome
	}{
		{CodeAdminSessionsRevoked, []string{"reason", "sessions", "old_role", "new_role"}, []Outcome{OutcomeSuccess, OutcomeFailure}},
		{CodePlatformSessionsEnded, []string{"generation", "identity_users", "identity_sessions_ended"}, all},
		{CodePermissionProfileRootGrantConfirmed, []string{"name", "effective_class", "commands"}, all},
		{CodeManagedFileSensitiveConfirmed, []string{"path", "device_group_id", "tier"}, all},
		{CodeOrganizationSecurityReviewRequired, []string{"root_grant_profiles", "sensitive_files", "denied_files"}, []Outcome{OutcomeSuccess}},
		{CodeDeviceHeaderObjectRejected, []string{"generation", "volume", "declared_size", "object_size"}, []Outcome{OutcomeFailure}},
		{CodeSettingsManagedFilesChanged, []string{"old_operator_roots", "operator_roots", "change_set_id", "rollout", "rollout_id", "urgent_reason"}, all},
	} {
		if !tc.code.Registered() {
			t.Errorf("%s is not registered", tc.code)
			continue
		}
		d, _ := Lookup(tc.code)
		if !slices.Equal(d.Params, tc.params) || !slices.Equal(d.Outcomes, tc.outcomes) {
			t.Errorf("%s: params %v outcomes %v, want %v %v", tc.code, d.Params, d.Outcomes, tc.params, tc.outcomes)
		}
	}

	for code, after := range map[Code][2]string{
		CodePermissionProfileCreated: {"root_equivalent", "effective_class"},
		CodePermissionProfileUpdated: {"root_equivalent", "effective_class"},
		CodeProfileAssignmentCreated: {"root_equivalent", "effective_class"},
		CodeProfileAssignmentUpdated: {"root_equivalent", "effective_class"},
		CodeManagedFileCreated:       {"group", "tier"},
		CodeManagedFileUpdated:       {"group", "tier"},
	} {
		d, _ := Lookup(code)
		i := slices.Index(d.Params, after[0])
		if i < 0 || i+1 >= len(d.Params) || d.Params[i+1] != after[1] {
			t.Errorf("%s: params %v, want %s directly after %s", code, d.Params, after[1], after[0])
		}
	}
}

// TestM8uCodes: the codes of plan M8u §6.4 are registered with their params in the documented order and their
// outcomes.
func TestM8uCodes(t *testing.T) {
	all := []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied}
	for _, tc := range []struct {
		code     Code
		params   []string
		outcomes []Outcome
	}{
		{CodePlatformAutoUnsealEnabled, []string{"disclaimer_version", "acknowledgement", "previous_state"}, all},
		{CodePlatformAutoUnsealDisabled, []string{"previous_state", "method"}, all},
		{CodePlatformOpenBaoAutoUnsealed, []string{"unseals", "last_unseal_at", "failures", "last_failure_at", "last_failure_reason"}, []Outcome{OutcomeSuccess, OutcomeFailure}},
	} {
		d, ok := Lookup(tc.code)
		if !ok || !tc.code.Registered() || !d.Emitted {
			t.Errorf("%s is not registered as emitted", tc.code)
			continue
		}
		if !slices.Equal(d.Params, tc.params) || !slices.Equal(d.Outcomes, tc.outcomes) {
			t.Errorf("%s: params %v outcomes %v, want %v %v", tc.code, d.Params, d.Outcomes, tc.params, tc.outcomes)
		}
	}
}

// TestM8bCodes: the codes of plan M8b decision 9 are registered as emitted with their params in the documented
// order and their outcomes.
func TestM8bCodes(t *testing.T) {
	success := []Outcome{OutcomeSuccess}
	successFailure := []Outcome{OutcomeSuccess, OutcomeFailure}
	chain := []string{"run_id", "trigger", "from_day", "to_day", "days", "objects"}
	for _, tc := range []struct {
		code     Code
		params   []string
		outcomes []Outcome
	}{
		{"device.event_gap", []string{"from_seq", "to_seq", "event_seq_high", "first_seen_at", "last_contact_at"}, success},
		{"device.event_gap_filled", []string{"from_seq", "to_seq", "reported_at"}, success},
		{"device.event_seq_reset", []string{"previous_high", "reported_high", "events_seen"}, success},
		{"device.clock_drift", []string{"offset_s", "threshold_s", "last_contact_at"}, success},
		{"device.clock_drift_cleared", []string{"offset_s", "threshold_s", "since"}, success},
		{"audit.chain_verified", append(slices.Clone(chain), "final"), success},
		{"audit.chain_verification_failed", append(slices.Clone(chain), "problem_count", "problems", "final"), []Outcome{OutcomeFailure}},
		{"admin.role_granted", []string{"role", "username", "authentik_pk", "group", "baseline"}, successFailure},
		{"admin.role_revoked", []string{"role", "username", "authentik_pk", "group"}, successFailure},
	} {
		d, ok := Lookup(tc.code)
		if !ok || !tc.code.Registered() || !d.Emitted || d.Description == "" {
			t.Errorf("%s is not registered as emitted with a description", tc.code)
			continue
		}
		if !slices.Equal(d.Params, tc.params) || !slices.Equal(d.Outcomes, tc.outcomes) {
			t.Errorf("%s: params %v outcomes %v, want %v %v", tc.code, d.Params, d.Outcomes, tc.params, tc.outcomes)
		}
	}
}

// TestM14AdminLoginAndSource: admin.login documents the channel and the renewal of an MCP session, and SourceOf says
// mcp for the MCP channel while every other request keeps the source of its actor type (plan M14 §3.2 item 8).
func TestM14AdminLoginAndSource(t *testing.T) {
	d, ok := Lookup(CodeAdminLogin)
	if !ok || !slices.Contains(d.Params, "channel") || !slices.Contains(d.Params, "renewal") {
		t.Fatalf("admin.login params: %v", d.Params)
	}
	if d.Description != "An administrator signed in to the portal or opened an MCP session, or a sign-in was rejected." {
		t.Fatalf("admin.login description: %q", d.Description)
	}
	for _, tc := range []struct{ actor, channel, want string }{
		{ActorAdmin, "mcp", SourceMCP},
		{ActorPlatformAdmin, "mcp", SourceMCP},
		{ActorAdmin, "", SourcePortal},
		{ActorPlatformAdmin, "", SourcePlatform},
		{ActorAPIToken, "", SourceAPI},
		{ActorAnonymous, "", SourcePortal},
		{ActorSystem, "", SourceSystem},
		{ActorAdmin, "portal", SourcePortal},
	} {
		if got := SourceOf(tc.actor, tc.channel); got != tc.want {
			t.Errorf("SourceOf(%q, %q) = %q, want %q", tc.actor, tc.channel, got, tc.want)
		}
	}
}

// TestM14PolicyCodes: the MCP policy and write opt-in codes of plan M14 §6.3 are registered as emitted with their
// params in the documented order and the administrator outcomes.
func TestM14PolicyCodes(t *testing.T) {
	all := []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied}
	policy := []string{"enabled", "write_enabled", "mode", "allowed_count"}
	for _, tc := range []struct {
		code   Code
		params []string
	}{
		{"organization.mcp_policy_changed", policy},
		{"platform.mcp_policy_changed", policy},
		{"admin.mcp_write_enabled", []string{"role"}},
		{"admin.mcp_write_disabled", []string{"role"}},
	} {
		d, ok := Lookup(tc.code)
		if !ok || !tc.code.Registered() || !d.Emitted || d.Description == "" {
			t.Errorf("%s is not registered as emitted with a description", tc.code)
			continue
		}
		if !slices.Equal(d.Params, tc.params) || !slices.Equal(d.Outcomes, all) {
			t.Errorf("%s: params %v outcomes %v, want %v %v", tc.code, d.Params, d.Outcomes, tc.params, all)
		}
	}
}

// TestM9NotificationCodes: the destination codes of plan M9 §6.3 are registered as emitted with their params in the
// documented order and their outcomes.
func TestM9NotificationCodes(t *testing.T) {
	all := []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied}
	created := []string{"name", "type", "url_display", "recipient_count", "filter_mode", "codes_count", "pseudonymize_users",
		"include_params", "heartbeat_interval_s", "email_min_interval_s", "enabled"}
	for _, tc := range []struct {
		code     Code
		params   []string
		outcomes []Outcome
	}{
		{CodeNotificationDestinationCreated, created, all},
		{CodeNotificationDestinationUpdated, append(slices.Clone(created), "changed", "cursor"), all},
		{CodeNotificationDestinationDeleted, []string{"name", "type"}, all},
		{CodeNotificationDestinationSecretRotated, []string{"name"}, all},
		{CodeNotificationTestRequested, []string{"name", "type", "destination_id"}, all},
		{CodeNotificationTestSent, []string{"name", "type", "destination_id", "requested_by", "error"}, []Outcome{OutcomeSuccess, OutcomeFailure}},
		{CodeNotificationPseudonymResolved, []string{"pseudonym"}, all},
		{CodeNotificationDelivered, []string{"destination", "destination_id", "kind", "forward_from", "forward_to", "count", "attempts", "resumed"}, []Outcome{OutcomeSuccess}},
		{CodeNotificationDestinationStalled, []string{"destination", "destination_id", "since_s", "last_error", "forward_seq"}, []Outcome{OutcomeSuccess}},
		{CodeNotificationDestinationResumed, []string{"destination", "destination_id", "stalled_for_s", "forward_from", "forward_to"}, []Outcome{OutcomeSuccess}},
	} {
		d, ok := Lookup(tc.code)
		if !ok || !tc.code.Registered() || !d.Emitted || d.Description == "" {
			t.Errorf("%s is not registered as emitted with a description", tc.code)
			continue
		}
		if !slices.Equal(d.Params, tc.params) || !slices.Equal(d.Outcomes, tc.outcomes) {
			t.Errorf("%s: params %v outcomes %v, want %v %v", tc.code, d.Params, d.Outcomes, tc.params, tc.outcomes)
		}
	}
}

// TestChangeSetParams (plan M11 decision 19): every code of a configuration write that records a change set allows the
// params that name it, each once.
func TestChangeSetParams(t *testing.T) {
	for _, code := range []Code{CodeConfigApplied, CodeManagedFileCreated, CodeManagedFileUpdated, CodeManagedFileDeleted,
		CodeManagedUnitCreated, CodeManagedUnitUpdated, CodeManagedUnitDeleted, CodePackageHoldCreated, CodePackageHoldUpdated,
		CodePackageHoldDeleted, CodeSettingsUpdatesChanged, CodeSettingsLoginChanged, CodeSettingsPrivacyChanged,
		CodeSettingsManagedFilesChanged, CodeSettingsWatchedUnitsChanged, CodePermissionProfileCreated,
		CodePermissionProfileUpdated, CodePermissionProfileDeleted, CodeProfileAssignmentCreated, CodeProfileAssignmentUpdated,
		CodeProfileAssignmentDeleted, CodeDeviceGroupCreated, CodeDeviceGroupUpdated, CodeDeviceGroupDeleted, CodeUserDeleted, CodeUserGroupDeleted} {
		d, _ := Lookup(code)
		for _, p := range []string{"change_set_id", "rollout", "rollout_id", "urgent_reason"} {
			if n := slices.Index(d.Params, p); n < 0 || slices.Index(d.Params[n+1:], p) >= 0 {
				t.Errorf("%s: param %s is missing or repeated in %v", code, p, d.Params)
			}
		}
	}
}

// TestM15BackupCodes: the target, schedule and run codes of plan M15 §6.4 are registered with their params, none of
// which names a credential.
func TestM15BackupCodes(t *testing.T) {
	all := []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied}
	target := []string{"target_id", "name", "type", "enabled", "host_revision"}
	for _, tc := range []struct {
		code   Code
		params []string
	}{
		{CodePlatformBackupTargetCreated, target},
		{CodePlatformBackupTargetUpdated, append(slices.Clone(target), "change")},
		{CodePlatformBackupTargetDeleted, target},
		{CodePlatformBackupTargetTested, target},
		{CodePlatformBackupScheduleChanged, []string{"full_interval_hours", "openbao_interval_hours",
			"fleet_interval_hours", "escrow_interval_hours", "retention_full", "openbao_keep_days", "fleet_keep_days"}},
		{CodePlatformBackupRunRequested, []string{"kinds", "label"}},
	} {
		d, ok := Lookup(tc.code)
		if !ok || !tc.code.Registered() || d.Description == "" {
			t.Errorf("%s is not registered as emitted with a description", tc.code)
			continue
		}
		if !slices.Equal(d.Params, tc.params) || !slices.Equal(d.Outcomes, all) {
			t.Errorf("%s: params %v outcomes %v, want %v %v", tc.code, d.Params, d.Outcomes, tc.params, all)
		}
		for _, p := range d.Params {
			for _, secret := range []string{"password", "secret", "access_key", "credentials"} {
				if strings.Contains(p, secret) {
					t.Errorf("%s: param %s names a credential", tc.code, p)
				}
			}
		}
	}
}

// TestM15BackupKeyCodes: the backup key codes of plan M15 §6.4 are registered with their params, none of which can
// carry the key text or the typed characters.
func TestM15BackupKeyCodes(t *testing.T) {
	all := []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied}
	for _, tc := range []struct {
		code   Code
		params []string
	}{
		{CodePlatformBackupKeyGenerated, []string{"key_id", "fingerprint", "rotation", "legacy"}},
		{CodePlatformBackupKeyConfirmed, []string{"key_id", "fingerprint", "rotated_from", "attempts"}},
		{CodePlatformBackupKeyDiscarded, []string{"key_id", "attempts"}},
	} {
		d, ok := Lookup(tc.code)
		if !ok || !tc.code.Registered() || d.Description == "" {
			t.Errorf("%s is not registered as emitted with a description", tc.code)
			continue
		}
		if !slices.Equal(d.Params, tc.params) || !slices.Equal(d.Outcomes, all) {
			t.Errorf("%s: params %v outcomes %v, want %v %v", tc.code, d.Params, d.Outcomes, tc.params, all)
		}
		for _, p := range d.Params {
			if p == "key" || p == "text" || p == "answer" || p == "positions" {
				t.Errorf("%s: param %s could carry key material", tc.code, p)
			}
		}
	}
}

// TestBackupRunCodes: the backup role's run events carry the params of plan M15 §6.4, with completed_at since the
// event follows the round's mirror (decisions-alpha9 item 79), and one outcome each.
func TestBackupRunCodes(t *testing.T) {
	params := []string{"run_id", "kind", "label", "bytes", "duration_s", "completed_at", "targets_ok", "targets_failed",
		"error_class"}
	for code, outcome := range map[Code]Outcome{CodePlatformBackupCompleted: OutcomeSuccess, CodePlatformBackupFailed: OutcomeFailure} {
		d, ok := Lookup(code)
		if !ok || !d.Emitted || d.Description == "" {
			t.Errorf("%s is not registered as emitted with a description", code)
			continue
		}
		if !slices.Equal(d.Params, params) || !slices.Equal(d.Outcomes, []Outcome{outcome}) {
			t.Errorf("%s: params %v outcomes %v", code, d.Params, d.Outcomes)
		}
	}
}

// TestOrganizationProvisioningAbandonedCode (PDK-1340): the worker's sweep of an abandoned provisioning is a registered,
// emitted code with the params slug and age_seconds, outcome success only, and a MSGID that fits RFC 5424.
func TestOrganizationProvisioningAbandonedCode(t *testing.T) {
	d, ok := Lookup(CodeOrganizationProvisioningAbandoned)
	if !ok || !d.Emitted || d.Description == "" || d.Note == "" {
		t.Fatalf("%s is not registered as emitted with a description and a note", CodeOrganizationProvisioningAbandoned)
	}
	if !slices.Equal(d.Params, []string{"slug", "age_seconds"}) || !slices.Equal(d.Outcomes, []Outcome{OutcomeSuccess}) {
		t.Errorf("params %v outcomes %v", d.Params, d.Outcomes)
	}
	if got := CodeOrganizationProvisioningAbandoned.MsgID(); got != "organization.provision_abandoned" || len(got) > MaxMsgIDLen {
		t.Errorf("MsgID() = %q", got)
	}
}
