package protocol

import (
	"encoding/json"
	"time"
)

// Problem codes of the device API (RFC 9457 "code" member).
const (
	CodeInvalidRequest   = "invalid_request"
	CodeInvalidSignature = "invalid_signature"
	CodeClockSkew        = "clock_skew"
	CodeReplay           = "replay"
	CodeInvalidToken     = "invalid_token"
	CodeIdentityRevoked  = "identity_revoked"
	CodeUnknownEventType = "unknown_event_type"
	CodeNotFound         = "not_found"
	CodeRateLimited      = "rate_limited"
	CodeBackpressure     = "backpressure"
	CodePayloadTooLarge  = "payload_too_large"
	CodeConflict         = "conflict"
	// CodeAlreadyUploaded refuses a second announcement of a diagnostics bundle (plan M12 decision 2).
	CodeAlreadyUploaded = "already_uploaded"
)

// Problem is the RFC 9457 body of device API errors. 401 responses carry ServerTime.
type Problem struct {
	Type       string     `json:"type"`
	Title      string     `json:"title"`
	Status     int        `json:"status"`
	Code       string     `json:"code"`
	Detail     string     `json:"detail,omitempty"`
	Instance   string     `json:"instance,omitempty"`
	ServerTime *time.Time `json:"server_time,omitempty"`
}

// Key protection values of EnrollRequest.KeyProtection.
const (
	KeyProtectionTPM  = "tpm"
	KeyProtectionFile = "file"
)

// EnrollRequest is the body of POST /v1/enroll.
type EnrollRequest struct {
	Token         string            `json:"token"`
	PublicKey     string            `json:"public_key"` // standard base64 SubjectPublicKeyInfo DER
	KeyProtection string            `json:"key_protection"`
	Hostname      string            `json:"hostname"`
	HardwareUUID  string            `json:"hardware_uuid,omitempty"`
	MachineID     string            `json:"machine_id,omitempty"`
	OSRelease     map[string]string `json:"os_release,omitempty"`
	AgentVersion  string            `json:"agent_version"`
	// EnrollmentMethod is EnrollmentAutoinstall or EnrollmentAdopted; servers of earlier releases ignore it and an
	// agent of an earlier release leaves it out (plan M11 decision 10).
	EnrollmentMethod string `json:"enrollment_method,omitempty"`
}

// Enrollment methods of EnrollRequest.EnrollmentMethod (plan M11 decision 10).
const (
	EnrollmentAutoinstall = "autoinstall"
	EnrollmentAdopted     = "adopted"
)

// EnrollAccepted is the 202 body of POST /v1/enroll.
type EnrollAccepted struct {
	EnrollmentID string `json:"enrollment_id"`
}

// Enrollment states of GET /v1/enroll/{id}.
const (
	EnrollProcessing = "processing"
	EnrollPending    = "pending"
	EnrollActive     = "active"
	EnrollRejected   = "rejected"
)

// EnrollStatus is the body of GET /v1/enroll/{id}.
type EnrollStatus struct {
	Status   string `json:"status"`
	DeviceID string `json:"device_id,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// CheckinRequest is the body of POST /v1/checkin.
type CheckinRequest struct {
	AppliedBundleVersion int64           `json:"applied_bundle_version"`
	AgentVersion         string          `json:"agent_version"`
	SchemaVersions       []int           `json:"schema_versions"`
	Health               json.RawMessage `json:"health,omitempty"`
	EventSeqHigh         int64           `json:"event_seq_high"`
	Arch                 string          `json:"arch,omitempty"` // runtime.GOARCH: ArchAMD64 or ArchARM64
	// OSRelease is the os-release identification of the device (keys id and version_id, as at enrollment); an agent
	// of an earlier release leaves it out and the server keeps the enrollment value (plan M13a decision 14, M2).
	OSRelease map[string]string `json:"os_release,omitempty"`
	// FleetDeviceToken is fleetd's current device token (/opt/orbit/identifier), sent when it changed since the last
	// successful check-in (ADR 0057). Agents before 0.1.0-alpha.11 leave it out.
	FleetDeviceToken string `json:"fleet_device_token,omitempty"`
	// FleetEnrollmentResetAt is when the agent reset fleetd's enrollment to enroll it under its instance identifier,
	// sent until a check-in with the new device token succeeded, at most 24 hours (ADR 0057). Agents before
	// 0.1.0-alpha.11 leave it out.
	FleetEnrollmentResetAt *time.Time `json:"fleet_enrollment_reset_at,omitempty"`
	// SecretsPublicKey is the standard base64 of the device's 32-byte X25519 encryption key (pkg/secretbox), sent
	// until a check-in with it succeeded and again whenever the key changed (plan M22 decision 16). Agents before
	// 0.1.0-alpha.13 leave it out.
	SecretsPublicKey string `json:"secrets_public_key,omitempty"`
}

// ValidFleetDeviceToken reports whether s has the format of fleetd's device token, a lower-case UUID (ADR 0057).
func ValidFleetDeviceToken(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

// Agent architectures of CheckinRequest.Arch.
const (
	ArchAMD64 = "amd64"
	ArchARM64 = "arm64"
)

// AgentUpdate offers an agent release to an eligible device (plan M2b decision 21).
type AgentUpdate struct {
	Version string `json:"version"`
	URL     string `json:"url"`     // presigned GET of the paddockd binary
	SHA256  string `json:"sha256"`  // hex SHA-256 of the binary
	Size    int64  `json:"size"`    // bytes
	Minisig string `json:"minisig"` // standard base64 of the .minisig file
	// Requested is set when an administrator asked this device to install the release now (plan M8d decision 27):
	// the offer ignores the rollout wave, and the agent ignores its update policy for it. Older agents ignore it. A
	// device that already runs the release gets its own version marked requested while the request is open, so that
	// it may upgrade paddock-supervisor and fleetd under the manual policy.
	Requested bool `json:"requested,omitempty"`
	// RequestedAt is when the request was made; the agent handles each request once.
	RequestedAt *time.Time `json:"requested_at,omitempty"`
}

// BundleRef points to a bundle newer than the applied one.
type BundleRef struct {
	Version int64  `json:"version"`
	SHA256  string `json:"sha256"` // hex SHA-256 of the DSSE envelope object
	URL     string `json:"url"`    // presigned GET, valid for 120 s
}

// CheckinResponse is the 200 body of POST /v1/checkin.
type CheckinResponse struct {
	Seq          int64        `json:"seq"`
	ServerTime   time.Time    `json:"server_time"`
	Bundle       *BundleRef   `json:"bundle"`
	NextCheckinS int          `json:"next_checkin_s"`
	AgentUpdate  *AgentUpdate `json:"agent_update"`
	// Commands are the device's pending commands, each a DSSE envelope verified with pkg/command (plan M4a
	// decision 3).
	Commands []json.RawMessage `json:"commands"`
	// TimeTicket is the organization's newest time ticket (DSSE, pkg/timeticket), absent until the first one was
	// issued (plan M4c decision 14).
	TimeTicket json.RawMessage `json:"time_ticket,omitempty"`
}

// Command result statuses of CommandResult.Status.
const (
	CommandSucceeded = "succeeded"
	CommandFailed    = "failed"
)

// MaxCommandResult bounds the result object of POST /v1/commands/{command_id}/result.
const MaxCommandResult = 4 << 10

// CommandResult is the body of POST /v1/commands/{command_id}/result. Result is a JSON object of at most
// MaxCommandResult bytes; it never carries secrets.
type CommandResult struct {
	Status string          `json:"status"`
	Result json.RawMessage `json:"result,omitempty"`
}

// MaxDiagnosticsObject bounds the sealed diagnostics bundle of POST /v1/diagnostics (ADR 0048 decision 2).
const MaxDiagnosticsObject = 32 << 20

// DiagnosticsRequest is the body of POST /v1/diagnostics (plan M12 decision 2): the delivered collect_status command
// and the facts of the sealed bundle the device uploads next — hex SHA-256 and size of the sealed object, and the
// standard base64 AES-GCM nonce and the data key wrapped to the bundle's escrow_wrap key.
type DiagnosticsRequest struct {
	CommandID  string `json:"command_id"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	Nonce      string `json:"nonce"`
	WrappedDEK string `json:"wrapped_dek"`
	// KeyVersion is the version of escrow-wrap the data key is wrapped with (PDK-749, additive under ADR 0013): an
	// agent before it omits the field.
	KeyVersion int `json:"key_version,omitempty"`
}

// DiagnosticsResponse answers POST /v1/diagnostics with the presigned PUT of the bundle's object.
type DiagnosticsResponse struct {
	DiagnosticsID string `json:"diagnostics_id"`
	UploadURL     string `json:"upload_url"`
}

// Device event types accepted by POST /v1/events (closed set, plan M2a decision 14, M2b decision 23, M3a decision
// 10, M3b decision 5).
const (
	EventBundleApplied        = "bundle.applied"
	EventBundleRejected       = "bundle.rejected"
	EventConfigDriftCorrected = "config.drift_corrected"
	EventAgentUpdated         = "agent.updated"
	EventAgentUpdateFailed    = "agent.update_failed"
	EventAgentRolledBack      = "agent.rolled_back"
	EventAgentEventsDropped   = "agent.events_dropped"
	EventSessionLogin         = "session.login"
	// Identity and privileges on the device (plan M3b decision 5).
	EventLoginApplied               = "login.applied"
	EventLoginApplyFailed           = "login.apply_failed"
	EventUserLockApplied            = "user.lock_applied"
	EventLoginsSuspensionApplied    = "logins.suspension_applied"
	EventSudoApplyFailed            = "sudo.apply_failed"
	EventSudoUserUnresolved         = "sudo.user_unresolved"
	EventTamperSudoGroupMember      = "tamper.sudo_group_member"
	EventTamperSudoersDFile         = "tamper.sudoers_d_file"
	EventTamperSudoersChanged       = "tamper.sudoers_changed"
	EventTamperProtectedFileChanged = "tamper.protected_file_changed"
	// The agent held himmelblaud stopped around one of its own package transactions (PDK-983, decisions §45).
	EventLoginNSSShield = "login.nss_shield"
	// Managed local administrator (plan M4a decisions 15, 16 and 18).
	EventLocalAdminRotated        = "local_admin.rotated"
	EventLocalAdminRotationFailed = "local_admin.rotation_failed"
	EventLocalAdminLogin          = "local_admin.login"
	EventTamperLocalAdminChanged  = "tamper.local_admin_changed"
	// Disk encryption (plan M4b decision 12).
	EventTamperKeyslotChanged = "tamper.keyslot_changed"
	// Revocation (plan M4c decision 3): a device enrolled before M4c pinned the revocation keys of its first bundle
	// that carried them (trust on first use).
	EventRevocationTrustPinnedTOFU = "revocation.trust_pinned_tofu"
	// paddock-revoke refused a revocation token; nothing changed on the device (plan M4c decision 11).
	EventRevocationRefused = "revocation.refused"
	// Mutual watch (plan M5a decision 5): a unit Paddock keeps running (fleetd's orbit.service) was found stopped;
	// the agent starts it again.
	EventTamperServiceStopped = "tamper.service_stopped"
	// Update management (plan M5b decision 6): one finished run of regular or security updates.
	EventUpdatesRun = "updates.run"
	// Supervisor package update (plan M8d decision 33): the outcome of one installation of the current release's
	// paddock-supervisor package; only sent by agents that received supervisor_packages in a bundle.
	EventAgentSupervisorUpdated = "agent.supervisor_updated"
	// Uninstall (plan M8d decision 40): the final report of `paddockd uninstall`, sent once after the command
	// uninstall; the device is retired by it.
	EventAgentUninstalled = "agent.uninstalled"
	// In-place encryption (plan M8e decision 9): the phases of a conversion; each event carries conversion_id.
	EventDiskConversionPrepared  = "disk.conversion_prepared"  // data: {conversion_id, layout, volume, data_bytes}
	EventDiskConversionStarted   = "disk.conversion_started"   // data: {conversion_id, volume, init_s, init_result, after_cancel}
	EventDiskConversionCompleted = "disk.conversion_completed" // data: {conversion_id, volume, data_bytes, duration_s}
	EventDiskConversionFailed    = "disk.conversion_failed"    // data: {conversion_id, stage, reason, volume}
	EventDiskConversionAborted   = "disk.conversion_aborted"   // data: {conversion_id, by}
	// The abort could not neutralize the prepared initrds (plan M8e item 18, amendment 2026-10-30): a restart before
	// the cleanup finished may still encrypt the disk.
	EventDiskConversionNeutralizeFailed = "disk.conversion_neutralize_failed" // data: {conversion_id, reason}
	// The unlock path of a converted disk could not be reinstalled after a cleanup had removed it (plan M8e decision 18,
	// amendment 2026-10-30): an initrd the disarm of a cancelled conversion neutralized cannot open the disk until then.
	EventDiskConversionUnlockRestoreFailed = "disk.conversion_unlock_restore_failed" // data: {conversion_id, reason}
	// Software catalog (plan M13a decision 24): what the software reconciler changed or could not apply.
	EventSoftwareInstalled   = "software.installed"    // data: SoftwareChange{reason: first_install}
	EventSoftwareReinstalled = "software.reinstalled"  // data: SoftwareChange{reason: locally_removed}
	EventSoftwareRemoved     = "software.removed"      // data: SoftwareChange
	EventSoftwareApplyFailed = "software.apply_failed" // data: SoftwareApplyFailed
	// Self-service (plan M13b decision 18, ADR 0049 decision 7): one per operation a user asked for on the device.
	EventSoftwareSelfService = "software.self_service" // data: SoftwareSelfService
	// A user asked for an available application that needs an administrator's approval (plan M13c decision 9). The
	// agent emits it only while its bundle carries a package with approval required, which only a server that knows
	// approvals renders (ADR 0024).
	EventSoftwareRequest = "software.request" // data: SoftwareRequest
	// A user withdrew a pending software request on the device (PDK-811b, decisions §54). The agent emits it only while
	// its bundle's software section sets RequestWithdraw: a server before it rejected an unknown type with the whole
	// batch (ADR 0024).
	EventSoftwareRequestWithdrawn = "software.request_withdrawn" // data: SoftwareRequestWithdrawn
	// Reboot management (ADR 0058, plan M20): the agent emits them only in answer to a bundle with a reboot section,
	// which only a server that knows the section renders (ADR 0024).
	EventRebootDeferred  = "reboot.deferred"  // data: {deferrals_used, max_deferrals}
	EventRebootPerformed = "reboot.performed" // data: {pending_since, deferrals_used}; after the restart
	EventRebootFailed    = "reboot.failed"    // data: {reason: "inhibited" | "command_failed"}
	// The WireGuard guard (plan M22 decisions 59–63, ADR 0066 decision 9): the agent emits them only for a profile of
	// its bundle's network section, which only a server that knows the section renders (ADR 0024).
	EventNetworkProfileDisabled = "network.profile_disabled" // data: NetworkProfileDisabled; once per series
	EventNetworkProfileEnabled  = "network.profile_enabled"  // data: NetworkProfileEnabled; ends a series
)

// NetworkProfileDisabled is the data of network.profile_disabled: the guard took the profile's connection down because
// the server was reachable only without it. HoldSeconds is how long the connection is kept from connecting by itself in
// the first round of the series, 0 for a profile without autoconnect.
type NetworkProfileDisabled struct {
	ProfileID   string `json:"profile_id"`
	Reason      string `json:"reason"`
	HoldSeconds int64  `json:"hold_seconds"`
}

// NetworkProfileEnabled is the data of network.profile_enabled: the guard series of the profile ended.
type NetworkProfileEnabled struct {
	ProfileID string `json:"profile_id"`
	Reason    string `json:"reason"`
}

// Reasons of the network.profile_* events (plan M22 decision 61).
const (
	NetworkReasonServerUnreachable = "server_unreachable"
	NetworkReasonConnected         = "connected"
	NetworkReasonProfileChanged    = "profile_changed"
	NetworkReasonProfileRemoved    = "profile_removed"
)

// RebootStatus is the reboot object of the health report (ADR 0058 decision 5). DueAt is the moment the agent
// restarts the device; State is pending, notified, scheduled, blocked or inhibited. Who deferred is not part of it.
type RebootStatus struct {
	PendingSince  time.Time  `json:"pending_since"`
	DueAt         *time.Time `json:"due_at,omitempty"`
	DeferralsUsed int        `json:"deferrals_used"`
	State         string     `json:"state"`
}

// Outcomes of EventAgentUninstalled: completed when every step is done or skipped, else partial; helper_failed when
// the removal did not start.
const (
	UninstallCompleted = "completed"
	UninstallPartial   = "partial"
	// UninstallHelperFailed: the removal did not start or stopped before removing anything; nothing was removed.
	UninstallHelperFailed = "helper_failed"
)

// MaxUninstallSteps bounds the steps of EventAgentUninstalled.
const MaxUninstallSteps = 32

// AgentUninstalled is the data of agent.uninstalled.
type AgentUninstalled struct {
	CommandID  string            `json:"command_id"`
	Mode       string            `json:"mode"`
	Outcome    string            `json:"outcome"`
	LocalAdmin string            `json:"local_admin"` // removed, kept, kept_last_admin
	TPM        string            `json:"tpm"`         // cleared, requested_at_next_boot, skipped_in_use, not_requested, failed
	Steps      map[string]string `json:"steps"`       // step name → done, skipped or failed:<message>
}

// Outcomes of EventAgentSupervisorUpdated.
const (
	SupervisorOutcomeUpdated       = "updated"
	SupervisorOutcomeInstallFailed = "install_failed"
	SupervisorOutcomeRolledBack    = "rolled_back"
	// SupervisorOutcomeRolledBackUnreachable: the new supervisor ran stable, but the agent could not reach the server
	// within the wait, so the helper rolled back; the agent retries the version later (design contract 8, ADR 0037
	// amendment 2026-10-18).
	SupervisorOutcomeRolledBackUnreachable = "rolled_back_unreachable"
)

// Kinds and results of UpdatesRun.
const (
	UpdatesKindRegular   = "regular"
	UpdatesKindSecurity  = "security"
	UpdatesResultOK      = "ok"
	UpdatesResultFailed  = "failed"
	UpdatesResultTimeout = "timeout"
)

// MaxHeldBack bounds UpdatesRun.HeldBack.
const MaxHeldBack = 50

// UpdatesRun is the data of updates.run: a finished run of regular updates (paddockd updates run) or of the daily
// security updates (unattended-upgrades). HeldBack are the packages the run kept back, at most MaxHeldBack.
type UpdatesRun struct {
	Kind           string    `json:"kind"`
	StartedAt      time.Time `json:"started_at"`
	FinishedAt     time.Time `json:"finished_at"`
	Upgraded       int       `json:"upgraded"`
	HeldBack       []string  `json:"held_back"`
	RebootRequired bool      `json:"reboot_required"`
	Result         string    `json:"result"`
	Error          string    `json:"error,omitempty"`
}

// Reasons of SoftwareChange.
const (
	SoftwareReasonFirstInstall   = "first_install"
	SoftwareReasonLocallyRemoved = "locally_removed"
)

// SoftwareChange is the data of software.installed, software.reinstalled and software.removed.
type SoftwareChange struct {
	Package        string `json:"package"`
	Version        string `json:"version"`
	Intent         string `json:"intent"`
	CatalogEntryID string `json:"catalog_entry_id"`
	Reason         string `json:"reason,omitempty"`
}

// Stages and reasons of SoftwareApplyFailed; the reasons are also those of a failed SoftwareItem.
const (
	SoftwareStageSourceUpdate = "source_update"
	SoftwareStageKeyring      = "keyring"
	SoftwareStageSimulate     = "simulate"
	SoftwareStageInstall      = "install"
	SoftwareStageRemove       = "remove"

	SoftwareFingerprintMismatch   = "fingerprint_mismatch"
	SoftwareWouldRemoveDependents = "would_remove_dependents"
	SoftwareNoCandidate           = "no_candidate"
	SoftwareSourceUnreachable     = "source_unreachable"
	SoftwareConflictingSource     = "conflicting_source"
	SoftwareProtectedAffected     = "protected_package_affected"
	SoftwareDpkgLocked            = "dpkg_locked"
	SoftwareAptFailed             = "apt_failed"
	SoftwareDeferredOffline       = "deferred_offline"
	// SoftwareOutsideWindow is a policy operation that waits for the device's maintenance window (plan M13c decision 6).
	SoftwareOutsideWindow = "outside_window"
	SoftwareNotYetApplied = "not_yet_applied"
	// SoftwareFlatpakMissing fails a required Flatpak application while the flatpak runtime is not installed;
	// SoftwareFlatpakFailed is a flatpak command that failed (plan M13b §3.7 F8, F13).
	SoftwareFlatpakMissing = "flatpak_missing"
	SoftwareFlatpakFailed  = "flatpak_failed"
)

// Actions, outcomes and reasons of SoftwareSelfService (plan M13b §3.1, ADR 0049 decision 6). A failed operation
// carries a reason of SoftwareApplyFailed or one of the self-service failure reasons, a refused one a refusal reason.
const (
	SelfServiceInstall = "install"
	SelfServiceRemove  = "remove"
	SelfServiceUpdate  = "update"

	SelfServiceSucceeded = "succeeded"
	SelfServiceFailed    = "failed"
	SelfServiceRefused   = "refused"

	SelfServiceInterrupted = "interrupted"
	SelfServiceTimeout     = "timeout"

	SelfServiceRequiredByPolicy = "required_by_policy"
	SelfServiceNotInAudience    = "not_in_audience"
)

// SoftwareSelfService is the data of software.self_service: who asked for which operation on which catalog entry and
// how it ended. User is the user name of the asking account (the UPN of a directory user); Package or FlatpakRef
// names the application; Version is the installed version after a succeeded install or update.
type SoftwareSelfService struct {
	User       string `json:"user"`
	EntryID    string `json:"entry_id"`
	Package    string `json:"package,omitempty"`
	FlatpakRef string `json:"flatpak_ref,omitempty"`
	Scope      string `json:"scope"`
	Action     string `json:"action"`
	Outcome    string `json:"outcome"`
	Reason     string `json:"reason,omitempty"`
	Version    string `json:"version,omitempty"`
}

// SoftwareRequest is the data of software.request: the user name of the asking account (the UPN of a directory user),
// the catalog entry it asks for and the user's justification, plain text of at most 500 characters without control
// characters except newlines (maintainer answer Q7). The justification is untrusted input: it never enters audit
// params, logs or problem details. Additive (ADR 0013); a server that does not store it drops it.
type SoftwareRequest struct {
	User          string `json:"user"`
	EntryID       string `json:"entry_id"`
	Justification string `json:"justification,omitempty"`
}

// SoftwareRequestWithdrawn is the data of software.request_withdrawn: the user name of the account that withdrew its
// pending request and the catalog entry the request was for.
type SoftwareRequestWithdrawn struct {
	User    string `json:"user"`
	EntryID string `json:"entry_id"`
}

// SoftwareApplyFailed is the data of software.apply_failed: a package or a source (Source without Package) that could
// not be applied. Error is at most 200 characters.
type SoftwareApplyFailed struct {
	Package string `json:"package,omitempty"`
	Source  string `json:"source,omitempty"`
	Stage   string `json:"stage"`
	Reason  string `json:"reason"`
	Error   string `json:"error"`
}

// TamperServiceStopped is the data of tamper.service_stopped.
type TamperServiceStopped struct {
	Unit string `json:"unit"`
	// State is inactive, failed or missing for a watched third-party unit (plan M9 decision 40); empty for
	// orbit.service, which the agent starts again.
	State string `json:"state,omitempty"`
	// Reason is TamperServiceCycle or TamperServiceCyclePackageActivity for a unit that runs again but was stopped and
	// started since the last check (PDK-1400): State is inactive for a stop and start, failed for an automatic restart
	// after it exited.
	Reason string `json:"reason,omitempty"`
}

// Reasons of a tamper.service_stopped for a stop/start cycle between two checks (PDK-1400): TamperServiceCycle outside
// package activity, TamperServiceCyclePackageActivity during package activity that does not explain the cycle (no
// changed package ships the unit's binary or a library it maps, and needrestart did not name it).
const (
	TamperServiceCycle                = "cycle"
	TamperServiceCyclePackageActivity = "cycle_during_package_activity"
)

// EventTypes is the closed set of event types.
var EventTypes = []string{
	EventBundleApplied, EventBundleRejected, EventConfigDriftCorrected, EventAgentUpdated, EventAgentUpdateFailed,
	EventAgentRolledBack, EventAgentEventsDropped, EventSessionLogin,
	EventLoginApplied, EventLoginApplyFailed, EventUserLockApplied, EventLoginsSuspensionApplied, EventSudoApplyFailed,
	EventSudoUserUnresolved, EventTamperSudoGroupMember, EventTamperSudoersDFile, EventTamperSudoersChanged,
	EventTamperProtectedFileChanged, EventLoginNSSShield,
	EventLocalAdminRotated, EventLocalAdminRotationFailed, EventLocalAdminLogin, EventTamperLocalAdminChanged,
	EventTamperKeyslotChanged,
	EventRevocationTrustPinnedTOFU, EventRevocationRefused,
	EventTamperServiceStopped,
	EventUpdatesRun,
	EventAgentSupervisorUpdated,
	EventAgentUninstalled,
	EventDiskConversionPrepared, EventDiskConversionStarted, EventDiskConversionCompleted, EventDiskConversionFailed,
	EventDiskConversionAborted, EventDiskConversionNeutralizeFailed, EventDiskConversionUnlockRestoreFailed,
	EventSoftwareInstalled, EventSoftwareReinstalled, EventSoftwareRemoved, EventSoftwareApplyFailed,
	EventSoftwareSelfService, EventSoftwareRequest, EventSoftwareRequestWithdrawn,
	EventRebootDeferred, EventRebootPerformed, EventRebootFailed,
	EventNetworkProfileDisabled, EventNetworkProfileEnabled,
}

// SudoGroupMemberKeptLastAdmin is the reason of a TamperSudoGroupMember whose member was kept because no break-glass
// account is a member of the group (ADR 0008 amendment 2026-10-17).
const SudoGroupMemberKeptLastAdmin = "last_admin"

// Disk states of DiskHealth (plan M4b decision 8), from the least to the most complete.
const (
	DiskNotEncrypted  = "not_encrypted"   // the root file system is not on LUKS
	DiskEncrypting    = "encrypting"      // an online reencryption of the root volume is unfinished (ADR 0039)
	DiskUnmanaged     = "unmanaged"       // encrypted, but not installed with the Paddock autoinstall
	DiskTPMMissing    = "tpm_missing"     // no TPM 2.0: the disk keeps its passphrase
	DiskTPMPINMissing = "tpm_pin_missing" // the boot PIN was skipped: the disk keeps its passphrase
	// DiskUnlockModeMismatch: the disk is enrolled for the other unlock mode than its policy (plan M8d decision 48).
	DiskUnlockModeMismatch = "unlock_mode_mismatch"
	DiskEscrowPending      = "escrow_pending" // recovery key, a header or the keyslot set not yet as required
	DiskCompliant          = "compliant"      // the mode's TPM keyslot and the recovery key only, escrowed with the current header of every volume
)

// DiskStates are the states in DiskHealth.
var DiskStates = []string{DiskNotEncrypted, DiskEncrypting, DiskUnmanaged, DiskTPMMissing, DiskTPMPINMissing, DiskUnlockModeMismatch,
	DiskEscrowPending, DiskCompliant}

// DiskHealth is the disk encryption of the device in the check-in health (health.disk, plan M4b decision 8).
// State, LUKSVersion, Tokens and Keyslots are those of the root volume; Volumes lists every LUKS volume, the root
// volume first (PDK-009 decision 4), and Unresolved the /etc/crypttab entries that could not be classified.
type DiskHealth struct {
	State       string       `json:"state"`
	LUKSVersion int          `json:"luks_version,omitempty"`
	Tokens      []string     `json:"tokens,omitempty"` // kind of every keyslot, sorted: tpm2+pin, recovery, password, …
	Keyslots    int          `json:"keyslots"`
	Volumes     []DiskVolume `json:"volumes,omitempty"`
	Unresolved  []string     `json:"unresolved,omitempty"`
	// UnlockMode is the unlock mode the agent applied (tpm_pin or tpm_only, plan M8d decision 48); "" from older
	// agents.
	UnlockMode string `json:"unlock_mode,omitempty"`
	// BootSeparate tells, in state not_encrypted only, whether /boot is a file system of its own (the layout an
	// in-place encryption could convert, ADR 0038).
	BootSeparate *bool `json:"boot_separate,omitempty"`
	// Conversion is the in-place encryption of the root volume (plan M8e decision 3); nil from older agents and on
	// devices that neither are unencrypted nor convert.
	Conversion *DiskConversion `json:"conversion,omitempty"`
}

// DiskConversion is the in-place encryption of the root volume in health.disk (ADR 0039): the eligibility of an
// unencrypted device and, from the preparation on, the phase and the progress.
type DiskConversion struct {
	Eligible bool     `json:"eligible"`
	Reasons  []string `json:"reasons,omitempty"` // the closed preflight reasons (plan M8e decision 2), sorted
	Release  string   `json:"release,omitempty"` // VERSION_ID of /etc/os-release (24.04 or 26.04)
	Layout   string   `json:"layout,omitempty"`  // lvm | plain
	// Initramfs is the installed initramfs generator: dracut when dpkg-query reports it installed, else
	// initramfs-tools (plan M8e decision 34).
	Initramfs string `json:"initramfs,omitempty"`
	// InitramfsRemoves is, under initramfs-tools only, what installing dracut would remove (the simulated apt
	// removal set, sorted; empty when the simulation failed).
	InitramfsRemoves []string `json:"initramfs_removes,omitempty"`
	// KeyOnBoot is true from the preparation until the initrd was regenerated: the conversion key lies in the
	// initrd on the unencrypted /boot (plan M8e decision 52).
	KeyOnBoot bool `json:"key_on_boot,omitempty"`
	// EnrollmentDeferred is set while the converted header is marked for the reencryption and no TPM keyslot exists:
	// reencrypt while encrypting (the boot PIN or the TPM unlock waits for the completion), reencrypt_after_completed
	// once completed (stop condition S15) (plan M8e amendment 2026-10-22, item 22).
	EnrollmentDeferred string `json:"enrollment_deferred,omitempty"`
	// CleanupError is why the last attempt of an unfinished cleanup (reason cleanup_pending) did not finish, its first
	// line (plan M8e amendment 2026-10-21, item 17).
	CleanupError string `json:"cleanup_error,omitempty"`
	Phase        string `json:"phase,omitempty"`      // prepared | encrypting | completed | failed
	DataBytes    int64  `json:"data_bytes,omitempty"` // bytes to encrypt (the partition minus the header)
	DoneBytes    int64  `json:"done_bytes,omitempty"`
	ETASeconds   int64  `json:"eta_s,omitempty"`
	PausedReason string `json:"paused_reason,omitempty"` // on_battery | helper_not_running | packages_busy
	// InitrdIssue is why the initrd work of a conversion cannot go on: boot_space_low (BootSpaceNeeded bytes needed,
	// BootSpaceFree free in /boot), no_bootable_kernel, kernel_not_buildable, orphan_initrd_removed,
	// key_material_hardlinked or key_material_shared_bootable (plan M8e amendment 2026-10-21, item 19).
	InitrdIssue     string `json:"initrd_issue,omitempty"`
	BootSpaceNeeded int64  `json:"boot_space_needed,omitempty"`
	BootSpaceFree   int64  `json:"boot_space_free,omitempty"`
	// InitrdIssueKernel names the kernel of initrd_issue kernel_not_buildable or key_material_shared_bootable (plan M8e
	// amendment 2026-10-21, item 19).
	InitrdIssueKernel string `json:"initrd_issue_kernel,omitempty"`
	// PausedSince is when a preparation began to wait with packages_busy (plan M8e amendment 2026-10-21, item 18).
	PausedSince   *time.Time `json:"paused_since,omitempty"`
	FailureStage  string     `json:"failure_stage,omitempty"` // preflight | prepare | init | resume
	FailureReason string     `json:"failure_reason,omitempty"`
	UpdatedAt     *time.Time `json:"updated_at,omitempty"`
}

// DiskVolume is one LUKS volume in health.disk. Escrowed is true when the server stored a header of its current
// keyslots; HeaderGeneration is the newest stored header generation of the volume (0: none).
type DiskVolume struct {
	UUID             string   `json:"uuid"`
	Device           string   `json:"device"`
	Root             bool     `json:"root,omitempty"`
	LUKSVersion      int      `json:"luks_version,omitempty"`
	Tokens           []string `json:"tokens,omitempty"`
	Keyslots         int      `json:"keyslots"`
	Escrowed         bool     `json:"escrowed"`
	HeaderGeneration int64    `json:"header_generation,omitempty"`
	// SharedUUID marks a volume whose LUKS UUID another volume or the root volume has (a cloned header): it is
	// neither escrowed nor tracked; a Destroy erases it, a Lock does not (PDK-009 review round 2).
	SharedUUID bool `json:"shared_uuid,omitempty"`
	// Refused marks a volume whose header the server refused (more volumes than a token carries).
	Refused bool `json:"refused,omitempty"`
}

// TamperKeyslotChanged is the data of tamper.keyslot_changed: the keyslots of a LUKS volume differ from those the
// agent recorded (plan M4b decision 12, PDK-009 decision 3). Volume is the LUKS UUID of the volume ("" when the
// root volume reported none); Before and After list the kind of every keyslot (tpm2+pin, recovery, password, …),
// sorted.
type TamperKeyslotChanged struct {
	Volume string   `json:"volume,omitempty"`
	Before []string `json:"before"`
	After  []string `json:"after"`
}

// The data of the managed local administrator's events (plan M4a decision 18). They never carry passwords,
// ciphertexts, terminals or remote hosts.
type (
	// LocalAdminRotated: the device set the password of generation, which the server had stored.
	LocalAdminRotated struct {
		Generation int64 `json:"generation"`
	}
	// LocalAdminRotationFailed: a rotation to generation did not happen; the previous password stays valid.
	LocalAdminRotationFailed struct {
		Generation int64  `json:"generation"`
		Reason     string `json:"reason"` // one of the RotationFailure constants
	}
	// LocalAdminLogin: a session of the local administrator was opened through the PAM service (e.g. sshd, login).
	LocalAdminLogin struct {
		Service string    `json:"service"`
		At      time.Time `json:"at"`
	}
	// TamperLocalAdminChanged: the account changed outside Paddock; Field is one of the LocalAdminField constants.
	TamperLocalAdminChanged struct {
		Field string `json:"field"`
	}
)

// Reasons of LocalAdminRotationFailed.
const (
	RotationEscrowFailed  = "escrow_failed"  // the server refused to store the password
	RotationEscrowTimeout = "escrow_timeout" // not stored within 15 minutes
	RotationApplyFailed   = "apply_failed"   // chpasswd failed
)

// Fields of TamperLocalAdminChanged.
const (
	LocalAdminFieldPassword = "password"
	LocalAdminFieldShell    = "shell"
	LocalAdminFieldGroup    = "group"
	LocalAdminFieldLocked   = "locked"
	LocalAdminFieldMissing  = "missing"
)

// SessionLogin is the data of a session.login event: a user logged in on the device. It carries only the username
// and the time, never process or command data (architecture §9.4); the server records it without an audit event.
type SessionLogin struct {
	Username string    `json:"username"`
	At       time.Time `json:"at"`
}

// The data of the identity and privilege events (plan M3b decision 5). They carry usernames and file names only,
// never process, command or session content.
type (
	// LoginApplied: the login reconciler changed the device; Changed lists what ("package", "config",
	// "deny_list").
	LoginApplied struct {
		Changed []string `json:"changed"`
	}
	// LoginApplyFailed: a stage of the login reconciler failed (Stage is one of the LoginStage constants).
	LoginApplyFailed struct {
		Stage   string `json:"stage"`
		Message string `json:"message"`
		// Reason classifies some failures, e.g. LoginFailureTimeout of stage apt.
		Reason string `json:"reason,omitempty"`
	}
	// LoginNSSShield: the agent stopped himmelblaud around one of its own package transactions, so that a maintainer
	// script can create a system user (Himmelblau's NSS module answers for every unknown name while the daemon runs),
	// and started it again. Action is the transaction ("apt-get install", "dpkg -i"), DurationS how long himmelblaud
	// was held, Outcome one of the NSSShield constants, Error why it was not restored or not held.
	LoginNSSShield struct {
		Action    string `json:"action"`
		DurationS int64  `json:"duration_s"`
		Outcome   string `json:"outcome"`
		Error     string `json:"error,omitempty"`
	}
	// UserLockApplied: a newly locked user is blocked on the device and its sessions were locked or terminated.
	UserLockApplied struct {
		Username           string `json:"username"`
		SessionsLocked     int    `json:"sessions_locked"`
		SessionsTerminated int    `json:"sessions_terminated"`
	}
	// LoginsSuspensionApplied: logins were suspended and the directory users' sessions terminated.
	LoginsSuspensionApplied struct {
		SessionsTerminated int `json:"sessions_terminated"`
	}
	// SudoApplyFailed: the sudoers file of a user (or the sudoers configuration as a whole, Username empty) could
	// not be applied; the previous state was kept or restored.
	SudoApplyFailed struct {
		Username string `json:"username,omitempty"`
		Message  string `json:"message"`
	}
	// SudoUserUnresolved: a user with a sudo entry has no UID on the device yet (never logged in).
	SudoUserUnresolved struct {
		Username string `json:"username"`
	}
	// TamperSudoGroupMember: a member of a privileged local group that is no break-glass account. Reason is
	// SudoGroupMemberKeptLastAdmin when the member was kept because no break-glass account is a member of the group.
	TamperSudoGroupMember struct {
		Group    string `json:"group"`
		Username string `json:"username"`
		Removed  bool   `json:"removed"`
		Reason   string `json:"reason,omitempty"`
	}
	// TamperSudoersDFile: an unexpected file in /etc/sudoers.d was moved to quarantine.
	TamperSudoersDFile struct {
		File          string `json:"file"`
		QuarantinedAs string `json:"quarantined_as"`
	}
	// TamperSudoersChanged: /etc/sudoers changed since the agent last recorded it (hex SHA-256).
	TamperSudoersChanged struct {
		SHA256Before string `json:"sha256_before"`
		SHA256After  string `json:"sha256_after"`
	}
	// TamperProtectedFileChanged: a protected file was changed outside Paddock: one the agent cannot restore itself
	// (e.g. a PAM file), or one of fleetd's files, which it restores (plan M5a decision 5).
	// Reason is empty for a change; ADR 0056 sets it when the check of Paddock's own components reports itself.
	TamperProtectedFileChanged struct {
		File   string `json:"file"`
		Reason string `json:"reason,omitempty"`
	}
)

// Reasons of TamperProtectedFileChanged sent by the check of Paddock's own components (ADR 0056; plan M5a R5, R14,
// R16).
const (
	// TamperReasonCheckSuspended: the check could not run for longer than a fixed bound; File blocks it.
	TamperReasonCheckSuspended = "check_suspended"
	// TamperReasonBaselineReset: the baseline was corrupt or missing and was recorded anew; File is the baseline.
	TamperReasonBaselineReset = "baseline_reset"
	// TamperReasonUpdateResultUnstaged: an update result named no release the agent staged; the baseline of the agent
	// slots was kept, and File is the update result (plan M5a R16).
	TamperReasonUpdateResultUnstaged = "update_result_unstaged"
	// TamperReasonKeyFileInsecure: a private key file of the device (sign.key, enc.key) was not a regular file of the
	// agent's user with mode 0600; File is the key file. The agent repaired a loose mode. It refuses to use an
	// encryption key that is a symlink or belongs to another user; the signing key is reported and stays in use.
	TamperReasonKeyFileInsecure = "key_file_insecure"
)

// Outcomes of login.nss_shield.
const (
	// NSSShieldRestored: himmelblaud was started again when the transaction ended.
	NSSShieldRestored = "restored"
	// NSSShieldMaxHold: the transaction outlasted the maximum hold time; himmelblaud was started while it still ran.
	NSSShieldMaxHold = "max_hold"
	// NSSShieldRecovered: the agent ended during a hold; it started himmelblaud again at its next start.
	NSSShieldRecovered = "recovered"
	// NSSShieldRestoreFailed: starting himmelblaud again failed; the safety timer retries it.
	NSSShieldRestoreFailed = "restore_failed"
	// NSSShieldHoldFailed: himmelblaud could not be held safely (no safety timer, no stop); the transaction ran
	// with himmelblaud running.
	NSSShieldHoldFailed = "hold_failed"
)

// LoginFailureTimeout is the Reason of a package operation the agent killed at its timeout (plan M4b.1 step 6).
const LoginFailureTimeout = "timeout"

// Stages of LoginApplyFailed.
const (
	LoginStageApt      = "apt"
	LoginStageConfig   = "config"
	LoginStageRestart  = "restart"
	LoginStageDenyList = "deny_list"
	LoginStagePAM      = "pam"
	LoginStageSessions = "sessions"
	LoginStageNotice   = "notice"
)

// MaxEventsPerBatch bounds POST /v1/events.
const MaxEventsPerBatch = 500

// Event is one device event.
type Event struct {
	EventSeq   int64           `json:"event_seq"`
	Type       string          `json:"type"`
	OccurredAt time.Time       `json:"occurred_at"`
	Data       json.RawMessage `json:"data,omitempty"`
}

// EventsRequest is the body of POST /v1/events.
type EventsRequest struct {
	Events []Event `json:"events"`
}

// BundleKey is a trusted bundle-signing public key.
type BundleKey struct {
	KeyID     string `json:"key_id"`     // e.g. "bundle-signing:v1"
	PublicKey string `json:"public_key"` // standard base64 raw Ed25519 public key
}

// EnrollmentConfig is the document an administrator receives once when creating an enrollment token; the device
// pins BundleKeys as its trust anchor, and RevocationKeys (the revocation-signing public keys, same shape) as the
// trust anchor of paddock-revoke (plan M4c decision 3). Configurations created before M4c have no RevocationKeys.
type EnrollmentConfig struct {
	ServerURL      string      `json:"server_url"`
	OrganizationID string      `json:"organization_id"`
	Token          string      `json:"token"`
	BundleKeys     []BundleKey `json:"bundle_keys"`
	RevocationKeys []BundleKey `json:"revocation_keys,omitempty"`
}

// Modes of a bundle apply as reported in bundle.applied (plan M11 decision 7).
const (
	BundleModeEnforce    = "enforce"
	BundleModeReportOnly = "report_only"
)

// Per-resource statuses (plan M11 decision 3). The agent reports applied and failed in bundle.applied; pending is
// reported by a report-only apply and drift_corrected is set by the server from config.drift_corrected.
const (
	ResourceApplied        = "applied"
	ResourceFailed         = "failed"
	ResourcePending        = "pending"
	ResourceDriftCorrected = "drift_corrected"
)

// BundleAppliedResource is the outcome of one resource in the data of bundle.applied. Changes lists what a
// report-only apply would change.
type BundleAppliedResource struct {
	ID      string   `json:"id"`
	Status  string   `json:"status"`
	Message string   `json:"message,omitempty"`
	Changes []string `json:"changes,omitempty"`
}

// States of SoftwareItem.State (plan M13a §6.2).
const (
	SoftwareStateInstalled = "installed"
	SoftwareStateHeld      = "held"
	SoftwareStateAbsent    = "absent"
	SoftwareStatePending   = "pending" // reason: dpkg_locked | deferred_offline | outside_window | not_yet_applied
	SoftwareStateFailed    = "failed"  // reason: the reason of software.apply_failed
)

// SoftwareStates are the states a device reports in SoftwareItem.State.
var SoftwareStates = []string{SoftwareStateInstalled, SoftwareStateHeld, SoftwareStateAbsent, SoftwareStatePending, SoftwareStateFailed}

// MaxSoftwareItems bounds SoftwareHealth.Items; the server stores at most this many items of one report.
const MaxSoftwareItems = 200

// SoftwareHealth is the software the agent manages, in the check-in health (health.software, plan M13a §6.2).
//
// Items distinguishes three cases (architect decision 2026-11-02, PDK-701): absent or null is "no software report" and
// the server keeps what it holds; a pointer to an empty list is "no items" and the server prunes. Truncated says that
// the agent left items out to keep the check-in small (PDK-700): applied items first, never a failed one.
type SoftwareHealth struct {
	Digest    string          `json:"digest"`          // hex SHA-256 of the canonical JSON of Items
	Items     *[]SoftwareItem `json:"items,omitempty"` // present when the digest changed or every 24 h
	Truncated bool            `json:"truncated,omitempty"`
}

// SoftwareItem is the state of one catalog entry on the device. Error is at most 200 characters. Scope is system or
// user (plan M13b decision 17); empty is system, as agents before alpha.10 report.
type SoftwareItem struct {
	CatalogEntryID string `json:"id"`
	Package        string `json:"package"`
	Intent         string `json:"intent"`
	State          string `json:"state"`
	Version        string `json:"version,omitempty"`
	Reason         string `json:"reason,omitempty"`
	Error          string `json:"error,omitempty"`
	Scope          string `json:"scope,omitempty"`
}

// NetworkHealth is the network state of the device in the check-in health (health.network, plan M22 §6.1): the
// public key the device holds for each of its WireGuard profiles. The server stores the keys (ADR 0066 decision 3,
// PDK-1345); the private keys never leave the device.
type NetworkHealth struct {
	WireGuard []WireGuardKey `json:"wireguard"`
}

// WireGuardKey is the device's public key of one WireGuard profile, standard base64 of 32 bytes, with the key epoch of
// the bundle it was created for (ADR 0066 decision 2).
type WireGuardKey struct {
	ProfileID string `json:"profile_id"`
	PublicKey string `json:"public_key"`
	KeyEpoch  int64  `json:"key_epoch"`
}
