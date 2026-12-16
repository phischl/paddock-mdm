// Package admin is the admin HTTP surface of the api role: generated admin API (strict server), the portal BFF
// (OIDC login, encrypted session cookie) and the embedded portal (plan M0 §6.6, §6.7).
package admin

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/apitoken"
	"github.com/phischl/paddock-mdm/server/internal/platform/httpx"
	"github.com/phischl/paddock-mdm/server/internal/platform/op"
	"github.com/phischl/paddock-mdm/server/internal/platform/ratelimit"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/adminapi"
)

// Deps are the dependencies of the admin HTTP surface.
type Deps struct {
	DeviceGroups  *app.DeviceGroups
	Organizations *app.Organizations
	Accounts      *app.Accounts
	AuditLog      *app.AuditLog
	// MFANotices answer mfa_enrolment_notice of GET and PATCH /api/v1/me (ADR 0053 decision 6); nil: never.
	MFANotices *app.MFAEnrolmentNotices
	// AuditIntegrity reads the sealed days and the chain verification runs (plan M8b decision 31).
	AuditIntegrity *app.AuditIntegrity
	// AuditExports requests and reads the evidence exports (plan M10 decision 29).
	AuditExports *app.AuditExports
	Tokens       *app.EnrollmentTokens
	APITokens    *app.APITokens
	Declarative  *app.Declarative
	Devices      *app.Devices
	Managed      *app.ManagedConfig
	Releases     *app.AgentReleases
	// ReleaseImports import agent releases from the configured release source (ADR 0043).
	ReleaseImports *app.ReleaseImports
	Users          *app.Users
	// UserOffboardings are the user offboarding plan and records (plan M20 decisions 23–27).
	UserOffboardings *app.UserOffboardings
	UserGroups       *app.UserGroups
	Logins           *app.Logins
	LoginSettings    *app.LoginSettings
	WatchedUnits     *app.WatchedUnits
	ConfigSecrets    *app.ConfigSecrets
	NetworkProfiles  *app.NetworkProfiles
	NetworkPeers     *app.NetworkPeers
	LoginHistory     *app.LoginHistory
	AgentUpdates     *app.AgentUpdates
	Uninstalls       *app.Uninstalls
	Conversions      *app.DiskConversions
	Privileges       *app.Privileges
	Commands         *app.DeviceCommands
	Handovers        *app.DeviceHandovers
	LocalAdmin       *app.LocalAdmin
	Autoinstall      *app.Autoinstall
	Disk             *app.Disk
	// RecoveryExports is the encrypted recovery export during a pending deletion (ADR 0052 amendment b).
	RecoveryExports *app.RecoveryExports
	Revocations     *app.Revocations
	DMS             *app.DMS
	Inventory       *app.Inventory
	ConfigStatus    *app.ConfigStatus
	Updates         *app.Updates
	RebootPolicies  *app.RebootPolicies
	DesktopPolicies *app.DesktopPolicies
	RolloutSettings *app.RolloutSettings
	ConfigRollouts  *app.ConfigRollouts
	Privacy         *app.Privacy
	// ReadAudit records the audit searches and inventory views the organization switched on (plan M10 decision 20).
	ReadAudit *app.ReadAudit
	Attention *app.Attention
	Findings  *app.Findings
	// Notifications are the notification destinations of organizations and the platform (plan M9 decisions 14–19).
	Notifications *app.Notifications
	// SoftwareSources are the APT package sources of organizations (plan M13a decisions 1–6).
	SoftwareSources *app.SoftwareSources
	// SoftwarePackages are the packages stored in Paddock and the organizations' repositories (plan M13c decisions
	// 11, 12, 14 and 15, ADR 0050).
	SoftwarePackages *app.SoftwarePackages
	// BundlesHost is the host (with port, as requests name it) of PADDOCK_BUNDLES_PUBLIC_URL: requests for it reach
	// only the repository route group (bundlesHost), answered by Repositories; "" mounts none.
	BundlesHost  string
	Repositories RepositoryLocator
	// SoftwareCatalog are the catalog entries and assignments of organizations (plan M13a decisions 7–11).
	SoftwareCatalog *app.SoftwareCatalog
	// SoftwareRequests are the requests for entries that require approval (plan M13c decisions 9 and 10).
	SoftwareRequests *app.SoftwareRequests
	// SoftwareStatus lists what devices report about the catalog's applications (plan M13a §3.4).
	SoftwareStatus *app.SoftwareStatus
	// CompileWarnings lists what the compiler shortened or dropped from devices' bundles (PDK-918).
	CompileWarnings *app.CompileWarnings
	AccountList     *app.AccountList
	Overview        *app.Overview
	// SecurityReview lists existing data from before the step-up rules (ADR 0034 decision 7).
	SecurityReview *app.SecurityReview
	// AccessReview is the access review report (plan M12 decisions 25 and 26).
	AccessReview *app.AccessReview
	// PatchSLA and PatchCompliance are the patch SLA and the report against it (plan M13c decisions 17 and 18).
	PatchSLA        *app.PatchSLA
	PatchCompliance *app.PatchCompliance
	// Baseline is the organization's baseline selection and results (plan M21 decisions 6 to 9).
	Baseline *app.Baseline
	// Compliance is the compliance dashboard: live numbers, stored snapshots and their export (plan M21 §3.5).
	Compliance *app.ComplianceDashboard
	// Approvals and ChangeRequests are four-eyes approval (ADR 0061, plan M21 decisions 22 to 32).
	Approvals      *app.Approvals
	ChangeRequests *app.ChangeRequests
	// Diagnostics are the diagnostics bundles of devices (ADR 0048, plan M12 decisions 13 and 14).
	Diagnostics *app.Diagnostics
	// ServerVersion is the build version of paddock-server, answered as server_version of GET /api/v1/me (PDK-430).
	ServerVersion string
	// IPAllowlist and IPGuard are the IP allow list of the administrative surfaces (plan M7a decisions 12 and 17);
	// a nil IPGuard installs no enforcement (serveAPI always installs one).
	IPAllowlist *app.IPAllowlist
	IPGuard     *IPGuard
	Runner      *app.ActionRunner
	Keys        *Keyring
	OIDC        *OIDC
	StepUp      *OIDC // provider paddock-portal-stepup (plan M4a decision 6)
	// StepUpTokens keeps the raw ID token of every step-up for the escrow-reader (plan M4b.1 decision 7).
	StepUpTokens StepUpTokenStore
	// StepUpAccounts checks the role of a step-up against the session (plan M8s decision 20).
	StepUpAccounts StepUpAccounts
	// Sessions holds the server-side record of every portal session (plan M8s decision 12).
	Sessions SessionStore
	// MCPAuth is the MCP login through Authentik (plan M14 §3.3); nil when PADDOCK_OIDC_MCP_ISSUER is empty, so that
	// /api/auth/mcp/* answers 404 and MCP access tokens are refused.
	MCPAuth *MCPAuth
	// MCPSettings are the MCP policies of the organizations and the platform (plan M14 §3.4 item 17).
	MCPSettings *app.MCPSettings
	// MCPAccess decides what MCP sessions may do (plan M14 §3.4 item 19): the guard asks it for the policy of every
	// MCP request, GET /api/v1/mcp/access for the complete answer.
	MCPAccess *app.MCPAccessService
	// EndSessions ends every portal session of the installation (plan M8s decision 16).
	EndSessions *app.Sessions
	// AutoUnseal is the automatic unseal of OpenBao (plan M8u decision 7).
	AutoUnseal *app.AutoUnseal
	// UpgradeCheck is the report before an upgrade (plan M16 decision 4).
	UpgradeCheck *app.UpgradeCheck
	PublicURL    string
	Static       *StaticHandler // portal build
	Now          func() time.Time
	// StepUpMaxAuthAge replaces the production StepUpMaxAuthAge (development only; zero keeps it).
	StepUpMaxAuthAge time.Duration
	// StepUpMFAClass replaces StepUpWebAuthnClass, the authenticator class a step-up must validate (development only;
	// empty keeps it).
	StepUpMFAClass string
	// ExposeStepUp adds the session's step-up time and the step-up timing to GET /api/v1/me (development only, for
	// the acceptance gates).
	ExposeStepUp bool
	// LoginMFAOptional accepts a portal ID token without a second factor (development only,
	// PADDOCK_LOGIN_MFA_OPTIONAL).
	LoginMFAOptional bool
	// Passkeys tells a refused sign-in of an account without a passkey apart (reason mfa_enrolment_required, ADR 0053
	// amendment c); nil keeps the factor reasons.
	Passkeys PasskeyLookup
	// TrustedProxies may name the client through X-Paddock-Client-IP (plan M7a decision 5).
	TrustedProxies []netip.Prefix
	// RateLimiter limits /api/auth/* per client address and the admin API per principal (plan M12h decision 7); nil
	// limits nothing. RateLimitExempt are client ranges it never counts (PADDOCK_TEST_RATELIMIT_EXEMPT_CIDRS,
	// development only: the acceptance gates sign in far more often than an administrator).
	RateLimiter     *ratelimit.Limiter
	RateLimitExempt []netip.Prefix

	// BackupKeys is the platform backup key (plan M15 decision 7).
	BackupKeys *app.BackupKeys
	// BackupTargets, BackupSchedule and BackupRuns are the platform backup (plan M15 decisions 10–14).
	BackupTargets  *app.BackupTargets
	BackupSchedule *app.BackupSchedule
	BackupRuns     *app.BackupRuns
	// BackupRestorePlans are the restore plans (plan M15 decisions 25–26).
	BackupRestorePlans *app.BackupRestorePlans

	// DeletedOrgAudit reads the retained audit evidence of deleted organizations (ADR 0052 decision 7).
	DeletedOrgAudit *app.DeletedOrgAudit
}

// privileged maps route patterns of privileged actions to their audit spec, so that requests rejected before
// the use case runs (missing CSRF header, malformed body or parameters) still produce exactly one audit event.
var privileged = map[string]struct {
	scope app.Scope
	spec  app.ActionSpec
}{
	"POST /api/v1/device-groups":                                           {app.ScopeOrg, app.SpecDeviceGroupCreate},
	"PATCH /api/v1/device-groups/{id}":                                     {app.ScopeOrg, app.SpecDeviceGroupUpdate},
	"DELETE /api/v1/device-groups/{id}":                                    {app.ScopeOrg, app.SpecDeviceGroupDelete},
	"PUT /api/v1/device-groups/{id}/maintenance-window":                    {app.ScopeOrg, app.SpecMaintenanceWindowSet},
	"DELETE /api/v1/device-groups/{id}/maintenance-window":                 {app.ScopeOrg, app.SpecMaintenanceWindowDelete},
	"PUT /api/v1/device-groups/{id}/reboot-policy":                         {app.ScopeOrg, app.SpecRebootPolicySet},
	"DELETE /api/v1/device-groups/{id}/reboot-policy":                      {app.ScopeOrg, app.SpecRebootPolicyDelete},
	"PUT /api/v1/device-groups/{id}/desktop-policy":                        {app.ScopeOrg, app.SpecDesktopPolicySet},
	"DELETE /api/v1/device-groups/{id}/desktop-policy":                     {app.ScopeOrg, app.SpecDesktopPolicyDelete},
	"POST /api/platform/v1/organizations":                                  {app.ScopePlatform, app.SpecOrganizationCreate},
	"POST /api/platform/v1/sessions/end-all":                               {app.ScopePlatform, app.SpecSessionsEndAll},
	"POST /api/platform/v1/openbao/auto-unseal/enable":                     {app.ScopePlatform, app.SpecAutoUnsealEnable},
	"POST /api/platform/v1/openbao/auto-unseal/disable":                    {app.ScopePlatform, app.SpecAutoUnsealDisable},
	"POST /api/platform/v1/backup/key":                                     {app.ScopePlatform, app.SpecBackupKeyGenerate},
	"POST /api/platform/v1/backup/key/{id}/confirm":                        {app.ScopePlatform, app.SpecBackupKeyConfirm},
	"POST /api/platform/v1/backup/key/{id}/discard":                        {app.ScopePlatform, app.SpecBackupKeyDiscard},
	"POST /api/v1/enrollment-tokens":                                       {app.ScopeOrg, app.SpecEnrollmentTokenCreate},
	"PUT /api/v1/devices/{id}/groups":                                      {app.ScopeOrg, app.SpecDeviceSetGroups},
	"PUT /api/v1/devices/{id}/owners":                                      {app.ScopeOrg, app.SpecDeviceSetOwners},
	"POST /api/v1/devices/{id}/hand-over":                                  {app.ScopeOrg, app.SpecDeviceHandOver},
	"PUT /api/v1/devices/{id}/handovers/{handover_id}/checklist":           {app.ScopeOrg, app.SpecDeviceHandoverChecklist},
	"POST /api/v1/devices/{id}/update-agent":                               {app.ScopeOrg, app.SpecAgentUpdateRequest},
	"POST /api/v1/devices/{id}/uninstall":                                  {app.ScopeOrg, app.SpecUninstallRequest},
	"POST /api/v1/devices/{id}/uninstall/cancel":                           {app.ScopeOrg, app.SpecUninstallCancel},
	"GET /api/v1/devices/{id}/uninstall/release-file":                      {app.ScopeOrg, app.SpecReleaseFileDownload},
	"POST /api/v1/devices/{id}/encrypt":                                    {app.ScopeOrg, app.SpecDiskConversionRequest},
	"POST /api/v1/devices/{id}/encrypt/cancel":                             {app.ScopeOrg, app.SpecDiskConversionCancel},
	"PUT /api/v1/devices/{id}/name":                                        {app.ScopeOrg, app.SpecDeviceSetName},
	"POST /api/v1/devices/{id}/approve":                                    {app.ScopeOrg, app.SpecDeviceApprove},
	"POST /api/v1/devices/{id}/reject":                                     {app.ScopeOrg, app.SpecDeviceReject},
	"POST /api/v1/devices/{id}/release-quarantine":                         {app.ScopeOrg, app.SpecDeviceReleaseQuarantine},
	"POST /api/v1/devices/{id}/retire":                                     {app.ScopeOrg, app.SpecDeviceRetire},
	"POST /api/v1/devices/{id}/enforce":                                    {app.ScopeOrg, app.SpecDeviceEnforce},
	"POST /api/v1/enrollment-tokens/{id}/revoke":                           {app.ScopeOrg, app.SpecEnrollmentTokenRevoke},
	"POST /api/v1/api-tokens":                                              {app.ScopeOrg, app.SpecAPITokenCreate},
	"POST /api/v1/api-tokens/{id}/revoke":                                  {app.ScopeOrg, app.SpecAPITokenRevoke},
	"PUT /api/v1/config":                                                   {app.ScopeOrg, app.SpecConfigApply},
	"POST /api/v1/change-sets/{id}/revert":                                 {app.ScopeOrg, app.SpecConfigRevert},
	"POST /api/platform/v1/agent-releases":                                 {app.ScopePlatform, app.SpecAgentReleaseCreate},
	"POST /api/platform/v1/agent-releases/import":                          {app.ScopePlatform, app.SpecAgentReleaseImport},
	"PUT /api/platform/v1/agent-releases/{version}/artifacts/{arch}":       {app.ScopePlatform, app.SpecAgentReleaseUpload},
	"PUT /api/platform/v1/agent-releases/{version}/packages/{name}/{arch}": {app.ScopePlatform, app.SpecAgentReleaseUpload},
	"POST /api/platform/v1/agent-releases/{version}/publish":               {app.ScopePlatform, app.SpecAgentReleasePublish},
	"POST /api/platform/v1/agent-releases/{version}/rollout":               {app.ScopePlatform, app.SpecAgentRolloutStart},
	"POST /api/platform/v1/agent-releases/{version}/rollout/halt":          {app.ScopePlatform, app.SpecAgentRolloutHalt},
	"POST /api/platform/v1/agent-releases/{version}/rollout/resume":        {app.ScopePlatform, app.SpecAgentRolloutResume},
	"POST /api/v1/managed-files":                                           {app.ScopeOrg, app.SpecManagedFileCreate},
	"PATCH /api/v1/managed-files/{id}":                                     {app.ScopeOrg, app.SpecManagedFileUpdate},
	"DELETE /api/v1/managed-files/{id}":                                    {app.ScopeOrg, app.SpecManagedFileDelete},
	"POST /api/v1/managed-files/{id}/confirm-sensitive":                    {app.ScopeOrg, app.SpecManagedFileConfirmSensitive},
	"POST /api/v1/managed-units":                                           {app.ScopeOrg, app.SpecManagedUnitCreate},
	"PATCH /api/v1/managed-units/{id}":                                     {app.ScopeOrg, app.SpecManagedUnitUpdate},
	"DELETE /api/v1/managed-units/{id}":                                    {app.ScopeOrg, app.SpecManagedUnitDelete},
	"PATCH /api/platform/v1/organizations/{id}":                            {app.ScopePlatform, app.SpecOrganizationSetDomains},
	"POST /api/platform/v1/organizations/{id}/delete":                      {app.ScopePlatform, app.SpecOrganizationDeletionRequest},
	"POST /api/platform/v1/organizations/{id}/cancel-deletion":             {app.ScopePlatform, app.SpecOrganizationDeletionCancel},
	"POST /api/v1/users":                                                   {app.ScopeOrg, app.SpecUserCreate},
	"PATCH /api/v1/users/{id}":                                             {app.ScopeOrg, app.SpecUserUpdate},
	"DELETE /api/v1/users/{id}":                                            {app.ScopeOrg, app.SpecUserDelete},
	"POST /api/v1/users/{id}/lock":                                         {app.ScopeOrg, app.SpecUserLock},
	"POST /api/v1/users/{id}/unlock":                                       {app.ScopeOrg, app.SpecUserUnlock},
	"POST /api/v1/users/{id}/enrolment-link":                               {app.ScopeOrg, app.SpecUserEnrolmentLink},
	"POST /api/v1/users/{id}/offboard":                                     {app.ScopeOrg, app.SpecUserOffboard},
	"POST /api/v1/user-offboardings/{id}/retry":                            {app.ScopeOrg, app.SpecUserOffboardingRetry},
	"POST /api/v1/user-groups":                                             {app.ScopeOrg, app.SpecUserGroupCreate},
	"PATCH /api/v1/user-groups/{id}":                                       {app.ScopeOrg, app.SpecUserGroupUpdate},
	"DELETE /api/v1/user-groups/{id}":                                      {app.ScopeOrg, app.SpecUserGroupDelete},
	"POST /api/v1/user-groups/{id}/members":                                {app.ScopeOrg, app.SpecUserGroupMemberAdd},
	"DELETE /api/v1/user-groups/{id}/members/{user_id}":                    {app.ScopeOrg, app.SpecUserGroupMemberRemove},
	"PUT /api/v1/settings/login":                                           {app.ScopeOrg, app.SpecLoginSettingsUpdate},
	"PUT /api/v1/devices/{id}/login-assignment":                            {app.ScopeOrg, app.SpecDeviceSetLoginAssignment},
	"POST /api/v1/devices/{id}/suspend-logins":                             {app.ScopeOrg, app.SpecDeviceSuspendLogins},
	"POST /api/v1/devices/{id}/resume-logins":                              {app.ScopeOrg, app.SpecDeviceResumeLogins},
	"POST /api/v1/permission-profiles":                                     {app.ScopeOrg, app.SpecProfileCreate},
	"PATCH /api/v1/permission-profiles/{id}":                               {app.ScopeOrg, app.SpecProfileUpdate},
	"DELETE /api/v1/permission-profiles/{id}":                              {app.ScopeOrg, app.SpecProfileDelete},
	"POST /api/v1/permission-profiles/{id}/confirm-root-grant":             {app.ScopeOrg, app.SpecProfileConfirmRootGrant},
	"POST /api/v1/profile-assignments":                                     {app.ScopeOrg, app.SpecAssignmentCreate},
	"PATCH /api/v1/profile-assignments/{id}":                               {app.ScopeOrg, app.SpecAssignmentUpdate},
	"DELETE /api/v1/profile-assignments/{id}":                              {app.ScopeOrg, app.SpecAssignmentDelete},
	"POST /api/v1/devices/{id}/local-admin/rotate":                         {app.ScopeOrg, app.SpecLocalAdminRotate},
	"POST /api/v1/devices/{id}/local-admin/reveal":                         {app.ScopeOrg, app.SpecLocalAdminReveal},
	"POST /api/v1/autoinstall":                                             {app.ScopeOrg, app.SpecAutoinstallGenerate},
	"POST /api/v1/recovery-export":                                         {app.ScopeOrg, app.SpecRecoveryExport},
	"POST /api/platform/v1/organizations/{id}/recovery-export":             {app.ScopePlatform, app.SpecPlatformRecoveryExport},
	"POST /api/v1/devices/{id}/disk/recovery-key":                          {app.ScopeOrg, app.SpecDiskRecoveryKeyReveal},
	"POST /api/v1/devices/{id}/disk/header":                                {app.ScopeOrg, app.SpecDiskHeaderDownload},
	"POST /api/v1/devices/{id}/lock":                                       {app.ScopeOrg, app.SpecRevocationRequest},
	"POST /api/v1/devices/{id}/destroy":                                    {app.ScopeOrg, app.SpecRevocationRequest},
	"POST /api/v1/revocation-requests/{id}/approve":                        {app.ScopeOrg, app.SpecRevocationApprove},
	"POST /api/v1/revocation-requests/{id}/reject":                         {app.ScopeOrg, app.SpecRevocationReject},
	"POST /api/v1/revocation-requests/{id}/cancel":                         {app.ScopeOrg, app.SpecRevocationCancel},
	"PUT /api/v1/settings/dms":                                             {app.ScopeOrg, app.SpecDMSUpdate},
	"PUT /api/v1/settings/managed-files":                                   {app.ScopeOrg, app.SpecManagedFileSettingsChange},
	"PUT /api/v1/settings/watched-units":                                   {app.ScopeOrg, app.SpecWatchedUnitsChange},
	"POST /api/v1/config-secrets":                                          {app.ScopeOrg, app.SpecConfigSecretCreate},
	"PUT /api/v1/config-secrets/{id}":                                      {app.ScopeOrg, app.SpecConfigSecretRotate},
	"DELETE /api/v1/config-secrets/{id}":                                   {app.ScopeOrg, app.SpecConfigSecretDelete},
	"POST /api/v1/network/ca-certificates":                                 {app.ScopeOrg, app.SpecNetworkProfileCreate},
	"PUT /api/v1/network/ca-certificates/{id}":                             {app.ScopeOrg, app.SpecNetworkProfileUpdate},
	"DELETE /api/v1/network/ca-certificates/{id}":                          {app.ScopeOrg, app.SpecNetworkProfileDelete},
	"POST /api/v1/network/wifi-profiles":                                   {app.ScopeOrg, app.SpecNetworkProfileCreate},
	"PUT /api/v1/network/wifi-profiles/{id}":                               {app.ScopeOrg, app.SpecNetworkProfileUpdate},
	"DELETE /api/v1/network/wifi-profiles/{id}":                            {app.ScopeOrg, app.SpecNetworkProfileDelete},
	"POST /api/v1/network/wireguard-profiles":                              {app.ScopeOrg, app.SpecNetworkProfileCreate},
	"PUT /api/v1/network/wireguard-profiles/{id}":                          {app.ScopeOrg, app.SpecNetworkProfileUpdate},
	"DELETE /api/v1/network/wireguard-profiles/{id}":                       {app.ScopeOrg, app.SpecNetworkProfileDelete},
	"PUT /api/v1/settings/updates":                                         {app.ScopeOrg, app.SpecUpdateSettings},
	"PUT /api/v1/settings/reboot":                                          {app.ScopeOrg, app.SpecRebootSettings},
	"PUT /api/v1/settings/desktop":                                         {app.ScopeOrg, app.SpecDesktopSettings},
	"PUT /api/v1/settings/privacy":                                         {app.ScopeOrg, app.SpecPrivacySettings},
	"PUT /api/v1/settings/patch-sla":                                       {app.ScopeOrg, app.SpecPatchSLASettings},
	"PUT /api/v1/settings/baseline":                                        {app.ScopeOrg, app.SpecBaselineSettings},
	"PUT /api/v1/settings/approvals":                                       {app.ScopeOrg, app.SpecApprovalSettings},
	"POST /api/v1/change-requests":                                         {app.ScopeOrg, app.SpecChangeRequestCreate},
	"POST /api/v1/change-requests/{id}/approve":                            {app.ScopeOrg, app.SpecChangeRequestApprove},
	"POST /api/v1/change-requests/{id}/reject":                             {app.ScopeOrg, app.SpecChangeRequestReject},
	"POST /api/v1/change-requests/{id}/cancel":                             {app.ScopeOrg, app.SpecChangeRequestCancel},
	"GET /api/v1/patch-compliance/export":                                  {app.ScopeOrg, app.SpecPatchComplianceExported},
	"GET /api/v1/compliance/snapshots/export":                              {app.ScopeOrg, app.SpecComplianceExported},
	"PUT /api/v1/settings/rollout":                                         {app.ScopeOrg, app.SpecRolloutSettings},
	"POST /api/v1/config-rollouts/{id}/halt":                               {app.ScopeOrg, app.SpecConfigRolloutHalt},
	"POST /api/v1/config-rollouts/{id}/resume":                             {app.ScopeOrg, app.SpecConfigRolloutResume},
	"POST /api/v1/config-rollouts/{id}/advance":                            {app.ScopeOrg, app.SpecConfigRolloutAdvance},
	"POST /api/v1/config-rollouts/{id}/complete":                           {app.ScopeOrg, app.SpecConfigRolloutComplete},
	"POST /api/v1/audit/exports":                                           {app.ScopeOrg, app.SpecAuditExportRequest},
	"GET /api/v1/audit/exports/{id}/download":                              {app.ScopeOrg, app.SpecAuditExportDownload},
	"GET /api/v1/access-review/export":                                     {app.ScopeOrg, app.SpecAccessReviewExported},
	"POST /api/v1/devices/{id}/diagnostics":                                {app.ScopeOrg, app.SpecDiagnosticsRequest},
	"GET /api/v1/diagnostics/{id}/download":                                {app.ScopeOrg, app.SpecDiagnosticsDownload},
	"POST /api/v1/diagnostics/{id}/purge":                                  {app.ScopeOrg, app.SpecDiagnosticsPurge},
	"GET /api/platform/v1/access-review":                                   {app.ScopePlatform, app.SpecPlatformAccessReviewViewed},
	"GET /api/platform/v1/access-review/export":                            {app.ScopePlatform, app.SpecPlatformAccessReviewExported},
	"POST /api/v1/package-holds":                                           {app.ScopeOrg, app.SpecPackageHoldCreate},
	"PATCH /api/v1/package-holds/{id}":                                     {app.ScopeOrg, app.SpecPackageHoldUpdate},
	"DELETE /api/v1/package-holds/{id}":                                    {app.ScopeOrg, app.SpecPackageHoldDelete},
	"POST /api/v1/devices/{id}/install-now":                                {app.ScopeOrg, app.SpecInstallNow},
	"POST /api/v1/device-groups/{id}/install-now":                          {app.ScopeOrg, app.SpecInstallNow},
	"POST /api/platform/v1/ip-allowlist":                                   {app.ScopePlatform, app.SpecIPAllowlistChange},
	"PATCH /api/platform/v1/ip-allowlist/{id}":                             {app.ScopePlatform, app.SpecIPAllowlistChange},
	"DELETE /api/platform/v1/ip-allowlist/{id}":                            {app.ScopePlatform, app.SpecIPAllowlistChange},
	"PUT /api/v1/settings/mcp":                                             {app.ScopeOrg, app.SpecMCPSettingsUpdate},
	"PUT /api/platform/v1/settings/mcp":                                    {app.ScopePlatform, app.SpecPlatformMCPSettingsUpdate},
	"POST /api/v1/me/mcp-write/enable":                                     {app.ScopeOrg, app.SpecMCPWriteEnable},
	"POST /api/v1/me/mcp-write/disable":                                    {app.ScopeOrg, app.SpecMCPWriteDisable},
	"POST /api/v1/findings/{id}/acknowledge":                               {app.ScopeOrg, app.SpecFindingAcknowledge},
	"POST /api/v1/findings/{id}/assign":                                    {app.ScopeOrg, app.SpecFindingAssign},
	"POST /api/v1/findings/{id}/close":                                     {app.ScopeOrg, app.SpecFindingClose},
	"POST /api/v1/findings/{id}/reopen":                                    {app.ScopeOrg, app.SpecFindingReopen},
	"POST /api/v1/notification-destinations":                               {app.ScopeOrg, app.SpecNotificationCreate},
	"PUT /api/v1/notification-destinations/{id}":                           {app.ScopeOrg, app.SpecNotificationUpdate},
	"DELETE /api/v1/notification-destinations/{id}":                        {app.ScopeOrg, app.SpecNotificationDelete},
	"POST /api/v1/notification-destinations/{id}/rotate-secret":            {app.ScopeOrg, app.SpecNotificationRotateSecret},
	"POST /api/v1/notification-destinations/{id}/test":                     {app.ScopeOrg, app.SpecNotificationTest},
	"POST /api/v1/notification-destinations/{id}/resolve-pseudonym":        {app.ScopeOrg, app.SpecNotificationResolvePseudonym},
	"POST /api/v1/notification-destinations/{id}/replay":                   {app.ScopeOrg, app.SpecNotificationReplay},
	"POST /api/platform/v1/notification-destinations":                      {app.ScopePlatform, app.SpecPlatformNotificationCreate},
	"PUT /api/platform/v1/notification-destinations/{id}":                  {app.ScopePlatform, app.SpecPlatformNotificationUpdate},
	"DELETE /api/platform/v1/notification-destinations/{id}":               {app.ScopePlatform, app.SpecPlatformNotificationDelete},
	"POST /api/platform/v1/notification-destinations/{id}/rotate-secret":   {app.ScopePlatform, app.SpecPlatformNotificationRotateSecret},
	"POST /api/platform/v1/notification-destinations/{id}/test":            {app.ScopePlatform, app.SpecPlatformNotificationTest},
	"POST /api/platform/v1/notification-destinations/{id}/replay":          {app.ScopePlatform, app.SpecPlatformNotificationReplay},
	"POST /api/v1/software-sources":                                        {app.ScopeOrg, app.SpecSoftwareSourceCreate},
	"PATCH /api/v1/software-sources/{id}":                                  {app.ScopeOrg, app.SpecSoftwareSourceUpdate},
	"DELETE /api/v1/software-sources/{id}":                                 {app.ScopeOrg, app.SpecSoftwareSourceDelete},
	"POST /api/v1/software-packages":                                       {app.ScopeOrg, app.SpecSoftwarePackageUpload},
	"DELETE /api/v1/software-packages/{id}":                                {app.ScopeOrg, app.SpecSoftwarePackageDelete},
	"POST /api/v1/software-repository/rotate-credential":                   {app.ScopeOrg, app.SpecSoftwareRepositoryRotate},
	"POST /api/v1/software-repository/rotate-key":                          {app.ScopeOrg, app.SpecSoftwareRepositoryKeyRotate},
	"POST /api/v1/software-catalog":                                        {app.ScopeOrg, app.SpecSoftwareCatalogEntryCreate},
	"PATCH /api/v1/software-catalog/{id}":                                  {app.ScopeOrg, app.SpecSoftwareCatalogEntryUpdate},
	"DELETE /api/v1/software-catalog/{id}":                                 {app.ScopeOrg, app.SpecSoftwareCatalogEntryDelete},
	"PUT /api/v1/software-catalog/{id}/icon":                               {app.ScopeOrg, app.SpecSoftwareCatalogEntryUpdate},
	"POST /api/v1/software-requests/{id}/approve":                          {app.ScopeOrg, app.SpecSoftwareRequestApprove},
	"POST /api/v1/software-requests/{id}/deny":                             {app.ScopeOrg, app.SpecSoftwareRequestDeny},
	"POST /api/v1/software-assignments":                                    {app.ScopeOrg, app.SpecSoftwareAssignmentCreate},
	"PATCH /api/v1/software-assignments/{id}":                              {app.ScopeOrg, app.SpecSoftwareAssignmentUpdate},
	"DELETE /api/v1/software-assignments/{id}":                             {app.ScopeOrg, app.SpecSoftwareAssignmentDelete},
	"PUT /api/platform/v1/backup/schedule":                                 {app.ScopePlatform, app.SpecBackupScheduleChange},
	"POST /api/platform/v1/backup/targets":                                 {app.ScopePlatform, app.SpecBackupTargetCreate},
	"PUT /api/platform/v1/backup/targets/{id}":                             {app.ScopePlatform, app.SpecBackupTargetUpdate},
	"DELETE /api/platform/v1/backup/targets/{id}":                          {app.ScopePlatform, app.SpecBackupTargetDelete},
	"POST /api/platform/v1/backup/targets/{id}/test":                       {app.ScopePlatform, app.SpecBackupTargetTest},
	"POST /api/platform/v1/backup/targets/{id}/enable":                     {app.ScopePlatform, app.SpecBackupTargetUpdate},
	"POST /api/platform/v1/backup/targets/{id}/disable":                    {app.ScopePlatform, app.SpecBackupTargetUpdate},
	"POST /api/platform/v1/backup/run":                                     {app.ScopePlatform, app.SpecBackupRunRequest},
	"POST /api/platform/v1/backup/restore-plans":                           {app.ScopePlatform, app.SpecRestorePlan},
	"POST /api/platform/v1/backup/restore-plans/{id}/cancel":               {app.ScopePlatform, app.SpecRestoreCancel},
	"POST /api/platform/v1/backup/restore-plans/{id}/abandon":              {app.ScopePlatform, app.SpecRestoreAbandon},

	// The retained audit evidence of deleted organizations (ADR 0052 decision 7).
	"GET /api/platform/v1/organizations/{id}/audit-events":                       {app.ScopePlatform, app.SpecDeletedOrgAuditRead},
	"GET /api/platform/v1/organizations/{id}/audit-exports":                      {app.ScopePlatform, app.SpecDeletedOrgAuditRead},
	"POST /api/platform/v1/organizations/{id}/audit-exports":                     {app.ScopePlatform, app.SpecDeletedOrgAuditExport},
	"GET /api/platform/v1/organizations/{id}/audit-exports/{export_id}/download": {app.ScopePlatform, app.SpecDeletedOrgAuditRead},

	// WireGuard peers (plan M22 decisions 51 and 54, PDK-1345).
	"GET /api/v1/network/wireguard-profiles/{id}/peers/export":                  {app.ScopeOrg, app.SpecNetworkPeersExport},
	"POST /api/v1/network/wireguard-profiles/{id}/peers/{device_id}/revoke":     {app.ScopeOrg, app.SpecNetworkPeerRevoke},
	"POST /api/v1/network/wireguard-profiles/{id}/peers/{device_id}/reinstate":  {app.ScopeOrg, app.SpecNetworkPeerReinstate},
	"POST /api/v1/network/wireguard-profiles/{id}/peers/{device_id}/rotate-key": {app.ScopeOrg, app.SpecNetworkPeerKeyRotation},
	"POST /api/v1/network/wireguard-profiles/{id}/rotate-keys":                  {app.ScopeOrg, app.SpecNetworkProfileKeyRotation},
	"POST /api/v1/devices/{id}/reinstate-vpn":                                   {app.ScopeOrg, app.SpecDeviceVPNReinstate},
}

// ownAccountRoutes act on the caller's own account row: their rejections are recorded in app.AccountScope of the
// caller, so a platform administrator's lands in the platform scope instead of the organization scope of the table.
var ownAccountRoutes = map[string]bool{
	"POST /api/v1/me/mcp-write/enable":  true,
	"POST /api/v1/me/mcp-write/disable": true,
}

// NewHandler builds the complete handler including the shared middleware.
func NewHandler(d Deps) http.Handler {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.StepUpMaxAuthAge == 0 {
		d.StepUpMaxAuthAge = StepUpMaxAuthAge
	}
	if d.StepUpMFAClass == "" {
		d.StepUpMFAClass = StepUpWebAuthnClass
	}
	tokenTTL := app.StepUpValidity
	if d.Runner != nil {
		tokenTTL = d.Runner.StepUpWindow()
	}
	s := &server{d: d, bff: &bff{oidc: d.OIDC, stepUp: d.StepUp, keys: d.Keys, accounts: d.Accounts, now: d.Now,
		maxAuthAge: d.StepUpMaxAuthAge, mfaClass: d.StepUpMFAClass, tokens: d.StepUpTokens, tokenTTL: tokenTTL, sessions: d.Sessions,
		roles: d.StepUpAccounts, loginMFAOptional: d.LoginMFAOptional, passkeys: d.Passkeys}, mcpLimit: newMCPLimiter(d.Now)}

	api := http.NewServeMux()
	h := &handlers{
		groups: d.DeviceGroups, orgs: d.Organizations, accounts: d.Accounts, audit: d.AuditLog, integrity: d.AuditIntegrity, exports: d.AuditExports, deletedAudit: d.DeletedOrgAudit, tokens: d.Tokens,
		devices: d.Devices, managed: d.Managed, releases: d.Releases, users: d.Users, userOffboardings: d.UserOffboardings, userGroups: d.UserGroups,
		logins: d.Logins, loginSettings: d.LoginSettings, watchedUnits: d.WatchedUnits, configSecrets: d.ConfigSecrets, network: d.NetworkProfiles, networkPeers: d.NetworkPeers, loginHistory: d.LoginHistory, agentUpdates: d.AgentUpdates, uninstalls: d.Uninstalls, conversions: d.Conversions, privileges: d.Privileges, commands: d.Commands, handovers: d.Handovers,
		localAdmin: d.LocalAdmin, autoinstall: d.Autoinstall, disk: d.Disk, recoveryExports: d.RecoveryExports, revocations: d.Revocations, dms: d.DMS,
		inventory: d.Inventory, configStatus: d.ConfigStatus, updates: d.Updates, reboot: d.RebootPolicies, desktop: d.DesktopPolicies, rolloutSettings: d.RolloutSettings, configRollouts: d.ConfigRollouts, privacy: d.Privacy, readAudit: d.ReadAudit, attention: d.Attention, findings: d.Findings, notifications: d.Notifications, accountList: d.AccountList, overview: d.Overview, apiTokens: d.APITokens, softwareSources: d.SoftwareSources, softwarePackages: d.SoftwarePackages, softwareCatalog: d.SoftwareCatalog, softwareRequests: d.SoftwareRequests, softwareStatus: d.SoftwareStatus, compileWarnings: d.CompileWarnings, backupTargets: d.BackupTargets, backupSchedule: d.BackupSchedule, backupRuns: d.BackupRuns, backupRestorePlans: d.BackupRestorePlans,
		securityReview: d.SecurityReview,
		accessReview:   d.AccessReview,
		patchSLA:       d.PatchSLA, patchCompliance: d.PatchCompliance, baseline: d.Baseline, compliance: d.Compliance,
		approvals: d.Approvals, changeRequests: d.ChangeRequests,
		diagnostics: d.Diagnostics,
		declarative: d.Declarative, ipAllowlist: d.IPAllowlist, now: d.Now, sessions: d.EndSessions,
		autoUnseal:   d.AutoUnseal,
		backupKeys:   d.BackupKeys,
		upgradeCheck: d.UpgradeCheck,
		mcpSettings:  d.MCPSettings,
		mcpAccess:    d.MCPAccess,
		imports:      d.ReleaseImports,
		stepUpWindow: tokenTTL, serverVersion: d.ServerVersion,
		mfaNotices: d.MFANotices,
	}
	if d.ExposeStepUp {
		h.stepUpTiming = &stepUpTiming{window: d.Runner.StepUpWindow(), maxAuthAge: d.StepUpMaxAuthAge}
	}
	strict := adminapi.NewStrictHandlerWithOptions(h, strictMiddlewares(),
		adminapi.StrictHTTPServerOptions{
			RequestErrorHandlerFunc:  s.rejected,
			ResponseErrorHandlerFunc: httpx.WriteProblem,
		})
	adminapi.HandlerWithOptions(strict, adminapi.StdHTTPServerOptions{
		BaseRouter:       api,
		Middlewares:      []adminapi.MiddlewareFunc{s.refuseUnknownNetworkFields, s.refuseHead, s.csrf, s.mcpGuard, limitBody},
		ErrorHandlerFunc: s.rejected,
	})
	api.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { httpx.WriteProblem(w, r, problem.NotFound) })
	authenticated := s.session(s.limitPrincipal(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.ServeHTTP(w, r)
		httpx.NoteRoute(r)
	})))

	root := http.NewServeMux()
	root.HandleFunc("GET /api/auth/login", s.bff.login)
	root.HandleFunc("GET /api/auth/callback", s.bff.callback)
	root.HandleFunc("GET /api/auth/stepup", refuseMCPBearer(s.bff.stepUpStart))
	root.HandleFunc("GET /api/auth/stepup/callback", refuseMCPBearer(s.bff.stepUpCallback))
	// Outside the session middleware: the MCP routes authenticate with the Authentik tokens themselves.
	root.Handle("GET /api/auth/mcp/config", noStore(http.HandlerFunc(d.MCPAuth.serveConfig)))
	root.Handle("POST /api/auth/mcp/session", noStore(http.HandlerFunc(d.MCPAuth.OpenSession)))
	root.Handle("POST /api/auth/mcp/logout", noStore(http.HandlerFunc(d.MCPAuth.CloseSession)))
	// Outside the session middleware: signing out works while the session store is unreachable (plan M8s decision 15).
	root.Handle("POST /api/auth/logout", noStore(s.csrf(s.bff.logout(d.PublicURL))))
	root.Handle("POST /api/auth/switch", noStore(s.csrf(http.HandlerFunc(s.bff.switchRole))))
	root.Handle("/api/", noStore(authenticated))
	root.Handle("/", d.Static)

	var guarded = s.limitAuth(root)
	if d.IPGuard != nil {
		// Before the static handler, /api/auth/* and the session middleware: a denied request never touches a
		// session, a token or a use case (plan M7a decision 17).
		guarded = d.IPGuard.Middleware(guarded)
	}
	return httpx.RequestIDMiddleware(httpx.WithClientIP(d.TrustedProxies)(httpx.Recover(httpx.AccessLog(httpx.MarkUnreadBody(securityHeaders(
		s.bundlesHost(guarded)))))))
}

type server struct {
	d        Deps
	bff      *bff
	mcpLimit *mcpLimiter
}

// session turns the session cookie, or the API token or MCP access token of an Authorization: Bearer header (bearer.go,
// mcpauth.go), into the request principal; requests without a valid session or token get 401.
func (s *server) session(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if secret, ok := bearerSecret(r); ok {
			switch {
			case strings.HasPrefix(secret, apitoken.Prefix):
				s.bearer(next, w, r, secret)
			case isJWT(secret) && s.d.MCPAuth != nil:
				s.mcpBearer(next, w, r, secret)
			default:
				// Counted like an unknown API token (docs/operations/api-tokens.md, RR-25).
				metricAPITokenAuth.WithLabelValues(string(app.APITokenUnknown)).Inc()
				httpx.WriteProblem(w, r, problem.Unauthenticated)
			}
			return
		}
		c, err := r.Cookie(SessionCookie)
		if err != nil {
			httpx.WriteProblem(w, r, problem.Unauthenticated)
			return
		}
		var sess Session
		now := s.d.Now()
		if err := s.d.Keys.Open(SessionCookie, c.Value, &sess); err != nil {
			http.SetCookie(w, sessionCookie("", -1))
			httpx.WriteProblem(w, r, problem.Unauthenticated)
			return
		}
		reissue, err := sess.Validate(now)
		if err != nil {
			http.SetCookie(w, sessionCookie("", -1))
			httpx.WriteProblem(w, r, problem.Unauthenticated)
			return
		}
		if !s.bff.sessionLive(w, r, sess) {
			return
		}
		if reissue {
			sess.Idle = now.Unix()
			remaining := time.Unix(sess.Exp, 0).Sub(now)
			if err := s.d.Sessions.Touch(r.Context(), sess.SID, sess.PID, remaining); err != nil {
				slog.WarnContext(r.Context(), "session record not extended", "error", err)
			}
			if value, err := s.d.Keys.Seal(SessionCookie, sess); err == nil {
				http.SetCookie(w, sessionCookie(value, int(remaining.Seconds())))
			}
		}
		ctx := principal.With(r.Context(), sess.Principal(httpx.ClientIP(r)))
		if s.d.ExposeStepUp {
			ctx = context.WithValue(ctx, stepUpClassesKey{}, sess.StepUpClasses)
		}
		if sess.AltRole != "" {
			ctx = context.WithValue(ctx, alternateRoleKey{}, alternateRole{role: sess.AltRole, slug: sess.AltSlug})
		}
		if sess.Fallback != "" {
			ctx = context.WithValue(ctx, roleFallbackKey{}, sess.Fallback)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// csrf requires X-Paddock-CSRF: 1 on mutating requests (403 csrf_missing).
func (s *server) csrf(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			if r.Header.Get("X-Paddock-CSRF") != "1" {
				s.rejected(w, r, problem.CSRFMissing)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// refuseHead answers HEAD on a privileged route with 405 and Allow: GET, audited like any other request rejected before
// its handler. net/http routes HEAD to a GET pattern, so the evidence download would otherwise record a download and
// read the whole package for a body that is never sent.
func (s *server) refuseHead(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := privileged[r.Pattern]; r.Method != http.MethodHead || !ok {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Allow", http.MethodGet)
		s.rejected(w, r, &problem.Error{Code: problem.InvalidRequest.Code, Status: http.StatusMethodNotAllowed,
			Detail: "HEAD is not supported on this route; use GET"})
	})
}

// rejected answers a request rejected before its handler ran. Rejected privileged actions are audited.
func (s *server) rejected(w http.ResponseWriter, r *http.Request, err error) {
	var p *problem.Error
	var missingHeader *adminapi.RequiredHeaderError
	switch {
	case errors.As(err, &p):
	case errors.As(err, &missingHeader) && strings.EqualFold(missingHeader.ParamName, "X-Paddock-CSRF"):
		// The generated binder checks the declared header before the csrf middleware runs.
		p = problem.CSRFMissing
	default:
		p = problem.InvalidRequest.WithDetail(err.Error())
	}
	if scope, spec, ok := privilegedAction(r); ok {
		httpx.WriteProblem(w, r, s.d.Runner.RecordRejected(r.Context(), scope, spec, p))
		return
	}
	httpx.WriteProblem(w, r, p)
}

// privilegedAction is the audited action behind the request's route and the scope its rejection is recorded in; ok
// is false for unprivileged routes and unauthenticated requests.
func privilegedAction(r *http.Request) (app.Scope, app.ActionSpec, bool) {
	op, ok := privileged[r.Pattern]
	if !ok {
		return 0, app.ActionSpec{}, false
	}
	caller, authenticated := principal.From(r.Context())
	if !authenticated {
		return 0, app.ActionSpec{}, false
	}
	if ownAccountRoutes[r.Pattern] {
		return app.AccountScope(caller), op.spec, true
	}
	return op.scope, op.spec, true
}

// PrivilegedRoles returns the roles allowed to perform the privileged action behind a route pattern (empty = any
// role); ok is false for a route without one. app.MCPAccessService filters the write tools of an MCP session by it.
func PrivilegedRoles(pattern string) ([]principal.Role, bool) {
	op, ok := privileged[pattern]
	return op.spec.AllowedRoles, ok
}

// maxBodyBytes bounds the body of every admin API request without its own limit (plan M8s decision 32).
const maxBodyBytes = 256 << 10

// managedFileBodyBytes bounds the body of a managed file's create and update, and of a change request, which carries
// such a body when four-eyes approval holds a sensitive file back (ADR 0061): the base64 of the largest binary file
// (managedconfig.MaxBase64Bytes, about 683 KiB encoded) with the other fields (plan M22 decision 5).
const managedFileBodyBytes = 1 << 20

// changeRequestsPath is the collection of the four-eyes change requests.
const changeRequestsPath = "/api/v1/change-requests"

// managedFilesPath is the collection of the managed files.
const managedFilesPath = "/api/v1/managed-files"

// artifactUploadPrefix is the path prefix of the agent release uploads, whose handlers bound the body to
// agentrelease.MaxArtifactBytes themselves.
const artifactUploadPrefix = "/api/platform/v1/agent-releases/"

// artifactUploadDeadline is how long an agent release upload may take to read its body and write the answer, in place
// of the server's read and write timeouts (plan M8s decision 33, plan M12h decision 15).
const artifactUploadDeadline = 30 * time.Minute

// limitBody bounds request bodies one byte above their limit, so that a larger body is refused while it is read
// (400 invalid_request, audited by rejected) and a body of exactly the limit reaches the use case: PUT /api/v1/config
// at app.MaxDocumentBytes, the artifact uploads not at all, a package upload at maxPackageUploadBytes, every other
// request at maxBodyBytes, a managed file's create and update and a change request at managedFileBodyBytes.
func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/config":
			r.Body = http.MaxBytesReader(w, r.Body, app.MaxDocumentBytes+1)
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, artifactUploadPrefix):
		case r.Method == http.MethodPost && r.URL.Path == packageUploadPath:
			r.Body = http.MaxBytesReader(w, r.Body, maxPackageUploadBytes+1)
		case managedFileWrite(r):
			r.Body = http.MaxBytesReader(w, r.Body, managedFileBodyBytes+1)
		default:
			r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes+1)
		}
		next.ServeHTTP(w, r)
	})
}

// managedFileWrite reports a managed file's create (POST on the collection) or update (PATCH on one file), or the
// creation of a change request (POST on its collection).
func managedFileWrite(r *http.Request) bool {
	if r.Method == http.MethodPost && (r.URL.Path == managedFilesPath || r.URL.Path == changeRequestsPath) {
		return true
	}
	id, ok := strings.CutPrefix(r.URL.Path, managedFilesPath+"/")
	return ok && r.Method == http.MethodPatch && id != "" && !strings.Contains(id, "/")
}

// strictMiddlewares wrap every operation of the admin API.
func strictMiddlewares() []adminapi.StrictMiddlewareFunc {
	return []adminapi.StrictMiddlewareFunc{uploadDeadlines, namedOperation, gateOperations}
}

// namedOperation names the request's context by its operation ID, the label op of the metrics of its database work
// (plan M17 amendment r point 5); an audited action replaces it with its code.
func namedOperation(f adminapi.StrictHandlerFunc, operationID string) adminapi.StrictHandlerFunc {
	return func(ctx context.Context, w http.ResponseWriter, r *http.Request, request any) (any, error) {
		return f(op.With(ctx, operationID), w, r, request)
	}
}

// uploadDeadlines extends the read and write deadlines of the agent release and package uploads before their handlers
// read the body: a 128 MiB artifact or a 256 MiB package over a slow link takes longer than the server's timeouts allow.
func uploadDeadlines(f adminapi.StrictHandlerFunc, operationID string) adminapi.StrictHandlerFunc {
	if operationID != "UploadAgentArtifact" && operationID != "UploadAgentPackage" && operationID != "UploadSoftwarePackage" {
		return f
	}
	return func(ctx context.Context, w http.ResponseWriter, r *http.Request, request any) (any, error) {
		rc := http.NewResponseController(w)
		deadline := time.Now().Add(artifactUploadDeadline)
		// A writer without deadline support (HTTP/2 streams, tests) has no connection timeout to extend either.
		_ = rc.SetReadDeadline(deadline)
		_ = rc.SetWriteDeadline(deadline)
		return f(ctx, w, r, request)
	}
}

func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// cspCommon are the CSP directives shared by every response.
const cspCommon = "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

// securityHeaders sets the strict CSP and related headers on every response (architecture §18). The portal's
// index.html replaces the CSP with one that adds a style nonce (StaticHandler.ServeIndex).
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; "+cspCommon)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
