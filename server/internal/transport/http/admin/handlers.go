package admin

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/phischl/paddock-mdm/server/internal/adapters/auditpg/auditstore"
	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/organization"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/adminapi"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/listing"
)

// handlers implements the generated strict server. Errors are returned as *problem.Error and rendered by the
// response error handler.
type handlers struct {
	groups   *app.DeviceGroups
	orgs     *app.Organizations
	accounts *app.Accounts
	audit    *app.AuditLog
	// integrity is the evidence integrity of the audit log (plan M8b decision 31).
	integrity *app.AuditIntegrity
	tokens    *app.EnrollmentTokens
	devices   *app.Devices
	managed   *app.ManagedConfig
	releases  *app.AgentReleases
	// imports is the agent release import from the release source (ADR 0043).
	imports *app.ReleaseImports
	// exports are the evidence exports of the audit log (plan M10 decision 29).
	exports *app.AuditExports
	// deletedAudit is the retained audit evidence of deleted organizations (ADR 0052 decision 7).
	deletedAudit *app.DeletedOrgAudit
	// API tokens and the declarative configuration (plan M6c).
	apiTokens   *app.APITokens
	declarative *app.Declarative
	// sessions ends every portal session (plan M8s decision 16).
	sessions *app.Sessions
	// autoUnseal is the automatic unseal of OpenBao (plan M8u decision 7).
	autoUnseal *app.AutoUnseal
	// upgradeCheck is the report before an upgrade (plan M16 decision 4).
	upgradeCheck *app.UpgradeCheck

	users *app.Users
	// userOffboardings are the user offboarding plan and records (plan M20 decisions 23–27).
	userOffboardings *app.UserOffboardings
	userGroups       *app.UserGroups
	logins           *app.Logins
	loginSettings    *app.LoginSettings
	watchedUnits     *app.WatchedUnits
	configSecrets    *app.ConfigSecrets
	network          *app.NetworkProfiles
	networkPeers     *app.NetworkPeers
	loginHistory     *app.LoginHistory
	agentUpdates     *app.AgentUpdates
	uninstalls       *app.Uninstalls
	conversions      *app.DiskConversions
	privileges       *app.Privileges

	commands        *app.DeviceCommands
	localAdmin      *app.LocalAdmin
	autoinstall     *app.Autoinstall
	disk            *app.Disk
	recoveryExports *app.RecoveryExports
	revocations     *app.Revocations
	dms             *app.DMS
	inventory       *app.Inventory
	configStatus    *app.ConfigStatus
	updates         *app.Updates
	reboot          *app.RebootPolicies
	desktop         *app.DesktopPolicies
	handovers       *app.DeviceHandovers
	rolloutSettings *app.RolloutSettings
	configRollouts  *app.ConfigRollouts
	privacy         *app.Privacy
	readAudit       *app.ReadAudit
	attention       *app.Attention
	// findings and the account list of their assignee picker (plan M9 decision 34).
	findings    *app.Findings
	accountList *app.AccountList
	// notifications are the notification destinations (plan M9 decisions 14–19).
	notifications *app.Notifications
	// softwareSources are the APT package sources (plan M13a decisions 1–6).
	softwareSources *app.SoftwareSources
	// softwarePackages are the packages stored in Paddock and the organization's repository (plan M13c decision 12).
	softwarePackages *app.SoftwarePackages
	// softwareCatalog are the catalog entries and their assignments (plan M13a decisions 7–11).
	softwareCatalog *app.SoftwareCatalog
	// softwareRequests are the users' requests for entries that require approval (plan M13c decisions 9 and 10).
	softwareRequests *app.SoftwareRequests
	// softwareStatus lists what devices report about the catalog's applications (plan M13a §3.4).
	softwareStatus *app.SoftwareStatus
	// compileWarnings are the compile warnings of the organization's devices (PDK-918).
	compileWarnings *app.CompileWarnings
	ipAllowlist     *app.IPAllowlist
	overview        *app.Overview
	// securityReview is the review of existing data (ADR 0034 decision 7).
	securityReview *app.SecurityReview
	// accessReview is the access review report (plan M12 decisions 25 and 26).
	accessReview *app.AccessReview
	// patchSLA and patchCompliance are the patch SLA and the report against it (plan M13c decisions 17 and 18).
	patchSLA *app.PatchSLA
	baseline *app.Baseline
	// approvals and changeRequests are four-eyes approval (ADR 0061).
	approvals       *app.Approvals
	changeRequests  *app.ChangeRequests
	patchCompliance *app.PatchCompliance
	// compliance is the compliance dashboard (plan M21 §3.5).
	compliance *app.ComplianceDashboard
	// diagnostics are the diagnostics bundles of devices (ADR 0048).
	diagnostics *app.Diagnostics
	// mcpSettings are the MCP policies of the organizations and the platform (plan M14 §3.4 item 17).
	mcpSettings *app.MCPSettings
	mcpAccess   *app.MCPAccessService

	now func() time.Time
	// stepUpTiming is exposed in GET /api/v1/me in development only (nil otherwise).
	stepUpTiming *stepUpTiming
	// stepUpWindow is how long a step-up satisfies a privileged action (step_up_valid_until of GET /api/v1/me).
	stepUpWindow time.Duration
	// serverVersion is server_version of GET and PATCH /api/v1/me.
	serverVersion string
	// mfaNotices answer mfa_enrolment_notice of GET and PATCH /api/v1/me (ADR 0053 decision 6).
	mfaNotices *app.MFAEnrolmentNotices

	// backupKeys is the platform backup key (plan M15 decision 7).
	backupKeys *app.BackupKeys
	// backupTargets, backupSchedule and backupRuns are the platform backup (plan M15 decisions 10–14).
	backupTargets  *app.BackupTargets
	backupSchedule *app.BackupSchedule
	backupRuns     *app.BackupRuns
	// backupRestorePlans are the restore plans (plan M15 decisions 25–26).
	backupRestorePlans *app.BackupRestorePlans
}

// stepUpTiming is the step-up window of the action runner and the maximum auth age of the step-up callback.
type stepUpTiming struct{ window, maxAuthAge time.Duration }

// stepUpClassesKey carries the session's step-up authenticator classes to GET /api/v1/me (development only).
type stepUpClassesKey struct{}

// alternateRoleKey carries the session's alternate role (ADR 0045) to GET and PATCH /api/v1/me; only the session
// middleware sets it, so API tokens and every other principal answer null.
type alternateRoleKey struct{}

// alternateRole is the value under alternateRoleKey: the role and, for an organization role, the slug.
type alternateRole struct{ role, slug string }

// alternateRole is the alternate_role of GET and PATCH /api/v1/me; nil without one.
func (h *handlers) alternateRole(ctx context.Context) *adminapi.MeAlternateRole {
	alt, ok := ctx.Value(alternateRoleKey{}).(alternateRole)
	if !ok || alt.role == "" {
		return nil
	}
	out := &adminapi.MeAlternateRole{Role: adminapi.MeAlternateRoleRole(alt.role)}
	if alt.slug != "" {
		out.OrganizationSlug = &alt.slug
	}
	return out
}

// roleFallbackKey carries the session's sign-in fallback (ADR 0045 amendment 2026-10-29) to GET and PATCH /api/v1/me.
type roleFallbackKey struct{}

// roleFallback is the role_fallback of GET and PATCH /api/v1/me; nil without one.
func roleFallback(ctx context.Context) *adminapi.MeRoleFallback {
	f, ok := ctx.Value(roleFallbackKey{}).(string)
	if !ok || f == "" {
		return nil
	}
	out := adminapi.MeRoleFallback(f)
	return &out
}

var _ adminapi.StrictServerInterface = (*handlers)(nil)

func (h *handlers) GetMe(ctx context.Context, _ adminapi.GetMeRequestObject) (adminapi.GetMeResponseObject, error) {
	me, err := h.accounts.GetMe(ctx)
	if err != nil {
		return nil, err
	}
	out := h.toMe(me)
	p, _ := principal.From(ctx)
	out.Channel = meChannel(p)
	out.ClientIp = p.IP
	out.StepUpValidUntil = h.stepUpValidUntil(p)
	out.AlternateRole = h.alternateRole(ctx)
	out.RoleFallback = roleFallback(ctx)
	out.MfaEnrolmentNotice = h.mfaEnrolmentNotice(ctx, p, me)
	if h.stepUpTiming != nil {
		out.StepUp = &adminapi.MeStepUp{
			WindowSeconds:     int(h.stepUpTiming.window.Seconds()),
			MaxAuthAgeSeconds: int(h.stepUpTiming.maxAuthAge.Seconds()),
		}
		if !p.StepUpAt.IsZero() {
			at := p.StepUpAt.UTC()
			out.StepUp.At = &at
			if classes, ok := ctx.Value(stepUpClassesKey{}).([]string); ok {
				out.StepUp.MfaClasses = &classes
			}
		}
	}
	return adminapi.GetMe200JSONResponse(out), nil
}

func (h *handlers) UpdateMe(ctx context.Context, req adminapi.UpdateMeRequestObject) (adminapi.UpdateMeResponseObject, error) {
	var settings app.AccountSettings
	if req.Body.Locale != nil {
		settings.Locale = (*string)(req.Body.Locale)
	}
	if req.Body.Theme != nil {
		settings.Theme = (*string)(req.Body.Theme)
	}
	me, err := h.accounts.UpdateSettings(ctx, settings)
	if err != nil {
		return nil, err
	}
	out := h.toMe(me)
	// The portal replaces its session with this answer; without the address the IP allow list page would lose it.
	p, _ := principal.From(ctx)
	out.Channel = meChannel(p)
	out.ClientIp = p.IP
	out.StepUpValidUntil = h.stepUpValidUntil(p)
	out.AlternateRole = h.alternateRole(ctx)
	out.RoleFallback = roleFallback(ctx)
	out.MfaEnrolmentNotice = h.mfaEnrolmentNotice(ctx, p, me)
	return adminapi.UpdateMe200JSONResponse(out), nil
}

// mfaEnrolmentNotice is Me.mfa_enrolment_notice: only portal sessions see the announcement. It is informational, so
// an identity provider that cannot be read hides it instead of failing the request.
func (h *handlers) mfaEnrolmentNotice(ctx context.Context, p principal.Principal, me app.Me) *adminapi.MeMfaEnrolmentNotice {
	if h.mfaNotices == nil || meChannel(p) != "portal" {
		return nil
	}
	slug := ""
	if p.Kind != principal.KindPlatformAdmin {
		if me.Organization == nil {
			return nil
		}
		slug = me.Organization.Slug
	}
	n, err := h.mfaNotices.Notice(ctx, slug)
	if err != nil {
		slog.WarnContext(ctx, "the second-factor announcement is hidden: its count could not be read", "error", err)
		return nil
	}
	if n == nil {
		return nil
	}
	return &adminapi.MeMfaEnrolmentNotice{Until: n.Until, Pending: n.Pending}
}

// meChannel is Me.channel: how the request authenticated (ADR 0044).
func meChannel(p principal.Principal) adminapi.MeChannel {
	switch {
	case p.Channel == principal.ChannelMCP:
		return adminapi.MeChannel(principal.ChannelMCP)
	case p.APITokenID != uuid.Nil:
		return "api"
	default:
		return "portal"
	}
}

// stepUpValidUntil is the end of the principal's step-up window, nil without a step-up or once the window has passed.
func (h *handlers) stepUpValidUntil(p principal.Principal) *time.Time {
	if p.StepUpAt.IsZero() {
		return nil
	}
	until := p.StepUpAt.Add(h.stepUpWindow).UTC()
	if !until.After(h.now()) {
		return nil
	}
	return &until
}

func (h *handlers) toMe(me app.Me) adminapi.Me {
	out := adminapi.Me{
		Id: me.ID, Username: me.Username, DisplayName: me.DisplayName, Role: adminapi.MeRole(me.Role),
		Locale: adminapi.MeLocale(me.Locale), Theme: adminapi.MeTheme(me.Theme), RevocationEnabled: h.revocations.Enabled(),
		ServerVersion: h.serverVersion, McpWriteEnabled: me.MCPWriteEnabled,
	}
	if me.Organization != nil {
		domains := me.Organization.Domains
		if domains == nil {
			domains = []string{}
		}
		out.Organization = &adminapi.MeOrganization{Id: me.Organization.ID, Slug: me.Organization.Slug, Name: me.Organization.Name,
			Domains: domains}
		if organization.DeletionPending(me.Organization.Status, me.Organization.DeleteAfter) {
			out.OrganizationDeletion = &adminapi.MeOrganizationDeletion{DeleteAfter: me.Organization.DeleteAfter.UTC(),
				RecoveryExportUntil: app.RecoveryExportUntil(*me.Organization.DeleteAfter).UTC(), DevicesPending: me.PendingDevices}
		}
	}
	if me.MCPWriteEnabledAt != nil {
		at := me.MCPWriteEnabledAt.UTC()
		out.McpWriteEnabledAt = &at
	}
	if me.APIToken != nil {
		out.ApiToken = &adminapi.MeApiToken{Id: me.APIToken.ID, Name: me.APIToken.Name, ExpiresAt: me.APIToken.ExpiresAt.UTC()}
	}
	return out
}

// List definitions of the collection endpoints; TestListSpecsMatchContract keeps them equal to x-paddock-list.
var (
	deviceGroupList  = listing.Spec{Sort: []string{"name", "created_at", "updated_at"}, DefaultSort: "name"}
	auditEventList   = listing.Spec{Sort: []string{"occurred_at", "code", "outcome"}, DefaultSort: "-occurred_at"}
	organizationList = listing.Spec{Sort: []string{"slug", "name", "created_at", "status"}, DefaultSort: "slug"}
)

func (h *handlers) ListDeviceGroups(ctx context.Context, req adminapi.ListDeviceGroupsRequestObject) (adminapi.ListDeviceGroupsResponseObject, error) {
	params, err := listing.Parse(deviceGroupList, listing.Query{
		Page: req.Params.Page, PageSize: (*int)(req.Params.PageSize), Sort: (*string)(req.Params.Sort), Q: req.Params.Q,
	})
	if err != nil {
		return nil, err
	}
	res, err := h.groups.List(ctx, params.ListPage())
	if err != nil {
		return nil, err
	}
	items := make([]adminapi.DeviceGroup, len(res.Items))
	for i, g := range res.Items {
		items[i] = toDeviceGroup(g)
	}
	return adminapi.ListDeviceGroups200JSONResponse(listing.NewPage(items, params, res.Count)), nil
}

func (h *handlers) CreateDeviceGroup(ctx context.Context, req adminapi.CreateDeviceGroupRequestObject) (adminapi.CreateDeviceGroupResponseObject, error) {
	policy := app.DeviceGroupPolicy{
		AgentUpdatePolicy: (*string)(req.Body.AgentUpdatePolicy), DiskUnlockMode: (*string)(req.Body.DiskUnlockMode),
	}
	if s := req.Body.Staleness; s != nil {
		policy.Staleness = &app.GroupStaleness{WarningH: s.WarningH, CriticalH: s.CriticalH}
	}
	g, err := h.groups.Create(ctx, req.Body.Name, req.Body.Description, policy)
	if err != nil {
		return nil, err
	}
	loc := "/api/v1/device-groups/" + g.ID.String()
	return adminapi.CreateDeviceGroup201JSONResponse{
		Body: toDeviceGroup(g), Headers: adminapi.CreateDeviceGroup201ResponseHeaders{Location: &loc},
	}, nil
}

func (h *handlers) GetDeviceGroup(ctx context.Context, req adminapi.GetDeviceGroupRequestObject) (adminapi.GetDeviceGroupResponseObject, error) {
	g, err := h.groups.Get(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	return adminapi.GetDeviceGroup200JSONResponse(toDeviceGroup(g)), nil
}

func (h *handlers) UpdateDeviceGroup(ctx context.Context, req adminapi.UpdateDeviceGroupRequestObject) (adminapi.UpdateDeviceGroupResponseObject, error) {
	var patch app.DeviceGroupPolicyPatch
	var err error
	if patch.Staleness, err = rawChange[app.GroupStaleness]("staleness", req.Body.Staleness); err != nil {
		return nil, err
	}
	if patch.AgentUpdatePolicy, err = rawChange[string]("agent_update_policy", req.Body.AgentUpdatePolicy); err != nil {
		return nil, err
	}
	if patch.DiskUnlockMode, err = rawChange[string]("disk_unlock_mode", req.Body.DiskUnlockMode); err != nil {
		return nil, err
	}
	g, err := h.groups.Update(ctx, req.Id, req.Body.Name, req.Body.Description, patch)
	if err != nil {
		return nil, err
	}
	return adminapi.UpdateDeviceGroup200JSONResponse(toDeviceGroup(g)), nil
}

func (h *handlers) DeleteDeviceGroup(ctx context.Context, req adminapi.DeleteDeviceGroupRequestObject) (adminapi.DeleteDeviceGroupResponseObject, error) {
	if err := h.groups.Delete(ctx, req.Id); err != nil {
		return nil, err
	}
	return adminapi.DeleteDeviceGroup204Response{}, nil
}

// rawChange decodes a field of a partial update whose null differs from its absence: absent keeps the value, null
// clears it (plan M8d decision 11).
func rawChange[T any](field string, raw json.RawMessage) (app.Change[T], error) {
	if len(raw) == 0 {
		return app.Change[T]{}, nil
	}
	if string(raw) == "null" {
		return app.Change[T]{Set: true}, nil
	}
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		return app.Change[T]{}, problem.InvalidRequest.WithDetail(field + " is malformed")
	}
	return app.Change[T]{Set: true, Value: &v}, nil
}

func toDeviceGroup(g pgstore.DeviceGroup) adminapi.DeviceGroup {
	out := adminapi.DeviceGroup{Id: g.ID, Name: g.Name, Description: g.Description, CreatedAt: g.CreatedAt.UTC(), UpdatedAt: g.UpdatedAt.UTC(),
		AgentUpdatePolicy: (*adminapi.AgentUpdatePolicy)(g.AgentUpdatePolicy), DiskUnlockMode: (*adminapi.DiskUnlockMode)(g.DiskUnlockMode)}
	if p := app.PolicyOf(g).Staleness; p != nil {
		out.Staleness = &adminapi.DeviceGroupStaleness{WarningH: p.WarningH, CriticalH: p.CriticalH}
	}
	return out
}

func (h *handlers) ListAuditEvents(ctx context.Context, req adminapi.ListAuditEventsRequestObject) (adminapi.ListAuditEventsResponseObject, error) {
	params, err := listing.Parse(auditEventList, listing.Query{
		Page: req.Params.Page, PageSize: (*int)(req.Params.PageSize), Sort: (*string)(req.Params.Sort), Q: req.Params.Q,
	})
	var outcomes, actorTypes []string
	if err == nil {
		outcomes, err = listing.Enum("outcome", req.Params.Outcome)
	}
	if err == nil {
		actorTypes, err = listing.Enum("actor_type", req.Params.ActorType)
	}
	// One clock for the recording and the list: each reading its own lets a from just after the recording's now be
	// refused there and served by the list, unrecorded (PDK-139).
	query := app.AuditQuery{
		From: req.Params.From, To: req.Params.To, Codes: listing.Strings(req.Params.Code), Outcomes: outcomes,
		ActorTypes: actorTypes, TargetID: req.Params.TargetId, Page: params.ListPage(), Now: h.now(),
	}
	if _, rerr := h.readAudit.AuditSearched(ctx, query, err); rerr != nil {
		return nil, rerr
	}
	if err != nil {
		return nil, err
	}
	res, err := h.audit.List(ctx, query)
	if err != nil {
		return nil, err
	}
	items := make([]adminapi.AuditEvent, len(res.Items))
	for i, e := range res.Items {
		if items[i], err = toAuditEvent(e); err != nil {
			return nil, err
		}
		if d, ok := res.Devices[e.EventID]; ok {
			items[i].Device = &adminapi.AuditDeviceRef{Id: d.ID, Hostname: d.Hostname}
		}
	}
	return adminapi.ListAuditEvents200JSONResponse(listing.NewPage(items, params, res.Count)), nil
}

func (h *handlers) FeedAuditEvents(ctx context.Context, req adminapi.FeedAuditEventsRequestObject) (adminapi.FeedAuditEventsResponseObject, error) {
	after, limit := int64(0), app.DefaultFeedLimit
	if req.Params.After != nil {
		after = *req.Params.After
	}
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
	}
	res, err := h.audit.Feed(ctx, after, limit)
	if err != nil {
		return nil, err
	}
	events := make([]adminapi.AuditFeedEvent, len(res.Events))
	for i, e := range res.Events {
		if events[i], err = toAuditFeedEvent(e); err != nil {
			return nil, err
		}
	}
	return adminapi.FeedAuditEvents200JSONResponse(adminapi.AuditFeedPage{
		Schema: adminapi.PaddockAuditFeedV1, Events: events, NextAfter: res.NextAfter, Latest: res.Latest,
	}), nil
}

// toAuditFeedEvent maps an index row to a feed item: the stored event with its organization and without the
// read-time device enrichment.
func toAuditFeedEvent(e auditstore.AuditEvent) (adminapi.AuditFeedEvent, error) {
	ev, err := toAuditEvent(e)
	if err != nil {
		return adminapi.AuditFeedEvent{}, err
	}
	return adminapi.AuditFeedEvent{CommitSeq: e.CommitSeq, Event: adminapi.AuditEventStored{
		Actor: ev.Actor, Code: ev.Code, CorrelationId: ev.CorrelationId, ErrorCode: ev.ErrorCode, EventId: ev.EventId,
		OrganizationId: e.OrganizationID, OccurredAt: ev.OccurredAt, Outcome: ev.Outcome, Params: ev.Params,
		RecordedAt: ev.RecordedAt, Source: ev.Source, Target: ev.Target,
	}}, nil
}

// toAuditEvent maps an index row to the API. The writer keeps error_code inside params in the index (there is no
// column for it); it is presented in its own field again.
func toAuditEvent(e auditstore.AuditEvent) (adminapi.AuditEvent, error) {
	out := adminapi.AuditEvent{
		EventId: e.EventID, OccurredAt: e.OccurredAt.UTC(), RecordedAt: e.RecordedAt.UTC(), Code: e.Code,
		Outcome: adminapi.AuditOutcome(e.Outcome), Source: e.Source, CorrelationId: e.CorrelationID,
		Params: map[string]any{},
	}
	if err := json.Unmarshal(e.Actor, &out.Actor); err != nil {
		return out, err
	}
	if len(e.Target) > 0 && string(e.Target) != "null" {
		out.Target = &adminapi.AuditTarget{}
		if err := json.Unmarshal(e.Target, out.Target); err != nil {
			return out, err
		}
	}
	if err := json.Unmarshal(e.Params, &out.Params); err != nil {
		return out, err
	}
	if code, ok := out.Params["error_code"].(string); ok {
		out.ErrorCode = &code
		delete(out.Params, "error_code")
	}
	return out, nil
}

func (h *handlers) ListOrganizations(ctx context.Context, req adminapi.ListOrganizationsRequestObject) (adminapi.ListOrganizationsResponseObject, error) {
	params, err := listing.Parse(organizationList, listing.Query{
		Page: req.Params.Page, PageSize: (*int)(req.Params.PageSize), Sort: (*string)(req.Params.Sort), Q: req.Params.Q,
	})
	if err != nil {
		return nil, err
	}
	statuses, err := listing.Enum("status", req.Params.Status)
	if err != nil {
		return nil, err
	}
	res, err := h.orgs.List(ctx, params.ListPage(), statuses)
	if err != nil {
		return nil, err
	}
	items := make([]adminapi.Organization, len(res.Items))
	for i, o := range res.Items {
		items[i] = toOrganization(o)
	}
	return adminapi.ListOrganizations200JSONResponse(listing.NewPage(items, params, res.Count)), nil
}

func (h *handlers) CreateOrganization(ctx context.Context, req adminapi.CreateOrganizationRequestObject) (adminapi.CreateOrganizationResponseObject, error) {
	org, reprovisioned, err := h.orgs.Create(ctx, req.Body.Slug, req.Body.Name)
	if err != nil {
		return nil, err
	}
	if reprovisioned {
		return adminapi.CreateOrganization200JSONResponse(toOrganization(org)), nil
	}
	loc := "/api/platform/v1/organizations/" + org.ID.String()
	return adminapi.CreateOrganization201JSONResponse{
		Body: toOrganization(org), Headers: adminapi.CreateOrganization201ResponseHeaders{Location: &loc},
	}, nil
}

func (h *handlers) GetOrganization(ctx context.Context, req adminapi.GetOrganizationRequestObject) (adminapi.GetOrganizationResponseObject, error) {
	org, err := h.orgs.Get(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	return adminapi.GetOrganization200JSONResponse(toOrganization(org)), nil
}

func toOrganization(o pgstore.Organization) adminapi.Organization {
	return adminapi.Organization{
		Id: openapi_types.UUID(o.ID), Slug: o.Slug, Name: o.Name, Status: adminapi.OrganizationStatus(o.Status),
		Domains: o.Domains, CreatedAt: o.CreatedAt.UTC(), Deletion: toOrganizationDeletion(o),
	}
}

// toOrganizationDeletion is Organization.deletion: nil while no deletion was requested (ADR 0052). The uninstall counts
// are 0 while the request still issues the uninstalls.
func toOrganizationDeletion(o pgstore.Organization) *adminapi.OrganizationDeletion {
	if o.DeletionRequestedAt == nil || o.DeleteAfter == nil {
		return nil
	}
	d := &adminapi.OrganizationDeletion{
		RequestedAt: o.DeletionRequestedAt.UTC(), DeleteAfter: o.DeleteAfter.UTC(), LastErrorCode: o.OffboardingErrorCode,
		RecoveryExportUntil: app.RecoveryExportUntil(*o.DeleteAfter).UTC(),
	}
	if o.DeletionRequestedBy != nil {
		d.RequestedBy = *o.DeletionRequestedBy
	}
	if o.DeletionReason != nil {
		d.Reason = *o.DeletionReason
	}
	if o.OffboardingStep != nil {
		step := adminapi.OrganizationDeletionStep(*o.OffboardingStep)
		d.Step = &step
	}
	if o.DeletedAt != nil {
		at := o.DeletedAt.UTC()
		d.DeletedAt = &at
	}
	if o.DeletionUninstallsIssued != nil {
		d.UninstallsIssued = int(*o.DeletionUninstallsIssued)
	}
	if o.DeletionUninstallsSkipped != nil {
		d.UninstallsSkipped = int(*o.DeletionUninstallsSkipped)
	}
	if o.DeletionUninstallsIssuedAt != nil {
		at := o.DeletionUninstallsIssuedAt.UTC()
		d.UninstallsIssuedAt = &at
	}
	if o.AuditFinalVerifiedAt != nil && o.AuditFinalOutcome != nil {
		at := o.AuditFinalVerifiedAt.UTC()
		outcome := adminapi.OrganizationDeletionAuditFinalOutcome(*o.AuditFinalOutcome)
		d.AuditFinalVerifiedAt, d.AuditFinalOutcome = &at, &outcome
	}
	return d
}

func (h *handlers) DeleteOrganization(ctx context.Context, req adminapi.DeleteOrganizationRequestObject) (adminapi.DeleteOrganizationResponseObject, error) {
	o, err := h.orgs.RequestDeletion(ctx, req.Id, app.DeletionInput{
		ConfirmSlug: req.Body.ConfirmSlug, Reason: req.Body.Reason, GraceDays: req.Body.GraceDays,
	})
	if err != nil {
		return nil, err
	}
	return adminapi.DeleteOrganization202JSONResponse(toOrganization(o)), nil
}

func (h *handlers) CancelOrganizationDeletion(ctx context.Context, req adminapi.CancelOrganizationDeletionRequestObject) (adminapi.CancelOrganizationDeletionResponseObject, error) {
	o, err := h.orgs.CancelDeletion(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	return adminapi.CancelOrganizationDeletion200JSONResponse(toOrganization(o)), nil
}
