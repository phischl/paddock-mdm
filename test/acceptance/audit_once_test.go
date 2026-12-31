package acceptance

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/test/acceptance/internal/authflow"
	"github.com/phischl/paddock-mdm/test/acceptance/internal/env"
	"github.com/phischl/paddock-mdm/test/acceptance/internal/stack"
)

// auditWorld holds the sessions of the portal gate.
type auditWorld struct {
	alice, bob, root *env.Portal
	acme             uuid.UUID
	idx              *env.AuditIndex

	// owner is the test that runs the cases (TestAuditExactlyOnce), the end of which deletes the shared organization.
	owner       *testing.T
	gateOrgMu   sync.Mutex
	gateOrgSlug string

	// admins are the acme administrators the cases step up as (TestAuditExactlyOnce only).
	admins *adminPool

	// sem holds the slots of the parallel cases (TestAuditExactlyOnce only, see withoutSlot).
	sem chan struct{}

	// deleted is the deleted organization the audit evidence cases share (deletedAuditOrganization).
	deletedMu     sync.Mutex
	deleted       *deletedAuditOrg
	deletedFailed bool
}

// auditCase is one request against a privileged operation and the single audit event it must produce.
type auditCase struct {
	name string
	run  func(t *testing.T, w *auditWorld)
}

// auditCases maps every operation with x-paddock-audit ("METHOD path") to its cases: success, validation failure,
// wrong role, not found and conflict where applicable. The gate fails when the contract has a privileged
// operation without an entry here.
var auditCases = map[string][]auditCase{
	"GET /api/auth/callback": {
		{"success", func(t *testing.T, w *auditWorld) {
			p := login(t, env.Alice)
			expectOneEvent(t, w.alice, p.LoginRequestID, "admin.login", "success")
		}},
		{"denied", func(t *testing.T, w *auditWorld) {
			user, pw := tempUser(t, "noadmin", env.RootGroup("acme"))
			p, err := loginAs(t, user, pw)
			if !errors.Is(err, authflow.ErrDenied) {
				t.Fatalf("login = %v, want denied", err)
			}
			expectOneIndexEvent(t, w.idx, platformOrg, "correlation_id = $1", p.LoginRequestID, "admin.login", "denied", auditPollTimeout)
		}},
	},
	"POST /api/v1/device-groups": {
		{"success", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPost, "/api/v1/device-groups", map[string]string{"name": uniqueName("audit create")})
			expectStatus(t, res, http.StatusCreated, "")
			createdID(t, w.alice, "/api/v1/device-groups", res)
			expectOneEvent(t, w.alice, res.RequestID, "device_group.created", "success")
		}},
		{"validation failure", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPost, "/api/v1/device-groups", map[string]string{"name": ""})
			expectStatus(t, res, http.StatusBadRequest, "invalid_request")
			expectOneEvent(t, w.alice, res.RequestID, "device_group.created", "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.bob, http.MethodPost, "/api/v1/device-groups", map[string]string{"name": uniqueName("auditor")})
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "device_group.created", "denied")
		}},
		{"conflict", func(t *testing.T, w *auditWorld) {
			name := createGroup(t, w.alice).name
			res := call(t, w.alice, http.MethodPost, "/api/v1/device-groups", map[string]string{"name": name})
			expectStatus(t, res, http.StatusConflict, "name_taken")
			expectOneEvent(t, w.alice, res.RequestID, "device_group.created", "failure")
		}},
	},
	"PATCH /api/v1/device-groups/{id}": {
		{"success", func(t *testing.T, w *auditWorld) {
			g := createGroup(t, w.alice)
			res := call(t, w.alice, http.MethodPatch, "/api/v1/device-groups/"+g.id, map[string]string{"name": g.name + " renamed"})
			expectStatus(t, res, http.StatusOK, "")
			expectOneEvent(t, w.alice, res.RequestID, "device_group.updated", "success")
		}},
		{"validation failure", func(t *testing.T, w *auditWorld) {
			g := createGroup(t, w.alice)
			res := call(t, w.alice, http.MethodPatch, "/api/v1/device-groups/"+g.id, map[string]string{"name": strings.Repeat("x", 101)})
			expectStatus(t, res, http.StatusBadRequest, "invalid_request")
			expectOneEvent(t, w.alice, res.RequestID, "device_group.updated", "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			g := createGroup(t, w.alice)
			res := call(t, w.bob, http.MethodPatch, "/api/v1/device-groups/"+g.id, map[string]string{"name": "auditor edit"})
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "device_group.updated", "denied")
		}},
		{"not found", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPatch, "/api/v1/device-groups/"+uuid.NewString(), map[string]string{"name": "ghost"})
			expectStatus(t, res, http.StatusNotFound, "not_found")
			expectOneEvent(t, w.alice, res.RequestID, "device_group.updated", "failure")
		}},
		{"conflict", func(t *testing.T, w *auditWorld) {
			a, b := createGroup(t, w.alice), createGroup(t, w.alice)
			res := call(t, w.alice, http.MethodPatch, "/api/v1/device-groups/"+b.id, map[string]string{"name": a.name})
			expectStatus(t, res, http.StatusConflict, "name_taken")
			expectOneEvent(t, w.alice, res.RequestID, "device_group.updated", "failure")
		}},
	},
	"DELETE /api/v1/device-groups/{id}": {
		{"success", func(t *testing.T, w *auditWorld) {
			g := createGroup(t, w.alice)
			res := call(t, w.alice, http.MethodDelete, "/api/v1/device-groups/"+g.id, nil)
			expectStatus(t, res, http.StatusNoContent, "")
			expectOneEvent(t, w.alice, res.RequestID, "device_group.deleted", "success")
		}},
		{"validation failure", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodDelete, "/api/v1/device-groups/not-a-uuid", nil)
			expectStatus(t, res, http.StatusBadRequest, "invalid_request")
			expectOneEvent(t, w.alice, res.RequestID, "device_group.deleted", "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			g := createGroup(t, w.alice)
			res := call(t, w.bob, http.MethodDelete, "/api/v1/device-groups/"+g.id, nil)
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "device_group.deleted", "denied")
		}},
		{"not found", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodDelete, "/api/v1/device-groups/"+uuid.NewString(), nil)
			expectStatus(t, res, http.StatusNotFound, "not_found")
			expectOneEvent(t, w.alice, res.RequestID, "device_group.deleted", "failure")
		}},
	},
	// Each creation signs in on its own: a step-up changes the session it runs in (plan M6c decision 4).
	"POST /api/v1/api-tokens": {
		{"success", func(t *testing.T, w *auditWorld) {
			user := w.admins.take()
			admin := login(t, user)
			stepUp(t, admin, user, true)
			res := postAPIToken(t, admin, apiTokenName("audit"), "org_auditor", 2*time.Hour)
			expectStatus(t, res, http.StatusCreated, "")
			removeCreated(t, admin, "/api/v1/api-tokens", res)
			expectOneEvent(t, w.alice, res.RequestID, "api_token.created", "success")
		}},
		{"no step-up", func(t *testing.T, w *auditWorld) {
			res := postAPIToken(t, login(t, env.Alice), apiTokenName("audit"), "org_auditor", 2*time.Hour)
			expectStatus(t, res, http.StatusForbidden, "step_up_required")
			expectOneEvent(t, w.alice, res.RequestID, "api_token.created", "denied")
		}},
		{"validation failure", func(t *testing.T, w *auditWorld) {
			user := w.admins.take()
			admin := login(t, user)
			stepUp(t, admin, user, true)
			res := postAPIToken(t, admin, apiTokenName("audit"), "org_auditor", 400*24*time.Hour)
			expectStatus(t, res, http.StatusBadRequest, "invalid_request")
			expectOneEvent(t, w.alice, res.RequestID, "api_token.created", "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := postAPIToken(t, w.bob, apiTokenName("audit"), "org_auditor", 2*time.Hour)
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "api_token.created", "denied")
		}},
	},
	// The documents carry acme's update settings only, so an apply neither changes nor deletes anything that the
	// concurrent cases use (plan M6c decision 14: absent sections are untouched).
	"PUT /api/v1/config": {
		{"success", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPut, "/api/v1/config", settingsOnlyConfig(t, w.alice))
			expectStatus(t, res, http.StatusOK, "")
			expectOneEvent(t, w.alice, res.RequestID, "config.applied", "success")
		}},
		{"validation failure", func(t *testing.T, w *auditWorld) {
			doc := settingsOnlyConfig(t, w.alice)
			doc["managed_files"] = []any{map[string]any{"path": "/etc/a3.conf", "content": "", "mode": "999"}}
			res := call(t, w.alice, http.MethodPut, "/api/v1/config", doc)
			expectStatus(t, res, http.StatusUnprocessableEntity, "invalid_document")
			expectOneEvent(t, w.alice, res.RequestID, "config.applied", "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.bob, http.MethodPut, "/api/v1/config", settingsOnlyConfig(t, w.alice))
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "config.applied", "denied")
		}},
		{"plan changed", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPut, "/api/v1/config?expected_plan="+strings.Repeat("0", 64), settingsOnlyConfig(t, w.alice))
			expectStatus(t, res, http.StatusPreconditionFailed, "plan_changed")
			expectOneEvent(t, w.alice, res.RequestID, "config.applied", "failure")
		}},
		{"malformed expected plan", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPut, "/api/v1/config?expected_plan=XYZ", settingsOnlyConfig(t, w.alice))
			expectStatus(t, res, http.StatusBadRequest, "invalid_request")
			expectOneEvent(t, w.alice, res.RequestID, "config.applied", "failure")
		}},
		{"malformed body", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPut, "/api/v1/config", []byte("{"))
			expectStatus(t, res, http.StatusBadRequest, "invalid_request")
			expectOneEvent(t, w.alice, res.RequestID, "config.applied", "failure")
		}},
	},
	"POST /api/v1/api-tokens/{id}/revoke": {
		{"success", func(t *testing.T, w *auditWorld) {
			user := w.admins.take()
			admin := login(t, user)
			res := call(t, admin, http.MethodPost, "/api/v1/api-tokens/"+createAPIToken(t, admin, user, "org_auditor").Token.ID+"/revoke", nil)
			expectStatus(t, res, http.StatusOK, "")
			expectOneEvent(t, w.alice, res.RequestID, "api_token.revoked", "success")
		}},
		{"validation failure", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPost, "/api/v1/api-tokens/not-a-uuid/revoke", nil)
			expectStatus(t, res, http.StatusBadRequest, "invalid_request")
			expectOneEvent(t, w.alice, res.RequestID, "api_token.revoked", "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			user := w.admins.take()
			admin := login(t, user)
			res := call(t, w.bob, http.MethodPost, "/api/v1/api-tokens/"+createAPIToken(t, admin, user, "org_auditor").Token.ID+"/revoke", nil)
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "api_token.revoked", "denied")
		}},
		{"not found", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPost, "/api/v1/api-tokens/"+uuid.NewString()+"/revoke", nil)
			expectStatus(t, res, http.StatusNotFound, "not_found")
			expectOneEvent(t, w.alice, res.RequestID, "api_token.revoked", "failure")
		}},
		{"conflict", func(t *testing.T, w *auditWorld) {
			user := w.admins.take()
			admin := login(t, user)
			id := createAPIToken(t, admin, user, "org_auditor").Token.ID
			expectStatus(t, call(t, admin, http.MethodPost, "/api/v1/api-tokens/"+id+"/revoke", nil), http.StatusOK, "")
			res := call(t, admin, http.MethodPost, "/api/v1/api-tokens/"+id+"/revoke", nil)
			expectStatus(t, res, http.StatusConflict, "invalid_state")
			expectOneEvent(t, w.alice, res.RequestID, "api_token.revoked", "failure")
		}},
	},
	"POST /api/platform/v1/organizations": {
		{"success", func(t *testing.T, w *auditWorld) {
			res := createOrg(t, w.root, newOrg())
			expectStatus(t, res, http.StatusCreated, "")
			org := responseID(t, res)
			expectOneIndexEvent(t, w.idx, org, "correlation_id = $1", res.RequestID, "organization.created", "success", auditPollTimeout)
		}},
		{"validation failure", func(t *testing.T, w *auditWorld) {
			res := call(t, w.root, http.MethodPost, "/api/platform/v1/organizations", map[string]string{"slug": "Not A Slug", "name": "x"})
			expectStatus(t, res, http.StatusBadRequest, "invalid_request")
			expectOneIndexEvent(t, w.idx, platformOrg, "correlation_id = $1", res.RequestID, "organization.created", "failure", auditPollTimeout)
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPost, "/api/platform/v1/organizations", newOrg())
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "organization.created", "denied")
		}},
		{"conflict", func(t *testing.T, w *auditWorld) {
			res := call(t, w.root, http.MethodPost, "/api/platform/v1/organizations", map[string]string{"slug": "acme", "name": "Acme again"})
			expectStatus(t, res, http.StatusConflict, "slug_taken")
			expectOneIndexEvent(t, w.idx, platformOrg, "correlation_id = $1", res.RequestID, "organization.created", "failure", auditPollTimeout)
		}},
	},
	// Ending every session would sign out every parallel gate: the success is gate S13 (TestSessionsEndAll, run alone
	// with PADDOCK_ACCEPTANCE_DISRUPTIVE=1); here only the refusals, which end nothing.
	"POST /api/platform/v1/sessions/end-all": {
		{"no step-up", func(t *testing.T, w *auditWorld) {
			root := login(t, env.PlatformAdmin)
			res := call(t, root, http.MethodPost, "/api/platform/v1/sessions/end-all", nil)
			expectStatus(t, res, http.StatusForbidden, "step_up_required")
			expectOneIndexEvent(t, w.idx, platformOrg, "correlation_id = $1", res.RequestID, "platform.sessions_ended", "denied", auditPollTimeout)
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPost, "/api/platform/v1/sessions/end-all", nil)
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "platform.sessions_ended", "denied")
		}},
	},
	// The IP allow list is platform-wide state (gate A1 exercises the successful changes and cleans up); here only
	// the cases that leave it as it is (plan M7a decision 16).
	"POST /api/platform/v1/ip-allowlist": {
		{"no step-up", func(t *testing.T, w *auditWorld) {
			root := login(t, env.PlatformAdmin)
			res := call(t, root, http.MethodPost, ipAllowlistPath, map[string]string{"cidr": "198.51.100.0/24", "label": "x"})
			expectStatus(t, res, http.StatusForbidden, "step_up_required")
			expectOneIndexEvent(t, w.idx, platformOrg, "correlation_id = $1", res.RequestID, "platform.ip_allowlist_changed", "denied", auditPollTimeout)
		}},
		{"validation failure", func(t *testing.T, w *auditWorld) {
			root := steppedUpRoot(t)
			res := call(t, root, http.MethodPost, ipAllowlistPath, map[string]string{"cidr": "10.0.0.1/8", "label": "x"})
			expectStatus(t, res, http.StatusBadRequest, "invalid_request")
			expectOneIndexEvent(t, w.idx, platformOrg, "correlation_id = $1", res.RequestID, "platform.ip_allowlist_changed", "failure", auditPollTimeout)
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPost, ipAllowlistPath, map[string]string{"cidr": "198.51.100.0/24", "label": "x"})
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "platform.ip_allowlist_changed", "denied")
		}},
	},
	"PATCH /api/platform/v1/ip-allowlist/{id}": {
		{"not found", func(t *testing.T, w *auditWorld) {
			root := steppedUpRoot(t)
			res := call(t, root, http.MethodPatch, ipAllowlistPath+"/"+uuid.NewString(), map[string]string{"label": "x"})
			expectStatus(t, res, http.StatusNotFound, "not_found")
			expectOneIndexEvent(t, w.idx, platformOrg, "correlation_id = $1", res.RequestID, "platform.ip_allowlist_changed", "failure", auditPollTimeout)
		}},
		{"validation failure", func(t *testing.T, w *auditWorld) {
			root := steppedUpRoot(t)
			res := call(t, root, http.MethodPatch, ipAllowlistPath+"/not-a-uuid", map[string]string{"label": "x"})
			expectStatus(t, res, http.StatusBadRequest, "invalid_request")
			expectOneIndexEvent(t, w.idx, platformOrg, "correlation_id = $1", res.RequestID, "platform.ip_allowlist_changed", "failure", auditPollTimeout)
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPatch, ipAllowlistPath+"/"+uuid.NewString(), map[string]string{"label": "x"})
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "platform.ip_allowlist_changed", "denied")
		}},
	},
	"DELETE /api/platform/v1/ip-allowlist/{id}": {
		{"not found", func(t *testing.T, w *auditWorld) {
			root := steppedUpRoot(t)
			res := call(t, root, http.MethodDelete, ipAllowlistPath+"/"+uuid.NewString(), nil)
			expectStatus(t, res, http.StatusNotFound, "not_found")
			expectOneIndexEvent(t, w.idx, platformOrg, "correlation_id = $1", res.RequestID, "platform.ip_allowlist_changed", "failure", auditPollTimeout)
		}},
		{"no step-up", func(t *testing.T, w *auditWorld) {
			root := login(t, env.PlatformAdmin)
			res := call(t, root, http.MethodDelete, ipAllowlistPath+"/"+uuid.NewString(), nil)
			expectStatus(t, res, http.StatusForbidden, "step_up_required")
			expectOneIndexEvent(t, w.idx, platformOrg, "correlation_id = $1", res.RequestID, "platform.ip_allowlist_changed", "denied", auditPollTimeout)
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodDelete, ipAllowlistPath+"/"+uuid.NewString(), nil)
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "platform.ip_allowlist_changed", "denied")
		}},
	},
	// The automatic unseal is platform-wide state (gates U2 and U3 exercise enabling and disabling and restore it);
	// here only the cases that leave it as it is.
	"POST /api/platform/v1/openbao/auto-unseal/enable": {
		{"no step-up", func(t *testing.T, w *auditWorld) {
			root := login(t, env.PlatformAdmin)
			res := enableAutoUnseal(t, root, disclaimerVersion, acknowledgementEN)
			expectStatus(t, res, http.StatusForbidden, "step_up_required")
			expectOneIndexEvent(t, w.idx, platformOrg, "correlation_id = $1", res.RequestID, "platform.auto_unseal_enabled", "denied", auditPollTimeout)
		}},
		{"validation failure", func(t *testing.T, w *auditWorld) {
			root := steppedUpRoot(t)
			res := enableAutoUnseal(t, root, disclaimerVersion, "I accept")
			expectStatus(t, res, http.StatusBadRequest, "invalid_request")
			expectOneIndexEvent(t, w.idx, platformOrg, "correlation_id = $1", res.RequestID, "platform.auto_unseal_enabled", "failure", auditPollTimeout)
		}},
		{"conflict", func(t *testing.T, w *auditWorld) {
			root := steppedUpRoot(t)
			res := enableAutoUnseal(t, root, "2000-01-01", acknowledgementEN)
			expectStatus(t, res, http.StatusConflict, "disclaimer_outdated")
			expectOneIndexEvent(t, w.idx, platformOrg, "correlation_id = $1", res.RequestID, "platform.auto_unseal_enabled", "failure", auditPollTimeout)
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := enableAutoUnseal(t, w.alice, disclaimerVersion, acknowledgementEN)
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "platform.auto_unseal_enabled", "denied")
		}},
	},
	"POST /api/platform/v1/openbao/auto-unseal/disable": {
		{"no step-up", func(t *testing.T, w *auditWorld) {
			root := login(t, env.PlatformAdmin)
			res := call(t, root, http.MethodPost, autoUnsealPath+"/disable", nil)
			expectStatus(t, res, http.StatusForbidden, "step_up_required")
			expectOneIndexEvent(t, w.idx, platformOrg, "correlation_id = $1", res.RequestID, "platform.auto_unseal_disabled", "denied", auditPollTimeout)
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPost, autoUnsealPath+"/disable", nil)
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "platform.auto_unseal_disabled", "denied")
		}},
	},
	// The MCP policies are one value per scope that the MCP gates rely on: the success cases write the current
	// policy back.
	"PUT /api/v1/settings/mcp": {
		{"success", func(t *testing.T, w *auditWorld) {
			a := adminUser(t, "a3-mcp")
			res := call(t, a.Portal, http.MethodPut, "/api/v1/settings/mcp", currentMCPPolicy(t, a.Portal, "/api/v1/settings/mcp"))
			expectStatus(t, res, http.StatusOK, "")
			expectOneEvent(t, w.alice, res.RequestID, "organization.mcp_policy_changed", "success")
		}},
		{"validation failure", func(t *testing.T, w *auditWorld) {
			a := adminUser(t, "a3-mcp")
			res := call(t, a.Portal, http.MethodPut, "/api/v1/settings/mcp", mcpPolicyBody("selected", "lockDevice"))
			expectStatus(t, res, http.StatusBadRequest, "invalid_request")
			expectOneEvent(t, w.alice, res.RequestID, "organization.mcp_policy_changed", "failure")
		}},
		{"no step-up", func(t *testing.T, w *auditWorld) {
			res := call(t, login(t, env.Alice), http.MethodPut, "/api/v1/settings/mcp", mcpPolicyBody("all"))
			expectStatus(t, res, http.StatusForbidden, "step_up_required")
			expectOneEvent(t, w.alice, res.RequestID, "organization.mcp_policy_changed", "denied")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.bob, http.MethodPut, "/api/v1/settings/mcp", mcpPolicyBody("all"))
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "organization.mcp_policy_changed", "denied")
		}},
	},
	"PUT /api/platform/v1/settings/mcp": {
		{"success", func(t *testing.T, w *auditWorld) {
			root := steppedUpRoot(t)
			res := call(t, root, http.MethodPut, "/api/platform/v1/settings/mcp", currentMCPPolicy(t, root, "/api/platform/v1/settings/mcp"))
			expectStatus(t, res, http.StatusOK, "")
			expectOneIndexEvent(t, w.idx, platformOrg, "correlation_id = $1", res.RequestID, "platform.mcp_policy_changed", "success", auditPollTimeout)
		}},
		{"validation failure", func(t *testing.T, w *auditWorld) {
			root := steppedUpRoot(t)
			res := call(t, root, http.MethodPut, "/api/platform/v1/settings/mcp", mcpPolicyBody("all", "listOrganizations"))
			expectStatus(t, res, http.StatusBadRequest, "invalid_request")
			expectOneIndexEvent(t, w.idx, platformOrg, "correlation_id = $1", res.RequestID, "platform.mcp_policy_changed", "failure", auditPollTimeout)
		}},
		{"no step-up", func(t *testing.T, w *auditWorld) {
			res := call(t, login(t, env.PlatformAdmin), http.MethodPut, "/api/platform/v1/settings/mcp", mcpPolicyBody("all"))
			expectStatus(t, res, http.StatusForbidden, "step_up_required")
			expectOneIndexEvent(t, w.idx, platformOrg, "correlation_id = $1", res.RequestID, "platform.mcp_policy_changed", "denied", auditPollTimeout)
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPut, "/api/platform/v1/settings/mcp", mcpPolicyBody("all"))
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "platform.mcp_policy_changed", "denied")
		}},
	},
	// The success of an export request needs a sealed day of its own organization: gate E1 (TestAuditEvidenceExport)
	// covers it with a fresh organization. Validation precedes the sealed-day check, so acme needs none here.
	"POST /api/v1/audit/exports": {
		{"no step-up", func(t *testing.T, w *auditWorld) {
			day := time.Now().UTC().Format(time.DateOnly)
			res := call(t, login(t, env.Bob), http.MethodPost, "/api/v1/audit/exports", map[string]string{"from_day": day, "to_day": day, "purpose": "a3"})
			expectStatus(t, res, http.StatusForbidden, "step_up_required")
			expectOneEvent(t, w.alice, res.RequestID, "audit.export_requested", "denied")
		}},
		{"validation failure", func(t *testing.T, w *auditWorld) {
			bob := login(t, env.Bob)
			stepUp(t, bob, env.Bob, true)
			today, yesterday := time.Now().UTC().Format(time.DateOnly), time.Now().UTC().AddDate(0, 0, -1).Format(time.DateOnly)
			res := call(t, bob, http.MethodPost, "/api/v1/audit/exports", map[string]string{"from_day": today, "to_day": yesterday, "purpose": "a3"})
			expectStatus(t, res, http.StatusBadRequest, "invalid_request")
			expectOneEvent(t, w.alice, res.RequestID, "audit.export_requested", "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			day := time.Now().UTC().Format(time.DateOnly)
			res := call(t, operatorUser(t).Portal, http.MethodPost, "/api/v1/audit/exports", map[string]string{"from_day": day, "to_day": day, "purpose": "a3"})
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "audit.export_requested", "denied")
		}},
	},
	// The success of a download needs a ready export of its own organization: gate E3 (TestAuditEvidenceExport) covers it.
	"GET /api/v1/audit/exports/{id}/download": {
		{"unknown export", func(t *testing.T, w *auditWorld) {
			res := call(t, login(t, env.Bob), http.MethodGet, "/api/v1/audit/exports/"+uuid.NewString()+"/download", nil)
			expectStatus(t, res, http.StatusNotFound, "not_found")
			expectOneEvent(t, w.alice, res.RequestID, "audit.export_downloaded", "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, operatorUser(t).Portal, http.MethodGet, "/api/v1/audit/exports/"+uuid.NewString()+"/download", nil)
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "audit.export_downloaded", "denied")
		}},
	},
	"POST /api/v1/me/mcp-write/enable": {
		{"success", func(t *testing.T, w *auditWorld) {
			a := adminUser(t, "a3-mcpw")
			res := call(t, a.Portal, http.MethodPost, "/api/v1/me/mcp-write/enable", nil)
			expectStatus(t, res, http.StatusOK, "")
			expectOneEvent(t, w.alice, res.RequestID, "admin.mcp_write_enabled", "success")
		}},
		{"no step-up", func(t *testing.T, w *auditWorld) {
			res := call(t, login(t, env.Alice), http.MethodPost, "/api/v1/me/mcp-write/enable", nil)
			expectStatus(t, res, http.StatusForbidden, "step_up_required")
			expectOneEvent(t, w.alice, res.RequestID, "admin.mcp_write_enabled", "denied")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, mcpAuditor(t), http.MethodPost, "/api/v1/me/mcp-write/enable", nil)
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "admin.mcp_write_enabled", "denied")
		}},
		{"api token", func(t *testing.T, w *auditWorld) {
			user := w.admins.take()
			admin := login(t, user)
			token := tokenPortal(t, createAPIToken(t, admin, user, "org_admin").Secret)
			res := call(t, token, http.MethodPost, "/api/v1/me/mcp-write/enable", nil)
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "admin.mcp_write_enabled", "denied")
		}},
	},
	"POST /api/v1/me/mcp-write/disable": {
		{"success", func(t *testing.T, w *auditWorld) {
			// A session without step-up: disabling the opt-in needs none.
			res := call(t, withoutStepUp(t, adminUser(t, "a3-mcpw-off")), http.MethodPost, "/api/v1/me/mcp-write/disable", nil)
			expectStatus(t, res, http.StatusOK, "")
			expectOneEvent(t, w.alice, res.RequestID, "admin.mcp_write_disabled", "success")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, mcpAuditor(t), http.MethodPost, "/api/v1/me/mcp-write/disable", nil)
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "admin.mcp_write_disabled", "denied")
		}},
		{"api token", func(t *testing.T, w *auditWorld) {
			user := w.admins.take()
			admin := login(t, user)
			token := tokenPortal(t, createAPIToken(t, admin, user, "org_operator").Secret)
			res := call(t, token, http.MethodPost, "/api/v1/me/mcp-write/disable", nil)
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "admin.mcp_write_disabled", "denied")
		}},
	},
}

// mcpPolicyBody is an MCP policy (McpSettingsInput) with the MCP enabled and writes off.
func mcpPolicyBody(mode string, ops ...string) map[string]any {
	if ops == nil {
		ops = []string{}
	}
	return map[string]any{"enabled": true, "write_enabled": false, "mode": mode, "allowed_operations": ops}
}

// mcpAuditor signs in a temporary acme auditor, whom the MCP write opt-in refuses.
func mcpAuditor(t *testing.T) *env.Portal {
	t.Helper()
	user, pw := tempUser(t, "a3-mcp-auditor", env.RoleGroup("acme", "auditors"))
	p, err := loginAs(t, user, pw)
	if err != nil {
		t.Fatalf("login %s: %v", user, err)
	}
	return p
}

// steppedUpRoot signs in a platform administrator of its own and steps up. The parallel cases must not step up the
// shared w.root (PDK-445): a concurrent request on it, sent with the cookie from before the step-up, re-issues that
// older session once its idle mark is due and overwrites the stepped-up cookie; the next step-up then no longer waits
// for Authentik's max_age and Authentik answers it with the login it has just seen (stepup=failed).
func steppedUpRoot(t *testing.T) *env.Portal {
	t.Helper()
	root := login(t, env.PlatformAdmin)
	stepUp(t, root, env.PlatformAdmin, true)
	return root
}

type group struct{ id, name string }

func createGroup(t *testing.T, p *env.Portal) group {
	t.Helper()
	name := uniqueName("audit gate")
	res := call(t, p, http.MethodPost, "/api/v1/device-groups", map[string]string{"name": name})
	expectStatus(t, res, http.StatusCreated, "")
	return group{id: createdID(t, p, "/api/v1/device-groups", res), name: name}
}

func newOrg() map[string]string {
	slug := "gate-" + uuid.NewString()[:8]
	return map[string]string{"slug": slug, "name": "Gate " + slug}
}

func newAuditWorld(t *testing.T) *auditWorld {
	t.Helper()
	w := &auditWorld{owner: t, alice: login(t, env.Alice), bob: login(t, env.Bob), root: login(t, env.PlatformAdmin), idx: auditIndex(t)}
	w.acme = orgOf(t, w.alice)
	acmeOperatorRoots(t)
	return w
}

// TestAuditExactlyOnce is gate A3 (plan M0 §8, AC3): every privileged action produces exactly one audit event
// with the matching outcome — on success, validation failure, denial, missing resource and conflict. The cases run
// in parallel (each identifies its event by its own request ID), except those that share platform state.
func TestAuditExactlyOnce(t *testing.T) {
	doc := loadSpec(t)
	w := newAuditWorld(t)
	sem := parallelCases(t)
	w.admins = newAdminPool(t, "a3-admin", cap(sem), env.RoleGroup("acme", "admins"))
	w.sem = sem
	var ops []string
	for path, item := range doc.Paths.Map() {
		for method, op := range item.Operations() {
			if _, ok := op.Extensions["x-paddock-audit"]; ok {
				ops = append(ops, fixtureKey(method, path))
			}
		}
	}
	sort.Strings(ops)
	if len(ops) < 5 {
		t.Fatalf("only %d privileged operations in the contract", len(ops))
	}
	// The deleted organization's evidence cases are registered last. go test starts parallel cases only roughly in
	// that order, but they then start late in the gate: the deletion requested here has usually reached its tombstone
	// by then, so few or none of them hold one of go test's parallel slots while waiting for it (PDK-1075).
	w.startDeletedAuditOrg(t)
	sort.SliceStable(ops, func(i, j int) bool {
		_, a := deletedOrgAuditCases[ops[i]]
		_, b := deletedOrgAuditCases[ops[j]]
		return !a && b
	})
	for _, op := range ops {
		cases, ok := auditCases[op]
		if !ok {
			cases, ok = deviceAuditCases[op]
		}
		// The agent release cases share the platform's rollouts (halting running ones, at most one running), so
		// they run one after another, before the parallel cases.
		serial := false
		if !ok {
			cases, ok = releaseAuditCases[op]
			serial = ok
		}
		if !ok {
			cases, ok = identityAuditCases[op]
		}
		if !ok {
			cases, ok = notificationAuditCases[op]
		}
		if !ok {
			cases, ok = softwareAuditCases[op]
		}
		if !ok {
			cases, ok = softwareCatalogAuditCases[op]
		}
		if !ok {
			cases, ok = softwareRequestAuditCases[op]
		}
		if !ok {
			cases, ok = backupAuditCases[op]
		}
		if !ok {
			cases, ok = backupKeyAuditCases[op]
		}
		if !ok {
			cases, ok = accessReviewAuditCases[op]
		}
		if !ok {
			cases, ok = patchComplianceAuditCases[op]
		}
		if !ok {
			cases, ok = baselineAuditCases[op]
		}
		if !ok {
			cases, ok = complianceAuditCases[op]
		}
		if !ok {
			cases, ok = fourEyesAuditCases[op]
		}
		if !ok {
			cases, ok = diagnosticsAuditCases[op]
		}
		if !ok {
			cases, ok = organizationDeletionAuditCases[op]
		}
		if !ok {
			cases, ok = deletedOrgAuditCases[op]
		}
		if !ok {
			cases, ok = configSecretAuditCases[op]
		}
		if !ok {
			cases, ok = networkAuditCases[op]
		}
		if !ok {
			cases, ok = wireGuardPeerAuditCases[op]
		}
		// The operator roots are one value per organization that other gates rely on: its cases run one after
		// another and write under operatorRootsMu (see ensureOperatorRoots).
		if op == "PUT /api/v1/settings/managed-files" {
			serial = true
		}
		if !ok {
			t.Errorf("privileged operation %s has no cases in audit_once_test.go, audit_once_devices_test.go, audit_once_releases_test.go, audit_once_identity_test.go, audit_once_notifications_test.go, audit_once_software_test.go, software_requests_test.go, audit_once_backup_test.go, audit_once_backupkey_test.go, audit_once_accessreview_test.go, patch_compliance_test.go, baseline_test.go, compliance_snapshot_test.go, four_eyes_test.go, audit_once_diagnostics_test.go, audit_once_orgdeletion_test.go, audit_once_deletedaudit_test.go, config_secrets_gate_test.go, network_profiles_test.go or wireguard_peers_test.go", op)
			continue
		}
		for _, c := range cases {
			t.Run(op+"/"+c.name, func(t *testing.T) {
				if !serial {
					t.Parallel()
					sem <- struct{}{}
					defer func() { <-sem }()
				}
				c.run(t, w)
			})
		}
	}
}

// TestAuditExternalFailures covers the RunExternal paths of A3 against the real stack: organization creation with
// Authentik stopped (502, exactly one failure event, stored as WORM object), re-provisioning, and a crash of
// paddock-api during the external call (exactly one event with outcome unknown from the reaper). It stops and
// restarts containers, and returns only once the audit pipeline is back to its normal lag (PDK-028).
func TestAuditExternalFailures(t *testing.T) {
	w := newAuditWorld(t)
	// Runs after the subtests have restarted and recreated the services, and before the world's own cleanups, which
	// were registered earlier, close the index pool.
	t.Cleanup(func() { waitAuditCaughtUp(t, w.root, w.idx) })

	t.Run("authentik unreachable", func(t *testing.T) {
		ctx := testContext(t, 10*time.Minute)
		user := createLocalUser(t, w.alice, "a3-lock")
		if _, err := stack.Compose(ctx, nil, "stop", "authentik-server"); err != nil {
			t.Fatal(err)
		}
		restarted := false
		restart := func() {
			if restarted {
				return
			}
			restarted = true
			if _, err := stack.Compose(context.Background(), nil, "start", "authentik-server"); err != nil {
				t.Errorf("restart authentik: %v", err)
			}
			if err := stack.WaitHealthy(context.Background()); err != nil {
				t.Errorf("stack not healthy after restarting authentik: %v", err)
			}
		}
		t.Cleanup(restart)

		body := newOrg()
		res := createOrg(t, w.root, body)
		expectStatus(t, res, http.StatusBadGateway, "upstream_unavailable")
		org := organizationBySlug(t, w.root, body["slug"])
		if org.status != "provisioning_failed" {
			t.Fatalf("organization status %s, want provisioning_failed", org.status)
		}
		ev := expectOneIndexEvent(t, w.idx, org.id, "correlation_id = $1", res.RequestID, "organization.created", "failure", auditPollTimeout)
		if ev.Params["error_code"] != "upstream_unavailable" {
			t.Fatalf("error_code %v, want upstream_unavailable", ev.Params["error_code"])
		}
		// The event is in the WORM store exactly once, under the organization's prefix.
		if !strings.HasPrefix(ev.ObjectKey, "org/"+org.id.String()+"/") {
			t.Fatalf("object key %s is not below org/%s/", ev.ObjectKey, org.id)
		}
		n := 0
		for _, e := range objectEvents(t, rootS3(t), ev.ObjectKey) {
			if e["event_id"] == ev.EventID.String() {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("event %s appears %d times in %s", ev.EventID, n, ev.ObjectKey)
		}

		// A lock without Authentik locks the user for the devices but stays incomplete (ADR 0007 amendment).
		lock := call(t, w.alice, http.MethodPost, "/api/v1/users/"+user.ID+"/lock", nil)
		expectStatus(t, lock, http.StatusBadGateway, "upstream_unavailable")
		expectOneEvent(t, w.alice, lock.RequestID, "user.locked", "failure")
		expectLockState(t, w.alice, user.ID, true)

		restart()
		// Locking again completes the lock.
		var relock env.Response
		for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(5 * time.Second) {
			relock = call(t, w.alice, http.MethodPost, "/api/v1/users/"+user.ID+"/lock", nil)
			if relock.Status != http.StatusBadGateway || time.Now().After(deadline) {
				break
			}
		}
		expectStatus(t, relock, http.StatusOK, "")
		expectOneEvent(t, w.alice, relock.RequestID, "user.locked", "success")
		expectLockState(t, w.alice, user.ID, false)

		// Re-provisioning the failed organization with the same slug succeeds (AC8).
		var retry env.Response
		for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(5 * time.Second) {
			retry = createOrg(t, w.root, body)
			if retry.Status != http.StatusBadGateway || time.Now().After(deadline) {
				break
			}
		}
		expectStatus(t, retry, http.StatusOK, "")
		if got := organizationBySlug(t, w.root, body["slug"]); got.status != "active" {
			t.Fatalf("re-provisioned organization status %s, want active", got.status)
		}
		expectOneIndexEvent(t, w.idx, org.id, "correlation_id = $1", retry.RequestID, "organization.created", "success", auditPollTimeout)
	})

	t.Run("api crash during the external call", func(t *testing.T) {
		ctx := testContext(t, 15*time.Minute)
		// Development-only hooks: delay the external call; reap stuck actions after 20 s instead of 10 min.
		recreate := func(env []string, services ...string) {
			if _, err := stack.Compose(ctx, env, append([]string{"--profile", "paddock", "up", "-d", "--no-deps"}, services...)...); err != nil {
				t.Fatal(err)
			}
			if err := stack.WaitHealthy(ctx); err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() { recreate(nil, "paddock-api", "paddock-outbox-relay") })
		recreate([]string{"PADDOCK_TEST_EXTERNAL_DELAY=60s", "PADDOCK_REAPER_THRESHOLD=20s"}, "paddock-api", "paddock-outbox-relay")

		body := newOrg()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = w.root.Do(ctx, http.MethodPost, "/api/platform/v1/organizations", body)
		}()
		time.Sleep(8 * time.Second) // the action row (status started) is committed before the delayed call
		if _, err := stack.Compose(ctx, nil, "kill", "paddock-api"); err != nil {
			t.Fatal(err)
		}
		<-done
		recreate(nil, "paddock-api")

		org := organizationBySlug(t, w.root, body["slug"])
		if org.status != "provisioning" {
			t.Fatalf("organization status %s, want provisioning (the crash left it unfinished)", org.status)
		}
		ev := expectOneIndexEvent(t, w.idx, org.id, "code = $1", "organization.created", "organization.created", "unknown", 4*time.Minute)
		if ev.Params["error_code"] != "reaped" {
			t.Fatalf("error_code %v, want reaped", ev.Params["error_code"])
		}
	})
}

type orgRow struct {
	id     uuid.UUID
	status string
}

func organizationBySlug(t *testing.T, root *env.Portal, slug string) orgRow {
	t.Helper()
	res := call(t, root, http.MethodGet, "/api/platform/v1/organizations?page_size=100&q="+url.QueryEscape(slug), nil)
	expectStatus(t, res, http.StatusOK, "")
	var page struct {
		Items []struct {
			ID     string `json:"id"`
			Slug   string `json:"slug"`
			Status string `json:"status"`
		} `json:"items"`
	}
	if err := res.JSON(&page); err != nil {
		t.Fatal(err)
	}
	for _, o := range page.Items {
		if o.Slug == slug {
			return orgRow{id: uuid.MustParse(o.ID), status: o.Status}
		}
	}
	t.Fatalf("organization %s not found", slug)
	return orgRow{}
}

// expectLockState checks that a user is locked and whether its lock is incomplete.
func expectLockState(t *testing.T, p *env.Portal, id string, incomplete bool) {
	t.Helper()
	res := call(t, p, http.MethodGet, "/api/v1/users/"+id, nil)
	expectStatus(t, res, http.StatusOK, "")
	var u struct {
		Locked         bool `json:"locked"`
		LockIncomplete bool `json:"lock_incomplete"`
	}
	if err := res.JSON(&u); err != nil || !u.Locked || u.LockIncomplete != incomplete {
		t.Fatalf("user %s: locked %v, lock_incomplete %v, want true, %v (%v)", id, u.Locked, u.LockIncomplete, incomplete, err)
	}
}
