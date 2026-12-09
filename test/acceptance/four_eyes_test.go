package acceptance

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/test/acceptance/internal/env"
)

// changeRequestView is the part of a ChangeRequest the gate reads.
type changeRequestView struct {
	ID              string  `json:"id"`
	RequestedByID   string  `json:"requested_by_id"`
	State           string  `json:"state"`
	ResultCode      *string `json:"result_code"`
	ExecutedEventID *string `json:"executed_event_id"`
}

// changeRequestTotal is the total of a change-request list query.
func changeRequestTotal(t *testing.T, p *env.Portal, query string) int {
	t.Helper()
	res := call(t, p, http.MethodGet, "/api/v1/change-requests?"+query, nil)
	expectStatus(t, res, http.StatusOK, "")
	var page struct {
		Total int `json:"total"`
	}
	if err := res.JSON(&page); err != nil {
		t.Fatal(err)
	}
	return page.Total
}

func readChangeRequest(t *testing.T, res env.Response) changeRequestView {
	t.Helper()
	var r changeRequestView
	if err := res.JSON(&r); err != nil {
		t.Fatal(err)
	}
	return r
}

// requestProfileChange requests, as a stepped-up administrator, the change of profile to class full.
func requestProfileChange(t *testing.T, a *gateAdmin, profile string) changeRequestView {
	t.Helper()
	a.stepUp(t)
	res := call(t, a.portal, http.MethodPost, "/api/v1/change-requests", map[string]any{
		"operation": "updatePermissionProfile", "path_params": map[string]string{"id": profile},
		"body": map[string]any{"class": "full"}, "reason": "on-call needs root", "change_ref": "CHG-1"})
	expectStatus(t, res, http.StatusCreated, "")
	r := readChangeRequest(t, res)
	if r.State != "requested" {
		t.Fatalf("new change request is %s", r.State)
	}
	return r
}

func profileClass(t *testing.T, p *env.Portal, id string) string {
	t.Helper()
	res := call(t, p, http.MethodGet, "/api/v1/permission-profiles/"+id, nil)
	expectStatus(t, res, http.StatusOK, "")
	var out struct {
		Class string `json:"class"`
	}
	if err := res.JSON(&out); err != nil {
		t.Fatal(err)
	}
	return out.Class
}

// TestFourEyes is the core gate of four-eyes approval (plan M21 decisions 22 to 32, PDK-1179; AUD-15-1/2): switching
// on needs two active administrators, a root grant answers 409 approval_required, the request is approved by a second
// administrator only (with a step-up) and executed under the approver, naming the request in its own event; a moved
// target fails the request with stale_request; reject, cancel and the expiry end it; API tokens and operators cannot
// request or approve, an auditor reads, another organization gets 404 (pending stack run).
func TestFourEyes(t *testing.T) {
	slug, orgID := gateOrganization(t)
	alice := newGateAdmin(t, slug)
	operator := tempPortal(t, "fe-operator", env.RoleGroup(slug, "operators"))
	auditor := tempPortal(t, "fe-auditor", env.RoleGroup(slug, "auditors"))
	ctx := testContext(t, 3*time.Minute)

	// One active administrator and a deactivated one: the deactivated account does not count (plan M21 decision 25).
	idle, _ := tempUser(t, "fe-idle", env.RoleGroup(slug, "admins"))
	ak, err := env.NewAuthentik()
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ak.UserPK(ctx, idle)
	if err != nil || pk == 0 {
		t.Fatalf("user pk of %s: %d %v", idle, pk, err)
	}
	if err := ak.SetActive(ctx, pk, false); err != nil {
		t.Fatal(err)
	}
	alice.stepUp(t)
	res := call(t, alice.portal, http.MethodPut, "/api/v1/settings/approvals", map[string]any{"four_eyes_enabled": true})
	expectStatus(t, res, http.StatusConflict, "second_admin_required")
	expectOneEvent(t, alice.portal, res.RequestID, "settings.approvals_changed", "failure")
	res = call(t, auditor, http.MethodGet, "/api/v1/settings/approvals", nil)
	expectStatus(t, res, http.StatusOK, "")
	var settings struct {
		FourEyesEnabled bool `json:"four_eyes_enabled"`
	}
	if err := res.JSON(&settings); err != nil || settings.FourEyesEnabled {
		t.Fatalf("a refused switch changed the setting: %s", res.Body)
	}
	bob := newGateAdmin(t, slug)
	res = call(t, alice.portal, http.MethodPut, "/api/v1/settings/approvals", map[string]any{"four_eyes_enabled": true})
	expectStatus(t, res, http.StatusOK, "")
	expectOneEvent(t, alice.portal, res.RequestID, "settings.approvals_changed", "success")

	newProfile := func(name string) string {
		res := call(t, alice.portal, http.MethodPost, "/api/v1/permission-profiles", map[string]any{
			"name": uniqueName(name), "class": "restricted", "commands": []string{"/opt/fe-" + uniqueSuffix() + "/run.sh"}})
		expectStatus(t, res, http.StatusCreated, "")
		return createdID(t, alice.portal, "/api/v1/permission-profiles", res)
	}
	profile := newProfile("fe profile")

	// A root grant answers 409 and changes nothing.
	alice.stepUp(t)
	res = call(t, alice.portal, http.MethodPatch, "/api/v1/permission-profiles/"+profile, map[string]any{"class": "full"})
	expectStatus(t, res, http.StatusConflict, "approval_required")
	expectOneEvent(t, alice.portal, res.RequestID, "permission_profile.updated", "failure")
	if c := profileClass(t, alice.portal, profile); c != "restricted" {
		t.Fatalf("refused root grant left class %s", c)
	}

	r := requestProfileChange(t, alice, profile)
	ev := requestEvent(t, alice.portal, "change_request.requested", r.ID)
	if _, ok := ev.Params["body"]; ok || ev.Params["operation"] != "updatePermissionProfile" || ev.Params["body_sha256"] == nil {
		t.Fatalf("change_request.requested params %v", ev.Params)
	}
	expectStatus(t, call(t, auditor, http.MethodGet, "/api/v1/change-requests?state=requested", nil), http.StatusOK, "")
	expectStatus(t, call(t, auditor, http.MethodGet, "/api/v1/change-requests/"+r.ID, nil), http.StatusOK, "")
	expectStatus(t, call(t, login(t, env.Alice), http.MethodGet, "/api/v1/change-requests/"+r.ID, nil), http.StatusNotFound, "not_found")

	// The list answers by identity (AUD-15-6): the request waits for bob, not for its requester.
	if r.RequestedByID == "" {
		t.Fatal("the change request names no requester ID")
	}
	if n := changeRequestTotal(t, bob.portal, "waiting_for_me=true&page_size=10"); n != 1 {
		t.Fatalf("waiting for bob: %d, want 1", n)
	}
	if n := changeRequestTotal(t, alice.portal, "waiting_for_me=true&page_size=10"); n != 0 {
		t.Fatalf("waiting for alice: %d, want 0", n)
	}
	if n := changeRequestTotal(t, auditor, "waiting_for_me=true&page_size=10"); n != 0 {
		t.Fatalf("waiting for the auditor: %d, want 0", n)
	}
	if n := changeRequestTotal(t, bob.portal, "requested_by_id="+r.RequestedByID+"&state=requested"); n != 1 {
		t.Fatalf("requests of alice: %d, want 1", n)
	}

	// Who may not decide.
	alice.stepUp(t)
	expectStatus(t, call(t, alice.portal, http.MethodPost, "/api/v1/change-requests/"+r.ID+"/approve", nil), http.StatusForbidden, "self_approval")
	expectStatus(t, call(t, operator, http.MethodPost, "/api/v1/change-requests/"+r.ID+"/approve", nil), http.StatusForbidden, "forbidden")
	expectStatus(t, call(t, bob.portal, http.MethodPost, "/api/v1/change-requests/"+r.ID+"/approve", nil), http.StatusForbidden, "step_up_required")
	alice.stepUp(t)
	res = postAPIToken(t, alice.portal, apiTokenName("fe token"), "org_admin", 2*time.Hour)
	expectStatus(t, res, http.StatusCreated, "")
	removeCreated(t, alice.portal, "/api/v1/api-tokens", res)
	var tok apiTokenCreated
	if err := res.JSON(&tok); err != nil {
		t.Fatal(err)
	}
	token := tokenPortal(t, tok.Secret)
	expectStatus(t, call(t, token, http.MethodPost, "/api/v1/change-requests/"+r.ID+"/approve", nil), http.StatusForbidden, "step_up_required")
	expectStatus(t, call(t, token, http.MethodPost, "/api/v1/change-requests", map[string]any{
		"operation": "updatePermissionProfile", "path_params": map[string]string{"id": profile},
		"body": map[string]any{"class": "full"}, "reason": "pipeline"}), http.StatusForbidden, "step_up_required")
	expectStatus(t, call(t, operator, http.MethodPost, "/api/v1/change-requests", map[string]any{
		"operation": "updatePermissionProfile", "path_params": map[string]string{"id": profile},
		"body": map[string]any{"class": "full"}, "reason": "operator"}), http.StatusForbidden, "forbidden")

	// The second administrator approves: the change is executed under bob and names the request.
	bob.stepUp(t)
	res = call(t, bob.portal, http.MethodPost, "/api/v1/change-requests/"+r.ID+"/approve", nil)
	expectStatus(t, res, http.StatusOK, "")
	if done := readChangeRequest(t, res); done.State != "executed" || done.ExecutedEventID == nil {
		t.Fatalf("approved request %+v", done)
	}
	// The approval executes the stored operation in the same request, so both events share its correlation ID
	// (ADR 0061 A3, AUD-15-1); each code must still appear exactly once.
	expectOneEventOfCode(t, alice.portal, res.RequestID, "change_request.approved", "success")
	executed := expectOneEventOfCode(t, alice.portal, res.RequestID, "permission_profile.updated", "success")
	if executed.Params["change_request_id"] != r.ID || executed.Params["requested_by"] == nil || executed.Params["requested_by"] == "" {
		t.Fatalf("executed permission_profile.updated params %v", executed.Params)
	}
	if c := profileClass(t, alice.portal, profile); c != "full" {
		t.Fatalf("approved change left class %s", c)
	}

	t.Run("stale", func(t *testing.T) {
		moved := newProfile("fe stale")
		r := requestProfileChange(t, alice, moved)
		res := call(t, alice.portal, http.MethodPatch, "/api/v1/permission-profiles/"+moved, map[string]any{"name": uniqueName("fe moved")})
		expectStatus(t, res, http.StatusOK, "")
		bob.stepUp(t)
		res = call(t, bob.portal, http.MethodPost, "/api/v1/change-requests/"+r.ID+"/approve", nil)
		expectStatus(t, res, http.StatusOK, "")
		if done := readChangeRequest(t, res); done.State != "failed" || done.ResultCode == nil || *done.ResultCode != "stale_request" {
			t.Fatalf("stale request %+v", done)
		}
		if c := profileClass(t, alice.portal, moved); c != "restricted" {
			t.Fatalf("stale request changed the class to %s", c)
		}
	})

	t.Run("reject and cancel", func(t *testing.T) {
		rejected := requestProfileChange(t, alice, newProfile("fe reject"))
		expectStatus(t, call(t, alice.portal, http.MethodPost, "/api/v1/change-requests/"+rejected.ID+"/reject",
			map[string]any{"reason": "own"}), http.StatusForbidden, "forbidden")
		res := call(t, bob.portal, http.MethodPost, "/api/v1/change-requests/"+rejected.ID+"/reject", map[string]any{"reason": "not now"})
		expectStatus(t, res, http.StatusOK, "")
		if readChangeRequest(t, res).State != "rejected" {
			t.Fatalf("rejected request: %s", res.Body)
		}
		expectOneEvent(t, alice.portal, res.RequestID, "change_request.rejected", "success")

		cancelled := requestProfileChange(t, alice, newProfile("fe cancel"))
		expectStatus(t, call(t, bob.portal, http.MethodPost, "/api/v1/change-requests/"+cancelled.ID+"/cancel", nil), http.StatusForbidden, "forbidden")
		res = call(t, alice.portal, http.MethodPost, "/api/v1/change-requests/"+cancelled.ID+"/cancel", nil)
		expectStatus(t, res, http.StatusOK, "")
		if readChangeRequest(t, res).State != "cancelled" {
			t.Fatalf("cancelled request: %s", res.Body)
		}
		expectOneEvent(t, alice.portal, res.RequestID, "change_request.cancelled", "success")
	})

	// The expiry: expires_at backdated, no clock hook (plan M21 §8); the worker's round runs every 10 minutes.
	t.Run("expiry", func(t *testing.T) {
		r := requestProfileChange(t, alice, newProfile("fe expire"))
		conn := ownerConn(t)
		if _, err := conn.Exec(testContext(t, time.Minute), "UPDATE change_request SET expires_at = now() - interval '1 minute' WHERE id = $1",
			uuid.MustParse(r.ID)); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(changeRequestRound); ; time.Sleep(10 * time.Second) {
			res := call(t, auditor, http.MethodGet, "/api/v1/change-requests/"+r.ID, nil)
			expectStatus(t, res, http.StatusOK, "")
			if readChangeRequest(t, res).State == "expired" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("change request %s did not expire within %s", r.ID, changeRequestRound)
			}
		}
		if ev := requestEvent(t, alice.portal, "change_request.expired", r.ID); ev.Actor.Type != "system" {
			t.Fatalf("change_request.expired actor %+v", ev.Actor)
		}
	})

	// The registry (PDK-1180): one operation of three families is refused, requested and executed by the approval; the
	// assignment is scoped to a device group, which then grants root to the devices that join it.
	rootGroup := func() string {
		res := call(t, alice.portal, http.MethodPost, "/api/v1/device-groups", map[string]any{"name": uniqueName("fe root")})
		expectStatus(t, res, http.StatusCreated, "")
		return createdID(t, alice.portal, "/api/v1/device-groups", res)
	}()
	t.Run("registry families", func(t *testing.T) {
		suffix := uniqueSuffix()
		for _, op := range []struct {
			id, method, path string
			body             map[string]any
		}{
			{"createProfileAssignment", http.MethodPost, "/api/v1/profile-assignments",
				map[string]any{"profile_id": profile, "subject_type": "global", "device_group_id": rootGroup}},
			{"createManagedFile", http.MethodPost, "/api/v1/managed-files",
				map[string]any{"path": "/etc/cron.d/fe-" + suffix, "content": "* * * * * root true\n"}},
			{"createSoftwareSource", http.MethodPost, "/api/v1/software-sources",
				map[string]any{"slug": "fe-" + suffix, "name": "FE " + suffix, "uris": []string{"https://apt.gates.example/"},
					"suites": []string{"stable"}, "components": []string{"main"}, "signing_key": gateSourceKey, "fingerprint": gateSourceFP}},
		} {
			alice.stepUp(t)
			res := call(t, alice.portal, op.method, op.path, op.body)
			expectStatus(t, res, http.StatusConflict, "approval_required")
			res = call(t, alice.portal, http.MethodPost, "/api/v1/change-requests", map[string]any{
				"operation": op.id, "body": op.body, "reason": "family walk"})
			expectStatus(t, res, http.StatusCreated, "")
			r := readChangeRequest(t, res)
			bob.stepUp(t)
			res = call(t, bob.portal, http.MethodPost, "/api/v1/change-requests/"+r.ID+"/approve", nil)
			expectStatus(t, res, http.StatusOK, "")
			if done := readChangeRequest(t, res); done.State != "executed" || done.ExecutedEventID == nil {
				t.Fatalf("%s: approved request %+v", op.id, done)
			}
		}
		alice.stepUp(t)
		res := call(t, alice.portal, http.MethodPost, "/api/v1/change-requests", map[string]any{
			"operation": "createPermissionProfile", "body": map[string]any{"name": "x", "class": "full", "sudo": "ALL"}, "reason": "unknown field"})
		expectStatus(t, res, http.StatusUnprocessableEntity, "invalid_request")
	})

	// Enrollment tokens cannot be requested (plan M21 amendment 2026-12-09 b, AUD-15-4).
	t.Run("enrollment token", func(t *testing.T) {
		body := map[string]any{"name": uniqueName("fe token"), "max_uses": 1, "auto_approve": false,
			"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "device_group_id": rootGroup}
		alice.stepUp(t)
		res := call(t, alice.portal, http.MethodPost, "/api/v1/enrollment-tokens", body)
		expectStatus(t, res, http.StatusConflict, "approval_unavailable")
		expectOneEvent(t, alice.portal, res.RequestID, "enrollment_token.created", "failure")
		res = call(t, alice.portal, http.MethodPost, "/api/v1/change-requests", map[string]any{
			"operation": "createEnrollmentToken", "body": body, "reason": "enroll into root"})
		expectStatus(t, res, http.StatusUnprocessableEntity, "invalid_request")
		delete(body, "device_group_id")
		res = call(t, alice.portal, http.MethodPost, "/api/v1/enrollment-tokens", body)
		expectStatus(t, res, http.StatusCreated, "")
		removeCreated(t, alice.portal, "/api/v1/enrollment-tokens", res)
		var created struct {
			Secret string `json:"secret"`
		}
		if err := res.JSON(&created); err != nil || created.Secret == "" {
			t.Fatalf("token without the group: %s", res.Body)
		}
	})

	// A user created through an approved request gets its setup link afterwards (amendment 2026-12-09 b point 7).
	t.Run("user setup link", func(t *testing.T) {
		domain := "fe-" + uniqueSuffix() + ".test"
		expectStatus(t, call(t, login(t, env.PlatformAdmin), http.MethodPatch, "/api/platform/v1/organizations/"+orgID.String(),
			map[string]any{"domains": []string{domain}}), http.StatusOK, "")
		alice.stepUp(t)
		res := call(t, alice.portal, http.MethodPost, "/api/v1/change-requests", map[string]any{
			"operation": "createUser", "body": map[string]any{"username": "fe-new@" + domain, "display_name": "FE New"}, "reason": "new hire"})
		expectStatus(t, res, http.StatusCreated, "")
		r := readChangeRequest(t, res)
		bob.stepUp(t)
		res = call(t, bob.portal, http.MethodPost, "/api/v1/change-requests/"+r.ID+"/approve", nil)
		expectStatus(t, res, http.StatusOK, "")
		if done := readChangeRequest(t, res); done.State != "executed" {
			t.Fatalf("approved user request %+v", done)
		}
		res = call(t, alice.portal, http.MethodGet, "/api/v1/users?q=fe-new@"+domain, nil)
		expectStatus(t, res, http.StatusOK, "")
		var page struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
		}
		if err := res.JSON(&page); err != nil || len(page.Items) != 1 {
			t.Fatalf("users after the approval: %s", res.Body)
		}
		alice.stepUp(t)
		expectStatus(t, call(t, alice.portal, http.MethodPost, "/api/v1/users/"+page.Items[0].ID+"/enrolment-link", nil), http.StatusCreated, "")
	})

	// The declarative document answers 409 and applies nothing (plan M21 decision 30).
	t.Run("declarative", func(t *testing.T) {
		before := listTotal(t, alice.portal, "/api/v1/change-sets")
		doc := getConfig(t, alice.portal)
		doc["permission_profiles"] = append(doc["permission_profiles"].([]any), map[string]any{"name": "fe-doc-root", "class": "full"})
		doc["profile_assignments"] = append(doc["profile_assignments"].([]any),
			map[string]any{"profile": "fe-doc-root", "subject": map[string]any{"type": "global"}})
		alice.stepUp(t)
		expectStatus(t, putConfig(t, alice.portal, doc, false), http.StatusConflict, "approval_required")
		if after := listTotal(t, alice.portal, "/api/v1/change-sets"); after != before {
			t.Fatalf("change sets %d after a refused document, want %d", after, before)
		}
	})

	// A hand-over by an operator never reaches the gate (plan M21 decision 36).
	t.Run("hand-over", func(t *testing.T) {
		alice.stepUp(t)
		d := activeDevice(t, alice.portal, "", "fe-handover-"+uniqueSuffix())
		res := call(t, operator, http.MethodGet, "/api/v1/devices/"+d.DeviceID, nil)
		expectStatus(t, res, http.StatusOK, "")
		var dev struct {
			Hostname string `json:"hostname"`
		}
		if err := res.JSON(&dev); err != nil {
			t.Fatal(err)
		}
		res = call(t, operator, http.MethodPost, "/api/v1/devices/"+d.DeviceID+"/hand-over", handoverBody(dev.Hostname, nil))
		expectStatus(t, res, http.StatusOK, "")
	})

	// Switching off is a gated change too; the platform operator switches it off (plan M21 decision 26).
	alice.stepUp(t)
	res = call(t, alice.portal, http.MethodPut, "/api/v1/settings/approvals", map[string]any{"four_eyes_enabled": false})
	expectStatus(t, res, http.StatusConflict, "approval_required")
	runAdmin(t, "four-eyes", "disable", "--org", slug, "--reason", "second administrator left")
	res = call(t, auditor, http.MethodGet, "/api/v1/settings/approvals", nil)
	expectStatus(t, res, http.StatusOK, "")
	if err := res.JSON(&settings); err != nil || settings.FourEyesEnabled {
		t.Fatalf("four-eyes after the platform switch-off: %s", res.Body)
	}
	// The audit writer stores events asynchronously, so poll before counting.
	var evs []env.AuditEvent
	eventually(t, "organization.four_eyes_disabled_by_platform recorded", auditPollTimeout, func() bool {
		var err error
		evs, err = alice.portal.AuditEvents(testContext(t, time.Minute), "organization.four_eyes_disabled_by_platform")
		if err != nil {
			t.Fatal(err)
		}
		return len(evs) > 0
	})
	if len(evs) != 1 {
		t.Fatalf("organization.four_eyes_disabled_by_platform: %d events, want 1", len(evs))
	}
}

// changeRequestRound is how long the gate waits for the worker's change request round (worker.ChangeRequestInterval
// plus slack).
const changeRequestRound = 12 * time.Minute

// fourEyesAuditCases are the A3 cases of the four-eyes operations. acme keeps four-eyes off: the cases never switch it
// on, because the parallel gates of acme would then meet approval_required.
var fourEyesAuditCases = map[string][]auditCase{
	"PUT /api/v1/settings/approvals": {
		{"success", func(t *testing.T, w *auditWorld) {
			admin := steppedUpAdmin(t, w)
			res := call(t, admin, http.MethodPut, "/api/v1/settings/approvals", map[string]any{"four_eyes_enabled": false})
			expectStatus(t, res, http.StatusOK, "")
			expectOneEvent(t, w.alice, res.RequestID, "settings.approvals_changed", "success")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			operator := tempPortal(t, "a3-fe-op", env.RoleGroup("acme", "operators"))
			res := call(t, operator, http.MethodPut, "/api/v1/settings/approvals", map[string]any{"four_eyes_enabled": false})
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "settings.approvals_changed", "denied")
		}},
	},
	"POST /api/v1/change-requests": {
		{"four-eyes off", func(t *testing.T, w *auditWorld) {
			admin := steppedUpAdmin(t, w)
			res := call(t, admin, http.MethodPost, "/api/v1/change-requests", map[string]any{"operation": "updatePermissionProfile",
				"path_params": map[string]string{"id": uuid.NewString()}, "body": map[string]any{"class": "full"}, "reason": "a3 case"})
			expectStatus(t, res, http.StatusConflict, "invalid_state")
			expectOneEvent(t, w.alice, res.RequestID, "change_request.requested", "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			operator := tempPortal(t, "a3-fe-op", env.RoleGroup("acme", "operators"))
			res := call(t, operator, http.MethodPost, "/api/v1/change-requests", map[string]any{"operation": "updatePermissionProfile",
				"path_params": map[string]string{"id": uuid.NewString()}, "body": map[string]any{}, "reason": "a3 case"})
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "change_request.requested", "denied")
		}},
	},
	"POST /api/v1/change-requests/{id}/approve": {
		{"not found", func(t *testing.T, w *auditWorld) {
			admin := steppedUpAdmin(t, w)
			res := call(t, admin, http.MethodPost, "/api/v1/change-requests/"+uuid.NewString()+"/approve", nil)
			expectStatus(t, res, http.StatusNotFound, "not_found")
			expectOneEvent(t, w.alice, res.RequestID, "change_request.approved", "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			operator := tempPortal(t, "a3-fe-op", env.RoleGroup("acme", "operators"))
			res := call(t, operator, http.MethodPost, "/api/v1/change-requests/"+uuid.NewString()+"/approve", nil)
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "change_request.approved", "denied")
		}},
	},
	"POST /api/v1/change-requests/{id}/reject": {
		{"not found", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPost, "/api/v1/change-requests/"+uuid.NewString()+"/reject", map[string]any{"reason": "a3 case"})
			expectStatus(t, res, http.StatusNotFound, "not_found")
			expectOneEvent(t, w.alice, res.RequestID, "change_request.rejected", "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			operator := tempPortal(t, "a3-fe-op", env.RoleGroup("acme", "operators"))
			res := call(t, operator, http.MethodPost, "/api/v1/change-requests/"+uuid.NewString()+"/reject", map[string]any{"reason": "a3 case"})
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "change_request.rejected", "denied")
		}},
	},
	"POST /api/v1/change-requests/{id}/cancel": {
		{"not found", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPost, "/api/v1/change-requests/"+uuid.NewString()+"/cancel", nil)
			expectStatus(t, res, http.StatusNotFound, "not_found")
			expectOneEvent(t, w.alice, res.RequestID, "change_request.cancelled", "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			operator := tempPortal(t, "a3-fe-op", env.RoleGroup("acme", "operators"))
			res := call(t, operator, http.MethodPost, "/api/v1/change-requests/"+uuid.NewString()+"/cancel", nil)
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "change_request.cancelled", "denied")
		}},
	},
}
