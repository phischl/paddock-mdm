package admin_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/adminapi"
)

// pendingAdmin is a stepped-up organization administrator with its own display name, so that an audit event can tell
// the requester from the approver.
func (o feOrg) pendingAdmin(name string) (*http.Cookie, uuid.UUID) {
	p := principal.Principal{Kind: principal.KindAdmin, ID: uuid.Must(uuid.NewV7()), Subject: uuid.NewString(),
		Display: name + "-" + o.id.String()[24:] + "@test", Role: principal.RoleOrgAdmin, OrganizationID: o.id}
	o.e.exec(`INSERT INTO admin_account (id, organization_id, authentik_sub, username, display_name, role)
		VALUES ($1, $2, $3, $4, $4, $5)`, p.ID, o.id, p.Subject, p.Display, string(p.Role))
	return o.e.steppedUp(o.e.cookie(p), time.Now()), p.ID
}

// requestDeviceGroups is a change request setDeviceGroups for the device with the groups, which must answer 201.
func (o feOrg) requestDeviceGroups(t *testing.T, cookie *http.Cookie, device uuid.UUID, groups ...uuid.UUID) string {
	t.Helper()
	ids := make([]string, len(groups))
	for i, g := range groups {
		ids[i] = g.String()
	}
	res := o.e.do(call{method: "POST", path: "/api/v1/change-requests", cookie: cookie, body: map[string]any{
		"operation": "setDeviceGroups", "path_params": map[string]string{"id": device.String()},
		"body": map[string]any{"device_group_ids": ids}, "reason": "move the device"}})
	if res.status != http.StatusCreated {
		t.Fatalf("change request: %d %s", res.status, res.body)
	}
	var cr struct {
		ID string `json:"id"`
	}
	res.decode(t, &cr)
	return cr.ID
}

// approveExecuted approves the request, which must answer 200 with state executed, and returns its executed event: ""
// for a change that did not reach the gate, which ends the request without one.
func (o feOrg) approveExecuted(t *testing.T, cookie *http.Cookie, id string) string {
	t.Helper()
	res := o.e.do(call{method: "POST", path: "/api/v1/change-requests/" + id + "/approve", cookie: cookie})
	if res.status != http.StatusOK {
		t.Fatalf("approve: %d %s", res.status, res.body)
	}
	var done struct {
		State           string  `json:"state"`
		ExecutedEventID *string `json:"executed_event_id"`
	}
	if res.decode(t, &done); done.State != "executed" {
		t.Fatalf("approved request: %s", res.body)
	}
	if done.ExecutedEventID == nil {
		return ""
	}
	return *done.ExecutedEventID
}

func (o feOrg) deviceGroupsOf(device uuid.UUID) string {
	return o.text(`SELECT coalesce(string_agg(device_group_id::text, ',' ORDER BY device_group_id), '')
		FROM device_group_member WHERE device_id = $1`, device)
}

// TestChangeRequestPendingGroupRaisedOnlyWithApproval: an open request puts a device into a device group that grants
// nothing; the requester cannot then give that group a Full profile alone, so the approved request grants nothing
// (plan M21 amendment 2026-12-09 c, finding 1; AUD-15-5).
func TestChangeRequestPendingGroupRaisedOnlyWithApproval(t *testing.T) {
	e := newEnv(t)
	o := newFEOrg(e)
	full := o.fullProfile()
	group := o.deviceGroup("fe-empty")
	device := o.device("fe-pending", "active")
	user, _ := o.user("fe-plain")
	o.fourEyes(true)

	id := o.requestDeviceGroups(t, o.alice, device, group)
	assignments := e.count("SELECT count(*) FROM profile_assignment WHERE organization_id = $1", o.id)
	res := e.do(call{method: "POST", path: "/api/v1/profile-assignments", cookie: o.alice, body: map[string]any{
		"profile_id": full.String(), "subject_type": "global", "device_group_id": group.String()}})
	if res.status != http.StatusConflict || res.problemCode(t) != "approval_required" {
		t.Fatalf("Full profile to the requested group: %d %s, want 409 approval_required", res.status, res.body)
	}
	if n := e.count("SELECT count(*) FROM profile_assignment WHERE organization_id = $1", o.id); n != assignments {
		t.Fatalf("assignments %d, want %d", n, assignments)
	}

	o.approveExecuted(t, o.bob, id)
	if got := o.deviceGroupsOf(device); got != group.String() {
		t.Fatalf("device groups %q, want %q", got, group)
	}
	eff := e.do(call{method: "GET", path: "/api/v1/users/" + user.String() + "/effective-profile?device_id=" + device.String(), cookie: o.alice})
	if eff.status != http.StatusOK {
		t.Fatalf("effective profile: %d %s", eff.status, eff.body)
	}
	var ep adminapi.UserEffectiveProfile
	if eff.decode(t, &ep); ep.Class != "none" {
		t.Fatalf("effective profile on the device %+v, want class none", ep)
	}
}

// TestChangeRequestCompletingAPairNeedsTheSecondAdministrator: with the writer/runner pair already in the union, the
// requester can place the two harmless halves on two device groups alone; the request that puts a device into both
// is still the gated change, and only the second administrator can carry it out (plan M21 amendment 2026-12-09 c,
// finding 2; plan M8s decision 7g-quinquies; AUD-15-5).
func TestChangeRequestCompletingAPairNeedsTheSecondAdministrator(t *testing.T) {
	e := newEnv(t)
	o := newFEOrg(e)
	alice, _ := o.pendingAdmin("alice")
	bob, bobID := o.pendingAdmin("bob")
	restricted := func(name string, commands ...string) uuid.UUID {
		return e.profile(alice, map[string]any{"name": name, "class": "restricted", "commands": commands}).Id
	}
	writer := restricted("fe-writer", "/usr/bin/tee /opt/x/run.sh")
	runner := restricted("fe-runner", "/opt/x/run.sh")
	pair := restricted("fe-pair", "/usr/bin/tee /opt/x/run.sh", "/opt/x/run.sh")
	holder, _ := o.user("fe-holder")
	e.assign(alice, map[string]any{"profile_id": pair.String(), "subject_type": "user", "subject_id": holder.String()})
	g, h := o.deviceGroup("fe-g"), o.deviceGroup("fe-h")
	device := o.device("fe-pair", "active")
	o.fourEyes(true)

	id := o.requestDeviceGroups(t, alice, device, g, h)
	e.assign(alice, map[string]any{"profile_id": writer.String(), "subject_type": "global", "device_group_id": g.String()})
	e.assign(alice, map[string]any{"profile_id": runner.String(), "subject_type": "global", "device_group_id": h.String()})

	res := e.do(call{method: "PUT", path: "/api/v1/devices/" + device.String() + "/groups", cookie: alice,
		body: map[string]any{"device_group_ids": []string{g.String(), h.String()}}})
	if res.status != http.StatusConflict || res.problemCode(t) != "approval_required" {
		t.Fatalf("direct group change completing the pair: %d %s, want 409 approval_required", res.status, res.body)
	}
	if got := o.deviceGroupsOf(device); got != "" {
		t.Fatalf("device groups after the refused change %q", got)
	}
	res = e.do(call{method: "POST", path: "/api/v1/change-requests/" + id + "/approve", cookie: alice})
	if res.status != http.StatusForbidden || res.problemCode(t) != "self_approval" {
		t.Fatalf("self approval: %d %s, want 403 self_approval", res.status, res.body)
	}

	event := o.approveExecuted(t, bob, id)
	if event == "" {
		t.Fatal("the approved group change has no executed event")
	}
	var actor, requestID, requestedBy string
	if err := e.super.QueryRow(context.Background(), `SELECT actor->>'id', params->>'change_request_id', params->>'requested_by'
		FROM action WHERE id = $1 AND code = 'device.groups_changed' AND outcome = 'success'`, event).Scan(&actor, &requestID, &requestedBy); err != nil {
		t.Fatalf("executed group change event %s: %v", event, err)
	}
	if actor != bobID.String() || requestID != id || requestedBy != "alice-"+o.id.String()[24:]+"@test" {
		t.Fatalf("executed event actor %s, change_request_id %s, requested_by %s", actor, requestID, requestedBy)
	}
}
