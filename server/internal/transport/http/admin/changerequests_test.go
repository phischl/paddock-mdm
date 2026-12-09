package admin_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/principal"
)

// TestChangeRequestRegistry covers the registry entry updatePermissionProfile through the API (ADR 0061 decision 3,
// plan M21 decision 27): the stored operation is decoded strictly with the operation's own request type (an unknown
// operation, an unknown or mistyped body field and missing, extra or malformed path parameters are 422 and one failed
// change_request.requested), a profile of another organization is 404, and an approved request applies every field
// of the body through the same use case as PATCH /api/v1/permission-profiles/{id}.
func TestChangeRequestRegistry(t *testing.T) {
	e := newEnv(t)
	org := e.org("fe")
	if _, err := e.super.Exec(context.Background(), `INSERT INTO organization_approval_settings (organization_id, four_eyes_enabled)
		VALUES ($1, true)`, org); err != nil {
		t.Fatal(err)
	}
	alice := e.steppedUp(e.session(org, principal.RoleOrgAdmin), time.Now())
	bob := e.steppedUp(e.session(org, principal.RoleOrgAdmin), time.Now())
	operator := e.session(org, principal.RoleOrgOperator)
	profile := func(c *http.Cookie) string {
		t.Helper()
		r := e.do(call{method: "POST", path: "/api/v1/permission-profiles", cookie: c, body: map[string]any{
			"name": "fe-" + uuid.NewString()[:8], "class": "restricted", "commands": []string{"/usr/bin/systemctl restart nginx.service"}}})
		if r.status != http.StatusCreated {
			t.Fatalf("create profile: %d %s", r.status, r.body)
		}
		var p struct {
			ID string `json:"id"`
		}
		r.decode(t, &p)
		return p.ID
	}
	own := profile(operator)
	foreign := profile(e.session(e.globex, principal.RoleOrgOperator))
	request := func(operation string, pathParams map[string]any, body any) result {
		t.Helper()
		return e.do(call{method: "POST", path: "/api/v1/change-requests", cookie: alice, body: map[string]any{
			"operation": operation, "path_params": pathParams, "body": body, "reason": "on-call needs root"}})
	}
	failures := func() int {
		return e.count("SELECT count(*) FROM action WHERE organization_id = $1 AND code = 'change_request.requested' AND outcome = 'failure'", org)
	}

	for name, c := range map[string]struct {
		operation  string
		pathParams map[string]any
		body       any
	}{
		"unknown operation":       {"deletePermissionProfile", map[string]any{"id": own}, map[string]any{}},
		"unknown body field":      {"updatePermissionProfile", map[string]any{"id": own}, map[string]any{"class": "full", "sudo": "ALL"}},
		"mistyped body field":     {"updatePermissionProfile", map[string]any{"id": own}, map[string]any{"class": 5}},
		"mistyped enum field":     {"updatePermissionProfile", map[string]any{"id": own}, map[string]any{"lecture": 7}},
		"unknown class value":     {"updatePermissionProfile", map[string]any{"id": own}, map[string]any{"class": "root"}},
		"unknown lecture value":   {"updatePermissionProfile", map[string]any{"id": own}, map[string]any{"lecture": "sometimes"}},
		"missing path parameter":  {"updatePermissionProfile", map[string]any{}, map[string]any{"class": "full"}},
		"extra path parameter":    {"updatePermissionProfile", map[string]any{"id": own, "org": org.String()}, map[string]any{"class": "full"}},
		"path parameter not UUID": {"updatePermissionProfile", map[string]any{"id": "acme"}, map[string]any{"class": "full"}},
	} {
		t.Run(name, func(t *testing.T) {
			before := failures()
			r := request(c.operation, c.pathParams, c.body)
			if r.status != http.StatusUnprocessableEntity || r.problemCode(t) != "invalid_request" {
				t.Fatalf("%d %s, want 422 invalid_request", r.status, r.body)
			}
			if n := failures(); n != before+1 {
				t.Fatalf("%d failed change_request.requested, want %d", n, before+1)
			}
		})
	}

	before := failures()
	if r := request("updatePermissionProfile", map[string]any{"id": foreign}, map[string]any{"class": "full"}); r.status != http.StatusNotFound ||
		r.problemCode(t) != "not_found" {
		t.Fatalf("another organization's profile: %d %s, want 404 not_found", r.status, r.body)
	}
	if n := failures(); n != before+1 {
		t.Fatalf("%d failed change_request.requested after the foreign profile, want %d", n, before+1)
	}

	r := request("updatePermissionProfile", map[string]any{"id": own},
		map[string]any{"class": "full", "name": "fe-renamed", "lecture": "always", "require_password": true, "timestamp_timeout_min": 3})
	if r.status != http.StatusCreated {
		t.Fatalf("valid request: %d %s", r.status, r.body)
	}
	var created struct {
		ID string `json:"id"`
	}
	r.decode(t, &created)
	r = e.do(call{method: "POST", path: "/api/v1/change-requests/" + created.ID + "/approve", cookie: bob})
	var done struct {
		State string `json:"state"`
	}
	if r.status != http.StatusOK {
		t.Fatalf("approve: %d %s", r.status, r.body)
	}
	if r.decode(t, &done); done.State != "executed" {
		t.Fatalf("approved request: %s", r.body)
	}
	r = e.do(call{method: "GET", path: "/api/v1/permission-profiles/" + own, cookie: operator})
	var got struct {
		Name                string `json:"name"`
		Class               string `json:"class"`
		Lecture             string `json:"lecture"`
		RequirePassword     bool   `json:"require_password"`
		TimestampTimeoutMin int    `json:"timestamp_timeout_min"`
	}
	if r.decode(t, &got); got.Name != "fe-renamed" || got.Class != "full" || got.Lecture != "always" || !got.RequirePassword ||
		got.TimestampTimeoutMin != 3 {
		t.Fatalf("profile after the approval: %s", r.body)
	}
}

// TestChangeRequestRequesterID: every change request names its requester by the ID of GET /api/v1/me, and the list
// filters requested_by_id and waiting_for_me work on it (plan M21 amendment 2026-12-09 d).
func TestChangeRequestRequesterID(t *testing.T) {
	e := newEnv(t)
	org := e.org("fr")
	if _, err := e.super.Exec(context.Background(), `INSERT INTO organization_approval_settings (organization_id, four_eyes_enabled)
		VALUES ($1, true)`, org); err != nil {
		t.Fatal(err)
	}
	alice := e.steppedUp(e.session(org, principal.RoleOrgAdmin), time.Now())
	bob := e.steppedUp(e.session(org, principal.RoleOrgAdmin), time.Now())
	auditor := e.session(org, principal.RoleOrgAuditor)
	meID := func(c *http.Cookie) string {
		t.Helper()
		r := e.do(call{method: "GET", path: "/api/v1/me", cookie: c})
		var me struct {
			ID string `json:"id"`
		}
		r.decode(t, &me)
		return me.ID
	}
	r := e.do(call{method: "POST", path: "/api/v1/permission-profiles", cookie: e.session(org, principal.RoleOrgOperator), body: map[string]any{
		"name": "fr-" + uuid.NewString()[:8], "class": "restricted", "commands": []string{"/usr/bin/systemctl restart nginx.service"}}})
	var profile struct {
		ID string `json:"id"`
	}
	r.decode(t, &profile)
	r = e.do(call{method: "POST", path: "/api/v1/change-requests", cookie: alice, body: map[string]any{
		"operation": "updatePermissionProfile", "path_params": map[string]any{"id": profile.ID}, "body": map[string]any{"class": "full"},
		"reason": "on-call needs root"}})
	if r.status != http.StatusCreated {
		t.Fatalf("create: %d %s", r.status, r.body)
	}
	var created struct {
		ID          string `json:"id"`
		RequestedBy string `json:"requested_by_id"`
	}
	r.decode(t, &created)
	if created.RequestedBy != meID(alice) || created.RequestedBy == meID(bob) {
		t.Fatalf("requested_by_id %q, alice %q, bob %q", created.RequestedBy, meID(alice), meID(bob))
	}
	r = e.do(call{method: "GET", path: "/api/v1/change-requests/" + created.ID, cookie: auditor})
	var detail struct {
		RequestedBy string `json:"requested_by_id"`
	}
	if r.decode(t, &detail); detail.RequestedBy != created.RequestedBy {
		t.Fatalf("detail requested_by_id %q", detail.RequestedBy)
	}

	total := func(c *http.Cookie, query string) int {
		t.Helper()
		r := e.do(call{method: "GET", path: "/api/v1/change-requests?" + query, cookie: c})
		if r.status != http.StatusOK {
			t.Fatalf("%s: %d %s", query, r.status, r.body)
		}
		var page struct {
			Total int `json:"total"`
			Items []struct {
				RequestedBy string `json:"requested_by_id"`
			} `json:"items"`
		}
		r.decode(t, &page)
		if page.Total != len(page.Items) {
			t.Fatalf("%s: total %d, items %d", query, page.Total, len(page.Items))
		}
		for _, it := range page.Items {
			if it.RequestedBy != created.RequestedBy {
				t.Fatalf("%s: item of %s", query, it.RequestedBy)
			}
		}
		return page.Total
	}
	for _, c := range []struct {
		who   string
		by    *http.Cookie
		query string
		want  int
	}{
		{"bob waits", bob, "waiting_for_me=true", 1},
		{"alice does not wait", alice, "waiting_for_me=true", 0},
		{"auditor does not wait", auditor, "waiting_for_me=true", 0},
		{"alice waits for others only", alice, "waiting_for_me=false", 1},
		{"requests of alice", bob, "requested_by_id=" + created.RequestedBy, 1},
		{"requests of bob", alice, "requested_by_id=" + meID(bob), 0},
		{"combined", bob, "requested_by_id=" + created.RequestedBy + "&waiting_for_me=true&state=requested", 1},
	} {
		if got := total(c.by, c.query); got != c.want {
			t.Errorf("%s: %s = %d, want %d", c.who, c.query, got, c.want)
		}
	}
	for _, query := range []string{"requested_by_id=not-a-uuid"} {
		r := e.do(call{method: "GET", path: "/api/v1/change-requests?" + query, cookie: bob})
		if r.status != http.StatusBadRequest {
			t.Errorf("%s: %d %s, want 400", query, r.status, r.body)
		}
	}

	r = e.do(call{method: "POST", path: "/api/v1/change-requests/" + created.ID + "/approve", cookie: bob})
	var approved struct {
		RequestedBy string `json:"requested_by_id"`
	}
	if r.decode(t, &approved); r.status != http.StatusOK || approved.RequestedBy != created.RequestedBy {
		t.Fatalf("approve: %d %s", r.status, r.body)
	}
	if n := total(bob, "waiting_for_me=true"); n != 0 {
		t.Fatalf("an executed request still waits: %d", n)
	}
}
