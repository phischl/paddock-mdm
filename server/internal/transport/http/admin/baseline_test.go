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

// TestBaselineSettingsAPI: GET/PUT /api/v1/settings/baseline (plan M21 decision 7): every role reads the choice, only
// administrators change it, an unknown key or a short reason is 422, each attempt records one event.
func TestBaselineSettingsAPI(t *testing.T) {
	e := newEnv(t)
	const path = "/api/v1/settings/baseline"
	org := e.org("baseline-settings")
	var got adminapi.BaselineSettings
	if res := e.do(call{method: "GET", path: path, cookie: e.session(org, principal.RoleOrgAuditor)}); res.status != http.StatusOK {
		t.Fatalf("auditor GET: %d %s", res.status, res.body)
	} else {
		res.decode(t, &got)
	}
	if got.Enabled || len(got.Exceptions) != 0 || got.UpdatedAt != nil {
		t.Fatalf("a fresh organization: %+v", got)
	}
	put := map[string]any{"enabled": true,
		"exceptions": []map[string]any{{"check_key": "bl_secure_boot_enabled", "reason": "VMs"}}}
	res := e.do(call{method: "PUT", path: path, cookie: e.session(org, principal.RoleOrgAdmin), body: put})
	if res.status != http.StatusOK {
		t.Fatalf("admin PUT: %d %s", res.status, res.body)
	}
	e.expectEvent(res, "settings.baseline_changed:success:")
	res.decode(t, &got)
	if !got.Enabled || len(got.Exceptions) != 1 || got.Exceptions[0].Reason != "VMs" || got.UpdatedAt == nil {
		t.Fatalf("stored %+v", got)
	}
	for name, body := range map[string]any{
		"unknown key": map[string]any{"enabled": true, "exceptions": []map[string]any{{"check_key": "bl_nope", "reason": "VMs"}}},
		"short reason": map[string]any{"enabled": true,
			"exceptions": []map[string]any{{"check_key": "bl_secure_boot_enabled", "reason": "V"}}},
		"repeated key": map[string]any{"enabled": true, "exceptions": []map[string]any{
			{"check_key": "bl_secure_boot_enabled", "reason": "VMs"}, {"check_key": "bl_secure_boot_enabled", "reason": "VMs"}}},
	} {
		bad := e.do(call{method: "PUT", path: path, cookie: e.session(org, principal.RoleOrgAdmin), body: body, skipReqCheck: true})
		if bad.status != http.StatusUnprocessableEntity || bad.problemCode(t) != "invalid_request" {
			t.Fatalf("%s: %d %s", name, bad.status, bad.body)
		}
		e.expectEvent(bad, "settings.baseline_changed:failure:invalid_request")
	}
	denied := e.do(call{method: "PUT", path: path, cookie: e.session(org, principal.RoleOrgOperator), body: put})
	if denied.status != http.StatusForbidden || denied.problemCode(t) != "forbidden" {
		t.Fatalf("operator PUT: %d %s", denied.status, denied.body)
	}
	e.expectEvent(denied, "settings.baseline_changed:denied:forbidden")
	// The failed attempts did not change the stored choice.
	if res := e.do(call{method: "GET", path: path, cookie: e.session(org, principal.RoleOrgOperator)}); res.status != http.StatusOK {
		t.Fatalf("operator GET: %d", res.status)
	} else {
		res.decode(t, &got)
	}
	if !got.Enabled || len(got.Exceptions) != 1 {
		t.Fatalf("after refused writes %+v", got)
	}
}

// TestBaselineReadAPI: GET /api/v1/baseline, /baseline/{key}/devices and /devices/{id}/baseline (plan M21 decision 9):
// zeros while off, counts per check once on, the exception drops out, the lists filter by result, an unknown key and a
// foreign device are 404.
func TestBaselineReadAPI(t *testing.T) {
	e := newEnv(t)
	org, other := e.org("baseline-read"), e.org("baseline-other")
	ctx := context.Background()
	failing, passing, silent, foreign := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.super.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	for id, host := range map[uuid.UUID]string{failing: "failing-1", passing: "passing-1", silent: "silent-1"} {
		exec("INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, $3, 'active')", id, org, host)
	}
	exec("INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, 'foreign-1', 'active')", foreign, other)
	since := time.Now().Add(-48 * time.Hour)
	exec(`INSERT INTO inventory_policy_result (device_id, organization_id, policy_key, passing, updated_at, failing_since)
		VALUES ($1, $2, 'bl_secure_boot_enabled', false, now(), $3), ($4, $2, 'bl_secure_boot_enabled', true, now(), NULL)`, failing, org, since, passing)

	read := func(role principal.Role, path string) result {
		t.Helper()
		return e.do(call{method: "GET", path: path, cookie: e.session(org, role)})
	}
	status := func() map[string]adminapi.BaselineCheck {
		t.Helper()
		res := read(principal.RoleOrgAuditor, "/api/v1/baseline")
		if res.status != http.StatusOK {
			t.Fatalf("GET baseline: %d %s", res.status, res.body)
		}
		var b adminapi.Baseline
		res.decode(t, &b)
		out := map[string]adminapi.BaselineCheck{}
		for _, c := range b.Checks {
			out[c.Key] = c
		}
		return out
	}
	if c := status()["bl_secure_boot_enabled"]; c.Passing+c.Failing+c.Unanswered != 0 {
		t.Fatalf("counts while the baseline is off: %+v", c)
	}
	for _, path := range []string{"/api/v1/baseline/bl_secure_boot_enabled/devices", "/api/v1/devices/" + failing.String() + "/baseline"} {
		var page struct {
			Items []map[string]any `json:"items"`
			Total int              `json:"total"`
		}
		res := read(principal.RoleOrgOperator, path)
		if res.status != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, res.status, res.body)
		}
		res.decode(t, &page)
		if page.Total != 0 {
			t.Fatalf("%s lists %d items while the baseline is off", path, page.Total)
		}
	}

	put := map[string]any{"enabled": true, "exceptions": []map[string]any{}}
	if res := e.do(call{method: "PUT", path: "/api/v1/settings/baseline", cookie: e.session(org, principal.RoleOrgAdmin), body: put}); res.status != http.StatusOK {
		t.Fatalf("PUT: %d %s", res.status, res.body)
	}
	if c := status()["bl_secure_boot_enabled"]; c.Passing != 1 || c.Failing != 1 || c.Unanswered != 1 || c.Excepted {
		t.Fatalf("counts: %+v", c)
	}
	var failingPage adminapi.BaselineDevicePage
	res := read(principal.RoleOrgAuditor, "/api/v1/baseline/bl_secure_boot_enabled/devices")
	res.decode(t, &failingPage)
	if res.status != http.StatusOK || failingPage.Total != 1 || failingPage.Items[0].DeviceId != failing || failingPage.Items[0].FailingSince == nil {
		t.Fatalf("failing devices (default filter): %d %s", res.status, res.body)
	}
	var silentPage adminapi.BaselineDevicePage
	read(principal.RoleOrgAuditor, "/api/v1/baseline/bl_secure_boot_enabled/devices?result=unanswered").decode(t, &silentPage)
	if silentPage.Total != 1 || silentPage.Items[0].DeviceId != silent {
		t.Fatalf("unanswered devices: %+v", silentPage)
	}
	var deviceBaseline adminapi.DeviceBaselinePage
	read(principal.RoleOrgAuditor, "/api/v1/devices/"+failing.String()+"/baseline?q=secure").decode(t, &deviceBaseline)
	if deviceBaseline.Total != 1 || deviceBaseline.Items[0].Key != "bl_secure_boot_enabled" || deviceBaseline.Items[0].Result != "failing" {
		t.Fatalf("device baseline: %+v", deviceBaseline)
	}

	put["exceptions"] = []map[string]any{{"check_key": "bl_secure_boot_enabled", "reason": "VMs"}}
	e.do(call{method: "PUT", path: "/api/v1/settings/baseline", cookie: e.session(org, principal.RoleOrgAdmin), body: put})
	c := status()["bl_secure_boot_enabled"]
	if !c.Excepted || c.ExceptionReason != "VMs" || c.Passing+c.Failing+c.Unanswered != 0 {
		t.Fatalf("excepted check: %+v", c)
	}
	var after adminapi.DeviceBaselinePage
	read(principal.RoleOrgAuditor, "/api/v1/devices/"+failing.String()+"/baseline?q=secure").decode(t, &after)
	if after.Total != 0 {
		t.Fatalf("an excepted check is still listed on the device: %+v", after)
	}

	if res := read(principal.RoleOrgAuditor, "/api/v1/baseline/bl_nope/devices"); res.status != http.StatusNotFound || res.problemCode(t) != "not_found" {
		t.Fatalf("unknown key: %d %s", res.status, res.body)
	}
	if res := read(principal.RoleOrgAuditor, "/api/v1/devices/"+foreign.String()+"/baseline"); res.status != http.StatusNotFound || res.problemCode(t) != "not_found" {
		t.Fatalf("foreign device: %d %s", res.status, res.body)
	}
}
