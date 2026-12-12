package acceptance

import (
	"net/http"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/test/acceptance/internal/env"
)

const rebootSettingsPath = "/api/v1/settings/reboot"

func rebootGroupPath(group string) string { return "/api/v1/device-groups/" + group + "/reboot-policy" }

// rebootBody is a valid reboot policy with the given mode and deadline.
func rebootBody(mode string, deadlineDays int) map[string]any {
	return map[string]any{"mode": mode, "notify_after_days": 1, "deadline_days": deadlineDays, "max_deferrals": 3, "deferral_hours": 24}
}

// currentRebootSettings returns acme's reboot settings as an update body (unchanged values).
func currentRebootSettings(t *testing.T, p *env.Portal) map[string]any {
	t.Helper()
	res := call(t, p, http.MethodGet, rebootSettingsPath, nil)
	expectStatus(t, res, http.StatusOK, "")
	var s map[string]any
	if err := res.JSON(&s); err != nil {
		t.Fatal(err)
	}
	delete(s, "updated_at")
	return s
}

func rebootSettingsCases() []auditCase {
	const code = "settings.reboot_changed"
	return []auditCase{
		{"success", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPut, rebootSettingsPath, currentRebootSettings(t, w.alice))
			expectStatus(t, res, http.StatusOK, "")
			expectOneEvent(t, w.alice, res.RequestID, code, "success")
		}},
		{"validation failure", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPut, rebootSettingsPath, rebootBody("enforce", 1))
			expectStatus(t, res, http.StatusUnprocessableEntity, "invalid_request")
			expectOneEvent(t, w.alice, res.RequestID, code, "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.bob, http.MethodPut, rebootSettingsPath, currentRebootSettings(t, w.alice))
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, code, "denied")
		}},
	}
}

func rebootGroupCases(method, code string, success int) []auditCase {
	const missing = "00000000-0000-7000-8000-000000000000"
	body := func() any {
		if method == http.MethodPut {
			return rebootBody("notify", 7)
		}
		return nil
	}
	cases := []auditCase{
		{"success", func(t *testing.T, w *auditWorld) {
			g := createGroup(t, w.alice)
			if method == http.MethodDelete {
				expectStatus(t, call(t, w.alice, http.MethodPut, rebootGroupPath(g.id), rebootBody("notify", 7)), http.StatusOK, "")
			}
			res := call(t, w.alice, method, rebootGroupPath(g.id), body())
			expectStatus(t, res, success, "")
			expectOneEvent(t, w.alice, res.RequestID, code, "success")
		}},
		{"not found", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, method, rebootGroupPath(missing), body())
			expectStatus(t, res, http.StatusNotFound, "not_found")
			expectOneEvent(t, w.alice, res.RequestID, code, "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.bob, method, rebootGroupPath(missing), body())
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, code, "denied")
		}},
	}
	if method == http.MethodPut {
		cases = append(cases, auditCase{"validation failure", func(t *testing.T, w *auditWorld) {
			g := createGroup(t, w.alice)
			res := call(t, w.alice, method, rebootGroupPath(g.id), rebootBody("notify", 1))
			expectStatus(t, res, http.StatusUnprocessableEntity, "invalid_request")
			expectOneEvent(t, w.alice, res.RequestID, code, "failure")
		}})
	}
	return cases
}

func init() {
	deviceAuditCases["PUT "+rebootSettingsPath] = rebootSettingsCases()
	deviceAuditCases["PUT /api/v1/device-groups/{id}/reboot-policy"] = rebootGroupCases(http.MethodPut, "device_group.reboot_policy_changed", http.StatusOK)
	deviceAuditCases["DELETE /api/v1/device-groups/{id}/reboot-policy"] = rebootGroupCases(http.MethodDelete, "device_group.reboot_policy_removed", http.StatusNoContent)
}

// TestRebootPolicy (PDK-1165, ADR 0058): the settings round trip with one audit event carrying the old and the new
// values, a deadline that is not after notify_after_days is 422, the auditor reads but cannot write, another
// organization neither reads nor writes a group's override, and the bundle carries the reboot section only while the
// resolved mode is not off: a device in two groups with overrides gets the least intrusive mode and the largest numbers.
func TestRebootPolicy(t *testing.T) {
	alice, carol := login(t, env.Alice), login(t, env.Carol)
	bob := login(t, env.Bob)
	// The default is off; this test turns the organization's policy on and off again, so it restores it at the end.
	t.Cleanup(func() { call(t, alice, http.MethodPut, rebootSettingsPath, rebootBody("off", 7)) })

	expectStatus(t, call(t, bob, http.MethodPut, rebootSettingsPath, rebootBody("notify", 7)), http.StatusForbidden, "forbidden")
	expectStatus(t, call(t, alice, http.MethodPut, rebootSettingsPath, rebootBody("enforce", 1)), http.StatusUnprocessableEntity, "invalid_request")
	bad := rebootBody("force", 7)
	expectStatus(t, call(t, alice, http.MethodPut, rebootSettingsPath, bad), http.StatusUnprocessableEntity, "invalid_request")
	bad = rebootBody("notify", 7)
	bad["deferral_hours"] = 73
	expectStatus(t, call(t, alice, http.MethodPut, rebootSettingsPath, bad), http.StatusUnprocessableEntity, "invalid_request")

	res := call(t, alice, http.MethodPut, rebootSettingsPath, map[string]any{
		"mode": "enforce", "notify_after_days": 1, "deadline_days": 7, "max_deferrals": 3, "deferral_hours": 24})
	expectStatus(t, res, http.StatusOK, "")
	ev := expectOneEvent(t, alice, res.RequestID, "settings.reboot_changed", "success")
	if ev.Params["mode"] != "enforce" || ev.Params["deadline_days"] != float64(7) || ev.Params["old_mode"] == nil {
		t.Fatalf("changed event params %v", ev.Params)
	}
	expectStatus(t, call(t, bob, http.MethodGet, rebootSettingsPath, nil), http.StatusOK, "")

	one, two := namedGroup(t, alice, "reboot-one"), namedGroup(t, alice, "reboot-two")
	d := activeDevice(t, alice, one, "reboot-"+uniqueSuffix())
	d.SchemaVersions = []int{bundle.SchemaVersion, bundle.SchemaVersion2}
	expectStatus(t, call(t, alice, http.MethodPut, "/api/v1/devices/"+d.DeviceID+"/groups",
		map[string]any{"device_group_ids": []string{one, two}}), http.StatusOK, "")
	b := latestBundle(t, d, 2*time.Minute, func(b *bundle.Bundle) bool { return b.Reboot != nil && b.Reboot.Mode == "enforce" })
	if b.Reboot.DeadlineDays != 7 {
		t.Fatalf("organization policy %s", asJSON(t, b.Reboot))
	}

	notify := rebootBody("notify", 14)
	notify["max_deferrals"] = 2
	expectStatus(t, call(t, alice, http.MethodPut, rebootGroupPath(one), notify), http.StatusOK, "")
	enforce := rebootBody("enforce", 3)
	enforce["notify_after_days"] = 0
	enforce["max_deferrals"] = 5
	expectStatus(t, call(t, alice, http.MethodPut, rebootGroupPath(two), enforce), http.StatusOK, "")
	b = latestBundle(t, d, 2*time.Minute, func(b *bundle.Bundle) bool { return b.Reboot != nil && b.Reboot.DeadlineDays == 14 })
	if r := b.Reboot; r.Mode != "notify" || r.NotifyAfterDays != 1 || r.MaxDeferrals != 5 || r.DeferralHours != 24 {
		t.Fatalf("two overrides %s", asJSON(t, r))
	}

	// Another organization neither reads nor writes the override.
	expectStatus(t, call(t, carol, http.MethodGet, rebootGroupPath(one), nil), http.StatusNotFound, "not_found")
	expectStatus(t, call(t, carol, http.MethodPut, rebootGroupPath(one), notify), http.StatusNotFound, "not_found")
	expectStatus(t, call(t, carol, http.MethodDelete, rebootGroupPath(one), nil), http.StatusNotFound, "not_found")
	expectStatus(t, call(t, bob, http.MethodGet, rebootGroupPath(one), nil), http.StatusOK, "")

	// An override of off leaves the device without a section; so does the organization's mode off.
	expectStatus(t, call(t, alice, http.MethodPut, rebootGroupPath(one), rebootBody("off", 7)), http.StatusOK, "")
	latestBundle(t, d, 2*time.Minute, func(b *bundle.Bundle) bool { return b.Reboot == nil })
	expectStatus(t, call(t, alice, http.MethodDelete, rebootGroupPath(one), nil), http.StatusNoContent, "")
	expectStatus(t, call(t, alice, http.MethodDelete, rebootGroupPath(two), nil), http.StatusNoContent, "")
	// Without overrides the organization's enforce applies again; seeing it first keeps the wait for off below from
	// passing on the bundle the override of off already produced (an identical bundle is never offered again).
	latestBundle(t, d, 2*time.Minute, func(b *bundle.Bundle) bool {
		return b.Reboot != nil && b.Reboot.Mode == "enforce" && b.Reboot.DeadlineDays == 7
	})
	expectStatus(t, call(t, alice, http.MethodPut, rebootSettingsPath, rebootBody("off", 7)), http.StatusOK, "")
	latestBundle(t, d, 2*time.Minute, func(b *bundle.Bundle) bool { return b.Reboot == nil })
}
