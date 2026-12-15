package acceptance

import (
	"net/http"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/test/acceptance/internal/env"
)

const desktopSettingsPath = "/api/v1/settings/desktop"

func desktopGroupPath(group string) string {
	return "/api/v1/device-groups/" + group + "/desktop-policy"
}

// desktopBody is a valid desktop policy that is switched on with the given idle lock (nil: not set).
func desktopBody(idle any) map[string]any {
	return map[string]any{"enabled": true, "idle_lock_minutes": idle}
}

// currentDesktopSettings returns acme's desktop settings as an update body (unchanged values).
func currentDesktopSettings(t *testing.T, p *env.Portal) map[string]any {
	t.Helper()
	res := call(t, p, http.MethodGet, desktopSettingsPath, nil)
	expectStatus(t, res, http.StatusOK, "")
	var s map[string]any
	if err := res.JSON(&s); err != nil {
		t.Fatal(err)
	}
	delete(s, "updated_at")
	return s
}

func desktopSettingsCases() []auditCase {
	const code = "settings.desktop_changed"
	return []auditCase{
		{"success", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPut, desktopSettingsPath, currentDesktopSettings(t, w.alice))
			expectStatus(t, res, http.StatusOK, "")
			expectOneEvent(t, w.alice, res.RequestID, code, "success")
		}},
		{"validation failure", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPut, desktopSettingsPath, desktopBody(61))
			expectStatus(t, res, http.StatusUnprocessableEntity, "invalid_request")
			expectOneEvent(t, w.alice, res.RequestID, code, "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.bob, http.MethodPut, desktopSettingsPath, currentDesktopSettings(t, w.alice))
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, code, "denied")
		}},
	}
}

func desktopGroupCases(method, code string, success int) []auditCase {
	const missing = "00000000-0000-7000-8000-000000000000"
	body := func() any {
		if method == http.MethodPut {
			return desktopBody(5)
		}
		return nil
	}
	cases := []auditCase{
		{"success", func(t *testing.T, w *auditWorld) {
			g := createGroup(t, w.alice)
			if method == http.MethodDelete {
				expectStatus(t, call(t, w.alice, http.MethodPut, desktopGroupPath(g.id), desktopBody(5)), http.StatusOK, "")
			}
			res := call(t, w.alice, method, desktopGroupPath(g.id), body())
			expectStatus(t, res, success, "")
			expectOneEvent(t, w.alice, res.RequestID, code, "success")
		}},
		{"not found", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, method, desktopGroupPath(missing), body())
			expectStatus(t, res, http.StatusNotFound, "not_found")
			expectOneEvent(t, w.alice, res.RequestID, code, "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.bob, method, desktopGroupPath(missing), body())
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, code, "denied")
		}},
	}
	if method == http.MethodPut {
		cases = append(cases, auditCase{"validation failure", func(t *testing.T, w *auditWorld) {
			g := createGroup(t, w.alice)
			res := call(t, w.alice, method, desktopGroupPath(g.id), desktopBody(0))
			expectStatus(t, res, http.StatusUnprocessableEntity, "invalid_request")
			expectOneEvent(t, w.alice, res.RequestID, code, "failure")
		}})
	}
	return cases
}

func init() {
	deviceAuditCases["PUT "+desktopSettingsPath] = desktopSettingsCases()
	deviceAuditCases["PUT /api/v1/device-groups/{id}/desktop-policy"] = desktopGroupCases(http.MethodPut, "device_group.desktop_policy_changed", http.StatusOK)
	deviceAuditCases["DELETE /api/v1/device-groups/{id}/desktop-policy"] = desktopGroupCases(http.MethodDelete, "device_group.desktop_policy_removed", http.StatusNoContent)
}

// TestDesktopPolicy (PDK-1189, ADR 0062): the settings round trip with one audit event carrying the old and the new
// values, an idle lock of 0 or 61 minutes is 422, the auditor reads but cannot write, another organization neither
// reads nor writes a group's override, and the bundle carries the desktop section only while an applicable row is
// enabled: organization 15 minutes and group one 5 minutes give 300 seconds, a restriction set only in one group's row
// applies to that group's devices, and a row that is not enabled counts for nothing.
func TestDesktopPolicy(t *testing.T) {
	alice, carol := login(t, env.Alice), login(t, env.Carol)
	bob := login(t, env.Bob)
	// The default is off; this test switches the organization's policy on and off again, so it restores it at the end.
	t.Cleanup(func() { call(t, alice, http.MethodPut, desktopSettingsPath, map[string]any{"enabled": false}) })

	expectStatus(t, call(t, bob, http.MethodPut, desktopSettingsPath, desktopBody(10)), http.StatusForbidden, "forbidden")
	expectStatus(t, call(t, alice, http.MethodPut, desktopSettingsPath, desktopBody(0)), http.StatusUnprocessableEntity, "invalid_request")
	expectStatus(t, call(t, alice, http.MethodPut, desktopSettingsPath, desktopBody(61)), http.StatusUnprocessableEntity, "invalid_request")

	res := call(t, alice, http.MethodPut, desktopSettingsPath, desktopBody(10))
	expectStatus(t, res, http.StatusOK, "")
	ev := expectOneEvent(t, alice, res.RequestID, "settings.desktop_changed", "success")
	if ev.Params["enabled"] != true || ev.Params["idle_lock_minutes"] != float64(10) || ev.Params["old_enabled"] == nil {
		t.Fatalf("changed event params %v", ev.Params)
	}
	expectStatus(t, call(t, bob, http.MethodGet, desktopSettingsPath, nil), http.StatusOK, "")

	one, two := namedGroup(t, alice, "desktop-one"), namedGroup(t, alice, "desktop-two")
	d := activeDevice(t, alice, one, "desktop-"+uniqueSuffix())
	d.SchemaVersions = []int{bundle.SchemaVersion, bundle.SchemaVersion2}
	expectStatus(t, call(t, alice, http.MethodPut, "/api/v1/devices/"+d.DeviceID+"/groups",
		map[string]any{"device_group_ids": []string{one, two}}), http.StatusOK, "")
	latestBundle(t, d, 2*time.Minute, func(b *bundle.Bundle) bool {
		return b.Desktop != nil && b.Desktop.IdleLockSeconds == 600 && b.Desktop.LockOnSuspend
	})

	// Organization 15 minutes, group one 5 minutes, group two none: the device gets 300 seconds.
	expectStatus(t, call(t, alice, http.MethodPut, desktopSettingsPath, desktopBody(15)), http.StatusOK, "")
	expectStatus(t, call(t, alice, http.MethodPut, desktopGroupPath(one), desktopBody(5)), http.StatusOK, "")
	b := latestBundle(t, d, 2*time.Minute, func(b *bundle.Bundle) bool { return b.Desktop != nil && b.Desktop.IdleLockSeconds == 300 })
	if b.Desktop.DisableAutomount {
		t.Fatalf("section %s", asJSON(t, b.Desktop))
	}

	// A restriction set only in group two's row applies to its devices; the idle lock stays the strictest.
	two2 := desktopBody(nil)
	two2["disable_automount"] = true
	expectStatus(t, call(t, alice, http.MethodPut, desktopGroupPath(two), two2), http.StatusOK, "")
	latestBundle(t, d, 2*time.Minute, func(b *bundle.Bundle) bool {
		return b.Desktop != nil && b.Desktop.DisableAutomount && b.Desktop.IdleLockSeconds == 300
	})

	// A row that is not enabled counts for nothing.
	expectStatus(t, call(t, alice, http.MethodPut, desktopGroupPath(two), map[string]any{"enabled": false, "disable_automount": true}),
		http.StatusOK, "")
	latestBundle(t, d, 2*time.Minute, func(b *bundle.Bundle) bool { return b.Desktop != nil && !b.Desktop.DisableAutomount })

	// Another organization neither reads nor writes the override.
	expectStatus(t, call(t, carol, http.MethodGet, desktopGroupPath(one), nil), http.StatusNotFound, "not_found")
	expectStatus(t, call(t, carol, http.MethodPut, desktopGroupPath(one), desktopBody(5)), http.StatusNotFound, "not_found")
	expectStatus(t, call(t, carol, http.MethodDelete, desktopGroupPath(one), nil), http.StatusNotFound, "not_found")
	expectStatus(t, call(t, bob, http.MethodGet, desktopGroupPath(one), nil), http.StatusOK, "")

	// Without an enabled row the device has no section.
	expectStatus(t, call(t, alice, http.MethodDelete, desktopGroupPath(one), nil), http.StatusNoContent, "")
	expectStatus(t, call(t, alice, http.MethodDelete, desktopGroupPath(two), nil), http.StatusNoContent, "")
	latestBundle(t, d, 2*time.Minute, func(b *bundle.Bundle) bool { return b.Desktop != nil && b.Desktop.IdleLockSeconds == 900 })
	expectStatus(t, call(t, alice, http.MethodPut, desktopSettingsPath, map[string]any{"enabled": false}), http.StatusOK, "")
	latestBundle(t, d, 2*time.Minute, func(b *bundle.Bundle) bool { return b.Desktop == nil })
}
