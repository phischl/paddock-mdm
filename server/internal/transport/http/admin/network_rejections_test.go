package admin_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/server/internal/principal"
)

// TestNetworkUnknownFieldRejections: a network profile body with a field the contract does not have is refused
// through the audited rejection path, exactly once, and after the role and step-up checks: an org_operator gets
// 403 forbidden, an administrator without a step-up 403 step_up_required, and a stepped-up administrator 422
// invalid_request (PDK-1187 review 1).
func TestNetworkUnknownFieldRejections(t *testing.T) {
	e := newEnv(t)
	body := map[string]any{"name": "corp", "ssid": "Corp", "security": "wpa_eap", "eap": map[string]any{"method": "peap",
		"ca_certificate_id": "0193e7b4-8e4d-7c2a-9a3b-1c2d3e4f5a6b", "domain_suffix_match": "radius.example.org", "identity": "alice"}}
	operator := e.session(e.acme, principal.RoleOrgOperator)
	admin := e.session(e.acme, principal.RoleOrgAdmin)
	stepped := e.steppedUp(admin, time.Now())
	for _, tc := range []struct {
		name   string
		cookie *http.Cookie
		status int
		code   string
		event  string
	}{
		{"operator", operator, http.StatusForbidden, "forbidden", "network_profile.created:denied:forbidden"},
		{"without step-up", admin, http.StatusForbidden, "step_up_required", "network_profile.created:denied:step_up_required"},
		{"unknown field", stepped, http.StatusUnprocessableEntity, "invalid_request", "network_profile.created:failure:invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := e.do(call{method: "POST", path: "/api/v1/network/wifi-profiles", cookie: tc.cookie, body: body, skipReqCheck: true})
			if res.status != tc.status || res.problemCode(t) != tc.code {
				t.Fatalf("HTTP %d %s", res.status, res.body)
			}
			e.expectEvent(res, tc.event)
		})
	}
}
